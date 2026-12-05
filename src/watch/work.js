import { missing, requireThat } from '../errors.js';
import { appendAudit } from '../ledger/chain.js';
import { exact, id, integer, list, MAX_ORDINAL, MAX_TIME } from '../wire/shape.js';
import { publicKey, sha256 } from '../wire/packet.js';
import { verifyWorkFrame } from '../wire/work.js';
import { closeGatewayIncidents, evaluateReading, publicIncident } from './incidents.js';
import { fresh, lookupSite } from './policy.js';
import { coverageOf, resolveWorkContext, withModeThresholds } from './context.js';

// ---------------------------------------------------------------------------
// Work mode threshold sets (operator maintained, revisioned and audited)
// ---------------------------------------------------------------------------

export function workModesRequest(value) {
  exact(value, ['expectedRevision', 'modes'], 'work modes update');
  const expectedRevision = integer(value.expectedRevision, 'expectedRevision', 0, MAX_ORDINAL);
  requireThat(value.modes !== null && typeof value.modes === 'object' && !Array.isArray(value.modes),
    'invalid_shape', 'modes must be an object keyed by mode code');
  const codes = Object.keys(value.modes);
  requireThat(codes.length >= 1 && codes.length <= 16, 'invalid_modes',
    'Provide 1 to 16 mode threshold sets');
  const modes = {};
  for (const code of codes.sort()) {
    id(code, 'mode');
    const mode = value.modes[code];
    exact(mode, ['pressureMinKpa', 'flowMaxLpm'], `mode ${code}`);
    modes[code] = {
      pressureMinKpa: integer(mode.pressureMinKpa, `${code}.pressureMinKpa`, 0, 2500),
      flowMaxLpm: integer(mode.flowMaxLpm, `${code}.flowMaxLpm`, 0, 20000),
    };
  }
  return { expectedRevision, modes };
}

export function workModesRow(q, site) {
  return q.get('SELECT * FROM site_work_modes WHERE site = ?', site);
}

export function publicWorkModes(row) {
  return row ? { revision: row.revision, modes: JSON.parse(row.modes_json) }
    : { revision: 0, modes: {} };
}

export function historicalWorkModes(q, site, revision) {
  const kind = revision === 1 ? 'work-modes-published' : 'work-modes-changed';
  const row = q.get(`
    SELECT position, digest, details FROM audit
    WHERE site = ? AND kind = ? AND json_extract(details, '$.revision') = ?
    ORDER BY position LIMIT 1`, site, kind, revision);
  if (!row) {
    throw new Error('Work decision refers to an absent mode policy revision');
  }
  return { doc: JSON.parse(row.details), cursor: { position: row.position, digest: row.digest } };
}

export function publishWorkModes(q, siteRow, request, now) {
  const existing = workModesRow(q, siteRow.id);
  const current = existing?.revision ?? 0;
  // First publication may be presented against revision 0 or the prospective 1.
  const expected = current === 0 && request.expectedRevision === 1 ? 0 : request.expectedRevision;
  requireThat(current === expected, 'work_modes_conflict', 'Work mode revision changed', 409);
  const revision = current + 1;
  const doc = { revision, modes: request.modes };
  if (existing) {
    q.run('UPDATE site_work_modes SET revision = ?, modes_json = ?, updated_at = ? WHERE site = ?',
      revision, JSON.stringify(request.modes), now, siteRow.id);
  } else {
    q.run('INSERT INTO site_work_modes(site, revision, modes_json, updated_at) VALUES (?, ?, ?, ?)',
      siteRow.id, revision, JSON.stringify(request.modes), now);
  }
  appendAudit(q, {
    at: now, site: siteRow.id,
    kind: current === 0 ? 'work-modes-published' : 'work-modes-changed',
    details: doc,
  });
  return doc;
}

// ---------------------------------------------------------------------------
// Field personnel identity registry (Ed25519 keys, same verification strength
// as gateway keys; enrollment is an operator management action).
// ---------------------------------------------------------------------------

export function fieldPersonEnrollment(value) {
  requireThat(value !== null && typeof value === 'object' && !Array.isArray(value),
    'invalid_shape', 'field person must be an object');
  const person = id(value.person ?? value.worker ?? value.fieldPerson ?? value.id, 'person');
  const keyRecord = value.publicKey;
  requireThat(typeof keyRecord === 'string', 'invalid_public_key', 'publicKey is required');
  publicKey(keyRecord); // validates Ed25519 SPKI and canonical encoding
  let displayName = null;
  if (value.displayName !== undefined && value.displayName !== null) {
    requireThat(typeof value.displayName === 'string' &&
      value.displayName.trim().length >= 1 && value.displayName.length <= 64,
      'invalid_display_name', 'displayName must be 1 to 64 characters');
    displayName = value.displayName.trim();
  }
  const site = typeof value.site === 'string' ? id(value.site, 'site') : undefined;
  return { site, person, publicKey: keyRecord, displayName };
}

export function publicFieldPerson(row) {
  return {
    site: row.site,
    person: row.person,
    displayName: row.display_name ?? null,
    publicKey: row.public_key,
    fingerprint: sha256(Buffer.from(row.public_key, 'base64')),
    enrolledAt: row.created_at,
  };
}

export function enrollFieldPerson(q, site, request, now) {
  lookupSite(q, site);
  requireThat(!q.get('SELECT 1 FROM field_people WHERE public_key = ?', request.publicKey),
    'key_in_use', 'Public key was already registered for another field person', 409);
  const row = q.get(`
    INSERT INTO field_people(site, person, public_key, display_name, created_at)
    VALUES (?, ?, ?, ?, ?)
    ON CONFLICT(site, person) DO NOTHING RETURNING *`,
  site, request.person, request.publicKey, request.displayName, now);
  requireThat(row, 'field_person_exists', 'Field person already enrolled at this site', 409);
  appendAudit(q, { at: now, site, kind: 'field-person-enrolled', details: {
    person: row.person, displayName: row.display_name,
    fingerprint: sha256(Buffer.from(row.public_key, 'base64')),
  } });
  return publicFieldPerson(row);
}

export function listFieldPeople(q, site) {
  lookupSite(q, site);
  return q.all('SELECT * FROM field_people WHERE site = ? ORDER BY person', site).map(publicFieldPerson);
}

export function lookupFieldPerson(q, site, person) {
  const row = q.get('SELECT * FROM field_people WHERE site = ? AND person = ?', site, person);
  if (!row) {
    throw missing('Field person');
  }
  return row;
}

// ---------------------------------------------------------------------------
// Work windows
// ---------------------------------------------------------------------------

export function windowDeclaration(value) {
  requireThat(value !== null && typeof value === 'object' && !Array.isArray(value),
    'invalid_shape', 'work window must be an object');
  const code = id(value.code, 'window code');
  const mode = id(value.mode, 'mode');
  const rawScope = value.gateways ?? value.scope ?? value.scopeGateways;
  const scope = list(rawScope, 'gateways', 1, 32).map((gateway) => id(gateway, 'gateway'));
  requireThat(new Set(scope).size === scope.length, 'invalid_shape', 'scope gateways must be unique');
  const plannedStartAt = value.plannedStartAt === null || value.plannedStartAt === undefined
    ? null : integer(value.plannedStartAt, 'plannedStartAt', 1, MAX_TIME);
  const plannedEndAt = value.plannedEndAt === null || value.plannedEndAt === undefined
    ? null : integer(value.plannedEndAt, 'plannedEndAt', 1, MAX_TIME);
  requireThat(plannedStartAt === null || plannedEndAt === null || plannedStartAt <= plannedEndAt,
    'invalid_time_range', 'plannedStartAt must not follow plannedEndAt');
  return { code, mode, scope: [...scope].sort(), plannedStartAt, plannedEndAt };
}

const WINDOW_CERTAINTY = {
  declared: 'none',
  started: 'partial',
  ended: 'partial',
  complete: 'certain',
};

export function publicWindow(row) {
  const hasStart = row.start_at !== null && row.start_at !== undefined;
  const hasEnd = row.end_at !== null && row.end_at !== undefined;
  const missing = [];
  if (!hasStart) missing.push('start');
  if (!hasEnd) missing.push('end');
  return {
    site: row.site,
    code: row.code,
    mode: row.mode,
    modePolicyRevision: row.mode_rev ?? null,
    scope: JSON.parse(row.scope_json),
    plannedStartAt: row.planned_start_at ?? null,
    plannedEndAt: row.planned_end_at ?? null,
    state: row.state,
    certainty: WINDOW_CERTAINTY[row.state] ?? 'none',
    evidenceComplete: hasStart && hasEnd,
    missingEvidence: missing,
    registeredBy: { kind: row.actor_kind, id: row.actor_id },
    createdAt: row.created_at,
    start: hasStart ? {
      at: row.start_at, receivedAt: row.start_received_at, reportId: row.start_report_id,
    } : null,
    end: hasEnd ? {
      at: row.end_at, receivedAt: row.end_received_at, reportId: row.end_report_id,
    } : null,
    updatedAt: row.updated_at,
  };
}

export function loadWindow(q, site, code) {
  const row = q.get('SELECT * FROM work_windows WHERE site = ? AND code = ?', site, code);
  if (!row) {
    throw missing('Work window');
  }
  return row;
}

function assertScopeAndMode(q, siteRow, input) {
  const modes = workModesRow(q, siteRow.id);
  const doc = publicWorkModes(modes);
  requireThat(Boolean(doc.modes[input.mode]), 'unknown_work_mode',
    `Mode ${input.mode} has no published threshold set`, 400);
  for (const gateway of input.scope) {
    const row = q.get('SELECT id FROM gateways WHERE site = ? AND id = ?', siteRow.id, gateway);
    requireThat(row, 'unknown_gateway', `Gateway ${gateway} does not belong to this site`, 400);
  }
  return doc.revision;
}

function insertWindow(q, site, input, now, actorKind, actorId, modeRev) {
  return q.get(`
    INSERT INTO work_windows(site, code, mode, mode_rev, scope_json, planned_start_at, planned_end_at,
      state, actor_kind, actor_id, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, 'declared', ?, ?, ?, ?) RETURNING *`,
  site, input.code, input.mode, modeRev, JSON.stringify(input.scope),
  input.plannedStartAt, input.plannedEndAt, actorKind, actorId, now, now);
}

export function registerWindowOperator(q, siteRow, input, now) {
  requireThat(!q.get('SELECT 1 FROM work_windows WHERE site = ? AND code = ?', siteRow.id, input.code),
    'work_window_exists', 'Work window code already exists at this site', 409);
  const modeRev = assertScopeAndMode(q, siteRow, input);
  const row = insertWindow(q, siteRow.id, input, now, 'operator', 'operator', modeRev);
  appendAudit(q, { at: now, site: siteRow.id, kind: 'work-window-registered',
    details: { code: row.code, mode: row.mode, scope: input.scope,
      plannedStartAt: input.plannedStartAt, plannedEndAt: input.plannedEndAt, actor: 'operator' } });
  return row;
}

export function listWindows(q, site) {
  lookupSite(q, site);
  return q.all('SELECT * FROM work_windows WHERE site = ? ORDER BY created_at, code', site)
    .map(publicWindow);
}

// ---------------------------------------------------------------------------
// Reconciliation: late evidence re-judges the currently valid readings only.
// Historical incidents are never rewritten; they receive explanations below.
// ---------------------------------------------------------------------------

function reconcileGateway(q, siteRow, gateway, now, reason) {
  closeGatewayIncidents(q, gateway, now, reason);
  const reading = q.get('SELECT * FROM latest WHERE gateway = ?', gateway);
  if (reading && fresh(reading.observed_at, siteRow.freshness_ms, now)) {
    const work = resolveWorkContext(q, siteRow, gateway, reading.observed_at);
    evaluateReading(q, withModeThresholds(siteRow, work), gateway, reading, now, work);
    return {
      gateway,
      evaluated: true,
      context: work ? {
        windowCode: work.windowCode, mode: work.mode, certainty: work.certainty,
        modePolicyRevision: work.modePolicyRevision,
      } : null,
      currentIncidents: q.all(
        'SELECT * FROM incidents WHERE gateway = ? AND closed_at IS NULL ORDER BY id', gateway)
        .map(publicIncident),
    };
  }
  return { gateway, evaluated: false, context: null, currentIncidents: [] };
}

export function reconcileWindowScope(q, siteRow, windowRow, now, reason) {
  const scope = JSON.parse(windowRow.scope_json);
  return scope.map((gateway) => {
    const registered = q.get('SELECT enabled FROM gateways WHERE site = ? AND id = ?',
      siteRow.id, gateway);
    if (!registered || !registered.enabled) {
      return { gateway, evaluated: false, context: null, currentIncidents: [] };
    }
    return reconcileGateway(q, siteRow, gateway, now, reason);
  });
}

export function reevaluateWorkModes(q, siteRow, now) {
  const gateways = q.all('SELECT id FROM gateways WHERE site = ? AND enabled = 1 ORDER BY id', siteRow.id);
  const affected = [];
  for (const { id } of gateways) {
    const reading = q.get('SELECT * FROM latest WHERE gateway = ?', id);
    if (!reading || !fresh(reading.observed_at, siteRow.freshness_ms, now)) {
      continue;
    }
    const work = resolveWorkContext(q, siteRow, id, reading.observed_at);
    if (!work) {
      continue;
    }
    affected.push(reconcileGateway(q, siteRow, id, now, 'work-modes-changed'));
  }
  return affected;
}

// ---------------------------------------------------------------------------
// Signed field reports (register / start / end)
// ---------------------------------------------------------------------------

function publicReport(row) {
  return {
    id: row.id,
    site: row.site,
    code: row.code,
    person: row.person,
    type: row.type,
    digest: row.digest,
    eventAt: row.event_at,
    receivedAt: row.received_at,
  };
}

function endpointAuditCursor(q, site, code, kind) {
  const eventKind = kind === 'start' ? 'work-start-confirmed' : 'work-end-confirmed';
  const row = q.get(`
    SELECT position, digest FROM audit
    WHERE site = ? AND kind = ? AND json_extract(details, '$.code') = ?
    ORDER BY position DESC LIMIT 1`, site, eventKind, code);
  return row ? { position: row.position, digest: row.digest } : null;
}

function applyEndpoint(q, windowRow, frame, now) {
  const { report } = frame;
  if (report.type === 'start') {
    const updated = q.get(`
      UPDATE work_windows SET start_at = ?, start_report_id = ?, start_received_at = ?,
        state = CASE WHEN state = 'ended' THEN 'complete' ELSE 'started' END, updated_at = ?
      WHERE site = ? AND code = ? RETURNING *`,
    report.eventAt, frame.reportId, now, now, windowRow.site, windowRow.code);
    appendAudit(q, { at: now, site: updated.site, kind: 'work-start-confirmed', details: {
      code: updated.code, mode: updated.mode, scope: JSON.parse(updated.scope_json),
      person: report.person, eventAt: report.eventAt, reportDigest: frame.digest,
      reportId: frame.reportId, certainty: updated.state === 'complete' ? 'certain' : 'provisional',
    } });
    return { row: updated, reason: 'work-start-confirmed', auditKind: 'work-start-confirmed' };
  }
  const updated = q.get(`
    UPDATE work_windows SET end_at = ?, end_report_id = ?, end_received_at = ?,
      state = CASE WHEN state = 'started' THEN 'complete' ELSE 'ended' END, updated_at = ?
    WHERE site = ? AND code = ? RETURNING *`,
  report.eventAt, frame.reportId, now, now, windowRow.site, windowRow.code);
  appendAudit(q, { at: now, site: updated.site, kind: 'work-end-confirmed', details: {
    code: updated.code, mode: updated.mode, scope: JSON.parse(updated.scope_json),
    person: report.person, eventAt: report.eventAt, reportDigest: frame.digest,
    reportId: frame.reportId, certainty: updated.state === 'complete' ? 'certain' : 'partial',
  } });
  return { row: updated, reason: 'work-end-confirmed', auditKind: 'work-end-confirmed' };
}

function openingObservedAt(q, incident) {
  const frame = q.get(`
    SELECT packet_json FROM frames WHERE gateway = ? AND epoch = ? AND sequence = ?`,
  incident.gateway, incident.open_epoch, incident.open_seq);
  if (!frame) {
    return incident.last_observed;
  }
  return JSON.parse(frame.packet_json).observedAt;
}

// Compare an incident's opening reading against the mode thresholds pinned to
// the window. Returns the supplementary explanation without touching history.
function explainIncident(q, windowRow, modeDoc, incident) {
  const observedAt = openingObservedAt(q, incident);
  const frame = q.get(`
    SELECT packet_json FROM frames WHERE gateway = ? AND epoch = ? AND sequence = ?`,
  incident.gateway, incident.open_epoch, incident.open_seq);
  const packet = frame ? JSON.parse(frame.packet_json) : null;
  const mode = modeDoc.modes[windowRow.mode];
  let comparison = null;
  let verdict = 'context-unavailable';
  if (packet && mode) {
    if (incident.kind === 'low-pressure') {
      const stillHazardous = packet.pressureKpa < mode.pressureMinKpa;
      comparison = {
        metric: 'pressureKpa', value: packet.pressureKpa, threshold: mode.pressureMinKpa,
        operator: '<', stillHazardous,
      };
      verdict = stillHazardous ? 'mode-still-hazardous' : 'mode-explained';
    } else {
      const stillHazardous = packet.flowLpm > mode.flowMaxLpm;
      comparison = {
        metric: 'flowLpm', value: packet.flowLpm, threshold: mode.flowMaxLpm,
        operator: '>', stillHazardous,
      };
      verdict = stillHazardous ? 'mode-still-hazardous' : 'mode-explained';
    }
  }
  return {
    incidentId: incident.id,
    gateway: incident.gateway,
    kind: incident.kind,
    openingObservedAt: observedAt,
    policyRevision: incident.policy_rev,
    acknowledged: incident.acknowledged_at !== null,
    acknowledgement: incident.acknowledgement ?? null,
    closedAt: incident.closed_at,
    closeReason: incident.close_reason,
    decisionContext: incident.work_window === windowRow.code ? 'work-context' : 'base-policy',
    modePolicyRevision: incident.mode_policy_rev ?? windowRow.mode_rev,
    comparison,
    verdict,
  };
}

export function windowDetail(q, site, code) {
  return q.read(() => {
    lookupSite(q, site);
    const row = loadWindow(q, site, code);
    const detail = publicWindow(row);
    const modeAuthority = row.mode_rev
      ? historicalWorkModes(q, site, row.mode_rev)
      : { doc: publicWorkModes(workModesRow(q, site)), cursor: null };
    const reports = q.all('SELECT * FROM work_reports WHERE site = ? AND code = ? ORDER BY id',
      site, code).map((report) => ({
        ...publicReport(report),
        evidence: JSON.parse(report.payload_json),
        signature: report.signature,
      }));
    const scope = JSON.parse(row.scope_json);
    const incidents = q.all(`
      SELECT * FROM incidents WHERE site = ? AND gateway IN (${scope.map(() => '?').join(',')})
      ORDER BY id`, site, ...scope);
    const explanations = incidents
      .map((incident) => explainIncident(q, row, modeAuthority.doc, incident))
      .filter((item) => {
        // Keep incidents whose opening reading is inside the evidenced interval
        // (or which were decided under this window's context).
        if (item.decisionContext === 'work-context') {
          return true;
        }
        const cov = coverageOf(row, item.openingObservedAt);
        return cov.covers;
      });
    const currentOpen = q.all(`
      SELECT * FROM incidents WHERE site = ? AND work_window = ? AND closed_at IS NULL ORDER BY id`,
      site, code).map(publicIncident);
    return {
      ...detail,
      modeAuthority: { revision: modeAuthority.doc.revision, modes: modeAuthority.doc.modes,
        cursor: modeAuthority.cursor },
      reports,
      endpointCursors: {
        start: endpointAuditCursor(q, site, code, 'start'),
        end: endpointAuditCursor(q, site, code, 'end'),
      },
      reconciliation: {
        currentOpen,
        explanations,
      },
    };
  });
}

// Find a later-confirmed window that explains an already-decided incident.
export function explainingWorkForIncident(q, incident) {
  const observedAt = openingObservedAt(q, incident);
  const windows = q.all('SELECT * FROM work_windows WHERE site = ? ORDER BY updated_at DESC, code',
    incident.site);
  for (const windowRow of windows) {
    const scope = JSON.parse(windowRow.scope_json);
    if (!scope.includes(incident.gateway)) {
      continue;
    }
    const coverage = coverageOf(windowRow, observedAt);
    if (!coverage.covers) {
      continue;
    }
    const modeAuthority = windowRow.mode_rev
      ? historicalWorkModes(q, incident.site, windowRow.mode_rev)
      : { doc: publicWorkModes(workModesRow(q, incident.site)), cursor: null };
    const explanation = explainIncident(q, windowRow, modeAuthority.doc, incident);
    return {
      window: publicWindow(windowRow),
      certainty: coverage.certainty,
      missingEvidence: coverage.missing,
      modeAuthority: { revision: modeAuthority.doc.revision, modes: modeAuthority.doc.modes,
        cursor: modeAuthority.cursor },
      explanation,
    };
  }
  return null;
}

function acceptOneReport(q, frame, now) {
  const { report, digest } = frame;
  const person = q.get('SELECT * FROM field_people WHERE site = ? AND person = ?',
    report.site, report.person);
  if (!person) {
    return { outcome: 'denied', code: 'field_identity_unknown',
      message: 'Field person is not enrolled for this site', identity: reportIdentity(report) };
  }
  if (!verifyWorkFrame(frame, person.public_key)) {
    return { outcome: 'denied', code: 'invalid_work_signature',
      message: 'Work report signature does not match the enrolled field key',
      identity: reportIdentity(report) };
  }

  const identical = q.get('SELECT * FROM work_reports WHERE digest = ?', digest);
  if (identical) {
    const windowRow = q.get('SELECT * FROM work_windows WHERE site = ? AND code = ?',
      identical.site, identical.code);
    return { outcome: 'duplicate', report: publicReport(identical),
      window: windowRow ? publicWindow(windowRow) : null };
  }

  const slot = q.get('SELECT * FROM work_reports WHERE site = ? AND code = ? AND type = ?',
    report.site, report.code, report.type);
  if (slot) {
    appendAudit(q, { at: now, site: report.site, kind: 'work-evidence-conflict', details: {
      code: report.code, type: report.type, person: report.person,
      retainedDigest: slot.digest, rejectedDigest: digest,
    } });
    return { outcome: 'evidence-conflict', identity: reportIdentity(report),
      retainedDigest: slot.digest, rejectedDigest: digest };
  }

  const siteRow = lookupSite(q, report.site);

  if (report.type === 'register') {
    let windowRow = q.get('SELECT * FROM work_windows WHERE site = ? AND code = ?',
      report.site, report.code);
    if (windowRow) {
      const sameDefinition = windowRow.mode === report.mode &&
        JSON.parse(windowRow.scope_json).join(',') === report.scope.join(',') &&
        (windowRow.planned_start_at ?? null) === (report.plannedStartAt ?? null) &&
        (windowRow.planned_end_at ?? null) === (report.plannedEndAt ?? null);
      requireThat(sameDefinition, 'work_window_exists',
        'Window code already registered with different definition', 409);
    } else {
      const modeRev = assertScopeAndMode(q, siteRow, {
        code: report.code, mode: report.mode, scope: report.scope,
        plannedStartAt: report.plannedStartAt, plannedEndAt: report.plannedEndAt,
      });
      windowRow = insertWindow(q, report.site, {
        code: report.code, mode: report.mode, scope: report.scope,
        plannedStartAt: report.plannedStartAt, plannedEndAt: report.plannedEndAt,
      }, now, 'field', report.person, modeRev);
      appendAudit(q, { at: now, site: report.site, kind: 'work-window-declared', details: {
        code: report.code, mode: report.mode, scope: report.scope, person: report.person,
        fingerprint: sha256(Buffer.from(person.public_key, 'base64')),
        plannedStartAt: report.plannedStartAt, plannedEndAt: report.plannedEndAt,
        reportDigest: digest,
      } });
    }
    const inserted = q.get(`
      INSERT INTO work_reports(site, code, person, type, digest, payload_json, signature, event_at, received_at)
      VALUES (?, ?, ?, 'register', ?, ?, ?, ?, ?) RETURNING *`,
    report.site, report.code, report.person, digest, JSON.stringify(report),
    frame.signature, report.eventAt, now);
    frame.reportId = inserted.id;
    return { outcome: 'accepted', report: publicReport(inserted),
      window: publicWindow(windowRow) };
  }

  const windowRow = q.get('SELECT * FROM work_windows WHERE site = ? AND code = ?',
    report.site, report.code);
  if (!windowRow) {
    return { outcome: 'denied', code: 'unknown_work_window',
      message: 'No registered work window for this code', identity: reportIdentity(report) };
  }

  const inserted = q.get(`
    INSERT INTO work_reports(site, code, person, type, digest, payload_json, signature, event_at, received_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING *`,
  report.site, report.code, report.person, report.type, digest, JSON.stringify(report),
  frame.signature, report.eventAt, now);
  frame.reportId = inserted.id;

  const applied = applyEndpoint(q, windowRow, frame, now);
  const reconciliation = reconcileWindowScope(q, siteRow, applied.row, now, applied.reason);
  return {
    outcome: 'accepted',
    report: publicReport(inserted),
    window: publicWindow(applied.row),
    reconciliation,
  };
}

function reportIdentity(report) {
  return { site: report.site, person: report.person, code: report.code, type: report.type,
    eventAt: report.eventAt };
}

export function acceptWorkReports(q, frames, now) {
  return q.write(() => ({ results: frames.map((frame) => acceptOneReport(q, frame, now)) }));
}
