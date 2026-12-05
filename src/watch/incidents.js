import { appendAudit } from '../ledger/chain.js';
import { fresh, hazards } from './policy.js';
import { resolveWorkContext, withModeThresholds } from './context.js';

function auditIncident(q, row, kind, now, reason = undefined) {
  const details = {
    incident: row.id,
    gateway: row.gateway,
    hazard: row.kind,
    policyRevision: row.policy_rev,
  };
  if (row.work_window) {
    details.workWindow = row.work_window;
    details.workMode = row.work_mode;
    details.modePolicyRevision = row.mode_policy_rev;
    details.workCertainty = row.work_certainty;
  }
  if (reason !== undefined) {
    details.reason = reason;
  }
  appendAudit(q, { at: now, kind, site: row.site, details });
}

function close(q, row, now, reason) {
  q.run('UPDATE incidents SET closed_at = ?, close_reason = ? WHERE id = ?', now, reason, row.id);
  auditIncident(q, row, 'incident-closed', now, reason);
}

export function closeGatewayIncidents(q, gateway, now, reason) {
  const rows = q.all('SELECT * FROM incidents WHERE gateway = ? AND closed_at IS NULL ORDER BY id', gateway);
  for (const row of rows) {
    close(q, row, now, reason);
  }
}

function open(q, policy, gateway, kind, reading, now, work = null) {
  const row = q.get(`
    INSERT INTO incidents(site, gateway, kind, policy_rev, open_at, open_epoch, open_seq, last_observed,
      work_window, work_mode, mode_policy_rev, work_certainty)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING *`,
  policy.id, gateway, kind, policy.policy_rev, now, reading.epoch, reading.sequence, reading.observed_at,
  work?.windowCode ?? null, work?.mode ?? null, work?.modePolicyRevision ?? null, work?.certainty ?? null);
  auditIncident(q, row, 'incident-opened', now);
}

export function evaluateReading(q, policy, gateway, reading, now, work = null) {
  const openRows = q.all('SELECT * FROM incidents WHERE gateway = ? AND closed_at IS NULL', gateway);
  const current = new Map(openRows.map((row) => [row.kind, row]));
  for (const { kind, active } of hazards(policy, reading)) {
    const row = current.get(kind);
    if (row && !active) {
      close(q, row, now, 'normal-reading');
    } else if (!row && active) {
      open(q, policy, gateway, kind, reading, now, work);
    } else if (row) {
      q.run('UPDATE incidents SET last_observed = ? WHERE id = ?', reading.observed_at, row.id);
    }
  }
}

export function applyReading(q, site, data, now) {
  if (!fresh(data.observedAt, site.freshness_ms, now)) {
    return 'stale-observation';
  }
  const current = q.get('SELECT observed_at FROM latest WHERE gateway = ?', data.gateway);
  if (current && current.observed_at >= data.observedAt) {
    return 'non-increasing-observation';
  }
  const reading = q.get(`
    INSERT INTO latest(gateway, epoch, sequence, observed_at, pressure, flow)
    VALUES (?, ?, ?, ?, ?, ?)
    ON CONFLICT(gateway) DO UPDATE SET epoch = excluded.epoch, sequence = excluded.sequence,
    observed_at = excluded.observed_at, pressure = excluded.pressure, flow = excluded.flow
    RETURNING *`, data.gateway, data.epoch, data.sequence, data.observedAt, data.pressureKpa, data.flowLpm);
  const work = resolveWorkContext(q, site, data.gateway, data.observedAt);
  const policy = withModeThresholds(site, work);
  evaluateReading(q, policy, data.gateway, reading, now, work);
  return null;
}

export function resetCoverage(q, gateway, now, reason) {
  q.run('DELETE FROM latest WHERE gateway = ?', gateway);
  closeGatewayIncidents(q, gateway, now, reason);
}

export function reevaluateSite(q, policy, now) {
  const gateways = q.all(`
    SELECT id FROM gateways WHERE site = ? AND enabled = 1 ORDER BY id`, policy.id);
  for (const { id } of gateways) {
    closeGatewayIncidents(q, id, now, 'policy-changed');
    const reading = q.get('SELECT * FROM latest WHERE gateway = ?', id);
    if (reading && fresh(reading.observed_at, policy.freshness_ms, now)) {
      const work = resolveWorkContext(q, policy, id, reading.observed_at);
      evaluateReading(q, withModeThresholds(policy, work), id, reading, now, work);
    }
  }
}

export function publicIncident(row) {
  return {
    id: row.id,
    gateway: row.gateway,
    kind: row.kind,
    policyRevision: row.policy_rev,
    openedAt: row.open_at,
    openedBy: { epoch: row.open_epoch, sequence: row.open_seq },
    lastObservedAt: row.last_observed,
    closedAt: row.closed_at,
    closeReason: row.close_reason,
    acknowledgement: row.acknowledged_at === null ? null : {
      at: row.acknowledged_at, disposition: row.acknowledgement,
    },
    workWindow: row.work_window ?? null,
    workMode: row.work_mode ?? null,
    modePolicyRevision: row.mode_policy_rev ?? null,
    workCertainty: row.work_certainty ?? null,
  };
}
