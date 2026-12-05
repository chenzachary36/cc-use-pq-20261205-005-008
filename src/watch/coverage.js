import { fresh, lookupSite, publicPolicy } from './policy.js';
import { publicIncident } from './incidents.js';
import { resolveWorkContext } from './context.js';
import { publicWorkModes, workModesRow, publicWindow } from './work.js';

function contextView(context) {
  if (!context) {
    return null;
  }
  return {
    windowCode: context.windowCode,
    mode: context.mode,
    modePolicyRevision: context.modePolicyRevision,
    certainty: context.certainty,
    state: context.state,
    startAt: context.startAt,
    endAt: context.endAt,
    missingEvidence: context.missing,
    ambiguous: context.ambiguous,
    modeThresholds: context.modeThresholds,
  };
}

function coverageRow(row, policy, now, open, workContext) {
  const latest = row.observed_at === null ? null : {
    epoch: row.reading_epoch,
    sequence: row.sequence,
    observedAt: row.observed_at,
    pressureKpa: row.pressure,
    flowLpm: row.flow,
  };
  let status = 'disabled';
  if (row.enabled) {
    if (!latest) {
      status = 'awaiting';
    } else if (!fresh(latest.observedAt, policy.freshness_ms, now)) {
      status = 'stale';
    } else {
      status = open.length ? 'alert' : 'normal';
    }
  }
  return {
    gateway: row.id,
    epoch: row.epoch,
    contiguous: row.contiguous,
    pending: row.pending,
    status,
    latest,
    workContext: contextView(workContext),
    openIncidents: open.map(publicIncident),
  };
}

export function siteStatus(q, site, now) {
  return q.read(() => {
    const policy = lookupSite(q, site);
    const rows = q.all(`
      SELECT g.id, g.enabled, g.epoch, e.contiguous,
             r.epoch AS reading_epoch, r.sequence, r.observed_at, r.pressure, r.flow,
             (SELECT count(*) FROM frames f WHERE f.gateway = g.id AND f.epoch = g.epoch
                AND f.state = 'held') AS pending
      FROM gateways g JOIN epochs e ON e.gateway = g.id AND e.number = g.epoch
      LEFT JOIN latest r ON r.gateway = g.id
      WHERE g.site = ? ORDER BY g.id`, site);
    const groups = new Map(rows.map(({ id }) => [id, []]));
    for (const incident of q.all(`
      SELECT * FROM incidents WHERE site = ? AND closed_at IS NULL ORDER BY id`, site)) {
      groups.get(incident.gateway).push(incident);
    }
    const gateways = rows.map((row) => {
      const workContext = row.observed_at === null
        ? null
        : resolveWorkContext(q, policy, row.id, row.observed_at);
      return coverageRow(row, policy, now, groups.get(row.id), workContext);
    });
    const counts = { normal: 0, alert: 0, awaiting: 0, stale: 0, disabled: 0 };
    for (const gateway of gateways) {
      counts[gateway.status]++;
    }
    const complete = gateways.length > counts.disabled && counts.awaiting + counts.stale === 0;
    const status = counts.alert ? 'alert' : complete ? 'normal' : 'unknown';
    const workWindows = q.all(
      'SELECT * FROM work_windows WHERE site = ? ORDER BY created_at, code', site)
      .map(publicWindow);
    return {
      site,
      evaluatedAt: now,
      policy: publicPolicy(policy),
      workModes: publicWorkModes(workModesRow(q, site)),
      workWindows,
      status,
      complete,
      counts,
      gateways,
    };
  });
}

export function incidentPage(q, site, { after, limit }) {
  return q.read(() => {
    lookupSite(q, site);
    const rows = q.all('SELECT * FROM incidents WHERE site = ? AND id > ? ORDER BY id LIMIT ?',
      site, after, limit + 1);
    const entries = rows.slice(0, limit).map(publicIncident);
    return {
      site,
      entries,
      next: entries.at(-1)?.id ?? after,
      hasMore: rows.length > limit,
    };
  });
}
