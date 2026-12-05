import { missing, requireThat } from '../errors.js';
import { exact, integer, MAX_ORDINAL } from '../wire/shape.js';

export function sitePolicy(value) {
  exact(value, ['pressureMinKpa', 'flowMaxLpm', 'freshnessMs'], 'policy');
  return {
    pressureMinKpa: integer(value.pressureMinKpa, 'pressureMinKpa', 0, 2500),
    flowMaxLpm: integer(value.flowMaxLpm, 'flowMaxLpm', 0, 20000),
    freshnessMs: integer(value.freshnessMs, 'freshnessMs', 1000, 86_400_000),
  };
}

export function changeRequest(value) {
  exact(value, ['expectedRevision', 'policy'], 'policy update');
  return {
    expectedRevision: integer(value.expectedRevision, 'expectedRevision', 1, MAX_ORDINAL),
    policy: sitePolicy(value.policy),
  };
}

export function lookupSite(q, site) {
  const row = q.get('SELECT * FROM sites WHERE id = ?', site);
  if (!row) {
    throw missing('Site');
  }
  return row;
}

export function publicPolicy(row) {
  return {
    revision: row.policy_rev,
    pressureMinKpa: row.pressure_min,
    flowMaxLpm: row.flow_max,
    freshnessMs: row.freshness_ms,
  };
}

export function insertSite(q, site, policy) {
  const result = q.run(`
    INSERT INTO sites(id, pressure_min, flow_max, freshness_ms) VALUES (?, ?, ?, ?)
    ON CONFLICT(id) DO NOTHING`, site, policy.pressureMinKpa, policy.flowMaxLpm, policy.freshnessMs);
  requireThat(result.changes === 1, 'site_exists', 'Site already exists', 409);
  return lookupSite(q, site);
}

export function replacePolicy(q, before, request) {
  requireThat(before.policy_rev === request.expectedRevision, 'policy_conflict',
    'Policy revision changed', 409);
  requireThat(before.policy_rev < MAX_ORDINAL, 'policy_exhausted', 'Policy revision limit reached', 409);
  const { policy } = request;
  q.run(`
    UPDATE sites SET policy_rev = policy_rev + 1, pressure_min = ?, flow_max = ?, freshness_ms = ?
    WHERE id = ?`, policy.pressureMinKpa, policy.flowMaxLpm, policy.freshnessMs, before.id);
  return lookupSite(q, before.id);
}

export function fresh(observedAt, freshnessMs, now) {
  return now - observedAt <= freshnessMs;
}

export function hazards(policy, reading) {
  return [
    { kind: 'low-pressure', active: reading.pressure < policy.pressure_min },
    { kind: 'high-flow', active: reading.flow > policy.flow_max },
  ];
}
