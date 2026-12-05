import assert from 'node:assert/strict';
import test from 'node:test';
import { enroll, GATEWAY, POLICY, setup, signer, SITE, submit, TIME } from './support.js';

test('a held frame ages in the gap and cannot apply retroactively on release', (t) => {
  const { yard, credentials, service } = setup(t);
  const late = credentials.frame(3, { pressureKpa: 10 });
  submit(service, late);
  yard.setTime(TIME + 4500);
  assert.equal(service.progress(GATEWAY).oldestHeldAgeMs, 3500);
  const batch = submit(service, credentials.frame(1), credentials.frame(2, { observedAt: TIME + 2000 }));
  assert.equal(batch[0].receipt.reason, 'stale-observation');
  assert.equal(batch[1].receipt.state, 'applied');
  assert.equal(service.receipt(GATEWAY, 1, 3).reason, 'stale-observation');
  const summary = service.status(SITE);
  assert.equal(summary.gateways[0].contiguous, 3);
  assert.equal(summary.gateways[0].latest.sequence, 2);
  assert.equal(summary.status, 'normal');
  assert.deepEqual(summary.gateways[0].openIncidents, []);
});

test('fresh sequence with equal or decreasing observation time cannot clear a hazard', (t) => {
  const { credentials, service } = setup(t);
  submit(service, credentials.frame(1, { observedAt: TIME + 25, pressureKpa: 50 }));
  const results = submit(service, credentials.frame(2, { observedAt: TIME + 25 }),
    credentials.frame(3, { observedAt: TIME + 24 }));
  assert.deepEqual(results.map((row) => row.receipt.reason),
    ['non-increasing-observation', 'non-increasing-observation']);

  const before = service.status(SITE);
  assert.equal(before.gateways[0].contiguous, 3);
  assert.equal(before.gateways[0].latest.sequence, 1);
  assert.equal(before.status, 'alert');
  submit(service, credentials.frame(4, { observedAt: TIME + 26 }));
  const after = service.status(SITE);
  assert.equal(after.status, 'normal');
  assert.equal(after.gateways[0].latest.sequence, 4);
  assert.equal(service.incidents(SITE, { after: 0, limit: 10 }).entries[0].closeReason, 'normal-reading');
});

test('coverage reports alerts separately from completeness and expiry is read-only', (t) => {
  const { yard, credentials, service } = setup(t);
  const second = signer({ gateway: 'pump-2' });
  enroll(service, second, { gateway: 'pump-2' });
  submit(service, credentials.frame(1, { pressureKpa: 20 }));
  const partial = service.status(SITE);
  assert.deepEqual(partial.counts, { normal: 0, alert: 1, awaiting: 1, stale: 0, disabled: 0 });
  assert.equal(partial.status, 'alert');
  assert.equal(partial.complete, false);
  submit(service, second.frame(1));
  assert.equal(service.status(SITE).complete, true);
  const priorHead = service.audit({ after: 0, limit: 200 }).next;

  yard.setTime(TIME + 3001);
  assert.equal(service.status(SITE).complete, true);
  yard.setTime(TIME + 3002);
  const expired = service.status(SITE);
  assert.equal(expired.complete, false);
  assert.equal(expired.status, 'unknown');
  assert.equal(expired.counts.stale, 2);
  assert.equal(expired.gateways[0].openIncidents.length, 1);
  assert.deepEqual(service.audit({ after: 0, limit: 200 }).next, priorHead);
});

test('policy changes close old decisions and reevaluate only currently fresh readings', (t) => {
  const { yard, credentials, service } = setup(t);
  const second = signer({ gateway: 'pump-2' });
  enroll(service, second, { gateway: 'pump-2' });
  submit(service, credentials.frame(1, { pressureKpa: 10 }));
  yard.setTime(TIME + 3500);
  submit(service, second.frame(1, { observedAt: TIME + 3000, pressureKpa: 80 }));

  const result = service.changePolicy(SITE, {
    expectedRevision: 1,
    policy: { ...POLICY, pressureMinKpa: 85 },
  });
  assert.equal(result.policy.revision, 2);
  assert.throws(() => service.changePolicy(SITE, { expectedRevision: 1, policy: POLICY }),
    { code: 'policy_conflict' });
  const incidents = service.incidents(SITE, { after: 0, limit: 10 }).entries;
  assert.deepEqual(incidents.map((row) => [row.gateway, row.policyRevision, row.closeReason]), [
    [GATEWAY, 1, 'policy-changed'],
    ['pump-2', 1, 'policy-changed'],
    ['pump-2', 2, null],
  ]);
  const summary = service.status(SITE);
  assert.equal(summary.complete, false);
  assert.equal(summary.status, 'alert');
  assert.equal(summary.gateways[0].status, 'stale');
});

test('acknowledgement is scoped, does not clear a hazard, and can be retried after closure', (t) => {
  const { credentials, service } = setup(t);
  service.createSite('south-field', POLICY);
  submit(service, credentials.frame(1, { flowLpm: 600, pressureKpa: 50 }));
  const [pressure, flow] = service.status(SITE).gateways[0].openIncidents;
  assert.equal(pressure.kind, 'low-pressure');
  assert.equal(flow.kind, 'high-flow');
  assert.throws(() => service.acknowledge('south-field', flow.id, { disposition: 'checking' }),
    { code: 'not_found' });
  const ack = service.acknowledge(SITE, flow.id, { disposition: 'field-visit' });
  assert.equal(ack.acknowledgement.disposition, 'field-visit');
  assert.equal(service.status(SITE).status, 'alert');
  assert.throws(() => service.acknowledge(SITE, flow.id, { disposition: 'checking' }),
    { code: 'incident_acknowledged' });
  submit(service, credentials.frame(2, { pressureKpa: 40 }));
  const retry = service.acknowledge(SITE, flow.id, { disposition: 'field-visit' });
  assert.equal(retry.closeReason, 'normal-reading');
  assert.deepEqual(retry.acknowledgement, ack.acknowledgement);
  assert.equal(service.status(SITE).gateways[0].openIncidents[0].id, pressure.id);
  const events = service.audit({ after: 0, limit: 200 }).entries;
  assert.equal(events.filter((row) => row.kind === 'incident-acknowledged').length, 1);
});
