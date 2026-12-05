import assert from 'node:assert/strict';
import test from 'node:test';
import { enroll, GATEWAY, POLICY, setup, signer, SITE, submit, TIME, yard } from './support.js';

test('gap filling and idempotent retransmission settle the same signed frames', (t) => {
  const { credentials, service } = setup(t);
  const late = credentials.frame(3, { pressureKpa: 70 });
  const firstResult = submit(service, late)[0];
  assert.equal(firstResult.outcome, 'accepted');
  assert.equal(firstResult.receipt.state, 'held');
  assert.deepEqual(service.progress(GATEWAY).gaps, [{ from: 1, through: 2 }]);
  assert.equal(service.status(SITE).gateways[0].latest, null);

  const middle = submit(service, credentials.frame(1), late)[1];
  assert.equal(middle.outcome, 'duplicate');
  assert.equal(middle.receipt.state, 'held');
  assert.equal(middle.receipt.receivedAt, firstResult.receipt.receivedAt);

  const settled = submit(service, late, credentials.frame(2), late);
  assert.deepEqual(settled.map((row) => row.outcome), ['duplicate', 'accepted', 'duplicate']);
  assert.deepEqual(settled.map((row) => row.receipt.state), ['applied', 'applied', 'applied']);
  assert.equal(settled[2].receipt.digest, firstResult.receipt.digest);
  assert.deepEqual(service.progress(GATEWAY).gaps, []);
  const summary = service.status(SITE);
  assert.equal(summary.gateways[0].contiguous, 3);
  assert.equal(summary.gateways[0].latest.sequence, 3);
  assert.equal(summary.gateways[0].openIncidents[0].openedBy.sequence, 3);
  assert.equal(summary.status, 'alert');
});

test('a valid signature for a wrong site or a different gateway has no authority', (t) => {
  const { credentials, service } = setup(t);
  const other = signer({ site: 'south-field', gateway: 'pump-2' });
  service.createSite('south-field', POLICY);
  enroll(service, other, { site: 'south-field', gateway: 'pump-2' });
  const transmitted = [
    credentials.frame(1, { site: 'south-field' }),
    credentials.frame(1, { gateway: 'pump-2', site: 'south-field' }),
    other.frame(1),
    signer().frame(1),
  ];
  const audit = service.audit({ after: 0, limit: 200 });
  assert.deepEqual(submit(service, ...transmitted).map((row) => row.outcome),
    ['denied', 'denied', 'accepted', 'denied']);
  assert.equal(service.progress(GATEWAY).contiguous, 0);
  assert.equal(service.status('south-field').status, 'normal');
  const continuation = service.audit({ after: audit.next.position, limit: 200 });
  assert.deepEqual(continuation.entries.map((entry) => entry.kind), ['frame-retained', 'frame-settled']);
  assert.ok(continuation.entries.every((entry) => entry.site === 'south-field'));
});

test('sequence conflicts preserve the original digest and leave an operator audit event', (t) => {
  const { credentials, service } = setup(t);
  const first = submit(service, credentials.frame(1, { pressureKpa: 70 }))[0].receipt;
  const conflict = submit(service, credentials.frame(1, { pressureKpa: 300 }))[0];
  assert.equal(conflict.outcome, 'sequence-conflict');
  assert.equal(Object.hasOwn(conflict, 'receipt'), false);
  assert.equal(service.receipt(GATEWAY, 1, 1).digest, first.digest);
  assert.equal(service.status(SITE).gateways[0].latest.pressureKpa, 70);

  const entries = service.audit({ after: 0, limit: 200 }).entries;
  const recorded = entries.at(-1);
  assert.equal(recorded.kind, 'sequence-conflict');
  assert.equal(recorded.details.retainedDigest, first.digest);
  assert.notEqual(recorded.details.rejectedDigest, first.digest);
});

test('window is based on the settled frontier and future rejection does not reserve a position', (t) => {
  const { credentials, service } = setup(t);
  assert.equal(submit(service, credentials.frame(65))[0].outcome, 'outside-window');
  assert.equal(submit(service, credentials.frame(1, { observedAt: TIME + 31_001 }))[0].outcome,
    'future-observation');
  assert.throws(() => service.receipt(GATEWAY, 1, 1), { code: 'not_found' });

  assert.equal(submit(service, credentials.frame(64))[0].receipt.state, 'held');
  assert.equal(submit(service, credentials.frame(1))[0].receipt.state, 'applied');
  assert.equal(submit(service, credentials.frame(65))[0].receipt.state, 'held');
  const status = service.progress(GATEWAY);
  assert.equal(status.contiguous, 1);
  assert.equal(status.windowEnd, 65);
  assert.equal(status.observedThrough, 65);
  assert.deepEqual(status.gaps, [{ from: 2, through: 63 }]);
  assert.deepEqual(status.held.map((row) => row.sequence), [64, 65]);
});

test('ill-formed frames reject the entire request before any audit or data write', (t) => {
  const { credentials, service } = setup(t);
  const good = credentials.frame(1);
  const invalid = credentials.frame(2);
  invalid.packet.observedAt = -0;
  assert.throws(() => submit(service, good, invalid), { code: 'invalid_integer' });
  assert.equal(service.progress(GATEWAY).contiguous, 0);
  assert.throws(() => submit(service, ...Array(33).fill(good)), { code: 'invalid_list' });

  const badSignature = { ...good, signature: good.signature.slice(0, -1) + '_' };
  assert.throws(() => submit(service, badSignature), { code: 'invalid_encoding' });
  assert.equal(service.audit({ after: 0, limit: 200 }).entries.length, 2);
});

test('retired epochs allow exact retries but cannot add frames across a restart', (t) => {
  const { yard, credentials, service } = setup(t);
  const held = credentials.frame(3, { pressureKpa: 20 });
  submit(service, credentials.frame(1, { pressureKpa: 30 }), held);
  const next = signer({ epoch: 2 });
  const updated = service.rotate(GATEWAY, { expectedEpoch: 1, publicKey: next.publicKey });
  assert.deepEqual(updated, { site: SITE, gateway: GATEWAY, epoch: 2, enabled: true });
  assert.throws(() => service.rotate(GATEWAY, { expectedEpoch: 1, publicKey: signer().publicKey }),
    { code: 'epoch_conflict' });

  const recovered = yard.openAgain();
  assert.equal(recovered.status(SITE).gateways[0].status, 'awaiting');
  assert.equal(recovered.receipt(GATEWAY, 1, 3).reason, 'key-rotated');
  const replies = submit(recovered, credentials.frame(2), held, next.frame(1));
  assert.deepEqual(replies.map((row) => row.outcome), ['epoch-retired', 'duplicate', 'accepted']);
  assert.equal(replies[1].receipt.state, 'discarded');
  assert.equal(recovered.key(GATEWAY, 1).status, 'retired');
  const [incident] = recovered.incidents(SITE, { after: 0, limit: 8 }).entries;
  assert.equal(incident.closeReason, 'key-rotated');
  assert.equal(recovered.status(SITE).gateways[0].latest.epoch, 2);
});

test('revocation is idempotent and requires a fresh key before the gateway can report', (t) => {
  const { credentials, service } = setup(t);
  const previous = credentials.frame(1, { flowLpm: 700 });
  const waiting = credentials.frame(3);
  submit(service, previous, waiting);
  const revoked = service.revoke(GATEWAY, { expectedEpoch: 1 });
  assert.equal(revoked.enabled, false);
  const head = service.audit({ after: 0, limit: 200 }).next;
  assert.deepEqual(service.revoke(GATEWAY, { expectedEpoch: 1 }), revoked);
  assert.deepEqual(service.audit({ after: 0, limit: 200 }).next, head);

  assert.equal(service.receipt(GATEWAY, 1, 3).reason, 'key-revoked');
  assert.equal(service.progress(GATEWAY).windowEnd, null);
  assert.equal(service.status(SITE).status, 'unknown');
  assert.equal(submit(service, previous)[0].outcome, 'denied');
  assert.throws(() => service.rotate(GATEWAY, { expectedEpoch: 1, publicKey: credentials.publicKey }),
    { code: 'key_in_use' });
  const next = signer({ epoch: 2 });
  service.rotate(GATEWAY, { expectedEpoch: 1, publicKey: next.publicKey });
  assert.equal(submit(service, previous, next.frame(1))[0].outcome, 'denied');
  assert.equal(service.status(SITE).status, 'normal');
  assert.equal(service.key(GATEWAY, 1).status, 'revoked');
});

test('enrollment rejects reuse of another gateway key and unsupported public key bytes', (t) => {
  const { service } = yard(t);
  const key = signer();
  service.createSite(SITE, POLICY);
  enroll(service, key);
  assert.throws(() => enroll(service, key, { gateway: 'pump-2' }), { code: 'key_in_use' });
  assert.throws(() => service.enroll({
    site: SITE, gateway: 'pump-2', publicKey: Buffer.alloc(44).toString('base64'),
  }), { code: 'invalid_public_key' });
  assert.throws(() => enroll(service, signer(), { gateway: GATEWAY }), { code: 'gateway_exists' });
  assert.throws(() => enroll(service, signer(), { site: 'unknown-site' }), { code: 'not_found' });
  assert.deepEqual(service.status(SITE).gateways.map((gateway) => gateway.gateway), [GATEWAY]);
});
