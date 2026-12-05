import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { MAX_BODY_BYTES } from '../src/http/body.js';
import { GENESIS, verifyPage } from '../src/ledger/chain.js';
import { verifyReceipt } from '../src/wire/evidence.js';
import { GATEWAY, http, POLICY, setup, signer, SITE, submit, yard } from './support.js';

const ZERO = { position: 0, digest: GENESIS };

test('operator routes protect receipts and incident mutation while signed intake stays usable', async (t) => {
  const { credentials, service } = setup(t);
  const { request } = await http(t, service);
  const unauthorized = await request(`/v1/sites/${SITE}/status`, { authenticate: false });
  assert.equal(unauthorized.status, 401);
  assert.equal(unauthorized.headers.get('www-authenticate'), 'Bearer');

  const upload = await request('/v1/telemetry', {
    method: 'POST',
    authenticate: false,
    body: { frames: [credentials.frame(1, { pressureKpa: 60 })] },
  });
  assert.equal(upload.status, 200);
  assert.equal(upload.body.results[0].receipt.state, 'applied');
  const receiptPath = `/v1/receipts/${GATEWAY}/1/1`;
  const denied = await request(receiptPath, { headers: { Authorization: 'Bearer wrong' } });
  assert.equal(denied.status, 401);
  const receipt = await request(receiptPath);
  assert.equal(receipt.status, 200);
  assert.equal(receipt.headers.get('cache-control'), 'no-store');
  assert.equal(receipt.body.packet.pressureKpa, 60);

  const status = await request(`/v1/sites/${SITE}/status`);
  const [incident] = status.body.gateways[0].openIncidents;
  const path = `/v1/sites/${SITE}/incidents/${incident.id}/acknowledge`;
  const body = { disposition: 'checking' };
  assert.equal((await request(path, { method: 'POST', body, authenticate: false })).status, 401);
  const response = await request(path, { method: 'POST', body });
  assert.equal(response.status, 200);
  assert.equal(response.body.acknowledgement.disposition, 'checking');
  assert.equal((await request(`/v1/sites/${SITE}/status`)).body.status, 'alert');
});

test('HTTP rejects excess bytes, non-UTF-8 and malformed queries without intake side effects', async (t) => {
  const { credentials, service } = setup(t);
  const { request } = await http(t, service);
  const oversized = await request('/v1/telemetry', { method: 'POST', raw: ' '.repeat(MAX_BODY_BYTES + 1) });
  assert.equal(oversized.status, 413);
  assert.equal(oversized.body.error.code, 'body_too_large');
  const badBytes = await request('/v1/telemetry', { method: 'POST', raw: Buffer.from([0xc0, 0xaf]) });
  assert.equal(badBytes.status, 400);
  assert.equal(badBytes.body.error.code, 'invalid_json');
  const wrongType = await request('/v1/telemetry', {
    method: 'POST', body: { frames: [credentials.frame(1)] },
    headers: { 'Content-Type': 'text/plain' },
  });
  assert.equal(wrongType.status, 415);
  for (const target of ['/v1/audit?limit=2&limit=3', '/v1/audit?after=01', '/v1/audit?limit=201',
    '/v1/audit?start=4', '/v1/audit?after=1&through=0']) {
    const response = await request(target);
    assert.equal(response.status, 400, target);
  }
  const missingCursor = await request('/v1/audit?after=300');
  assert.equal(missingCursor.status, 409);
  assert.equal(missingCursor.body.error.code, 'unknown_cursor');
  assert.equal(service.progress(GATEWAY).contiguous, 0);
  assert.equal(service.audit({ after: 0, limit: 8 }).entries.length, 2);
});

test('pinned audit pagination ignores concurrent appends and detects rewrites and omission', (t) => {
  const { credentials, service } = setup(t);
  submit(service, credentials.frame(1, { pressureKpa: 80 }));
  const page = service.audit({ after: 0, limit: 3 });
  const initial = verifyPage(page, ZERO);
  assert.equal(initial.complete, false);
  assert.equal(initial.next.position, 3);
  submit(service, credentials.frame(2));
  const continuation = service.audit({
    after: initial.next.position, through: initial.target.position, limit: 200,
  });
  const final = verifyPage(continuation, initial.next, initial.target);
  assert.equal(final.complete, true);
  assert.deepEqual(final.next, initial.target);
  assert.ok(service.audit({ after: final.next.position, limit: 8 }).entries.length > 0);

  const altered = structuredClone(continuation);
  altered.entries[0].details.gateway = 'other-pump';
  assert.throws(() => verifyPage(altered, initial.next, initial.target), { code: 'audit_digest_mismatch' });
  const omitted = structuredClone(continuation);
  omitted.entries.shift();
  assert.throws(() => verifyPage(omitted, initial.next, initial.target), { code: 'audit_discontinuity' });
  assert.throws(() => verifyPage(continuation, ZERO, initial.target), { code: 'audit_anchor_mismatch' });
  const unpinned = service.audit({ after: initial.next.position, limit: 200 });
  assert.throws(() => verifyPage(unpinned, initial.next, initial.target), { code: 'audit_target_mismatch' });
});

test('offline receipt verification proves signature and site binding with a pinned historical key', async (t) => {
  const { credentials, service } = setup(t);
  const { request } = await http(t, service);
  const data = credentials.frame(1);
  submit(service, data);
  const rotated = await request(`/v1/gateways/${GATEWAY}/rotate`, {
    method: 'POST', body: { expectedEpoch: 1, publicKey: signer({ epoch: 2 }).publicKey },
  });
  assert.equal(rotated.body.epoch, 2);
  const oldEpoch = (await request(`/v1/gateways/${GATEWAY}/epochs/1`)).body;
  const newEpoch = (await request(`/v1/gateways/${GATEWAY}/epochs/2`)).body;
  const { body: receipt } = await request(`/v1/receipts/${GATEWAY}/1/1`);
  const verified = verifyReceipt(receipt, oldEpoch, oldEpoch.fingerprint);
  assert.deepEqual(verified, { gateway: GATEWAY, site: SITE, epoch: 1, sequence: 1, digest: receipt.digest });
  assert.equal(oldEpoch.status, 'retired');

  assert.throws(() => verifyReceipt(receipt, newEpoch, oldEpoch.fingerprint), { code: 'key_scope_mismatch' });
  assert.throws(() => verifyReceipt(receipt, oldEpoch, newEpoch.fingerprint), { code: 'fingerprint_mismatch' });
  assert.throws(() => verifyReceipt({ ...receipt, signature: signer().frame(1).signature },
    oldEpoch, oldEpoch.fingerprint), { code: 'invalid_signature' });
  assert.throws(() => verifyReceipt({ ...receipt, packet: { ...receipt.packet, pressureKpa: 0 } },
    oldEpoch, oldEpoch.fingerprint), { code: 'receipt_mismatch' });

  const directory = mkdtempSync(join(tmpdir(), 'fieldlink-verify-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const receiptFile = join(directory, 'receipt.json');
  const keyFile = join(directory, 'key.json');
  writeFileSync(receiptFile, JSON.stringify(receipt));
  writeFileSync(keyFile, JSON.stringify(oldEpoch));
  const cli = spawnSync(process.execPath, ['src/cli.js', 'verify-receipt', '--receipt', receiptFile,
    '--key-record', keyFile, '--fingerprint', oldEpoch.fingerprint], { encoding: 'utf8' });
  assert.equal(cli.status, 0, cli.stderr);
  assert.deepEqual(JSON.parse(cli.stdout), verified);
});

test('an audit with no sites or events produces a verified empty terminal page', async (t) => {
  const { service } = yard(t);
  const { request } = await http(t, service);
  const result = await request('/v1/audit?after=0&through=0');
  assert.equal(result.status, 200);
  assert.deepEqual(result.body.entries, []);
  assert.deepEqual(verifyPage(result.body, ZERO), { next: ZERO, target: ZERO, complete: true });
  const noProgress = { ...result.body, target: { position: 1, digest: 'f'.repeat(64) }, complete: false };
  assert.throws(() => verifyPage(noProgress, ZERO), { code: 'audit_no_progress' });
});

test('concurrent operator updates through the HTTP route enforce optimistic revision', async (t) => {
  const { service } = setup(t);
  const { request } = await http(t, service);
  const updates = await Promise.all([201, 202].map((pressureMinKpa) =>
    request(`/v1/sites/${SITE}/policy`, {
      method: 'PUT', body: { expectedRevision: 1, policy: { ...POLICY, pressureMinKpa } },
    })));
  assert.deepEqual(updates.map((reply) => reply.status).sort(), [200, 409]);
  const winner = updates.find((reply) => reply.status === 200).body.policy;
  const published = (await request(`/v1/sites/${SITE}/status`)).body.policy;
  assert.deepEqual(published, winner);
  const audit = await request('/v1/audit');
  assert.equal(audit.body.entries.filter(({ kind }) => kind === 'policy-changed').length, 1);
});

test('incident case pins the opening policy and reading even after reevaluation', async (t) => {
  const { credentials, service } = setup(t);
  const { request } = await http(t, service);
  submit(service, credentials.frame(1, { pressureKpa: 75 }));
  const [incident] = service.status(SITE).gateways[0].openIncidents;
  const base = `/v1/sites/${SITE}/incidents/${incident.id}`;
  const original = await request(base);
  assert.equal(original.body.authority.policy.revision, 1);
  assert.equal(original.body.openingReceipt.packet.pressureKpa, 75);
  assert.equal(original.body.evidence.closure, null);
  await request(base + '/acknowledge', { method: 'POST', body: { disposition: 'field-visit' } });
  service.changePolicy(SITE, { expectedRevision: 1, policy: { ...POLICY, pressureMinKpa: 70 } });
  const closed = await request(base);
  assert.equal(closed.body.incident.closeReason, 'policy-changed');
  assert.deepEqual(closed.body.authority, original.body.authority);
  assert.deepEqual(closed.body.openingReceipt, original.body.openingReceipt);
  assert.deepEqual(closed.body.evidence.opening, original.body.evidence.opening);
  assert.ok(closed.body.evidence.acknowledgement.cursor.position < closed.body.evidence.closure.cursor.position);
  const end = closed.body.evidence.closure.cursor.position;
  const page = (await request(`/v1/audit?through=${end}`)).body;
  assert.deepEqual(verifyPage(page, ZERO).next, closed.body.evidence.closure.cursor);
});
