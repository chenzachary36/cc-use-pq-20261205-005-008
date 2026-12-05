import { missing, requireThat } from '../errors.js';
import { appendAudit } from '../ledger/chain.js';
import { exact, id, integer, MAX_ORDINAL } from '../wire/shape.js';
import { publicKey, sha256, verifyFrame } from '../wire/packet.js';
import { lookupSite } from '../watch/policy.js';

export function enrollment(value) {
  exact(value, ['site', 'gateway', 'publicKey'], 'enrollment');
  return {
    site: id(value.site, 'site'),
    gateway: id(value.gateway, 'gateway'),
    publicKey: checkedKey(value.publicKey),
  };
}

function checkedKey(value) {
  publicKey(value);
  return value;
}

export function rotation(value) {
  exact(value, ['expectedEpoch', 'publicKey'], 'rotation');
  return { expectedEpoch: epochValue(value), publicKey: checkedKey(value.publicKey) };
}

function epochValue(value) {
  return integer(value.expectedEpoch, 'expectedEpoch', 1, MAX_ORDINAL);
}

export function revocation(value) {
  exact(value, ['expectedEpoch'], 'revocation');
  return epochValue(value);
}

export function lookupGateway(q, gateway) {
  const row = q.get('SELECT * FROM gateways WHERE id = ?', gateway);
  if (!row) {
    throw missing('Gateway');
  }
  return row;
}

export function publicGateway(row) {
  return { site: row.site, gateway: row.id, epoch: row.epoch, enabled: Boolean(row.enabled) };
}

function ensureUnused(q, key) {
  requireThat(!q.get('SELECT 1 FROM epochs WHERE public_key = ?', key),
    'key_in_use', 'Public key was already enrolled', 409);
}

function insertEpoch(q, gateway, epoch, key) {
  q.run(`INSERT INTO epochs(gateway, number, public_key, status) VALUES (?, ?, ?, 'active')`,
    gateway, epoch, key);
}

function keyFingerprint(key) {
  return sha256(Buffer.from(key, 'base64'));
}

export function enrollGateway(q, request, now) {
  lookupSite(q, request.site);
  ensureUnused(q, request.publicKey);
  const row = q.get(`
    INSERT INTO gateways(id, site, epoch, enabled) VALUES (?, ?, 1, 1)
    ON CONFLICT(id) DO NOTHING RETURNING *`, request.gateway, request.site);
  requireThat(row, 'gateway_exists', 'Gateway already exists', 409);
  insertEpoch(q, row.id, row.epoch, request.publicKey);
  appendAudit(q, { at: now, kind: 'gateway-enrolled', site: row.site,
    details: { gateway: row.id, epoch: row.epoch, fingerprint: keyFingerprint(request.publicKey) } });
  return publicGateway(row);
}

function atEpoch(row, expectedEpoch) {
  requireThat(row.epoch === expectedEpoch, 'epoch_conflict', 'Gateway epoch changed', 409);
}

export function rotateKey(q, gateway, request, now) {
  const before = lookupGateway(q, gateway);
  atEpoch(before, request.expectedEpoch);
  ensureUnused(q, request.publicKey);
  requireThat(before.epoch < MAX_ORDINAL, 'epoch_exhausted', 'Gateway epoch limit reached', 409);
  const after = q.get(`
    UPDATE gateways SET epoch = epoch + 1, enabled = 1 WHERE id = ? RETURNING *`, gateway);
  q.run(`UPDATE epochs SET status = 'retired' WHERE gateway = ? AND number = ? AND status = 'active'`,
    gateway, before.epoch);
  insertEpoch(q, gateway, after.epoch, request.publicKey);
  appendAudit(q, { at: now, kind: 'key-rotated', site: before.site, details: {
    gateway, previousEpoch: before.epoch, epoch: after.epoch, fingerprint: keyFingerprint(request.publicKey),
  } });
  return { before, after: publicGateway(after) };
}

export function revokeKey(q, gateway, expectedEpoch, now) {
  const before = lookupGateway(q, gateway);
  atEpoch(before, expectedEpoch);
  if (!before.enabled) {
    return { before, after: publicGateway(before), changed: false };
  }
  q.run(`UPDATE epochs SET status = 'revoked' WHERE gateway = ? AND number = ?`, gateway, before.epoch);
  const after = q.get('UPDATE gateways SET enabled = 0 WHERE id = ? RETURNING *', gateway);
  appendAudit(q, { at: now, kind: 'key-revoked', site: before.site,
    details: { gateway, epoch: before.epoch } });
  return { before, after: publicGateway(after), changed: true };
}

export function authenticate(q, frame) {
  const { gateway, site, epoch } = frame.data;
  const row = q.get(`
    SELECT e.*, g.epoch AS active_epoch
    FROM epochs e JOIN gateways g ON g.id = e.gateway
    WHERE e.gateway = ? AND e.number = ? AND g.site = ? AND g.enabled = 1`, gateway, epoch, site);
  if (!row || row.status === 'revoked' || !verifyFrame(frame, row.public_key)) {
    return null;
  }
  return {
    replayOnly: row.status !== 'active' || row.active_epoch !== row.number,
    contiguous: row.contiguous,
  };
}

export function historicalKey(q, gateway, number) {
  return q.read(() => {
    const registered = lookupGateway(q, gateway);
    const epoch = q.get('SELECT * FROM epochs WHERE gateway = ? AND number = ?', gateway, number);
    if (!epoch) {
      throw missing('Key epoch');
    }
    return {
      site: registered.site,
      gateway,
      epoch: number,
      status: epoch.status,
      publicKey: epoch.public_key,
      fingerprint: keyFingerprint(epoch.public_key),
    };
  });
}
