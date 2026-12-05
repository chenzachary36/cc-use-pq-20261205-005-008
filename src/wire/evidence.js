import { requireThat } from '../errors.js';
import { parseBatch, sha256, verifyFrame } from './packet.js';
import { exact, hexDigest, id, integer, MAX_ORDINAL, MAX_TIME } from './shape.js';

const states = new Map([
  ['held', [null]],
  ['applied', [null]],
  ['ignored', ['stale-observation', 'non-increasing-observation']],
  ['discarded', ['key-rotated', 'key-revoked']],
]);

export function verifyReceipt(value, keyRecord, expectedFingerprint) {
  exact(value, ['gateway', 'epoch', 'sequence', 'digest', 'receivedAt', 'state', 'reason',
    'packet', 'signature'], 'receipt');
  exact(keyRecord, ['site', 'gateway', 'epoch', 'status', 'publicKey', 'fingerprint'], 'key record');
  const [frame] = parseBatch({ frames: [{ packet: value.packet, signature: value.signature }] });
  const { data } = frame;
  integer(value.receivedAt, 'receivedAt', 1, MAX_TIME);
  const gateway = id(keyRecord.gateway, 'gateway');
  const epoch = integer(keyRecord.epoch, 'epoch', 1, MAX_ORDINAL);
  const site = id(keyRecord.site, 'site');
  requireThat(value.gateway === data.gateway && value.epoch === data.epoch &&
    value.sequence === data.sequence && value.digest === frame.digest,
  'receipt_mismatch', 'Receipt identity or digest differs from the signed packet');
  requireThat(gateway === data.gateway && epoch === data.epoch && site === data.site,
    'key_scope_mismatch', 'Key record does not describe this packet scope');
  requireThat(states.get(value.state)?.includes(value.reason),
    'invalid_receipt_state', 'Receipt state and reason are inconsistent');
  requireThat(['active', 'retired', 'revoked'].includes(keyRecord.status),
    'invalid_key_state', 'Key record has an unrecognized state');
  const pinned = hexDigest(expectedFingerprint, 'expectedFingerprint');
  requireThat(keyRecord.fingerprint === pinned && typeof keyRecord.publicKey === 'string' &&
    keyRecord.publicKey.length === 60 && sha256(Buffer.from(keyRecord.publicKey, 'base64')) === pinned,
  'fingerprint_mismatch', 'Public key differs from the pinned fingerprint');
  requireThat(verifyFrame(frame, keyRecord.publicKey),
    'invalid_signature', 'Signed packet failed verification');
  return { site, gateway, epoch, sequence: data.sequence, digest: frame.digest };
}
