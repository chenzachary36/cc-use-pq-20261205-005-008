import { createHash, createPublicKey, sign, verify } from 'node:crypto';
import { Fault, requireThat } from '../errors.js';
import { base64, exact, id, integer, list, MAX_ORDINAL, MAX_TIME } from './shape.js';

export const MAX_BATCH = 32;
export const REORDER_WINDOW = 64;
export const FUTURE_SKEW_MS = 30_000;
const SPKI_LENGTH = 44;
const SIGNATURE_LENGTH = 64;
const WIRE_DOMAIN = 'fieldlink.telemetry.v1';

export function publicKey(encoded) {
  const bytes = base64(encoded, 'publicKey', SPKI_LENGTH);
  let key;
  try {
    key = createPublicKey({ key: bytes, format: 'der', type: 'spki' });
  } catch {
    throw new Fault(400, 'invalid_public_key', 'publicKey must be an Ed25519 SPKI');
  }
  requireThat(key.asymmetricKeyType === 'ed25519' &&
    key.export({ format: 'der', type: 'spki' }).equals(bytes),
  'invalid_public_key', 'publicKey must be an Ed25519 SPKI');
  return key;
}

export function packet(value) {
  exact(value, ['version', 'site', 'gateway', 'epoch', 'sequence', 'observedAt',
    'pressureKpa', 'flowLpm'], 'packet');
  requireThat(value.version === 1, 'invalid_version', 'packet version must be 1');
  return {
    version: 1,
    site: id(value.site, 'site'),
    gateway: id(value.gateway, 'gateway'),
    epoch: integer(value.epoch, 'epoch', 1, MAX_ORDINAL),
    sequence: integer(value.sequence, 'sequence', 1, MAX_ORDINAL),
    observedAt: integer(value.observedAt, 'observedAt', 1, MAX_TIME),
    pressureKpa: integer(value.pressureKpa, 'pressureKpa', 0, 2500),
    flowLpm: integer(value.flowLpm, 'flowLpm', 0, 20000),
  };
}

function signedBytes(data) {
  return Buffer.from(JSON.stringify([
    WIRE_DOMAIN, data.version, data.site, data.gateway, data.epoch, data.sequence,
    data.observedAt, data.pressureKpa, data.flowLpm,
  ]));
}

export function sha256(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

export function signPacket(data, key) {
  const normalized = packet(data);
  return { packet: normalized, signature: sign(null, signedBytes(normalized), key).toString('base64') };
}

export function parseBatch(value) {
  exact(value, ['frames'], 'batch');
  return list(value.frames, 'frames', 1, MAX_BATCH).map((frame) => {
    exact(frame, ['packet', 'signature'], 'frame');
    const data = packet(frame.packet);
    const signatureBytes = base64(frame.signature, 'signature', SIGNATURE_LENGTH);
    const bytes = signedBytes(data);
    return {
      data,
      bytes,
      signatureBytes,
      signature: frame.signature,
      digest: sha256(bytes),
    };
  });
}

export function verifyFrame(frame, key) {
  return verify(null, frame.bytes, publicKey(key), frame.signatureBytes);
}
