import { sign, verify } from 'node:crypto';
import { Fault, requireThat } from '../errors.js';
import { base64, exact, id, integer, list, MAX_TIME } from './shape.js';
import { publicKey, sha256 } from './packet.js';

export const WORK_DOMAIN = 'fieldlink.work.v1';
export const WORK_VERSION = 1;
export const WORK_TYPES = ['register', 'start', 'end'];
export const MAX_SCOPE = 32;
const SIGNATURE_LENGTH = 64;

function nullableTime(value, field) {
  if (value === null || value === undefined) {
    return null;
  }
  return integer(value, field, 1, MAX_TIME);
}

function normalizeScope(value) {
  const scope = list(value, 'scope', 1, MAX_SCOPE).map((gateway) => id(gateway, 'scope gateway'));
  requireThat(new Set(scope).size === scope.length, 'invalid_shape', 'scope gateways must be unique');
  return [...scope].sort();
}

// Canonical signed array. The same flattened array (with normalized scope order)
// is rebuilt by the signer and the receiver, so object key order never matters.
export function workSignedBytes(report) {
  if (report.type === 'register') {
    return Buffer.from(JSON.stringify([
      WORK_DOMAIN, WORK_VERSION, report.site, report.person, report.code, 'register',
      report.mode, report.scope, report.plannedStartAt, report.plannedEndAt, report.eventAt,
    ]));
  }
  return Buffer.from(JSON.stringify([
    WORK_DOMAIN, WORK_VERSION, report.site, report.person, report.code,
    report.type, report.eventAt,
  ]));
}

export function normalizeWorkReport(doc) {
  requireThat(doc !== null && typeof doc === 'object' && !Array.isArray(doc),
    'invalid_shape', 'work evidence must be an object');
  const type = id(doc.type, 'work type');
  requireThat(WORK_TYPES.includes(type), 'invalid_work_type',
    'work type must be register, start or end');
  const base = {
    version: WORK_VERSION,
    site: id(doc.site, 'site'),
    person: id(doc.person, 'person'),
    code: id(doc.code, 'window code'),
    type,
    eventAt: integer(doc.eventAt, 'eventAt', 1, MAX_TIME),
  };
  requireThat(doc.version === WORK_VERSION, 'invalid_version', 'work report version must be 1');
  if (type === 'register') {
    exact(doc, ['version', 'site', 'person', 'code', 'type', 'mode', 'scope',
      'plannedStartAt', 'plannedEndAt', 'eventAt'], 'work register');
    const report = {
      ...base,
      mode: id(doc.mode, 'mode'),
      scope: normalizeScope(doc.scope),
      plannedStartAt: nullableTime(doc.plannedStartAt, 'plannedStartAt'),
      plannedEndAt: nullableTime(doc.plannedEndAt, 'plannedEndAt'),
    };
    requireThat(report.plannedStartAt === null || report.plannedEndAt === null ||
      report.plannedStartAt <= report.plannedEndAt,
      'invalid_time_range', 'plannedStartAt must not follow plannedEndAt');
    return { report, bytes: workSignedBytes(report) };
  }
  exact(doc, ['version', 'site', 'person', 'code', 'type', 'eventAt'], 'work evidence');
  return { report: base, bytes: workSignedBytes(base) };
}

function frameFromSubmission(value) {
  requireThat(value !== null && typeof value === 'object' && !Array.isArray(value),
    'invalid_shape', 'work submission must be an object');
  const doc = value.evidence ?? value.report ?? value.work;
  requireThat(doc !== undefined, 'invalid_shape',
    'work submission must contain evidence');
  const signature = value.signature;
  const { report, bytes } = normalizeWorkReport(doc);
  const signatureBytes = base64(signature, 'signature', SIGNATURE_LENGTH);
  return {
    report,
    bytes,
    signatureBytes,
    signature: typeof signature === 'string' ? signature : '',
    digest: sha256(bytes),
  };
}

export function parseWorkSubmission(value) {
  if (value !== null && typeof value === 'object' && Array.isArray(value.reports)) {
    exact(value, ['reports'], 'work submission');
    return list(value.reports, 'reports', 1, MAX_SCOPE).map(frameFromSubmission);
  }
  return [frameFromSubmission(value)];
}

export function signWorkReport(doc, privateKey) {
  const { report, bytes } = normalizeWorkReport(doc);
  const signature = sign(null, bytes, privateKey).toString('base64');
  return { evidence: report, signature };
}

export function verifyWorkFrame(frame, publicKeyEncoded) {
  let key;
  try {
    key = publicKey(publicKeyEncoded);
  } catch (error) {
    if (error instanceof Fault) {
      throw error;
    }
    throw new Fault(400, 'invalid_public_key', 'Field person key must be an Ed25519 SPKI');
  }
  return verify(null, frame.bytes, key, frame.signatureBytes);
}
