import { requireThat } from '../errors.js';
import { normalizeWorkReport, verifyWorkFrame } from './work.js';
import { base64, exact, hexDigest, id, integer, MAX_TIME } from './shape.js';
import { sha256 } from './packet.js';

// Offline verification of a signed field work report against a trusted
// field-person key record and a fingerprint pinned from the enrollment record.
export function verifyWorkEvidence(value, personRecord, expectedFingerprint) {
  exact(value, ['evidence', 'signature'], 'work evidence frame');
  exact(personRecord, ['site', 'person', 'publicKey', 'fingerprint'], 'field person record');
  const { report, bytes } = normalizeWorkReport(value.evidence);
  const site = id(personRecord.site, 'site');
  const person = id(personRecord.person, 'person');
  requireThat(report.site === site && report.person === person,
    'person_scope_mismatch', 'Person record does not describe this work report scope');
  const pinned = hexDigest(expectedFingerprint, 'expectedFingerprint');
  requireThat(personRecord.fingerprint === pinned &&
    typeof personRecord.publicKey === 'string' &&
    personRecord.publicKey.length === 60 &&
    sha256(Buffer.from(personRecord.publicKey, 'base64')) === pinned,
  'fingerprint_mismatch', 'Field person key differs from the pinned fingerprint');
  const frame = {
    report,
    bytes,
    signature: value.signature,
    signatureBytes: base64(value.signature, 'signature', 64),
  };
  requireThat(verifyWorkFrame(frame, personRecord.publicKey),
    'invalid_signature', 'Work report failed signature verification');
  integer(report.eventAt, 'eventAt', 1, MAX_TIME);
  return {
    site: report.site,
    person: report.person,
    code: report.code,
    type: report.type,
    eventAt: report.eventAt,
    digest: sha256(bytes),
  };
}
