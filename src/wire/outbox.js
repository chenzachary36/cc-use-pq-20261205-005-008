import { createPrivateKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { requireThat } from '../errors.js';
import { MAX_BATCH, signPacket } from './packet.js';
import { signWorkReport } from './work.js';
import { exact, list } from './shape.js';

function signingKey(path) {
  let key;
  try {
    key = createPrivateKey(readFileSync(path));
  } catch {
    throw new Error('Unable to read an Ed25519 private key from the supplied file');
  }
  requireThat(key.asymmetricKeyType === 'ed25519', 'invalid_private_key', 'Key must be Ed25519');
  return key;
}

export function signOutbox(args) {
  const { values } = parseArgs({
    args,
    options: {
      input: { type: 'string' },
      'private-key': { type: 'string' },
    },
  });
  if (!values.input || !values['private-key']) {
    throw new Error('--input and --private-key are required');
  }
  const document = JSON.parse(readFileSync(values.input, 'utf8'));
  exact(document, ['packets'], 'outbox');
  const packets = list(document.packets, 'packets', 1, MAX_BATCH);
  const key = signingKey(values['private-key']);
  return { frames: packets.map((data) => signPacket(data, key)) };
}

export function signWorkOutbox(args) {
  const { values } = parseArgs({
    args,
    options: {
      input: { type: 'string' },
      'private-key': { type: 'string' },
    },
  });
  if (!values.input || !values['private-key']) {
    throw new Error('--input and --private-key are required');
  }
  const document = JSON.parse(readFileSync(values.input, 'utf8'));
  exact(document, ['reports'], 'work outbox');
  const reports = list(document.reports, 'reports', 1, MAX_BATCH);
  const key = signingKey(values['private-key']);
  return { reports: reports.map((evidence) => signWorkReport(evidence, key)) };
}
