import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { createHttpServer, listenLocal } from './http/server.js';
import { verifyPage } from './ledger/chain.js';
import { createService } from './service.js';
import { verifyReceipt } from './wire/evidence.js';
import { verifyWorkEvidence } from './wire/work-evidence.js';
import { signOutbox, signWorkOutbox } from './wire/outbox.js';
import { integer } from './wire/shape.js';

const HELP = `fieldlink
  serve --database <file> [--port 8090]
  sign --input <outbox-file> --private-key <pkcs8-file>
  sign-work --input <work-outbox-file> --private-key <pkcs8-file>
  verify-receipt --receipt <json-file> --key-record <json-file> --fingerprint <sha256>
  verify-work --report <json-file> --person-record <json-file> --fingerprint <sha256>
  verify-audit --page <json-file> --anchor <cursor-file> [--target <cursor-file>]
`;

function input(path) {
  return JSON.parse(readFileSync(path, 'utf8'));
}

async function serve(args) {
  const { values } = parseArgs({
    args,
    options: { database: { type: 'string' }, port: { type: 'string', default: '8090' } },
  });
  if (!values.database) {
    throw new Error('--database is required');
  }
  const port = integer(Number(values.port), 'port', 0, 65535);
  const service = createService({ database: values.database });
  let server;
  try {
    server = createHttpServer({ service, operatorToken: process.env.FIELDLINK_OPERATOR_TOKEN });
    const address = await listenLocal(server, port);
    process.stdout.write(JSON.stringify({ address }) + '\n');
  } catch (error) {
    service.close();
    throw error;
  }
  function stop() {
    process.removeListener('SIGINT', stop);
    process.removeListener('SIGTERM', stop);
    server.close(() => service.close());
  }
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
}

function verifyAudit(args) {
  const { values } = parseArgs({
    args,
    options: { page: { type: 'string' }, anchor: { type: 'string' }, target: { type: 'string' } },
  });
  if (!values.page || !values.anchor) {
    throw new Error('--page and --anchor are required');
  }
  const result = verifyPage(input(values.page), input(values.anchor),
    values.target ? input(values.target) : undefined);
  process.stdout.write(JSON.stringify(result) + '\n');
}

function verifyRecordedPacket(args) {
  const { values } = parseArgs({
    args,
    options: {
      receipt: { type: 'string' },
      'key-record': { type: 'string' },
      fingerprint: { type: 'string' },
    },
  });
  if (!values.receipt || !values['key-record'] || !values.fingerprint) {
    throw new Error('--receipt, --key-record and --fingerprint are required');
  }
  const result = verifyReceipt(input(values.receipt), input(values['key-record']), values.fingerprint);
  process.stdout.write(JSON.stringify(result) + '\n');
}

function verifyRecordedWork(args) {
  const { values } = parseArgs({
    args,
    options: {
      report: { type: 'string' },
      'person-record': { type: 'string' },
      fingerprint: { type: 'string' },
    },
  });
  if (!values.report || !values['person-record'] || !values.fingerprint) {
    throw new Error('--report, --person-record and --fingerprint are required');
  }
  const result = verifyWorkEvidence(input(values.report), input(values['person-record']),
    values.fingerprint);
  process.stdout.write(JSON.stringify(result) + '\n');
}

try {
  const [command, ...args] = process.argv.slice(2);
  switch (command) {
    case 'serve':
      await serve(args);
      break;
    case 'sign':
      process.stdout.write(JSON.stringify(signOutbox(args)) + '\n');
      break;
    case 'sign-work':
      process.stdout.write(JSON.stringify(signWorkOutbox(args)) + '\n');
      break;
    case 'verify-receipt':
      verifyRecordedPacket(args);
      break;
    case 'verify-work':
      verifyRecordedWork(args);
      break;
    case 'verify-audit':
      verifyAudit(args);
      break;
    case '--help':
    case undefined:
      process.stdout.write(HELP);
      break;
    default:
      throw new Error(`Unknown command: ${command}`);
  }
} catch (error) {
  process.stderr.write(`${error.message}\n`);
  process.exitCode = 1;
}
