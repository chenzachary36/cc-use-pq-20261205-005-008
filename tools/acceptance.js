import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createService } from '../src/service.js';
import { createHttpServer, listenLocal } from '../src/http/server.js';
import { GENESIS, verifyPage } from '../src/ledger/chain.js';
import { verifyReceipt } from '../src/wire/evidence.js';
import { signPacket, sha256 } from '../src/wire/packet.js';

const site = 'east-orchard';
const gateway = 'relay-1';
const started = Date.now();
const directory = mkdtempSync(join(tmpdir(), 'fieldlink-demo-'));
const database = join(directory, 'demo.sqlite');
const operatorToken = randomBytes(32).toString('base64url');
let service;
let server;
let address;

function keyPair() {
  const pair = generateKeyPairSync('ed25519');
  const der = pair.publicKey.export({ format: 'der', type: 'spki' });
  return { privateKey: pair.privateKey, publicKey: der.toString('base64'), fingerprint: sha256(der) };
}

async function launch() {
  service = createService({ database, clock: () => started + 1000 });
  server = createHttpServer({ service, operatorToken });
  address = await listenLocal(server, 0);
}

async function shutdown() {
  if (server?.listening) {
    await new Promise((resolve) => server.close(resolve));
  }
  service?.close();
  service = undefined;
}

async function call(path, { method = 'GET', json, operator = true, expected = 200 } = {}) {
  const response = await fetch(address + '/v1' + path, {
    method,
    headers: {
      ...(operator ? { Authorization: `Bearer ${operatorToken}` } : {}),
      ...(json === undefined ? {} : { 'Content-Type': 'application/json' }),
    },
    body: json === undefined ? undefined : JSON.stringify(json),
  });
  const value = await response.json();
  assert.equal(response.status, expected, JSON.stringify(value));
  return value;
}

function observation(key, epoch, sequence, pressureKpa) {
  return signPacket({
    version: 1, site, gateway, epoch, sequence, pressureKpa,
    observedAt: started + sequence, flowLpm: 25,
  }, key.privateKey);
}

function upload(...frames) {
  return call('/telemetry', { method: 'POST', json: { frames }, operator: false });
}

async function verifyExport() {
  let start = { position: 0, digest: GENESIS };
  let target;
  const kinds = new Set();
  do {
    const end = target ? `&through=${target.position}` : '';
    const page = await call(`/audit?after=${start.position}&limit=4${end}`);
    const verified = verifyPage(page, start, target);
    for (const event of page.entries) {
      kinds.add(event.kind);
    }
    start = verified.next;
    target = verified.target;
  } while (start.position < target.position);
  assert.ok(kinds.has('key-rotated'));
  assert.ok(kinds.has('incident-acknowledged'));
  return target;
}

try {
  const first = keyPair();
  await launch();
  await call(`/sites/${site}`, { method: 'POST', expected: 201,
    json: { pressureMinKpa: 100, flowMaxLpm: 700, freshnessMs: 10000 } });
  await call('/gateways', { method: 'POST', expected: 201, json: { site, gateway, publicKey: first.publicKey } });
  const held = observation(first, 1, 2, 55);
  assert.equal((await upload(held)).results[0].receipt.state, 'held');
  const pending = await call(`/gateways/${gateway}/progress`);
  assert.deepEqual(pending.gaps, [{ from: 1, through: 1 }]);

  await shutdown();
  await launch();
  const retry = await upload(observation(first, 1, 1, 190), held);
  assert.equal(retry.results[1].outcome, 'duplicate');
  assert.equal(retry.results[1].receipt.state, 'applied');
  const alarming = await call(`/sites/${site}/status`);
  assert.equal(alarming.status, 'alert');
  const [incident] = alarming.gateways[0].openIncidents;
  const incidentPath = `/sites/${site}/incidents/${incident.id}`;
  await call(incidentPath + '/acknowledge', { method: 'POST', json: { disposition: 'field-visit' } });

  const second = keyPair();
  await call(`/gateways/${gateway}/rotate`, { method: 'POST',
    json: { expectedEpoch: 1, publicKey: second.publicKey } });
  assert.equal((await upload(observation(first, 1, 3, 190))).results[0].outcome, 'epoch-retired');
  const recovered = await upload(observation(second, 2, 1, 190));
  assert.equal(recovered.results[0].receipt.state, 'applied');
  assert.equal((await call(`/sites/${site}/status`)).status, 'normal');
  const incidentCase = await call(incidentPath);
  assert.equal(incidentCase.incident.closeReason, 'key-rotated');
  assert.equal(incidentCase.incident.acknowledgement.disposition, 'field-visit');
  const oldKey = await call(`/gateways/${gateway}/epochs/1`);
  const evidence = verifyReceipt(incidentCase.openingReceipt, oldKey, first.fingerprint);
  assert.equal(evidence.sequence, 2);
  const audit = await verifyExport();
  console.log(JSON.stringify({ heldAcrossRestart: true, replayOutcome: retry.results[1].outcome,
    incident: { kind: incident.kind, closed: incidentCase.incident.closeReason },
    verifiedPacket: evidence, audit }, null, 2));
} finally {
  await shutdown();
  rmSync(directory, { recursive: true, force: true });
}
