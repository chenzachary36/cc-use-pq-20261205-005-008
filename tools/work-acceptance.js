// Real HTTP acceptance for the linked work-window feature.
//
// Drives the running receive desk over loopback HTTP with a mutable clock and
// fresh SQLite/keys in a temp directory: field personnel enroll an Ed25519
// identity; the duty operator publishes per-mode threshold sets; signed
// register/start/end reports from the field meet continuously arriving,
// signed gateway telemetry. The script asserts what the desk must handle now
// and how older duty conclusions are explained by the late evidence, then
// verifies receipts, work signatures and the audit chain offline.
import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createService } from '../src/service.js';
import { createHttpServer, listenLocal } from '../src/http/server.js';
import { GENESIS, verifyPage } from '../src/ledger/chain.js';
import { verifyReceipt } from '../src/wire/evidence.js';
import { verifyWorkEvidence } from '../src/wire/work-evidence.js';
import { signPacket, sha256 } from '../src/wire/packet.js';
import { signWorkReport } from '../src/wire/work.js';

const SITE = 'valley-main';
const MAIN = 'main-line';
const SIDE = 'side-line';
const FIELD_PERSON = 'lin-field';
const T0 = 1_800_000_000_000;

const directory = mkdtempSync(join(tmpdir(), 'fieldlink-work-accept-'));
const database = join(directory, 'work-accept.sqlite');
const operatorToken = randomBytes(32).toString('base64url');
let clock = T0;
const service = createService({ database, clock: () => clock });
const server = createHttpServer({ service, operatorToken });
const address = await listenLocal(server, 0);

function keyPair() {
  const pair = generateKeyPairSync('ed25519');
  const der = pair.publicKey.export({ format: 'der', type: 'spki' });
  return { privateKey: pair.privateKey, publicKey: der.toString('base64'), fingerprint: sha256(der) };
}
const mainKey = keyPair();
const sideKey = keyPair();
const fieldKey = keyPair();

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
  assert.equal(response.status, expected, `${method} ${path}: ${JSON.stringify(value)}`);
  return value;
}

function observation(key, gateway, sequence, at, pressureKpa, flowLpm) {
  return signPacket({ version: 1, site: SITE, gateway, epoch: 1, sequence, observedAt: at,
    pressureKpa, flowLpm }, key.privateKey);
}
async function upload(...frames) {
  return call('/telemetry', { method: 'POST', json: { frames }, operator: false });
}
function work(doc) {
  return signWorkReport(doc, fieldKey.privateKey);
}
async function sendWork(doc) {
  const frame = work(doc);
  const reply = await call('/work-evidence', { method: 'POST', json: frame, operator: false });
  return { frame, result: reply.results[0] };
}

const narrative = { steps: [], finalNeedsHandling: [], handledDuringShift: [],
  historyExplanations: [], identities: {} };
function note(step, detail) {
  narrative.steps.push({ step, ...detail });
  console.log(`• ${step}`, JSON.stringify(detail));
}

try {
  // --- Provisioning (operator management plane) -------------------------
  await call(`/sites/${SITE}`, { method: 'POST', expected: 201, json: {
    pressureMinKpa: 100, flowMaxLpm: 500, freshnessMs: 7_200_000 } });
  await call('/gateways', { method: 'POST', expected: 201, json: {
    site: SITE, gateway: MAIN, publicKey: mainKey.publicKey } });
  await call('/gateways', { method: 'POST', expected: 201, json: {
    site: SITE, gateway: SIDE, publicKey: sideKey.publicKey } });
  const person = await call(`/sites/${SITE}/field-people`, { method: 'POST', expected: 201, json: {
    person: FIELD_PERSON, publicKey: fieldKey.publicKey, displayName: 'Lin - field crew' } });
  assert.equal(person.fingerprint, fieldKey.fingerprint);
  const modes = await call(`/sites/${SITE}/work-modes`, { method: 'PUT', json: {
    expectedRevision: 0,
    modes: {
      irrigation: { pressureMinKpa: 80, flowMaxLpm: 900 },
      flushing: { pressureMinKpa: 30, flowMaxLpm: 1800 },
      'valve-check': { pressureMinKpa: 150, flowMaxLpm: 120 },
    } } });
  assert.equal(modes.revision, 1);
  note('provisioned site, two gateways, verified field identity and mode thresholds',
    { fieldFingerprint: fieldKey.fingerprint, modeRevision: modes.revision });

  // --- Scene 1: a flush whose signed open/close confirmations arrive late -
  clock = T0 + 60_000;
  const flushRegisterDoc = { version: 1, site: SITE, person: FIELD_PERSON, code: 'flush-01',
    type: 'register', mode: 'flushing', scope: [MAIN],
    plannedStartAt: T0 + 120_000, plannedEndAt: T0 + 900_000, eventAt: T0 + 60_000 };
  const registered = await sendWork(flushRegisterDoc);
  assert.equal(registered.result.outcome, 'accepted');
  assert.equal(registered.result.window.state, 'declared');
  note('field registered flush-01 with planned times (declarations only)',
    { state: registered.result.window.state, certainty: registered.result.window.certainty });

  // Readings span the pre-flush moment and the flush itself, continuously.
  clock = T0 + 120_000;
  const f1 = await upload(observation(mainKey, MAIN, 1, T0 + 120_000, 95, 300));
  assert.equal(f1.results[0].receipt.state, 'applied');
  clock = T0 + 240_000;
  const f2 = await upload(
    observation(mainKey, MAIN, 2, T0 + 240_000, 55, 1200),
    observation(sideKey, SIDE, 1, T0 + 240_000, 200, 600));
  assert.deepEqual(f2.results.map((r) => r.receipt.state), ['applied', 'applied']);

  let status = await call(`/sites/${SITE}/status`);
  let mainGw = status.gateways.find((g) => g.gateway === MAIN);
  let sideGw = status.gateways.find((g) => g.gateway === SIDE);
  const prePressure = mainGw.openIncidents.find((i) => i.kind === 'low-pressure');
  const preFlow = mainGw.openIncidents.find((i) => i.kind === 'high-flow');
  const sideFlow = sideGw.openIncidents[0];
  assert.ok(prePressure && preFlow && sideFlow);
  assert.equal(mainGw.workContext, null);
  note('telemetry judged against the standing base policy before endpoint evidence',
    { mainIncidents: mainGw.openIncidents.map((i) => [i.id, i.kind]),
      sideIncident: [sideFlow.id, sideFlow.kind] });

  // Duty acknowledges the early low-pressure alert.
  const ack1 = await call(`/sites/${SITE}/incidents/${prePressure.id}/acknowledge`,
    { method: 'POST', json: { disposition: 'checking' } });
  assert.equal(ack1.acknowledgement.disposition, 'checking');

  // A spike that is meaningful even under the relaxed flush expectations.
  clock = T0 + 300_000;
  const f3 = await upload(observation(mainKey, MAIN, 3, T0 + 300_000, 15, 2000));
  assert.equal(f3.results[0].receipt.state, 'applied');

  // Late signed START meets the accumulated telemetry.
  clock = T0 + 420_000;
  const flushStartDoc = { version: 1, site: SITE, person: FIELD_PERSON, code: 'flush-01',
    type: 'start', eventAt: T0 + 120_000 };
  const flushStart = await sendWork(flushStartDoc);
  assert.equal(flushStart.result.outcome, 'accepted');
  assert.equal(flushStart.result.window.state, 'started');
  status = await call(`/sites/${SITE}/status`);
  mainGw = status.gateways.find((g) => g.gateway === MAIN);
  sideGw = status.gateways.find((g) => g.gateway === SIDE);
  assert.equal(mainGw.workContext.windowCode, 'flush-01');
  assert.equal(mainGw.workContext.certainty, 'provisional');
  assert.equal(mainGw.workContext.mode, 'flushing');
  assert.equal(sideGw.workContext, null);
  const flushCurrent = mainGw.openIncidents;
  assert.deepEqual(flushCurrent.map((i) => [i.kind, i.workWindow, i.workCertainty]).sort(),
    [['high-flow', 'flush-01', 'provisional'], ['low-pressure', 'flush-01', 'provisional']]);
  note('late start reconciled current readings under provisional flush thresholds',
    { current: flushCurrent.map((i) => ({ id: i.id, kind: i.kind, certainty: i.workCertainty })),
      unrelatedGatewayUntouched: sideGw.openIncidents.map((i) => i.id) });

  // The genuinely dangerous current anomaly stays actionable and the duty keeps
  // working it, with the window and mode policy traceable in its case file.
  const spikePressure = flushCurrent.find((i) => i.kind === 'low-pressure');
  const ackSpike = await call(`/sites/${SITE}/incidents/${spikePressure.id}/acknowledge`,
    { method: 'POST', json: { disposition: 'field-visit' } });
  assert.equal(ackSpike.acknowledgement.disposition, 'field-visit');
  narrative.handledDuringShift.push({ incidentId: spikePressure.id, gateway: MAIN, kind: 'low-pressure',
    disposition: 'field-visit', window: 'flush-01', mode: 'flushing', certainty: 'provisional' });

  // Recovery readings arrive while the end evidence is still outstanding.
  clock = T0 + 600_000;
  await upload(observation(mainKey, MAIN, 4, T0 + 600_000, 45, 1500));
  await upload(observation(sideKey, SIDE, 2, T0 + 600_000, 200, 400));

  // Late signed END completes the flush interval with certain coverage.
  clock = T0 + 720_000;
  const flushEndDoc = { version: 1, site: SITE, person: FIELD_PERSON, code: 'flush-01',
    type: 'end', eventAt: T0 + 600_000 };
  const flushEnd = await sendWork(flushEndDoc);
  assert.equal(flushEnd.result.window.state, 'complete');
  assert.equal(flushEnd.result.window.certainty, 'certain');

  const flushDetail = await call(`/sites/${SITE}/work-windows/flush-01`);
  const byId = new Map(flushDetail.reconciliation.explanations.map((e) => [e.incidentId, e]));
  assert.equal(byId.get(prePressure.id).verdict, 'mode-explained');
  assert.equal(byId.get(prePressure.id).acknowledged, true);
  assert.equal(byId.get(preFlow.id).verdict, 'mode-explained');
  const spikeExplain = byId.get(spikePressure.id);
  assert.equal(spikeExplain.verdict, 'mode-still-hazardous');
  note('flush evidence complete; old decisions explained, spike confirmed still meaningful',
    { explanations: flushDetail.reconciliation.explanations.map((e) => ({
      incident: e.incidentId, gateway: e.gateway, kind: e.kind, verdict: e.verdict,
      acknowledged: e.acknowledged, decision: e.decisionContext })) });
  narrative.historyExplanations.push(...flushDetail.reconciliation.explanations.map((e) => ({
    incidentId: e.incidentId, gateway: e.gateway, kind: e.kind, verdict: e.verdict,
    acknowledged: e.acknowledged, decisionContext: e.decisionContext,
    policyRevision: e.policyRevision, modePolicyRevision: e.modePolicyRevision })));

  // The acknowledged pre-evidence alert is still queryable with its original
  // authority and now carries the supplementary explanation.
  const oldCase = await call(`/sites/${SITE}/incidents/${prePressure.id}`);
  assert.equal(oldCase.incident.acknowledgement.disposition, 'checking');
  assert.equal(oldCase.incident.closeReason, 'work-start-confirmed');
  assert.equal(oldCase.authority.policy.revision, 1);
  assert.equal(oldCase.work.explanation.verdict, 'mode-explained');
  assert.equal(oldCase.work.window.code, 'flush-01');
  assert.equal(oldCase.work.modeAuthority.revision, 1);

  // The current spike case traces to window + mode policy + base policy + frame.
  const spikeCase = await call(`/sites/${SITE}/incidents/${spikePressure.id}`);
  assert.equal(spikeCase.work.kind, 'decision-context');
  assert.equal(spikeCase.work.window.code, 'flush-01');
  assert.equal(spikeCase.work.modeAuthority.modes.flushing.pressureMinKpa, 30);
  assert.equal(spikeCase.authority.policy.pressureMinKpa, 100);
  assert.equal(spikeCase.openingReceipt.packet.sequence, 3);

  // Offline verification of the opening receipt with the pinned gateway key.
  const mainKeyRecord = await call(`/gateways/${MAIN}/epochs/1`);
  const spikeReceipt = await call(`/receipts/${MAIN}/1/3`);
  const verifiedReceipt = verifyReceipt(spikeReceipt, mainKeyRecord, mainKey.fingerprint);
  assert.deepEqual(verifiedReceipt, { site: SITE, gateway: MAIN, epoch: 1, sequence: 3,
    digest: spikeReceipt.digest });
  narrative.identities.spikeReceipt = verifiedReceipt;

  // Offline verification of the signed field confirmations with the pinned
  // field-person key record (the second identity class).
  const personRecord = { site: SITE, person: FIELD_PERSON, publicKey: fieldKey.publicKey,
    fingerprint: fieldKey.fingerprint };
  narrative.identities.flushStartReport = verifyWorkEvidence(flushStart.frame, personRecord,
    fieldKey.fingerprint);
  narrative.identities.flushEndReport = verifyWorkEvidence(flushEnd.frame, personRecord,
    fieldKey.fingerprint);

  // Idempotent replay of the start confirmation keeps the first receipt time.
  const replay = await call('/work-evidence', { method: 'POST', json: flushStart.frame, operator: false });
  assert.equal(replay.results[0].outcome, 'duplicate');

  // --- Scene 2: valve-closure check, end arrives before start -------------
  clock = T0 + 700_000;
  const valveRegisterDoc = { version: 1, site: SITE, person: FIELD_PERSON, code: 'valve-01',
    type: 'register', mode: 'valve-check', scope: [MAIN],
    plannedStartAt: T0 + 720_000, plannedEndAt: T0 + 900_000, eventAt: T0 + 700_000 };
  await sendWork(valveRegisterDoc);

  clock = T0 + 900_000;
  await upload(observation(mainKey, MAIN, 5, T0 + 900_000, 110, 10)); // base-normal
  const valveEndDoc = { version: 1, site: SITE, person: FIELD_PERSON, code: 'valve-01',
    type: 'end', eventAt: T0 + 900_000 };
  const valveEnd = await sendWork(valveEndDoc);
  assert.equal(valveEnd.result.window.state, 'ended');
  status = await call(`/sites/${SITE}/status`);
  mainGw = status.gateways.find((g) => g.gateway === MAIN);
  assert.equal(mainGw.workContext, null, 'end-only evidence cannot determine the interval');
  assert.deepEqual(mainGw.openIncidents, []);
  note('valve end arrived first: judgment stays on base policy and uncertainty is shown',
    { state: valveEnd.result.window.state, missing: valveEnd.result.window.missingEvidence });

  const valveStartDoc = { version: 1, site: SITE, person: FIELD_PERSON, code: 'valve-01',
    type: 'start', eventAt: T0 + 720_000 };
  const valveStart = await sendWork(valveStartDoc);
  assert.equal(valveStart.result.window.state, 'complete');
  narrative.identities.valveStartReport = verifyWorkEvidence(valveStart.frame, personRecord,
    fieldKey.fingerprint);

  status = await call(`/sites/${SITE}/status`);
  assert.equal(status.complete, true);
  mainGw = status.gateways.find((g) => g.gateway === MAIN);
  sideGw = status.gateways.find((g) => g.gateway === SIDE);
  assert.equal(mainGw.workContext.windowCode, 'valve-01');
  assert.equal(mainGw.workContext.certainty, 'certain');
  assert.equal(mainGw.workContext.mode, 'valve-check');
  assert.equal(sideGw.workContext, null);
  assert.equal(sideGw.status, 'normal');
  assert.deepEqual(sideGw.openIncidents, []);
  assert.equal(mainGw.openIncidents.length, 1);
  const valveIncident = mainGw.openIncidents[0];
  assert.equal(valveIncident.kind, 'low-pressure');
  assert.equal(valveIncident.workWindow, 'valve-01');
  assert.equal(valveIncident.workCertainty, 'certain');
  const ackValve = await call(`/sites/${SITE}/incidents/${valveIncident.id}/acknowledge`,
    { method: 'POST', json: { disposition: 'field-visit' } });
  assert.equal(ackValve.acknowledgement.disposition, 'field-visit');

  const valveCase = await call(`/sites/${SITE}/incidents/${valveIncident.id}`);
  assert.equal(valveCase.work.kind, 'decision-context');
  assert.equal(valveCase.work.modeAuthority.modes['valve-check'].pressureMinKpa, 150);
  assert.equal(valveCase.openingReceipt.packet.sequence, 5);

  // What the desk still has to handle at the end of the scenario: exactly the
  // valve-window anomaly, fully traceable; the flush spike was worked and the
  // recovered readings closed it.
  const finalStatus = await call(`/sites/${SITE}/status`);
  for (const gw of finalStatus.gateways) {
    for (const incident of gw.openIncidents) {
      narrative.finalNeedsHandling.push({
        incidentId: incident.id, gateway: gw.gateway, kind: incident.kind,
        status: gw.status, acknowledgement: incident.acknowledgement,
        window: incident.workWindow, mode: incident.workMode,
        certainty: incident.workCertainty,
        modePolicyRevision: incident.modePolicyRevision,
        basePolicyRevision: incident.policyRevision,
        workContext: gw.workContext,
      });
    }
  }
  assert.equal(narrative.finalNeedsHandling.length, 1);
  assert.equal(narrative.finalNeedsHandling[0].incidentId, valveIncident.id);
  const incidentPage = await call(`/sites/${SITE}/incidents?after=0&limit=50`);
  narrative.allIncidentConclusions = incidentPage.entries.map((i) => ({
    id: i.id, gateway: i.gateway, kind: i.kind, policyRevision: i.policyRevision,
    workWindow: i.workWindow, workMode: i.workMode, workCertainty: i.workCertainty,
    closedReason: i.closeReason, acknowledgement: i.acknowledgement?.disposition ?? null,
  }));

  // --- Audit chain verification over real paginated HTTP ------------------
  let start = { position: 0, digest: GENESIS };
  let target;
  const kinds = new Set();
  do {
    const page = await call(`/audit?after=${start.position}&limit=20${target ? `&through=${target.position}` : ''}`);
    const verified = verifyPage(page, start, target);
    for (const entry of page.entries) {
      kinds.add(entry.kind);
      assert.equal(entry.site, SITE);
    }
    start = verified.next;
    target = verified.target;
  } while (start.position < target.position);
  for (const kind of ['site-created', 'gateway-enrolled', 'field-person-enrolled',
    'work-modes-published', 'work-window-declared', 'work-start-confirmed', 'work-end-confirmed',
    'incident-opened', 'incident-acknowledged', 'incident-closed', 'frame-retained',
    'frame-settled']) {
    assert.ok(kinds.has(kind), `audit missing ${kind}`);
  }
  narrative.audit = { terminal: target, kinds: [...kinds].sort() };
  note('audit chain verified page by page against genesis', { terminal: target });

  console.log('\n===== WORK ACCEPTANCE SUMMARY =====');
  console.log(JSON.stringify(narrative, null, 2));
  console.log('\nWORK ACCEPTANCE OK');
} finally {
  if (server.listening) {
    await new Promise((resolve) => server.close(resolve));
  }
  service.close();
  rmSync(directory, { recursive: true, force: true });
}
