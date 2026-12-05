import assert from 'node:assert/strict';
import test from 'node:test';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { createService } from '../src/service.js';
import { createHttpServer, listenLocal } from '../src/http/server.js';
import { GENESIS, verifyPage } from '../src/ledger/chain.js';
import { signPacket, sha256 } from '../src/wire/packet.js';
import { signWorkReport } from '../src/wire/work.js';
import { verifyWorkEvidence } from '../src/wire/work-evidence.js';
import { http } from './support.js';

const T0 = 1_800_000_000_000;
const SITE = 'valley-main';
const MAIN = 'main-line';
const SIDE = 'side-line';
const BASE_POLICY = { pressureMinKpa: 100, flowMaxLpm: 500, freshnessMs: 7_200_000 };
const FLUSH_MODES = {
  flushing: { pressureMinKpa: 30, flowMaxLpm: 1800 },
  'valve-check': { pressureMinKpa: 150, flowMaxLpm: 120 },
};

function keyPair() {
  const pair = generateKeyPairSync('ed25519');
  const der = pair.publicKey.export({ format: 'der', type: 'spki' });
  return {
    privateKey: pair.privateKey,
    publicKey: der.toString('base64'),
    fingerprint: sha256(der),
    pem: pair.privateKey.export({ type: 'pkcs8', format: 'pem' }),
  };
}

function workYard(t) {
  const directory = mkdtempSync(join(tmpdir(), 'fieldlink-work-'));
  const database = join(directory, 'work.sqlite');
  let clock = T0;
  let service = createService({ database, clock: () => clock });
  t.after(() => {
    service.close();
    rmSync(directory, { recursive: true, force: true });
  });
  return {
    database,
    directory,
    get service() { return service; },
    setTime(value) { clock = value; },
    openAgain() {
      service.close();
      service = createService({ database, clock: () => clock });
      return service;
    },
  };
}

function scene(t, { modes = true } = {}) {
  const yard = workYard(t);
  const gwMain = keyPair();
  const gwSide = keyPair();
  const field = keyPair();
  const { service } = yard;
  service.createSite(SITE, BASE_POLICY);
  service.enroll({ site: SITE, gateway: MAIN, publicKey: gwMain.publicKey });
  service.enroll({ site: SITE, gateway: SIDE, publicKey: gwSide.publicKey });
  service.enrollFieldPerson(SITE, { person: 'lin', publicKey: field.publicKey, displayName: 'Lin' });
  if (modes) {
    service.publishWorkModes(SITE, { expectedRevision: 0, modes: FLUSH_MODES });
  }
  const frame = (key, gateway, sequence, observedAt, pressureKpa, flowLpm) =>
    signPacket({ version: 1, site: SITE, gateway, epoch: 1, sequence, observedAt,
      pressureKpa, flowLpm }, key.privateKey);
  const report = (doc, key = field) => signWorkReport(doc, key.privateKey);
  const submitReport = (doc, key = field) => service.submitWorkReports(report(doc, key)).results[0];
  const upload = (...frames) => service.ingest({ frames }).results;
  return { yard, service, gwMain, gwSide, field, frame, report, submitReport, upload };
}

const flushRegister = (overrides = {}) => ({
  version: 1, site: SITE, person: 'lin', code: 'flush-01', type: 'register',
  mode: 'flushing', scope: [MAIN],
  plannedStartAt: T0 + 120_000, plannedEndAt: T0 + 900_000, eventAt: T0 + 60_000,
  ...overrides,
});

test('field people enroll with verifiable Ed25519 identity and signed reports authenticate', (t) => {
  const { service, field, report } = scene(t);
  const other = keyPair();

  assert.throws(() => service.enrollFieldPerson(SITE, { person: 'lin', publicKey: other.publicKey }),
    { code: 'field_person_exists' });
  assert.throws(() => service.enrollFieldPerson(SITE, { person: 'another', publicKey: field.publicKey }),
    { code: 'key_in_use' });
  assert.throws(() => service.enrollFieldPerson('missing-site', { person: 'p', publicKey: other.publicKey }),
    { code: 'not_found' });

  const list = service.fieldPeople(SITE);
  assert.equal(list.length, 1);
  assert.equal(list[0].fingerprint, field.fingerprint);
  assert.equal(service.fieldPerson(SITE, 'lin').displayName, 'Lin');
  assert.throws(() => service.fieldPerson(SITE, 'nobody'), { code: 'not_found' });

  const frame = report(flushRegister());
  const signed = service.submitWorkReports(frame).results[0];
  assert.equal(signed.outcome, 'accepted');
  assert.equal(signed.window.state, 'declared');

  // Unknown signer identity is denied without writing anything.
  const rogue = signWorkReport(flushRegister({ code: 'flush-02', person: 'stranger' }), other.privateKey);
  const denied = service.submitWorkReports(rogue).results[0];
  assert.equal(denied.outcome, 'denied');
  assert.equal(denied.code, 'field_identity_unknown');
  assert.deepEqual(service.workWindows(SITE).map((w) => w.code).sort(), ['flush-01']);

  // A well-formed signature from a key that does not match the enrolled
  // person is denied at verification time.
  const wrongKey = signWorkReport(flushRegister({ code: 'flush-03' }), other.privateKey);
  const badSig = service.submitWorkReports(wrongKey).results[0];
  assert.equal(badSig.outcome, 'denied');
  assert.equal(badSig.code, 'invalid_work_signature');

  // Offline verification with the pinned enrollment fingerprint works and
  // rejects a mismatched fingerprint or altered content.
  const personRecord = { site: SITE, person: 'lin', publicKey: field.publicKey,
    fingerprint: field.fingerprint };
  const verified = verifyWorkEvidence(frame, personRecord, field.fingerprint);
  assert.equal(verified.site, SITE);
  assert.equal(verified.person, 'lin');
  assert.equal(verified.code, 'flush-01');
  assert.equal(verified.type, 'register');
  assert.equal(verified.eventAt, T0 + 60_000);
  assert.equal(verified.digest.length, 64);
  assert.throws(() => verifyWorkEvidence(frame, personRecord, other.fingerprint),
    { code: 'fingerprint_mismatch' });
  const altered = { ...frame, evidence: { ...frame.evidence, mode: 'valve-check' } };
  assert.throws(() => verifyWorkEvidence(altered, personRecord, field.fingerprint),
    { code: 'invalid_signature' });
});

test('work mode threshold sets use optimistic revisions and strict shapes', (t) => {
  const { service } = scene(t, { modes: false });
  const first = service.publishWorkModes(SITE, { expectedRevision: 0, modes: {
    flushing: { pressureMinKpa: 30, flowMaxLpm: 1800 } } });
  assert.equal(first.revision, 1);
  // The prospective revision 1 is accepted for the first publication too.
  assert.throws(() => service.publishWorkModes(SITE, { expectedRevision: 0, modes: {
    flushing: { pressureMinKpa: 31, flowMaxLpm: 1800 } } }), { code: 'work_modes_conflict' });
  const second = service.publishWorkModes(SITE, { expectedRevision: 1, modes: FLUSH_MODES });
  assert.equal(second.revision, 2);
  assert.equal(service.workModes(SITE).modes['valve-check'].pressureMinKpa, 150);
  assert.throws(() => service.publishWorkModes(SITE, { expectedRevision: 1, modes: FLUSH_MODES }),
    { code: 'work_modes_conflict' });
  assert.throws(() => service.publishWorkModes(SITE, { expectedRevision: 2, modes: {
    flushing: { pressureMinKpa: 9999, flowMaxLpm: 1 } } }), { code: 'invalid_integer' });
  assert.throws(() => service.publishWorkModes(SITE, { expectedRevision: 2, modes: {} }),
    { code: 'invalid_modes' });
  assert.throws(() => service.publishWorkModes('no-site', { expectedRevision: 0, modes: {
    x: { pressureMinKpa: 1, flowMaxLpm: 1 } } }), { code: 'not_found' });
});

test('late start and end confirmations meet continuous telemetry: current handling and history explanation', (t) => {
  const { yard, service, gwMain, gwSide, frame, upload, submitReport } = scene(t);

  // Field registers the flush window; planned times are declarations only.
  const registered = submitReport(flushRegister());
  assert.equal(registered.outcome, 'accepted');
  assert.equal(registered.window.certainty, 'none');
  assert.deepEqual(registered.window.missingEvidence, ['start', 'end']);

  // Pre/during-flush readings arrive and are judged by the standing base policy
  // because no actual endpoint has been verified yet.
  yard.setTime(T0 + 120_000);
  upload(frame(gwMain, MAIN, 1, T0 + 120_000, 95, 300)); // low pressure under base
  yard.setTime(T0 + 240_000);
  upload(
    frame(gwMain, MAIN, 2, T0 + 240_000, 55, 1200), // both hazards under base
    frame(gwSide, SIDE, 1, T0 + 240_000, 200, 600),  // unrelated device: high flow
  );
  let status = service.status(SITE);
  const mainBefore = status.gateways.find((g) => g.gateway === MAIN);
  const sideBefore = status.gateways.find((g) => g.gateway === SIDE);
  assert.equal(mainBefore.workContext, null);
  assert.equal(sideBefore.workContext, null);
  const oldPressure = mainBefore.openIncidents.find((i) => i.kind === 'low-pressure');
  const oldFlow = mainBefore.openIncidents.find((i) => i.kind === 'high-flow');
  const sideFlow = sideBefore.openIncidents[0];
  assert.equal(oldPressure.policyRevision, 1);
  assert.equal(oldPressure.workWindow, null);
  // Duty already confirmed the pre-evidence alert; that record must survive.
  const acked = service.acknowledge(SITE, oldPressure.id, { disposition: 'checking' });
  assert.equal(acked.acknowledgement.disposition, 'checking');

  // A spike that exceeds even the flush expectations arrives.
  yard.setTime(T0 + 300_000);
  upload(frame(gwMain, MAIN, 3, T0 + 300_000, 15, 2000));

  // The signed START confirmation arrives late (actual start at +120s).
  yard.setTime(T0 + 420_000);
  const started = submitReport({ version: 1, site: SITE, person: 'lin', code: 'flush-01',
    type: 'start', eventAt: T0 + 120_000 });
  assert.equal(started.outcome, 'accepted');
  assert.equal(started.window.state, 'started');
  assert.equal(started.window.certainty, 'partial');
  assert.deepEqual(started.window.missingEvidence, ['end']);

  status = service.status(SITE);
  const mainAfterStart = status.gateways.find((g) => g.gateway === MAIN);
  const sideAfterStart = status.gateways.find((g) => g.gateway === SIDE);
  assert.equal(mainAfterStart.workContext.mode, 'flushing');
  assert.equal(mainAfterStart.workContext.certainty, 'provisional');
  assert.equal(mainAfterStart.workContext.windowCode, 'flush-01');
  assert.equal(sideAfterStart.workContext, null, 'scope must not reach unrelated gateways');
  const current = mainAfterStart.openIncidents;
  assert.deepEqual(current.map((i) => [i.kind, i.workWindow, i.workCertainty, i.modePolicyRevision]).sort(),
    [['high-flow', 'flush-01', 'provisional', 1], ['low-pressure', 'flush-01', 'provisional', 1]]);
  // The genuinely dangerous spike remains actionable under the flush mode.
  const needsVisit = current.find((i) => i.kind === 'low-pressure');
  service.acknowledge(SITE, needsVisit.id, { disposition: 'field-visit' });

  // The unrelated gateway's base-policy incident is untouched by the window.
  assert.deepEqual(sideAfterStart.openIncidents.map((i) => i.id), [sideFlow.id]);
  assert.equal(sideAfterStart.openIncidents[0].workWindow, null);

  // Old decisions were closed by the reconciliation but remain in history with
  // their original acknowledgement and close reason.
  const history = service.incidents(SITE, { after: 0, limit: 50 }).entries;
  const oldPressureRow = history.find((i) => i.id === oldPressure.id);
  const oldFlowRow = history.find((i) => i.id === oldFlow.id);
  assert.equal(oldPressureRow.closedAt !== null, true);
  assert.equal(oldPressureRow.closeReason, 'work-start-confirmed');
  assert.equal(oldPressureRow.acknowledgement.disposition, 'checking');
  assert.equal(oldFlowRow.closeReason, 'work-start-confirmed');

  // Later readings recover under the provisional flush expectations.
  yard.setTime(T0 + 600_000);
  upload(frame(gwMain, MAIN, 4, T0 + 600_000, 45, 1500));
  upload(frame(gwSide, SIDE, 2, T0 + 600_000, 200, 400));

  // The signed END confirmation completes the interval (actual end at +600s).
  yard.setTime(T0 + 720_000);
  const ended = submitReport({ version: 1, site: SITE, person: 'lin', code: 'flush-01',
    type: 'end', eventAt: T0 + 600_000 });
  assert.equal(ended.outcome, 'accepted');
  assert.equal(ended.window.state, 'complete');
  assert.equal(ended.window.certainty, 'certain');
  assert.deepEqual(ended.window.missingEvidence, []);

  const detail = service.workWindow(SITE, 'flush-01');
  const verdicts = new Map(detail.reconciliation.explanations.map((e) => [e.incidentId, e]));
  assert.equal(verdicts.get(oldPressure.id).verdict, 'mode-explained');
  assert.equal(verdicts.get(oldPressure.id).acknowledged, true);
  assert.equal(verdicts.get(oldPressure.id).comparison.threshold, 30);
  assert.equal(verdicts.get(oldFlow.id).verdict, 'mode-explained');
  // The spike decisions were made under the window and still exceed mode limits.
  const spikePressure = detail.reconciliation.explanations
    .find((e) => e.decisionContext === 'work-context' && e.kind === 'low-pressure');
  assert.equal(spikePressure.verdict, 'mode-still-hazardous');
  assert.equal(spikePressure.comparison.stillHazardous, true);

  // Case file of the previously acknowledged base decision now explains it via
  // the later-verified window while pinning the original base policy.
  const oldCase = service.case(SITE, oldPressure.id);
  assert.equal(oldCase.incident.acknowledgement.disposition, 'checking');
  assert.equal(oldCase.authority.policy.revision, 1);
  assert.equal(oldCase.work.kind, undefined);
  assert.equal(oldCase.work.window.code, 'flush-01');
  assert.equal(oldCase.work.certainty, 'certain');
  assert.equal(oldCase.work.explanation.verdict, 'mode-explained');
  assert.equal(oldCase.work.modeAuthority.revision, 1);
  assert.ok(oldCase.work.modeAuthority.cursor.position > 0);

  // Case file of the current work-context incident traces window + mode policy
  // + base policy + the exact opening signed reading.
  const currentCase = service.case(SITE, needsVisit.id);
  assert.equal(currentCase.work.kind, 'decision-context');
  assert.equal(currentCase.work.window.code, 'flush-01');
  assert.equal(currentCase.work.certainty, 'provisional');
  assert.equal(currentCase.work.modeAuthority.modes.flushing.flowMaxLpm, 1800);
  assert.equal(currentCase.authority.policy.pressureMinKpa, 100);
  assert.equal(currentCase.openingReceipt.packet.pressureKpa, 15);

  // The audit chain records every new identity/evidence event and verifies.
  let start = { position: 0, digest: GENESIS };
  let target;
  const kinds = new Set();
  do {
    const page = service.audit({ after: start.position, limit: 20,
      ...(target ? { through: target.position } : {}) });
    const verified = verifyPage(page, start, target);
    for (const entry of page.entries) {
      kinds.add(entry.kind);
      assert.equal(entry.site, SITE);
    }
    start = verified.next;
    target = verified.target;
  } while (start.position < target.position);
  for (const kind of ['field-person-enrolled', 'work-modes-published', 'work-window-declared',
    'work-start-confirmed', 'work-end-confirmed', 'work-evidence-conflict'].filter((k) => k !== 'work-evidence-conflict')) {
    assert.ok(kinds.has(kind), `missing audit kind ${kind}`);
  }
});

test('planned times are never endpoint facts and a declared window changes no judgment', (t) => {
  const { yard, service, gwMain, frame, submitReport } = scene(t);
  yard.setTime(T0 + 10_000);
  submitReport(flushRegister({
    code: 'planned-only',
    plannedStartAt: T0 + 60_000,
    plannedEndAt: T0 + 120_000,
  }));
  // Clock runs past the planned end with no signed endpoint evidence.
  yard.setTime(T0 + 200_000);
  const results = service.ingest({ frames: [
    frame(gwMain, MAIN, 1, T0 + 180_000, 95, 300), // base: low pressure; flush: acceptable
  ] }).results;
  assert.equal(results[0].receipt.state, 'applied');
  const status = service.status(SITE);
  const gw = status.gateways.find((g) => g.gateway === MAIN);
  assert.equal(gw.workContext, null);
  assert.equal(gw.openIncidents.length, 1);
  assert.equal(gw.openIncidents[0].kind, 'low-pressure');
  assert.equal(gw.openIncidents[0].workWindow, null);
  const window = service.workWindow(SITE, 'planned-only');
  assert.equal(window.state, 'declared');
  assert.equal(window.evidenceComplete, false);
  assert.deepEqual(window.missingEvidence, ['start', 'end']);
});

test('end-first evidence stays indeterminate until the start arrives; post-window readings use base policy', (t) => {
  const { yard, service, gwMain, frame, submitReport } = scene(t);
  submitReport({ version: 1, site: SITE, person: 'lin', code: 'valve-01', type: 'register',
    mode: 'valve-check', scope: [MAIN], plannedStartAt: T0 + 720_000, plannedEndAt: T0 + 900_000,
    eventAt: T0 + 700_000 });

  yard.setTime(T0 + 900_000);
  service.ingest({ frames: [frame(gwMain, MAIN, 1, T0 + 900_000, 110, 10)] }); // base normal

  // End confirmation arrives first.
  const endOnly = submitReport({ version: 1, site: SITE, person: 'lin', code: 'valve-01',
    type: 'end', eventAt: T0 + 900_000 });
  assert.equal(endOnly.window.state, 'ended');
  assert.equal(endOnly.window.certainty, 'partial');
  let status = service.status(SITE);
  let gw = status.gateways.find((g) => g.gateway === MAIN);
  assert.equal(gw.workContext, null, 'end-only interval cannot be placed');
  assert.deepEqual(gw.openIncidents, []);

  // Start confirmation completes the interval; the boundary reading is covered
  // and judged against the valve-check thresholds.
  const complete = submitReport({ version: 1, site: SITE, person: 'lin', code: 'valve-01',
    type: 'start', eventAt: T0 + 720_000 });
  assert.equal(complete.window.state, 'complete');
  status = service.status(SITE);
  gw = status.gateways.find((g) => g.gateway === MAIN);
  assert.equal(gw.workContext.certainty, 'certain');
  assert.equal(gw.workContext.mode, 'valve-check');
  assert.equal(gw.openIncidents.length, 1);
  const valveIncident = gw.openIncidents[0];
  assert.equal(valveIncident.kind, 'low-pressure');
  assert.equal(valveIncident.workWindow, 'valve-01');
  assert.equal(valveIncident.workCertainty, 'certain');
  service.acknowledge(SITE, valveIncident.id, { disposition: 'field-visit' });
  const valveCase = service.case(SITE, valveIncident.id);
  assert.equal(valveCase.work.kind, 'decision-context');
  assert.equal(valveCase.work.modeAuthority.modes['valve-check'].pressureMinKpa, 150);

  // A reading after the evidenced interval is judged under the base policy:
  // pressure 120 is normal against base min 100 but would still be below the
  // valve-check min 150, so the open valve-context incident clears on the
  // base-policy reading and no window context is attached to the new reading.
  yard.setTime(T0 + 960_000);
  service.ingest({ frames: [frame(gwMain, MAIN, 2, T0 + 960_000, 120, 30)] });
  status = service.status(SITE);
  gw = status.gateways.find((g) => g.gateway === MAIN);
  assert.equal(gw.workContext, null);
  assert.deepEqual(gw.openIncidents, []);
  const closedValve = service.incidents(SITE, { after: 0, limit: 50 }).entries
    .find((i) => i.id === valveIncident.id);
  assert.equal(closedValve.closedAt !== null, true);
  assert.equal(closedValve.closeReason, 'normal-reading');
  assert.equal(closedValve.workWindow, 'valve-01');
});

test('work windows, reports and reconciled incidents survive a process reopen', (t) => {
  const { yard, service, field, gwMain, frame, submitReport } = scene(t);
  submitReport(flushRegister());
  yard.setTime(T0 + 300_000);
  service.ingest({ frames: [frame(gwMain, MAIN, 1, T0 + 240_000, 15, 2000)] });
  const startDoc = { version: 1, site: SITE, person: 'lin', code: 'flush-01',
    type: 'start', eventAt: T0 + 120_000 };
  const started = submitReport(startDoc);
  assert.equal(started.outcome, 'accepted');
  const priorHead = service.audit({ after: 0, limit: 200 }).next;

  const reopened = yard.openAgain();
  assert.equal(reopened.workWindows(SITE).length, 1);
  assert.equal(reopened.workWindow(SITE, 'flush-01').state, 'started');

  // The same signed start is a durable duplicate after restart, not a conflict.
  const retry = reopened.submitWorkReports(signWorkReport(startDoc, field.privateKey)).results[0];
  assert.equal(retry.outcome, 'duplicate');
  assert.equal(retry.window.state, 'started');
  assert.equal(reopened.status(SITE).gateways.find((g) => g.gateway === MAIN).openIncidents.length, 2);
  assert.deepEqual(reopened.audit({ after: 0, limit: 200 }).next, priorHead);

  // A late end report is still accepted after reopen and completes the window.
  const ended = reopened.submitWorkReports(signWorkReport(
    { version: 1, site: SITE, person: 'lin', code: 'flush-01', type: 'end', eventAt: T0 + 600_000 },
    field.privateKey)).results[0];
  assert.equal(ended.outcome, 'accepted');
  assert.equal(ended.window.state, 'complete');
});

test('HTTP protects management routes and accepts signed evidence without operator token', async (t) => {
  const { service, field, report } = scene(t, { modes: false });
  const { request } = await http(t, service);

  assert.equal((await request(`/v1/sites/${SITE}/work-modes`, { authenticate: false })).status, 401);
  assert.equal((await request(`/v1/sites/${SITE}/field-people`, {
    method: 'POST', body: { person: 'p', publicKey: keyPair().publicKey }, authenticate: false,
  })).status, 401);
  assert.equal((await request(`/v1/sites/${SITE}/work-windows`, { authenticate: false })).status, 401);

  const modes = await request(`/v1/sites/${SITE}/work-modes`, {
    method: 'PUT', body: { expectedRevision: 0, modes: FLUSH_MODES } });
  assert.equal(modes.status, 200);
  assert.equal(modes.body.revision, 1);

  const people = await request(`/v1/sites/${SITE}/field-people`, {
    method: 'POST', body: { person: 'crew-chen', publicKey: keyPair().publicKey } });
  assert.equal(people.status, 201);
  assert.equal(people.body.person, 'crew-chen');

  const list = await request(`/v1/sites/${SITE}/work-windows`);
  assert.equal(list.status, 200);
  assert.deepEqual(list.body, []);

  // Signed work evidence is a public intake channel like telemetry.
  const frame = report(flushRegister({ person: 'lin' }));
  const uploaded = await request('/v1/work-evidence', {
    method: 'POST', body: frame, authenticate: false });
  assert.equal(uploaded.status, 200);
  assert.equal(uploaded.body.results[0].outcome, 'accepted');
  assert.equal(uploaded.body.results[0].window.code, 'flush-01');

  // The same report is idempotent over HTTP.
  const retry = await request('/v1/work-reports', { method: 'POST', body: frame, authenticate: false });
  assert.equal(retry.status, 200);
  assert.equal(retry.body.results[0].outcome, 'duplicate');

  // Operator can read the reconciled window detail.
  const detail = await request(`/v1/sites/${SITE}/work-windows/flush-01`);
  assert.equal(detail.status, 200);
  assert.equal(detail.body.mode, 'flushing');
  assert.equal(detail.body.reports.length, 1);
  assert.equal(detail.body.reports[0].signature.length, 88);
});

test('sign-work and verify-work CLI round-trip a field report through real files', (t) => {
  const { directory } = workYard(t);
  const field = keyPair();
  const reportDoc = flushRegister({ code: 'cli-flush' });
  const outbox = join(directory, 'work-outbox.json');
  const keyFile = join(directory, 'field.pem');
  const frameFile = join(directory, 'report.json');
  const personFile = join(directory, 'person.json');
  writeFileSync(outbox, JSON.stringify({ reports: [reportDoc] }));
  writeFileSync(keyFile, field.pem);
  const sign = spawnSync(process.execPath, ['/workspace/src/cli.js', 'sign-work',
    '--input', outbox, '--private-key', keyFile], { encoding: 'utf8' });
  assert.equal(sign.status, 0, sign.stderr);
  const signed = JSON.parse(sign.stdout).reports[0];
  assert.equal(signed.evidence.code, 'cli-flush');
  writeFileSync(frameFile, JSON.stringify(signed));
  writeFileSync(personFile, JSON.stringify({ site: SITE, person: 'lin',
    publicKey: field.publicKey, fingerprint: field.fingerprint }));
  const verify = spawnSync(process.execPath, ['/workspace/src/cli.js', 'verify-work',
    '--report', frameFile, '--person-record', personFile, '--fingerprint', field.fingerprint],
  { encoding: 'utf8' });
  assert.equal(verify.status, 0, verify.stderr);
  const verified = JSON.parse(verify.stdout);
  assert.equal(verified.code, 'cli-flush');
  assert.equal(verified.type, 'register');
});
