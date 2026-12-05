import { auditPage, appendAudit } from './ledger/chain.js';
import { gatewayProgress } from './intake/progress.js';
import { discardHeld, lookupReceipt } from './intake/receipts.js';
import { ingestBatch } from './intake/sequence.js';
import { openDatabase, queries } from './store/database.js';
import { enrollGateway, enrollment, historicalKey, revocation, revokeKey, rotateKey, rotation } from './trust/registry.js';
import { acknowledge, acknowledgement } from './watch/acknowledgements.js';
import { caseFile } from './watch/casefile.js';
import { incidentPage, siteStatus } from './watch/coverage.js';
import { reevaluateSite, resetCoverage } from './watch/incidents.js';
import { changeRequest, insertSite, lookupSite, publicPolicy, replacePolicy, sitePolicy } from './watch/policy.js';
import {
  acceptWorkReports,
  enrollFieldPerson as enrollFieldPersonRecord,
  fieldPersonEnrollment,
  listFieldPeople as listFieldPeopleRecords,
  lookupFieldPerson as lookupFieldPersonRecord,
  publicFieldPerson as publicFieldPersonRecord,
  listWindows as listWindowRecords,
  publishWorkModes as publishWorkModesRecord,
  publicWindow,
  registerWindowOperator,
  reevaluateWorkModes,
  windowDeclaration,
  windowDetail as windowDetailRecord,
  workModesRequest,
  workModesRow,
  publicWorkModes,
} from './watch/work.js';
import { Fault } from './errors.js';
import { parseBatch } from './wire/packet.js';
import { parseWorkSubmission } from './wire/work.js';
import { id, integer, MAX_ORDINAL, MAX_TIME } from './wire/shape.js';

export function createService({ database, clock = Date.now }) {
  const db = openDatabase(database);
  const q = queries(db);
  const now = () => integer(clock(), 'server time', 1, MAX_TIME);
  return {
    createSite(siteId, value) {
      const site = id(siteId, 'site');
      const policy = sitePolicy(value);
      return q.write(() => {
        const at = now();
        const result = publicPolicy(insertSite(q, site, policy));
        appendAudit(q, { at, site, kind: 'site-created', details: result });
        return { site, policy: result };
      });
    },
    changePolicy(siteId, value) {
      const site = id(siteId, 'site');
      const request = changeRequest(value);
      return q.write(() => {
        const at = now();
        const row = replacePolicy(q, lookupSite(q, site), request);
        const policy = publicPolicy(row);
        appendAudit(q, { at, site, kind: 'policy-changed', details: policy });
        reevaluateSite(q, row, at);
        return { site, policy };
      });
    },
    enroll(value) {
      const request = enrollment(value);
      return q.write(() => enrollGateway(q, request, now()));
    },
    rotate(gatewayId, value) {
      const gateway = id(gatewayId, 'gateway');
      const request = rotation(value);
      return q.write(() => {
        const at = now();
        const { before, after } = rotateKey(q, gateway, request, at);
        discardHeld(q, gateway, before.epoch, at, 'key-rotated');
        resetCoverage(q, gateway, at, 'key-rotated');
        return after;
      });
    },
    revoke(gatewayId, value) {
      const gateway = id(gatewayId, 'gateway');
      const expectedEpoch = revocation(value);
      return q.write(() => {
        const at = now();
        const { before, after, changed } = revokeKey(q, gateway, expectedEpoch, at);
        if (changed) {
          discardHeld(q, gateway, before.epoch, at, 'key-revoked');
          resetCoverage(q, gateway, at, 'key-revoked');
        }
        return after;
      });
    },
    ingest(value) {
      return ingestBatch(q, parseBatch(value), now());
    },
    status(site) {
      return siteStatus(q, id(site, 'site'), now());
    },
    incidents(site, page) {
      return incidentPage(q, id(site, 'site'), page);
    },
    case(site, incidentId) {
      return caseFile(q, id(site, 'site'), integer(incidentId, 'incident', 1, Number.MAX_SAFE_INTEGER));
    },
    acknowledge(siteId, incidentId, value) {
      const site = id(siteId, 'site');
      const incident = integer(incidentId, 'incident', 1, Number.MAX_SAFE_INTEGER);
      const disposition = acknowledgement(value);
      return q.write(() => acknowledge(q, site, incident, disposition, now()));
    },
    enrollFieldPerson(siteId, value) {
      const site = id(siteId, 'site');
      const request = fieldPersonEnrollment(value);
      return q.write(() => enrollFieldPersonRecord(q, site, request, now()));
    },
    enrollFieldPersonGlobal(value) {
      const request = fieldPersonEnrollment(value);
      if (!request.site) {
        throw new Fault(400, 'invalid_shape', 'Global field-person enrollment requires site');
      }
      return q.write(() => enrollFieldPersonRecord(q, request.site, request, now()));
    },
    fieldPeople(siteId) {
      return q.read(() => listFieldPeopleRecords(q, id(siteId, 'site')));
    },
    fieldPerson(siteId, personId) {
      return q.read(() => {
        const site = id(siteId, 'site');
        const person = id(personId, 'person');
        return publicFieldPersonRecord(lookupFieldPersonRecord(q, site, person));
      });
    },
    publishWorkModes(siteId, value) {
      const site = id(siteId, 'site');
      const request = workModesRequest(value);
      return q.write(() => {
        const at = now();
        const siteRow = lookupSite(q, site);
        const doc = publishWorkModesRecord(q, siteRow, request, at);
        // Mode threshold publication only re-judges gateways whose current
        // reading is actually covered by a confirmed/provisional window.
        reevaluateWorkModes(q, siteRow, at);
        return { site, ...doc };
      });
    },
    workModes(siteId) {
      return q.read(() => {
        const site = id(siteId, 'site');
        lookupSite(q, site);
        return { site, ...publicWorkModes(workModesRow(q, site)) };
      });
    },
    registerWorkWindow(siteId, value) {
      const site = id(siteId, 'site');
      const request = windowDeclaration(value);
      return q.write(() => {
        const siteRow = lookupSite(q, site);
        const row = registerWindowOperator(q, siteRow, request, now());
        return publicWindow(row);
      });
    },
    workWindows(siteId) {
      return q.read(() => listWindowRecords(q, id(siteId, 'site')));
    },
    workWindow(siteId, code) {
      const site = id(siteId, 'site');
      const windowCode = id(code, 'window code');
      return windowDetailRecord(q, site, windowCode);
    },
    submitWorkReports(value) {
      const frames = parseWorkSubmission(value);
      return acceptWorkReports(q, frames, now());
    },
    progress(gateway) {
      return gatewayProgress(q, id(gateway, 'gateway'), now());
    },
    key(gateway, epoch) {
      return historicalKey(q, id(gateway, 'gateway'), integer(epoch, 'epoch', 1, MAX_ORDINAL));
    },
    receipt(gateway, epoch, sequence) {
      return lookupReceipt(q, {
        gateway: id(gateway, 'gateway'),
        epoch: integer(epoch, 'epoch', 1, MAX_ORDINAL),
        sequence: integer(sequence, 'sequence', 1, MAX_ORDINAL),
      });
    },
    audit(page) {
      return auditPage(q, page);
    },
    close() {
      db.close();
    },
  };
}
