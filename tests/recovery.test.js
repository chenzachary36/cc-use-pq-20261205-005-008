import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { createService } from '../src/service.js';
import { GATEWAY, setup, SITE, submit, TIME } from './support.js';

test('failed downstream auditing rolls back frame, frontier and incident together across process reopen', (t) => {
  const { credentials, service, yard } = setup(t);
  const delayed = credentials.frame(2, { flowLpm: 800 });
  submit(service, delayed);
  const prior = service.audit({ after: 0, limit: 200 }).next;
  const inspector = new DatabaseSync(yard.database);
  t.after(() => inspector.close());
  inspector.exec(`
    CREATE TRIGGER stop_settle BEFORE INSERT ON audit
    WHEN NEW.kind = 'frame-settled'
    BEGIN SELECT RAISE(ABORT, 'simulated audit write failure'); END;
  `);
  const missing = credentials.frame(1, { pressureKpa: 44 });
  assert.throws(() => submit(service, missing), /simulated audit write failure/);
  inspector.exec('DROP TRIGGER stop_settle');

  const recovered = yard.openAgain();
  assert.throws(() => recovered.receipt(GATEWAY, 1, 1), { code: 'not_found' });
  assert.equal(recovered.receipt(GATEWAY, 1, 2).state, 'held');
  assert.equal(recovered.progress(GATEWAY).contiguous, 0);
  assert.deepEqual(recovered.audit({ after: 0, limit: 200 }).next, prior);
  assert.equal(recovered.status(SITE).gateways[0].latest, null);
  assert.deepEqual(recovered.incidents(SITE, { after: 0, limit: 8 }).entries, []);

  const retried = submit(recovered, missing)[0];
  assert.equal(retried.receipt.state, 'applied');
  const final = recovered.status(SITE);
  assert.equal(final.gateways[0].contiguous, 2);
  assert.equal(final.gateways[0].latest.sequence, 2);
  assert.equal(final.gateways[0].openIncidents[0].kind, 'high-flow');
  assert.equal(recovered.receipt(GATEWAY, 1, 2).digest, submit(recovered, delayed)[0].receipt.digest);
});

test('independent connections observe durable duplicate handling and correctly release gaps', (t) => {
  const { yard, credentials, service } = setup(t);
  const other = createService({ database: yard.database, clock: () => TIME + 1001 });
  t.after(() => other.close());
  const frame = credentials.frame(2, { pressureKpa: 30 });
  const retained = submit(service, frame)[0].receipt;
  assert.equal(retained.state, 'held');
  assert.equal(submit(other, frame)[0].outcome, 'duplicate');
  submit(other, credentials.frame(1));
  const current = service.receipt(GATEWAY, 1, 2);
  assert.equal(current.state, 'applied');
  assert.equal(current.receivedAt, retained.receivedAt);
  assert.equal(service.status(SITE).gateways[0].openIncidents[0].openedBy.sequence, 2);
  const history = service.audit({ after: 0, limit: 200 }).entries;
  assert.equal(history.filter((event) => event.kind === 'frame-retained').length, 2);
  assert.equal(history.filter((event) => event.kind === 'frame-settled').length, 2);
});

test('opening a newer unsupported schema leaves the existing database intact', (t) => {
  const { yard } = setup(t);
  const inspector = new DatabaseSync(yard.database);
  t.after(() => inspector.close());
  inspector.exec('PRAGMA user_version = 99');
  assert.throws(() => createService({ database: yard.database }), /Unsupported database schema 99/);
  assert.equal(inspector.prepare('PRAGMA user_version').get().user_version, 99);
  assert.equal(inspector.prepare('SELECT count(*) AS total FROM gateways').get().total, 1);
});
