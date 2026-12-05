import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateKeyPairSync } from 'node:crypto';
import { createService } from '../src/service.js';

// Exact schema of the frozen initial project (user_version 1).
const V1_SCHEMA = `
CREATE TABLE IF NOT EXISTS sites (
  id TEXT PRIMARY KEY,
  policy_rev INTEGER NOT NULL DEFAULT 1,
  pressure_min INTEGER NOT NULL,
  flow_max INTEGER NOT NULL,
  freshness_ms INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS gateways (
  id TEXT PRIMARY KEY,
  site TEXT NOT NULL REFERENCES sites(id),
  epoch INTEGER NOT NULL,
  enabled INTEGER NOT NULL CHECK (enabled IN (0, 1))
) STRICT;
CREATE INDEX IF NOT EXISTS gateways_by_site ON gateways(site, id);
CREATE TABLE IF NOT EXISTS epochs (
  gateway TEXT NOT NULL REFERENCES gateways(id),
  number INTEGER NOT NULL,
  public_key TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL CHECK (status IN ('active', 'retired', 'revoked')),
  contiguous INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (gateway, number)
) STRICT;
CREATE TABLE IF NOT EXISTS frames (
  gateway TEXT NOT NULL,
  epoch INTEGER NOT NULL,
  sequence INTEGER NOT NULL,
  digest TEXT NOT NULL,
  packet_json TEXT NOT NULL,
  signature TEXT NOT NULL,
  received_at INTEGER NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('held', 'applied', 'ignored', 'discarded')),
  reason TEXT,
  PRIMARY KEY (gateway, epoch, sequence),
  FOREIGN KEY (gateway, epoch) REFERENCES epochs(gateway, number)
) STRICT;
CREATE TABLE IF NOT EXISTS latest (
  gateway TEXT PRIMARY KEY REFERENCES gateways(id),
  epoch INTEGER NOT NULL,
  sequence INTEGER NOT NULL,
  observed_at INTEGER NOT NULL,
  pressure INTEGER NOT NULL,
  flow INTEGER NOT NULL,
  FOREIGN KEY (gateway, epoch, sequence) REFERENCES frames(gateway, epoch, sequence)
) STRICT;
CREATE TABLE IF NOT EXISTS incidents (
  id INTEGER PRIMARY KEY,
  site TEXT NOT NULL REFERENCES sites(id),
  gateway TEXT NOT NULL REFERENCES gateways(id),
  kind TEXT NOT NULL CHECK (kind IN ('low-pressure', 'high-flow')),
  policy_rev INTEGER NOT NULL,
  open_at INTEGER NOT NULL,
  open_epoch INTEGER NOT NULL,
  open_seq INTEGER NOT NULL,
  last_observed INTEGER NOT NULL,
  closed_at INTEGER,
  close_reason TEXT,
  acknowledged_at INTEGER,
  acknowledgement TEXT
) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS one_open_incident
ON incidents(gateway, kind) WHERE closed_at IS NULL;
CREATE INDEX IF NOT EXISTS incidents_by_site ON incidents(site, id);
CREATE TABLE IF NOT EXISTS audit (
  position INTEGER PRIMARY KEY,
  at INTEGER NOT NULL,
  kind TEXT NOT NULL,
  site TEXT NOT NULL REFERENCES sites(id),
  details TEXT NOT NULL,
  previous TEXT NOT NULL,
  digest TEXT NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS audit_by_event ON audit(site, kind, position);
`;

test('a frozen v1 database upgrades to the work-window schema without losing data', (t) => {
  const directory = mkdtempSync(join(tmpdir(), 'fieldlink-migrate-'));
  const database = join(directory, 'v1.sqlite');
  t.after(() => rmSync(directory, { recursive: true, force: true }));

  const raw = new DatabaseSync(database);
  raw.exec('PRAGMA foreign_keys = ON;');
  raw.exec(V1_SCHEMA);
  raw.exec('PRAGMA user_version = 1;');
  raw.exec(`INSERT INTO sites(id, policy_rev, pressure_min, flow_max, freshness_ms)
    VALUES ('old-site', 1, 100, 500, 3000)`);
  raw.exec(`INSERT INTO gateways(id, site, epoch, enabled) VALUES ('old-gw','old-site',1,1)`);
  raw.exec(`INSERT INTO epochs(gateway, number, public_key, status, contiguous)
    VALUES ('old-gw',1,'MCowBQYDK2VwAyEAplaceholderplaceholderplaceholderplaceholder=','active',0)`);
  raw.exec(`INSERT INTO incidents(site, gateway, kind, policy_rev, open_at, open_epoch, open_seq, last_observed)
    VALUES ('old-site','old-gw','low-pressure',1,1000,1,1,1000)`);
  raw.close();

  const service = createService({ database, clock: () => 5000 });
  t.after(() => service.close());

  const inspector = new DatabaseSync(database);
  t.after(() => inspector.close());
  assert.equal(inspector.prepare('PRAGMA user_version').get().user_version, 2);

  // Old incident remains readable with the new work columns defaulting to null.
  const page = service.incidents('old-site', { after: 0, limit: 10 });
  assert.equal(page.entries.length, 1);
  assert.equal(page.entries[0].id, 1);
  assert.equal(page.entries[0].workWindow, null);

  const status = service.status('old-site');
  assert.equal(status.site, 'old-site');
  assert.deepEqual(status.workModes, { revision: 0, modes: {} });
  assert.deepEqual(status.workWindows, []);

  // New feature tables are live after the migration.
  const pair = generateKeyPairSync('ed25519');
  const publicKey = pair.publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
  const person = service.enrollFieldPerson('old-site', { person: 'crew', publicKey });
  assert.equal(person.person, 'crew');
  const modes = service.publishWorkModes('old-site', {
    expectedRevision: 0,
    modes: { flushing: { pressureMinKpa: 30, flowMaxLpm: 1800 } },
  });
  assert.equal(modes.revision, 1);
});

test('a database with a future schema version is still refused', (t) => {
  const directory = mkdtempSync(join(tmpdir(), 'fieldlink-future-'));
  const database = join(directory, 'future.sqlite');
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const inspector = new DatabaseSync(database);
  inspector.exec('PRAGMA user_version = 99;');
  inspector.close();
  assert.throws(() => createService({ database }), /Unsupported database schema 99/);
});
