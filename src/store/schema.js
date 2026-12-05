export const VERSION = 2;

export const SCHEMA = `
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
  acknowledgement TEXT,
  work_window TEXT,
  work_mode TEXT,
  mode_policy_rev INTEGER,
  work_certainty TEXT
) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS one_open_incident
ON incidents(gateway, kind) WHERE closed_at IS NULL;
CREATE INDEX IF NOT EXISTS incidents_by_site ON incidents(site, id);
CREATE INDEX IF NOT EXISTS incidents_by_work_window ON incidents(site, work_window);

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

CREATE TABLE IF NOT EXISTS site_work_modes (
  site TEXT PRIMARY KEY REFERENCES sites(id),
  revision INTEGER NOT NULL,
  modes_json TEXT NOT NULL,
  updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS field_people (
  site TEXT NOT NULL REFERENCES sites(id),
  person TEXT NOT NULL,
  public_key TEXT NOT NULL UNIQUE,
  display_name TEXT,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (site, person)
) STRICT;

CREATE TABLE IF NOT EXISTS work_windows (
  site TEXT NOT NULL REFERENCES sites(id),
  code TEXT NOT NULL,
  mode TEXT NOT NULL,
  mode_rev INTEGER,
  scope_json TEXT NOT NULL,
  planned_start_at INTEGER,
  planned_end_at INTEGER,
  state TEXT NOT NULL CHECK (state IN ('declared', 'started', 'ended', 'complete')),
  actor_kind TEXT NOT NULL CHECK (actor_kind IN ('field', 'operator')),
  actor_id TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  start_at INTEGER,
  start_report_id INTEGER,
  start_received_at INTEGER,
  end_at INTEGER,
  end_report_id INTEGER,
  end_received_at INTEGER,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (site, code)
) STRICT;
CREATE INDEX IF NOT EXISTS work_windows_by_site ON work_windows(site, updated_at);

CREATE TABLE IF NOT EXISTS work_reports (
  id INTEGER PRIMARY KEY,
  site TEXT NOT NULL REFERENCES sites(id),
  code TEXT NOT NULL,
  person TEXT NOT NULL,
  type TEXT NOT NULL CHECK (type IN ('register', 'start', 'end')),
  digest TEXT NOT NULL UNIQUE,
  payload_json TEXT NOT NULL,
  signature TEXT NOT NULL,
  event_at INTEGER NOT NULL,
  received_at INTEGER NOT NULL,
  UNIQUE (site, code, type),
  FOREIGN KEY (site, code) REFERENCES work_windows(site, code),
  FOREIGN KEY (site, person) REFERENCES field_people(site, person)
) STRICT;
`;

// Schema upgrades for databases created by the frozen initial project (user_version 1).
export const MIGRATION_1_TO_2 = `
CREATE TABLE IF NOT EXISTS site_work_modes (
  site TEXT PRIMARY KEY REFERENCES sites(id),
  revision INTEGER NOT NULL,
  modes_json TEXT NOT NULL,
  updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS field_people (
  site TEXT NOT NULL REFERENCES sites(id),
  person TEXT NOT NULL,
  public_key TEXT NOT NULL UNIQUE,
  display_name TEXT,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (site, person)
) STRICT;

CREATE TABLE IF NOT EXISTS work_windows (
  site TEXT NOT NULL REFERENCES sites(id),
  code TEXT NOT NULL,
  mode TEXT NOT NULL,
  mode_rev INTEGER,
  scope_json TEXT NOT NULL,
  planned_start_at INTEGER,
  planned_end_at INTEGER,
  state TEXT NOT NULL CHECK (state IN ('declared', 'started', 'ended', 'complete')),
  actor_kind TEXT NOT NULL CHECK (actor_kind IN ('field', 'operator')),
  actor_id TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  start_at INTEGER,
  start_report_id INTEGER,
  start_received_at INTEGER,
  end_at INTEGER,
  end_report_id INTEGER,
  end_received_at INTEGER,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (site, code)
) STRICT;
CREATE INDEX IF NOT EXISTS work_windows_by_site ON work_windows(site, updated_at);

CREATE TABLE IF NOT EXISTS work_reports (
  id INTEGER PRIMARY KEY,
  site TEXT NOT NULL REFERENCES sites(id),
  code TEXT NOT NULL,
  person TEXT NOT NULL,
  type TEXT NOT NULL CHECK (type IN ('register', 'start', 'end')),
  digest TEXT NOT NULL UNIQUE,
  payload_json TEXT NOT NULL,
  signature TEXT NOT NULL,
  event_at INTEGER NOT NULL,
  received_at INTEGER NOT NULL,
  UNIQUE (site, code, type),
  FOREIGN KEY (site, code) REFERENCES work_windows(site, code),
  FOREIGN KEY (site, person) REFERENCES field_people(site, person)
) STRICT;

ALTER TABLE incidents ADD COLUMN work_window TEXT;
ALTER TABLE incidents ADD COLUMN work_mode TEXT;
ALTER TABLE incidents ADD COLUMN mode_policy_rev INTEGER;
ALTER TABLE incidents ADD COLUMN work_certainty TEXT;
CREATE INDEX IF NOT EXISTS incidents_by_work_window ON incidents(site, work_window);
`;
