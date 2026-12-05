import { DatabaseSync } from 'node:sqlite';
import { SCHEMA, VERSION, MIGRATION_1_TO_2 } from './schema.js';

export function openDatabase(filename) {
  const db = new DatabaseSync(filename);
  try {
    db.exec('PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;');
    const version = db.prepare('PRAGMA user_version').get().user_version;
    if (version > VERSION) {
      throw new Error(`Unsupported database schema ${version}`);
    }
    db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;');
    if (version === 0) {
      transaction(db, () => db.exec(`${SCHEMA} PRAGMA user_version = ${VERSION};`));
    } else if (version === 1) {
      transaction(db, () => db.exec(`${MIGRATION_1_TO_2} PRAGMA user_version = ${VERSION};`));
    }
    return db;
  } catch (error) {
    db.close();
    throw error;
  }
}

export function transaction(db, callback, mode = 'IMMEDIATE') {
  db.exec(mode === 'IMMEDIATE' ? 'BEGIN IMMEDIATE' : 'BEGIN');
  try {
    const result = callback();
    if (result && typeof result.then === 'function') {
      throw new TypeError('Database transaction must be synchronous');
    }
    db.exec('COMMIT');
    return result;
  } catch (error) {
    try {
      db.exec('ROLLBACK');
    } catch (rollbackError) {
      throw new AggregateError([error, rollbackError], 'Database rollback failed');
    }
    throw error;
  }
}

export function queries(db) {
  const statements = new Map();
  function prepare(sql) {
    if (!statements.has(sql)) {
      statements.set(sql, db.prepare(sql));
    }
    return statements.get(sql);
  }
  return {
    get: (sql, ...parameters) => prepare(sql).get(...parameters),
    all: (sql, ...parameters) => prepare(sql).all(...parameters),
    run: (sql, ...parameters) => prepare(sql).run(...parameters),
    write: (callback) => transaction(db, callback),
    read: (callback) => transaction(db, callback, 'DEFERRED'),
  };
}
