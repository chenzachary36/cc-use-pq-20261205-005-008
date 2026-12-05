import { requireThat } from '../errors.js';
import { sha256 } from '../wire/packet.js';
import { exact, hexDigest, id, integer, list, MAX_TIME } from '../wire/shape.js';

export const GENESIS = '0'.repeat(64);
export const PAGE_LIMIT = 200;
const DOMAIN = 'fieldlink.audit.v1';

function canonical(value) {
  if (Array.isArray(value)) {
    return `[${value.map(canonical).join(',')}]`;
  }
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).sort().map((key) =>
      `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

function entryDigest(entry) {
  return sha256(canonical([
    DOMAIN, entry.position, entry.at, entry.kind, entry.site, entry.details, entry.previous,
  ]));
}

function point(row) {
  return row ? { position: row.position, digest: row.digest } : { position: 0, digest: GENESIS };
}

function cursor(value, name) {
  exact(value, ['position', 'digest'], name);
  const position = integer(value.position, `${name}.position`, 0, Number.MAX_SAFE_INTEGER);
  const digest = hexDigest(value.digest, `${name}.digest`);
  requireThat(position !== 0 || digest === GENESIS, 'invalid_cursor', 'Invalid genesis cursor');
  return { position, digest };
}

function equalPoint(left, right) {
  return left.position === right.position && left.digest === right.digest;
}

export function appendAudit(q, { at, kind, site, details }) {
  const head = point(q.get('SELECT position, digest FROM audit ORDER BY position DESC LIMIT 1'));
  const entry = { position: head.position + 1, at, kind, site, details, previous: head.digest };
  const digest = entryDigest(entry);
  q.run('INSERT INTO audit VALUES (?, ?, ?, ?, ?, ?, ?)',
    entry.position, at, kind, site, canonical(details), entry.previous, digest);
  return { position: entry.position, digest };
}

function entryFromRow(row) {
  return {
    position: row.position,
    at: row.at,
    kind: row.kind,
    site: row.site,
    details: JSON.parse(row.details),
    previous: row.previous,
    digest: row.digest,
  };
}

export function auditPage(q, { after, limit, through }) {
  return q.read(() => {
    const start = point(q.get('SELECT position, digest FROM audit WHERE position = ?', after));
    requireThat(start.position === after, 'unknown_cursor', 'Audit start is absent', 409);
    const target = through === undefined
      ? point(q.get('SELECT position, digest FROM audit ORDER BY position DESC LIMIT 1'))
      : point(q.get('SELECT position, digest FROM audit WHERE position = ?', through));
    requireThat(through === undefined || target.position === through,
      'unknown_cursor', 'Audit end is absent', 409);
    requireThat(target.position >= after, 'invalid_range', 'Audit end precedes start');
    const entries = q.all(`
      SELECT * FROM audit WHERE position > ? AND position <= ?
      ORDER BY position LIMIT ?`, after, target.position, limit).map(entryFromRow);
    const next = entries.length > 0 ? point(entries.at(-1)) : start;
    return { start, target, entries, next, complete: equalPoint(next, target) };
  });
}

export function verifyPage(page, trustedStart, trustedTarget = undefined) {
  const start = cursor(trustedStart, 'trustedStart');
  exact(page, ['start', 'target', 'entries', 'next', 'complete'], 'page');
  requireThat(equalPoint(cursor(page.start, 'start'), start),
    'audit_anchor_mismatch', 'Page does not start at the trusted cursor');
  const target = cursor(page.target, 'target');
  requireThat(target.position >= start.position,
    'invalid_range', 'Audit target precedes the start');
  if (trustedTarget !== undefined) {
    requireThat(equalPoint(target, cursor(trustedTarget, 'trustedTarget')),
      'audit_target_mismatch', 'Page changed the expected target');
  }
  let previous = start;
  for (const entry of list(page.entries, 'entries', 0, PAGE_LIMIT)) {
    exact(entry, ['position', 'at', 'kind', 'site', 'details', 'previous', 'digest'], 'entry');
    integer(entry.position, 'position', 1, Number.MAX_SAFE_INTEGER);
    integer(entry.at, 'at', 1, MAX_TIME);
    id(entry.kind, 'kind');
    id(entry.site, 'site');
    requireThat(entry.position === previous.position + 1 && entry.previous === previous.digest,
      'audit_discontinuity', 'Audit entries are not contiguous');
    requireThat(entry.digest === entryDigest(entry),
      'audit_digest_mismatch', 'Audit entry content changed');
    previous = point(entry);
  }
  requireThat(previous.position <= target.position && equalPoint(cursor(page.next, 'next'), previous),
    'invalid_cursor', 'Page continuation does not match its content');
  const complete = equalPoint(previous, target);
  requireThat(page.complete === complete && (complete || previous.position < target.position),
    'audit_target_mismatch', 'Page does not reach the claimed target');
  requireThat(complete || previous.position > start.position,
    'audit_no_progress', 'Non-terminal page did not advance');
  return { next: previous, target, complete };
}
