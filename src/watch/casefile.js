import { missing } from '../errors.js';
import { lookupReceipt } from '../intake/receipts.js';
import { publicIncident } from './incidents.js';

function event(q, site, kind, id) {
  const row = q.get(`
    SELECT position, at, digest, previous, details FROM audit
    WHERE site = ? AND kind = ? AND json_extract(details, '$.incident') = ?
    ORDER BY position DESC LIMIT 1`, site, kind, id);
  if (!row) {
    return null;
  }
  return {
    at: row.at,
    cursor: { position: row.position, digest: row.digest },
    previousDigest: row.previous,
    details: JSON.parse(row.details),
  };
}

function historicalPolicy(q, site, revision) {
  const kind = revision === 1 ? 'site-created' : 'policy-changed';
  const row = q.get(`
    SELECT position, digest, details FROM audit
    WHERE site = ? AND kind = ? AND json_extract(details, '$.revision') = ?
    ORDER BY position LIMIT 1`, site, kind, revision);
  if (!row) {
    throw new Error('Incident decision refers to an absent policy revision');
  }
  return {
    policy: JSON.parse(row.details),
    cursor: { position: row.position, digest: row.digest },
  };
}

export function caseFile(q, site, incidentId) {
  return q.read(() => {
    const row = q.get('SELECT * FROM incidents WHERE site = ? AND id = ?', site, incidentId);
    if (!row) {
      throw missing('Incident');
    }
    const opening = event(q, site, 'incident-opened', row.id);
    const acknowledgement = event(q, site, 'incident-acknowledged', row.id);
    const closure = event(q, site, 'incident-closed', row.id);
    if (!opening || Boolean(acknowledgement) !== (row.acknowledged_at !== null) ||
        Boolean(closure) !== (row.closed_at !== null)) {
      throw new Error('Incident state and audit history disagree');
    }
    return {
      site,
      incident: publicIncident(row),
      authority: historicalPolicy(q, site, row.policy_rev),
      openingReceipt: lookupReceipt(q, {
        gateway: row.gateway,
        epoch: row.open_epoch,
        sequence: row.open_seq,
      }),
      evidence: { opening, acknowledgement, closure },
    };
  });
}
