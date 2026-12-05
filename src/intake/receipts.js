import { missing } from '../errors.js';
import { appendAudit } from '../ledger/chain.js';

export function frameRow(q, gateway, epoch, sequence) {
  return q.get('SELECT * FROM frames WHERE gateway = ? AND epoch = ? AND sequence = ?',
    gateway, epoch, sequence);
}

export function publicReceipt(row) {
  return {
    gateway: row.gateway,
    epoch: row.epoch,
    sequence: row.sequence,
    digest: row.digest,
    receivedAt: row.received_at,
    state: row.state,
    reason: row.reason,
  };
}

export function lookupReceipt(q, identity) {
  const row = frameRow(q, identity.gateway, identity.epoch, identity.sequence);
  if (!row) {
    throw missing('Receipt');
  }
  return { ...publicReceipt(row), packet: JSON.parse(row.packet_json), signature: row.signature };
}

export function eventForFrame(q, row, kind, now) {
  const { site } = JSON.parse(row.packet_json);
  const details = publicReceipt(row);
  appendAudit(q, { at: now, kind, site, details });
}

export function retainFrame(q, frame, now) {
  const { data, signature, digest } = frame;
  const row = q.get(`
    INSERT INTO frames(gateway, epoch, sequence, digest, packet_json, signature, received_at, state)
    VALUES (?, ?, ?, ?, ?, ?, ?, 'held') RETURNING *`,
  data.gateway, data.epoch, data.sequence, digest, JSON.stringify(data), signature, now);
  eventForFrame(q, row, 'frame-retained', now);
  return row;
}

export function discardHeld(q, gateway, epoch, now, reason) {
  const held = q.all(`SELECT * FROM frames WHERE gateway = ? AND epoch = ? AND state = 'held'
    ORDER BY sequence`, gateway, epoch);
  for (const row of held) {
    const discarded = q.get(`
      UPDATE frames SET state = 'discarded', reason = ?
      WHERE gateway = ? AND epoch = ? AND sequence = ? RETURNING *`, reason, gateway, epoch, row.sequence);
    eventForFrame(q, discarded, 'frame-discarded', now);
  }
}
