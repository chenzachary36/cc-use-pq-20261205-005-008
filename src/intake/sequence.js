import { appendAudit } from '../ledger/chain.js';
import { authenticate } from '../trust/registry.js';
import { applyReading } from '../watch/incidents.js';
import { lookupSite } from '../watch/policy.js';
import { FUTURE_SKEW_MS, REORDER_WINDOW } from '../wire/packet.js';
import { eventForFrame, frameRow, publicReceipt, retainFrame } from './receipts.js';

function identity(data) {
  const { gateway, epoch, sequence } = data;
  return { gateway, epoch, sequence };
}

function denied(data, outcome) {
  return { ...identity(data), outcome };
}

function drain(q, data, contiguous, now) {
  const site = lookupSite(q, data.site);
  const { gateway, epoch } = data;
  let cursor = contiguous;
  while (true) {
    const row = frameRow(q, gateway, epoch, cursor + 1);
    if (row?.state !== 'held') {
      break;
    }
    const reason = applyReading(q, site, JSON.parse(row.packet_json), now);
    const settled = q.get(`
      UPDATE frames SET state = ?, reason = ? WHERE gateway = ? AND epoch = ? AND sequence = ?
      RETURNING *`, reason ? 'ignored' : 'applied', reason, gateway, epoch, row.sequence);
    eventForFrame(q, settled, 'frame-settled', now);
    cursor = row.sequence;
  }
  if (cursor !== contiguous) {
    q.run('UPDATE epochs SET contiguous = ? WHERE gateway = ? AND number = ?', cursor, gateway, epoch);
  }
}

function accept(q, frame, now) {
  const { data, digest } = frame;
  const trust = authenticate(q, frame);
  if (!trust) {
    return denied(data, 'denied');
  }
  const { gateway, epoch, sequence } = data;
  const existing = frameRow(q, gateway, epoch, sequence);
  if (existing?.digest === digest) {
    return { ...identity(data), outcome: 'duplicate', receipt: true };
  }
  if (trust.replayOnly) {
    return denied(data, 'epoch-retired');
  }
  if (existing) {
    appendAudit(q, { at: now, kind: 'sequence-conflict', site: data.site, details: {
      ...identity(data), retainedDigest: existing.digest, rejectedDigest: digest,
    } });
    return denied(data, 'sequence-conflict');
  }
  if (data.observedAt > now + FUTURE_SKEW_MS) {
    return denied(data, 'future-observation');
  }
  if (sequence <= trust.contiguous || sequence > trust.contiguous + REORDER_WINDOW) {
    return denied(data, 'outside-window');
  }
  retainFrame(q, frame, now);
  if (sequence === trust.contiguous + 1) {
    drain(q, data, trust.contiguous, now);
  }
  return { ...identity(data), outcome: 'accepted', receipt: true };
}

export function ingestBatch(q, frames, now) {
  return q.write(() => {
    const outcomes = frames.map((frame) => accept(q, frame, now));
    return { results: outcomes.map(({ receipt, ...result }) => {
      if (!receipt) {
        return result;
      }
      const row = frameRow(q, result.gateway, result.epoch, result.sequence);
      return { ...result, receipt: publicReceipt(row) };
    }) };
  });
}
