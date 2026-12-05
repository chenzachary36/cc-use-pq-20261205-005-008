import { REORDER_WINDOW } from '../wire/packet.js';
import { MAX_ORDINAL } from '../wire/shape.js';
import { lookupGateway } from '../trust/registry.js';

function missingRanges(contiguous, held) {
  const gaps = [];
  let next = contiguous + 1;
  for (const row of held) {
    if (row.sequence > next) {
      gaps.push({ from: next, through: row.sequence - 1 });
    }
    next = row.sequence + 1;
  }
  return gaps;
}

export function gatewayProgress(q, gateway, now) {
  return q.read(() => {
    const registered = lookupGateway(q, gateway);
    const epoch = q.get('SELECT * FROM epochs WHERE gateway = ? AND number = ?', gateway, registered.epoch);
    const held = q.all(`
      SELECT sequence, received_at FROM frames
      WHERE gateway = ? AND epoch = ? AND state = 'held' ORDER BY sequence`, gateway, registered.epoch);
    const observedThrough = held.at(-1)?.sequence ?? epoch.contiguous;
    const oldest = held.reduce((age, row) => Math.max(age, now - row.received_at), 0);
    return {
      site: registered.site,
      gateway,
      epoch: registered.epoch,
      enabled: Boolean(registered.enabled),
      contiguous: epoch.contiguous,
      windowEnd: registered.enabled ? Math.min(MAX_ORDINAL, epoch.contiguous + REORDER_WINDOW) : null,
      observedThrough,
      held: held.map((row) => ({ sequence: row.sequence, receivedAt: row.received_at })),
      gaps: missingRanges(epoch.contiguous, held),
      oldestHeldAgeMs: held.length ? oldest : null,
      evaluatedAt: now,
    };
  });
}
