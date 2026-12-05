import { missing, requireThat } from '../errors.js';
import { appendAudit } from '../ledger/chain.js';
import { exact } from '../wire/shape.js';
import { publicIncident } from './incidents.js';

const dispositions = ['checking', 'field-visit'];

export function acknowledgement(value) {
  exact(value, ['disposition'], 'acknowledgement');
  requireThat(dispositions.includes(value.disposition), 'invalid_disposition',
    'Use checking or field-visit');
  return value.disposition;
}

export function acknowledge(q, site, incidentId, disposition, now) {
  const row = q.get('SELECT * FROM incidents WHERE site = ? AND id = ?', site, incidentId);
  if (!row) {
    throw missing('Incident');
  }
  if (row.acknowledgement === disposition) {
    return publicIncident(row);
  }
  requireThat(row.closed_at === null, 'incident_closed', 'Incident is already closed', 409);
  requireThat(row.acknowledgement === null, 'incident_acknowledged',
    'Incident already has a recorded acknowledgement', 409);
  const updated = q.get(`
    UPDATE incidents SET acknowledged_at = ?, acknowledgement = ? WHERE id = ? RETURNING *`,
  now, disposition, row.id);
  appendAudit(q, { at: now, site, kind: 'incident-acknowledged',
    details: { incident: row.id, gateway: row.gateway, disposition } });
  return publicIncident(updated);
}
