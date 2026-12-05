import { missing, requireThat } from '../errors.js';
import { PAGE_LIMIT } from '../ledger/chain.js';
import { MAX_ORDINAL } from '../wire/shape.js';

function parameter(value, name, upper, lower = 0) {
  requireThat(typeof value === 'string' && /^(0|[1-9][0-9]*)$/.test(value),
    'invalid_parameter', `${name} must be a decimal integer`);
  const number = Number(value);
  requireThat(Number.isSafeInteger(number) && number <= upper && number >= lower,
    'invalid_parameter', `${name} is out of bounds`);
  return number;
}

function query(url, keys) {
  const seen = new Set();
  for (const name of url.searchParams.keys()) {
    requireThat(keys.includes(name) && !seen.has(name), 'invalid_query',
      'Unexpected or repeated query parameter');
    seen.add(name);
  }
}

function page(url, canPin) {
  query(url, canPin ? ['after', 'limit', 'through'] : ['after', 'limit']);
  const through = url.searchParams.get('through');
  return {
    after: parameter(url.searchParams.get('after') ?? '0', 'after', Number.MAX_SAFE_INTEGER),
    limit: parameter(url.searchParams.get('limit') ?? '50', 'limit', PAGE_LIMIT, 1),
    through: through === null ? undefined : parameter(through, 'through', Number.MAX_SAFE_INTEGER),
  };
}

export function matchRoute(service, method, url) {
  const path = url.pathname;
  let match;
  if (method === 'POST' && path === '/v1/telemetry') {
    query(url, []);
    return { json: true, public: true, status: 200, run: (body) => service.ingest(body) };
  }
  if (method === 'GET' && path === '/v1/audit') {
    return { status: 200, run: () => service.audit(page(url, true)) };
  }
  if ((match = /^\/v1\/sites\/([^/]+)(?:\/(policy|status|incidents))?$/.exec(path))) {
    const [, site, action] = match;
    if (method === 'POST' && !action) {
      query(url, []);
      return { json: true, status: 201, run: (body) => service.createSite(site, body) };
    }
    if (method === 'PUT' && action === 'policy') {
      query(url, []);
      return { json: true, status: 200, run: (body) => service.changePolicy(site, body) };
    }
    if (method === 'GET' && action === 'status') {
      query(url, []);
      return { status: 200, run: () => service.status(site) };
    }
    if (method === 'GET' && action === 'incidents') {
      return { status: 200, run: () => service.incidents(site, page(url, false)) };
    }
  }
  if (method === 'POST' && path === '/v1/gateways') {
    query(url, []);
    return { json: true, status: 201, run: (body) => service.enroll(body) };
  }
  if (method === 'POST' && (match = /^\/v1\/gateways\/([^/]+)\/(rotate|revoke)$/.exec(path))) {
    query(url, []);
    const [, gateway, operation] = match;
    return { json: true, status: 200, run: (body) => service[operation](gateway, body) };
  }
  if (method === 'GET' && (match = /^\/v1\/gateways\/([^/]+)\/progress$/.exec(path))) {
    query(url, []);
    return { status: 200, run: () => service.progress(match[1]) };
  }
  if (method === 'GET' && (match = /^\/v1\/gateways\/([^/]+)\/epochs\/([^/]+)$/.exec(path))) {
    query(url, []);
    return { status: 200, run: () => service.key(match[1],
      parameter(match[2], 'epoch', MAX_ORDINAL, 1)) };
  }
  if (method === 'GET' &&
      (match = /^\/v1\/sites\/([^/]+)\/incidents\/([^/]+)$/.exec(path))) {
    query(url, []);
    return { status: 200, run: () => service.case(match[1],
      parameter(match[2], 'incident', Number.MAX_SAFE_INTEGER, 1)) };
  }
  if (method === 'POST' &&
      (match = /^\/v1\/sites\/([^/]+)\/incidents\/([^/]+)\/acknowledge$/.exec(path))) {
    query(url, []);
    return { json: true, status: 200, run: (body) => service.acknowledge(match[1],
      parameter(match[2], 'incident', Number.MAX_SAFE_INTEGER, 1), body) };
  }
  if (method === 'POST' &&
      (match = /^\/v1\/sites\/([^/]+)\/(field-people|field-workers)$/.exec(path))) {
    query(url, []);
    return { json: true, status: 201, run: (body) => service.enrollFieldPerson(match[1], body) };
  }
  if (method === 'GET' &&
      (match = /^\/v1\/sites\/([^/]+)\/(field-people|field-workers)$/.exec(path))) {
    query(url, []);
    return { status: 200, run: () => service.fieldPeople(match[1]) };
  }
  if (method === 'GET' &&
      (match = /^\/v1\/sites\/([^/]+)\/(field-people|field-workers)\/([^/]+)$/.exec(path))) {
    query(url, []);
    return { status: 200, run: () => service.fieldPerson(match[1], match[3]) };
  }
  if ((method === 'PUT' || method === 'GET') &&
      (match = /^\/v1\/sites\/([^/]+)\/work-modes$/.exec(path))) {
    query(url, []);
    return method === 'PUT'
      ? { json: true, status: 200, run: (body) => service.publishWorkModes(match[1], body) }
      : { status: 200, run: () => service.workModes(match[1]) };
  }
  if (method === 'POST' &&
      (match = /^\/v1\/sites\/([^/]+)\/work-(windows|periods)$/.exec(path))) {
    query(url, []);
    return { json: true, status: 201, run: (body) => service.registerWorkWindow(match[1], body) };
  }
  if (method === 'GET' &&
      (match = /^\/v1\/sites\/([^/]+)\/work-(windows|periods)$/.exec(path))) {
    query(url, []);
    return { status: 200, run: () => service.workWindows(match[1]) };
  }
  if (method === 'GET' &&
      (match = /^\/v1\/sites\/([^/]+)\/work-(windows|periods)\/([^/]+)$/.exec(path))) {
    query(url, []);
    return { status: 200, run: () => service.workWindow(match[1], match[3]) };
  }
  if (method === 'POST' &&
      (match = /^\/v1\/work-(evidence|reports|events)$/.exec(path))) {
    query(url, []);
    return { json: true, public: true, status: 200, run: (body) => service.submitWorkReports(body) };
  }
  if (method === 'POST' && path === '/v1/field-people') {
    query(url, []);
    return { json: true, status: 201, run: (body) => service.enrollFieldPersonGlobal(body) };
  }
  if (method === 'POST' && path === '/v1/field-workers') {
    query(url, []);
    return { json: true, status: 201, run: (body) => service.enrollFieldPersonGlobal(body) };
  }
  if (method === 'GET' && (match = /^\/v1\/receipts\/([^/]+)\/([^/]+)\/([^/]+)$/.exec(path))) {
    query(url, []);
    const [, gateway, epoch, sequence] = match;
    return { status: 200, run: () => service.receipt(gateway,
      parameter(epoch, 'epoch', MAX_ORDINAL, 1), parameter(sequence, 'sequence', MAX_ORDINAL, 1)) };
  }
  throw missing('Route');
}
