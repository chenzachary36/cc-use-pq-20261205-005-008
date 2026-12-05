import { timingSafeEqual } from 'node:crypto';
import { createServer } from 'node:http';
import { Fault, requireThat } from '../errors.js';
import { sha256 } from '../wire/packet.js';
import { readJson, sendJson } from './body.js';
import { matchRoute } from './routes.js';

export const HOST = '127.0.0.1';

function bearerDigest(header) {
  const token = /^Bearer ([A-Za-z0-9_-]{32,128})$/.exec(header ?? '')?.[1];
  return token ? Buffer.from(sha256(token), 'hex') : null;
}

function urlFor(request) {
  const target = request.url;
  requireThat(typeof target === 'string' && target.startsWith('/') && !target.startsWith('//') &&
    !/[\\#]/.test(target), 'invalid_target', 'Use an origin-form request target');
  const url = new URL(target, `http://${HOST}`);
  requireThat(url.pathname === target.split('?')[0],
    'invalid_target', 'Request path is not canonical');
  return url;
}

function sendFault(request, response, error) {
  const close = request.method === 'POST' || request.method === 'PUT';
  const headers = close ? { Connection: 'close' } : {};
  if (error.status === 401) {
    headers['WWW-Authenticate'] = 'Bearer';
  }
  sendJson(response, error.status, { error: { code: error.code, message: error.message } }, headers);
}

async function dispatch(service, expected, request, response) {
  const abort = () => {
    if (!request.complete || response.destroyed) {
      throw new Fault(400, 'incomplete_request', 'Request did not complete');
    }
  };
  const url = urlFor(request);
  const route = matchRoute(service, request.method, url);
  if (!route.public) {
    const supplied = bearerDigest(request.headers.authorization);
    requireThat(supplied && timingSafeEqual(supplied, expected),
      'unauthorized', 'Operator credential required', 401);
  }
  const body = route.json ? await readJson(request) : undefined;
  if (route.json) {
    abort();
  }
  sendJson(response, route.status, route.run(body));
}

export function createHttpServer({ service, operatorToken, onError = console.error }) {
  const expected = bearerDigest(`Bearer ${operatorToken}`);
  if (!expected || typeof operatorToken !== 'string') {
    throw new Error('FIELDLINK_OPERATOR_TOKEN must have 32 to 128 base64url characters');
  }
  const server = createServer({
    headersTimeout: 5000,
    requestTimeout: 10000,
    keepAliveTimeout: 2000,
    maxHeaderSize: 8192,
    connectionsCheckingInterval: 1000,
  }, (request, response) => {
    dispatch(service, expected, request, response).catch((cause) => {
      if (response.destroyed) {
        return;
      }
      if (cause instanceof Fault) {
        sendFault(request, response, cause);
      } else {
        onError(cause);
        sendFault(request, response, new Fault(500, 'internal_error', 'Request failed'));
      }
    });
  });
  server.maxRequestsPerSocket = 100;
  server.maxConnections = 64;
  return server;
}

export async function listenLocal(server, port) {
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, HOST, () => {
      server.removeListener('error', reject);
      resolve();
    });
  });
  return `http://${HOST}:${server.address().port}`;
}
