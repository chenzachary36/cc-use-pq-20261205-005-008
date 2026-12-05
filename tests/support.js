import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHttpServer, listenLocal } from '../src/http/server.js';
import { createService } from '../src/service.js';
import { signPacket } from '../src/wire/packet.js';

export const TIME = 1_797_000_000_000;
export const POLICY = { pressureMinKpa: 100, flowMaxLpm: 500, freshnessMs: 3000 };
export const SITE = 'north-field';
export const GATEWAY = 'pump-1';

export function signer(overrides = {}) {
  const pair = generateKeyPairSync('ed25519');
  return {
    publicKey: pair.publicKey.export({ format: 'der', type: 'spki' }).toString('base64'),
    frame(sequence, fields = {}) {
      return signPacket({
        version: 1,
        site: SITE,
        gateway: GATEWAY,
        epoch: 1,
        sequence,
        observedAt: TIME + sequence,
        pressureKpa: 200,
        flowLpm: 200,
        ...overrides,
        ...fields,
      }, pair.privateKey);
    },
  };
}

export function yard(t) {
  const directory = mkdtempSync(join(tmpdir(), 'fieldlink-'));
  const database = join(directory, 'test.sqlite');
  let clock = TIME + 1000;
  let service = createService({ database, clock: () => clock });
  t.after(() => {
    service.close();
    rmSync(directory, { recursive: true, force: true });
  });
  return {
    database,
    get service() { return service; },
    setTime(value) { clock = value; },
    openAgain() {
      service.close();
      service = createService({ database, clock: () => clock });
      return service;
    },
  };
}

export function enroll(service, credentials, { site = SITE, gateway = GATEWAY } = {}) {
  return service.enroll({ site, gateway, publicKey: credentials.publicKey });
}

export function setup(t) {
  const yardState = yard(t);
  const credentials = signer();
  yardState.service.createSite(SITE, POLICY);
  enroll(yardState.service, credentials);
  return { yard: yardState, credentials, service: yardState.service };
}

export function submit(service, ...frames) {
  return service.ingest({ frames }).results;
}

export async function http(t, service) {
  const token = randomBytes(32).toString('base64url');
  const unexpectedly = [];
  const server = createHttpServer({ service, operatorToken: token,
    onError: (error) => unexpectedly.push(error) });
  const address = await listenLocal(server, 0);
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    assert.deepEqual(unexpectedly, []);
  });
  return {
    address,
    token,
    async request(path, { method = 'GET', body, authenticate = true, raw, headers = {} } = {}) {
      const response = await fetch(address + path, {
        method,
        headers: {
          ...(authenticate ? { Authorization: `Bearer ${token}` } : {}),
          ...(body !== undefined || raw !== undefined ? { 'Content-Type': 'application/json' } : {}),
          ...headers,
        },
        body: raw ?? (body === undefined ? undefined : JSON.stringify(body)),
      });
      return { status: response.status, headers: response.headers, body: await response.json() };
    },
  };
}
