// Adapter cases that belong to one framework: Express's etag setting and rebuilt bodies, a matched
// route that passes on and OPTIONS (Express), entity 404s (Koa, Hono), Hono's own not-found handler,
// body limit and peer sources, client aborts during a hold, the fallback() argument check and the
// routeCheck self-check.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import http from 'node:http';
import express4 from 'express4';
import express5 from 'express5';
import { getRequestListener } from '@hono/node-server';
import { createSeep } from '../src/core.js';
import { encodeForm } from '../src/body.js';
import { formatLedger } from '../src/routes/ledger.js';
import * as ex from '../src/adapters/express.js';
import * as cn from '../src/adapters/connect.js';
import * as ko from '../src/adapters/koa.js';
import * as ho from '../src/adapters/hono.js';
import { peerOf, targetOf, afterAuthority } from '../src/adapters/hono-env.js';
import { siteB64, memLogger, internals, sleep } from './helpers/env.js';
import { startMock, healthBody, JSON_BODY } from './helpers/mock.js';
import { listen, rawRequest } from './helpers/http.js';
import { FRAMEWORKS, honoApp, Hono4, Hono5 } from './helpers/apps.js';

const CLIENT = '203.0.113.9';
const fw = (/** @type {string} */ name) => /** @type {import('./helpers/apps.js').Framework} */ (FRAMEWORKS.find((f) => f.name === name));

/**
 * @param {{ mock?: any, config?: Record<string, unknown> }} [o]
 */
async function instance(o = {}) {
  const mock = await startMock(o.mock);
  const log = memLogger();
  const s = createSeep({ site: siteB64({ port: mock.port }), logger: log, trustedProxies: ['127.0.0.1', '::1'], ...(o.config ?? {}) }, internals());
  await s.ready();
  return { mock, s, log, close: async () => { await s.close(); await mock.close(); } };
}

/** @param {number} port @param {string} target @param {any} [r] */
const send = (port, target, r = {}) => rawRequest(port, { target, ...r, headers: { 'User-Agent': 'curl/8.4.0', 'X-Forwarded-For': CLIENT, ...(r.headers ?? {}) } });

for (const name of ['Express 4', 'Express 5']) {
  test(`${name}: etag off gives JSON bait no ETag; without keepRaw the body is rebuilt`, async () => {
    const t = await instance();
    const app = await listen(fw(name).make({ hook: 'miss', seep: t.s, etag: false, keepRaw: false }));
    try {
      const json = await send(app.port, '/config.json');
      assert.equal(json.status, 200);
      assert.equal(json.body, JSON_BODY);
      assert.equal(json.headers.etag, undefined);
      const body = { username: 'alice', password: 'test-only-pw', extra: { a: [1, 2] } };
      await send(app.port, '/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: ' ' + JSON.stringify(body, null, 2) });
      await send(app.port, '/login', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'username=alice&password=test-only-pw&extra[a][0]=1' });
      const [j, f] = t.mock.relayed.slice(1);
      assert.equal(j.auth.fields.bs, 'rebuilt');
      assert.equal(j.body.toString(), JSON.stringify(body));
      assert.equal(f.auth.fields.bs, 'rebuilt');
      assert.equal(f.body.toString(), encodeForm({ username: 'alice', password: 'test-only-pw', extra: { a: ['1'] } }));
    } finally {
      await app.close();
      await t.close();
    }
  });
}

const CRED_POST = { method: 'POST', headers: { 'Content-Type': 'application/json', 'User-Agent': 'okhttp/4.12.0' }, body: '{"username":"alice","password":"test-only-pw"}' };

for (const [name, express] of /** @type {const} */ ([['Express 4', express4], ['Express 5', express5]])) {
  test(`${name}: a route that passes the request on with next(), and OPTIONS on a route's path, are not route misses`, async () => {
    const t = await instance({ mock: { health: () => healthBody({ floor_ms: 600 }) } });
    /** @param {boolean} hook */
    const make = (hook) => {
      const app = express();
      app.use(express.json({ verify: ex.keepRaw }));
      app.use((/** @type {any} */ _req, /** @type {any} */ _res, /** @type {any} */ next) => next());
      app.post('/api/accounts/:id/login', (/** @type {any} */ _req, /** @type {any} */ _res, /** @type {any} */ next) => next()); // an unknown account
      app.get('/api/orders', (/** @type {any} */ _req, /** @type {any} */ res) => res.json([]));
      app.post('/api/orders', (/** @type {any} */ _req, /** @type {any} */ res) => res.json({}));
      if (hook) app.use(ex.seep(t.s));
      return app;
    };
    const app = await listen(make(true));
    const ref = await listen(make(false));
    try {
      const [got, want] = await Promise.all([send(app.port, '/api/accounts/42/login', CRED_POST), send(ref.port, '/api/accounts/42/login', CRED_POST)]);
      assert.equal(got.status, 404);
      assert.equal(got.stable, want.stable);
      assert.ok(got.ms < 300, `no hold (${Math.round(got.ms)} ms)`);
      const opts = { method: 'OPTIONS', headers: { 'User-Agent': 'python-requests/2.32.3' } };
      const [o, oRef] = await Promise.all([send(app.port, '/api/orders', opts), send(ref.port, '/api/orders', opts)]);
      assert.equal(o.status, 200);
      assert.equal(o.stable, oRef.stable);
      assert.ok(o.ms < 300, `no hold (${Math.round(o.ms)} ms)`);
      assert.equal(t.mock.relayed.length, 0);
      const miss = await send(app.port, '/api/nope', CRED_POST);
      assert.equal(miss.status, 401, 'a route miss still forwards');
      assert.equal(t.mock.relayed.length, 1);
    } finally {
      await app.close();
      await ref.close();
      await t.close();
    }
  });
}

for (const [name, Hono] of /** @type {const} */ ([['Hono 4', Hono4], ['Hono 5', Hono5]])) {
  test(`${name}: c.notFound() in a matched route is not a route miss; middleware does not count`, async () => {
    const t = await instance({ mock: { health: () => healthBody({ floor_ms: 600 }) } });
    /** @param {any} s */
    const make = (s) => {
      const app = new Hono();
      app.use('*', async (/** @type {any} */ _c, /** @type {any} */ next) => next());
      app.get('*', async (/** @type {any} */ _c, /** @type {any} */ next) => next()); // method middleware, as cache() is
      app.put('/api/users/:id', (/** @type {any} */ c) => c.notFound());
      if (s) app.notFound(ho.seep(s));
      return listen(getRequestListener(app.fetch, { overrideGlobalObjects: false }));
    };
    const app = await make(t.s);
    const ref = await make(null);
    try {
      const put = { ...CRED_POST, method: 'PUT' };
      const [got, want] = await Promise.all([send(app.port, '/api/users/42', put), send(ref.port, '/api/users/42', put)]);
      assert.equal(got.status, 404);
      assert.equal(got.stable, want.stable);
      assert.ok(got.ms < 300, `no hold (${Math.round(got.ms)} ms)`);
      assert.equal(t.mock.relayed.length, 0);
      await send(app.port, '/nope');
      await send(app.port, '/api/other/1', put);
      assert.deepEqual(t.mock.relayed.map((/** @type {any} */ x) => `${x.method} ${x.url}`), ['GET /nope', 'PUT /api/other/1']);
    } finally {
      await app.close();
      await ref.close();
      await t.close();
    }
  });
}

test('Hono: the body is read only with a Content-Length of at most 64 KiB and no Transfer-Encoding', async () => {
  const t = await instance();
  let reads = 0;
  const app = new Hono5();
  app.use('*', async (/** @type {any} */ c, /** @type {any} */ next) => {
    const read = c.req.arrayBuffer.bind(c.req);
    c.req.arrayBuffer = () => {
      reads++;
      return read();
    };
    await next();
  });
  app.notFound(ho.seep(t.s));
  const srv = await listen(getRequestListener(app.fetch, { overrideGlobalObjects: false }));
  try {
    const json = { 'Content-Type': 'application/json' };
    const small = await send(srv.port, '/nope', { method: 'POST', headers: json, body: '{"a":1}' });
    assert.equal(small.status, 404);
    assert.equal(reads, 1);
    const big = await send(srv.port, '/nope', { method: 'POST', headers: json, body: '{"a":"' + 'x'.repeat(70000) + '"}' });
    assert.equal(big.status, 404);
    assert.equal(reads, 1, 'a body over 64 KiB is not read');
    const status = await new Promise((resolve, reject) => {
      const r = http.request({ host: '127.0.0.1', port: srv.port, method: 'POST', path: '/nope', headers: { ...json, 'User-Agent': 'curl/8.4.0', 'X-Forwarded-For': CLIENT } }, (res) => {
        res.resume();
        res.on('end', () => resolve(res.statusCode));
      });
      r.on('error', reject);
      r.write('{"a":');
      r.end('2}'); // no Content-Length: chunked
    });
    assert.equal(status, 404);
    assert.equal(reads, 1, 'a chunked body is not read');
    assert.deepEqual(t.mock.relayed.map((/** @type {any} */ x) => x.auth.fields.bs), ['raw', 'none', 'none']);
    assert.equal(t.mock.relayed[0].body.toString(), '{"a":1}');
  } finally {
    await srv.close();
    await t.close();
  }
});

for (const name of ['Koa 2', 'Koa 3']) {
  test(`${name}: an explicit 404 with no body (an entity 404) is not a route miss`, async () => {
    const t = await instance({ mock: { health: () => healthBody({ floor_ms: 600 }) } });
    const app = await listen(fw(name).make({ hook: 'miss', seep: t.s }));
    const ref = await listen(fw(name).make({ hook: 'none' }));
    try {
      const [got, want] = await Promise.all([send(app.port, '/api/gone/1'), send(ref.port, '/api/gone/1')]);
      assert.equal(got.status, 404);
      assert.equal(got.stable, want.stable);
      assert.ok(got.ms < 300);
      assert.equal(t.mock.relayed.length, 0);
    } finally {
      await app.close();
      await ref.close();
      await t.close();
    }
  });
}

for (const [name, Hono] of /** @type {const} */ ([['Hono 4', Hono4], ['Hono 5', Hono5]])) {
  test(`${name}: seep(appNotFound) keeps the app's own not-found bytes off and on a miss`, async () => {
    const appNotFound = (/** @type {any} */ c) => c.json({ error: 'not found', path: c.req.path }, 404);
    const t = await instance();
    const off = createSeep({ logger: false }, { env: {}, cwd: internals().cwd });
    /** @param {any} o */
    const start = (o) => listen(getRequestListener(honoApp(Hono, { appNotFound, ...o }).fetch, { overrideGlobalObjects: false }));
    const apps = [await start({ hook: 'none' }), await start({ hook: 'miss', seep: off }), await start({ hook: 'miss', seep: t.s })];
    try {
      const got = await Promise.all(apps.map((a) => send(a.port, '/nope?q=1')));
      assert.equal(got[0].status, 404);
      assert.equal(JSON.parse(got[0].body).error, 'not found');
      assert.equal(got[1].stable, got[0].stable);
      assert.equal(got[2].stable, got[0].stable);
      assert.equal(t.mock.relayed.length, 1);
      const bait = await send(apps[2].port, '/.env');
      assert.equal(bait.status, 200);
    } finally {
      for (const a of apps) await a.close();
      await t.close();
    }
  });
}

test('Hono: the peer comes from the server adapter env, and getConnInfo overrides it', () => {
  const req = { raw: new Request('http://www.example.com/a/b?c=1'), url: 'http://www.example.com/a/b?c=1' };
  const node = { env: { incoming: { socket: { remoteAddress: '::ffff:198.51.100.7' }, url: '/a/../b?c=1' } }, req };
  const deno = { env: { remoteAddr: { transport: 'tcp', hostname: '2001:db8::7', port: 50000 } }, req };
  const bun = { env: { requestIP: (/** @type {Request} */ r) => (r instanceof Request ? { address: '198.51.100.8', family: 'IPv4', port: 1 } : null) }, req };
  assert.equal(peerOf(node, undefined), '::ffff:198.51.100.7');
  assert.equal(peerOf(deno, undefined), '2001:db8::7');
  assert.equal(peerOf(bun, undefined), '198.51.100.8');
  assert.equal(peerOf({ env: undefined, req }, undefined), undefined);
  assert.equal(peerOf(node, () => ({ remote: { address: '198.51.100.9' } })), '198.51.100.9');
  assert.equal(peerOf(node, () => { throw new Error('x'); }), undefined);
  assert.equal(targetOf(node), '/a/../b?c=1', 'the Node.js server keeps the unparsed target');
  assert.equal(targetOf(deno), '/a/b?c=1');
  assert.equal(targetOf({ env: {}, req: { url: 'http://www.example.com/a/../%2e%2e/b' } }), '/a/../%2e%2e/b');
  assert.equal(afterAuthority('http://[2001:db8::1]:8080'), '/');
  assert.equal(afterAuthority('https://h.example.com:1/x/y?z#'), '/x/y?z#');
  assert.throws(() => ho.seep({ getConnInfo: 'no' }), TypeError);
  assert.equal(typeof ho.seep({ getConnInfo: () => null }), 'function');
});

test('fallback() needs a handler on every adapter', () => {
  for (const a of [ex, cn, ko, ho]) assert.throws(() => /** @type {any} */ (a).fallback(undefined), TypeError);
});

for (const name of ['Express 5', 'Koa 3', 'Hono 5 (Node.js server)', 'Connect']) {
  test(`${name}: a client abort during a hold writes nothing and is counted`, async () => {
    /** @type {string[]} */
    const tags = [];
    const t = await instance({ mock: { health: () => healthBody({ state: 'hold-only', floor_ms: 600 }) }, config: { onResult: (/** @type {string} */ tag) => tags.push(tag) } });
    const app = await listen(fw(name).make({ hook: 'miss', seep: t.s }));
    try {
      const sock = net.connect(app.port, '127.0.0.1');
      await new Promise((r) => sock.on('connect', r));
      sock.on('error', () => {});
      sock.write(`GET /wp-login.php HTTP/1.1\r\nHost: www.example.com\r\nX-Forwarded-For: ${CLIENT}\r\n\r\n`);
      await sleep(100);
      assert.equal(t.s.stats().suspectsActive, 1, 'the suspect is held');
      sock.destroy();
      await sleep(150);
      assert.equal(t.s.stats().aborts, 1);
      assert.equal(t.s.stats().suspectsActive, 0);
      assert.deepEqual(tags, []);
      assert.equal(t.mock.relayed.length, 0);
    } finally {
      await app.close();
      await t.close();
    }
  });
}

/**
 * A temp folder with an emit file and a ledger (routeCheck reads the ledger next to the emit file).
 * @param {Array<{ pattern: string, methods: string[] }>} live
 */
function ledgerDir(live) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'seep-routecheck-'));
  fs.writeFileSync(path.join(dir, 'seep-routes.emit.json'), JSON.stringify({ version: 1, retiredPaths: [] }));
  const routes = live.map((r) => ({ ...r, origin: /** @type {const} */ ('server'), status: /** @type {const} */ ('live'), firstRelease: 'v1.0.0', lastRelease: 'v1.0.0', lastReleaseDate: '2026-10-01' }));
  fs.writeFileSync(path.join(dir, 'seep-routes.json'), formatLedger({ version: 1, routes }));
  return dir;
}

for (const name of ['Express 4', 'Koa 2']) {
  test(`${name}: routeCheck "log" compares the live routes with the ledger once and logs the drift`, async () => {
    const dir = ledgerDir([{ pattern: '/health', methods: ['GET'] }, { pattern: '/removed', methods: ['GET'] }]);
    const t = await instance({ config: { routeCheck: 'log', routes: path.join(dir, 'seep-routes.emit.json') } });
    const app = await listen(fw(name).make({ hook: 'miss', seep: t.s }));
    try {
      await send(app.port, '/nope');
      await send(app.port, '/nope2');
      await sleep(50);
      const lines = t.log.lines.filter(([, m]) => /live routes differ/.test(m));
      assert.equal(lines.length, 1);
      assert.match(lines[0][1], /\+ server GET \/api\/users\/:id/);
      assert.match(lines[0][1], /- server GET \/removed/);
      assert.doesNotMatch(lines[0][1], /\/health/);
    } finally {
      await app.close();
      await t.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
}

test('Hono: routeCheck "log" says once that the adapter cannot read the route table', async () => {
  const t = await instance({ config: { routeCheck: 'log' } });
  const app = await listen(fw('Hono 4 (Node.js server)').make({ hook: 'miss', seep: t.s }));
  try {
    await send(app.port, '/nope');
    await send(app.port, '/nope2');
    await sleep(50);
    assert.equal(t.log.count(/routeCheck needs the app's route table/), 1);
  } finally {
    await app.close();
    await t.close();
  }
});
