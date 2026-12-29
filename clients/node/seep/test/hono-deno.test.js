// The Hono adapter on Deno.serve (Deno lane only): the peer from the handler info, the native 404
// bytes off and on a miss, bait, sink and fallback-hook mode. On Node.js this file has no tests.

import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { createSeep } from '../src/core.js';
import { statEtag } from '../src/bait.js';
import { siteB64, memLogger, internals, sleep } from './helpers/env.js';
import { startMock, healthBody, ENV_BODY, LAST_MODIFIED } from './helpers/mock.js';
import { rawRequest } from './helpers/http.js';
import { honoApp, Hono4, Hono5, SHELL } from './helpers/apps.js';

const Deno = /** @type {any} */ (globalThis).Deno;
const CLIENT = '203.0.113.9';

/** @param {any} app */
function serve(app) {
  const server = Deno.serve({ port: 0, hostname: '127.0.0.1', onListen() {} }, app.fetch);
  return { port: server.addr.port, close: () => server.shutdown() };
}

/** @param {number} port @param {string} target @param {any} [r] */
const send = (port, target, r = {}) => rawRequest(port, { target, ...r, headers: { 'User-Agent': 'curl/8.4.0', 'X-Forwarded-For': CLIENT, ...(r.headers ?? {}) } });

if (Deno && typeof Deno.serve === 'function') {
  for (const [name, Hono] of /** @type {const} */ ([['Hono 4', Hono4], ['Hono 5', Hono5]])) {
    test(`${name} on Deno.serve: miss, bait, sink and the native 404 bytes`, async () => {
      const mock = await startMock();
      const log = memLogger();
      /** @type {string[]} */
      const seen = [];
      /** @type {unknown[]} */
      const tags = [];
      const s = createSeep({ site: siteB64({ port: mock.port }), logger: log, trustedProxies: ['127.0.0.1', '::1'], onResult: (/** @type {any} */ t, /** @type {any} */ c) => tags.push([t, c.get('seep')]) }, internals());
      await s.ready();
      const handle = s.handle.bind(s);
      s.handle = (/** @type {any} */ i, /** @type {any} */ w) => {
        seen.push(i.target);
        return handle(i, w);
      };
      const off = createSeep({ logger: false }, { env: {}, cwd: internals().cwd });
      const app = serve(honoApp(Hono, { hook: 'miss', seep: s }));
      const offApp = serve(honoApp(Hono, { hook: 'miss', seep: off }));
      const ref = serve(honoApp(Hono, { hook: 'none' }));
      try {
        for (const r of [{ target: '/nope?x=1' }, { target: '/nope', method: 'HEAD' }]) {
          const [got, o, want] = await Promise.all([send(app.port, r.target, r), send(offApp.port, r.target, r), send(ref.port, r.target, r)]);
          assert.equal(want.status, 404);
          assert.equal(got.stable, want.stable);
          assert.equal(o.stable, want.stable);
        }
        assert.equal(mock.relayed[0].auth.fields.ip, CLIENT, 'the peer comes from the Deno.serve handler info');
        assert.equal(mock.relayed[0].url, '/nope?x=1');
        const size = Buffer.byteLength(ENV_BODY);
        const bait = await send(app.port, '/.env');
        assert.equal(bait.status, 200);
        assert.equal(bait.body, ENV_BODY);
        assert.equal(bait.headers.etag, statEtag(size, Date.parse(LAST_MODIFIED)));
        assert.equal(bait.headers['x-app'], '1');
        assert.equal(bait.headers['set-cookie'], undefined);
        const head = await send(app.port, '/.env', { method: 'HEAD' });
        assert.equal(head.status, 200);
        assert.equal(head.body, '');
        const sink = await send(app.port, '/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"username":"alice","password":"test-only-pw"}' });
        assert.equal(sink.status, 401);
        assert.equal(sink.body, '{"message":"Unauthorized"}');
        assert.equal(mock.relayed.at(-1).auth.fields.bs, 'raw');
        // Deno.serve keeps the request target as sent: the package sees it unnormalized.
        for (const target of ['/a/../.env', '/%2e%2e/.env']) {
          const dot = await send(app.port, target);
          assert.ok(seen.includes(target), target);
          assert.equal(dot.status, 404);
        }
        assert.equal(s.stats().reasons.shape, 2);
        assert.deepEqual(tags.map((x) => /** @type {any} */ (x)[0]), ['miss', 'miss', 'bait', 'bait', 'sink', 'miss', 'miss']);
        assert.deepEqual(tags.map((x) => /** @type {any} */ (x)[1]), ['miss', 'miss', 'bait', 'bait', 'sink', 'miss', 'miss']);
      } finally {
        await app.close();
        await offApp.close();
        await ref.close();
        await s.close();
        await mock.close();
      }
    });

    test(`${name} on Deno.serve: a client abort during a hold is counted`, async () => {
      const mock = await startMock({ health: () => healthBody({ state: 'hold-only', floor_ms: 600 }) });
      const s = createSeep({ site: siteB64({ port: mock.port }), logger: false, trustedProxies: ['127.0.0.1', '::1'] }, internals());
      await s.ready();
      const app = serve(honoApp(Hono, { hook: 'miss', seep: s }));
      try {
        const sock = net.connect(app.port, '127.0.0.1');
        await new Promise((r) => sock.on('connect', r));
        sock.on('error', () => {});
        sock.write(`GET /wp-login.php HTTP/1.1\r\nHost: www.example.com\r\nX-Forwarded-For: ${CLIENT}\r\n\r\n`);
        await sleep(100);
        assert.equal(s.stats().suspectsActive, 1);
        sock.destroy();
        await sleep(200);
        assert.equal(s.stats().aborts, 1);
        assert.equal(s.stats().suspectsActive, 0);
      } finally {
        await app.close();
        await s.close();
        await mock.close();
      }
    });

    test(`${name} on Deno.serve: fallback-hook mode`, async () => {
      const mock = await startMock();
      const s = createSeep({ site: siteB64({ port: mock.port }), logger: false, trustedProxies: ['127.0.0.1', '::1'], routes: { version: 1, clientRoutes: ['/app/:id'] } }, internals());
      await s.ready();
      const app = serve(honoApp(Hono, { hook: 'fallback', seep: s }));
      const ref = serve(honoApp(Hono, { hook: 'shell' }));
      try {
        const page = await send(app.port, '/app/1');
        assert.equal(page.body, SHELL);
        assert.equal(mock.relayed.length, 0);
        const [got, want] = await Promise.all([send(app.port, '/wp-admin/'), send(ref.port, '/wp-admin/')]);
        assert.equal(got.stable, want.stable);
        assert.equal(mock.relayed.length, 1);
        const bait = await send(app.port, '/.env');
        assert.equal(bait.body, ENV_BODY);
      } finally {
        await app.close();
        await ref.close();
        await s.close();
        await mock.close();
      }
    });
  }
}
