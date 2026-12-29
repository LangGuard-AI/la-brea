// The framework adapters against real Express 4 and 5, Connect, Koa 2 and 3, and Hono 4 and 5 on
// the Node.js server, with a mock seep listener (design section 15): the native 404 bytes do not
// change when the package is off or on a miss, hits are written through the framework, raw
// targets reach the package unnormalized, fallback-hook mode, retired paths and expiry.

import test from 'node:test';
import assert from 'node:assert/strict';
import { createSeep } from '../src/core.js';
import { statEtag, jsonEtag } from '../src/bait.js';
import { emitRoutes, utcDate } from '../src/routes/ledger.js';
import { siteB64, memLogger, internals } from './helpers/env.js';
import { startMock, healthBody, ENV_BODY, JSON_BODY, LAST_MODIFIED } from './helpers/mock.js';
import { listen, rawRequest } from './helpers/http.js';
import { FRAMEWORKS, SHELL } from './helpers/apps.js';

const CLIENT = '203.0.113.9';
const FUTURE = '2099-01-01';
const SLOW = { health: () => healthBody({ floor_ms: 600 }) };

/**
 * A mock listener, an instance pointed at it, the app with the hook, and the same app with no
 * hook (the reference for the native bytes).
 * @param {import('./helpers/apps.js').Framework} fw
 * @param {{ mock?: any, config?: Record<string, unknown>, internals?: Record<string, unknown>, hook?: 'miss' | 'fallback', ref?: 'none' | 'shell', app?: Record<string, unknown>, spy?: string[] }} [o]
 */
async function setup(fw, o = {}) {
  const mock = await startMock(o.mock);
  const log = memLogger();
  /** @type {Array<[string, unknown]>} */
  const tags = [];
  const s = createSeep(
    {
      site: siteB64({ port: mock.port }),
      logger: log,
      trustedProxies: ['127.0.0.1', '::1'],
      onResult: (/** @type {string} */ t, /** @type {any} */ n) => tags.push([t, fw.readTag(n)]),
      ...(o.config ?? {}),
    },
    { ...internals(), ...(o.internals ?? {}) },
  );
  await s.ready();
  if (o.spy) {
    const seen = o.spy;
    const handle = s.handle.bind(s);
    s.handle = (/** @type {any} */ input, /** @type {any} */ w) => {
      seen.push(input.target);
      return handle(input, w);
    };
  }
  const app = await listen(fw.make({ hook: o.hook ?? 'miss', seep: s, ...(o.app ?? {}) }));
  const ref = await listen(fw.make({ hook: o.ref ?? 'none', ...(o.app ?? {}) }));
  /** @param {number} port */
  const sender = (port) => (/** @type {string} */ target, /** @type {any} */ r = {}) =>
    rawRequest(port, { target, ...r, headers: { 'User-Agent': 'curl/8.4.0', Accept: '*/*', 'X-Forwarded-For': CLIENT, ...(r.headers ?? {}) } });
  return {
    mock,
    s,
    log,
    tags,
    req: sender(app.port),
    ref: sender(ref.port),
    close: async () => {
      await app.close();
      await ref.close();
      await s.close();
      await mock.close();
    },
  };
}

const JSON_POST = { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"username":"alice","password":"test-only-pw"}' };
const FORM_POST = { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'username=alice&password=test-only-pw' };

for (const fw of FRAMEWORKS) {
  test(`${fw.name}: with the package off, the native 404 bytes do not change`, async () => {
    const off = createSeep({ logger: false }, { env: {}, cwd: internals().cwd });
    assert.equal(off.enabled, false);
    const apps = [
      await listen(fw.make({ hook: 'none' })),
      await listen(fw.make({ hook: 'miss', seep: off })),
      await listen(fw.make({ hook: 'miss' })), // the zero-argument form: no SEEP_SITE in this process
    ];
    const shells = [await listen(fw.make({ hook: 'shell' })), await listen(fw.make({ hook: 'fallback', seep: off })), await listen(fw.make({ hook: 'fallback' }))];
    try {
      for (const r of [
        { target: '/nope?x=1' },
        { target: '/nope', method: 'HEAD' },
        { target: '/nope', method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"a":1}' },
        { target: '/.env', headers: { 'X-Forwarded-For': CLIENT } },
      ]) {
        const got = await Promise.all(apps.map((a) => rawRequest(a.port, r)));
        assert.equal(got[0].status, 404, `${r.method ?? 'GET'} ${r.target}`);
        assert.equal(got[1].stable, got[0].stable, `${r.method ?? 'GET'} ${r.target}`);
        assert.equal(got[2].stable, got[0].stable, `${r.method ?? 'GET'} ${r.target}`);
        const sh = await Promise.all(shells.map((a) => rawRequest(a.port, r)));
        assert.equal(sh[1].stable, sh[0].stable);
        assert.equal(sh[2].stable, sh[0].stable);
      }
    } finally {
      for (const a of [...apps, ...shells]) await a.close();
    }
  });

  test(`${fw.name}: a core miss gives the native 404 bytes; the raw target is sent; mounted routes are not misses`, async () => {
    const t = await setup(fw);
    try {
      for (const r of [{ target: '/nope?x=%2F' }, { target: '/nope', method: 'HEAD' }, { target: '/nope', method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"a":1}' }]) {
        const [got, want] = await Promise.all([t.req(r.target, r), t.ref(r.target, r)]);
        assert.equal(got.status, 404);
        assert.equal(got.stable, want.stable, `${r.method ?? 'GET'} ${r.target}`);
      }
      assert.deepEqual(t.mock.relayed.map((/** @type {any} */ x) => `${x.method} ${x.url} ${x.auth.fields.bs}`), ['GET /nope?x=%2F none', 'HEAD /nope none', 'POST /nope raw']);
      assert.equal(t.mock.relayed[2].body.toString(), '{"a":1}');
      assert.deepEqual(t.tags, [['miss', 'miss'], ['miss', 'miss'], ['miss', 'miss']]);
      const user = await t.req('/api/users/7');
      assert.equal(user.status, 200);
      assert.equal(JSON.parse(user.body).id, '7');
      assert.equal(t.mock.relayed.length, 3, 'a matched route is not a miss');
      const nested = await t.req('/api/nope');
      assert.equal(nested.status, 404);
      assert.equal(t.mock.relayed[3].url, '/api/nope', 'the target before mount rewrites');
    } finally {
      await t.close();
    }
  });

  test(`${fw.name}: a bait hit is written through the framework; earlier headers stay; La Brea headers never pass`, async () => {
    const t = await setup(fw);
    try {
      const size = Buffer.byteLength(ENV_BODY);
      const etag = statEtag(size, Date.parse(LAST_MODIFIED));
      const r = await t.req('/.env');
      assert.equal(r.status, 200);
      assert.equal(r.body, ENV_BODY);
      assert.equal(r.headers['content-type'], 'application/octet-stream');
      assert.equal(r.headers['content-length'], String(size));
      assert.equal(r.headers['accept-ranges'], 'bytes');
      assert.equal(r.headers['cache-control'], 'public, max-age=0');
      assert.equal(r.headers['last-modified'], LAST_MODIFIED);
      assert.equal(r.headers.etag, etag);
      assert.equal(r.headers['x-app'], '1', 'a header from earlier middleware stays');
      assert.equal(r.headers['set-cookie'], undefined);
      assert.notEqual(r.headers.server, 'Microsoft-IIS/10.0');
      assert.notEqual(r.headers['x-powered-by'], 'ASP.NET');
      assert.equal(r.headers['seep-result'], undefined);
      const head = await t.req('/.env', { method: 'HEAD' });
      assert.equal(head.status, 200);
      assert.equal(head.headers['content-length'], String(size));
      assert.equal(head.body, '');
      const cached = await t.req('/.env', { headers: { 'If-None-Match': etag } });
      assert.equal(cached.status, 304);
      assert.equal(cached.body, '');
      const part = await t.req('/.env', { headers: { Range: 'bytes=0-6' } });
      assert.equal(part.status, 206);
      assert.equal(part.body, ENV_BODY.slice(0, 7));
      const json = await t.req('/config.json');
      assert.equal(json.status, 200);
      assert.equal(json.body, JSON_BODY);
      assert.equal(json.headers['content-type'], 'application/json; charset=utf-8');
      assert.equal(json.headers.etag, fw.jsonEtag ? jsonEtag(Buffer.from(JSON_BODY)) : undefined);
      assert.deepEqual(t.tags.map((x) => x[0]), ['bait', 'bait', 'bait', 'bait', 'bait']);
      assert.deepEqual(t.tags.map((x) => x[1]), ['bait', 'bait', 'bait', 'bait', 'bait']);
    } finally {
      await t.close();
    }
  });

  test(`${fw.name}: a credential POST forwards the body bytes and writes sinkReply`, async () => {
    const t = await setup(fw);
    try {
      for (const p of [JSON_POST, FORM_POST]) {
        const r = await t.req('/login', p);
        assert.equal(r.status, 401);
        assert.equal(r.body, '{"message":"Unauthorized"}');
        assert.equal(r.headers['content-type'], 'application/json; charset=utf-8');
        assert.equal(r.headers['set-cookie'], undefined);
      }
      const [j, f] = t.mock.relayed;
      assert.equal(j.auth.fields.bs, 'raw');
      assert.equal(j.body.toString(), JSON_POST.body);
      assert.equal(j.headers['content-type'], 'application/json');
      assert.equal(f.auth.fields.bs, 'raw');
      assert.equal(f.body.toString(), FORM_POST.body);
      assert.deepEqual(t.tags, [['sink', 'sink'], ['sink', 'sink']]);
    } finally {
      await t.close();
    }
  });

  test(`${fw.name}: real-user signals give the native 404 at once with no forward`, async () => {
    const t = await setup(fw, { mock: SLOW });
    try {
      for (const h of [{ 'Sec-Fetch-Site': 'same-origin' }, { Authorization: 'Bearer test-only' }, { Referer: 'http://www.example.com/home' }]) {
        const [got, want] = await Promise.all([t.req('/nope', { headers: h }), t.ref('/nope', { headers: h })]);
        assert.equal(got.stable, want.stable);
        assert.ok(got.ms < 300, `no hold (${Math.round(got.ms)} ms)`);
      }
      assert.equal(t.mock.relayed.length, 0);
      assert.deepEqual(t.tags, []);
      const bait = await t.req('/.env', { headers: { 'Sec-Fetch-Site': 'same-origin', Cookie: 'sid=test-only' } });
      assert.equal(bait.status, 200, 'a bait path ignores real-user signals');
      assert.equal(t.mock.relayed[0].headers.cookie, undefined);
    } finally {
      await t.close();
    }
  });

  test(`${fw.name}: /a/../.env and /%2e%2e/.env reach the package unnormalized, or the server refuses them before the app`, async () => {
    /** @type {string[]} */
    const seen = [];
    const t = await setup(fw, { spy: seen });
    try {
      const reached = [];
      for (const target of ['/a/../.env', '/%2e%2e/.env', '/%2E%2E/.env']) {
        const [r, ref] = await Promise.all([t.req(target), t.ref(target)]);
        if (ref.status === 400) {
          // The server refuses the target before the app (@hono/node-server for %2e%2e).
          assert.equal(r.stable, ref.stable, target);
          continue;
        }
        reached.push(target);
        assert.equal(r.status, 404, target);
        assert.ok(r.ms >= 140, `the shape failure gets the local hold (${Math.round(r.ms)} ms)`);
      }
      assert.ok(reached.includes('/a/../.env'));
      // Only the targets this test sent: another local process can reach a free test port.
      assert.deepEqual(seen.filter((x) => x.endsWith('/.env')), reached);
      assert.equal(t.mock.relayed.length, 0);
      assert.equal(t.s.stats().reasons.shape, reached.length);
    } finally {
      await t.close();
    }
  });

  test(`${fw.name}: fallback-hook mode with clientRoutes`, async () => {
    const t = await setup(fw, { hook: 'fallback', ref: 'shell', mock: SLOW, config: { routes: { version: 1, clientRoutes: ['/app/:id', '/settings/*'] } } });
    try {
      const page = await t.req('/app/7');
      assert.equal(page.status, 200);
      assert.equal(page.body, SHELL);
      assert.ok(page.ms < 300, `a client route gets the fallback answer at once (${Math.round(page.ms)} ms)`);
      await t.req('/settings/a/b', { method: 'HEAD' });
      assert.equal(t.mock.relayed.length, 0);
      const [got, want] = await Promise.all([t.req('/wp-admin/setup.php'), t.ref('/wp-admin/setup.php')]);
      assert.equal(got.status, 200);
      assert.equal(got.stable, want.stable, 'a suspect gets the same fallback bytes after a La Brea miss');
      assert.equal(t.mock.relayed.at(-1).url, '/wp-admin/setup.php');
      const bait = await t.req('/.env');
      assert.equal(bait.status, 200);
      assert.equal(bait.body, ENV_BODY);
      const user = await t.req('/api/users/3');
      assert.equal(user.status, 200);
      const [boom, boomRef] = await Promise.all([t.req('/boom'), t.ref('/boom')]);
      assert.equal(boom.status, 500);
      assert.equal(boom.stable, boomRef.stable, "the fallback handler's error reaches the app's error handling");
      assert.deepEqual(t.tags.map((x) => x[0]), ['miss', 'bait', 'miss']);
    } finally {
      await t.close();
    }
  });

  test(`${fw.name}: fallback-hook mode without clientRoutes`, async () => {
    const t = await setup(fw, { hook: 'fallback', ref: 'shell', mock: SLOW, config: { routes: false } });
    try {
      const [got, want] = await Promise.all([t.req('/wp-admin/'), t.ref('/wp-admin/')]);
      assert.equal(got.stable, want.stable);
      assert.ok(got.ms < 300, `a non-bait GET is not held (${Math.round(got.ms)} ms)`);
      const [boom, boomRef] = await Promise.all([t.req('/boom'), t.ref('/boom')]);
      assert.equal(boom.stable, boomRef.stable);
      assert.equal(t.mock.relayed.length, 0, 'a non-bait GET is not forwarded');
      const bait = await t.req('/.env');
      assert.equal(bait.status, 200, 'a bait GET still forwards');
      const post = await t.req('/xmlrpc.php', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"q":1}' });
      assert.equal(post.status, 200);
      assert.equal(post.body, SHELL);
      assert.deepEqual(t.mock.relayed.map((/** @type {any} */ x) => `${x.method} ${x.url}`), ['GET /.env', 'POST /xmlrpc.php']);
      const sink = await t.req('/login', JSON_POST);
      assert.equal(sink.status, 401);
    } finally {
      await t.close();
    }
  });

  test(`${fw.name}: retired paths (exact, :param, trailing /*) pass at once for every method, with zero bytes to La Brea`, async () => {
    const routes = {
      version: 1,
      retiredPaths: [
        { path: '/old-login', expires: FUTURE },
        { path: '/users/:id/export', expires: FUTURE },
        { path: '/static/v1/*', expires: FUTURE },
        { path: '/.env', expires: FUTURE },
      ],
    };
    const t = await setup(fw, { mock: SLOW, config: { routes } });
    try {
      for (const target of ['/old-login', '/old-login/', '/users/42/export?f=csv', '/static/v1', '/static/v1/a/b.js', '/.env']) {
        for (const method of ['GET', 'HEAD', 'POST', 'PUT', 'DELETE']) {
          const r = await t.req(target, method === 'POST' || method === 'PUT' ? { method, headers: { 'Content-Type': 'application/json' }, body: '{"username":"a","password":"b"}' } : { method });
          assert.equal(r.status, 404, `${method} ${target}`);
          assert.ok(r.ms < 300, `${method} ${target}: no hold (${Math.round(r.ms)} ms)`);
        }
      }
      assert.equal(t.mock.relayed.length, 0);
      assert.deepEqual(t.tags, []);
      assert.equal(t.log.count(/bait path \/\.env is a retired path/), 1);
      const other = await t.req('/users/42/import');
      assert.equal(other.status, 404);
      assert.equal(t.mock.relayed.length, 1, 'a path next to a retired one still forwards');
    } finally {
      await t.close();
    }
  });

  test(`${fw.name}: an emitted retired path applies until its expiry and relays after it, with no new build`, async () => {
    let clock = Date.now();
    const today = utcDate(clock);
    const emitted = emitRoutes(
      { version: 1, routes: [{ pattern: '/legacy/:id', methods: ['GET'], origin: 'server', status: 'retired', firstRelease: 'v1.0.0', lastRelease: 'v1.2.0', lastReleaseDate: today }] },
      { today, clientRoutes: false },
    );
    const t = await setup(fw, { config: { routes: emitted }, internals: { now: () => clock } });
    try {
      assert.equal(emitted.retiredPaths?.length, 1);
      await t.req('/legacy/9');
      assert.equal(t.mock.relayed.length, 0);
      clock += 100 * 86400_000; // past last-release date + 3 months
      await t.req('/legacy/9');
      assert.equal(t.mock.relayed.length, 1);
      assert.equal(t.mock.relayed[0].url, '/legacy/9');
    } finally {
      await t.close();
    }
  });
}
