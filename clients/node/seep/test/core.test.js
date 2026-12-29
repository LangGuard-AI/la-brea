// createSeep() against a mock seep listener: forwards, hits, holds, caps, breaker, faults, the
// header allowlist, bodies, the kill switch and dry-run.

import test from 'node:test';
import assert from 'node:assert/strict';
import https from 'node:https';
import process from 'node:process';
import { createSeep } from '../src/core.js';
import { Guard } from '../src/clientip.js';
import { jsonEtag, statEtag } from '../src/bait.js';
import { siteB64, memLogger, recorder, internals, sleep } from './helpers/env.js';
import { startMock, healthBody, ENV_BODY, JSON_BODY, LAST_MODIFIED } from './helpers/mock.js';

/**
 * A mock listener and an instance pointed at it, after the first health check.
 * @param {{ mock?: any, config?: Record<string, unknown>, timing?: Record<string, number> }} [o]
 */
async function setup(o = {}) {
  const mock = await startMock(o.mock);
  const log = memLogger();
  const s = createSeep({ site: siteB64({ port: mock.port }), logger: log, ...(o.config ?? {}) }, internals(o.timing));
  await s.ready();
  return {
    mock,
    s,
    log,
    close: async () => {
      await s.close();
      await mock.close();
    },
  };
}

/** @param {string} target @param {Record<string, unknown>} [over] @returns {any} */
const req = (target, over = {}) => ({
  method: 'GET',
  target,
  headers: { 'user-agent': 'curl/8.4.0', accept: '*/*', host: 'www.example.com' },
  peer: '203.0.113.9',
  ...over,
});

/** @param {any} s @param {any} input @param {any} [w] */
async function run(s, input, w = recorder()) {
  const t0 = performance.now();
  const r = await s.handle(input, w);
  return { ...r, w, ms: performance.now() - t0 };
}

const kinds = (/** @type {any} */ w) => w.calls.map((/** @type {any} */ c) => c.kind);

test('health: the package reads state, floor, jitter and manifest; the request is signed with ip=- and raw=-', async () => {
  const t = await setup();
  try {
    const h = t.s.healthState();
    assert.equal(h?.state, 'on');
    assert.equal(h?.floorMs, 150);
    assert.equal(h?.manifest.length, 2);
    assert.deepEqual(h?.passFields, ['password', 'pass', 'passwd']);
    const rec = t.mock.requests[0];
    assert.equal(rec.url, '/.seep/health');
    assert.equal(rec.auth.ok, true);
    assert.equal(rec.auth.fields.ip, '-');
    assert.equal(rec.auth.fields.raw, '-');
    assert.equal(rec.headers['user-agent'], 'labrea-seep/0.1.0');
  } finally {
    await t.close();
  }
});

test('a suspect miss forwards; a core miss gives the native 404 with no added hold', async () => {
  const t = await setup({ mock: { health: () => healthBody({ floor_ms: 600 }) } });
  try {
    const r = await run(t.s, req('/wp-login.php?x=1'));
    assert.equal(r.tag, 'miss');
    assert.equal(r.w.tagged, 'miss');
    assert.deepEqual(kinds(r.w), ['native']);
    assert.ok(r.ms < 400, `no added hold (${r.ms} ms)`);
    const rec = t.mock.relayed[0];
    assert.equal(rec.url, '/wp-login.php?x=1');
    assert.equal(rec.auth.ok, true);
    assert.equal(rec.auth.fields.ip, '203.0.113.9');
    assert.equal(rec.auth.fields.bs, 'none');
    assert.equal(rec.auth.fields.raw, '-');
    assert.equal(rec.headers['user-agent'], 'curl/8.4.0');
    assert.equal(rec.headers['accept-encoding'], 'identity');
    assert.equal(rec.headers['content-length'], undefined);
    assert.equal(rec.headers.host, `127.0.0.1:${t.mock.port}`, 'a fixed Host: never the customer host');
  } finally {
    await t.close();
  }
});

test('the canonical target is sent and the raw target is signed', async () => {
  const t = await setup();
  try {
    await run(t.s, req('//admin/./%61pi?q=%2F'));
    const rec = t.mock.relayed[0];
    assert.equal(rec.url, '/admin/api?q=%2F');
    assert.equal(rec.auth.raw, '//admin/./%61pi?q=%2F');
  } finally {
    await t.close();
  }
});

test('a dotfile bait hit copies send: headers, 304, 206 and HEAD; La Brea headers never pass', async () => {
  const t = await setup();
  try {
    const r = await run(t.s, req('/%2eenv'));
    assert.equal(r.tag, 'bait');
    assert.deepEqual(kinds(r.w), ['send']);
    const reply = r.w.calls[0].reply;
    const size = Buffer.byteLength(ENV_BODY);
    const etag = statEtag(size, Date.parse(LAST_MODIFIED));
    assert.equal(reply.status, 200);
    assert.deepEqual(reply.headers, {
      'Accept-Ranges': 'bytes',
      'Cache-Control': 'public, max-age=0',
      'Last-Modified': LAST_MODIFIED,
      ETag: etag,
      'Content-Type': 'application/octet-stream',
      'Content-Length': String(size),
    });
    assert.equal(reply.body.toString(), ENV_BODY);

    const r304 = await run(t.s, req('/.env', { headers: { 'if-none-match': etag } }));
    assert.equal(r304.w.calls[0].reply.status, 304);
    assert.equal(r304.w.calls[0].reply.body.length, 0);
    assert.equal(r304.w.calls[0].reply.headers['Content-Type'], undefined);

    const r206 = await run(t.s, req('/.env', { headers: { range: 'bytes=0-6' } }));
    assert.equal(r206.w.calls[0].reply.status, 206);
    assert.equal(r206.w.calls[0].reply.headers['Content-Range'], `bytes 0-6/${size}`);
    assert.equal(r206.w.calls[0].reply.body.toString(), 'APP_ENV');

    const r416 = await run(t.s, req('/.env', { headers: { range: `bytes=${size + 10}-` } }));
    assert.equal(r416.w.calls[0].reply.status, 416);

    const rh = await run(t.s, req('/.env', { method: 'HEAD' }));
    assert.equal(rh.w.calls[0].reply.status, 200);
    assert.equal(rh.w.calls[0].reply.headers['Content-Length'], String(size));
    assert.equal(rh.w.calls[0].reply.body.length, 0);
    assert.equal(t.mock.relayed.at(-1)?.method, 'HEAD');
  } finally {
    await t.close();
  }
});

test('JSON bait: an ETag only where the framework adds one (baitEtag auto), or as baitEtag says', async () => {
  const t = await setup();
  try {
    const a = await run(t.s, req('/config.json', { jsonEtag: true }));
    const reply = a.w.calls[0].reply;
    assert.equal(reply.headers['Content-Type'], 'application/json; charset=utf-8');
    assert.equal(reply.headers.ETag, jsonEtag(Buffer.from(JSON_BODY)));
    assert.equal(reply.body.toString(), JSON_BODY);
    const b = await run(t.s, req('/config.json'));
    assert.equal(b.w.calls[0].reply.headers.ETag, undefined);
    const c = await run(t.s, req('/config.json', { jsonEtag: true, headers: { 'if-none-match': reply.headers.ETag } }));
    assert.equal(c.w.calls[0].reply.status, 304);
  } finally {
    await t.close();
  }
  const u = await setup({ config: { baitEtag: false } });
  try {
    const a = await run(u.s, req('/config.json', { jsonEtag: true }));
    assert.equal(a.w.calls[0].reply.headers.ETag, undefined);
  } finally {
    await u.close();
  }
});

test('a sink hit writes sinkReply; JSON raw, urlencoded rebuilt and multipart bodies', async () => {
  const t = await setup();
  try {
    const raw = Buffer.from('{ "username": "admin",   "password": "Winter2026!" }');
    const r = await run(t.s, req('/x/login', { method: 'POST', headers: { 'content-type': 'application/json', 'content-length': '999' }, body: { kind: 'raw', bytes: raw } }));
    assert.equal(r.tag, 'sink');
    const reply = r.w.calls[0].reply;
    assert.equal(reply.status, 401);
    assert.equal(reply.body.toString(), '{"message":"Unauthorized"}');
    assert.equal(reply.headers['Content-Type'], 'application/json; charset=utf-8');
    let rec = t.mock.relayed.at(-1);
    assert.equal(rec?.auth.fields.bs, 'raw');
    assert.deepEqual(rec?.body, raw);
    assert.equal(rec?.headers['content-length'], String(raw.length));

    const f = await run(t.s, req('/signin', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: { kind: 'parsed', value: { username: 'admin', password: 'p@ss word' } } }));
    assert.equal(f.tag, 'sink');
    rec = t.mock.relayed.at(-1);
    assert.equal(rec?.auth.fields.bs, 'rebuilt');
    assert.equal(rec?.body.toString(), 'username=admin&password=p%40ss%20word');

    const m = await run(t.s, req('/upload', { method: 'POST', headers: { 'content-type': 'multipart/form-data; boundary=x' }, body: { kind: 'raw', bytes: Buffer.from('--x\r\n') } }));
    assert.equal(m.tag, 'miss');
    rec = t.mock.relayed.at(-1);
    assert.equal(rec?.auth.fields.bs, 'none');
    assert.equal(rec?.body.length, 0);
    assert.equal(rec?.headers['content-length'], '0');
    assert.equal(rec?.headers['content-type'], 'multipart/form-data; boundary=x');
  } finally {
    await t.close();
  }
  const u = await setup({ config: { sinkReply: { status: 403, body: { error: 'forbidden' } } } });
  try {
    const r = await run(u.s, req('/x/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: { kind: 'parsed', value: { username: 'a', password: 'b' } } }));
    assert.equal(r.w.calls[0].reply.status, 403);
    assert.equal(r.w.calls[0].reply.body.toString(), '{"error":"forbidden"}');
  } finally {
    await u.close();
  }
});

test('a stream body is read before a slot; padded JSON, an expanding form and a GET with Content-Length on one pooled socket', async () => {
  const { Readable } = await import('node:stream');
  const t = await setup();
  try {
    const padded = '{"username":"a",' + ' '.repeat(3000) + '"password":"b"}';
    await run(t.s, req('/a', { method: 'POST', headers: { 'content-type': 'application/json' }, body: { kind: 'stream', stream: Readable.from([Buffer.from(padded.slice(0, 100)), Buffer.from(padded.slice(100))]) } }));
    await run(t.s, req('/b', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: { kind: 'parsed', value: { user: { name: 'x', tags: ['1', '2'] } } } }));
    await run(t.s, req('/c', { headers: { 'content-length': '50', 'transfer-encoding': 'chunked' } }));
    const [a, b, c] = t.mock.relayed;
    assert.equal(a.body.toString(), padded);
    assert.equal(a.auth.fields.bs, 'raw');
    assert.equal(b.body.toString(), 'user%5Bname%5D=x&user%5Btags%5D%5B0%5D=1&user%5Btags%5D%5B1%5D=2');
    assert.equal(c.method, 'GET');
    assert.equal(c.body.length, 0);
    assert.equal(c.headers['content-length'], undefined);
    assert.equal(c.headers['transfer-encoding'], undefined);
    assert.ok(a.port === b.port && b.port === c.port, 'one pooled socket');
  } finally {
    await t.close();
  }
});

test('only the header allowlist reaches La Brea, also when an APM agent injects trace headers', async () => {
  const t = await setup();
  const orig = https.request;
  try {
    /** @type {any} */ (https).request = function (/** @type {any} */ opts, /** @type {any} */ cb) {
      opts.headers = { ...opts.headers, traceparent: '00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01', baggage: 'k=v' };
      const r = orig.call(this, opts, cb);
      r.setHeader('sentry-trace', '0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-1');
      r.setHeader('x-datadog-trace-id', '1234');
      return r;
    };
    const headers = {
      'user-agent': 'curl/8.4.0', accept: '*/*', 'accept-language': 'en', 'content-type': 'application/json', host: 'www.example.com',
      cookie: 'sid=secret', authorization: undefined, 'x-forwarded-for': '192.0.2.5', referer: 'https://other.example.com/', 'x-api-key': 'k',
    };
    await run(t.s, req('/x', { method: 'POST', headers, body: { kind: 'parsed', value: { a: 1 } } }));
    const rec = t.mock.relayed.at(-1);
    const allowed = new Set(['host', 'user-agent', 'accept', 'accept-language', 'content-type', 'content-length', 'accept-encoding', 'seep-auth', 'connection']);
    assert.deepEqual(rec?.names.filter((n) => !allowed.has(n)), []);
    for (const n of ['traceparent', 'baggage', 'sentry-trace', 'x-datadog-trace-id', 'cookie', 'x-forwarded-for', 'referer']) assert.ok(!rec?.names.includes(n), n);
    assert.equal(rec?.headers['user-agent'], 'curl/8.4.0');
    assert.equal(rec?.headers['accept-language'], 'en');
  } finally {
    /** @type {any} */ (https).request = orig;
    await t.close();
  }
});

test('real-user signals: the native 404 at once and no forward on other paths; no change on bait paths', async () => {
  const t = await setup();
  try {
    const signals = [
      { headers: { 'sec-fetch-site': 'same-origin' } },
      { headers: { authorization: 'Bearer abc' } },
      { headers: { 'proxy-authorization': 'Basic abc' } },
      { headers: { host: 'www.example.com', referer: 'https://www.example.com/app' } },
      { realUser: true },
      { realUser: () => true },
    ];
    for (const sig of signals) {
      const before = t.mock.relayed.length;
      const r = await run(t.s, req('/nope', sig));
      assert.equal(r.tag, null);
      assert.deepEqual(kinds(r.w), ['native']);
      assert.ok(r.ms < 50, `at once (${r.ms} ms)`);
      assert.equal(t.mock.relayed.length, before, JSON.stringify(sig));
    }
    const base = await run(t.s, req('/.env'));
    for (const sig of signals) {
      const r = await run(t.s, req('/.env', sig));
      assert.equal(r.tag, 'bait', JSON.stringify(sig));
      assert.equal(r.w.calls[0].reply.status, base.w.calls[0].reply.status);
      assert.equal(r.w.calls[0].reply.headers['Content-Type'], base.w.calls[0].reply.headers['Content-Type']);
    }
  } finally {
    await t.close();
  }
  const u = await setup({ config: { isRealUser: (/** @type {any} */ r) => r.user !== undefined } });
  try {
    const r = await run(u.s, req('/nope', { native: { user: 'alice' }, realUser: false }));
    assert.equal(r.tag, null);
    assert.equal(u.mock.relayed.length, 0);
    const r2 = await run(u.s, req('/nope', { native: {}, realUser: true }));
    assert.equal(r2.tag, 'miss', 'isRealUser wins over the adapter check');
  } finally {
    await u.close();
  }
});

test('retired paths: every method, no hold, zero bytes to La Brea; a matching bait entry is dropped and logged once; expiry', async () => {
  const soon = new Date(Date.now() + 1500).toISOString();
  const routes = { version: 1, retiredPaths: [{ path: '/old/:id', expires: '2999-01-01' }, { path: '/files/*', expires: '2999-01-01' }, { path: '/.env', expires: '2999-01-01' }, { path: '/gone', expires: soon }] };
  const t = await setup({ config: { routes } });
  try {
    for (const [m, p] of [['GET', '/old/42'], ['POST', '/old/42'], ['DELETE', '/files/a/b'], ['GET', '/.env'], ['GET', '/%2eenv']]) {
      const r = await run(t.s, req(p, { method: m }));
      assert.equal(r.tag, null);
      assert.ok(r.ms < 50, `${m} ${p} at once`);
    }
    assert.equal(t.mock.relayed.length, 0);
    assert.equal(t.log.count(/bait path \/\.env is a retired path/), 1);
    assert.deepEqual(t.s.reportNow().droppedBait, ['/.env']);
    const before = await run(t.s, req('/gone'));
    assert.equal(before.tag, null);
    await sleep(1600);
    const after = await run(t.s, req('/gone'));
    assert.equal(after.tag, 'miss', 'relayed after expiry, with no new build');
    assert.equal(t.mock.relayed.length, 1);
  } finally {
    await t.close();
  }
});

test('exclusions also match a path with an escape the canonical form keeps out (%40, %20, UTF-8); such a path is never forwarded', async () => {
  const routes = { version: 1, retiredPaths: [{ path: '/files/:name', expires: '2999-01-01' }] };
  const t = await setup({ config: { excludePaths: ['/v1/*'], routes } });
  try {
    const app = { headers: { 'user-agent': 'okhttp/4.12.0', host: 'www.example.com' } };
    for (const p of ['/v1/users/a%40example.com', '/v1/search/my%20report?q=1', '/files/r%C3%A9sum%C3%A9.pdf', '/v1//x/./a%2Fb']) {
      const r = await run(t.s, req(p, app));
      assert.equal(r.tag, null, p);
      assert.deepEqual(kinds(r.w), ['native']);
      assert.ok(r.ms < 50, `${p} at once (${r.ms} ms)`);
    }
    assert.equal(t.s.stats().reasons['exclude-path'], 3);
    assert.equal(t.s.stats().reasons.retired, 1);
    for (const p of ['/other/a%40b', '/v1/%2e%2e%2fadmin', '/v1/a%zz']) {
      const r = await run(t.s, req(p, app));
      assert.equal(r.tag, 'miss', p);
      assert.ok(r.ms >= 140, `${p}: the shape hold (${r.ms} ms)`);
    }
    assert.equal(t.mock.relayed.length, 0);
  } finally {
    await t.close();
  }
});

test('the concentration guard holds only the hot network; other clients still forward', async () => {
  const t = await setup();
  try {
    t.s.guard = new Guard(10, 0.2); // trips at 3 of the last 10
    const hot = (/** @type {string} */ p) => t.s.decide(req(p, { peer: '198.51.100.7' }));
    assert.equal(hot('/a').action, 'forward');
    assert.equal(hot('/b').action, 'forward');
    assert.equal(hot('/c').reason, 'guard');
    assert.equal(hot('/.env').reason, 'guard');
    const other = t.s.decide(req('/.env', { peer: '203.0.113.50' }));
    assert.equal(other.action, 'forward');
    assert.equal(other.reason, 'bait');
    assert.equal(t.s.stats().guard, true);
    assert.equal(t.log.count(/one network \(198\.51\.100\.0\/24\)/), 1);
  } finally {
    await t.close();
  }
});

test('a 200 hit for a path outside the manifest is not served: the local hold and the native 404', async () => {
  const t = await setup({
    mock: {
      route: (/** @type {any} */ rec) =>
        rec.url === '/backup.sql'
          ? { status: 200, headers: { 'Content-Type': 'application/octet-stream', 'Seep-Result': 'hit' }, body: 'test-only dump\n' }
          : { status: 404 },
    },
  });
  try {
    const r = await run(t.s, req('/backup.sql'));
    assert.equal(r.tag, 'miss');
    assert.deepEqual(kinds(r.w), ['native']);
    assert.ok(r.ms >= 140, `held (${r.ms} ms)`);
    assert.equal(t.mock.relayed.length, 1);
  } finally {
    await t.close();
  }
});

test('async onResult and isRealUser: a rejection is caught, and a promise counts as a real user', async () => {
  let unhandled = 0;
  const onUnhandled = () => unhandled++;
  process.on('unhandledRejection', onUnhandled);
  const t = await setup({ config: { onResult: async () => { throw new Error('metrics down'); } } });
  const u = await setup({ config: { isRealUser: async () => { throw new Error('session store down'); } } });
  try {
    const r = await run(t.s, req('/.env'));
    assert.equal(r.tag, 'bait');
    const r2 = await run(u.s, req('/nope'));
    assert.equal(r2.tag, null);
    assert.equal(u.s.stats().reasons['real-user'], 1);
    assert.equal(u.mock.relayed.length, 0);
    await sleep(50);
    assert.equal(unhandled, 0);
  } finally {
    process.off('unhandledRejection', onUnhandled);
    await t.close();
    await u.close();
  }
});

test('local holds: hold-only waits one floor from the decision; a fast failure too', async () => {
  const t = await setup({ mock: { health: () => healthBody({ state: 'hold-only', floor_ms: 200 }) } });
  try {
    const r = await run(t.s, req('/nope'));
    assert.equal(r.tag, 'miss');
    assert.deepEqual(kinds(r.w), ['native']);
    assert.ok(r.ms >= 195, `held ${r.ms} ms`);
    const b = await run(t.s, req('/.env'));
    assert.equal(b.tag, 'miss');
    assert.ok(b.ms >= 195);
    assert.equal(t.mock.relayed.length, 0);
  } finally {
    await t.close();
  }
  const u = await setup({ mock: { health: () => healthBody({ floor_ms: 200 }) } });
  try {
    await u.mock.close(); // La Brea goes away: the next forward fails at connect
    u.s.agent?.destroy();
    const r = await run(u.s, req('/nope'));
    assert.equal(r.tag, 'miss');
    assert.ok(r.ms >= 195, `a fast failure is held ${r.ms} ms`);
    assert.equal(u.s.stats().failures, 1);
  } finally {
    await u.s.close();
  }
});

test('the kill switch: state off gives the native 404 at once, with no hold and no forward', async () => {
  const t = await setup({ mock: { health: () => healthBody({ state: 'off' }) } });
  try {
    const r = await run(t.s, req('/.env'));
    assert.equal(r.tag, null);
    assert.ok(r.ms < 50);
    assert.equal(t.mock.relayed.length, 0);
    assert.equal(t.log.count(/state off/), 1);
  } finally {
    await t.close();
  }
});

test('the breaker opens after 5 failures in a row, holds locally, then a health probe closes it', async () => {
  let fail = true;
  const t = await setup({ mock: { route: () => (fail ? { fault: 'reset' } : { status: 404 }) } });
  try {
    for (let i = 0; i < 5; i++) {
      const r = await run(t.s, req('/x' + i));
      assert.equal(r.tag, 'miss');
      assert.ok(r.ms >= 145, 'a failure is held');
    }
    assert.equal(t.s.stats().breakerOpen, true);
    assert.equal(t.log.count(/forwards stop/), 1);
    const n = t.mock.relayed.length;
    const held = await run(t.s, req('/y'));
    assert.equal(held.tag, 'miss');
    assert.ok(held.ms >= 145);
    assert.equal(t.mock.relayed.length, n, 'no forward while open');
    fail = false;
    await sleep(600); // breakerOpenMs 400, then the probe
    assert.equal(t.s.stats().breakerOpen, false);
    assert.equal(t.log.count(/forwards resume/), 1);
    const ok = await run(t.s, req('/z'));
    assert.equal(ok.tag, 'miss');
    assert.equal(t.mock.relayed.length, n + 1);
  } finally {
    await t.close();
  }
});

test('the deadline: a hung reply gives the native 404 at the deadline; timeouts do not count for the breaker', async () => {
  const t = await setup({ mock: { route: () => ({ fault: 'hang' }) }, timing: { deadlineMs: 700 } });
  try {
    const r = await run(t.s, req('/slow'));
    assert.equal(r.tag, 'miss');
    assert.ok(r.ms >= 690 && r.ms < 1200, `${r.ms} ms`);
    assert.equal(t.s.stats().timeouts, 1);
    assert.equal(t.s.stats().failures, 0);
  } finally {
    await t.close();
  }
});

test('a 401 reject gives the native 404 at once and starts a health check', async () => {
  const t = await setup({ mock: { route: () => ({ status: 401 }) } });
  try {
    const before = t.mock.healthCount;
    const r = await run(t.s, req('/x'));
    assert.equal(r.tag, 'miss');
    assert.ok(r.ms < 140);
    await sleep(100);
    assert.equal(t.mock.healthCount, before + 1);
  } finally {
    await t.close();
  }
});

test('a burst of 40 concurrent requests gives the same hits as a serial run', async () => {
  const t = await setup({ mock: { delayMs: 30 } });
  try {
    const targets = Array.from({ length: 40 }, (_, i) => (i % 3 === 0 ? '/.env' : i % 3 === 1 ? '/config.json' : `/miss${i}`));
    const serial = [];
    for (let i = 0; i < 40; i++) serial.push((await run(t.s, req(targets[i], { peer: `203.0.113.${i + 1}` }))).tag);
    const burst = await Promise.all(targets.map((p, i) => run(t.s, req(p, { peer: `198.51.100.${i + 1}` }))));
    assert.deepEqual(burst.map((r) => r.tag), serial);
    assert.equal(t.s.stats().caps, 0);
  } finally {
    await t.close();
  }
});

test('over a hard cap: a fast native 404, counted', async () => {
  const t = await setup({ mock: { delayMs: 200 } });
  try {
    const burst = await Promise.all(Array.from({ length: 40 }, (_, i) => run(t.s, req('/m' + i))));
    const capped = burst.filter((r) => r.tag === null);
    assert.equal(capped.length, 22, '2 active and 16 queued per client');
    for (const r of capped) assert.ok(r.ms < 100, `fast (${r.ms} ms)`);
    assert.equal(t.s.stats().caps, 22);
  } finally {
    await t.close();
  }
  const u = await setup({ mock: { delayMs: 200 }, config: { maxSuspects: 4 } });
  try {
    const burst = await Promise.all(Array.from({ length: 40 }, (_, i) => run(u.s, req('/m' + i, { peer: `203.0.113.${i + 1}` }))));
    assert.equal(burst.filter((r) => r.tag === null).length, 36);
    assert.equal(u.s.stats().caps, 36);
  } finally {
    await u.close();
  }
});

test('fault injection: a reset in the middle of a body, a client abort during a hold, a late socket error', async () => {
  const t = await setup({ mock: { route: (/** @type {any} */ rec) => (rec.url === '/.env' ? { status: 200, headers: { 'Seep-Result': 'hit', 'Content-Type': 'application/octet-stream' }, body: 'A=1\n', fault: 'midbody' } : { status: 404 }) } });
  try {
    const r = await run(t.s, req('/.env'));
    assert.equal(r.tag, 'miss');
    assert.deepEqual(kinds(r.w), ['native']);
    assert.ok(r.ms >= 145, 'held to the floor');
    assert.equal(t.s.stats().failures, 0, 'a reset after the reply starts does not count');

    await run(t.s, req('/ok'));
    const agent = /** @type {any} */ (t.s.agent);
    for (const list of Object.values(agent.freeSockets ?? {})) for (const sock of /** @type {any[]} */ (list)) sock.emit('error', new Error('late'));
    await sleep(20);
  } finally {
    await t.close();
  }
  const u = await setup({ mock: { health: () => healthBody({ state: 'hold-only', floor_ms: 500 }) } });
  try {
    const ac = new AbortController();
    let gone = false;
    const w = recorder({ sent: () => gone });
    setTimeout(() => {
      gone = true;
      ac.abort();
    }, 50);
    const r = await run(u.s, req('/nope', { signal: ac.signal }), w);
    assert.equal(r.tag, null);
    assert.ok(r.ms < 300, `the hold ends on abort (${r.ms} ms)`);
    assert.deepEqual(kinds(w), []);
    assert.equal(u.s.stats().aborts, 1);
  } finally {
    await u.close();
  }
});

test('a private peer with no SEEP_PROXY forwards nothing and logs one warning; SEEP_PROXY aws-alb derives the client', async () => {
  const t = await setup();
  try {
    for (let i = 0; i < 3; i++) {
      const r = await run(t.s, req('/nope', { peer: '10.0.0.5', headers: { 'x-forwarded-for': '203.0.113.9' } }));
      assert.equal(r.tag, null);
    }
    assert.equal(t.mock.relayed.length, 0);
    assert.equal(t.log.count(/not a public address/), 1);
  } finally {
    await t.close();
  }
  const u = await setup({ config: { proxy: 'aws-alb' } });
  try {
    await run(u.s, req('/nope', { peer: '::ffff:10.0.0.5', headers: { 'x-forwarded-for': '192.0.2.5, 203.0.113.9' } }));
    assert.equal(u.mock.relayed[0].auth.fields.ip, '203.0.113.9');
  } finally {
    await u.close();
  }
});

test('fallback-hook mode: client routes at once; without them, non-bait GET is not forwarded or held', async () => {
  const t = await setup();
  try {
    const a = await run(t.s, req('/app/page', { fallback: true }));
    assert.equal(a.tag, null);
    assert.ok(a.ms < 50);
    const b = await run(t.s, req('/.env', { fallback: true }));
    assert.equal(b.tag, 'bait');
    const c = await run(t.s, req('/api/x', { fallback: true, method: 'POST' }));
    assert.equal(c.tag, 'miss');
    assert.equal(t.mock.relayed.length, 2);
  } finally {
    await t.close();
  }
  const u = await setup({ config: { routes: { version: 1, clientRoutes: ['/app/:id'] } } });
  try {
    const a = await run(u.s, req('/app/7', { fallback: true }));
    assert.equal(a.tag, null);
    const b = await run(u.s, req('/other', { fallback: true }));
    assert.equal(b.tag, 'miss');
    assert.equal(u.mock.relayed.length, 1);
  } finally {
    await u.close();
  }
});

test('dry-run: health runs, nothing is forwarded or held, the report counts the decisions', async () => {
  const t = await setup({ config: { mode: 'dry-run' } });
  try {
    const results = [
      await run(t.s, req('/.env')),
      await run(t.s, req('/nope')),
      await run(t.s, req('/x/login', { method: 'POST', headers: { 'content-type': 'application/json', 'user-agent': 'python-requests/2.31' }, body: { kind: 'parsed', value: { username: 'a', password: 'b' } } })),
      await run(t.s, req('/nope', { headers: { 'sec-fetch-site': 'none' } })),
    ];
    for (const r of results) {
      assert.equal(r.tag, null);
      assert.ok(r.ms < 50);
    }
    assert.equal(t.mock.relayed.length, 0);
    assert.equal(t.s.stats().healthOk, 1);
    const rep = t.s.reportNow();
    assert.equal(rep.bait['/.env'], 1);
    assert.equal(rep.suspects['/nope'], 1);
    assert.equal(rep.credentialPosts['/x/login python application/json'], 1);
    assert.deepEqual(rep.topIps[0], ['203.0.113.9', 3]);
    assert.equal(rep.forwards, 3);
  } finally {
    await t.close();
  }
});

test('the client address of a real user then a suspect from the same (IP, UA) shows in the report', async () => {
  const t = await setup();
  try {
    await run(t.s, req('/nope', { headers: { 'user-agent': 'Mozilla/5.0', 'sec-fetch-site': 'none' } }));
    await run(t.s, req('/other', { headers: { 'user-agent': 'Mozilla/5.0' } }));
    assert.equal(t.s.reportNow().realUserThenSuspect['/other'], 1);
  } finally {
    await t.close();
  }
});

test('close() wakes held requests: they get the native 404 at once', async () => {
  const t = await setup({ mock: { health: () => healthBody({ state: 'hold-only', floor_ms: 2000 }) } });
  try {
    const p = run(t.s, req('/nope'));
    await sleep(50);
    await t.s.close();
    const r = await p;
    assert.deepEqual(kinds(r.w), ['native']);
    assert.ok(r.ms < 500);
  } finally {
    await t.close();
  }
});

test('an exception inside the package gives the native 404, never a throw', async () => {
  const t = await setup();
  try {
    const bad = req('/nope');
    Object.defineProperty(bad, 'peer', { get() { throw new Error('boom'); } });
    const r = await run(t.s, bad);
    assert.equal(r.tag, null);
    assert.deepEqual(kinds(r.w), ['native']);
    assert.equal(t.s.stats().errors, 1);
    const w = { send() { throw new Error('send fails'); }, native() { return 'n'; } };
    const r2 = await t.s.handle(req('/.env'), /** @type {any} */ (w));
    assert.equal(r2.tag, 'bait');
    assert.equal(r2.result, 'n');
  } finally {
    await t.close();
  }
});
