// The contract suite: a real Express app with labrea-seep against La Brea's real seep listener.
// The Go test TestSeepContract (internal/core/seep_contract_test.go) starts the listener on
// 127.0.0.1 with two sites, bait@1 (profile bait) and quiet@1 (profile quiet), and runs this file
// with these variables:
//   SEEP_CONTRACT_CONTROL  its control server: GET /events?name=, POST /use, GET /direct
//   SEEP_CONTRACT_BAIT     bait@1's site file (a SEEP_SITE value)
//   SEEP_CONTRACT_QUIET    quiet@1's site file
//   SEEP_CONTRACT_RUNTIME  node or deno: the passwords this run posts carry it
// Without SEEP_CONTRACT_CONTROL no test runs. Test values only: documentation and loopback
// addresses, test passwords.

import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import process from 'node:process';
import { randomBytes } from 'node:crypto';
import express from 'express5';
import { createSeep } from '../../src/core.js';
import { seep, keepRaw } from '../../src/adapters/express.js';
import { spkiPin } from '../../src/tls.js';
import { fixture, internals, memLogger } from '../helpers/env.js';
import { listen, rawRequest } from '../helpers/http.js';

const CONTROL = process.env.SEEP_CONTRACT_CONTROL;
const BAIT = process.env.SEEP_CONTRACT_BAIT ?? '';
const QUIET = process.env.SEEP_CONTRACT_QUIET ?? '';
const RUNTIME = process.env.SEEP_CONTRACT_RUNTIME ?? 'node';
const CLIENT = '203.0.113.9';
const UA = 'curl/8.5.0';

/**
 * One call to the control server, on a connection of its own.
 * @param {string} method @param {string} path @param {unknown} [body]
 * @returns {Promise<any>}
 */
function ctl(method, path, body) {
  return new Promise((resolve, reject) => {
    const data = body === undefined ? undefined : Buffer.from(JSON.stringify(body));
    /** @type {Record<string, string | number>} */
    const headers = { Connection: 'close' };
    if (data) Object.assign(headers, { 'Content-Type': 'application/json', 'Content-Length': data.length });
    const req = http.request(CONTROL + path, { method, agent: false, headers }, (res) => {
      /** @type {Buffer[]} */
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        if ((res.statusCode ?? 500) >= 300) reject(new Error(`control ${method} ${path}: ${res.statusCode} ${text}`));
        else resolve(text ? JSON.parse(text) : null);
      });
    });
    req.on('error', reject);
    req.end(data);
  });
}

/** La Brea's events named name. @param {string} name @returns {Promise<any[]>} */
const events = (name) => ctl('GET', '/events?name=' + encodeURIComponent(name));
/** The request events of the seep listener: one per relayed request. */
const relayed = async () => (await events('request')).filter((e) => e.listener === 'seep');
/** A reload (SIGHUP) that puts site on 127.0.0.1, the apps' address, in state. @param {'bait' | 'quiet'} site @param {'on' | 'hold-only' | 'off'} state */
const use = (site, state) => ctl('POST', '/use', { site, state });
/** The listener's own reply for path, signed with site's key, for the same client. @param {string} site @param {string} path */
const direct = (site, path) => ctl('GET', `/direct?site=${site}&method=GET&path=${encodeURIComponent(path)}&ip=${CLIENT}&ua=${encodeURIComponent(UA)}`);

/**
 * The app: a header from earlier middleware, body parsers that keep the raw bytes, one route, the
 * miss hook (when s is given) and an error handler. With no s it is the reference app.
 * @param {any} s
 */
function makeApp(s) {
  const app = express();
  app.use((/** @type {any} */ _req, /** @type {any} */ res, /** @type {any} */ next) => {
    res.setHeader('X-App', '1');
    next();
  });
  app.use(express.json({ verify: keepRaw }));
  app.use(express.urlencoded({ extended: true, verify: keepRaw }));
  app.get('/health', (/** @type {any} */ _req, /** @type {any} */ res) => res.type('text').send('ok'));
  if (s) app.use(seep(s));
  app.use((/** @type {any} */ err, /** @type {any} */ _req, /** @type {any} */ res, /** @type {any} */ _next) => res.status(500).type('text').send('error: ' + err.message));
  return app;
}

/**
 * A package instance for site, its app, and the reference app.
 * @param {string} site a SEEP_SITE value
 */
async function setup(site) {
  const log = memLogger();
  /** @type {Array<[string, unknown]>} */
  const tags = [];
  const s = createSeep(
    { site, logger: log, trustedProxies: ['127.0.0.1'], onResult: (/** @type {string} */ t, /** @type {any} */ req) => tags.push([t, req.res?.locals?.seep]) },
    internals(),
  );
  await s.ready();
  const app = await listen(makeApp(s));
  const ref = await listen(makeApp(null));
  /** @param {number} port */
  const sender = (port) => (/** @type {string} */ target, /** @type {any} */ r = {}) =>
    rawRequest(port, { target, ...r, headers: { 'User-Agent': UA, Accept: '*/*', 'X-Forwarded-For': CLIENT, ...(r.headers ?? {}) } });
  return {
    s,
    log,
    tags,
    req: sender(app.port),
    ref: sender(ref.port),
    close: async () => {
      await app.close();
      await ref.close();
      await s.close();
    },
  };
}

const JSON_TYPE = { 'Content-Type': 'application/json' };

if (!CONTROL) {
  test('the seep contract suite', { skip: 'SEEP_CONTRACT_CONTROL is not set: go test -run TestSeepContract ./internal/core/ runs this file' }, () => {});
} else {
  test("bait: La Brea's bait file, byte for byte, with the headers of a static file and the tag bait", async () => {
    await use('bait', 'on');
    const t = await setup(BAIT);
    try {
      const h = t.s.healthState();
      assert.ok(h, 'the first health check passed');
      assert.equal(h.state, 'on');
      assert.ok(h.userFields.includes('username') && h.passFields.includes('password'), 'the sink field names');
      const env = h.manifest.find((e) => e.contentType === 'application/octet-stream');
      assert.ok(env, 'the manifest lists a dotenv file');
      assert.deepEqual(env.methods, ['GET', 'HEAD']);
      const n0 = (await relayed()).length;
      const r = await t.req(env.path);
      assert.equal(r.status, 200);
      assert.equal(r.headers['content-type'], 'application/octet-stream');
      assert.equal(r.headers['last-modified'], env.lastModified);
      assert.equal(r.headers['content-length'], String(r.body.length));
      assert.equal(r.headers['accept-ranges'], 'bytes');
      assert.equal(r.headers['x-app'], '1', 'a header from earlier middleware stays');
      assert.equal(r.headers['seep-result'], undefined, "La Brea's headers never reach the client");
      assert.equal(r.headers['set-cookie'], undefined);
      assert.match(r.body, /_BACKOFFICE_PASSWORD=/);
      const evs = await relayed();
      assert.equal(evs.length, n0 + 1, 'one relayed request');
      const ev = evs.at(-1);
      assert.deepEqual([ev.seep, ev.uri, ev.status, ev.trigger, ev.ip], ['bait', env.path, 200, 'seep.env', CLIENT]);
      const d = await direct('bait', env.path);
      assert.equal(d.status, 200);
      assert.equal(d.headers['seep-result'], 'hit');
      assert.equal(Buffer.from(d.body, 'base64').toString('latin1'), r.body, 'the app sends the bytes La Brea sends');
      const head = await t.req(env.path, { method: 'HEAD' });
      assert.equal(head.status, 200);
      assert.equal(head.body, '');
      const want = ['bait', 'bait'];
      const json = h.manifest.find((e) => e.contentType === 'application/json');
      if (json) {
        const j = await t.req(json.path);
        assert.equal(j.status, 200);
        assert.equal(j.headers['content-type'], 'application/json; charset=utf-8');
        assert.ok(JSON.parse(j.body), 'the config file is JSON');
        want.push('bait');
      }
      assert.deepEqual(t.tags.map((x) => x[0]), want);
      assert.ok(t.tags.every((x) => x[1] === 'bait'), 'res.locals.seep holds the tag');
    } finally {
      await t.close();
    }
  });

  test('sink: a credential POST gets sinkReply, and La Brea logs the password in clear in cred_tried', async () => {
    await use('bait', 'on');
    const t = await setup(BAIT);
    try {
      const pw = `contract-bait-${RUNTIME}`;
      const r = await t.req('/api/session', { method: 'POST', headers: JSON_TYPE, body: JSON.stringify({ username: 'alice', password: pw }) });
      assert.equal(r.status, 401);
      assert.equal(r.body, '{"message":"Unauthorized"}', "sinkReply, not La Brea's body");
      assert.equal(r.headers['content-type'], 'application/json; charset=utf-8');
      assert.equal(r.headers['seep-result'], undefined);
      const f = await t.req('/login', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: `email=bob%40example.com&pwd=${pw}-form` });
      assert.equal(f.status, 401);
      const creds = await events('cred_tried');
      assert.ok(creds.some((e) => e.realm === 'seep' && e.user === 'alice' && e.password === pw && e.ok === false), 'cred_tried for the JSON post');
      assert.ok(creds.some((e) => e.realm === 'seep' && e.user === 'bob@example.com' && e.password === `${pw}-form`), 'cred_tried for the form post');
      assert.deepEqual(t.tags.map((x) => x[0]), ['sink', 'sink']);
    } finally {
      await t.close();
    }
  });

  test("miss: an unknown path gets the app's own 404 bytes, after La Brea's miss and the floor", async () => {
    await use('bait', 'on');
    const t = await setup(BAIT);
    try {
      const floor = t.s.healthState()?.floorMs ?? 0;
      assert.ok(floor > 0, 'the health check gives the floor');
      const n0 = (await relayed()).length;
      for (const r of [
        { target: '/wp-login.php?redirect_to=%2F' },
        { target: '/api/v2/nope', method: 'POST', headers: JSON_TYPE, body: '{"q":1}' },
      ]) {
        const [got, want] = await Promise.all([t.req(r.target, r), t.ref(r.target, r)]);
        assert.equal(want.status, 404);
        assert.equal(got.stable, want.stable, `${r.method ?? 'GET'} ${r.target}`);
        assert.ok(got.ms >= floor - 5, `held for the floor (${Math.round(got.ms)} ms)`);
      }
      const evs = (await relayed()).slice(n0);
      assert.deepEqual(evs.map((e) => [e.seep, e.status]), [['bait', 404], ['bait', 404]]);
      assert.deepEqual(t.tags.map((x) => x[0]), ['miss', 'miss']);
    } finally {
      await t.close();
    }
  });

  test('real user: a request with Sec-Fetch-Site gets the native 404 at once, and La Brea sees nothing', async () => {
    await use('bait', 'on');
    const t = await setup(BAIT);
    try {
      const floor = t.s.healthState()?.floorMs ?? 0;
      const n0 = (await relayed()).length;
      const r = { headers: { 'Sec-Fetch-Site': 'same-origin' } };
      const [got, want] = await Promise.all([t.req('/account/nope', r), t.ref('/account/nope', r)]);
      assert.equal(got.stable, want.stable);
      assert.ok(got.ms < floor, `no hold (${Math.round(got.ms)} ms)`);
      assert.equal((await relayed()).length, n0, 'no forward');
      assert.deepEqual(t.tags, []);
    } finally {
      await t.close();
    }
  });

  test('state off: after a reload, the package sends the native 404 at once and forwards nothing, bait paths included', async () => {
    await use('bait', 'off');
    const t = await setup(BAIT);
    try {
      const h = t.s.healthState();
      assert.equal(h?.state, 'off');
      const floor = h.floorMs;
      const n0 = (await relayed()).length;
      for (const target of ['/nope-off', ...h.manifest.map((e) => e.path)]) {
        const [got, want] = await Promise.all([t.req(target), t.ref(target)]);
        assert.equal(got.stable, want.stable, target);
        assert.ok(got.ms < floor, `${target}: no hold (${Math.round(got.ms)} ms)`);
      }
      assert.equal((await relayed()).length, n0, 'no forward');
      assert.deepEqual(t.tags, []);
    } finally {
      await t.close();
      await use('bait', 'on');
    }
  });

  test('state hold-only: the package holds each miss for the floor, then sends the native 404, and forwards nothing', async () => {
    await use('bait', 'hold-only');
    const t = await setup(BAIT);
    try {
      const h = t.s.healthState();
      assert.equal(h?.state, 'hold-only');
      const n0 = (await relayed()).length;
      for (const target of ['/nope-hold', ...h.manifest.map((e) => e.path)]) {
        const [got, want] = await Promise.all([t.req(target), t.ref(target)]);
        assert.equal(got.stable, want.stable, target);
        assert.ok(got.ms >= h.floorMs - 5, `${target}: held (${Math.round(got.ms)} ms)`);
      }
      assert.equal((await relayed()).length, n0, 'no forward');
    } finally {
      await t.close();
      await use('bait', 'on');
    }
  });

  test('quiet site: credential sinks, and no bait files', async () => {
    await use('quiet', 'on');
    const t = await setup(QUIET);
    try {
      const h = t.s.healthState();
      assert.equal(h?.state, 'on');
      assert.deepEqual(h.manifest, []);
      const pw = `contract-quiet-${RUNTIME}`;
      const n0 = (await relayed()).length;
      const r = await t.req('/user/login', { method: 'POST', headers: JSON_TYPE, body: JSON.stringify({ email: 'carol@example.com', password: pw }) });
      assert.equal(r.status, 401);
      assert.equal(r.body, '{"message":"Unauthorized"}');
      const [got, want] = await Promise.all([t.req('/.env'), t.ref('/.env')]);
      assert.equal(got.stable, want.stable, "a quiet site's /.env is La Brea's miss: the native 404");
      const evs = (await relayed()).slice(n0);
      assert.deepEqual(evs.map((e) => [e.seep, e.status]), [['quiet', 401], ['quiet', 404]]);
      assert.ok((await events('cred_tried')).some((e) => e.realm === 'seep' && e.user === 'carol@example.com' && e.password === pw), 'cred_tried');
      assert.deepEqual(t.tags.map((x) => x[0]), ['sink', 'miss']);
    } finally {
      await t.close();
      await use('bait', 'on');
    }
  });

  test("wrong certificate: a site file whose certificate and pin are not the listener's sends no request byte", async () => {
    await use('bait', 'on');
    const other = fixture('other.crt');
    const file = JSON.parse(Buffer.from(BAIT, 'base64').toString('utf8'));
    const wrong = Buffer.from(JSON.stringify({ ...file, site: 'nosite', key: randomBytes(32).toString('base64url'), ca: other, pin: spkiPin(other) })).toString('base64');
    const r0 = (await events('seep_reject')).length;
    const n0 = (await relayed()).length;
    const t = await setup(wrong);
    try {
      assert.equal(t.s.enabled, true);
      assert.equal(t.s.healthState(), null, 'the health check fails in the TLS handshake');
      const [got, want] = await Promise.all([t.req('/nope-pin'), t.ref('/nope-pin')]);
      assert.equal(got.stable, want.stable);
      const st = t.s.stats();
      assert.equal(st.healthOk, 0);
      assert.ok(st.healthFail >= 1);
      assert.equal(st.forwards, 0);
      // An HTTP request signed for a site La Brea does not list would log seep_reject (auth).
      assert.equal((await events('seep_reject')).length, r0, 'no request reached the listener');
      assert.equal((await relayed()).length, n0);
    } finally {
      await t.close();
    }
  });
}
