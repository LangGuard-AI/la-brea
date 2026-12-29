// Configuration and the D20 defaults: no SEEP_SITE, an invalid site file, two site files, TLS keys
// in the config object, the precedence of the config object and the default instance.

import test from 'node:test';
import assert from 'node:assert/strict';
import { createSeep, defaultSeep } from '../src/core.js';
import { resetDefaultInstance, parseSites, resolveConfig } from '../src/config.js';
import { siteB64, memLogger, recorder, internals, fixture } from './helpers/env.js';
import { startMock } from './helpers/mock.js';
import { spkiPin } from '../src/tls.js';

const peer = '203.0.113.9';

test('without SEEP_SITE: off, one info line, no health, no hold, the native 404 at once', async () => {
  const log = memLogger();
  const s = createSeep({ logger: log }, internals());
  try {
    assert.equal(s.enabled, false);
    assert.equal(log.count(/SEEP_SITE is not set/), 1);
    assert.equal(log.lines.length, 1);
    const w = recorder();
    const t0 = performance.now();
    const r = await s.handle({ method: 'GET', target: '/.env', headers: { 'user-agent': 'curl/8.0' }, peer }, w);
    assert.ok(performance.now() - t0 < 50);
    assert.equal(r.tag, null);
    assert.equal(r.result, 'native');
    assert.deepEqual(w.calls.map((c) => c.kind), ['native']);
    assert.equal(w.tagged, null);
    const st = s.stats();
    assert.equal(st.healthOk + st.healthFail + st.forwards + st.holds, 0);
  } finally {
    await s.close();
  }
});

test('an invalid site file: one log line that does not quote the value, and the package stays off', async () => {
  const good = JSON.parse(Buffer.from(siteB64({ port: 9443 }), 'base64').toString());
  /** @param {object} o */
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64');
  const cases = [
    'not base64 at all!',
    Buffer.from('{"site":').toString('base64'),
    b64({ ...good, pin: spkiPin(fixture('site4.crt')) }),
    b64({ ...good, key: 'short' }),
    b64({ ...good, endpoint: { host: 'labrea.example.com', port: 9443 } }),
    b64({ ...good, site: 'Acme_WWW' }),
    b64({ ...good, ca: 'nope' }),
  ];
  for (const v of cases) {
    const log = memLogger();
    const s = createSeep({ site: v, logger: log }, internals());
    assert.equal(s.enabled, false, v.slice(0, 20));
    assert.equal(log.lines.length, 1);
    assert.equal(log.lines[0][0], 'error');
    assert.match(log.lines[0][1], /SEEP_SITE value 1/);
    assert.ok(!log.lines[0][1].includes(good.key), 'the key never reaches the log');
    const w = recorder();
    await s.handle({ method: 'GET', target: '/.env', headers: {}, peer }, w);
    assert.deepEqual(w.calls.map((c) => c.kind), ['native']);
    await s.close();
  }
  const log = memLogger();
  const s = createSeep({ logger: log }, { ...internals(), env: { SEEP_SITE: 'bad' } });
  assert.equal(s.enabled, false);
  assert.equal(log.count(/SEEP_SITE value 1 is not base64/), 1);
  await s.close();
});

test('two site files: the newest generation signs, both certificates and pins are trusted', async () => {
  const two = siteB64({ gen: 3, port: 9443, cert: 'site3' }) + ',' + siteB64({ gen: 4, port: 9443, cert: 'site4' });
  const sites = parseSites(two);
  assert.equal(sites.gen, 4);
  assert.deepEqual(sites.gens, [3, 4]);
  assert.equal(sites.cas.length, 2);
  assert.deepEqual(sites.pins, [spkiPin(fixture('site3.crt')), spkiPin(fixture('site4.crt'))]);
  assert.equal(parseSites([siteB64({ gen: 4, port: 9443, cert: 'site4' }), siteB64({ gen: 3, port: 9443 })]).gen, 4);
  assert.throws(() => parseSites(siteB64({ gen: 3, port: 9443 }) + ',' + siteB64({ gen: 3, port: 9443 })), /same generation/);
  assert.throws(() => parseSites(siteB64({ gen: 3, port: 9443 }) + ',' + siteB64({ site: 'shop', gen: 1, port: 9443 })), /different sites/);
  assert.throws(() => parseSites([1, 2, 3].map(() => siteB64({ port: 9443 })).join(',')), /more than two/);
});

test('a config object with TLS keys is refused, and so is an unknown key', async () => {
  const site = siteB64({ port: 9443 });
  for (const k of ['rejectUnauthorized', 'servername', 'ca', 'checkServerIdentity', 'agent', 'minVersion']) {
    const log = memLogger();
    const s = createSeep({ site, [k]: k === 'rejectUnauthorized' ? false : 'x', logger: log }, internals());
    assert.equal(s.enabled, false, k);
    assert.match(log.lines[0][1], new RegExp(k + '.*TLS settings come only from the site file'));
    await s.close();
  }
  const log = memLogger();
  const s = createSeep({ site, exludePaths: ['/x'], logger: log }, internals());
  assert.equal(s.enabled, false);
  assert.match(log.lines[0][1], /unknown config key exludePaths/);
  await s.close();
});

test('settings: the config object wins over SEEP_* variables; invalid settings keep the package off', () => {
  const env = { SEEP_SITE: siteB64({ port: 9443 }), SEEP_MODE: 'dry-run', SEEP_PROXY: 'aws-alb', SEEP_MAX_SUSPECTS: '64', SEEP_EXCLUDE_PATHS: '/hooks/partner,/health/*', SEEP_EXCLUDE_IPS: '192.0.2.0/24', SEEP_TRUSTED_PROXIES: '198.51.100.7' };
  const a = resolveConfig({}, { env, cwd: '/nonexistent' });
  assert.ok(a.ok);
  if (a.ok) {
    assert.equal(a.cfg.mode, 'dry-run');
    assert.equal(a.cfg.proxy, 'aws-alb');
    assert.equal(a.cfg.maxSuspects, 64);
    assert.equal(a.cfg.excludePaths.length, 2);
    assert.equal(a.cfg.excludeIps.length, 1);
    assert.equal(a.cfg.trusted.length, 1);
  }
  const b = resolveConfig({ mode: 'on', maxSuspects: 8, proxy: 'cloudflare' }, { env, cwd: '/nonexistent' });
  assert.ok(b.ok && b.cfg.mode === 'on' && b.cfg.maxSuspects === 8 && b.cfg.proxy === 'cloudflare');
  for (const bad of [{ mode: 'loud' }, { proxy: 'nginx' }, { maxSuspects: 0 }, { excludeIps: ['10.0.0.0/33'] }, { excludePaths: ['nope'] }, { baitEtag: 'maybe' }, { routes: 'missing-file.json' }, { onResult: 'x' }]) {
    const r = resolveConfig(bad, { env: {}, cwd: '/nonexistent' });
    assert.equal(r.ok, false, JSON.stringify(bad));
  }
});

test('seep() with no config and createSeep with the same values make the same decisions', async () => {
  const mock = await startMock();
  const site = siteB64({ port: mock.port });
  process.env.SEEP_SITE = site;
  process.env.SEEP_EXCLUDE_PATHS = '/hooks/partner';
  resetDefaultInstance();
  const quiet = { info() {}, warn() {}, error() {} };
  const def = defaultSeep();
  def.log = quiet;
  const own = createSeep({ site, excludePaths: ['/hooks/partner'], logger: quiet });
  try {
    assert.equal(defaultSeep(), def, 'one default instance per process');
    await Promise.all([def.ready(), own.ready()]);
    const inputs = [
      { method: 'GET', target: '/.env', headers: { 'user-agent': 'curl/8.0' }, peer },
      { method: 'GET', target: '/nope', headers: { 'sec-fetch-site': 'none' }, peer },
      { method: 'POST', target: '/hooks/partner', headers: {}, peer },
      { method: 'GET', target: '/x', headers: {}, peer: '10.0.0.5' },
      { method: 'GET', target: '/a/../b', headers: {}, peer: '::ffff:198.51.100.20' },
    ];
    for (const i of inputs) assert.deepEqual(def.decide(i), own.decide(i), i.target);
    assert.deepEqual(def.cfg?.excludePaths, own.cfg?.excludePaths);
    assert.equal(def.sites?.gen, own.sites?.gen);
  } finally {
    delete process.env.SEEP_SITE;
    delete process.env.SEEP_EXCLUDE_PATHS;
    await def.close();
    await own.close();
    resetDefaultInstance();
    await mock.close();
  }
});
