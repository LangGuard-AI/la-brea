// The TLS channel (design section 6): the site certificates as the only trust anchors, the SPKI
// pin, no SNI, and zero request bytes when the server's identity is wrong.

import test from 'node:test';
import assert from 'node:assert/strict';
import tls from 'node:tls';
import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createSeep } from '../src/core.js';
import { createAgent, spkiPin } from '../src/tls.js';
import { siteB64, memLogger, internals, fixture, FIXTURES, sleep } from './helpers/env.js';
import { startMock, startRawTls } from './helpers/mock.js';

/**
 * One health check from a fresh instance to port, plus one direct forward-style request.
 * @param {number} port
 */
async function tryConnect(port) {
  const log = memLogger();
  const s = createSeep({ site: siteB64({ port }), logger: log }, internals({ connectMs: 1500 }));
  await s.ready();
  const up = await s.upstream({ method: 'GET', path: '/.env', headers: { Host: `127.0.0.1:${port}`, 'Seep-Auth': 'v1;x' }, body: null, deadlineAt: performance.now() + 2000 });
  const st = s.stats();
  await s.close();
  return { st, up, log };
}

test('a certificate from another key fails with zero request bytes', async () => {
  const srv = await startRawTls({ cert: 'other' });
  try {
    const { st, up } = await tryConnect(srv.port);
    await sleep(50);
    assert.equal(st.healthOk, 0);
    assert.equal(st.healthFail, 1);
    assert.equal(up.ok, false);
    assert.equal(srv.stats.bytes, 0);
  } finally {
    await srv.close();
  }
});

test('a certificate signed by a CA fails with zero request bytes: ca replaces the default roots', async () => {
  const srv = await startRawTls({ cert: 'casigned', chain: true });
  try {
    const { st, up } = await tryConnect(srv.port);
    await sleep(50);
    assert.equal(st.healthFail, 1);
    assert.equal(up.ok, false);
    assert.equal(srv.stats.bytes, 0);
  } finally {
    await srv.close();
  }
});

test("a certificate signed by a CA in the runtime's extra-CA setting fails with zero request bytes", async () => {
  const srv = await startRawTls({ cert: 'casigned', chain: true });
  try {
    const child = fileURLToPath(new URL('./helpers/extra-ca-child.js', import.meta.url));
    const deno = typeof (/** @type {any} */ (process.versions).deno) === 'string';
    const args = deno ? ['run', '-A', child, String(srv.port)] : [child, String(srv.port)];
    const env = { ...process.env, NODE_EXTRA_CA_CERTS: FIXTURES + 'ca.crt', DENO_CERT: FIXTURES + 'ca.crt', NO_COLOR: '1' };
    const out = await new Promise((resolve, reject) => {
      execFile(process.execPath, args, { env, timeout: 30_000 }, (err, stdout, stderr) => (err ? reject(new Error(stderr || String(err))) : resolve(stdout)));
    });
    const r = JSON.parse(String(out).trim().split('\n').pop() ?? '{}');
    await sleep(50);
    assert.equal(r.healthOk, 0);
    assert.equal(r.healthFail, 1);
    assert.equal(srv.stats.bytes, 0);
  } finally {
    await srv.close();
  }
});

test('a pin mismatch sends zero request bytes and stops forwards until restart', async () => {
  const srv = await startRawTls({ cert: 'site4' });
  const log = memLogger();
  const s = createSeep({ site: siteB64({ port: srv.port }), logger: log }, internals());
  try {
    // A certificate the chain check takes but the pin list does not: site4 in ca, only site3 pinned.
    /** @type {any} */ (s).agent.destroy();
    /** @type {any} */ (s).agent = createAgent({ cas: [fixture('site3.crt'), fixture('site4.crt')], pins: [spkiPin(fixture('site3.crt'))] });
    await s.ready();
    await sleep(50);
    assert.equal(s.stats().pinned, true);
    assert.equal(srv.stats.bytes, 0);
    assert.equal(log.count(/does not match the pin/), 1);
    assert.equal(s.decide({ method: 'GET', target: '/nope', headers: {}, peer: '203.0.113.9' }).action, 'hold');
  } finally {
    await s.close();
    await srv.close();
  }
});

test('two generations with different CNs both connect; the newest signs; no SNI', async () => {
  for (const cert of ['site3', 'site4']) {
    const mock = await startMock({ cert });
    const site = siteB64({ gen: 3, port: mock.port, cert: 'site3' }) + ',' + siteB64({ gen: 4, port: mock.port, cert: 'site4' });
    const s = createSeep({ site, logger: false }, internals());
    try {
      await s.ready();
      assert.equal(s.stats().healthOk, 1, cert);
      const h = mock.requests[0];
      assert.equal(h.auth.ok, true);
      assert.equal(h.auth.fields.gen, '4');
      assert.ok(!h.sni, 'no SNI');
    } finally {
      await s.close();
      await mock.close();
    }
  }
});

test('the SPKI pin from a live cert.raw equals the pin of the PEM', async () => {
  const srv = await startRawTls({ cert: 'site3' });
  try {
    const raw = await new Promise((resolve, reject) => {
      const sock = tls.connect({ host: '127.0.0.1', port: srv.port, ca: [fixture('site3.crt')], minVersion: 'TLSv1.3', checkServerIdentity: () => undefined }, () => {
        const c = sock.getPeerCertificate(true);
        sock.destroy();
        resolve(c.raw);
      });
      sock.on('error', reject);
    });
    assert.equal(spkiPin(/** @type {Uint8Array} */ (raw)), spkiPin(fixture('site3.crt')));
  } finally {
    await srv.close();
  }
});

test('a server that refuses the handshake (a TLS alert) counts as a breaker failure', async () => {
  const srv = await startRawTls({ cert: 'site3', requestCert: true });
  const s = createSeep({ site: siteB64({ port: srv.port }), logger: false }, internals());
  try {
    await s.ready();
    const st = s.stats();
    assert.equal(st.healthFail, 1);
    assert.equal(st.failures, 1);
    assert.equal(st.pinned, false);
  } finally {
    await s.close();
    await srv.close();
  }
});
