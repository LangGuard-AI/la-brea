// A mock seep listener for the tests: HTTPS on 127.0.0.1 with a test certificate. It checks
// Seep-Auth with its own code (not the package's), records every request, answers health, bait,
// sinks and misses as La Brea does, and injects faults on demand.

import https from 'node:https';
import tls from 'node:tls';
import { createHmac } from 'node:crypto';
import { fixture, ROOT } from './env.js';
import { deriveKey } from '../../src/sign.js';

export const LAST_MODIFIED = 'Mon, 07 Dec 2026 10:00:00 GMT';
export const ENV_BODY = 'APP_ENV=production\nDB_HOST=db.example.com\nDB_PASSWORD=test-only-value\n';
export const JSON_BODY = '{"api":{"url":"https://api.example.com","key":"test-only"}}';

/** The health reply of the tests: floor 150 ms, no jitter, two bait paths, the sink field names. */
export function healthBody(over = {}) {
  return {
    protocol: 'v1',
    state: 'on',
    floor_ms: 150,
    jitter: 0,
    time: Math.floor(Date.now() / 1000),
    manifest: [
      { path: '/.env', methods: ['GET', 'HEAD'], last_modified: LAST_MODIFIED, content_type: 'application/octet-stream' },
      { path: '/config.json', methods: ['GET', 'HEAD'], last_modified: LAST_MODIFIED, content_type: 'application/json' },
    ],
    user_fields: ['username', 'user', 'email', 'login'],
    pass_fields: ['password', 'pass', 'passwd'],
    ...over,
  };
}

/**
 * Checks a Seep-Auth header as La Brea's verify does (seep.go), with no code of the package.
 * @param {import('node:http').IncomingMessage} req
 * @param {Record<string, Buffer>} keys by NAME@GEN
 */
export function verifyAuth(req, keys) {
  const h = req.headers['seep-auth'];
  if (typeof h !== 'string') return { why: 'auth' };
  const f = h.split(';');
  const names = ['v1', 'site', 'gen', 'ts', 'rid', 'ip', 'bs', 'raw', 'sig'];
  if (f.length !== names.length || f[0] !== 'v1') return { why: 'auth' };
  /** @type {Record<string, string>} */
  const v = {};
  for (let i = 1; i < f.length; i++) {
    const at = f[i].indexOf('=');
    if (at < 0 || f[i].slice(0, at) !== names[i]) return { why: 'auth' };
    v[names[i]] = f[i].slice(at + 1);
  }
  const key = keys[v.site + '@' + v.gen];
  if (!key || Buffer.from(v.rid, 'base64url').length !== 16 || !['raw', 'rebuilt', 'none'].includes(v.bs)) return { why: 'auth' };
  if (Math.abs(Math.floor(Date.now() / 1000) - Number(v.ts)) > 30) return { why: 'skew' };
  const canonical = ['seep-v1', v.site, v.gen, v.ts, v.rid, v.ip, v.bs, v.raw, req.method, req.url].join('\n');
  if (createHmac('sha256', key).update(canonical).digest('base64url') !== v.sig) return { why: 'sig' };
  return { ok: true, fields: v, raw: v.raw === '-' ? req.url : Buffer.from(v.raw, 'base64url').toString('latin1') };
}

/**
 * @typedef {object} Rec
 * @property {string} method
 * @property {string} url
 * @property {string[]} names header names as sent, lowercase
 * @property {Record<string, string | string[] | undefined>} headers
 * @property {Buffer} body
 * @property {any} auth
 * @property {unknown} sni the server name the client sent (false or null: none)
 * @property {number | undefined} port the client's source port: one per socket
 */

/**
 * Starts the mock. route(rec) may give { status, headers, body, delayMs, fault } for a request
 * that is not a health check; fault is 'reset' (close before any reply), 'midbody' (headers and part
 * of the body, then reset) or 'hang' (no reply).
 * @param {{ cert?: string, key?: string, health?: any | ((rec: Rec) => any), route?: (rec: Rec) => any, delayMs?: number, keys?: Record<string, Buffer>, requestCert?: boolean }} [o]
 */
export async function startMock(o = {}) {
  const certName = o.cert ?? 'site3';
  const keyName = o.key ?? (certName === 'casigned' ? 'site3' : certName);
  const keys = o.keys ?? {
    'acme-www@3': deriveKey(ROOT, 'acme-www', 3),
    'acme-www@4': deriveKey(ROOT, 'acme-www', 4),
  };
  /** @type {Rec[]} */
  const requests = [];
  /** @type {Set<import('node:net').Socket>} */
  const sockets = new Set();
  const m = {
    requests,
    port: 0,
    healthCount: 0,
    /** @type {any} */
    health: o.health ?? (() => healthBody()),
    route: o.route ?? defaultRoute,
    delayMs: o.delayMs ?? 0,
    /** relayed requests, not health checks */
    get relayed() {
      return requests.filter((r) => r.url !== '/.seep/health');
    },
    close: async () => {
      for (const s of sockets) s.destroy();
      await new Promise((r) => server.close(() => r(undefined)));
    },
  };
  const opts = { key: fixture(keyName + '.key'), cert: fixture(certName + '.crt') + (certName === 'casigned' ? fixture('ca.crt') : ''), minVersion: /** @type {const} */ ('TLSv1.3') };
  const server = https.createServer(opts, (req, res) => {
    /** @type {Buffer[]} */
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', async () => {
      const names = [];
      for (let i = 0; i < req.rawHeaders.length; i += 2) names.push(req.rawHeaders[i].toLowerCase());
      /** @type {Rec} */
      const rec = {
        method: req.method ?? '',
        url: req.url ?? '',
        names,
        headers: req.headers,
        body: Buffer.concat(chunks),
        auth: verifyAuth(req, keys),
        sni: /** @type {any} */ (req.socket).servername,
        port: req.socket.remotePort,
      };
      requests.push(rec);
      if (!rec.auth.ok) {
        res.writeHead(401, { Date: new Date().toUTCString(), 'Content-Length': '0' });
        res.end();
        return;
      }
      if (rec.method === 'GET' && rec.url === '/.seep/health') {
        m.healthCount++;
        const h = typeof m.health === 'function' ? m.health(rec) : m.health;
        if (h && h.status) {
          res.writeHead(h.status, { 'Content-Length': '0' });
          res.end();
          return;
        }
        const b = Buffer.from(JSON.stringify(h));
        res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': String(b.length) });
        res.end(b);
        return;
      }
      const r = m.route(rec) ?? { status: 404 };
      const wait = r.delayMs ?? m.delayMs;
      if (wait) await new Promise((x) => setTimeout(x, wait));
      if (r.fault === 'hang') return;
      if (r.fault === 'reset') {
        req.socket.destroy();
        return;
      }
      const body = Buffer.from(r.body ?? '');
      const headers = { 'Content-Length': String(body.length), ...(r.headers ?? {}) };
      if (r.fault === 'midbody') {
        res.writeHead(r.status, { ...headers, 'Content-Length': String(body.length + 100) });
        res.write(body);
        setTimeout(() => req.socket.destroy(), 20);
        return;
      }
      res.writeHead(r.status, headers);
      res.end(rec.method === 'HEAD' ? undefined : body);
    });
  });
  server.on('connection', (s) => {
    sockets.add(s);
    s.on('close', () => sockets.delete(s));
  });
  server.on('secureConnection', (s) => s.on('error', () => {}));
  server.on('tlsClientError', () => {});
  server.on('clientError', (_e, s) => s.destroy());
  await new Promise((r) => server.listen(0, '127.0.0.1', () => r(undefined)));
  m.port = /** @type {import('node:net').AddressInfo} */ (server.address()).port;
  return m;
}

/**
 * La Brea's answers in P2: bait on /.env and /config.json, a sink on a POST with credential
 * fields, the core miss (404, no marker) for the rest. Bait and sink replies carry La Brea's own
 * headers too, which must never reach the client.
 * @param {Rec} rec
 */
export function defaultRoute(rec) {
  const path = rec.url.split('?')[0];
  const own = { 'Set-Cookie': 'ASP.NET_SessionId=test; path=/', Server: 'Microsoft-IIS/10.0', 'X-Powered-By': 'ASP.NET', 'Seep-Result': 'hit' };
  if ((rec.method === 'GET' || rec.method === 'HEAD') && path === '/.env') {
    return { status: 200, headers: { ...own, 'Content-Type': 'application/octet-stream', 'Last-Modified': LAST_MODIFIED }, body: ENV_BODY };
  }
  if ((rec.method === 'GET' || rec.method === 'HEAD') && path === '/config.json') {
    return { status: 200, headers: { ...own, 'Content-Type': 'application/json' }, body: JSON_BODY };
  }
  if (rec.method === 'POST') {
    const text = rec.body.toString('utf8');
    let keys = [];
    try {
      keys = Object.keys(JSON.parse(text));
    } catch {
      keys = [...new URLSearchParams(text).keys()];
    }
    if (keys.includes('username') && keys.includes('password')) {
      return { status: 401, headers: { ...own, 'Content-Type': 'application/json' }, body: '{"error":"invalid_grant"}' };
    }
  }
  return { status: 404, headers: { 'Content-Type': 'text/html' }, body: '<h1>404</h1>' };
}

/**
 * A raw TLS server that counts the application bytes it gets: the zero-bytes tests.
 * @param {{ cert: string, key?: string, chain?: boolean, requestCert?: boolean }} o
 */
export async function startRawTls(o) {
  const stats = { bytes: 0, conns: 0, sni: /** @type {unknown[]} */ ([]) };
  const keyName = o.key ?? (o.cert === 'casigned' ? 'site3' : o.cert);
  /** @type {Set<import('node:net').Socket>} */
  const sockets = new Set();
  const server = tls.createServer(
    {
      key: fixture(keyName + '.key'),
      cert: fixture(o.cert + '.crt') + (o.chain ? fixture('ca.crt') : ''),
      minVersion: 'TLSv1.3',
      requestCert: o.requestCert === true,
      rejectUnauthorized: o.requestCert === true,
      ca: o.requestCert ? [fixture('ca.crt')] : undefined,
    },
    (sock) => {
      stats.conns++;
      stats.sni.push(/** @type {any} */ (sock).servername);
      sock.on('data', (d) => {
        stats.bytes += d.length;
      });
      sock.on('error', () => {});
    },
  );
  server.on('connection', (s) => {
    sockets.add(s);
    s.on('close', () => sockets.delete(s));
    s.on('error', () => {});
  });
  server.on('tlsClientError', () => {});
  await new Promise((r) => server.listen(0, '127.0.0.1', () => r(undefined)));
  return {
    stats,
    port: /** @type {import('node:net').AddressInfo} */ (server.address()).port,
    close: async () => {
      for (const s of sockets) s.destroy();
      await new Promise((r) => server.close(() => r(undefined)));
    },
  };
}
