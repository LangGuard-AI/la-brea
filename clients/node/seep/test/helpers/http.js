// HTTP helpers for the adapter tests: a server on 127.0.0.1 and a raw HTTP/1.1 client that sends
// the request target exactly as given (no normalization) and returns the raw response bytes.

import http from 'node:http';
import net from 'node:net';
import { performance } from 'node:perf_hooks';

/**
 * Starts a Node.js HTTP server for a request listener on 127.0.0.1.
 * @param {(req: any, res: any) => void} handler
 */
export async function listen(handler) {
  const server = http.createServer(handler);
  /** @type {Set<import('node:net').Socket>} */
  const sockets = new Set();
  server.on('connection', (s) => {
    sockets.add(s);
    s.on('close', () => sockets.delete(s));
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', () => r(undefined)));
  return {
    port: /** @type {import('node:net').AddressInfo} */ (server.address()).port,
    close: async () => {
      for (const s of sockets) s.destroy();
      await new Promise((r) => server.close(() => r(undefined)));
    },
  };
}

/**
 * @typedef {object} RawResponse
 * @property {string} raw the whole response as latin1 text
 * @property {string} stable the response without the Date header (two runs compare equal)
 * @property {number} status
 * @property {Record<string, string>} headers lowercase names; repeated headers joined with ", "
 * @property {string[]} names header names as sent, lowercase
 * @property {string} body
 * @property {number} ms from connect to the end of the response
 */

/**
 * Sends one HTTP/1.1 request on a new connection (Connection: close) and reads the whole reply.
 * @param {number} port
 * @param {{ method?: string, target: string, headers?: Record<string, string>, body?: string | Buffer, host?: string }} o
 * @returns {Promise<RawResponse>}
 */
export function rawRequest(port, o) {
  return new Promise((resolve, reject) => {
    const method = o.method ?? 'GET';
    const sock = net.connect(port, '127.0.0.1');
    /** @type {Buffer[]} */
    const chunks = [];
    let t0 = performance.now();
    sock.on('connect', () => {
      t0 = performance.now();
      let head = `${method} ${o.target} HTTP/1.1\r\nHost: ${o.host ?? 'www.example.com'}\r\nConnection: close\r\n`;
      for (const [k, v] of Object.entries(o.headers ?? {})) head += `${k}: ${v}\r\n`;
      if (o.body !== undefined) head += `Content-Length: ${Buffer.byteLength(o.body)}\r\n`;
      sock.write(head + '\r\n');
      if (o.body !== undefined) sock.write(o.body);
    });
    sock.on('data', (c) => chunks.push(c));
    sock.on('error', reject);
    sock.on('end', () => {
      const ms = performance.now() - t0;
      const raw = Buffer.concat(chunks).toString('latin1');
      const at = raw.indexOf('\r\n\r\n');
      const headText = at < 0 ? raw : raw.slice(0, at);
      const lines = headText.split('\r\n');
      const status = Number(lines[0].split(' ')[1]);
      /** @type {Record<string, string>} */
      const headers = {};
      const names = [];
      for (const l of lines.slice(1)) {
        const i = l.indexOf(':');
        if (i < 0) continue;
        const n = l.slice(0, i).trim().toLowerCase();
        const v = l.slice(i + 1).trim();
        names.push(n);
        headers[n] = n in headers ? `${headers[n]}, ${v}` : v;
      }
      let body = at < 0 ? '' : raw.slice(at + 4);
      if ((headers['transfer-encoding'] ?? '').toLowerCase() === 'chunked') body = dechunk(body);
      resolve({ raw, stable: raw.replace(/^date: [^\r]*\r\n/gim, ''), status, headers, names, body, ms });
    });
  });
}

/** @param {string} s */
function dechunk(s) {
  let out = '';
  let i = 0;
  while (i < s.length) {
    const nl = s.indexOf('\r\n', i);
    if (nl < 0) break;
    const n = parseInt(s.slice(i, nl), 16);
    if (!n) break;
    out += s.slice(nl + 2, nl + 2 + n);
    i = nl + 2 + n + 2;
  }
  return out;
}
