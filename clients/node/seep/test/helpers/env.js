// Shared test data: the vectors La Brea's Go tests read too, the TLS fixtures and site files.
// Test values only: documentation and loopback addresses, test-only keys.

import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { performance } from 'node:perf_hooks';
import { deriveKey } from '../../src/sign.js';
import { spkiPin } from '../../src/tls.js';

export const FIXTURES = fileURLToPath(new URL('../fixtures/', import.meta.url));
export const VECTORS_FILE = fileURLToPath(new URL('../../../../../internal/core/testdata/seep-v1-vectors.json', import.meta.url));

/** The shared vectors (internal/core/testdata/seep-v1-vectors.json). */
export const vectors = JSON.parse(fs.readFileSync(VECTORS_FILE, 'utf8'));
export const ROOT = Buffer.from(vectors.root_hex, 'hex');

/** @param {string} name */
export function fixture(name) {
  return fs.readFileSync(FIXTURES + name, 'utf8');
}

/**
 * A site file as labrea -seep-kit writes it, as base64 (SEEP_SITE).
 * @param {{ site?: string, gen?: number, host?: string, port: number, cert?: string, pin?: string, key?: string }} o
 */
export function siteB64(o) {
  const site = o.site ?? 'acme-www';
  const gen = o.gen ?? 3;
  const ca = fixture((o.cert ?? 'site3') + '.crt');
  const file = {
    site,
    gen,
    key: o.key ?? deriveKey(ROOT, site, gen).toString('base64url'),
    endpoint: { host: o.host ?? '127.0.0.1', port: o.port },
    ca,
    pin: o.pin ?? spkiPin(ca),
  };
  return Buffer.from(JSON.stringify(file, null, 2) + '\n').toString('base64');
}

/** A logger that keeps its lines. */
export function memLogger() {
  /** @type {Array<[string, string]>} */
  const lines = [];
  return {
    lines,
    info: (/** @type {string} */ m) => lines.push(['info', m]),
    warn: (/** @type {string} */ m) => lines.push(['warn', m]),
    error: (/** @type {string} */ m) => lines.push(['error', m]),
    /** @param {RegExp} re */
    count: (re) => lines.filter(([, m]) => re.test(m)).length,
  };
}

/**
 * A writer that records what handle() did.
 * @param {{ sent?: () => boolean }} [o]
 */
export function recorder(o = {}) {
  const w = {
    /** @type {Array<{ kind: string, at: number, reply?: any }>} */
    calls: [],
    /** @type {string | null} */
    tagged: null,
    /** @param {string} t */
    tag(t) {
      w.tagged = t;
    },
    /** @param {any} reply */
    send(reply) {
      w.calls.push({ kind: 'send', at: performance.now(), reply });
      return 'sent';
    },
    native() {
      w.calls.push({ kind: 'native', at: performance.now() });
      return 'native';
    },
    sent: o.sent,
  };
  return w;
}

/** @param {number} ms */
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Internal options for tests: documentation addresses count as clients, short timings. */
export function internals(timing = {}) {
  return { docNets: true, env: {}, cwd: FIXTURES, random: () => 0, timing: { connectMs: 1000, deadlineMs: 3000, breakerOpenMs: 400, healthEveryMs: 60_000, ...timing } };
}
