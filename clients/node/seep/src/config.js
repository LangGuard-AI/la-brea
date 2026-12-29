// Configuration (design section 14): the SEEP_* variables, the config object (it wins per key),
// the site file check, the defaults and the default instance.

import fs from 'node:fs';
import path from 'node:path';
import { X509Certificate } from 'node:crypto';
import { spkiPin, TLS_KEYS } from './tls.js';
import { PRESETS, parseNets, canonicalIp } from './clientip.js';
import { compilePattern, parseRoutesFile } from './scope.js';

/** The package version. La Brea logs it from the User-Agent of health requests. */
export const VERSION = '0.1.0';

/** The User-Agent of the package's own requests (health). */
export const USER_AGENT = `labrea-seep/${VERSION}`;

/** The SEEP_* variable of each key. */
export const ENV = Object.freeze({
  site: 'SEEP_SITE',
  mode: 'SEEP_MODE',
  proxy: 'SEEP_PROXY',
  trustedProxies: 'SEEP_TRUSTED_PROXIES',
  excludeIps: 'SEEP_EXCLUDE_IPS',
  excludePaths: 'SEEP_EXCLUDE_PATHS',
  routes: 'SEEP_ROUTES',
  maxSuspects: 'SEEP_MAX_SUSPECTS',
});

/** The keys a config object can have. */
export const KEYS = Object.freeze([
  'site', 'mode', 'proxy', 'trustedProxies', 'isRealUser', 'excludeIps', 'excludePaths', 'routes',
  'sinkReply', 'baitEtag', 'maxSuspects', 'routeCheck', 'onResult', 'logger',
]);

/** The routes file read from the working directory when present. */
export const DEFAULT_ROUTES_FILE = 'seep-routes.emit.json';

export const MODES = Object.freeze(['on', 'dry-run', 'off']);

const SITE_NAME = /^[a-z0-9-]{1,40}$/;

/**
 * @typedef {object} SiteFile
 * @property {string} site
 * @property {number} gen
 * @property {Buffer} key K_site
 * @property {string} host the endpoint address
 * @property {number} port
 * @property {string} ca the certificate PEM
 * @property {string} pin
 */

/**
 * @typedef {object} Sites
 * @property {string} site
 * @property {number} gen the newest generation: the one the package signs with
 * @property {Buffer} key its K_site
 * @property {string} host its endpoint
 * @property {number} port
 * @property {string[]} cas every generation's certificate
 * @property {string[]} pins every generation's pin
 * @property {number[]} gens
 */

/** @param {string} msg */
const fail = (msg) => {
  throw new Error(msg);
};

/**
 * Checks one site file, given as base64 of its JSON. Error texts never quote the value: it holds
 * K_site.
 * @param {string} b64
 * @param {number} n its place in SEEP_SITE, for the error text
 * @returns {SiteFile}
 */
export function parseSiteFile(b64, n = 1) {
  const what = `SEEP_SITE value ${n}`;
  const s = b64.replace(/\s+/g, '');
  if (!/^[A-Za-z0-9+/_-]+={0,2}$/.test(s)) fail(`${what} is not base64`);
  /** @type {any} */
  let o;
  try {
    o = JSON.parse(Buffer.from(s, 'base64').toString('utf8'));
  } catch {
    o = undefined;
  }
  if (!o || typeof o !== 'object' || Array.isArray(o)) fail(`${what} is not base64 of a site file (JSON) from labrea -seep-kit`);
  if (typeof o.site !== 'string' || !SITE_NAME.test(o.site)) fail(`${what}: site is not a site name`);
  if (!Number.isSafeInteger(o.gen) || o.gen < 0) fail(`${what}: gen is not a generation number`);
  if (typeof o.key !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(o.key)) fail(`${what}: key is not a 32-byte base64url key`);
  const key = Buffer.from(o.key, 'base64url');
  const ep = o.endpoint;
  if (!ep || typeof ep !== 'object') fail(`${what}: no endpoint`);
  if (typeof ep.host !== 'string' || canonicalIp(ep.host) !== ep.host) fail(`${what}: endpoint.host is not an IP address`);
  if (!Number.isInteger(ep.port) || ep.port < 1 || ep.port > 65535) fail(`${what}: endpoint.port is not a port`);
  if (typeof o.ca !== 'string' || (o.ca.match(/-----BEGIN CERTIFICATE-----/g) ?? []).length !== 1) fail(`${what}: ca is not one PEM certificate`);
  let pin = '';
  try {
    pin = spkiPin(new X509Certificate(o.ca));
  } catch {
    fail(`${what}: ca is not a certificate`);
  }
  if (typeof o.pin !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(o.pin)) fail(`${what}: pin is not a base64 SHA-256`);
  if (o.pin !== pin) fail(`${what}: pin does not match the certificate in ca`);
  return { site: o.site, gen: o.gen, key, host: ep.host, port: ep.port, ca: o.ca, pin: o.pin };
}

/**
 * Checks SEEP_SITE: one site file, or two (comma-separated, or a list) during a rotation. Both must
 * name the same site and differ in generation. The package signs with the newest and trusts the
 * certificates of all.
 * @param {string | ReadonlyArray<string>} value
 * @returns {Sites}
 */
export function parseSites(value) {
  const list = (Array.isArray(value) ? value : String(value).split(',')).map((x) => String(x).trim()).filter((x) => x !== '');
  if (list.length === 0) fail('SEEP_SITE is empty');
  if (list.length > 2) fail('SEEP_SITE holds more than two site files');
  const files = list.map((v, i) => parseSiteFile(v, i + 1));
  if (files.length === 2) {
    if (files[0].site !== files[1].site) fail('SEEP_SITE: the two site files name different sites');
    if (files[0].gen === files[1].gen) fail('SEEP_SITE: the two site files have the same generation');
  }
  const newest = files.reduce((a, b) => (b.gen > a.gen ? b : a));
  return {
    site: newest.site,
    gen: newest.gen,
    key: newest.key,
    host: newest.host,
    port: newest.port,
    cas: files.map((f) => f.ca),
    pins: files.map((f) => f.pin),
    gens: files.map((f) => f.gen),
  };
}

/** @param {unknown} v @returns {string[]} */
function strList(v) {
  if (v === undefined || v === null || v === '') return [];
  if (Array.isArray(v)) return v.map((x) => String(x).trim()).filter((x) => x !== '');
  return String(v).split(',').map((x) => x.trim()).filter((x) => x !== '');
}

/**
 * @typedef {object} Logger
 * @property {(msg: string) => void} info
 * @property {(msg: string) => void} warn
 * @property {(msg: string) => void} error
 */

/**
 * A logger that never throws. false or null gives no output.
 * @param {unknown} l
 * @returns {Logger}
 */
export function normalizeLogger(l) {
  if (l === false || l === null) return { info() {}, warn() {}, error() {} };
  const o = /** @type {Record<string, unknown>} */ (l && typeof l === 'object' ? l : console);
  /** @param {...string} names */
  const pick = (...names) => {
    for (const n of names) {
      const f = o[n];
      if (typeof f === 'function') {
        return (/** @type {string} */ m) => {
          try {
            f.call(o, m);
          } catch {
            // a logger fault never reaches the app
          }
        };
      }
    }
    return () => {};
  };
  return { info: pick('info', 'log'), warn: pick('warn', 'info', 'log'), error: pick('error', 'warn', 'log') };
}

/**
 * @typedef {object} SinkReply
 * @property {number} status
 * @property {string} contentType
 * @property {Buffer} body
 */

/** @param {unknown} v @returns {SinkReply} */
function sinkReply(v) {
  const o = /** @type {Record<string, unknown>} */ (v ?? {});
  if (typeof o !== 'object' || Array.isArray(o)) fail('sinkReply is not an object');
  const status = o.status ?? 401;
  if (!Number.isInteger(status) || /** @type {number} */ (status) < 200 || /** @type {number} */ (status) > 599) fail('sinkReply.status is not an HTTP status');
  const body = o.body === undefined ? { message: 'Unauthorized' } : o.body;
  let bytes;
  let type;
  if (body instanceof Uint8Array) {
    bytes = Buffer.from(body);
    type = 'application/octet-stream';
  } else if (typeof body === 'string') {
    bytes = Buffer.from(body, 'utf8');
    type = 'text/plain; charset=utf-8';
  } else {
    bytes = Buffer.from(JSON.stringify(body), 'utf8');
    type = 'application/json; charset=utf-8';
  }
  const contentType = o.contentType === undefined ? type : o.contentType;
  if (typeof contentType !== 'string' || !/^[\x20-\x7e]{1,200}$/.test(contentType)) fail('sinkReply.contentType is not a content type');
  return { status: /** @type {number} */ (status), contentType: /** @type {string} */ (contentType), body: bytes };
}

/**
 * @typedef {object} Resolved
 * @property {'on' | 'dry-run' | 'off'} mode
 * @property {Sites | null} sites null: no SEEP_SITE, the package is off
 * @property {string | undefined} proxy
 * @property {import('./clientip.js').Net[]} trusted
 * @property {import('./clientip.js').Net[]} excludeIps
 * @property {import('./scope.js').Pattern[]} excludePaths
 * @property {import('./scope.js').RoutesFile} routes
 * @property {string | null} routesFile
 * @property {SinkReply} sinkReply
 * @property {'auto' | boolean} baitEtag
 * @property {number} maxSuspects
 * @property {'off' | 'log'} routeCheck
 * @property {((req: any) => unknown) | undefined} isRealUser
 * @property {((tag: string, req: any) => void) | undefined} onResult
 * @property {Logger} logger
 */

/**
 * Reads a SEEP_* variable. A runtime that refuses the read (a permission model) gives undefined
 * and one log line.
 * @param {Record<string, string | undefined> | undefined} env
 * @param {string} name
 * @param {string[]} notes
 */
function readEnv(env, name, notes) {
  try {
    const src = env ?? process.env;
    const v = src[name];
    return v === undefined || v === '' ? undefined : v;
  } catch {
    notes.push(`seep: the runtime refused the read of ${name}`);
    return undefined;
  }
}

/**
 * Resolves the config object and the SEEP_* variables. It never throws: an invalid site file or
 * setting gives { ok: false, error }, and the package stays off.
 * @param {Record<string, unknown>} [opts]
 * @param {{ env?: Record<string, string | undefined>, cwd?: string }} [where]
 * @returns {{ ok: true, cfg: Resolved, logger: Logger, notes: string[] } | { ok: false, error: string, logger: Logger, notes: string[] }}
 */
export function resolveConfig(opts = {}, where = {}) {
  /** @type {string[]} */
  const notes = [];
  const o = opts && typeof opts === 'object' ? opts : {};
  const logger = normalizeLogger(o.logger);
  try {
    const tlsKeys = Object.keys(o).filter((k) => TLS_KEYS.includes(k));
    if (tlsKeys.length) fail(`the config object carries ${tlsKeys.join(', ')}: TLS settings come only from the site file`);
    const unknown = Object.keys(o).filter((k) => !KEYS.includes(k));
    if (unknown.length) fail(`unknown config key ${unknown.join(', ')}`);
    /** @param {keyof typeof ENV} k */
    const get = (k) => (o[k] !== undefined ? o[k] : readEnv(where.env, ENV[k], notes));

    const mode = String(get('mode') ?? 'on').trim();
    if (!MODES.includes(mode)) fail(`mode ${JSON.stringify(mode)}: give on, dry-run or off`);
    const siteV = get('site');
    const sites = siteV === undefined || siteV === null || (Array.isArray(siteV) && siteV.length === 0)
      ? null
      : parseSites(/** @type {string | string[]} */ (siteV));
    const proxyV = get('proxy');
    const proxy = proxyV === undefined || proxyV === '' ? undefined : String(proxyV).trim();
    if (proxy !== undefined && !PRESETS.includes(proxy)) fail(`proxy ${JSON.stringify(proxy)}: give one of ${PRESETS.join(', ')}`);
    const trusted = parseNets(strList(get('trustedProxies')), 'trustedProxies');
    const excludeIps = parseNets(strList(get('excludeIps')), 'excludeIps');
    const excludePaths = strList(get('excludePaths')).map((p) => compilePattern(p) ?? fail(`excludePaths: ${JSON.stringify(p)} is not a path pattern`));

    const routesV = get('routes');
    /** @type {import('./scope.js').RoutesFile} */
    let routes = { retired: [], clientRoutes: null };
    /** @type {string | null} */
    let routesFile = null;
    if (routesV !== undefined && routesV !== false && typeof routesV === 'object') {
      routes = parseRoutesFile(routesV);
    } else if (routesV !== false) {
      const explicit = routesV !== undefined;
      const file = path.resolve(where.cwd ?? process.cwd(), explicit ? String(routesV) : DEFAULT_ROUTES_FILE);
      let text;
      try {
        text = fs.readFileSync(file, 'utf8');
      } catch (e) {
        const code = /** @type {{ code?: string }} */ (e).code;
        if (explicit || code !== 'ENOENT') fail(`routes file ${file}: ${code ?? 'cannot be read'}`);
      }
      if (text !== undefined) {
        let parsed;
        try {
          parsed = JSON.parse(text);
        } catch {
          fail(`routes file ${file} is not JSON`);
        }
        try {
          routes = parseRoutesFile(parsed);
        } catch (e) {
          fail(`routes file ${file}: ${/** @type {Error} */ (e).message}`);
        }
        routesFile = file;
      }
    }

    const ms = get('maxSuspects') ?? 128;
    const maxSuspects = typeof ms === 'string' && /^\d+$/.test(ms.trim()) ? Number(ms.trim()) : ms;
    if (!Number.isInteger(maxSuspects) || /** @type {number} */ (maxSuspects) < 1 || /** @type {number} */ (maxSuspects) > 4096) fail('maxSuspects is not a number from 1 to 4096');

    const be = o.baitEtag ?? 'auto';
    const baitEtag = be === 'auto' ? 'auto' : be === true || be === 'on' ? true : be === false || be === 'off' ? false : fail('baitEtag: give auto, true or false');
    const rc = o.routeCheck ?? 'off';
    if (rc !== 'off' && rc !== 'log') fail('routeCheck: give off or log');
    for (const k of /** @type {const} */ (['isRealUser', 'onResult'])) {
      if (o[k] !== undefined && typeof o[k] !== 'function') fail(`${k} is not a function`);
    }
    if (o.logger !== undefined && o.logger !== false && o.logger !== null && typeof o.logger !== 'object') fail('logger is not an object');

    return {
      ok: true,
      notes,
      logger,
      cfg: {
        mode: /** @type {Resolved['mode']} */ (mode),
        sites,
        proxy,
        trusted,
        excludeIps,
        excludePaths: /** @type {import('./scope.js').Pattern[]} */ (excludePaths),
        routes,
        routesFile,
        sinkReply: sinkReply(o.sinkReply),
        baitEtag: /** @type {'auto' | boolean} */ (baitEtag),
        maxSuspects: /** @type {number} */ (maxSuspects),
        routeCheck: /** @type {'off' | 'log'} */ (rc),
        isRealUser: /** @type {Resolved['isRealUser']} */ (o.isRealUser),
        onResult: /** @type {Resolved['onResult']} */ (o.onResult),
        logger,
      },
    };
  } catch (e) {
    return { ok: false, error: `seep: ${/** @type {Error} */ (e).message}. The package stays off.`, logger, notes };
  }
}

/** @type {unknown} */
let defaultOne = null;

/**
 * The default instance: one per process, made at the first call from the SEEP_* variables.
 * @template T
 * @param {() => T} make
 * @returns {T}
 */
export function defaultInstance(make) {
  if (defaultOne === null) defaultOne = make();
  return /** @type {T} */ (defaultOne);
}

/**
 * Forgets the default instance and returns it (tests).
 * @returns {unknown}
 */
export function resetDefaultInstance() {
  const d = defaultOne;
  defaultOne = null;
  return d;
}
