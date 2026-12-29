// Scope rules (design section 4): target shape and canonicalization, path patterns for exclusions,
// retired paths (with expiry) and client routes, real-user signals and the bait match.

import { isWireAscii } from './sign.js';

/** The longest raw target the package forwards. */
export const MAX_TARGET = 2048;

/** @param {number} c */
function unreserved(c) {
  return (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a) || (c >= 0x30 && c <= 0x39) || c === 0x2d || c === 0x2e || c === 0x5f || c === 0x7e;
}

/**
 * @typedef {object} Canonical
 * @property {true} ok
 * @property {string} path the canonical path: equal to Go's decoded r.URL.Path at La Brea
 * @property {string} target the canonical target sent: path plus the query as received
 */

/**
 * Canonicalizes a raw request target. Shape: bytes 0x21-0x7E only, at most 2048 bytes,
 * origin-form, no fragment. Then: escapes of unreserved characters are decoded, repeated slashes
 * merged and "." segments removed. A ".." segment, or any "%" left in the path, fails.
 * @param {unknown} raw
 * @returns {Canonical | { ok: false, why: string }}
 */
export function canonicalTarget(raw) {
  if (typeof raw !== 'string' || !isWireAscii(raw)) return { ok: false, why: 'bytes' };
  if (raw.length > MAX_TARGET) return { ok: false, why: 'long' };
  if (raw[0] !== '/' || raw.includes('#')) return { ok: false, why: 'form' };
  const q = raw.indexOf('?');
  const rawPath = q < 0 ? raw : raw.slice(0, q);
  const query = q < 0 ? '' : raw.slice(q);
  let p = rawPath.replace(/%([0-9A-Fa-f]{2})/g, (m, h) => {
    const c = parseInt(h, 16);
    return unreserved(c) ? String.fromCharCode(c) : m;
  });
  if (p.includes('%')) return { ok: false, why: 'escape' };
  p = p.replace(/\/{2,}/g, '/');
  const segs = p.split('/');
  const out = [];
  for (let i = 1; i < segs.length; i++) {
    const s = segs[i];
    if (s === '..') return { ok: false, why: 'dotdot' };
    if (s === '.') {
      if (i === segs.length - 1) out.push('');
      continue;
    }
    out.push(s);
  }
  const path = '/' + out.join('/');
  return { ok: true, path, target: path + query };
}

/**
 * The path of a target that canonicalTarget refused only for a "%" escape (why "escape"), with
 * every escape decoded (UTF-8), repeated slashes merged and "." segments removed. It is for the
 * exclusion checks only (excludePaths, retired paths, client routes), whose match passes the
 * request to the app's own 404 at once. The package never forwards it. null for a bad escape, a
 * ".." segment or any other shape failure.
 * @param {unknown} raw
 * @returns {string | null}
 */
export function matchOnlyPath(raw) {
  if (typeof raw !== 'string' || !isWireAscii(raw) || raw.length > MAX_TARGET || raw[0] !== '/' || raw.includes('#')) return null;
  const q = raw.indexOf('?');
  const rawPath = q < 0 ? raw : raw.slice(0, q);
  if (/%(?![0-9A-Fa-f]{2})/.test(rawPath)) return null;
  /** @type {number[]} */
  const bytes = [];
  for (let i = 0; i < rawPath.length; i++) {
    if (rawPath[i] === '%') {
      bytes.push(parseInt(rawPath.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      bytes.push(rawPath.charCodeAt(i));
    }
  }
  const p = new TextDecoder().decode(Uint8Array.from(bytes)).replace(/\/{2,}/g, '/');
  const segs = p.split('/');
  const out = [];
  for (let i = 1; i < segs.length; i++) {
    const s = segs[i];
    if (s === '..') return null;
    if (s === '.') {
      if (i === segs.length - 1) out.push('');
      continue;
    }
    out.push(s);
  }
  return '/' + out.join('/');
}

/**
 * @typedef {object} Pattern
 * @property {string} text
 * @property {string[]} segs
 * @property {boolean} star a trailing "/*": the rest of the path, zero or more segments
 */

/** @param {string} path */
function segments(path) {
  let p = path;
  if (p.length > 1 && p.endsWith('/')) p = p.slice(0, -1);
  return p === '/' ? [] : p.slice(1).split('/');
}

/**
 * Compiles a path pattern: exact segments, ":param" segments (one segment, not empty) and a trailing
 * "/*". A catch-all ("*", "/*") gives null: it would hold every path.
 * @param {unknown} text
 * @returns {Pattern | null}
 */
export function compilePattern(text) {
  if (typeof text !== 'string' || !text.startsWith('/')) return null;
  let segs = segments(text);
  let star = false;
  if (segs.length && segs[segs.length - 1] === '*') {
    star = true;
    segs = segs.slice(0, -1);
  }
  if (star && segs.length === 0) return null;
  return { text, segs, star };
}

/**
 * @param {Pattern} pat
 * @param {string} path a canonical path
 */
export function matchPattern(pat, path) {
  const s = segments(path);
  if (pat.star ? s.length < pat.segs.length : s.length !== pat.segs.length) return false;
  for (let i = 0; i < pat.segs.length; i++) {
    const want = pat.segs[i];
    if (want.startsWith(':') && want.length > 1) {
      if (s[i] === '') return false;
    } else if (want !== s[i]) return false;
  }
  return true;
}

/**
 * @param {ReadonlyArray<Pattern>} pats
 * @param {string} path
 */
export function matchAny(pats, path) {
  for (const p of pats) if (matchPattern(p, path)) return p;
  return null;
}

/**
 * @typedef {object} Retired
 * @property {Pattern} pattern
 * @property {number} expires ms since the epoch: the entry applies before this time only
 */

/**
 * Parses an expiry: a date (YYYY-MM-DD, 00:00 UTC that day) or an ISO 8601 time. The entry applies
 * before it and not from it on.
 * @param {unknown} s
 * @returns {number}
 */
export function parseExpiry(s) {
  if (typeof s !== 'string') return NaN;
  const d = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s);
  if (d) return Date.UTC(Number(d[1]), Number(d[2]) - 1, Number(d[3]));
  return /^\d{4}-\d{2}-\d{2}T/.test(s) ? Date.parse(s) : NaN;
}

/**
 * @typedef {object} RoutesFile
 * @property {Retired[]} retired
 * @property {Pattern[] | null} clientRoutes null when the file does not set them
 */

/**
 * Reads the emit file of seep-routes (seep-routes.emit.json):
 * { "version": 1, "retiredPaths": [{ "path": "/old/:id", "expires": "2027-03-28" }],
 *   "clientRoutes": ["/app/:id"] }.
 * It throws on a file it cannot read.
 * @param {unknown} v
 * @returns {RoutesFile}
 */
export function parseRoutesFile(v) {
  if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Error('the routes file is not a JSON object');
  const o = /** @type {Record<string, unknown>} */ (v);
  if (o.version !== 1) throw new Error('the routes file has no "version": 1');
  /** @type {Retired[]} */
  const retired = [];
  const rp = o.retiredPaths ?? [];
  if (!Array.isArray(rp)) throw new Error('retiredPaths is not a list');
  for (const e of rp) {
    const ent = /** @type {Record<string, unknown>} */ (e ?? {});
    const pattern = compilePattern(ent.path);
    const expires = parseExpiry(ent.expires);
    if (!pattern || Number.isNaN(expires)) throw new Error(`retiredPaths entry ${JSON.stringify(e)}: give a path pattern and an expires date`);
    retired.push({ pattern, expires });
  }
  /** @type {Pattern[] | null} */
  let clientRoutes = null;
  if (o.clientRoutes !== undefined) {
    if (!Array.isArray(o.clientRoutes)) throw new Error('clientRoutes is not a list');
    clientRoutes = [];
    for (const r of o.clientRoutes) {
      const p = compilePattern(r);
      if (p) clientRoutes.push(p);
      else if (typeof r !== 'string' || !/^\/?\*$/.test(r)) throw new Error(`clientRoutes entry ${JSON.stringify(r)} is not a path pattern`);
    }
  }
  return { retired, clientRoutes };
}

/**
 * The unexpired retired entry that path matches, if any.
 * @param {ReadonlyArray<Retired>} list
 * @param {string} path
 * @param {number} now ms since the epoch
 */
export function matchRetired(list, path, now) {
  for (const r of list) if (now < r.expires && matchPattern(r.pattern, path)) return r;
  return null;
}

/** @param {string | undefined} host */
function hostname(host) {
  if (!host) return '';
  try {
    return new URL('http://' + host).hostname.toLowerCase();
  } catch {
    return '';
  }
}

/**
 * The real-user signal of a request, null when it has none: the session check of the adapter or of
 * isRealUser, an Authorization or Proxy-Authorization header, any Sec-Fetch-Site header, or a
 * Referer whose host is the request host.
 * @param {(name: string) => string | undefined} header
 * @param {boolean} realUser
 * @returns {'session' | 'authorization' | 'sec-fetch-site' | 'referer' | null}
 */
export function realUserSignal(header, realUser) {
  if (realUser) return 'session';
  if (header('authorization') !== undefined || header('proxy-authorization') !== undefined) return 'authorization';
  if (header('sec-fetch-site') !== undefined) return 'sec-fetch-site';
  const ref = header('referer');
  if (ref) {
    const host = hostname(header('host') ?? header(':authority'));
    let rh = '';
    try {
      rh = new URL(ref).hostname.toLowerCase();
    } catch {
      rh = '';
    }
    if (host !== '' && rh === host) return 'referer';
  }
  return null;
}
