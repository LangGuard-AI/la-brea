// Request bodies for a forward (design sections 4 and 9): a JSON or urlencoded body up to 64 KiB,
// sent as the raw bytes (bs=raw) or rebuilt from a parsed value (bs=rebuilt); any other body is not
// sent (bs=none).

import { setTimeout, clearTimeout } from 'node:timers';

/** The largest body the package sends. */
export const MAX_BODY = 64 * 1024;

/** Methods whose body the package sends. */
export const BODY_METHODS = new Set(['POST', 'PUT', 'PATCH']);

/** Where keepRaw puts the raw bytes on the request. */
export const RAW_BODY = Symbol.for('labrea-seep.rawBody');

/**
 * A body-parser `verify` hook that keeps the raw body bytes for the package:
 * `express.json({ verify: keepRaw })`, `bodyParser.urlencoded({ extended: true, verify: keepRaw })`.
 * @param {object} req
 * @param {unknown} _res
 * @param {Uint8Array} buf
 */
export function keepRaw(req, _res, buf) {
  if (req && buf instanceof Uint8Array && buf.length <= MAX_BODY) {
    /** @type {any} */ (req)[RAW_BODY] = buf;
  }
}

/**
 * The raw bytes keepRaw kept on req, if any.
 * @param {object} req
 * @returns {Uint8Array | undefined}
 */
export function rawBodyOf(req) {
  const v = req ? /** @type {any} */ (req)[RAW_BODY] : undefined;
  return v instanceof Uint8Array ? v : undefined;
}

/**
 * The body kind a Content-Type gives: json, form or null (not sent).
 * @param {string | undefined} ct
 * @returns {'json' | 'form' | null}
 */
export function bodyKind(ct) {
  if (!ct) return null;
  const t = ct.split(';')[0].trim().toLowerCase();
  if (t === 'application/json' || (t.startsWith('application/') && t.endsWith('+json'))) return 'json';
  if (t === 'application/x-www-form-urlencoded') return 'form';
  return null;
}

/** RFC 3986 percent-encoding, as qs does it. @param {string} s */
function enc(s) {
  return encodeURIComponent(s).replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
}

/**
 * A parsed form value rebuilt as urlencoded text, with qs bracket syntax for nested values
 * (a[b]=c, a[0]=x).
 * @param {unknown} value
 * @returns {string}
 */
export function encodeForm(value) {
  /** @type {string[]} */
  const parts = [];
  /** @param {string} key @param {unknown} v @param {number} depth */
  const add = (key, v, depth) => {
    if (v === undefined || typeof v === 'function' || typeof v === 'symbol' || depth > 20) return;
    if (v === null) {
      parts.push(enc(key) + '=');
    } else if (Array.isArray(v)) {
      v.forEach((x, i) => add(`${key}[${i}]`, x, depth + 1));
    } else if (v instanceof Date) {
      parts.push(enc(key) + '=' + enc(v.toISOString()));
    } else if (typeof v === 'object') {
      for (const [k, x] of Object.entries(v)) add(`${key}[${k}]`, x, depth + 1);
    } else {
      parts.push(enc(key) + '=' + enc(String(v)));
    }
  };
  if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) add(k, v, 0);
  }
  return parts.join('&');
}

/** @param {unknown} v @returns {Buffer | null} */
function toBytes(v) {
  if (typeof v === 'string') return Buffer.from(v, 'utf8');
  if (v instanceof Uint8Array) return Buffer.from(v.buffer, v.byteOffset, v.byteLength);
  if (v instanceof ArrayBuffer) return Buffer.from(v);
  return null;
}

/**
 * Reads an unread Node.js stream: at most limit bytes, idle and total limits. It gives null when
 * the stream is already read, is too large, stalls or fails.
 * @param {any} stream
 * @param {{ limit: number, idleMs: number, totalMs: number, signal?: AbortSignal }} o
 * @returns {Promise<Buffer | null>}
 */
export function readStream(stream, o) {
  return new Promise((resolve) => {
    // A stream that ended, failed or that another reader already consumes gives no whole body.
    if (!stream || typeof stream.on !== 'function' || stream.readableEnded || stream.destroyed || stream.readableFlowing === true) {
      resolve(null);
      return;
    }
    /** @type {Buffer[]} */
    const chunks = [];
    let size = 0;
    let done = false;
    /** @type {ReturnType<typeof setTimeout> | undefined} */
    let idle;
    /** @param {Buffer | null} v */
    const finish = (v) => {
      if (done) return;
      done = true;
      clearTimeout(idle);
      clearTimeout(total);
      stream.off('data', onData);
      stream.off('end', onEnd);
      stream.off('error', onFail);
      stream.off('close', onClose);
      o.signal?.removeEventListener('abort', onFail);
      if (v === null && typeof stream.pause === 'function') stream.pause();
      resolve(v);
    };
    const arm = () => {
      clearTimeout(idle);
      idle = setTimeout(() => finish(null), o.idleMs);
      idle.unref();
    };
    /** @param {Buffer | string} c */
    const onData = (c) => {
      const b = typeof c === 'string' ? Buffer.from(c) : c;
      size += b.length;
      if (size > o.limit) {
        finish(null);
        return;
      }
      chunks.push(b);
      arm();
    };
    const onEnd = () => finish(Buffer.concat(chunks));
    const onFail = () => finish(null);
    const onClose = () => finish(null);
    const total = setTimeout(() => finish(null), o.totalMs);
    total.unref();
    stream.on('error', () => {}); // a late error never becomes an uncaught one
    stream.on('data', onData);
    stream.on('end', onEnd);
    stream.on('error', onFail);
    stream.on('close', onClose);
    o.signal?.addEventListener('abort', onFail, { once: true });
    arm();
    if (typeof stream.resume === 'function') stream.resume();
  });
}

/**
 * @typedef {{ kind: 'none' }
 *   | { kind: 'raw', bytes: Uint8Array | ArrayBuffer | string }
 *   | { kind: 'parsed', value: unknown }
 *   | { kind: 'stream', stream: any }
 *   | { kind: 'read', read: () => Promise<Uint8Array | ArrayBuffer | string | null | undefined> }} BodyInput
 */

/**
 * The body a forward sends.
 * @param {string} method
 * @param {string | undefined} contentType
 * @param {BodyInput | undefined | null} body
 * @param {{ idleMs: number, totalMs: number, signal?: AbortSignal }} o
 * @returns {Promise<{ bs: 'raw' | 'rebuilt' | 'none', bytes: Buffer | null }>}
 */
export async function prepareBody(method, contentType, body, o) {
  const none = { bs: /** @type {const} */ ('none'), bytes: null };
  if (!BODY_METHODS.has(method)) return none;
  const kind = bodyKind(contentType);
  if (!kind || !body || typeof body !== 'object') return none;
  /** @type {Buffer | null} */
  let bytes = null;
  /** @type {'raw' | 'rebuilt'} */
  let bs = 'raw';
  switch (body.kind) {
    case 'raw':
      bytes = toBytes(body.bytes);
      break;
    case 'parsed': {
      const v = body.value;
      if (v instanceof Uint8Array || v instanceof ArrayBuffer) {
        bytes = toBytes(v);
      } else if (typeof v === 'string') {
        bytes = Buffer.from(v, 'utf8');
        bs = 'rebuilt';
      } else if (v !== undefined && v !== null && typeof v === 'object') {
        bytes = Buffer.from(kind === 'json' ? JSON.stringify(v) : encodeForm(v), 'utf8');
        bs = 'rebuilt';
      }
      break;
    }
    case 'stream':
      bytes = await readStream(body.stream, { limit: MAX_BODY, idleMs: o.idleMs, totalMs: o.totalMs, signal: o.signal });
      break;
    case 'read': {
      /** @type {ReturnType<typeof setTimeout> | undefined} */
      let t;
      const timeout = new Promise((resolve) => {
        t = setTimeout(() => resolve(null), o.totalMs);
        t.unref();
      });
      try {
        bytes = toBytes(await Promise.race([Promise.resolve().then(() => body.read()), timeout]));
      } catch {
        bytes = null;
      } finally {
        clearTimeout(t);
      }
      break;
    }
    default:
      return none;
  }
  if (!bytes || bytes.length > MAX_BODY) return none;
  return { bs, bytes };
}

/**
 * The name a form key gives a field: the last [segment] of a bracket key (user[email] is email).
 * @param {string} k
 */
function formName(k) {
  if (!k.endsWith(']')) return k;
  const t = k.slice(0, -1);
  const i = t.lastIndexOf('[');
  return i >= 0 ? t.slice(i + 1) : k;
}

/**
 * Says whether a body carries a user-like and a password-like field (the dry-run report). The rules
 * are those of La Brea's sink (seepCreds in internal/core/seepenv.go): a JSON object's string and
 * number values, at the top and one object down, or a form's fields by the last [segment] of each
 * key. Both read internal/core/testdata/seep-creds-vectors.json in their tests.
 * @param {Buffer | null} bytes
 * @param {'json' | 'form' | null} kind
 * @param {ReadonlyArray<string>} userFields
 * @param {ReadonlyArray<string>} passFields
 */
export function credentialShaped(bytes, kind, userFields, passFields) {
  if (!bytes || !kind || userFields.length === 0 || passFields.length === 0) return false;
  /** @type {string[]} */
  const keys = [];
  try {
    if (kind === 'json') {
      const v = JSON.parse(bytes.toString('utf8'));
      if (!v || typeof v !== 'object' || Array.isArray(v)) return false;
      /** @param {Record<string, unknown>} o @param {boolean} nest */
      const add = (o, nest) => {
        for (const [k, x] of Object.entries(o)) {
          if (typeof x === 'string' || typeof x === 'number') keys.push(k);
          else if (nest && x && typeof x === 'object' && !Array.isArray(x)) add(/** @type {Record<string, unknown>} */ (x), false);
        }
      };
      add(v, true);
    } else {
      for (const k of new URLSearchParams(bytes.toString('utf8')).keys()) keys.push(formName(k));
    }
  } catch {
    return false;
  }
  const lower = keys.map((k) => k.toLowerCase());
  return lower.some((k) => userFields.includes(k)) && lower.some((k) => passFields.includes(k));
}
