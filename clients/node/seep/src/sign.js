// Seep-Auth v1: the canonical string, the HMAC and the header (design section 5). It matches
// seepCanonical and verify in La Brea's internal/core/seep.go byte for byte.

import { createHmac, randomBytes } from 'node:crypto';

/** The fields of a Seep-Auth header, in the order the canonical string holds them. */
export const FIELDS = /** @type {const} */ (['site', 'gen', 'ts', 'rid', 'ip', 'bs', 'raw']);

/** Body states: the raw bytes, a body rebuilt from a parsed value, or no body. */
export const BODY_STATES = /** @type {const} */ (['raw', 'rebuilt', 'none']);

/**
 * Says whether s holds only bytes 0x21-0x7E and is not empty: a target as the package sends one.
 * La Brea refuses any other target (reason auth) before the HMAC.
 * @param {string} s
 * @returns {boolean}
 */
export function isWireAscii(s) {
  if (typeof s !== 'string' || s.length === 0) return false;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x21 || c > 0x7e) return false;
  }
  return true;
}

/**
 * base64url without padding.
 * @param {Uint8Array | string} b
 * @returns {string}
 */
export function b64url(b) {
  return Buffer.from(b).toString('base64url');
}

/**
 * The raw field: "-" when the raw target equals the target sent, else base64url of the raw target.
 * @param {string} raw the target as the app received it
 * @param {string} target the canonical target the package sends
 * @returns {string}
 */
export function rawField(raw, target) {
  return raw === target ? '-' : b64url(Buffer.from(raw, 'latin1'));
}

/** 128 random bits, base64url: 22 characters. */
export function newRid() {
  return b64url(randomBytes(16));
}

/**
 * The canonical string: seep-v1, site, gen, ts, rid, ip, bs, raw, METHOD, target, joined by LF,
 * no trailing LF.
 * @param {ReadonlyArray<string>} fields site, gen, ts, rid, ip, bs, raw, as sent
 * @param {string} method
 * @param {string} target
 * @returns {string}
 */
export function canonical(fields, method, target) {
  return 'seep-v1\n' + fields.join('\n') + '\n' + method + '\n' + target;
}

/**
 * base64url(HMAC-SHA256(key, canonical)).
 * @param {Uint8Array} key K_site
 * @param {string} text the canonical string
 * @returns {string}
 */
export function mac(key, text) {
  return createHmac('sha256', key).update(Buffer.from(text, 'latin1')).digest('base64url');
}

/**
 * K_site = HMAC-SHA256(root, "labrea-seep" 0x00 site 0x00 decimal(gen)). La Brea derives it; the
 * package gets it in the site file. Here for the shared test vectors.
 * @param {Uint8Array} root
 * @param {string} site
 * @param {number} gen
 * @returns {Buffer}
 */
export function deriveKey(root, site, gen) {
  const h = createHmac('sha256', root);
  h.update('labrea-seep');
  for (const p of [site, String(gen)]) {
    h.update(Buffer.from([0]));
    h.update(p);
  }
  return h.digest();
}

/**
 * @typedef {object} AuthFields
 * @property {string} site
 * @property {number | string} gen
 * @property {number | string} ts Unix seconds
 * @property {string} rid 22 base64url characters
 * @property {string} ip the attested client address, "-" on a health request
 * @property {'raw' | 'rebuilt' | 'none'} bs
 * @property {string} raw "-" or base64url of the raw target
 */

/**
 * The Seep-Auth header value. It refuses (returns null) a target or field that La Brea refuses:
 * bytes outside 0x21-0x7E, or a ; or = inside a field.
 * @param {Uint8Array} key K_site
 * @param {AuthFields} f
 * @param {string} method
 * @param {string} target the canonical target sent
 * @returns {string | null}
 */
export function header(key, f, method, target) {
  const values = FIELDS.map((k) => String(f[k]));
  if (!isWireAscii(target) || !isWireAscii(method)) return null;
  for (const v of values) {
    if (!isWireAscii(v) || v.includes(';') || v.includes('=')) return null;
  }
  const sig = mac(key, canonical(values, method, target));
  return 'v1;' + FIELDS.map((k, i) => k + '=' + values[i]).join(';') + ';sig=' + sig;
}
