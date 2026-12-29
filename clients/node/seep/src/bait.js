// Replies on a hit (design section 9, "Writing a bait hit" and "Sink hit"). The package builds every
// header itself: none of La Brea's headers (Set-Cookie, Location, Server, ...) reach the client.

import { createHash } from 'node:crypto';

/** Content types a hit can have. */
export const HIT_TYPES = Object.freeze(['text/plain', 'application/json', 'application/octet-stream']);

/**
 * @typedef {object} Reply
 * @property {number} status
 * @property {Record<string, string>} headers
 * @property {Buffer} body empty for HEAD and 304
 */

/** @param {string | undefined} ct */
export function mediaType(ct) {
  return (ct ?? '').split(';')[0].trim().toLowerCase();
}

/**
 * The hit class of a La Brea reply: bait (200), sink (401) or null (a miss). A hit needs
 * Seep-Result: hit, status 200 or 401, and a text/plain, application/json or
 * application/octet-stream body.
 * @param {number} status
 * @param {Record<string, string | string[] | undefined>} headers lowercase names
 * @returns {'bait' | 'sink' | null}
 */
export function hitClass(status, headers) {
  if (headers['seep-result'] !== 'hit') return null;
  if (!HIT_TYPES.includes(mediaType(/** @type {string | undefined} */ (headers['content-type'])))) return null;
  if (status === 200) return 'bait';
  if (status === 401) return 'sink';
  return null;
}

/**
 * The weak ETag Express's res.json() sets: W/"<length hex>-<SHA-1 base64, 27 characters>".
 * @param {Buffer} body
 */
export function jsonEtag(body) {
  const hash = createHash('sha1').update(body).digest('base64').substring(0, 27);
  return `W/"${body.length.toString(16)}-${hash}"`;
}

/**
 * The stat-style ETag of send and serve-static: W/"<size hex>-<mtime ms hex>".
 * @param {number} size
 * @param {number} mtimeMs
 */
export function statEtag(size, mtimeMs) {
  return `W/"${size.toString(16)}-${mtimeMs.toString(16)}"`;
}

/** @param {string} tag */
const opaque = (tag) => tag.trim().replace(/^W\//, '');

/**
 * Says whether If-None-Match matches etag (weak comparison; * matches any).
 * @param {string | undefined} inm
 * @param {string} etag
 */
export function noneMatch(inm, etag) {
  if (!inm) return false;
  if (inm.trim() === '*') return true;
  const want = opaque(etag);
  return inm.split(',').some((t) => opaque(t) === want);
}

/**
 * Parses one byte range of a Range header against size. It gives null for no usable single range
 * (no header, another unit, several ranges), -1 when the range cannot be met.
 * @param {string | undefined} range
 * @param {number} size
 * @returns {{ start: number, end: number } | null | -1}
 */
export function parseRange(range, size) {
  if (!range) return null;
  const m = /^\s*bytes\s*=\s*(.+)$/i.exec(range);
  if (!m || m[1].includes(',')) return null;
  const r = /^(\d*)\s*-\s*(\d*)$/.exec(m[1].trim());
  if (!r || (r[1] === '' && r[2] === '')) return null;
  let start;
  let end;
  if (r[1] === '') {
    const n = Number(r[2]);
    if (n === 0) return -1;
    start = Math.max(0, size - n);
    end = size - 1;
  } else {
    start = Number(r[1]);
    end = r[2] === '' ? size - 1 : Math.min(Number(r[2]), size - 1);
  }
  if (start >= size || start > end) return -1;
  return { start, end };
}

/**
 * @typedef {object} BaitInput
 * @property {string} method
 * @property {number} status La Brea's status (200)
 * @property {Record<string, string | string[] | undefined>} headers La Brea's headers, lowercase
 * @property {Buffer} body La Brea's body (empty for HEAD)
 * @property {{ lastModified: string } | null} entry the manifest entry of the path, if any
 * @property {(name: string) => string | undefined} reqHeader the client's request headers
 * @property {boolean} etagJson set a content-based ETag on JSON bait
 */

/**
 * The reply of a bait hit. Dotfile bait copies send/serve-static: application/octet-stream,
 * Accept-Ranges, Cache-Control public, max-age=0, the site's fixed Last-Modified, a stat-style ETag,
 * 304 on a matching If-None-Match and 206 on a Range. JSON bait copies the framework's JSON send.
 * @param {BaitInput} i
 * @returns {Reply}
 */
export function baitReply(i) {
  const type = mediaType(/** @type {string | undefined} */ (i.headers['content-type']));
  const head = i.method === 'HEAD';
  const cl = Number(i.headers['content-length']);
  const size = head ? (Number.isSafeInteger(cl) && cl >= 0 ? cl : 0) : i.body.length;
  const empty = Buffer.alloc(0);
  if (type === 'application/octet-stream') {
    const lm = i.entry?.lastModified ?? /** @type {string | undefined} */ (i.headers['last-modified']);
    const mtime = lm ? Date.parse(lm) : NaN;
    /** @type {Record<string, string>} */
    const h = { 'Accept-Ranges': 'bytes', 'Cache-Control': 'public, max-age=0' };
    let etag = '';
    if (lm && !Number.isNaN(mtime)) {
      h['Last-Modified'] = new Date(mtime).toUTCString();
      etag = statEtag(size, mtime);
      h.ETag = etag;
    }
    const inm = i.reqHeader('if-none-match');
    const ims = i.reqHeader('if-modified-since');
    const fresh = inm ? etag !== '' && noneMatch(inm, etag) : Boolean(ims && !Number.isNaN(mtime) && Math.floor(mtime / 1000) <= Math.floor(Date.parse(ims) / 1000));
    if (fresh) return { status: 304, headers: h, body: empty };
    h['Content-Type'] = 'application/octet-stream';
    let range = parseRange(i.reqHeader('range'), size);
    const ifRange = i.reqHeader('if-range');
    if (range !== null && ifRange) {
      const ok = ifRange.includes('"') ? etag !== '' && opaque(ifRange) === opaque(etag) : !Number.isNaN(mtime) && Math.floor(Date.parse(ifRange) / 1000) >= Math.floor(mtime / 1000);
      if (!ok) range = null;
    }
    if (range === -1) {
      h['Content-Range'] = `bytes */${size}`;
      h['Content-Length'] = '0';
      return { status: 416, headers: h, body: empty };
    }
    if (range) {
      h['Content-Range'] = `bytes ${range.start}-${range.end}/${size}`;
      h['Content-Length'] = String(range.end - range.start + 1);
      return { status: 206, headers: h, body: head ? empty : i.body.subarray(range.start, range.end + 1) };
    }
    h['Content-Length'] = String(size);
    return { status: 200, headers: h, body: head ? empty : i.body };
  }
  if (type === 'application/json') {
    /** @type {Record<string, string>} */
    const h = { 'Content-Type': 'application/json; charset=utf-8' };
    if (i.etagJson && !head) {
      const etag = jsonEtag(i.body);
      h.ETag = etag;
      if (noneMatch(i.reqHeader('if-none-match'), etag)) return { status: 304, headers: { ETag: etag }, body: empty };
    }
    h['Content-Length'] = String(size);
    return { status: 200, headers: h, body: head ? empty : i.body };
  }
  return {
    status: 200,
    headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Content-Length': String(size) },
    body: head ? empty : i.body,
  };
}

/**
 * The reply of a sink hit: La Brea's body is dropped and sinkReply is written.
 * @param {{ status: number, contentType: string, body: Buffer }} s
 * @param {string} method
 * @returns {Reply}
 */
export function sinkReplyOf(s, method) {
  return {
    status: s.status,
    headers: { 'Content-Type': s.contentType, 'Content-Length': String(s.body.length) },
    body: method === 'HEAD' ? Buffer.alloc(0) : s.body,
  };
}
