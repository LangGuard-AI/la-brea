// The client address (design section 5): the socket peer, or a right-to-left walk of
// X-Forwarded-For through trusted proxies, proxy presets, edge ranges and the concentration guard.
// The package never uses req.ip: with Express "trust proxy" it is the leftmost X-Forwarded-For entry,
// which the client sets.

import * as ranges from './ranges.js';

/** @typedef {{ v: 4 | 6, b: Uint8Array }} Addr */
/** @typedef {{ v: 4 | 6, b: Uint8Array, bits: number }} Net */

/** The proxy presets. */
export const PRESETS = Object.freeze(['aws-alb', 'cloudfront+alb', 'gcp-alb', 'cloudflare']);

const V4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

/**
 * Parses an address in any form a runtime gives a peer in: IPv4, IPv6, IPv4-mapped IPv6 (unmapped
 * to IPv4), with or without brackets. A zone or any other text gives null.
 * @param {unknown} s
 * @returns {Addr | null}
 */
export function parseAddr(s) {
  if (typeof s !== 'string' || s.length === 0 || s.length > 64) return null;
  let t = s;
  if (t.startsWith('[') && t.endsWith(']')) t = t.slice(1, -1);
  const m4 = V4.exec(t);
  if (m4) return { v: 4, b: Uint8Array.from(m4.slice(1, 5).map(Number)) };
  const b = parse6(t);
  if (!b) return null;
  if (b.slice(0, 10).every((x) => x === 0) && b[10] === 0xff && b[11] === 0xff) return { v: 4, b: b.slice(12) };
  return { v: 6, b };
}

/** @param {string} t @returns {Uint8Array | null} */
function parse6(t) {
  if (!/^[0-9A-Fa-f:.]+$/.test(t) || !t.includes(':')) return null;
  let tail = /** @type {number[]} */ ([]);
  const lastColon = t.lastIndexOf(':');
  const last = t.slice(lastColon + 1);
  let head = t;
  if (last.includes('.')) {
    const m = V4.exec(last);
    if (!m) return null;
    const o = m.slice(1, 5).map(Number);
    tail = [(o[0] << 8) | o[1], (o[2] << 8) | o[3]];
    head = t.slice(0, lastColon + 1);
    if (!head.endsWith('::')) head = head.slice(0, -1);
    if (head === '') return null;
  }
  const parts = head.split('::');
  if (parts.length > 2) return null;
  /** @param {string} p */
  const groups = (p) => (p === '' ? [] : p.split(':'));
  const left = groups(parts[0]);
  const right = parts.length === 2 ? groups(parts[1]) : [];
  for (const g of [...left, ...right]) if (!/^[0-9A-Fa-f]{1,4}$/.test(g)) return null;
  const words = [...left.map((g) => parseInt(g, 16))];
  const rightWords = right.map((g) => parseInt(g, 16));
  const have = words.length + rightWords.length + tail.length;
  if (parts.length === 2) {
    if (have > 7) return null;
    for (let i = 0; i < 8 - have; i++) words.push(0);
  } else if (have !== 8) return null;
  words.push(...rightWords, ...tail);
  const b = new Uint8Array(16);
  words.forEach((w, i) => {
    b[2 * i] = w >> 8;
    b[2 * i + 1] = w & 0xff;
  });
  return b;
}

/**
 * The canonical text of an address, as Go's netip.Addr.String() gives it: dotted IPv4, RFC 5952
 * IPv6 (lowercase, the first longest run of two or more zero groups as ::).
 * @param {Addr} a
 * @returns {string}
 */
export function formatAddr(a) {
  if (a.v === 4) return Array.from(a.b).join('.');
  const w = [];
  for (let i = 0; i < 8; i++) w.push((a.b[2 * i] << 8) | a.b[2 * i + 1]);
  let best = -1;
  let bestLen = 0;
  for (let i = 0; i < 8; ) {
    if (w[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && w[j] === 0) j++;
    if (j - i > bestLen && j - i >= 2) {
      best = i;
      bestLen = j - i;
    }
    i = j;
  }
  const hex = w.map((x) => x.toString(16));
  if (best < 0) return hex.join(':');
  return hex.slice(0, best).join(':') + '::' + hex.slice(best + bestLen).join(':');
}

/**
 * The canonical text of s, or null when s is no address.
 * @param {unknown} s
 * @returns {string | null}
 */
export function canonicalIp(s) {
  const a = parseAddr(s);
  return a ? formatAddr(a) : null;
}

/**
 * Parses a CIDR or a single address (a /32 or /128).
 * @param {string} s
 * @returns {Net | null}
 */
export function parseNet(s) {
  if (typeof s !== 'string') return null;
  const [ip, bits, extra] = s.trim().split('/');
  if (extra !== undefined) return null;
  const a = parseAddr(ip);
  if (!a) return null;
  const max = a.v === 4 ? 32 : 128;
  if (bits === undefined) return { ...a, bits: max };
  if (!/^\d{1,3}$/.test(bits)) return null;
  const n = Number(bits);
  if (n > max) return null;
  // An IPv4-mapped CIDR (::ffff:a.b.c.d/n) applies to the unmapped address.
  if (a.v === 4 && ip.includes(':')) return n < 96 ? null : { ...a, bits: n - 96 };
  return { ...a, bits: n };
}

/**
 * Parses a list of CIDRs. It throws on an entry it cannot read.
 * @param {ReadonlyArray<string>} list
 * @param {string} what for the error text
 * @returns {Net[]}
 */
export function parseNets(list, what) {
  return list.map((s) => {
    const n = parseNet(s);
    if (!n) throw new Error(`${what}: ${JSON.stringify(s)} is not an address or CIDR`);
    return n;
  });
}

/**
 * @param {Addr} a
 * @param {Net} n
 */
export function inNet(a, n) {
  if (a.v !== n.v) return false;
  const full = n.bits >> 3;
  for (let i = 0; i < full; i++) if (a.b[i] !== n.b[i]) return false;
  const rest = n.bits & 7;
  if (rest === 0) return true;
  const mask = (0xff << (8 - rest)) & 0xff;
  return (a.b[full] & mask) === (n.b[full] & mask);
}

/**
 * @param {Addr} a
 * @param {ReadonlyArray<Net>} nets
 */
export function inNets(a, nets) {
  for (const n of nets) if (inNet(a, n)) return true;
  return false;
}

const PRIVATE = parseNets(['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7'], 'private');
const NOT_UNICAST = parseNets(
  ['0.0.0.0/32', '127.0.0.0/8', '169.254.0.0/16', '224.0.0.0/4', '255.255.255.255/32', '::/128', '::1/128', 'fe80::/10', 'ff00::/8'],
  'not unicast',
);
// specialNets of La Brea's stix.go, less the documentation ranges, which DOC holds.
const SPECIAL = parseNets(
  ['0.0.0.0/8', '100.64.0.0/10', '192.0.0.0/24', '192.31.196.0/24', '192.52.193.0/24', '192.88.99.0/24',
    '192.175.48.0/24', '198.18.0.0/15', '240.0.0.0/4', '::/96', '::ffff:0:0:0/96', '64:ff9b::/96',
    '64:ff9b:1::/48', '100::/64', '2001::/23', '2002::/16', '3fff::/20', '5f00::/16', 'fec0::/10'],
  'special',
);
const DOC = parseNets(['192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24', '2001:db8::/32'], 'documentation');
const NETS = {
  cloudflare: parseNets(ranges.cloudflare, 'cloudflare'),
  cloudfront: parseNets(ranges.cloudfront, 'cloudfront'),
  fastly: parseNets(ranges.fastly, 'fastly'),
  gcpLb: parseNets(ranges.gcpLb, 'gcp'),
  googlebot: parseNets(ranges.googlebot, 'googlebot'),
  bingbot: parseNets(ranges.bingbot, 'bingbot'),
};
const EDGE = [...NETS.cloudflare, ...NETS.cloudfront, ...NETS.fastly];

/** @param {Addr} a */
export function isPrivate(a) {
  return inNets(a, PRIVATE);
}

/**
 * Says whether a is an address La Brea takes as a client: global unicast, not private, not in
 * La Brea's specialNets. The documentation ranges count as special unless docNets is true (tests).
 * @param {Addr} a
 * @param {boolean} [docNets]
 */
export function isGlobal(a, docNets = false) {
  return !inNets(a, NOT_UNICAST) && !inNets(a, PRIVATE) && !inNets(a, SPECIAL) && (docNets || !inNets(a, DOC));
}

/** @param {Addr} a */
export function isEdge(a) {
  return inNets(a, EDGE);
}

/**
 * The key a client's caps count under: the IPv4 address or the IPv6 /64.
 * @param {Addr} a
 */
export function clientKey(a) {
  if (a.v === 4) return formatAddr(a);
  const b = a.b.slice();
  b.fill(0, 8);
  return formatAddr({ v: 6, b }) + '/64';
}

/**
 * The key the concentration guard counts under: the /24 (IPv6 /48).
 * @param {Addr} a
 */
export function prefixKey(a) {
  const b = a.b.slice();
  if (a.v === 4) {
    b[3] = 0;
    return formatAddr({ v: 4, b }) + '/24';
  }
  b.fill(0, 6);
  return formatAddr({ v: 6, b }) + '/48';
}

/**
 * Says whether a request comes from a verified search crawler: a Googlebot or Bingbot User-Agent
 * and an address in that crawler's published ranges.
 * @param {Addr} a
 * @param {string} ua
 */
export function isCrawler(a, ua) {
  if (!ua) return false;
  if (/Googlebot/i.test(ua) && inNets(a, NETS.googlebot)) return true;
  return /bingbot/i.test(ua) && inNets(a, NETS.bingbot);
}

/**
 * Splits X-Forwarded-For into entries, left to right. A port or brackets are removed.
 * @param {string | undefined} v
 * @returns {string[]}
 */
export function xffList(v) {
  if (!v) return [];
  return v
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s !== '')
    .map((s) => {
      const br = /^\[([^\]]+)\](?::\d+)?$/.exec(s);
      if (br) return br[1];
      const p4 = /^(\d+\.\d+\.\d+\.\d+):\d+$/.exec(s);
      return p4 ? p4[1] : s;
    });
}

/**
 * @typedef {object} ClientIpOptions
 * @property {string} [proxy] a preset name
 * @property {ReadonlyArray<Net>} [trusted] trustedProxies
 * @property {boolean} [docNets] take documentation addresses as global (tests only)
 * @property {(key: string, msg: string) => void} [warnOnce]
 */

/**
 * @typedef {object} ClientIp
 * @property {Addr | null} addr the client, null when it cannot be derived or is not global
 * @property {string} [ip] its canonical text
 * @property {string} [why] why addr is null: peer, xff, private-peer, edge-peer, edge-client, not-global
 */

/**
 * Makes the derive function for one configuration.
 * @param {ClientIpOptions} o
 * @returns {(peer: unknown, header: (name: string) => string | undefined) => ClientIp}
 */
export function createDerive(o) {
  const trusted = o.trusted ?? [];
  const warn = o.warnOnce ?? (() => {});
  /** @param {Addr} a */
  const isTrusted = (a) => inNets(a, trusted);
  return (peer, header) => {
    const p = parseAddr(peer);
    if (!p) return { addr: null, why: 'peer' };
    const chain = xffList(header('x-forwarded-for'));
    /** @type {(i: number) => ClientIp} */
    const walk = (i) => {
      // From chain[i] leftwards: skip the trusted proxies of trustedProxies.
      while (i >= 0) {
        const a = parseAddr(chain[i]);
        if (!a) return { addr: null, why: 'xff' };
        if (!isTrusted(a)) return finish(a, false);
        i--;
      }
      return { addr: null, why: 'xff' };
    };
    /** @type {(a: Addr, direct: boolean) => ClientIp} */
    const finish = (a, direct) => {
      if (direct && (!isGlobal(a, o.docNets) || isEdge(a))) {
        const edge = isEdge(a);
        warn(edge ? 'edge-peer' : 'private-peer', edge
          ? 'seep: the socket peer is a CDN edge address and no proxy setting covers it; set SEEP_PROXY or SEEP_TRUSTED_PROXIES. Nothing is forwarded.'
          : 'seep: the socket peer is not a public address and no proxy setting covers it; set SEEP_PROXY or SEEP_TRUSTED_PROXIES. Nothing is forwarded.');
        return { addr: null, why: edge ? 'edge-peer' : 'private-peer' };
      }
      if (isEdge(a)) {
        warn('edge-client', 'seep: a derived client address is a CDN edge address; check SEEP_PROXY. Nothing is forwarded for it.');
        return { addr: null, why: 'edge-client' };
      }
      if (!isGlobal(a, o.docNets)) return { addr: null, why: 'not-global' };
      return { addr: a, ip: formatAddr(a) };
    };
    const n = chain.length;
    switch (o.proxy) {
      case 'cloudflare':
        if (inNets(p, NETS.cloudflare)) {
          const a = parseAddr((header('cf-connecting-ip') ?? '').trim());
          return a ? finish(a, false) : { addr: null, why: 'xff' };
        }
        break;
      case 'aws-alb':
        if (isPrivate(p) || isTrusted(p)) return n ? walk(n - 1) : { addr: null, why: 'xff' };
        break;
      case 'cloudfront+alb':
        if (isPrivate(p) || isTrusted(p)) {
          if (!n) return { addr: null, why: 'xff' };
          const edge = parseAddr(chain[n - 1]);
          if (edge && inNets(edge, NETS.cloudfront)) return n >= 2 ? walk(n - 2) : { addr: null, why: 'xff' };
          return walk(n - 1); // it reached the load balancer without CloudFront
        }
        break;
      case 'gcp-alb':
        if (inNets(p, NETS.gcpLb) || isTrusted(p)) return n >= 2 ? walk(n - 2) : { addr: null, why: 'xff' };
        break;
      default:
        if (isTrusted(p)) return n ? walk(n - 1) : { addr: null, why: 'xff' };
    }
    return finish(p, !isTrusted(p));
  };
}

/**
 * The concentration guard: it trips when one /24 (IPv6 /48) gives more than 20% of the last 1000
 * suspects, and clears when none does. add() says whether the request's own network is hot: the
 * package holds only that network's requests.
 */
export class Guard {
  /** @param {number} [size] @param {number} [share] */
  constructor(size = 1000, share = 0.2) {
    this.size = size;
    this.limit = Math.floor(size * share);
    /** @type {string[]} */
    this.ring = [];
    this.next = 0;
    /** @type {Map<string, number>} */
    this.counts = new Map();
    /** @type {Set<string>} */
    this.hot = new Set();
  }

  /**
   * Counts one suspect. It returns whether its network (prefix) is hot after it.
   * @param {string} prefix
   */
  add(prefix) {
    if (this.ring.length === this.size) {
      const old = this.ring[this.next];
      const c = (this.counts.get(old) ?? 1) - 1;
      if (c === 0) this.counts.delete(old);
      else this.counts.set(old, c);
      if (c <= this.limit) this.hot.delete(old);
      this.ring[this.next] = prefix;
      this.next = (this.next + 1) % this.size;
    } else {
      this.ring.push(prefix);
    }
    const c = (this.counts.get(prefix) ?? 0) + 1;
    this.counts.set(prefix, c);
    if (c > this.limit) this.hot.add(prefix);
    return this.hot.has(prefix);
  }

  /** True while at least one network is hot. */
  get tripped() {
    return this.hot.size > 0;
  }

  /** The hot networks (at most 3), for the log. */
  hotList() {
    return [...this.hot].slice(0, 3);
  }
}
