// The route-history ledger (seep-routes.json, design D18 and D19) and the emit file
// (seep-routes.emit.json) that the package reads at run time.

import fs from 'node:fs';

/** The ledger file in the app repo. */
export const LEDGER_FILE = 'seep-routes.json';
/** The emit file the package reads (the routes key, SEEP_ROUTES). */
export const EMIT_FILE = 'seep-routes.emit.json';
/** A retired row expires this many months after its last-release date. */
export const EXPIRY_MONTHS = 3;

/**
 * One ledger row.
 * @typedef {object} LedgerRow
 * @property {string} pattern
 * @property {string[]} methods
 * @property {'server' | 'client'} origin
 * @property {'live' | 'retired'} status
 * @property {string | null} firstRelease
 * @property {string | null} lastRelease the last release that shipped the route
 * @property {string | null} lastReleaseDate YYYY-MM-DD (UTC) of lastRelease
 * @property {boolean} [drop] true: emit leaves the row out at once
 */

/**
 * @typedef {object} Ledger
 * @property {1} version
 * @property {LedgerRow[]} routes
 */

/**
 * A route of the current snapshot, with its origin.
 * @typedef {object} LiveRoute
 * @property {string} pattern
 * @property {string[]} methods
 * @property {'server' | 'client'} origin
 */

/**
 * @typedef {object} Release
 * @property {string | null} name the release (tag or version); null: none yet
 * @property {string | null} date YYYY-MM-DD (UTC)
 */

const DATE = /^\d{4}-\d{2}-\d{2}$/;

/** @param {LedgerRow | LiveRoute} r */
const key = (r) => `${r.origin} ${r.pattern}`;

/** @param {{ origin: string, pattern: string }} a @param {{ origin: string, pattern: string }} b */
function byKey(a, b) {
  if (a.origin !== b.origin) return a.origin < b.origin ? 1 : -1; // server first
  return a.pattern < b.pattern ? -1 : a.pattern > b.pattern ? 1 : 0;
}

/** @param {string[]} a @param {string[]} b */
const sameMethods = (a, b) => a.length === b.length && a.every((m, i) => m === b[i]);

/**
 * Checks a parsed ledger and gives a clean copy. It throws on a row it cannot use.
 * @param {unknown} v
 * @returns {Ledger}
 */
export function parseLedger(v) {
  if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Error('the ledger is not a JSON object');
  const o = /** @type {Record<string, unknown>} */ (v);
  if (o.version !== 1) throw new Error('the ledger has no "version": 1');
  if (!Array.isArray(o.routes)) throw new Error('the ledger has no "routes" list');
  /** @type {LedgerRow[]} */
  const routes = [];
  const seen = new Set();
  for (const e of o.routes) {
    const r = /** @type {Record<string, unknown>} */ (e ?? {});
    const where = `ledger row ${JSON.stringify(r.pattern)}`;
    if (typeof r.pattern !== 'string' || !r.pattern.startsWith('/')) throw new Error(`${where}: pattern is not a path pattern`);
    if (!Array.isArray(r.methods) || r.methods.some((m) => typeof m !== 'string')) throw new Error(`${where}: methods is not a list`);
    if (r.origin !== 'server' && r.origin !== 'client') throw new Error(`${where}: origin is not server or client`);
    if (r.status !== 'live' && r.status !== 'retired') throw new Error(`${where}: status is not live or retired`);
    for (const f of ['firstRelease', 'lastRelease']) {
      if (r[f] !== null && r[f] !== undefined && typeof r[f] !== 'string') throw new Error(`${where}: ${f} is not a string`);
    }
    if (r.lastReleaseDate !== null && r.lastReleaseDate !== undefined && !(typeof r.lastReleaseDate === 'string' && DATE.test(r.lastReleaseDate))) {
      throw new Error(`${where}: lastReleaseDate is not a YYYY-MM-DD date`);
    }
    if (r.drop !== undefined && typeof r.drop !== 'boolean') throw new Error(`${where}: drop is not true or false`);
    /** @type {LedgerRow} */
    const row = {
      pattern: r.pattern,
      methods: /** @type {string[]} */ (r.methods).map((m) => m.toUpperCase()).sort(),
      origin: r.origin,
      status: r.status,
      firstRelease: /** @type {string | null} */ (r.firstRelease ?? null),
      lastRelease: /** @type {string | null} */ (r.lastRelease ?? null),
      lastReleaseDate: /** @type {string | null} */ (r.lastReleaseDate ?? null),
    };
    if (r.drop === true) row.drop = true;
    if (seen.has(key(row))) throw new Error(`${where}: the ${row.origin} pattern is in the ledger twice`);
    seen.add(key(row));
    routes.push(row);
  }
  return { version: 1, routes: routes.sort(byKey) };
}

/**
 * Reads the ledger. A missing file gives an empty ledger.
 * @param {string} file
 * @returns {Ledger}
 */
export function readLedger(file) {
  let text;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch (e) {
    if (/** @type {{ code?: string }} */ (e).code === 'ENOENT') return { version: 1, routes: [] };
    throw e;
  }
  let v;
  try {
    v = JSON.parse(text);
  } catch {
    throw new Error(`${file} is not JSON`);
  }
  return parseLedger(v);
}

/**
 * The ledger as file text: one row per line block, sorted, with a trailing newline.
 * @param {Ledger} ledger
 */
export function formatLedger(ledger) {
  const rows = [...ledger.routes].sort(byKey).map((r) => {
    /** @type {Record<string, unknown>} */
    const o = {
      pattern: r.pattern,
      methods: r.methods,
      origin: r.origin,
      status: r.status,
      firstRelease: r.firstRelease,
      lastRelease: r.lastRelease,
      lastReleaseDate: r.lastReleaseDate,
    };
    if (r.drop) o.drop = true;
    return o;
  });
  return JSON.stringify({ version: 1, routes: rows }, null, 2) + '\n';
}

/**
 * @typedef {object} Diff
 * @property {LiveRoute[]} added in the snapshot, not live in the ledger
 * @property {LedgerRow[]} removed live in the ledger, not in the snapshot
 * @property {Array<{ pattern: string, origin: 'server' | 'client', from: string[], to: string[] }>} changed
 */

/**
 * Compares the live rows of the ledger with the current routes.
 * @param {Ledger} ledger
 * @param {ReadonlyArray<LiveRoute>} live
 * @param {{ origins?: ReadonlyArray<'server' | 'client'> }} [o] compare only these origins
 * @returns {Diff}
 */
export function diffLedger(ledger, live, o = {}) {
  const origins = o.origins ?? ['server', 'client'];
  const rows = new Map(ledger.routes.filter((r) => r.status === 'live' && origins.includes(r.origin)).map((r) => [key(r), r]));
  const now = new Map(live.filter((r) => origins.includes(r.origin)).map((r) => [key(r), r]));
  /** @type {Diff} */
  const d = { added: [], removed: [], changed: [] };
  for (const [k, r] of now) {
    const row = rows.get(k);
    if (!row) d.added.push(r);
    else if (!sameMethods(row.methods, r.methods)) d.changed.push({ pattern: r.pattern, origin: r.origin, from: row.methods, to: r.methods });
  }
  for (const [k, row] of rows) if (!now.has(k)) d.removed.push(row);
  d.added.sort(byKey);
  d.removed.sort(byKey);
  d.changed.sort(byKey);
  return d;
}

/** @param {Diff} d */
export function diffEmpty(d) {
  return d.added.length === 0 && d.removed.length === 0 && d.changed.length === 0;
}

/**
 * The diff as text lines: "+" for a new route, "-" for a removed one, "~" for changed methods.
 * @param {Diff} d
 * @returns {string[]}
 */
export function formatDiff(d) {
  return [
    ...d.added.map((r) => `+ ${r.origin} ${r.methods.join(',')} ${r.pattern}`),
    ...d.removed.map((r) => `- ${r.origin} ${r.methods.join(',')} ${r.pattern}`),
    ...d.changed.map((c) => `~ ${c.origin} ${c.pattern}: ${c.from.join(',')} -> ${c.to.join(',')}`),
  ];
}

/**
 * Updates the ledger for the current routes and release:
 * - a new route is added as live, with the current release as first and last release;
 * - a live route gets the current release as its last release (and the methods it has now);
 * - a retired route that is back becomes live again;
 * - a live route that is gone becomes retired. Its last release is the current release: the
 *   newest release that shipped it. Its expiry counts from that release's date.
 * drop flags stay.
 * @param {Ledger} ledger
 * @param {ReadonlyArray<LiveRoute>} live
 * @param {Release} release
 * @returns {{ ledger: Ledger, diff: Diff }}
 */
export function updateLedger(ledger, live, release) {
  const diff = diffLedger(ledger, live);
  /** @type {Map<string, LedgerRow>} */
  const rows = new Map(ledger.routes.map((r) => [key(r), { ...r, methods: [...r.methods] }]));
  const now = new Set();
  for (const r of live) {
    const k = key(r);
    now.add(k);
    const row = rows.get(k);
    if (!row) {
      rows.set(k, {
        pattern: r.pattern,
        methods: [...r.methods],
        origin: r.origin,
        status: 'live',
        firstRelease: release.name,
        lastRelease: release.name,
        lastReleaseDate: release.date,
      });
      continue;
    }
    row.methods = [...r.methods];
    row.status = 'live';
    if (row.firstRelease === null) row.firstRelease = release.name;
    if (release.name !== null) {
      row.lastRelease = release.name;
      row.lastReleaseDate = release.date;
    }
  }
  for (const [k, row] of rows) {
    if (now.has(k) || row.status !== 'live') continue;
    row.status = 'retired';
    if (release.name !== null) {
      row.lastRelease = release.name;
      row.lastReleaseDate = release.date;
    }
  }
  return { ledger: { version: 1, routes: [...rows.values()].sort(byKey) }, diff };
}

/**
 * Adds months to a YYYY-MM-DD date. A day that the target month does not have becomes its last
 * day (2026-11-30 + 3 months = 2027-02-28).
 * @param {string} date
 * @param {number} months
 * @returns {string}
 */
export function addMonths(date, months) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(date);
  if (!m) throw new Error(`${JSON.stringify(date)} is not a YYYY-MM-DD date`);
  const y = Number(m[1]);
  const mo = Number(m[2]) - 1 + months;
  const d = Number(m[3]);
  const last = new Date(Date.UTC(y, mo + 1, 0)).getUTCDate();
  return new Date(Date.UTC(y, mo, Math.min(d, last))).toISOString().slice(0, 10);
}

/**
 * The UTC date of a time, YYYY-MM-DD.
 * @param {number} [ms]
 */
export function utcDate(ms = Date.now()) {
  return new Date(ms).toISOString().slice(0, 10);
}

/**
 * The emit file for the build: retired paths with their expiry date (last-release date + 3
 * months) and the live client routes. It leaves out drop rows, rows past expiry on today, and
 * retired rows with no release date (they never shipped).
 * @param {Ledger} ledger
 * @param {{ today: string, clientRoutes: boolean }} o clientRoutes: the config declares client
 *   routes; without them the emit file has no clientRoutes key (fallback-hook mode then forwards no
 *   non-bait GET or HEAD)
 * @returns {import('../../index.js').SeepRoutesFile}
 */
export function emitRoutes(ledger, o) {
  /** @type {Map<string, string>} */
  const retired = new Map();
  for (const r of ledger.routes) {
    if (r.status !== 'retired' || r.drop || !r.lastReleaseDate) continue;
    const expires = addMonths(r.lastReleaseDate, EXPIRY_MONTHS);
    if (expires <= o.today) continue;
    const prev = retired.get(r.pattern);
    if (!prev || expires > prev) retired.set(r.pattern, expires);
  }
  /** @type {import('../../index.js').SeepRoutesFile} */
  const out = {
    version: 1,
    retiredPaths: [...retired.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1)).map(([path, expires]) => ({ path, expires })),
  };
  if (o.clientRoutes) {
    out.clientRoutes = ledger.routes.filter((r) => r.origin === 'client' && r.status === 'live').map((r) => r.pattern).sort();
  }
  return out;
}
