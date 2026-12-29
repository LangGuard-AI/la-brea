// labrea-seep/routes: live route snapshots, the route-history ledger (seep-routes.json) and the
// emit file the package reads at run time (seep-routes.emit.json). The seep-routes CLI uses the
// same code:
//   npx seep-routes check [--json]    exit 1 and print the diff when the live routes differ
//   npx seep-routes update            write seep-routes.json (new routes live, gone routes retired)
//   npx seep-routes emit [--out FILE] [--today YYYY-MM-DD]   write seep-routes.emit.json
//   npx seep-routes list [--json]     print the live routes of the config
//   seep-routes backfill [--days N] [--log FILE]... [--log-format auto|combined|json]
//       [--user-field NAME] [--out FILE] [--today YYYY-MM-DD]
//                                     once, by a person: write the review file
//                                     (seep-routes.backfill.json); it changes nothing else
//   seep-routes backfill --apply [FILE]   add the accepted rows to seep-routes.json as retired
// Options: --config FILE (default seep-routes.config.js, then seep-routes.config.mjs, in the
// working directory). Exit codes: 0 done, 1 check found a difference, 2 usage or config error.

import type { SeepRoutesFile } from './index.js';

export type { SeepRoutesFile };

/**
 * A path pattern of the route ledger and the emit file: an exact path, ":param" segments, or a
 * trailing "/*". A catch-all ("/*", "*") is not a route and is dropped.
 */
export type RoutePattern = string;

/** "GET /x", "GET,POST /x", "/x" (any method), or an object with a path and methods. */
export type DeclaredRoute = string | { path: string; methods?: string[]; method?: string };

/** A client router route: a path string, or an object with path and children. */
export type ClientRoute = string | { path?: string; index?: boolean; children?: ClientRoute[]; [key: string]: unknown };

type OrFactory<T> = T | (() => T | Promise<T>);

/**
 * The config module: seep-routes.config.js (or .mjs) in the app root. It exports this object as
 * its default export, or as named exports. It must give app, routes or clientRoutes.
 *
 *   // seep-routes.config.js
 *   import { app } from './src/app.js';      // an app that does not listen on import
 *   export default {
 *     app,                                   // Express 4/5 app or router, Koa app or @koa/router, Hono app
 *     routes: ['GET /legacy/:id'],           // more server routes (Connect: the only source)
 *     clientRoutes: [{ path: '/app/:id' }],  // SPA routes for fallback-hook mode
 *     release: { source: 'git', tagPattern: 'v*' },
 *   };
 */
export interface SeepRoutesConfig {
  /**
   * The app, or a function that returns it. Express 4 and 5 (app or Router, nested and mounted
   * routers), Koa (an app that uses @koa/router or koa-router routes(), or the router itself) and
   * Hono (app.routes). Connect has no route table: use routes.
   */
  app?: OrFactory<unknown>;
  /** Default: detected from the app. */
  framework?: 'express' | 'connect' | 'koa' | 'hono';
  /** Declared server routes, added to the routes of the app. */
  routes?: DeclaredRoute[];
  /**
   * The client router routes (react-router route objects, vue-router getRoutes(), the Angular Router
   * config), or a function that returns them. When given, emit writes clientRoutes.
   */
  clientRoutes?: OrFactory<ClientRoute[]>;
  /** The ledger file, relative to the config file. Default: seep-routes.json. */
  ledger?: string;
  /** The emit file, relative to the config file. Default: seep-routes.emit.json. */
  emit?: string;
  /**
   * The release source. 'git' (default): the newest tag that matches tagPattern (default "v*") and
   * is reachable from HEAD; its date is the annotated tag date, else the tagged commit's date.
   * 'version': the package.json version, dated the day update runs.
   */
  release?: 'git' | 'version' | { source?: 'git' | 'version'; tagPattern?: string };
}

/** One row of seep-routes.json. */
export interface LedgerRow {
  pattern: RoutePattern;
  /** Uppercase methods, sorted; ["*"] is any method. */
  methods: string[];
  origin: 'server' | 'client';
  status: 'live' | 'retired';
  firstRelease: string | null;
  /** The last release that shipped the route. */
  lastRelease: string | null;
  /** YYYY-MM-DD (UTC) of lastRelease. A retired row expires 3 months after it. */
  lastReleaseDate: string | null;
  /** true: emit leaves the row out at once (for example, a path that had a vulnerability). */
  drop?: boolean;
}

export interface Ledger {
  version: 1;
  routes: LedgerRow[];
}

export interface LiveRoute {
  pattern: RoutePattern;
  methods: string[];
  origin: 'server' | 'client';
}

export interface Snapshot {
  routes: Array<{ pattern: RoutePattern; methods: string[] }>;
  /** Routes the helper could not read (regular expressions, mounted apps). */
  notes: string[];
}

export interface Release {
  name: string | null;
  date: string | null;
}

export interface ReleaseSource {
  source: 'git' | 'version';
  tagPattern: string;
}

export interface Diff {
  added: LiveRoute[];
  removed: LedgerRow[];
  changed: Array<{ pattern: RoutePattern; origin: 'server' | 'client'; from: string[]; to: string[] }>;
}

export interface RoutesConfig {
  file: string;
  dir: string;
  app: unknown;
  framework: SeepRoutesConfig['framework'];
  routes: unknown[] | undefined;
  clientRoutes: unknown;
  ledger: string;
  emit: string;
  release: ReleaseSource;
}

export declare const LEDGER_FILE: 'seep-routes.json';
export declare const EMIT_FILE: 'seep-routes.emit.json';
export declare const EXPIRY_MONTHS: 3;
export declare const CONFIG_FILES: readonly string[];
export declare const DEFAULT_RELEASE: Readonly<ReleaseSource>;

export declare function normalizePattern(text: unknown, syntax?: 'auto' | 'express4' | 'p2r8' | 'hono'): { patterns: string[]; catchAll: boolean; note?: string };
export declare function normalizeMethods(methods: Iterable<string>): string[];
export declare function joinPath(base: string, path: string): string;
export declare function snapshotExpress(app: unknown): Snapshot;
export declare function snapshotConnect(list: ReadonlyArray<DeclaredRoute>): Snapshot;
export declare function snapshotKoa(source: unknown): Snapshot;
export declare function snapshotHono(app: unknown): Snapshot;
export declare function snapshotApp(app: unknown, framework?: 'express' | 'connect' | 'koa' | 'hono'): Snapshot;
export declare function declaredRoutes(list: ReadonlyArray<DeclaredRoute>, o?: { defaultMethods?: string[] }): Snapshot;
export declare function detectFramework(app: unknown): 'express' | 'koa' | 'hono' | null;
export declare function flattenClientRoutes(routes: unknown): Snapshot;

export declare function parseLedger(v: unknown): Ledger;
/** A missing file gives an empty ledger. */
export declare function readLedger(file: string): Ledger;
export declare function formatLedger(ledger: Ledger): string;
export declare function diffLedger(ledger: Ledger, live: ReadonlyArray<LiveRoute>, o?: { origins?: ReadonlyArray<'server' | 'client'> }): Diff;
export declare function diffEmpty(d: Diff): boolean;
export declare function formatDiff(d: Diff): string[];
export declare function updateLedger(ledger: Ledger, live: ReadonlyArray<LiveRoute>, release: Release): { ledger: Ledger; diff: Diff };
/** The emit file content: retired rows with expires = lastReleaseDate + 3 months, leaving out drop and expired rows. */
export declare function emitRoutes(ledger: Ledger, o: { today: string; clientRoutes: boolean }): SeepRoutesFile;
export declare function addMonths(date: string, months: number): string;
export declare function utcDate(ms?: number): string;

export declare function currentRelease(src: ReleaseSource, o: { cwd: string; today: string }): Release;
export declare function parseReleaseSource(v: unknown): ReleaseSource;
export declare function loadConfig(cwd: string, file?: string): Promise<RoutesConfig>;
export declare function currentRoutes(cfg: RoutesConfig): Promise<{ live: LiveRoute[]; notes: string[]; hasClientRoutes: boolean }>;

/** One row of the backfill review file. */
export interface BackfillCandidate {
  pattern: RoutePattern;
  /** Uppercase methods, sorted; ["*"] is any method. */
  methods: string[];
  origin: 'server' | 'client';
  /** scan: a release tag declared it; log: only the access logs had it; scan+log: both. */
  source: 'scan' | 'log' | 'scan+log';
  /** The oldest release tag in the window that declared it; "log" for a log-only row. */
  firstRelease: string | null;
  /** The newest release tag in the window that declared it; "log" for a log-only row. */
  lastRelease: string | null;
  /** YYYY-MM-DD of lastRelease; the last-seen date for a log-only row. --apply copies it to the ledger. */
  lastReleaseDate: string | null;
  /** Log lines (2xx, signed in, in the window) that matched it. */
  hits: number;
  /** YYYY-MM-DD of the newest such line; null: none. */
  lastSeen: string | null;
  /** The source files that declared it (relative to the config folder). */
  files: string[];
  /**
   * The mount calls of those files ("src/app.js: use(\"/api\")"); when they have none, the mount calls
   * of the other files at the same tags (server rows). Their prefixes are not in pattern. First, a
   * note when the pattern has no literal segment.
   */
  notes: string[];
  /** false when written. The reviewer sets true on the rows that --apply adds. */
  accept: boolean;
  /** Not written. true lets --apply add an accepted row whose pattern has no literal segment ("/:id"). */
  broad?: boolean;
}

/** The backfill review file (seep-routes.backfill.json). */
export interface BackfillReview {
  version: 1;
  /** YYYY-MM-DD: the run date (--today). */
  generated: string;
  /** The window in days. */
  days: number;
  /** Sorted by pattern. */
  candidates: BackfillCandidate[];
}

/** A line of an access log. */
export interface LogRecord {
  method: string;
  /** The path as logged; it can have a query. */
  target: string;
  status: number;
  /** YYYY-MM-DD (UTC). */
  date: string;
  /** null: no user. */
  user: string | null;
}

export interface ReleaseTag {
  name: string;
  /** YYYY-MM-DD (UTC): the annotated tag date, else the tagged commit's date. */
  date: string | null;
}

export interface BackfillOptions {
  /** The app root: the folder of the config file. The scan reads the files under it. */
  dir: string;
  release: ReleaseSource;
  live: ReadonlyArray<LiveRoute>;
  ledger: Ledger;
  /** YYYY-MM-DD. The window is [today - days, today]. */
  today: string;
  /** Default 180. */
  days?: number;
  logs?: ReadonlyArray<string | { file: string; name?: string }>;
  /** Default auto: found for each file from its first line ("{": json, else combined). */
  logFormat?: 'auto' | 'combined' | 'json';
  /** JSON logs: the user field (a key or a dotted path). Default: the first non-empty of JSON_USER_FIELDS. */
  userField?: string;
  note?: (s: string) => void;
}

export interface BackfillLogStats {
  name: string;
  format: 'combined' | 'json' | null;
  lines: number;
  /** Lines in the format. */
  read: number;
  /** Lines in the format but for a time that does not read. */
  badTime: number;
  withUser: number;
  kept: number;
  covered: number;
}

export declare const BACKFILL_FILE: 'seep-routes.backfill.json';
export declare const BACKFILL_DAYS: 180;
export declare const MAX_SOURCE_BYTES: number;
export declare const MAX_LOG_LINE: number;
export declare const JSON_USER_FIELDS: readonly string[];
/** The log step makes at most this many log rows. */
export declare const MAX_LOG_ROWS: number;

export declare function addDays(date: string, days: number): string;
/** The source with its comments replaced by spaces. */
export declare function blankComments(source: string): string;
/** The routes and mount calls that one source file declares (static scan, no code runs); prefixes: the mount paths. */
export declare function scanSource(source: string): { routes: LiveRoute[]; mounts: string[]; prefixes: string[] };
export declare function releaseTags(dir: string, src: ReleaseSource): ReleaseTag[];
export declare function parseCombinedLine(line: string): LogRecord | null;
export declare function parseJsonLine(line: string, userField?: string): LogRecord | null;
/** The canonical path of a logged target, or null when the package refuses it. */
export declare function logPath(target: unknown): string | null;
/**
 * Id-like segments (digits, UUID, hex of 16 or more characters, a generated id of 20 or more
 * characters with letters and digits; with or without a file extension) as ":id". The first segment
 * stays as it is.
 */
export declare function idPattern(path: string): string;
/** True when a pattern has no literal segment ("/:id"): --apply needs "broad": true for it. */
export declare function broadPattern(pattern: string): boolean;
/** Builds the review file; reads git and the logs, writes nothing. */
export declare function backfill(o: BackfillOptions): Promise<{
  review: BackfillReview;
  from: string;
  tags: ReleaseTag[];
  /** Scan rows left out: live or in the ledger. */
  scanCovered: number;
  /** Scan rows left out: a live or ledger route has them under a mount prefix. */
  scanMounted: number;
  logs: BackfillLogStats[];
  /** Log lines that gave no row: the log rows reached MAX_LOG_ROWS. */
  logCapped: number;
}>;
export declare function parseReview(v: unknown): BackfillReview;
/** Adds the accepted rows as retired rows; skips patterns that the ledger already has. */
export declare function applyReview(ledger: Ledger, review: unknown): { ledger: Ledger; added: LedgerRow[]; skipped: string[] };

/** The seep-routes CLI. Returns the exit code. */
export declare function main(argv: string[], io?: { cwd?: string; out?: (s: string) => void; err?: (s: string) => void }): Promise<number>;
