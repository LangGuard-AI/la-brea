// labrea-seep/routes: live route snapshots, the route-history ledger (seep-routes.json) and the
// emit file the package reads at run time (seep-routes.emit.json). The seep-routes CLI uses the
// same code:
//   npx seep-routes check [--json]    exit 1 and print the diff when the live routes differ
//   npx seep-routes update            write seep-routes.json (new routes live, gone routes retired)
//   npx seep-routes emit [--out FILE] [--today YYYY-MM-DD]   write seep-routes.emit.json
//   npx seep-routes list [--json]     print the live routes of the config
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

/** The seep-routes CLI. Returns the exit code. */
export declare function main(argv: string[], io?: { cwd?: string; out?: (s: string) => void; err?: (s: string) => void }): Promise<number>;
