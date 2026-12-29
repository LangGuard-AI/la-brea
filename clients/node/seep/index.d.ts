// Types of labrea-seep (hand-written; the package is plain JavaScript with no build step).
// The framework adapters are in the subpaths: labrea-seep/express, /connect, /koa, /hono.

/// <reference types="node" />

import type { Readable } from 'node:stream';

/** A logger. The console is the default; false or null gives no output. */
export interface SeepLogger {
  info(msg: string): void;
  warn(msg: string): void;
  error(msg: string): void;
}

/** The proxy presets of SEEP_PROXY. */
export type SeepProxy = 'aws-alb' | 'cloudfront+alb' | 'gcp-alb' | 'cloudflare';

/** The reply to a credential sink hit. The default is 401 {"message":"Unauthorized"}. */
export interface SeepSinkReply {
  /** 200 to 599. Default 401. */
  status?: number;
  /** An object or array is sent as JSON, a string as text/plain, bytes as application/octet-stream. */
  body?: unknown;
  /** Overrides the content type that follows from body. */
  contentType?: string;
}

/** The routes file (seep-routes emit): retired paths with their expiry, and client routes. */
export interface SeepRoutesFile {
  version: 1;
  /** expires: a bare date (00:00 UTC that day) or an ISO time; the entry applies before it. */
  retiredPaths?: Array<{ path: string; expires: string }>;
  /** Client (SPA) routes; fallback-hook mode passes a GET or HEAD to them on at once. */
  clientRoutes?: string[];
}

/**
 * The config object. Every key is optional. A SEEP_* variable sets the same key; the object wins.
 * TLS settings (ca, servername, rejectUnauthorized, checkServerIdentity, agent, ...) are refused:
 * they come only from the site file.
 */
export interface SeepConfig {
  /** SEEP_SITE: the site file as one base64 line; two (comma-separated, or an array) during a rotation. */
  site?: string | string[];
  /** SEEP_MODE. Default on. */
  mode?: 'on' | 'dry-run' | 'off';
  /** SEEP_PROXY. Default: the socket peer only. */
  proxy?: SeepProxy;
  /** SEEP_TRUSTED_PROXIES: addresses or CIDRs, walked right to left in X-Forwarded-For. */
  trustedProxies?: string | string[];
  /**
   * The app's session check, synchronous. It gets the framework request (or context). It replaces the
   * adapter's check. A throw or a returned promise counts as a real user; a rejection is caught.
   */
  isRealUser?: (req: any) => unknown;
  /** SEEP_EXCLUDE_IPS: addresses or CIDRs that always get the native 404 at once. */
  excludeIps?: string | string[];
  /** SEEP_EXCLUDE_PATHS: path patterns (exact, :param segments, a trailing /*). */
  excludePaths?: string | string[];
  /** SEEP_ROUTES: a routes file path, the parsed object, or false. Default seep-routes.emit.json in the working directory, when present. */
  routes?: string | SeepRoutesFile | false;
  sinkReply?: SeepSinkReply;
  /** An ETag on JSON bait. auto: only where the framework's JSON send adds one (Express). */
  baitEtag?: 'auto' | boolean | 'on' | 'off';
  /** SEEP_MAX_SUSPECTS: suspect requests in flight per process, 1 to 4096. Default 128. */
  maxSuspects?: number;
  /** Startup route check against the ledger. Default off. */
  routeCheck?: 'off' | 'log';
  /**
   * Called after a tagged request, with the tag and the framework request (or context). Synchronous:
   * a returned promise is not awaited, and its rejection is caught.
   */
  onResult?: (tag: SeepTag, req: any) => void;
  logger?: SeepLogger | false | null;
}

/** The tag of a request the package handled: a bait hit, a sink hit, or a miss after a hold or forward. */
export type SeepTag = 'bait' | 'sink' | 'miss';

/** The request body, as the adapter has it. */
export type SeepBody =
  | { kind: 'none' }
  /** The bytes as received (the keepRaw verify hook, Koa ctx.request.rawBody). Sent with bs=raw. */
  | { kind: 'raw'; bytes: Uint8Array | ArrayBuffer | string }
  /** The parsed body (req.body). JSON and urlencoded bodies are rebuilt, bs=rebuilt; others are not sent. */
  | { kind: 'parsed'; value: unknown }
  /** An unread request stream. The package reads up to 64 KiB, with the body timeouts. */
  | { kind: 'stream'; stream: Readable }
  /** A reader, for example () => c.req.arrayBuffer() on Hono. */
  | { kind: 'read'; read: () => Promise<ArrayBuffer | Uint8Array | string | null | undefined> };

/** A Node.js headers object (lowercase names) or a Web Headers object. */
export type SeepHeaders = Record<string, string | string[] | undefined> | { get(name: string): string | null | undefined };

/** What an adapter gives handle() for one route miss. */
export interface SeepInput {
  /** The request method as received. */
  method: string;
  /** The raw request target as received (req.originalUrl, ctx.originalUrl, the URL after the authority). Never normalized. */
  target: string;
  headers: SeepHeaders;
  /** The socket peer address as the runtime gives it (IPv4-mapped forms are accepted). */
  peer: string | undefined;
  /** The body, for a method that can carry one (POST, PUT, PATCH). */
  body?: SeepBody;
  /** The adapter's own session check, for example () => req.isAuthenticated?.(). Not used when isRealUser is set. */
  realUser?: boolean | (() => boolean);
  /** The framework request (or context). isRealUser and onResult get it. */
  native?: unknown;
  /** True in fallback-hook mode. */
  fallback?: boolean;
  /** True when the framework's JSON send adds an ETag (Express: app.get('etag') is truthy). */
  jsonEtag?: boolean;
  /** Aborts when the client goes away; a hold then ends with no write. */
  signal?: AbortSignal;
}

/** A hit to write. Set each header one by one, so headers that earlier middleware set stay. */
export interface SeepReply {
  status: number;
  headers: Record<string, string>;
  /** Empty for HEAD and 304. */
  body: Buffer;
}

/**
 * How handle() writes through the framework. handle() calls tag() first (for a tagged request),
 * then exactly one of send() and native(), unless sent() returns true. If send() throws, native()
 * runs. An exception from native() is logged once and not rethrown.
 */
export interface SeepWriter {
  /** Records the tag where app code can read it (res.locals.seep, ctx.state.seep, c.set('seep', ...)). */
  tag?(tag: SeepTag): void;
  /** Writes a hit. Its return value is SeepResult.result. */
  send(reply: SeepReply): unknown;
  /** Hands over to the native 404: next(), leave ctx as it is, or call the app's handler. Its return value is SeepResult.result. */
  native(): unknown;
  /** True when nothing can be written any more (headersSent, writableEnded, destroyed). */
  sent?(): boolean;
}

export interface SeepResult {
  /** null: the package passed the request on (off, excluded, real user, cap, dry-run, abort). */
  tag: SeepTag | null;
  /** The return value of send() or native(), if one ran. */
  result: unknown;
}

/** The scope decision for one request. It forwards nothing and holds nothing. */
export interface SeepDecision {
  action: 'pass' | 'hold' | 'forward';
  reason: string;
  kind?: 'bait' | 'suspect';
  method?: string;
  /** The attested client address. */
  ip?: string;
  ua?: string;
  clientKey?: string;
  prefix?: string;
  /** The canonical path, or null when the target is refused. */
  path?: string | null;
  canon?: { ok: true; path: string; target: string };
  bait?: SeepBaitEntry | null;
  /** The real-user signal that passed the request on. */
  signal?: string;
}

export interface SeepBaitEntry {
  path: string;
  methods: Array<'GET' | 'HEAD'>;
  lastModified: string;
  contentType: 'application/octet-stream' | 'application/json';
}

/** The last valid reply of GET /.seep/health. */
export interface SeepHealth {
  protocol: 'v1';
  state: 'on' | 'hold-only' | 'off';
  floorMs: number;
  jitter: number;
  time: number;
  manifest: SeepBaitEntry[];
  userFields: string[];
  passFields: string[];
}

export interface SeepStats {
  passed: number;
  forwards: number;
  bait: number;
  sink: number;
  miss: number;
  holds: number;
  caps: number;
  timeouts: number;
  failures: number;
  aborts: number;
  errors: number;
  dryRun: number;
  healthOk: number;
  healthFail: number;
  suspectsActive: number;
  breakerOpen: boolean;
  pinned: boolean;
  guard: boolean;
  state: 'on' | 'hold-only' | 'off' | 'pending';
  reasons: Record<string, number>;
}

/** The scope report since the last one. Dry-run logs it every 10 minutes. */
export interface SeepReport {
  since: number;
  mode: 'on' | 'dry-run' | 'off';
  bait: Record<string, number>;
  suspects: Record<string, number>;
  forwards: number;
  bodyBytes: number;
  credentialPosts: Record<string, number>;
  topIps: Array<[string, number]>;
  topPrefixes: Array<[string, number]>;
  realUserThenSuspect: Record<string, number>;
  retired: Record<string, number>;
  droppedBait: string[];
  holds: Record<string, number>;
  caps: number;
}

/** One package instance. Make it with createSeep() or defaultSeep(). */
export declare class Seep {
  private constructor();
  /** True when SEEP_SITE is valid and the mode is not off. */
  readonly enabled: boolean;
  readonly mode: 'on' | 'dry-run' | 'off';
  /** Why the instance is off: an invalid setting, no SEEP_SITE, or mode off. */
  readonly offReason: 'invalid' | 'no-site' | 'mode-off' | null;
  /** Handles one route miss. It never rejects and never throws into the app. */
  handle(input: SeepInput, writer: SeepWriter): Promise<SeepResult>;
  /** The scope decision only (route checks, tests). */
  decide(input: SeepInput): SeepDecision;
  /** Resolves when the first health check is done, whatever its result. */
  ready(): Promise<void>;
  /** Stops the timers, gives held requests the native 404 at once and closes the sockets to La Brea. */
  close(): Promise<void>;
  stats(): SeepStats;
  healthState(): SeepHealth | null;
  reportNow(): SeepReport;
}

/**
 * Makes an instance. Without SEEP_SITE it is off: no health, no holds, no forwards, and handle()
 * hands every request to the native 404 at once. It never throws: an invalid site file or setting
 * gives one log line and an instance that stays off.
 */
export declare function createSeep(config?: SeepConfig): Seep;

/** The default instance: one per process, made at the first call from the SEEP_* variables. */
export declare function defaultSeep(): Seep;

/** For adapters: a Seep as it is, the default instance for no config (or {}), else createSeep(config). */
export declare function resolveSeep(arg?: Seep | SeepConfig | null): Seep;

/** A lowercase-name getter over a Node.js headers object or a Web Headers object. */
export declare function headerGetter(h: SeepHeaders | undefined): (name: string) => string | undefined;

/** A body-parser verify hook that keeps the raw body bytes: express.json({ verify: keepRaw }). */
export declare function keepRaw(req: object, res: unknown, buf: Uint8Array): void;

/** The raw body bytes that keepRaw kept (at most 64 KiB), if any. */
export declare function rawBodyOf(req: object): Uint8Array | undefined;

export declare const VERSION: string;
