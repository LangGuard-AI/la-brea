// createSeep(): the decision, the forward to La Brea, the local hold, the caps, the breaker and the
// dry-run report (design sections 4, 9, 10 and 11). Framework adapters only map their request and
// response to handle(); see SeepInput and SeepWriter below and in index.d.ts.

import https from 'node:https';
import { setTimeout, clearTimeout, setInterval, clearInterval } from 'node:timers';
import { performance } from 'node:perf_hooks';
import { resolveConfig, defaultInstance, USER_AGENT, VERSION } from './config.js';
import { header as authHeader, newRid, rawField } from './sign.js';
import { createAgent, PIN_ERROR } from './tls.js';
import { HEALTH_PATH, DEFAULT_FLOOR_MS, DEFAULT_JITTER, parseHealth, nextHealthDelay } from './health.js';
import { createDerive, inNets, clientKey, prefixKey, isCrawler, Guard } from './clientip.js';
import { canonicalTarget, matchOnlyPath, matchAny, matchRetired, realUserSignal } from './scope.js';
import { prepareBody, bodyKind, credentialShaped, BODY_METHODS } from './body.js';
import { hitClass, baitReply, sinkReplyOf } from './bait.js';

/**
 * @typedef {import('./body.js').BodyInput} BodyInput
 * @typedef {import('./bait.js').Reply} Reply
 * @typedef {'bait' | 'sink' | 'miss'} Tag
 */

/**
 * What an adapter gives handle() for one route miss.
 * @typedef {object} SeepInput
 * @property {string} method the request method as received
 * @property {string} target the raw request target as received: req.originalUrl (Express, Connect),
 *   ctx.originalUrl (Koa), the unparsed URL after the authority (Hono). Never a normalized URL.
 * @property {Record<string, string | string[] | undefined> | { get(name: string): string | null | undefined }} headers
 *   the request headers: a Node.js headers object (lowercase names) or a Web Headers object
 * @property {string | undefined} peer the socket peer address as the runtime gives it
 * @property {BodyInput} [body] the request body, when the method can carry one
 * @property {boolean | (() => boolean)} [realUser] the adapter's own session check (for example
 *   req.isAuthenticated?.()). Not used when the config sets isRealUser.
 * @property {unknown} [native] the framework request (or context); isRealUser and onResult get it
 * @property {boolean} [fallback] true in fallback-hook mode
 * @property {boolean} [jsonEtag] the framework's JSON send adds an ETag (Express); baitEtag auto
 *   follows it
 * @property {AbortSignal} [signal] aborts when the client goes away
 */

/**
 * How handle() writes the reply through the framework. handle() calls exactly one of send() and
 * native(), unless sent() says the response is already committed, ended or destroyed.
 * @typedef {object} SeepWriter
 * @property {(tag: Tag) => void} [tag] records the tag where app code can read it (res.locals.seep,
 *   res.seep, ctx.state.seep, c.set("seep", ...)); called before send() or native()
 * @property {(reply: Reply) => unknown} send writes a hit: the status, the headers (set them one by
 *   one, so headers that earlier middleware set stay) and the body (empty for HEAD and 304)
 * @property {() => unknown} native hands over to the native 404: next(), leave ctx, call the
 *   wrapped handler
 * @property {() => boolean} [sent] true when nothing can be written any more (headersSent,
 *   writableEnded, destroyed)
 */

/**
 * @typedef {object} SeepResult
 * @property {Tag | null} tag null when the package passed the request on at once
 * @property {unknown} result the return value of send() or native(), if one ran
 */

/** Request headers copied from the client to La Brea, with the casing sent. */
const COPY_HEADERS = /** @type {const} */ ([['user-agent', 'User-Agent'], ['accept', 'Accept'], ['accept-language', 'Accept-Language'], ['content-type', 'Content-Type']]);
/** Every header a request to La Brea can carry. */
const ALLOWED = new Set(['user-agent', 'accept', 'accept-language', 'content-type', 'host', 'accept-encoding', 'seep-auth', 'content-length']);
const TOKEN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,20}$/;
const SOCKET_NOOP = Symbol('labrea-seep.noop');
const OTEL_API = Symbol.for('opentelemetry.js.api.1');
const OTEL_SUPPRESS = Symbol.for('OpenTelemetry SDK Context Key SUPPRESS_TRACING');
const noop = () => {};

/**
 * Catches the rejection of a promise that an app callback returned, so that it never becomes an
 * unhandled rejection (which ends the process by default). It returns v as it is.
 * @param {unknown} v
 */
function swallow(v) {
  try {
    const t = /** @type {any} */ (v);
    if (t !== null && (typeof t === 'object' || typeof t === 'function') && typeof t.then === 'function') t.then(undefined, noop);
  } catch {
    // a thenable whose then throws: nothing to catch
  }
  return v;
}

/** The default timings and limits. */
export const DEFAULTS = Object.freeze({
  connectMs: 2000,
  deadlineMs: 8000,
  bodyIdleMs: 2000,
  bodyTotalMs: 5000,
  maxResponse: 256 * 1024,
  healthEveryMs: 60_000,
  breakerFailures: 5,
  breakerOpenMs: 60_000,
  healthFailLogMs: 24 * 3600_000,
  reportEveryMs: 600_000,
  realUserWindowMs: 30 * 60_000,
  clientActive: 2,
  clientQueue: 16,
  maxForwards: 16,
});

/**
 * Runs fn with tracing suppressed when an OpenTelemetry API is registered, so the forward makes no
 * span. Header stripping still removes any trace header an agent adds.
 * @template T
 * @param {() => T} fn
 * @returns {T}
 */
function untraced(fn) {
  let cm;
  let ctx;
  try {
    cm = /** @type {any} */ (globalThis)[OTEL_API]?.context;
    if (cm && typeof cm.active === 'function' && typeof cm.with === 'function') ctx = cm.active().setValue(OTEL_SUPPRESS, true);
  } catch {
    ctx = undefined;
  }
  return ctx ? cm.with(ctx, fn) : fn();
}

/**
 * A header getter for a Node.js headers object or a Web Headers object (anything with get()).
 * @param {SeepInput['headers'] | undefined} h
 * @returns {(name: string) => string | undefined}
 */
export function headerGetter(h) {
  if (!h || typeof h !== 'object') return () => undefined;
  if (typeof (/** @type {any} */ (h).get) === 'function') {
    const w = /** @type {{ get(name: string): unknown }} */ (h);
    return (n) => {
      const v = w.get(n);
      return v === null || v === undefined ? undefined : String(v);
    };
  }
  /** @type {Map<string, string>} */
  const m = new Map();
  for (const [k, v] of Object.entries(h)) {
    if (v === undefined || v === null) continue;
    const key = k.toLowerCase();
    const val = Array.isArray(v) ? v.join(', ') : String(v);
    m.set(key, m.has(key) ? m.get(key) + ', ' + val : val);
  }
  return (n) => m.get(n);
}

/** A FIFO of slots with a queue limit. Waiters give up at a deadline, on abort or on close. */
class Slots {
  /** @param {number} max @param {number} queueMax @param {() => number} mono */
  constructor(max, queueMax, mono) {
    this.max = max;
    this.queueMax = queueMax;
    this.mono = mono;
    this.active = 0;
    /** @type {Array<{ grant: () => void, cancel: () => void }>} */
    this.queue = [];
  }

  get idle() {
    return this.active === 0 && this.queue.length === 0;
  }

  /**
   * @param {number} deadlineAt
   * @param {AbortSignal | undefined} signal
   * @returns {Promise<'ok' | 'full' | 'deadline' | 'abort'>}
   */
  acquire(deadlineAt, signal) {
    if (signal?.aborted) return Promise.resolve('abort');
    if (this.active < this.max && this.queue.length === 0) {
      this.active++;
      return Promise.resolve('ok');
    }
    if (this.queue.length >= this.queueMax) return Promise.resolve('full');
    return new Promise((resolve) => {
      let done = false;
      /** @param {'ok' | 'deadline' | 'abort'} r */
      const finish = (r) => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        signal?.removeEventListener('abort', onAbort);
        if (r !== 'ok') {
          const i = this.queue.indexOf(w);
          if (i >= 0) this.queue.splice(i, 1);
        }
        resolve(r);
      };
      const w = { grant: () => finish('ok'), cancel: () => finish('deadline') };
      const onAbort = () => finish('abort');
      const timer = setTimeout(w.cancel, Math.max(0, deadlineAt - this.mono()));
      timer.unref();
      signal?.addEventListener('abort', onAbort, { once: true });
      this.queue.push(w);
    });
  }

  release() {
    const next = this.queue.shift();
    if (next) next.grant();
    else this.active--;
  }

  cancelAll() {
    for (const w of [...this.queue]) w.cancel();
  }
}

/** @param {Map<string, number>} m @param {string} k @param {number} [n] @param {number} [cap] */
function bump(m, k, n = 1, cap = 500) {
  if (!m.has(k) && m.size >= cap) k = '(other)';
  m.set(k, (m.get(k) ?? 0) + n);
}

/** @param {Map<string, number>} m @param {number} n */
function top(m, n) {
  return [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, n);
}

/** @param {string} ua */
function uaFamily(ua) {
  if (!ua) return 'none';
  const l = ua.toLowerCase();
  for (const f of ['curl', 'wget', 'python', 'go-http-client', 'java', 'okhttp', 'node', 'axios', 'ruby', 'php', 'perl', 'powershell']) {
    if (l.includes(f)) return f;
  }
  if (/bot|crawl|spider|scan/.test(l)) return 'bot';
  if (l.startsWith('mozilla/')) return 'browser';
  return 'other';
}

/** @param {string} mode @param {number} now */
function newReport(mode, now) {
  return {
    since: new Date(now).toISOString(),
    mode,
    /** @type {Map<string, number>} */ bait: new Map(),
    /** @type {Map<string, number>} */ suspects: new Map(),
    forwards: 0,
    bodyBytes: 0,
    /** @type {Map<string, number>} */ credentialPosts: new Map(),
    /** @type {Map<string, number>} */ ips: new Map(),
    /** @type {Map<string, number>} */ prefixes: new Map(),
    /** @type {Map<string, number>} */ realUserThenSuspect: new Map(),
    /** @type {Map<string, number>} */ retired: new Map(),
    /** @type {Set<string>} */ droppedBait: new Set(),
    /** @type {Map<string, number>} */ holds: new Map(),
    caps: 0,
  };
}

/**
 * The internal options of createSeep: test seams and timing overrides. Not part of the public API.
 * @typedef {object} Internals
 * @property {Record<string, string | undefined>} [env] in place of process.env
 * @property {string} [cwd] in place of process.cwd()
 * @property {boolean} [docNets] take documentation addresses as global clients
 * @property {Partial<typeof DEFAULTS>} [timing]
 * @property {() => number} [random]
 * @property {() => number} [now] wall clock, ms
 */

/**
 * @typedef {object} Decision
 * @property {'pass' | 'hold' | 'forward'} action pass: the native 404 at once; hold: the local hold,
 *   then the native 404; forward: relay to La Brea
 * @property {string} reason
 * @property {'bait' | 'suspect'} [kind]
 * @property {string} [method]
 * @property {string} [ip] the attested client address
 * @property {string} [ua]
 * @property {string} [clientKey]
 * @property {string} [prefix]
 * @property {string | null} [path] the canonical path
 * @property {import('./scope.js').Canonical} [canon]
 * @property {import('./health.js').BaitEntry | null} [bait]
 * @property {string} [signal] the real-user signal that passed it
 */

/** @typedef {{ tag: Tag | null, reply: Reply | null }} Outcome */

/** One package instance: its configuration, health loop, caps and breaker. */
export class Seep {
  /**
   * @param {Record<string, unknown>} [config]
   * @param {Internals} [internals]
   */
  constructor(config = {}, internals = {}) {
    this.t = { ...DEFAULTS, ...(internals.timing ?? {}) };
    this.random = internals.random ?? Math.random;
    this.now = internals.now ?? Date.now;
    this.mono = () => performance.now();
    /** @type {Set<string>} */
    this.once = new Set();
    /** @type {Map<string, string>} */
    this.states = new Map();
    /** @type {Set<ReturnType<typeof setTimeout>>} */
    this.timers = new Set();
    /** @type {Set<() => void>} */
    this.sleepers = new Set();
    /** @type {WeakSet<object>} */
    this.secured = new WeakSet();
    this.closed = false;
    this.pinned = false;
    /** @type {import('./health.js').Health | null} */
    this.lastHealth = null;
    /** @type {Map<string, import('./health.js').BaitEntry>} */
    this.bait = new Map();
    this.breaker = { fails: 0, open: false };
    /** @type {ReturnType<typeof setTimeout> | null} */
    this.probeTimer = null;
    this.healthFailSince = 0;
    /** @type {Promise<boolean> | null} */
    this.healthRun = null;
    this.guard = new Guard();
    this.suspects = 0;
    /** @type {Map<string, Slots>} */
    this.clients = new Map();
    this.forwardSlots = new Slots(this.t.maxForwards, Infinity, this.mono);
    /** @type {Map<string, number>} */
    this.realUsers = new Map();
    this.counters = {
      passed: 0, forwards: 0, bait: 0, sink: 0, miss: 0, holds: 0, caps: 0, timeouts: 0, failures: 0, aborts: 0, errors: 0,
      dryRun: 0, healthOk: 0, healthFail: 0,
    };
    /** @type {Map<string, number>} */
    this.reasons = new Map();
    /** @type {ReturnType<typeof setInterval> | null} */
    this.reportTimer = null;
    /** @type {import('./config.js').Sites | null} */
    this.sites = null;
    /** @type {https.Agent | null} */
    this.agent = null;
    this.hostHeader = '';
    /** @type {ReturnType<typeof createDerive>} */
    this.derive = () => ({ addr: null, why: 'off' });

    const r = resolveConfig(config, { env: internals.env, cwd: internals.cwd });
    this.log = r.logger;
    for (const n of r.notes) this.logOnce(n, 'warn', n);
    this.enabled = false;
    /** @type {'on' | 'dry-run' | 'off'} */
    this.mode = 'off';
    /** @type {import('./config.js').Resolved | null} */
    this.cfg = null;
    /** @type {string | null} */
    this.offReason = null;
    this.report = newReport('off', this.now());
    /** @type {Promise<void>} */
    this.firstHealth = Promise.resolve();
    if (!r.ok) {
      this.log.error(r.error);
      this.offReason = 'invalid';
      return;
    }
    const cfg = r.cfg;
    this.cfg = cfg;
    this.mode = cfg.mode;
    if (!cfg.sites) {
      this.offReason = 'no-site';
      this.log.info('seep: SEEP_SITE is not set; the package is off and the app answers misses as before.');
      return;
    }
    if (cfg.mode === 'off') {
      this.offReason = 'mode-off';
      this.log.info('seep: SEEP_MODE is off; the package is off.');
      return;
    }
    this.enabled = true;
    this.sites = cfg.sites;
    this.hostHeader = cfg.sites.host.includes(':') ? `[${cfg.sites.host}]:${cfg.sites.port}` : `${cfg.sites.host}:${cfg.sites.port}`;
    this.agent = createAgent({ cas: cfg.sites.cas, pins: cfg.sites.pins, maxSockets: this.t.maxForwards + 1 });
    this.derive = createDerive({
      proxy: cfg.proxy,
      trusted: cfg.trusted,
      docNets: internals.docNets === true,
      warnOnce: (key, msg) => this.logOnce('ip:' + key, 'warn', msg),
    });
    this.report = newReport(cfg.mode, this.now());
    this.log.info(`seep: ${cfg.mode} for site ${cfg.sites.site}@${cfg.sites.gen}, endpoint ${this.hostHeader}, package ${VERSION}.`);
    // The first health check starts after the caller's synchronous code; its socket keeps the
    // process alive only while it runs (an idle keep-alive socket is unref'd).
    this.firstHealth = new Promise((resolve) => {
      queueMicrotask(() => {
        this.runHealth().then(() => resolve(), () => resolve());
      });
    });
    this.firstHealth.then(() => this.scheduleHealth(), noop);
    if (cfg.mode === 'dry-run') {
      const iv = setInterval(() => this.logReport(), this.t.reportEveryMs);
      iv.unref();
      this.reportTimer = iv;
    }
  }

  // ---- small helpers ----------------------------------------------------------------------

  /** @param {number} ms @param {() => void} fn */
  later(ms, fn) {
    if (this.closed) return null;
    const t = setTimeout(() => {
      this.timers.delete(t);
      try {
        fn();
      } catch {
        // a timer callback never throws into the app
      }
    }, ms);
    t.unref();
    this.timers.add(t);
    return t;
  }

  /** @param {string} key @param {'info' | 'warn' | 'error'} level @param {string} msg */
  logOnce(key, level, msg) {
    if (this.once.has(key)) return;
    this.once.add(key);
    this.log[level](msg);
  }

  /**
   * Logs msg when the state under key changes to value. A first state of "ok" is not logged.
   * @param {string} key @param {string} value @param {'info' | 'warn' | 'error'} level @param {string} msg
   */
  logState(key, value, level, msg) {
    if (this.states.get(key) === value) return;
    const first = !this.states.has(key);
    this.states.set(key, value);
    if (first && value === 'ok') return;
    this.log[level](msg);
  }

  /** The local hold: floor x (1 + jitter x u), from health, else La Brea's defaults. */
  holdMs() {
    const h = this.lastHealth;
    const floor = h ? h.floorMs : DEFAULT_FLOOR_MS;
    const jitter = h ? h.jitter : DEFAULT_JITTER;
    return floor * (1 + jitter * this.random());
  }

  /**
   * Waits until a monotonic time, or until abort or close. True unless the signal aborted.
   * @param {number} at
   * @param {AbortSignal | undefined} signal
   * @returns {Promise<boolean>}
   */
  sleepUntil(at, signal) {
    const ms = at - this.mono();
    if (ms <= 0 || this.closed) return Promise.resolve(!signal?.aborted);
    return new Promise((resolve) => {
      let done = false;
      /** @param {boolean} v */
      const finish = (v) => {
        if (done) return;
        done = true;
        clearTimeout(t);
        this.sleepers.delete(wake);
        signal?.removeEventListener('abort', onAbort);
        resolve(v);
      };
      const wake = () => finish(true);
      const onAbort = () => finish(false);
      // A hold belongs to a request in flight, so its timer keeps the process alive (it is short,
      // and close() ends it). Background timers (health, breaker, report) are unref'd.
      const t = setTimeout(wake, ms);
      this.sleepers.add(wake);
      signal?.addEventListener('abort', onAbort, { once: true });
    });
  }

  // ---- health and breaker -----------------------------------------------------------------

  scheduleHealth() {
    if (this.closed || this.pinned) return;
    this.later(nextHealthDelay(this.t.healthEveryMs, this.random), () => {
      this.runHealth().finally(() => this.scheduleHealth());
    });
  }

  /**
   * Runs one health check (one at a time). True on a valid reply.
   * @returns {Promise<boolean>}
   */
  runHealth() {
    if (this.closed || this.pinned || !this.enabled) return Promise.resolve(false);
    if (!this.healthRun) {
      this.healthRun = this.health().catch(() => false).finally(() => {
        this.healthRun = null;
      });
    }
    return this.healthRun;
  }

  /** @returns {Promise<boolean>} */
  async health() {
    const sites = /** @type {import('./config.js').Sites} */ (this.sites);
    const auth = authHeader(sites.key, { site: sites.site, gen: sites.gen, ts: Math.floor(this.now() / 1000), rid: newRid(), ip: '-', bs: 'none', raw: '-' }, 'GET', HEALTH_PATH);
    const up = await this.upstream({
      method: 'GET',
      path: HEALTH_PATH,
      headers: { Host: this.hostHeader, 'User-Agent': USER_AGENT, Accept: 'application/json', 'Accept-Encoding': 'identity', 'Seep-Auth': /** @type {string} */ (auth) },
      body: null,
      deadlineAt: this.mono() + this.t.deadlineMs,
    });
    if (this.closed) return false;
    if (!up.ok) {
      if (up.phase === 'pin') this.pin();
      else this.healthFailed(`no reply (${up.phase})`);
      return false;
    }
    if (up.status !== 200) {
      this.skewFrom(up.headers.date);
      this.healthFailed(`status ${up.status}`);
      return false;
    }
    let h;
    try {
      h = parseHealth(JSON.parse(up.body.toString('utf8')));
    } catch (e) {
      this.healthFailed(/** @type {Error} */ (e).message.slice(0, 200));
      return false;
    }
    this.counters.healthOk++;
    this.lastHealth = h;
    this.bait = new Map(h.manifest.map((e) => [e.path, e]));
    this.healthFailSince = 0;
    this.logState('health', 'ok', 'info', 'seep: health checks pass again.');
    this.logState('state', h.state, h.state === 'on' ? 'info' : 'warn', `seep: La Brea sets the state ${h.state}.`);
    const skew = h.time * 1000 - this.now();
    const off = Math.abs(skew) > 30_000;
    this.logState('skew', off ? 'off' : 'ok', 'warn', off
      ? `seep: this host's clock is ${Math.round(skew / 1000)} s off La Brea's; La Brea refuses requests more than 30 s off.`
      : 'seep: the clock skew to La Brea is in limits again.');
    const now = this.now();
    for (const e of h.manifest) {
      if (this.cfg && matchRetired(this.cfg.routes.retired, e.path, now)) {
        this.report.droppedBait.add(e.path);
        this.logOnce('bait-retired:' + e.path, 'warn', `seep: the bait path ${e.path} is a retired path of this app; the package drops it.`);
      }
    }
    this.success();
    return true;
  }

  /** @param {string} why */
  healthFailed(why) {
    this.counters.healthFail++;
    const now = this.now();
    if (!this.healthFailSince) this.healthFailSince = now;
    this.logState('health', 'fail', 'warn', `seep: the health check fails: ${why}. Suspects get the local hold.`);
    if (now - this.healthFailSince >= this.t.healthFailLogMs) {
      this.logOnce('health-24h', 'error', "seep: health checks have failed for 24 hours. Check the endpoint, the security group and this app's egress address.");
    }
    this.failure();
  }

  /** A pin mismatch: no request bytes went out. Forwards and health stop until restart. */
  pin() {
    if (this.pinned) return;
    this.pinned = true;
    this.log.error('seep: the certificate of the seep endpoint does not match the pin (a TLS-inspecting proxy?). Forwards stop until the app restarts.');
  }

  /** @param {string | string[] | undefined} date */
  skewFrom(date) {
    const t = typeof date === 'string' ? Date.parse(date) : NaN;
    if (Number.isNaN(t)) return;
    const skew = t - this.now();
    if (Math.abs(skew) > 30_000) {
      this.logState('skew', 'off', 'warn', `seep: this host's clock is ${Math.round(skew / 1000)} s off La Brea's; La Brea refuses requests more than 30 s off.`);
    }
  }

  /** A failure before response headers: connect, TLS or health. */
  failure() {
    this.counters.failures++;
    if (this.breaker.open) {
      this.openBreaker(); // a failed probe: open again
      return;
    }
    this.breaker.fails++;
    if (this.breaker.fails >= this.t.breakerFailures) this.openBreaker();
  }

  openBreaker() {
    this.breaker.open = true;
    this.logState('breaker', 'open', 'warn', `seep: La Brea is not reachable; forwards stop for ${Math.round(this.t.breakerOpenMs / 1000)} s and suspects get the local hold.`);
    if (this.probeTimer) {
      clearTimeout(this.probeTimer);
      this.timers.delete(this.probeTimer);
    }
    this.probeTimer = this.later(this.t.breakerOpenMs, () => {
      this.probeTimer = null;
      this.runHealth();
    });
  }

  success() {
    this.breaker.fails = 0;
    if (!this.breaker.open) return;
    this.breaker.open = false;
    if (this.probeTimer) {
      clearTimeout(this.probeTimer);
      this.timers.delete(this.probeTimer);
      this.probeTimer = null;
    }
    this.logState('breaker', 'closed', 'info', 'seep: La Brea is reachable again; forwards resume.');
  }

  // ---- the request to La Brea ---------------------------------------------------------------

  /**
   * One request to La Brea. It writes nothing until the TLS handshake and the pin check pass. Every
   * header that is not on the list is removed after https.request() returns and before the first
   * write, so trace headers that an APM agent adds never leave.
   * @param {{ method: string, path: string, headers: Record<string, string>, body: Buffer | null, deadlineAt: number, signal?: AbortSignal }} o
   * @returns {Promise<{ ok: true, status: number, headers: Record<string, string | string[] | undefined>, body: Buffer }
   *   | { ok: false, phase: 'connect' | 'request' | 'response' | 'deadline' | 'abort' | 'pin' | 'big' | 'closed', error?: unknown }>}
   */
  upstream(o) {
    const sites = /** @type {import('./config.js').Sites} */ (this.sites);
    return new Promise((resolve) => {
      if (this.closed) {
        resolve({ ok: false, phase: 'closed' });
        return;
      }
      let settled = false;
      /** @type {'connect' | 'request' | 'response'} */
      let phase = 'connect';
      /** @type {import('node:http').ClientRequest | undefined} */
      let req;
      /** @type {ReturnType<typeof setTimeout> | undefined} */
      let connectTimer;
      /** @param {any} r */
      const done = (r) => {
        if (settled) return;
        settled = true;
        clearTimeout(deadline);
        clearTimeout(connectTimer);
        o.signal?.removeEventListener('abort', onAbort);
        if (!r.ok && req) req.destroy(); // a socket after an error or abort never goes back to the pool
        resolve(r);
      };
      const deadline = setTimeout(() => done({ ok: false, phase: 'deadline' }), Math.max(0, o.deadlineAt - this.mono()));
      deadline.unref();
      const onAbort = () => done({ ok: false, phase: 'abort' });
      if (o.signal?.aborted) {
        done({ ok: false, phase: 'abort' });
        return;
      }
      o.signal?.addEventListener('abort', onAbort, { once: true });
      try {
        req = untraced(() =>
          https.request({ host: sites.host, port: sites.port, method: o.method, path: o.path, agent: /** @type {https.Agent} */ (this.agent), headers: { ...o.headers } }),
        );
      } catch (e) {
        done({ ok: false, phase: 'connect', error: e });
        return;
      }
      const r = /** @type {import('node:http').ClientRequest} */ (req);
      r.on('error', noop);
      for (const n of r.getHeaderNames()) if (!ALLOWED.has(n)) r.removeHeader(n);
      for (const [k, v] of Object.entries(o.headers)) r.setHeader(k, v);
      if (o.body !== null) /** @type {any} */ (r).strictContentLength = true;
      r.on('error', (e) => {
        const code = /** @type {{ code?: string }} */ (e).code;
        done({ ok: false, phase: code === PIN_ERROR ? 'pin' : phase, error: e });
      });
      const start = () => {
        if (settled) return;
        phase = 'request';
        r.end(o.body ?? undefined);
      };
      r.on('socket', (sock) => {
        const s = /** @type {any} */ (sock);
        if (!s[SOCKET_NOOP]) {
          s[SOCKET_NOOP] = true;
          sock.on('error', noop);
        }
        if (this.secured.has(sock) || s.authorized === true) {
          start();
          return;
        }
        connectTimer = setTimeout(() => {
          const e = /** @type {Error & { code?: string }} */ (new Error('seep: connect timeout'));
          e.code = 'ERR_SEEP_CONNECT_TIMEOUT';
          r.destroy(e);
        }, this.t.connectMs);
        connectTimer.unref();
        sock.once('secureConnect', () => {
          clearTimeout(connectTimer);
          this.secured.add(sock);
          start();
        });
      });
      r.on('response', (res) => {
        phase = 'response';
        res.on('error', noop);
        /** @type {Buffer[]} */
        const chunks = [];
        let size = 0;
        res.on('data', (c) => {
          size += c.length;
          if (size > this.t.maxResponse) {
            done({ ok: false, phase: 'big' });
            return;
          }
          chunks.push(c);
        });
        res.on('end', () => done({ ok: true, status: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(chunks) }));
        res.on('aborted', () => done({ ok: false, phase: 'response' }));
        res.on('close', () => {
          if (!res.complete) done({ ok: false, phase: 'response' });
        });
      });
    });
  }

  // ---- the decision -------------------------------------------------------------------------

  /**
   * The scope decision for one request (design section 4). It forwards nothing and holds nothing.
   * @param {SeepInput} input
   * @param {(name: string) => string | undefined} [getHeader]
   * @returns {Decision}
   */
  decide(input, getHeader) {
    const header = getHeader ?? headerGetter(input?.headers);
    if (!this.enabled || !this.cfg) return { action: 'pass', reason: 'off' };
    const cfg = this.cfg;
    const state = this.lastHealth ? this.lastHealth.state : 'pending';
    if (state === 'off') return { action: 'pass', reason: 'state-off' };
    const method = String(input.method ?? '');
    const ua = header('user-agent') ?? '';
    const client = this.derive(input.peer, header);
    if (!client.addr) return { action: 'pass', reason: 'ip-' + client.why };
    const addr = client.addr;
    const base = { method, ip: client.ip, ua, clientKey: clientKey(addr), prefix: prefixKey(addr) };
    if (inNets(addr, cfg.excludeIps)) return { action: 'pass', reason: 'exclude-ip', ...base };
    const canon = canonicalTarget(input.target);
    const path = canon.ok ? canon.path : null;
    // A path with an escape that canonicalTarget keeps out (%20, %40, UTF-8) is still checked
    // against the exclusions, decoded. It is never forwarded: a request that no exclusion matches
    // gets the shape hold.
    const match = canon.ok ? canon.path : canon.why === 'escape' ? matchOnlyPath(input.target) : null;
    const now = this.now();
    if (match !== null) {
      if (matchAny(cfg.excludePaths, match)) return { action: 'pass', reason: 'exclude-path', ...base, path };
      if (matchRetired(cfg.routes.retired, match, now)) return { action: 'pass', reason: 'retired', ...base, path };
    }
    if (isCrawler(addr, ua)) return { action: 'pass', reason: 'crawler', ...base, path };
    const getHead = method === 'GET' || method === 'HEAD';
    const entry = path !== null && getHead ? this.bait.get(path) : undefined;
    const bait = entry && entry.methods.includes(method) ? entry : null;
    if (input.fallback && getHead) {
      const cr = cfg.routes.clientRoutes;
      if (cr) {
        if (match !== null && matchAny(cr, match)) return { action: 'pass', reason: 'client-route', ...base, path };
      } else if (!bait) {
        return { action: 'pass', reason: 'fallback-get', ...base, path };
      }
    }
    if (!bait) {
      const signal = realUserSignal(header, this.realUser(input));
      if (signal) {
        this.noteRealUser(/** @type {string} */ (client.ip), ua, now);
        return { action: 'pass', reason: 'real-user', signal, ...base, path };
      }
    }
    const more = { canon: canon.ok ? canon : undefined, bait, path };
    if (!canon.ok || !TOKEN.test(method) || method === 'CONNECT') return { action: 'hold', reason: 'shape', kind: 'suspect', ...base, ...more };
    /** @type {'bait' | 'suspect'} */
    const kind = bait ? 'bait' : 'suspect';
    // The guard holds only the hot network's requests; other clients are still forwarded. A wrong
    // proxy setting makes every client one network, so then every request is held.
    const hot = this.guard.add(base.prefix);
    if (this.guard.tripped) {
      this.logState('guard', 'on', 'warn', `seep: one network (${this.guard.hotList().join(', ')}) sends more than 20% of the last 1000 suspects; forwards from it stop. If every client shows as that network, check SEEP_PROXY.`);
    } else {
      this.logState('guard', 'ok', 'info', 'seep: the concentration guard is clear again; forwards resume.');
    }
    if (hot) return { action: 'hold', reason: 'guard', kind, ...base, ...more };
    if (state !== 'on') return { action: 'hold', reason: 'state-' + state, kind, ...base, ...more };
    if (this.pinned) return { action: 'hold', reason: 'pinned', kind, ...base, ...more };
    if (this.breaker.open) return { action: 'hold', reason: 'breaker', kind, ...base, ...more };
    return { action: 'forward', reason: kind, kind, ...base, ...more };
  }

  /**
   * The session check. isRealUser must be synchronous: a promise it returns counts as a real user
   * (no forward), and its rejection is caught.
   * @param {SeepInput} input
   */
  realUser(input) {
    const f = this.cfg?.isRealUser;
    try {
      if (f) return Boolean(swallow(f(input.native)));
      const r = input.realUser;
      return typeof r === 'function' ? Boolean(swallow(r())) : Boolean(r);
    } catch {
      return true; // a failing check counts as a real user: no forward
    }
  }

  /** @param {string} ip @param {string} ua @param {number} now */
  noteRealUser(ip, ua, now) {
    const k = ip + '|' + ua;
    this.realUsers.delete(k);
    this.realUsers.set(k, now);
    if (this.realUsers.size > 5000) {
      const first = this.realUsers.keys().next().value;
      if (first !== undefined) this.realUsers.delete(first);
    }
  }

  // ---- handle -------------------------------------------------------------------------------

  /**
   * Handles one route miss: decide, then pass on at once, hold, or forward and serve the reply. It
   * never rejects and never throws into the app.
   * @param {SeepInput} input
   * @param {SeepWriter} writer
   * @returns {Promise<SeepResult>}
   */
  async handle(input, writer) {
    const t0 = this.mono();
    /** @type {Outcome} */
    let out = { tag: null, reply: null };
    try {
      if (this.enabled) out = await this.process(input, t0);
    } catch (e) {
      this.counters.errors++;
      const msg = String(/** @type {Error} */ (e)?.message ?? e).slice(0, 200);
      this.logOnce('error:' + msg.slice(0, 80), 'error', `seep: internal error: ${msg}. The app's own 404 is sent.`);
      out = { tag: null, reply: null };
    }
    return this.finish(input, writer, out.tag, out.reply);
  }

  /**
   * @param {SeepInput} input
   * @param {number} t0 the decision time
   * @returns {Promise<Outcome>}
   */
  async process(input, t0) {
    const header = headerGetter(input.headers);
    const d = this.decide(input, header);
    bump(this.reasons, d.reason);
    if (d.action === 'pass') {
      this.counters.passed++;
      if (d.reason === 'retired' && d.path) bump(this.report.retired, d.path);
      return { tag: null, reply: null };
    }
    if (this.mode === 'dry-run') {
      await this.dryRun(d, input, header);
      return { tag: null, reply: null };
    }
    return this.relay(d, input, header, t0);
  }

  /**
   * Holds or forwards one request within the caps.
   * @param {Decision} d
   * @param {SeepInput} input
   * @param {(name: string) => string | undefined} header
   * @param {number} t0
   * @returns {Promise<Outcome>}
   */
  async relay(d, input, header, t0) {
    const cfg = /** @type {import('./config.js').Resolved} */ (this.cfg);
    const signal = input.signal;
    const holdUntil = t0 + this.holdMs();
    const deadlineAt = t0 + this.t.deadlineMs;
    this.noteSuspect(d);
    /** @type {{ bs: 'raw' | 'rebuilt' | 'none', bytes: Buffer | null }} */
    let body = { bs: 'none', bytes: null };
    if (d.action === 'forward' && BODY_METHODS.has(d.method ?? '')) {
      body = await prepareBody(/** @type {string} */ (d.method), header('content-type'), input.body, { idleMs: this.t.bodyIdleMs, totalMs: this.t.bodyTotalMs, signal });
    }
    if (signal?.aborted) return this.aborted();
    if (this.suspects >= cfg.maxSuspects) return this.capped();
    this.suspects++;
    /** @type {{ tag: Tag | null, reply: Reply | null, wait: number, abort?: boolean }} */
    let out;
    try {
      const key = /** @type {string} */ (d.clientKey);
      let slots = this.clients.get(key);
      if (!slots) {
        slots = new Slots(this.t.clientActive, this.t.clientQueue, this.mono);
        this.clients.set(key, slots);
      }
      const got = await slots.acquire(deadlineAt, signal);
      if (got === 'full') return this.capped();
      try {
        if (got === 'abort') out = { tag: null, reply: null, wait: 0, abort: true };
        else if (got === 'deadline') out = this.timedOut();
        else if (d.action === 'hold') {
          bump(this.report.holds, d.reason);
          out = { tag: 'miss', reply: null, wait: holdUntil };
        } else {
          out = await this.forwardOne(d, input, header, body, deadlineAt, holdUntil, signal);
        }
        if (out.wait && !out.abort) {
          this.counters.holds++;
          if (!(await this.sleepUntil(out.wait, signal))) out = { tag: null, reply: null, wait: 0, abort: true };
        }
      } finally {
        if (got === 'ok') slots.release();
      }
    } finally {
      this.suspects--;
      const s = this.clients.get(/** @type {string} */ (d.clientKey));
      if (s && s.idle) this.clients.delete(/** @type {string} */ (d.clientKey));
    }
    if (out.abort) return this.aborted();
    if (out.tag) this.counters[out.tag]++;
    return { tag: out.tag, reply: out.reply };
  }

  timedOut() {
    this.counters.timeouts++;
    return { tag: /** @type {Tag} */ ('miss'), reply: null, wait: 0 };
  }

  /**
   * One forward: sign, send, and read the reply. A fast failure gets the local hold from the
   * decision time; a reply that is no hit gets the native 404 at once (La Brea held it).
   * @param {Decision} d
   * @param {SeepInput} input
   * @param {(name: string) => string | undefined} header
   * @param {{ bs: 'raw' | 'rebuilt' | 'none', bytes: Buffer | null }} body
   * @param {number} deadlineAt
   * @param {number} holdUntil
   * @param {AbortSignal | undefined} signal
   * @returns {Promise<{ tag: Tag | null, reply: Reply | null, wait: number, abort?: boolean }>}
   */
  async forwardOne(d, input, header, body, deadlineAt, holdUntil, signal) {
    const fslot = await this.forwardSlots.acquire(deadlineAt, signal);
    if (fslot === 'abort') return { tag: null, reply: null, wait: 0, abort: true };
    if (fslot !== 'ok') return this.timedOut();
    /** @type {Awaited<ReturnType<Seep['upstream']>>} */
    let up;
    try {
      if (this.pinned || this.breaker.open || this.closed) return { tag: 'miss', reply: null, wait: holdUntil };
      const sites = /** @type {import('./config.js').Sites} */ (this.sites);
      const canon = /** @type {import('./scope.js').Canonical} */ (d.canon);
      const method = /** @type {string} */ (d.method);
      const auth = authHeader(sites.key, {
        site: sites.site, gen: sites.gen, ts: Math.floor(this.now() / 1000), rid: newRid(), ip: /** @type {string} */ (d.ip),
        bs: body.bs, raw: rawField(input.target, canon.target),
      }, method, canon.target);
      if (!auth) return { tag: 'miss', reply: null, wait: holdUntil };
      /** @type {Record<string, string>} */
      const headers = { Host: this.hostHeader, 'Accept-Encoding': 'identity', 'Seep-Auth': auth };
      for (const [n, sent] of COPY_HEADERS) {
        const v = header(n);
        if (v !== undefined && v.length <= 8192 && /^[\x20-\x7e\t]*$/.test(v)) headers[sent] = v;
      }
      const hasBody = method !== 'GET' && method !== 'HEAD';
      const bytes = BODY_METHODS.has(method) && body.bytes ? body.bytes : Buffer.alloc(0);
      if (hasBody) headers['Content-Length'] = String(bytes.length);
      this.counters.forwards++;
      this.report.forwards++;
      this.report.bodyBytes += bytes.length;
      up = await this.upstream({ method, path: canon.target, headers, body: hasBody ? bytes : null, deadlineAt, signal });
    } finally {
      this.forwardSlots.release();
    }
    if (!up.ok) {
      switch (up.phase) {
        case 'abort':
          return { tag: null, reply: null, wait: 0, abort: true };
        case 'deadline':
          return this.timedOut();
        case 'pin':
          this.pin();
          break;
        case 'connect':
        case 'request':
          this.failure();
          break;
        default:
          break;
      }
      return { tag: 'miss', reply: null, wait: holdUntil };
    }
    this.success();
    const cls = hitClass(up.status, up.headers);
    const cfg = /** @type {import('./config.js').Resolved} */ (this.cfg);
    const method = /** @type {string} */ (d.method);
    // The app serves a 200 hit only for a (method, path) of the manifest; any other gets the local
    // hold and the native 404.
    if (cls === 'bait' && !d.bait) return { tag: 'miss', reply: null, wait: holdUntil };
    if (cls === 'bait') {
      const etagJson = cfg.baitEtag === 'auto' ? input.jsonEtag === true : cfg.baitEtag;
      const reply = baitReply({ method, status: up.status, headers: up.headers, body: up.body, entry: d.bait ?? null, reqHeader: header, etagJson });
      return { tag: 'bait', reply, wait: 0 };
    }
    if (cls === 'sink') return { tag: 'sink', reply: sinkReplyOf(cfg.sinkReply, method), wait: 0 };
    if (up.status === 401) {
      this.skewFrom(up.headers.date);
      this.runHealth(); // a reject: health says whether La Brea still takes this site
    }
    return { tag: 'miss', reply: null, wait: 0 }; // La Brea held it already
  }

  /** @returns {Outcome} */
  capped() {
    this.counters.caps++;
    this.report.caps++;
    return { tag: null, reply: null };
  }

  /** @returns {Outcome} */
  aborted() {
    this.counters.aborts++;
    return { tag: null, reply: null };
  }

  /**
   * Writes the reply: tag, then send() or native(), then onResult. It never throws.
   * @param {SeepInput} input
   * @param {SeepWriter} writer
   * @param {Tag | null} tag
   * @param {Reply | null} reply
   * @returns {Promise<SeepResult>}
   */
  async finish(input, writer, tag, reply) {
    /** @param {() => unknown} f */
    const safe = (f) => {
      try {
        return f();
      } catch {
        return undefined;
      }
    };
    if (tag && typeof writer?.tag === 'function') safe(() => writer.tag?.(tag));
    /** @type {unknown} */
    let result;
    const isSent = () => (typeof writer?.sent === 'function' ? safe(() => writer.sent?.()) === true : false);
    if (!isSent()) {
      let wrote = false;
      if (reply && typeof writer?.send === 'function') {
        try {
          result = await writer.send(reply);
          wrote = true;
        } catch (e) {
          this.logOnce('send', 'error', `seep: the adapter could not write a hit: ${String(/** @type {Error} */ (e)?.message ?? e).slice(0, 200)}`);
        }
      }
      if (!wrote && !(reply && isSent()) && typeof writer?.native === 'function') {
        try {
          result = await writer.native();
        } catch (e) {
          this.logOnce('native', 'error', `seep: the native 404 handover failed: ${String(/** @type {Error} */ (e)?.message ?? e).slice(0, 200)}`);
        }
      }
    }
    const cb = this.cfg?.onResult;
    if (tag && cb) safe(() => swallow(cb(tag, input?.native))); // a promise it returns: its rejection is caught
    return { tag, result };
  }

  // ---- report -------------------------------------------------------------------------------

  /** @param {Decision} d */
  noteSuspect(d) {
    if (d.path) bump(d.kind === 'bait' ? this.report.bait : this.report.suspects, d.path);
    if (d.ip) bump(this.report.ips, d.ip, 1, 2000);
    if (d.prefix) bump(this.report.prefixes, d.prefix, 1, 2000);
    if (d.kind === 'suspect' && d.ip && d.path) {
      const seen = this.realUsers.get(d.ip + '|' + (d.ua ?? ''));
      if (seen !== undefined && this.now() - seen <= this.t.realUserWindowMs) bump(this.report.realUserThenSuspect, d.path);
    }
  }

  /**
   * Dry-run: count the decision, forward nothing and hold nothing.
   * @param {Decision} d
   * @param {SeepInput} input
   * @param {(name: string) => string | undefined} header
   */
  async dryRun(d, input, header) {
    this.counters.dryRun++;
    this.noteSuspect(d);
    if (d.action === 'hold') bump(this.report.holds, d.reason);
    if (d.action === 'forward') this.report.forwards++;
    if (d.method === 'POST' && d.kind === 'suspect' && d.path) {
      const ct = header('content-type');
      const b = await prepareBody('POST', ct, input.body, { idleMs: this.t.bodyIdleMs, totalMs: this.t.bodyTotalMs, signal: input.signal });
      if (d.action === 'forward') this.report.bodyBytes += b.bytes ? b.bytes.length : 0;
      const h = this.lastHealth;
      if (h && credentialShaped(b.bytes, bodyKind(ct), h.userFields, h.passFields)) {
        bump(this.report.credentialPosts, `${d.path} ${uaFamily(d.ua ?? '')} ${(ct ?? '').split(';')[0].trim()}`);
      }
    }
  }

  /** The report of the scope decisions since the last report (dry-run logs it every 10 minutes). */
  reportNow() {
    const r = this.report;
    const obj = (/** @type {Map<string, number>} */ m) => Object.fromEntries(top(m, 50));
    return {
      since: r.since,
      mode: r.mode,
      bait: obj(r.bait),
      suspects: obj(r.suspects),
      forwards: r.forwards,
      bodyBytes: r.bodyBytes,
      credentialPosts: obj(r.credentialPosts),
      topIps: top(r.ips, 10),
      topPrefixes: top(r.prefixes, 10),
      realUserThenSuspect: obj(r.realUserThenSuspect),
      retired: obj(r.retired),
      droppedBait: [...r.droppedBait],
      holds: obj(r.holds),
      caps: r.caps,
    };
  }

  logReport() {
    const rep = this.reportNow();
    this.log.info('seep: dry-run report ' + JSON.stringify(rep));
    this.report = newReport(this.mode, this.now());
    for (const p of rep.droppedBait) this.report.droppedBait.add(p);
  }

  /** Counters for tests and the app's own metrics. */
  stats() {
    return {
      ...this.counters,
      suspectsActive: this.suspects,
      breakerOpen: this.breaker.open,
      pinned: this.pinned,
      guard: this.guard.tripped,
      state: this.lastHealth ? this.lastHealth.state : this.enabled ? 'pending' : 'off',
      reasons: Object.fromEntries(this.reasons),
    };
  }

  /** The last valid health reply, or null. */
  healthState() {
    return this.lastHealth ? { ...this.lastHealth, manifest: this.lastHealth.manifest.map((e) => ({ ...e })) } : null;
  }

  /** Resolves when the first health check is done (whatever its result). */
  ready() {
    return this.firstHealth;
  }

  /**
   * Stops the health loop and the report, wakes held and queued requests (they get the native 404
   * at once) and closes the sockets to La Brea.
   * @returns {Promise<void>}
   */
  async close() {
    if (this.closed) return;
    this.closed = true;
    for (const t of this.timers) clearTimeout(t);
    this.timers.clear();
    if (this.reportTimer) clearInterval(this.reportTimer);
    for (const w of [...this.sleepers]) w();
    this.forwardSlots.cancelAll();
    for (const s of this.clients.values()) s.cancelAll();
    this.agent?.destroy();
  }
}

/**
 * Makes a package instance. The config object is optional; every key has a default, and a SEEP_*
 * variable sets the same key (the object wins). Without SEEP_SITE the instance is off: no health,
 * no holds, no forwards, and handle() hands every request to the native 404 at once. It never
 * throws: an invalid site file or setting gives one log line and an instance that stays off.
 * @param {Record<string, unknown>} [config]
 * @param {Internals} [internals] test seams; not part of the public API
 * @returns {Seep}
 */
export function createSeep(config = {}, internals = {}) {
  return new Seep(config, internals);
}

/**
 * The default instance: one per process, made at the first call from the SEEP_* variables.
 * @returns {Seep}
 */
export function defaultSeep() {
  return defaultInstance(() => createSeep());
}

/**
 * The instance for an adapter argument: a Seep as it is, the default instance for no config (or an
 * empty object), else a new instance for the config.
 * @param {Seep | Record<string, unknown> | undefined | null} arg
 * @returns {Seep}
 */
export function resolveSeep(arg) {
  if (arg instanceof Seep) return arg;
  if (arg === undefined || arg === null || (typeof arg === 'object' && Object.keys(arg).length === 0)) return defaultSeep();
  return createSeep(/** @type {Record<string, unknown>} */ (arg));
}
