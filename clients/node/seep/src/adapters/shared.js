// Helpers that the framework adapters share: the request body as the framework has it, the abort
// signal, and writing a hit through a Node.js response. Not a public entry point.

import { rawBodyOf, BODY_METHODS } from '../body.js';
import { resolveSeep } from '../core.js';
import { routeSelfCheck } from '../routes/selfcheck.js';

/**
 * True when a Node.js request stream is still unread.
 * @param {any} req
 */
export function streamUnread(req) {
  return Boolean(req && typeof req.on === 'function' && req.readableEnded === false && req.readableFlowing !== true && !req.destroyed);
}

/**
 * The body of an Express or Connect request: the raw bytes that keepRaw kept, else the body that
 * a body parser made, else the unread stream.
 * @param {any} req
 * @param {string} method
 * @returns {import('../body.js').BodyInput | undefined}
 */
export function nodeBody(req, method) {
  if (!BODY_METHODS.has(method)) return undefined;
  const raw = rawBodyOf(req);
  if (raw) return { kind: 'raw', bytes: raw };
  if (req._body === true) return { kind: 'parsed', value: req.body };
  if (streamUnread(req)) return { kind: 'stream', stream: req };
  if (req.body !== undefined && req.body !== null) return { kind: 'parsed', value: req.body };
  return { kind: 'none' };
}

/**
 * An AbortSignal that aborts when the client goes away before the response finishes.
 * @param {any} res a Node.js ServerResponse
 * @returns {{ signal: AbortSignal, release: () => void }}
 */
export function closeSignal(res) {
  const ac = new AbortController();
  if (!res || typeof res.once !== 'function') return { signal: ac.signal, release: () => {} };
  const onClose = () => {
    if (!res.writableFinished) ac.abort();
  };
  res.once('close', onClose);
  return { signal: ac.signal, release: () => res.off('close', onClose) };
}

/**
 * True when nothing can be written to a Node.js response any more.
 * @param {any} res
 */
export function nodeSent(res) {
  return Boolean(!res || res.headersSent || res.writableEnded || res.destroyed);
}

/**
 * Writes a hit: status, each header one by one (headers that earlier middleware set stay), body.
 * Never res.send or res.json: they add an ETag and a charset.
 * @param {any} res
 * @param {import('../bait.js').Reply} reply
 */
export function writeNode(res, reply) {
  res.statusCode = reply.status;
  for (const [k, v] of Object.entries(reply.headers)) res.setHeader(k, v);
  res.end(reply.body.length ? reply.body : undefined);
}

/**
 * Calls a (req, res, next) handler as Express 5 does: a throw or a rejected promise goes to
 * next(err), so the app's own error handling runs as before.
 * @param {Function} handler
 * @param {any} req
 * @param {any} res
 * @param {(err?: unknown) => void} next
 */
export function callConnectStyle(handler, req, res, next) {
  try {
    const r = handler(req, res, next);
    if (r && typeof r.then === 'function') {
      r.then(undefined, (/** @type {unknown} */ e) => next(e ?? new Error('Rejected promise')));
    }
  } catch (e) {
    next(e);
  }
}

/**
 * The session check of Express, Connect and Koa apps: Passport's isAuthenticated(), else a user
 * object that an auth middleware set.
 * @param {any} target req (Express, Connect) or ctx (Koa)
 * @param {() => unknown} user where the framework keeps the user (req.user, ctx.state.user)
 */
export function sessionCheck(target, user) {
  return () => {
    if (typeof target?.isAuthenticated === 'function' && target.isAuthenticated()) return true;
    return Boolean(user());
  };
}

/**
 * True when an Express route matched the request and passed it on with next(), for example when
 * the handler did not find the thing that the path names: Express keeps req.route set. A route on
 * all methods (app.all) and a path with "*" or a RegExp do not count: they are middleware or
 * catch-alls. Connect has no req.route.
 * @param {any} req
 */
export function routeMatched(req) {
  const route = req?.route;
  if (!route || typeof route !== 'object') return false;
  if (route.methods && typeof route.methods === 'object' && route.methods._all) return false;
  const paths = Array.isArray(route.path) ? route.path : [route.path];
  return paths.length > 0 && paths.every((p) => typeof p === 'string' && !p.includes('*'));
}

/**
 * Checks the handler argument of fallback().
 * @param {unknown} handler
 * @param {string} name
 */
export function needHandler(handler, name) {
  if (typeof handler !== 'function') throw new TypeError(`labrea-seep/${name}: fallback(handler) needs the app's fallback handler (the function that sends the SPA shell)`);
}

/**
 * @typedef {object} NodeAdapterSpec
 * @property {'express' | 'connect'} name
 * @property {(req: any, res: any, tag: string) => void} tag records the tag for app code
 * @property {(req: any) => boolean} jsonEtag the framework's JSON send adds an ETag
 * @property {(req: any) => unknown} app the app with the route table (route check)
 */

/**
 * The miss hook and the fallback hook of a (req, res, next) framework: Express and Connect.
 * @param {NodeAdapterSpec} spec
 */
export function nodeAdapter(spec) {
  /**
   * @param {import('../core.js').Seep} s
   * @param {any} req
   * @param {any} res
   * @param {boolean} fallback
   * @param {() => void} native
   */
  const run = (s, req, res, fallback, native) => {
    routeSelfCheck(s, () => spec.app(req), spec.name);
    const method = String(req.method ?? '');
    const close = closeSignal(res);
    s.handle(
      {
        method,
        target: typeof req.originalUrl === 'string' ? req.originalUrl : String(req.url ?? ''),
        headers: req.headers,
        peer: req.socket?.remoteAddress,
        body: nodeBody(req, method),
        realUser: sessionCheck(req, () => req.user),
        native: req,
        fallback,
        jsonEtag: spec.jsonEtag(req),
        signal: close.signal,
      },
      {
        tag: (t) => spec.tag(req, res, t),
        send: (reply) => writeNode(res, reply),
        native,
        sent: () => nodeSent(res),
      },
    ).then(close.release, close.release);
  };

  /**
   * The miss hook: the last middleware before the error handler. next() gives the framework's
   * own 404 (finalhandler). A request that a route matched and passed on is not a route miss, and
   * Express answers OPTIONS itself after the last middleware when a route has the path: both go to
   * next() at once.
   * @param {import('../core.js').Seep | Record<string, unknown>} [config]
   */
  function seep(config) {
    const s = resolveSeep(config);
    return function seepMiss(/** @type {any} */ req, /** @type {any} */ res, /** @type {(err?: unknown) => void} */ next) {
      if (!s.enabled || nodeSent(res) || routeMatched(req) || (spec.name === 'express' && req.method === 'OPTIONS')) {
        next();
        return;
      }
      run(s, req, res, false, () => {
        next();
      });
    };
  }

  /**
   * The fallback hook: wraps the app's catch-all handler (the one that sends the SPA shell).
   * @param {Function} handler
   * @param {import('../core.js').Seep | Record<string, unknown>} [config]
   */
  function fallback(handler, config) {
    needHandler(handler, spec.name);
    const s = resolveSeep(config);
    return function seepFallback(/** @type {any} */ req, /** @type {any} */ res, /** @type {(err?: unknown) => void} */ next) {
      if (!s.enabled || nodeSent(res)) return handler(req, res, next);
      run(s, req, res, true, () => callConnectStyle(handler, req, res, next));
      return undefined;
    };
  }

  return { seep, fallback };
}
