// labrea-seep/hono: Hono 4 and 5, on the Node.js server (@hono/node-server), Deno.serve and
// Bun.serve.
//   app.notFound(seep());                    Hono's default 404 is the native 404
//   app.notFound(seep(appNotFound));         keeps the app's own not-found handler
//   app.all('*', fallback(shellHandler));    fallback-hook form, in place of the SPA shell handler
// The tag is in c.get('seep'). The peer comes from c.env: incoming.socket (Node.js server),
// remoteAddr (Deno.serve handler info) or requestIP() (Bun.serve); a getConnInfo option overrides.

import { resolveSeep } from '../core.js';
import { BODY_METHODS, MAX_BODY } from '../body.js';
import { routeSelfCheck } from '../routes/selfcheck.js';
import { needHandler } from './shared.js';
import { peerOf, targetOf } from './hono-env.js';

/**
 * Hono's own not-found answer (hono-base: c.text('404 Not Found', 404)).
 * @param {any} c
 */
const honoNotFound = (c) => c.text('404 Not Found', 404);

/**
 * Splits the adapter option getConnInfo from the package config.
 * @param {unknown} config
 * @returns {{ seepArg: any, getConnInfo: ((c: any) => any) | undefined }}
 */
function options(config) {
  if (config && typeof config === 'object' && !Array.isArray(config) && Object.prototype.hasOwnProperty.call(config, 'getConnInfo')) {
    const { getConnInfo, ...rest } = /** @type {Record<string, unknown>} */ (config);
    if (getConnInfo !== undefined && typeof getConnInfo !== 'function') throw new TypeError('labrea-seep/hono: getConnInfo is not a function');
    return { seepArg: rest, getConnInfo: /** @type {any} */ (getConnInfo) };
  }
  return { seepArg: config, getConnInfo: undefined };
}

/**
 * The request body for a forward. c.req.arrayBuffer() has no size limit, so the package reads a
 * body only when Content-Length gives its size, at most MAX_BODY, and there is no Transfer-Encoding:
 * then the framing limits the read. Any other body is not read and not sent (bs=none). c.req caches
 * the body, so the app's handler can still read it.
 * @param {any} c
 * @param {string} method
 * @returns {import('../body.js').BodyInput | undefined}
 */
function bodyOf(c, method) {
  if (!BODY_METHODS.has(method)) return undefined;
  const headers = c.req.raw?.headers;
  const cl = headers?.get?.('content-length');
  if (headers?.get?.('transfer-encoding') != null || typeof cl !== 'string' || !/^\d{1,6}$/.test(cl.trim()) || Number(cl.trim()) > MAX_BODY) {
    return { kind: 'none' };
  }
  return { kind: 'read', read: () => c.req.arrayBuffer() };
}

/**
 * The routes that Hono matched for the request ({ method, path, handler } each), or null when the
 * context does not show them. Hono 5 keeps them behind a symbol getter of the request (the one that
 * hono/route's matchedRoutes reads); Hono 4 also has c.req.matchedRoutes.
 * @param {any} c
 * @returns {any[] | null}
 */
function matchedRoutes(c) {
  const req = c?.req;
  if (!req || typeof req !== 'object') return null;
  try {
    for (const sym of Object.getOwnPropertySymbols(Object.getPrototypeOf(req))) {
      const r = req[sym];
      if (Array.isArray(r) && Array.isArray(r[0])) return r[0].map((/** @type {any} */ x) => x?.[0]?.[1]);
    }
    const m = req.matchedRoutes;
    return Array.isArray(m) ? m : null;
  } catch {
    return null;
  }
}

/**
 * True when a route handler matched the request, so a call of the not-found handler is the app's
 * own 404 for a thing the route did not find (c.notFound() in the handler), not a route miss. Hono's
 * own rule tells a handler from middleware: a handler takes fewer than two arguments. An ALL route
 * (app.use, app.all) and a path that ends in "*" do not count: they are middleware or catch-alls.
 * @param {any} c
 */
function routeMatched(c) {
  const routes = matchedRoutes(c);
  if (!routes) return false;
  return routes.some(
    (r) => r && typeof r.handler === 'function' && r.handler.length < 2 && String(r.method ?? '').toUpperCase() !== 'ALL' && typeof r.path === 'string' && !r.path.endsWith('*'),
  );
}

/**
 * @param {any} c
 * @param {((c: any) => any) | undefined} getConnInfo
 * @param {boolean} fallback
 * @returns {import('../core.js').SeepInput}
 */
function inputOf(c, getConnInfo, fallback) {
  const raw = c.req.raw;
  const method = String(c.req.method ?? raw?.method ?? '');
  return {
    method,
    target: targetOf(c),
    headers: raw.headers,
    peer: peerOf(c, getConnInfo),
    body: bodyOf(c, method),
    realUser: () => c.get('user') != null || c.get('jwtPayload') != null,
    native: c,
    fallback,
    // Aborts when the client goes away. Deno.serve also aborts it after a good response, and
    // prints a notice about that once per process.
    signal: raw?.signal,
  };
}

/**
 * Runs handle() and returns the Response: the hit, or what the native handler returned. An error
 * the native handler throws is rethrown, so Hono's onError runs as before.
 * @param {import('../core.js').Seep} s
 * @param {any} c
 * @param {import('../core.js').SeepInput} input
 * @param {() => unknown} native
 */
async function run(s, c, input, native) {
  routeSelfCheck(s, () => null, 'hono');
  /** @type {{ error: unknown } | null} */
  let failed = null;
  const r = await s.handle(input, {
    tag: (t) => c.set('seep', t),
    send: (reply) => c.body(reply.body.length ? reply.body : null, reply.status, reply.headers),
    native: async () => {
      try {
        return await native();
      } catch (e) {
        failed = { error: e };
        return undefined;
      }
    },
  });
  if (failed) throw /** @type {{ error: unknown }} */ (failed).error;
  return r.result;
}

/**
 * The miss hook: app.notFound(seep()) or app.notFound(seep(appNotFound)). Without a handler, a
 * miss gets Hono's default 404. Hono also calls this handler when a route handler calls
 * c.notFound(); a route matched then, so the native handler runs at once.
 * @param {Function | import('../core.js').Seep | Record<string, unknown>} [handlerOrConfig]
 * @param {import('../core.js').Seep | Record<string, unknown>} [config]
 * @returns {(c: any) => Response | Promise<Response>}
 */
export function seep(handlerOrConfig, config) {
  const handler = typeof handlerOrConfig === 'function' ? /** @type {(c: any) => any} */ (handlerOrConfig) : undefined;
  const { seepArg, getConnInfo } = options(handler ? config : handlerOrConfig);
  const s = resolveSeep(seepArg);
  const native = handler ?? honoNotFound;
  if (!s.enabled) return (c) => native(c);
  return async function seepNotFound(c) {
    if (routeMatched(c)) return native(c);
    const result = await run(s, c, inputOf(c, getConnInfo, false), () => native(c));
    return result ?? honoNotFound(c);
  };
}

/**
 * The fallback hook: app.all('*', fallback(shellHandler)) in place of the SPA shell handler. When a
 * route handler matched and passed the request on, the app's handler runs at once.
 * @param {(c: any, next: () => Promise<void>) => any} handler
 * @param {import('../core.js').Seep | Record<string, unknown>} [config]
 * @returns {(c: any, next: () => Promise<void>) => any}
 */
export function fallback(handler, config) {
  needHandler(handler, 'hono');
  const { seepArg, getConnInfo } = options(config);
  const s = resolveSeep(seepArg);
  if (!s.enabled) return (c, next) => handler(c, next);
  return async function seepFallback(c, next) {
    if (routeMatched(c)) return handler(c, next);
    return run(s, c, inputOf(c, getConnInfo, true), () => handler(c, next));
  };
}
