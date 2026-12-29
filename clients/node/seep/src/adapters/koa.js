// labrea-seep/koa: Koa 2 and 3.
//   app.use(seep());                       first
//   app.use(fallback(shellMiddleware));    fallback-hook form, in place of the SPA shell middleware
// The miss hook runs after await next(): a miss is the default 404 with no body. The tag is in
// ctx.state.seep. On a miss the package leaves ctx as it is, so Koa sends its own 404.

import { resolveSeep } from '../core.js';
import { BODY_METHODS } from '../body.js';
import { routeSelfCheck } from '../routes/selfcheck.js';
import { streamUnread, closeSignal, nodeSent, sessionCheck, needHandler } from './shared.js';

/**
 * The body of a Koa request: rawBody of koa-bodyparser or @koa/bodyparser, else the parsed body,
 * else the unread stream.
 * @param {any} ctx
 * @param {string} method
 * @returns {import('../body.js').BodyInput | undefined}
 */
function koaBody(ctx, method) {
  if (!BODY_METHODS.has(method)) return undefined;
  const rb = ctx.request?.rawBody ?? ctx.req?.rawBody;
  if (typeof rb === 'string' || rb instanceof Uint8Array) return { kind: 'raw', bytes: rb };
  if (streamUnread(ctx.req)) return { kind: 'stream', stream: ctx.req };
  const b = ctx.request?.body;
  if (b !== undefined && b !== null) return { kind: 'parsed', value: b };
  return { kind: 'none' };
}

/**
 * Writes a hit through ctx, so Koa's own response handling runs: status, each header one by one
 * (headers that earlier middleware set stay), and the body. HEAD and 304 get no body; Koa keeps
 * the Content-Length that the package set.
 * @param {any} ctx
 * @param {import('../bait.js').Reply} reply
 */
function writeKoa(ctx, reply) {
  ctx.status = reply.status;
  for (const [k, v] of Object.entries(reply.headers)) ctx.set(k, v);
  if (ctx.method !== 'HEAD' && reply.status !== 304) ctx.body = reply.body;
}

/**
 * @param {import('../core.js').Seep} s
 * @param {any} ctx
 * @param {boolean} fallback
 * @param {() => unknown} native
 */
async function run(s, ctx, fallback, native) {
  routeSelfCheck(s, () => ctx.app, 'koa');
  const method = String(ctx.method ?? '');
  const close = closeSignal(ctx.res);
  try {
    await s.handle(
      {
        method,
        target: typeof ctx.originalUrl === 'string' ? ctx.originalUrl : String(ctx.url ?? ''),
        headers: ctx.headers,
        peer: ctx.req?.socket?.remoteAddress,
        body: koaBody(ctx, method),
        realUser: sessionCheck(ctx, () => ctx.state?.user),
        native: ctx,
        fallback,
        signal: close.signal,
      },
      {
        tag: (t) => {
          if (ctx.state && typeof ctx.state === 'object') ctx.state.seep = t;
        },
        send: (reply) => writeKoa(ctx, reply),
        native,
        sent: () => nodeSent(ctx.res),
      },
    );
  } finally {
    close.release();
  }
}

/**
 * True when the response after the app's middleware is Koa's default 404: no route or middleware
 * set a status or a body.
 * @param {any} ctx
 */
function isMiss(ctx) {
  if (ctx.status !== 404 || (ctx.body !== undefined && ctx.body !== null)) return false;
  if (ctx.respond === false || nodeSent(ctx.res)) return false;
  return ctx.response?._explicitStatus !== true; // an explicit 404 (an entity 404) is not a route miss
}

/**
 * The miss hook. Use it first: app.use(seep()). No argument: the default instance from the SEEP_*
 * variables.
 * @param {import('../core.js').Seep | Record<string, unknown>} [config]
 * @returns {(ctx: any, next: () => Promise<unknown>) => Promise<void>}
 */
export function seep(config) {
  const s = resolveSeep(config);
  return async function seepMiss(ctx, next) {
    await next();
    if (!s.enabled || !isMiss(ctx)) return;
    await run(s, ctx, false, () => undefined);
  };
}

/**
 * The fallback hook: wraps the app's catch-all (SPA shell) middleware. An error that the wrapped
 * middleware throws reaches Koa's error handling as before.
 * @param {(ctx: any, next: () => Promise<unknown>) => unknown} handler
 * @param {import('../core.js').Seep | Record<string, unknown>} [config]
 * @returns {(ctx: any, next: () => Promise<unknown>) => Promise<unknown>}
 */
export function fallback(handler, config) {
  needHandler(handler, 'koa');
  const s = resolveSeep(config);
  return async function seepFallback(ctx, next) {
    if (!s.enabled || nodeSent(ctx.res)) return handler(ctx, next);
    /** @type {{ error: unknown } | null} */
    let failed = null;
    await run(s, ctx, true, async () => {
      try {
        await handler(ctx, next);
      } catch (e) {
        failed = { error: e };
      }
    });
    if (failed) throw /** @type {{ error: unknown }} */ (failed).error;
    return undefined;
  };
}
