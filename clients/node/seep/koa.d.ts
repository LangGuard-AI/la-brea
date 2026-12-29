// labrea-seep/koa: Koa 2 and 3.
//   app.use(seep());                       first, so it sees the result of the routes
//   app.use(fallback(shellMiddleware));    fallback-hook form, in place of the shell middleware
// The tag (bait, sink or miss) is in ctx.state.seep after a hit or a La Brea miss.
// A body parser that sets ctx.request.rawBody (koa-bodyparser, @koa/bodyparser) gives the body
// bytes as received.

import type { Seep, SeepConfig } from './index.js';

type Middleware = (ctx: any, next: () => Promise<unknown>) => unknown;

/**
 * The miss hook. A route miss is status 404 with no body and no status set by the app. When the
 * package is off, or La Brea has no answer, it leaves ctx as it is and Koa sends its own 404.
 */
export declare function seep(config?: SeepConfig | Seep): (ctx: any, next: () => Promise<unknown>) => Promise<void>;

/**
 * The fallback hook: wraps the app's catch-all (SPA shell) middleware. An error from the middleware
 * is thrown again after the hold.
 */
export declare function fallback(handler: Middleware, config?: SeepConfig | Seep): (ctx: any, next: () => Promise<unknown>) => Promise<unknown>;
