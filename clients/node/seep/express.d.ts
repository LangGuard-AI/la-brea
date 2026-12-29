// labrea-seep/express: Express 4 and 5.
//   app.use(seep());                 after the routes, before the error handler
//   app.use(fallback(sendShell));    fallback-hook form, in place of the shell handler
//   express.json({ verify: keepRaw })   optional: forward the body bytes as received
// The tag (bait, sink or miss) is in res.locals.seep after a hit or a La Brea miss.

import type { Seep, SeepConfig } from './index.js';

export { keepRaw } from './index.js';

type Middleware = (req: any, res: any, next: (err?: unknown) => void) => void;

/**
 * The miss hook. No argument: the default instance from the SEEP_* variables. When the package is
 * off, or La Brea has no answer, it calls next() and the app's own 404 answers with its own bytes.
 */
export declare function seep(config?: SeepConfig | Seep): Middleware;

/**
 * The fallback hook: wraps the app's catch-all (SPA shell) handler. A client route or a real user
 * gets the handler at once; a suspect gets a La Brea hit, or the handler after the hold. An error
 * from the handler goes to next(err).
 */
export declare function fallback(handler: Middleware, config?: SeepConfig | Seep): Middleware;
