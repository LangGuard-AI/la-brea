// labrea-seep/express: Express 4 and 5.
//   app.use(seep());                 after the routes, before the error handler
//   app.use(fallback(sendShell));    fallback-hook form, in place of the SPA shell handler
// The tag is in res.locals.seep. On a miss, next() gives finalhandler's 404 as before.

import { nodeAdapter } from './shared.js';

export { keepRaw } from '../body.js';

const adapter = nodeAdapter({
  name: 'express',
  tag: (_req, res, t) => {
    if (res.locals && typeof res.locals === 'object') res.locals.seep = t;
    else res.locals = { seep: t };
  },
  // baitEtag auto: Express's res.json() adds an ETag unless the app turns the etag setting off.
  jsonEtag: (req) => {
    try {
      return Boolean(req.app?.get?.('etag'));
    } catch {
      return false;
    }
  },
  app: (req) => {
    let a = req.app;
    while (a && a.parent) a = a.parent; // a mounted sub-app: the top app
    return a;
  },
});

/**
 * The miss hook. No argument: the default instance from the SEEP_* variables.
 * @type {(config?: import('../core.js').Seep | Record<string, unknown>) => (req: any, res: any, next: (err?: unknown) => void) => void}
 */
export const seep = adapter.seep;

/**
 * The fallback hook: wraps the app's catch-all (SPA shell) handler.
 * @type {(handler: Function, config?: import('../core.js').Seep | Record<string, unknown>) => (req: any, res: any, next: (err?: unknown) => void) => unknown}
 */
export const fallback = adapter.fallback;
