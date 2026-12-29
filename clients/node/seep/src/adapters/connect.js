// labrea-seep/connect: Connect 3.
//   app.use(seep());                 last
//   app.use(fallback(sendShell));    fallback-hook form, in place of the SPA shell handler
// The tag is in res.seep. On a miss, next() gives Connect's default 404 as before.

import { nodeAdapter } from './shared.js';

export { keepRaw } from '../body.js';

const adapter = nodeAdapter({
  name: 'connect',
  tag: (_req, res, t) => {
    res.seep = t;
  },
  jsonEtag: () => false, // Connect has no JSON send of its own, so JSON bait gets no ETag
  app: () => null, // Connect has no route table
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
