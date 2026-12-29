// labrea-seep/hono: Hono 4 and 5, on the Node.js server (@hono/node-server), Deno.serve and
// Bun.serve.
//   app.notFound(seep());                    Hono's default 404 is the native 404
//   app.notFound(seep(appNotFound));         keeps the app's own not-found handler
//   app.all('*', fallback(shellHandler));    fallback-hook form, in place of the shell handler
// The tag (bait, sink or miss) is in c.get('seep') after a hit or a La Brea miss.

import type { Seep, SeepConfig } from './index.js';

type Handler = (c: any, next?: () => Promise<void>) => Response | Promise<Response | void> | void;

/** The connection info of a Hono helper, for example getConnInfo from 'hono/bun'. */
type GetConnInfo = (c: any) => { remote?: { address?: string } } | undefined;

/**
 * The adapter options. getConnInfo overrides the socket peer that the adapter reads from c.env
 * (incoming.socket on the Node.js server, the handler info on Deno.serve, requestIP() on Bun.serve).
 */
export type HonoSeepConfig = SeepConfig & { getConnInfo?: GetConnInfo };

/**
 * The miss hook for app.notFound(). No handler: a miss gets Hono's default 404
 * (c.text('404 Not Found', 404)). With a handler: a miss gets that handler's answer.
 */
export declare function seep(config?: HonoSeepConfig | Seep): (c: any) => Response | Promise<Response>;
export declare function seep(appNotFound: Handler, config?: HonoSeepConfig | Seep): (c: any) => Response | Promise<Response>;

/**
 * The fallback hook: wraps the app's catch-all (SPA shell) handler. An error from the handler is
 * thrown again after the hold, so app.onError() runs as before.
 */
export declare function fallback(handler: Handler, config?: HonoSeepConfig | Seep): (c: any, next: () => Promise<void>) => Promise<Response | void>;
