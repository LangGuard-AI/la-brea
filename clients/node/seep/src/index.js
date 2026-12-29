// labrea-seep: relay route misses of a web app to La Brea (the "404 seep").
// The framework adapters are in the subpaths: labrea-seep/express, /connect, /koa, /hono.

export { createSeep, defaultSeep, resolveSeep, Seep, headerGetter } from './core.js';
export { keepRaw, rawBodyOf } from './body.js';
export { VERSION } from './config.js';
