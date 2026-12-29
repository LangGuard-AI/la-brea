// The config module the seep-routes CLI reads: seep-routes.config.js (or .mjs) in the app root.
// Its shape is in routes.d.ts (SeepRoutesConfig).

import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { LEDGER_FILE, EMIT_FILE } from './ledger.js';
import { parseReleaseSource } from './release.js';
import { snapshotApp, declaredRoutes, flattenClientRoutes } from './snapshot.js';

/** The config file names the CLI looks for, in this order. */
export const CONFIG_FILES = Object.freeze(['seep-routes.config.js', 'seep-routes.config.mjs']);

const FRAMEWORKS = ['express', 'connect', 'koa', 'hono'];

/**
 * @typedef {object} RoutesConfig
 * @property {string} file
 * @property {string} dir the app root: the folder of the config file
 * @property {unknown} app
 * @property {'express' | 'connect' | 'koa' | 'hono' | undefined} framework
 * @property {unknown[] | undefined} routes
 * @property {unknown} clientRoutes
 * @property {string} ledger
 * @property {string} emit
 * @property {import('./release.js').ReleaseSource} release
 */

/**
 * @param {unknown} x
 * @returns {boolean} true for an app or router object (an Express app is a function too)
 */
function isAppObject(x) {
  if (!x) return false;
  const o = /** @type {any} */ (x);
  return typeof o.use === 'function' || Array.isArray(o.stack) || Array.isArray(o.routes) || Array.isArray(o.middleware);
}

/**
 * A value, or what a factory function (sync or async) returns.
 * @param {unknown} v
 */
async function resolveValue(v) {
  if (typeof v === 'function' && !isAppObject(v)) return await /** @type {() => unknown} */ (v)();
  return await v;
}

/**
 * Loads the config module.
 * @param {string} cwd
 * @param {string} [file] a config file path (--config)
 * @returns {Promise<RoutesConfig>}
 */
export async function loadConfig(cwd, file) {
  let found;
  if (file) {
    found = path.resolve(cwd, file);
    if (!fs.existsSync(found)) throw new Error(`the config file ${found} does not exist`);
  } else {
    found = CONFIG_FILES.map((f) => path.join(cwd, f)).find((f) => fs.existsSync(f));
    if (!found) throw new Error(`no ${CONFIG_FILES.join(' or ')} in ${cwd}`);
  }
  const mod = await import(pathToFileURL(found).href);
  const c = /** @type {Record<string, unknown>} */ (mod.default ?? mod);
  if (!c || typeof c !== 'object') throw new Error(`${found} exports no config object`);
  if (c.framework !== undefined && !FRAMEWORKS.includes(/** @type {string} */ (c.framework))) throw new Error(`framework: give one of ${FRAMEWORKS.join(', ')}`);
  if (c.routes !== undefined && !Array.isArray(c.routes)) throw new Error('routes is not a list');
  if (c.app === undefined && c.routes === undefined && c.clientRoutes === undefined) throw new Error(`${found} gives no app, routes or clientRoutes`);
  for (const k of ['ledger', 'emit']) {
    if (c[k] !== undefined && (typeof c[k] !== 'string' || c[k] === '')) throw new Error(`${k} is not a file name`);
  }
  const dir = path.dirname(found);
  return {
    file: found,
    dir,
    app: c.app,
    framework: /** @type {RoutesConfig['framework']} */ (c.framework),
    routes: /** @type {unknown[] | undefined} */ (c.routes),
    clientRoutes: c.clientRoutes,
    ledger: path.resolve(dir, /** @type {string} */ (c.ledger ?? LEDGER_FILE)),
    emit: path.resolve(dir, /** @type {string} */ (c.emit ?? EMIT_FILE)),
    release: parseReleaseSource(c.release),
  };
}

/**
 * The current routes of the config: the app's live server routes plus the declared routes
 * (origin server), and the client routes (origin client, GET).
 * @param {RoutesConfig} cfg
 * @returns {Promise<{ live: import('./ledger.js').LiveRoute[], notes: string[], hasClientRoutes: boolean }>}
 */
export async function currentRoutes(cfg) {
  /** @type {import('./ledger.js').LiveRoute[]} */
  const live = [];
  /** @type {string[]} */
  const notes = [];
  /** @type {Map<string, Set<string>>} */
  const server = new Map();
  /** @param {import('./snapshot.js').Snapshot} s */
  const addServer = (s) => {
    notes.push(...s.notes);
    for (const r of s.routes) {
      const set = server.get(r.pattern) ?? new Set();
      for (const m of r.methods) set.add(m);
      server.set(r.pattern, set);
    }
  };
  if (cfg.app !== undefined) {
    const app = await resolveValue(cfg.app);
    if (cfg.framework !== 'connect') addServer(snapshotApp(app, cfg.framework));
  }
  if (cfg.routes !== undefined) addServer(declaredRoutes(cfg.routes));
  for (const [pattern, set] of server) {
    const methods = set.has('*') ? ['*'] : [...set].sort();
    live.push({ pattern, methods, origin: 'server' });
  }
  const hasClientRoutes = cfg.clientRoutes !== undefined;
  if (hasClientRoutes) {
    const list = await resolveValue(cfg.clientRoutes);
    const s = flattenClientRoutes(list);
    notes.push(...s.notes);
    for (const r of s.routes) live.push({ pattern: r.pattern, methods: r.methods, origin: 'client' });
  }
  return { live, notes: [...new Set(notes)], hasClientRoutes };
}
