// Live route snapshots (design section 12, "Route snapshot"): one helper per framework reads the
// routes the app serves. Catch-all middleware and the SPA catch-all ("*", "/*") are dropped; a
// method handler such as GET /files/* stays. Patterns use the ledger syntax: exact segments,
// ":param" segments and a trailing "/*".

/**
 * @typedef {object} SnapshotRoute
 * @property {string} pattern
 * @property {string[]} methods uppercase method names, sorted; ["*"] means any method
 */

/**
 * @typedef {object} Snapshot
 * @property {SnapshotRoute[]} routes sorted by pattern
 * @property {string[]} notes routes the helper could not read (regular expressions, mounted apps)
 */

import { METHODS } from 'node:http';

/** @typedef {'auto' | 'express4' | 'p2r8' | 'hono'} Syntax */

/** The methods of this runtime's HTTP parser: a route that has them all takes any method. */
const ALL_METHODS = METHODS;

const NAME = '[A-Za-z0-9_$]+';
const PARAM_CONSTRAINT = new RegExp(`^(:${NAME})\\([^)]*\\)([*+?]?)$`);
const HONO_CONSTRAINT = new RegExp(`(:${NAME})\\{[^}]*\\}`, 'g');
const STAR_SEGMENT = new RegExp(`^(\\*|\\*${NAME}|\\*\\*|\\(\\.\\*\\)|:${NAME}[*+])$`);

/**
 * Expands optional parts: path-to-regexp 8 brace groups ("/users{/:id}") and optional ":name?"
 * segments. Each optional part gives a pattern with it and one without it.
 * @param {string} p
 * @param {Syntax} syntax
 * @param {number} [depth]
 * @returns {string[]}
 */
function expand(p, syntax, depth = 0) {
  if (depth > 8) return [p];
  if (syntax !== 'express4' && syntax !== 'hono') {
    const m = /\{([^{}]*)\}/.exec(p);
    if (m) {
      const before = p.slice(0, m.index);
      const after = p.slice(m.index + m[0].length);
      return [...expand(before + after, syntax, depth + 1), ...expand(before + m[1] + after, syntax, depth + 1)];
    }
  }
  if (syntax !== 'p2r8') {
    const o = new RegExp(`/:(${NAME})(\\([^)]*\\))?\\?(?=/|$)`).exec(p);
    if (o) {
      const before = p.slice(0, o.index);
      const after = p.slice(o.index + o[0].length);
      return [...expand(before + after, syntax, depth + 1), ...expand(`${before}/:${o[1]}${after}`, syntax, depth + 1)];
    }
  }
  return [p];
}

/**
 * Maps one expanded path to the ledger syntax: parameter constraints are removed, a trailing
 * wildcard becomes "/*", repeated and trailing slashes go.
 * @param {string} p
 * @returns {{ pattern: string, mid: boolean }}
 */
function finish(p) {
  const segs = p.split('/').slice(1).filter((s) => s !== '');
  /** @type {string[]} */
  const out = [];
  let mid = false;
  for (let i = 0; i < segs.length; i++) {
    const s = segs[i].replace(PARAM_CONSTRAINT, '$1$2');
    if (STAR_SEGMENT.test(s)) {
      out.push('*');
      if (i < segs.length - 1) mid = true;
      else break;
      continue;
    }
    out.push(s);
  }
  return { pattern: '/' + out.join('/'), mid };
}

/**
 * Normalizes a route path of a framework to ledger patterns. A catch-all ("*", "/*", "/{*splat}",
 * "/:pathMatch(.*)*") gives { catchAll: true } and no patterns: the whole route is dropped.
 * @param {unknown} text
 * @param {Syntax} [syntax]
 * @returns {{ patterns: string[], catchAll: boolean, note?: string }}
 */
export function normalizePattern(text, syntax = 'auto') {
  if (typeof text !== 'string') return { patterns: [], catchAll: false, note: 'not a string path' };
  let t = text.trim();
  if (t === '*' || t === '**' || t === '(.*)') return { patterns: [], catchAll: true };
  if (syntax === 'hono' || syntax === 'auto') t = t.replace(HONO_CONSTRAINT, '$1');
  if (!t.startsWith('/')) {
    if (syntax === 'auto' && t !== '') t = '/' + t; // a client router path without the leading slash
    else return { patterns: [], catchAll: false, note: `${JSON.stringify(text)} is not a path` };
  }
  const variants = expand(t, syntax).map(finish);
  if (variants.some((v) => v.pattern === '/*')) return { patterns: [], catchAll: true };
  const all = new Set(variants.map((v) => v.pattern));
  // A trailing "/*" also matches the path without it ("/files/{*path}" gives "/files/*" only).
  const patterns = [...all].filter((p) => !all.has(p.replace(/\/$/, '') + '/*'));
  const mid = variants.some((v) => v.mid);
  return mid ? { patterns, catchAll: false, note: `${JSON.stringify(text)} has a wildcard before its last segment` } : { patterns, catchAll: false };
}

/**
 * Normalizes a method list: uppercase, "ALL" and "_ALL" become "*", HEAD goes when GET is there
 * (every framework answers HEAD for a GET route).
 * @param {Iterable<string>} methods
 * @returns {string[]}
 */
export function normalizeMethods(methods) {
  const set = new Set();
  for (const m of methods) {
    const u = String(m).trim().toUpperCase();
    if (u === '') continue;
    set.add(u === 'ALL' || u === '_ALL' ? '*' : u);
  }
  if (set.has('*')) return ['*'];
  if (set.has('GET')) set.delete('HEAD');
  return [...set].sort();
}

/** Collects routes by pattern and merges their methods. */
class Collector {
  constructor() {
    /** @type {Map<string, Set<string>>} */
    this.map = new Map();
    /** @type {string[]} */
    this.notes = [];
  }

  /**
   * @param {unknown} path
   * @param {Iterable<string>} methods
   * @param {Syntax} syntax
   * @param {string} [where] for notes
   */
  add(path, methods, syntax, where = '') {
    const n = normalizePattern(path, syntax);
    if (n.note) this.notes.push(`${where}${n.note}`);
    if (n.catchAll) return;
    const ms = normalizeMethods(methods);
    if (ms.length === 0) return;
    for (const p of n.patterns) {
      let set = this.map.get(p);
      if (!set) {
        set = new Set();
        this.map.set(p, set);
      }
      for (const m of ms) set.add(m);
    }
  }

  /** @returns {Snapshot} */
  result() {
    const routes = [...this.map.entries()]
      .map(([pattern, set]) => ({ pattern, methods: normalizeMethods(set) }))
      .sort((a, b) => (a.pattern < b.pattern ? -1 : a.pattern > b.pattern ? 1 : 0));
    return { routes, notes: [...new Set(this.notes)] };
  }
}

/**
 * Joins a mount path and a route path.
 * @param {string} base
 * @param {string} path
 */
export function joinPath(base, path) {
  if (!base || base === '/') return path;
  if (path === '' || path === '/') return base;
  if (path === '*') return base.replace(/\/+$/, '') + '/*';
  return base.replace(/\/+$/, '') + '/' + path.replace(/^\/+/, '');
}

// ---- Express 4 and 5 ------------------------------------------------------------------------

/**
 * The mount path of an Express 4 router layer, decoded from its path-to-regexp 0.1 expression.
 * @param {any} layer
 * @returns {string | null} null when it cannot be decoded
 */
function express4Mount(layer) {
  /** @type {RegExp & { fast_slash?: boolean, fast_star?: boolean }} */
  const re = layer.regexp;
  if (!(re instanceof RegExp)) return null;
  if (re.fast_slash) return '';
  if (re.fast_star) return '*';
  let src = re.source.replace(/^\^/, '').replace(/\\\/\?\(\?=\\\/\|\$\)$/, '').replace(/\(\?=\\\/\|\$\)$/, '');
  let i = 0;
  const keys = Array.isArray(layer.keys) ? layer.keys : [];
  /** @param {string} lead @param {string | undefined} opt */
  const param = (lead, opt) => {
    const k = keys[i++];
    return lead + ':' + (k && k.name !== undefined ? String(k.name) : 'param') + (opt ? '?' : '');
  };
  // path-to-regexp 0.1.x writes a parameter as (?:\/([^/]+?)) (0.1.10 and later) or
  // \/(?:([^\/]+?)) (before); a trailing ? makes it optional.
  src = src.replace(/\(\?:\\\/\(\[\^\\?\/\]\+\?\)\)(\?)?/g, (_m, opt) => param('/', opt));
  src = src.replace(/\(\?:\(\[\^\\?\/\]\+\?\)\)(\?)?/g, (_m, opt) => param('', opt));
  src = src.replace(/\\(.)/g, '$1');
  if (/[\\()[\]{}+|^$]/.test(src)) return null;
  return src;
}

/**
 * The mount path of an Express router layer (Express 4 or 5).
 * @param {any} layer
 * @returns {{ path: string | null, syntax: Syntax }}
 */
function mountOf(layer) {
  if ('rawPath' in layer) {
    const p = layer.rawPath;
    if (typeof p === 'string') return { path: p === '/' ? '' : p, syntax: 'p2r8' };
    return { path: null, syntax: 'p2r8' };
  }
  if (layer.regexp instanceof RegExp) return { path: express4Mount(layer), syntax: 'express4' };
  return { path: null, syntax: 'p2r8' };
}

/**
 * The router stack of an Express app or router.
 * @param {any} app
 * @returns {any[] | null}
 */
function expressStack(app) {
  if (!app) return null;
  if (Array.isArray(app.stack)) return app.stack; // a Router
  if (app._router && Array.isArray(app._router.stack)) return app._router.stack; // Express 4
  try {
    const r = app.router; // Express 5 (Express 4 throws here)
    if (r && Array.isArray(r.stack)) return r.stack;
  } catch {
    // Express 4 without routes
  }
  return null;
}

/**
 * Walks an Express 4 or 5 app or router: route layers, and routers mounted with use() (nested
 * too), with their mount paths. Middleware layers are dropped. A mounted Express app (app.use(path,
 * subApp)) cannot be read from the parent; it gives a note.
 * @param {any} app an Express app or express.Router()
 * @returns {Snapshot}
 */
export function snapshotExpress(app) {
  const c = new Collector();
  const top = expressStack(app);
  if (!top) {
    c.notes.push('express: the app has no router stack');
    return c.result();
  }
  /** @param {any[]} stack @param {string} base @param {Syntax} syntax @param {number} depth */
  const walk = (stack, base, syntax, depth) => {
    if (depth > 32) return;
    for (const layer of stack) {
      if (!layer) continue;
      const route = layer.route;
      if (route) {
        let methods = Object.keys(route.methods ?? {}).filter((m) => route.methods[m]);
        // Express 5 route.all() sets every method; Express 4 sets _all.
        if (methods.length >= ALL_METHODS.length && ALL_METHODS.every((m) => route.methods[m.toLowerCase()])) methods = ['*'];
        const paths = Array.isArray(route.path) ? route.path.flat(Infinity) : [route.path];
        const rsyntax = 'rawPath' in layer || syntax === 'p2r8' ? 'p2r8' : 'express4';
        for (const p of paths) {
          if (p instanceof RegExp) {
            c.notes.push(`express: the route ${String(p)} is a regular expression; list it in "routes"`);
            continue;
          }
          c.add(typeof p === 'string' ? joinPath(base, p) : p, methods, rsyntax, 'express: ');
        }
        continue;
      }
      const h = layer.handle;
      if (h && Array.isArray(h.stack)) {
        const m = mountOf(layer);
        if (m.path === null) {
          c.notes.push('express: a router is mounted on a path that cannot be read (a regular expression); list its routes in "routes"');
          continue;
        }
        if (m.path === '*') continue;
        walk(h.stack, joinPath(base, m.path), m.syntax, depth + 1);
        continue;
      }
      if (h && h.name === 'mounted_app') {
        const m = mountOf(layer);
        c.notes.push(`express: an app mounted at ${m.path || '/'} cannot be read from the parent app; list its routes in "routes"`);
      }
    }
  };
  walk(top, '', 'express4', 0);
  return c.result();
}

// ---- Connect and declared lists ---------------------------------------------------------------

/**
 * Reads a declared route list: "GET /x", "GET,POST /x", "/x" (any method), or
 * { path, methods } / { path, method } objects.
 * @param {ReadonlyArray<unknown>} list
 * @param {{ defaultMethods?: string[] }} [o]
 * @returns {Snapshot}
 */
export function declaredRoutes(list, o = {}) {
  const c = new Collector();
  const def = o.defaultMethods ?? ['*'];
  if (!Array.isArray(list)) {
    c.notes.push('routes: the declared list is not a list');
    return c.result();
  }
  for (const e of list) {
    if (typeof e === 'string') {
      const m = /^\s*([A-Za-z*,]+)\s+(\S+)\s*$/.exec(e);
      if (m) c.add(m[2], m[1].split(','), 'auto', 'routes: ');
      else c.add(e.trim(), def, 'auto', 'routes: ');
    } else if (e && typeof e === 'object') {
      const r = /** @type {Record<string, unknown>} */ (e);
      const methods = Array.isArray(r.methods) ? r.methods.map(String) : typeof r.method === 'string' ? [r.method] : def;
      c.add(r.path, methods, 'auto', 'routes: ');
    } else {
      c.notes.push(`routes: ${JSON.stringify(e)} is not a route`);
    }
  }
  return c.result();
}

/**
 * Connect has no route table: the snapshot is a declared list.
 * @param {ReadonlyArray<unknown>} list
 * @returns {Snapshot}
 */
export function snapshotConnect(list) {
  return declaredRoutes(list);
}

// ---- Koa (@koa/router, koa-router) -----------------------------------------------------------

/**
 * @param {any} x
 * @returns {boolean}
 */
function isKoaRouter(x) {
  return Boolean(x && typeof x === 'object' && Array.isArray(x.stack) && typeof x.routes === 'function');
}

/**
 * Reads the routes of @koa/router (or koa-router) instances. The argument is a Koa app (its
 * middleware is searched for router.routes()), a router, or a list of routers. Layer paths already
 * carry the router prefix and the mount path of nested routers.
 * @param {any} source
 * @returns {Snapshot}
 */
export function snapshotKoa(source) {
  const c = new Collector();
  /** @type {any[]} */
  const routers = [];
  const list = Array.isArray(source) ? source : [source];
  for (const x of list) {
    if (isKoaRouter(x)) routers.push(x);
    else if (x && Array.isArray(x.middleware)) {
      for (const mw of x.middleware) if (mw && isKoaRouter(mw.router)) routers.push(mw.router);
    } else if (x && isKoaRouter(x.router)) routers.push(x.router);
  }
  if (routers.length === 0) c.notes.push('koa: no @koa/router instance found; give the router, or list the routes in "routes"');
  for (const r of [...new Set(routers)]) {
    const all = normalizeMethods(Array.isArray(r.methods) ? r.methods : []);
    for (const layer of r.stack) {
      const methods = Array.isArray(layer?.methods) ? layer.methods : [];
      if (methods.length === 0) continue; // router.use() middleware
      if (!(typeof layer.path === 'string')) {
        c.notes.push(`koa: the route ${String(layer.path)} is a regular expression; list it in "routes"`);
        continue;
      }
      const ms = normalizeMethods(methods);
      const any = all.length > 1 && all.every((m) => ms.includes(m));
      c.add(layer.path, any ? ['*'] : ms, 'p2r8', 'koa: ');
    }
  }
  return c.result();
}

// ---- Hono ---------------------------------------------------------------------------------------

/**
 * Reads app.routes of a Hono app (the same on every Hono server adapter). Hono lists middleware
 * as method ALL; an ALL entry on a wildcard path or with a (c, next) handler is middleware and is
 * dropped. Method handlers stay, GET /files/* included.
 * @param {any} app
 * @returns {Snapshot}
 */
export function snapshotHono(app) {
  const c = new Collector();
  const routes = app && Array.isArray(app.routes) ? app.routes : null;
  if (!routes) {
    c.notes.push('hono: the app has no routes list');
    return c.result();
  }
  for (const r of routes) {
    if (!r || typeof r.path !== 'string') continue;
    const method = String(r.method ?? '').toUpperCase();
    if (method === 'ALL') {
      const isMiddleware = typeof r.handler === 'function' && r.handler.length >= 2;
      if (isMiddleware || /\*$/.test(r.path)) continue;
    }
    c.add(r.path, [method], 'hono', 'hono: ');
  }
  return c.result();
}

// ---- detection and client routes ----------------------------------------------------------------

/**
 * The framework of an app object, from its shape.
 * @param {any} app
 * @returns {'express' | 'koa' | 'hono' | null}
 */
export function detectFramework(app) {
  if (!app) return null;
  if (Array.isArray(app.routes) && typeof app.fetch === 'function') return 'hono';
  if (isKoaRouter(app) || (Array.isArray(app) && app.every(isKoaRouter))) return 'koa';
  if (typeof app === 'object' && Array.isArray(app.middleware) && typeof app.callback === 'function') return 'koa';
  if (typeof app === 'function' && (typeof app.handle === 'function' || Array.isArray(app.stack))) return 'express';
  return null;
}

/**
 * The live server routes of an app: Express, Koa (with @koa/router) or Hono.
 * @param {any} app
 * @param {'express' | 'koa' | 'hono' | 'connect'} [framework] default: detected from the app
 * @returns {Snapshot}
 */
export function snapshotApp(app, framework) {
  const f = framework ?? detectFramework(app);
  switch (f) {
    case 'express':
      return snapshotExpress(app);
    case 'koa':
      return snapshotKoa(app);
    case 'hono':
      return snapshotHono(app);
    case 'connect':
      return { routes: [], notes: ['connect: there is no route table; list the routes in "routes"'] };
    default:
      return { routes: [], notes: ['the app is not an Express, Koa or Hono app; list the routes in "routes"'] };
  }
}

/**
 * Flattens client router route configs to patterns: strings, or route objects with path and
 * children (react-router route objects, vue-router getRoutes(), the Angular Router config).
 * Relative child paths join their parent; index routes take the parent path; catch-alls ("*",
 * "**", "/:pathMatch(.*)*") are dropped.
 * @param {unknown} routes
 * @returns {Snapshot}
 */
export function flattenClientRoutes(routes) {
  /** @type {unknown[]} */
  const paths = [];
  /** @param {unknown} list @param {string} base @param {number} depth */
  const walk = (list, base, depth) => {
    if (!Array.isArray(list) || depth > 32) return;
    for (const r of list) {
      if (typeof r === 'string') {
        paths.push(r.startsWith('/') ? r : joinPath(base, r));
        continue;
      }
      if (!r || typeof r !== 'object') continue;
      const o = /** @type {Record<string, unknown>} */ (r);
      const p = typeof o.path === 'string' ? o.path : undefined;
      const full = p === undefined || p === '' ? base : p.startsWith('/') ? p : joinPath(base, p);
      if (p !== undefined || o.index === true) paths.push(full === '' ? '/' : full);
      if (Array.isArray(o.children)) walk(o.children, full, depth + 1);
    }
  };
  walk(routes, '', 0);
  return declaredRoutes(paths.map((p) => ({ path: p === '' ? '/' : p, methods: ['GET'] })));
}
