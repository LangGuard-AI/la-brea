// seep-routes backfill (design section 14, "Route history", D18 and D19): a one-time step that a
// person runs and reviews. It is not a CI step. It finds past routes that are not live:
// - a static scan of the source at each release tag of the last N days (route declarations);
// - access-log paths that returned 2xx to a signed-in user in the same window.
// It writes a review file and changes nothing else. "backfill --apply" adds the rows that the
// reviewer accepted to the ledger as retired rows.

import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import zlib from 'node:zlib';
import { execFileSync, spawn } from 'node:child_process';
import { normalizePattern, normalizeMethods } from './snapshot.js';
import { parseLedger, readLedger, formatLedger } from './ledger.js';
import { canonicalTarget, compilePattern, matchPattern, MAX_TARGET } from '../scope.js';

/** The review file that backfill writes, in the folder of the config file. */
export const BACKFILL_FILE = 'seep-routes.backfill.json';
/** The default window, in days. */
export const BACKFILL_DAYS = 180;
/** The static scan skips a source file larger than this. */
export const MAX_SOURCE_BYTES = 1024 * 1024;
/** The log reader skips a line longer than this. */
export const MAX_LOG_LINE = 64 * 1024;

const DATE = /^(\d{4})-(\d{2})-(\d{2})$/;
const SOURCE_EXT = new Set(['.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.jsx', '.tsx']);
const SKIP_DIRS = new Set(['node_modules', 'dist', 'build', 'coverage', 'test', 'tests', '__tests__']);
const TEST_FILE = /\.(?:test|spec)\./;
/** Static files: the log step leaves them out (hashed bundle names change on each release). */
const ASSET = /\.(?:js|mjs|cjs|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|otf|eot)$/i;
const ID_SEGMENT = /^(?:\d+|[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}|[0-9A-Fa-f]{16,})$/;
/** A generated id (cuid, ULID, nanoid): 20 or more letters, digits, "_" and "-", with a letter and a digit. */
const LONG_ID = /^(?=[\w-]*[A-Za-z])(?=[\w-]*\d)[\w-]{20,}$/;
const ID_EXT = /^(.+)\.[A-Za-z0-9]{1,5}$/;
/** The decided-path cache of the log step holds at most this many paths. */
const PATH_CACHE = 100000;
/** The log step makes at most this many log rows; the summary says when it reached the cap. */
export const MAX_LOG_ROWS = 5000;

// ---- dates ----------------------------------------------------------------------------------------

/**
 * Adds days to a YYYY-MM-DD date (UTC).
 * @param {string} date
 * @param {number} days
 * @returns {string}
 */
export function addDays(date, days) {
  const m = DATE.exec(date);
  if (!m) throw new Error(`${JSON.stringify(date)} is not a YYYY-MM-DD date`);
  return new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]) + days)).toISOString().slice(0, 10);
}

/**
 * The UTC date of a time in ms, or null when the time is not valid.
 * @param {number} ms
 * @returns {string | null}
 */
function msDate(ms) {
  if (!Number.isFinite(ms) || Math.abs(ms) > 8.64e15) return null;
  return new Date(ms).toISOString().slice(0, 10);
}

/**
 * The UTC date of a git raw date ("1700000000 +0100"), as the release source reads it.
 * @param {string} raw
 * @returns {string | null}
 */
function rawDate(raw) {
  const t = raw.trim();
  return t === '' ? null : msDate(Number(t.split(/\s+/)[0]) * 1000);
}

// ---- static scan of one source file ---------------------------------------------------------------

const KEYWORDS = new Set(['return', 'typeof', 'case', 'do', 'else', 'in', 'of', 'new', 'delete', 'void', 'throw', 'yield', 'await', 'instanceof']);

/** @param {number} c */
const isIdent = (c) => (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a) || c === 0x5f || c === 0x24 || c > 0x7f;

/**
 * The index after a quoted string that starts at i. A string ends at its quote or at a newline.
 * @param {string} t
 * @param {number} i
 */
function endOfString(t, i) {
  const q = t[i];
  for (let j = i + 1; j < t.length; j++) {
    const c = t[j];
    if (c === '\\') j++;
    else if (c === q) return j + 1;
    else if (c === '\n') return j;
  }
  return t.length;
}

/**
 * The index after a regular expression literal that starts at i. It ends at a newline.
 * @param {string} t
 * @param {number} i
 */
function endOfRegex(t, i) {
  let cls = false;
  for (let j = i + 1; j < t.length; j++) {
    const c = t[j];
    if (c === '\\') j++;
    else if (c === '\n') return j;
    else if (cls) {
      if (c === ']') cls = false;
    } else if (c === '[') cls = true;
    else if (c === '/') {
      let k = j + 1;
      while (k < t.length && isIdent(t.charCodeAt(k))) k++;
      return k;
    }
  }
  return t.length;
}

/**
 * The index after a template literal that starts at i (the backtick).
 * @param {string} t
 * @param {number} i
 */
function endOfTemplate(t, i) {
  for (let j = i + 1; j < t.length; j++) {
    const c = t[j];
    if (c === '\\') j++;
    else if (c === '`') return j + 1;
    else if (c === '$' && t[j + 1] === '{') {
      const e = skipBalanced(t, j + 1);
      if (e < 0) return t.length;
      j = e - 1;
    }
  }
  return t.length;
}

/**
 * The index after the bracket that closes the one at open ("(", "[" or "{"), or -1.
 * @param {string} t
 * @param {number} open
 */
function skipBalanced(t, open) {
  let depth = 0;
  const limit = Math.min(t.length, open + 256 * 1024);
  for (let i = open; i < limit; i++) {
    const c = t[i];
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') {
      depth--;
      if (depth === 0) return i + 1;
    } else if (c === '"' || c === "'") i = endOfString(t, i) - 1;
    else if (c === '`') i = endOfTemplate(t, i) - 1;
  }
  return -1;
}

/**
 * The source with its comments replaced by spaces (newlines stay). Strings, template literals and
 * regular expression literals are kept as they are. A "/" after an operator, an opening bracket
 * or a keyword starts a regular expression; after a name or a closing bracket it is a division.
 * @param {string} s
 * @returns {string}
 */
export function blankComments(s) {
  const n = s.length;
  /** @type {string[]} */
  const parts = [];
  let last = 0;
  /** @param {number} a @param {number} b */
  const blank = (a, b) => {
    parts.push(s.slice(last, a), s.slice(a, b).replace(/[^\n]/g, ' '));
    last = b;
  };
  /** @type {number[]} brace depth inside each open "${" */
  const depth = [];
  let inTemplate = false;
  let regexOk = true;
  let lastSig = '';
  let i = 0;
  while (i < n) {
    const c = s[i];
    if (inTemplate) {
      if (c === '\\') i += 2;
      else if (c === '`') {
        inTemplate = false;
        regexOk = false;
        lastSig = 'a';
        i++;
      } else if (c === '$' && s[i + 1] === '{') {
        depth.push(0);
        inTemplate = false;
        regexOk = true;
        i += 2;
      } else i++;
      continue;
    }
    const code = s.charCodeAt(i);
    if (isIdent(code)) {
      let j = i + 1;
      while (j < n && isIdent(s.charCodeAt(j))) j++;
      regexOk = KEYWORDS.has(s.slice(i, j));
      lastSig = 'a';
      i = j;
      continue;
    }
    if (c === '/' && s[i + 1] === '/') {
      let j = s.indexOf('\n', i);
      if (j < 0) j = n;
      blank(i, j);
      i = j;
      continue;
    }
    if (c === '/' && s[i + 1] === '*') {
      const j0 = s.indexOf('*/', i + 2);
      const j = j0 < 0 ? n : j0 + 2;
      blank(i, j);
      i = j;
      continue;
    }
    if (c === '"' || c === "'") {
      i = endOfString(s, i);
      regexOk = false;
      lastSig = 'a';
      continue;
    }
    if (c === '`') {
      inTemplate = true;
      i++;
      continue;
    }
    if (c === '/') {
      // "</" and "/>" are JSX tags, not regular expressions.
      if (regexOk && lastSig !== '<' && s[i + 1] !== '>') {
        i = endOfRegex(s, i);
        regexOk = false;
      } else {
        regexOk = true;
        i++;
      }
      lastSig = '/';
      continue;
    }
    if (c === '{') {
      if (depth.length) depth[depth.length - 1]++;
    } else if (c === '}' && depth.length) {
      if (depth[depth.length - 1] === 0) {
        depth.pop();
        inTemplate = true;
        i++;
        continue;
      }
      depth[depth.length - 1]--;
    }
    if (c === ')' || c === ']') regexOk = false;
    else if (c !== ' ' && c !== '\t' && c !== '\n' && c !== '\r') regexOk = true;
    if (c !== ' ' && c !== '\t' && c !== '\n' && c !== '\r') lastSig = c;
    i++;
  }
  parts.push(s.slice(last));
  return parts.join('');
}

// A string literal: '...', "..." or a template literal with no "${" (groups: single, double, template).
const LIT = /(?:'((?:[^'\\\n]|\\.)*)'|"((?:[^"\\\n]|\\.)*)"|`((?:[^`\\$]|\\[\s\S]|\$(?!\{))*)`)/.source;
const VERBS = 'get|post|put|patch|delete|del|options|head|all';
// A TypeScript type argument list can come before the call: app.get<{ Params: P }>('/x', h). A
// Koa route name can come before the path: router.get('user', '/users/:id', h).
const ROUTE_CALL = new RegExp(String.raw`\.\s*(${VERBS})\s*(?:<[^()\n]*>\s*)?\(\s*(?:${LIT}\s*,\s*)?${LIT}\s*,`, 'g');
// An array of paths: app.get(['/a', '/b'], h).
const ROUTE_ARRAY = new RegExp(String.raw`\.\s*(${VERBS})\s*(?:<[^()\n]*>\s*)?\(\s*\[`, 'g');
const LIT_ALL = new RegExp(LIT, 'g');
// A route object of a client router (vue-router, createBrowserRouter): { path: '/x', component: X }.
const OBJ_PATH = new RegExp(String.raw`\bpath\s*:\s*${LIT}`, 'g');
const ROUTE_KEY = /\b(?:component|components|Component|element|children|lazy|loader|loadChildren|loadComponent|redirect|redirectTo)\s*:/;
const ROUTE_CHAIN = new RegExp(String.raw`\.\s*route\s*\(\s*${LIT}\s*([,)])`, 'g');
const CHAIN_CALL = new RegExp(String.raw`\s*\.\s*(${VERBS})\s*\(`, 'y');
const USE_MOUNT = new RegExp(String.raw`\.\s*use\s*\(\s*${LIT}\s*,`, 'g');
const BASE_PATH = new RegExp(String.raw`\.\s*basePath\s*\(\s*${LIT}\s*\)`, 'g');
const PREFIX = new RegExp(String.raw`\bprefix\s*:\s*${LIT}`, 'g');
const JSX_ROUTE = /<Route(?=[\s/>])/g;
const JSX_NAME = /[A-Za-z_$][\w$:.-]*/y;
const JSX_LIT = /^(?:'([^'\\]*)'|"([^"\\]*)"|`([^`\\$]*)`)$/;

/**
 * The value of the string literal whose groups start at g.
 * @param {RegExpMatchArray} m
 * @param {number} g
 */
function lit(m, g) {
  const v = m[g] ?? m[g + 1] ?? m[g + 2] ?? '';
  return v.replace(/\\([\s\S])/g, '$1');
}

/** @param {string} v */
const verb = (v) => (v === 'del' ? 'DELETE' : v === 'all' ? '*' : v.toUpperCase());

/**
 * The methods of the calls chained after route("/x"), in the same statement; none gives ["*"].
 * @param {string} t
 * @param {number} k
 */
function chainMethods(t, k) {
  /** @type {string[]} */
  const out = [];
  for (let n = 0; n < 32; n++) {
    CHAIN_CALL.lastIndex = k;
    const m = CHAIN_CALL.exec(t);
    if (!m) break;
    out.push(verb(m[1]));
    const end = skipBalanced(t, k + m[0].length - 1);
    if (end < 0) break;
    k = end;
  }
  return out.length ? out : ['*'];
}

/**
 * The path attribute of a JSX <Route> element whose attributes start at i, or null.
 * @param {string} t
 * @param {number} i
 * @returns {string | null}
 */
function jsxPath(t, i) {
  const end = Math.min(t.length, i + 8192);
  while (i < end) {
    while (i < end && /\s/.test(t[i])) i++;
    const c = t[i];
    if (c === '>' || c === '/') return null;
    if (c === '{') {
      i = skipBalanced(t, i);
      if (i < 0) return null;
      continue;
    }
    JSX_NAME.lastIndex = i;
    const nm = JSX_NAME.exec(t);
    if (!nm) return null;
    i += nm[0].length;
    while (i < end && /\s/.test(t[i])) i++;
    if (t[i] !== '=') continue;
    i++;
    while (i < end && /\s/.test(t[i])) i++;
    const q = t[i];
    if (q === '"' || q === "'") {
      const close = t.indexOf(q, i + 1);
      if (close < 0) return null;
      if (nm[0] === 'path') return t.slice(i + 1, close);
      i = close + 1;
      continue;
    }
    if (q === '{') {
      const j = skipBalanced(t, i);
      if (j < 0) return null;
      if (nm[0] === 'path') {
        const m = JSX_LIT.exec(t.slice(i + 1, j - 1).trim());
        return m ? m[1] ?? m[2] ?? m[3] : null;
      }
      i = j;
      continue;
    }
    return null;
  }
  return null;
}

/**
 * @typedef {object} ScannedRoute
 * @property {string} pattern
 * @property {string[]} methods
 * @property {'server' | 'client'} origin
 */

/**
 * The routes that one source file declares, found by a static scan (no code runs):
 * - server: .get .post .put .patch .delete .del .options .head .all calls whose first argument is
 *   a string literal (quotes, or a template literal with no "${") that starts with "/" and that
 *   have more arguments (Map.get("/x") is not a route), also after a Koa route name
 *   (.get("name", "/x", h)), or an array of such literals (.get(["/a", "/b"], h)); route("/x")
 *   chains, with the methods of the calls chained in the same statement (none: all methods);
 * - client: JSX <Route path="/x"> elements, and route objects with a "path: '/x'" key and a
 *   component, element, children, lazy, loader, loadChildren, loadComponent, redirect or redirectTo
 *   key in the same object (absolute paths only).
 * Mount calls (use("/x", ...), route("/x", ...), basePath("/x"), prefix: "/x") are listed in
 * mounts, and their paths in prefixes; their prefixes are not added to the routes. Comments are
 * ignored. Patterns are normalized as the ledger does; catch-alls are dropped.
 * @param {string} text
 * @returns {{ routes: ScannedRoute[], mounts: string[], prefixes: string[] }}
 */
export function scanSource(text) {
  const t = blankComments(text);
  /** @type {Map<string, { pattern: string, origin: 'server' | 'client', methods: Set<string> }>} */
  const found = new Map();
  /** @type {Set<string>} */
  const mounts = new Set();
  /** @type {Set<string>} */
  const prefixes = new Set();
  /** @param {string} p @param {string[]} methods @param {'server' | 'client'} origin */
  const add = (p, methods, origin) => {
    if (!p.startsWith('/') || p.length > MAX_TARGET) return;
    const n = normalizePattern(p, 'auto');
    if (n.catchAll) return;
    for (const pattern of n.patterns) {
      const k = `${origin} ${pattern}`;
      let e = found.get(k);
      if (!e) found.set(k, (e = { pattern, origin, methods: new Set() }));
      for (const m of methods) e.methods.add(m);
    }
  };
  /** @param {string} kind @param {string} p */
  const mount = (kind, p) => {
    if (p.startsWith('/') && p !== '/' && p.length <= MAX_TARGET) {
      mounts.add(`${kind}(${JSON.stringify(p)})`);
      prefixes.add(p);
    }
  };
  for (const m of t.matchAll(ROUTE_CALL)) {
    // two literals: a Koa route name, then the path; a first literal that is a path is the path
    const first = m[2] !== undefined || m[3] !== undefined || m[4] !== undefined ? lit(m, 2) : null;
    add(first !== null && first.startsWith('/') ? first : lit(m, 5), [verb(m[1])], 'server');
  }
  for (const m of t.matchAll(ROUTE_ARRAY)) {
    const open = /** @type {number} */ (m.index) + m[0].length - 1;
    const end = skipBalanced(t, open);
    if (end < 0 || !/^\s*,/.test(t.slice(end, end + 256))) continue;
    for (const l of t.slice(open + 1, end - 1).matchAll(LIT_ALL)) add(lit(l, 1), [verb(m[1])], 'server');
  }
  for (const m of t.matchAll(OBJ_PATH)) {
    // the keys beside it: from the nearest brace before it to the nearest brace after it
    const at = /** @type {number} */ (m.index);
    const end = at + m[0].length;
    let a = at;
    while (a > 0 && at - a < 2048 && t[a - 1] !== '{' && t[a - 1] !== '}') a--;
    let b = end;
    while (b < t.length && b - end < 2048 && t[b] !== '{' && t[b] !== '}') b++;
    if (ROUTE_KEY.test(t.slice(a, at)) || ROUTE_KEY.test(t.slice(end, b))) add(lit(m, 1), ['GET'], 'client');
  }
  for (const m of t.matchAll(ROUTE_CHAIN)) {
    const p = lit(m, 1);
    if (m[4] === ',') mount('route', p);
    else add(p, chainMethods(t, /** @type {number} */ (m.index) + m[0].length), 'server');
  }
  for (const m of t.matchAll(JSX_ROUTE)) {
    const p = jsxPath(t, /** @type {number} */ (m.index) + m[0].length);
    if (p !== null) add(p, ['GET'], 'client');
  }
  for (const m of t.matchAll(USE_MOUNT)) mount('use', lit(m, 1));
  for (const m of t.matchAll(BASE_PATH)) mount('basePath', lit(m, 1));
  for (const m of t.matchAll(PREFIX)) mount('prefix', lit(m, 1));
  const routes = [...found.values()]
    .map((e) => ({ pattern: e.pattern, methods: normalizeMethods(e.methods), origin: e.origin }))
    .filter((r) => r.methods.length > 0)
    .sort((a, b) => (a.pattern < b.pattern ? -1 : a.pattern > b.pattern ? 1 : a.origin < b.origin ? 1 : -1));
  return { routes, mounts: [...mounts].sort(), prefixes: [...prefixes].sort() };
}

// ---- git ------------------------------------------------------------------------------------------

/** @param {unknown} e */
function firstLine(e) {
  const x = /** @type {{ stderr?: unknown, message?: unknown }} */ (e ?? {});
  const s = String(x.stderr ?? '').trim() || String(x.message ?? e);
  return s.split('\n')[0].trim();
}

/**
 * Runs git with an argument list (no shell).
 * @param {string} cwd
 * @param {string[]} args
 */
function git(cwd, args) {
  try {
    return execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true, maxBuffer: 1024 * 1024 * 1024 });
  } catch (e) {
    throw new Error(`git ${args[0]}: ${firstLine(e)}`);
  }
}

/**
 * @typedef {object} ReleaseTag
 * @property {string} name
 * @property {string | null} date YYYY-MM-DD (UTC): the annotated tag date, else the commit date
 */

/**
 * The release tags of a git release source, oldest first. The tag pattern is a git argument;
 * the tag names come from git.
 * @param {string} dir
 * @param {import('./release.js').ReleaseSource} src
 * @returns {ReleaseTag[]}
 */
export function releaseTags(dir, src) {
  try {
    git(dir, ['rev-parse', '--git-dir']);
  } catch {
    throw new Error(`release source git: ${dir} is not in a git repository (or git is not installed)`);
  }
  const out = git(dir, ['tag', '--list', '--no-column', '--format=%(refname)%09%(objecttype)%09%(taggerdate:raw)%09%(committerdate:raw)%09%(*committerdate:raw)', src.tagPattern]);
  /** @type {ReleaseTag[]} */
  const tags = [];
  for (const line of out.split('\n')) {
    const [ref = '', type, tagger = '', committer = '', deref = ''] = line.split('\t');
    if (!ref.startsWith('refs/tags/')) continue;
    const date = type === 'tag' ? rawDate(tagger) ?? rawDate(deref) : rawDate(committer);
    tags.push({ name: ref.slice('refs/tags/'.length), date });
  }
  return tags.sort((a, b) => ((a.date ?? '') !== (b.date ?? '') ? ((a.date ?? '') < (b.date ?? '') ? -1 : 1) : a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
}

/**
 * @typedef {object} TreeFile
 * @property {string} oid
 * @property {string} path relative to dir
 */

/**
 * The source files of a tag under dir that the scan reads.
 * @param {string} dir
 * @param {string} tag
 * @returns {TreeFile[]}
 */
function sourceFiles(dir, tag) {
  const out = git(dir, ['ls-tree', '-r', '-z', '-l', `refs/tags/${tag}^{tree}`]);
  /** @type {TreeFile[]} */
  const files = [];
  for (const e of out.split('\0')) {
    const tab = e.indexOf('\t');
    if (tab < 0) continue;
    const [mode, type, oid, size] = e.slice(0, tab).trim().split(/\s+/);
    const p = e.slice(tab + 1);
    if (type !== 'blob' || mode === '120000' || !(Number(size) <= MAX_SOURCE_BYTES)) continue;
    if (!SOURCE_EXT.has(path.posix.extname(p).toLowerCase())) continue;
    const segs = p.split('/');
    if (segs.slice(0, -1).some((s) => SKIP_DIRS.has(s)) || TEST_FILE.test(segs[segs.length - 1])) continue;
    files.push({ oid, path: p });
  }
  return files;
}

/**
 * Reads blobs with one git cat-file --batch process.
 * @param {string} dir
 * @param {string[]} oids
 * @param {(oid: string, body: Buffer) => void} onBlob
 * @returns {Promise<void>}
 */
function catFile(dir, oids, onBlob) {
  return new Promise((resolve, reject) => {
    const p = spawn('git', ['cat-file', '--batch'], { cwd: dir, stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
    let buf = Buffer.alloc(0);
    let stderr = '';
    let done = false;
    /** @param {Error} e */
    const fail = (e) => {
      if (done) return;
      done = true;
      p.kill();
      reject(e);
    };
    p.on('error', (e) => fail(new Error(`git cat-file: ${e.message}`)));
    p.stdin.on('error', () => {}); // an early exit shows in the exit code
    p.stderr.on('data', (d) => {
      if (stderr.length < 4096) stderr += String(d);
    });
    p.stdout.on('data', (chunk) => {
      buf = buf.length ? Buffer.concat([buf, chunk]) : chunk;
      for (;;) {
        const nl = buf.indexOf(10);
        if (nl < 0) return;
        const head = buf.subarray(0, nl).toString('latin1').split(' ');
        if (head.length < 3) {
          buf = buf.subarray(nl + 1); // "<oid> missing"
          continue;
        }
        const size = Number(head[2]);
        if (buf.length < nl + 2 + size) return;
        try {
          onBlob(head[0], buf.subarray(nl + 1, nl + 1 + size));
        } catch (e) {
          fail(/** @type {Error} */ (e));
          return;
        }
        buf = buf.subarray(nl + 2 + size);
      }
    });
    p.on('close', (code) => {
      if (done) return;
      done = true;
      if (code === 0) resolve();
      else reject(new Error(`git cat-file: exit ${code}${stderr.trim() ? ': ' + stderr.trim().split('\n')[0] : ''}`));
    });
    p.stdin.end(oids.join('\n') + '\n');
  });
}

// ---- access logs ----------------------------------------------------------------------------------

/**
 * @typedef {object} LogRecord
 * @property {string} method uppercase
 * @property {string} target the path as logged (it can have a query)
 * @property {number} status
 * @property {string} date YYYY-MM-DD (UTC)
 * @property {string | null} user null: no user
 */

const CLF = /^(?:\S+ )?(\S+) (\S+) (\S+) \[([^\]]+)\] "((?:[^"\\]|\\.)*)" (\d{3})(?: |$)/;
const CLF_TIME = /^(\d{1,2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\s+([+-])(\d{2})(\d{2}))?$/;
const MONTHS = ['jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec'];
const METHOD = /^[A-Za-z]+$/;

/**
 * A combined-log time ("28/Dec/2026:13:55:36 +0000") in ms; one with no offset is UTC. null: not
 * such a time.
 * @param {string} s
 * @returns {number | null}
 */
function clfMs(s) {
  const t = CLF_TIME.exec(s);
  if (!t) return null;
  const mon = MONTHS.indexOf(t[2].toLowerCase());
  if (mon < 0) return null;
  let ms = Date.UTC(Number(t[3]), mon, Number(t[1]), Number(t[4]), Number(t[5]), Number(t[6]));
  if (t[7]) ms -= (t[7] === '-' ? -1 : 1) * (Number(t[8]) * 60 + Number(t[9])) * 60000;
  return ms;
}

/**
 * One line of the combined or common log format; "time": the line has the fields, but its time does
 * not read; null: not such a line.
 * @param {string} line
 * @returns {LogRecord | 'time' | null}
 */
function combinedRecord(line) {
  const m = CLF.exec(line);
  if (!m) return null;
  const req = m[5].split(' ');
  if (req.length < 2 || !METHOD.test(req[0])) return null;
  const ms = clfMs(m[4].trim());
  const date = ms === null ? null : msDate(ms);
  if (!date) return 'time';
  return { method: req[0].toUpperCase(), target: req[1], status: Number(m[6]), date, user: m[3] === '-' ? null : m[3] };
}

/**
 * Reads one line of the combined or common log format. The user is the remote-user column ("-":
 * no user). A vhost field before the address is allowed. null: not such a line.
 * @param {string} line
 * @returns {LogRecord | null}
 */
export function parseCombinedLine(line) {
  const r = combinedRecord(line);
  return r === 'time' ? null : r;
}

const J_METHOD = ['method', 'request_method', 'req.method'];
const J_PATH = ['path', 'url', 'uri', 'request_uri', 'req.url'];
const J_STATUS = ['status', 'statusCode', 'status_code', 'res.statusCode'];
const J_TIME = ['time', 'timestamp', '@timestamp', 'ts'];
/** The user fields of a JSON log line when --user-field is not given, in this order. */
export const JSON_USER_FIELDS = Object.freeze(['user', 'userId', 'user_id', 'uid', 'username', 'req.user']);

/**
 * A field of a JSON object: a key, else a dotted path ("req.url").
 * @param {Record<string, unknown>} o
 * @param {string} name
 */
function field(o, name) {
  if (Object.prototype.hasOwnProperty.call(o, name)) return o[name];
  if (!name.includes('.')) return undefined;
  /** @type {unknown} */
  let v = o;
  for (const k of name.split('.')) {
    if (!v || typeof v !== 'object' || !Object.prototype.hasOwnProperty.call(v, k)) return undefined;
    v = /** @type {Record<string, unknown>} */ (v)[k];
  }
  return v;
}

/** @param {unknown} v */
const present = (v) => v !== undefined && v !== null && v !== '' && v !== '-' && v !== false && !(typeof v === 'object' && Object.keys(/** @type {object} */ (v)).length === 0);

/**
 * @param {Record<string, unknown>} o
 * @param {ReadonlyArray<string>} names
 */
function firstOf(o, names) {
  for (const n of names) {
    const v = field(o, n);
    if (present(v)) return v;
  }
  return undefined;
}

const ISO_NO_OFFSET = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:[.,]\d+)?)?$/;

/**
 * A log time: ISO 8601 text (with no offset it is UTC, as on every machine the same), a
 * combined-log time, or an epoch time (a number or digits) in seconds, milliseconds, microseconds
 * or nanoseconds, found from its size.
 * @param {unknown} v
 * @returns {string | null}
 */
function timeDate(v) {
  /** @param {number} n */
  const epoch = (n) => {
    const a = Math.abs(n);
    return msDate(a < 1e11 ? n * 1000 : a < 1e14 ? n : a < 1e17 ? n / 1000 : n / 1e6);
  };
  if (typeof v === 'number') return epoch(v);
  if (typeof v !== 'string') return null;
  const s = v.trim();
  if (/^\d+(?:\.\d+)?$/.test(s)) return epoch(Number(s));
  if (ISO_NO_OFFSET.test(s)) return msDate(Date.parse(s.replace(' ', 'T').replace(',', '.') + 'Z'));
  const clf = clfMs(s);
  if (clf !== null) return msDate(clf);
  return msDate(Date.parse(s));
}

/**
 * One JSON log line, as parseJsonLine reads it; "time": the line has the other fields, but its time
 * does not read.
 * @param {string} line
 * @param {string} [userField]
 * @returns {LogRecord | 'time' | null}
 */
function jsonRecord(line, userField) {
  let o;
  try {
    o = JSON.parse(line);
  } catch {
    return null;
  }
  if (!o || typeof o !== 'object' || Array.isArray(o)) return null;
  const method = firstOf(o, J_METHOD);
  const target = firstOf(o, J_PATH);
  const status = Number(firstOf(o, J_STATUS));
  if (typeof method !== 'string' || !METHOD.test(method) || typeof target !== 'string' || !Number.isInteger(status)) return null;
  const date = timeDate(firstOf(o, J_TIME));
  if (!date) return 'time';
  const u = userField ? field(o, userField) : firstOf(o, JSON_USER_FIELDS);
  let user = null;
  if (present(u)) {
    try {
      user = typeof u === 'object' ? JSON.stringify(u) : String(u);
    } catch {
      user = null; // a value too deep to write is no user
    }
  }
  return { method: method.toUpperCase(), target, status, date, user };
}

/**
 * Reads one JSON log line. Fields: method (method, request_method, req.method), path (path, url,
 * uri, request_uri, req.url), status (status, statusCode, status_code, res.statusCode), time
 * (time, timestamp, @timestamp, ts), user (userField, else the first non-empty of user, userId,
 * user_id, uid, username, req.user). "" and "-" are no user. null: not such a line.
 * @param {string} line
 * @param {string} [userField]
 * @returns {LogRecord | null}
 */
export function parseJsonLine(line, userField) {
  const r = jsonRecord(line, userField);
  return r === 'time' ? null : r;
}

const ABSOLUTE = /^[A-Za-z][A-Za-z0-9+.-]*:\/\/[^/?#]*/;

/**
 * The path of a logged target: the scheme and host of an absolute URL, the query and the fragment
 * go; the rest is canonicalized as the package does (null when it refuses the path). A trailing
 * slash goes. A path with a ":name" or "*" segment gives null: it would read as a pattern.
 * @param {unknown} target
 * @returns {string | null}
 */
export function logPath(target) {
  if (typeof target !== 'string') return null;
  let t = target.replace(ABSOLUTE, '');
  if (t === '') t = '/';
  const cut = t.search(/[?#]/);
  if (cut >= 0) t = t.slice(0, cut);
  const c = canonicalTarget(t);
  if (!c.ok) return null;
  let p = c.path;
  if (p.length > 1 && p.endsWith('/')) p = p.slice(0, -1);
  if (p.split('/').some((s) => s.startsWith(':') || s === '*')) return null;
  return p;
}

/** @param {string} s */
const idLike = (s) => ID_SEGMENT.test(s) || LONG_ID.test(s);

/**
 * True for an id-like segment: all digits, a UUID, hex of 16 or more characters, or a generated id
 * (20 or more letters, digits, "_" and "-", with a letter and a digit), with or without a file
 * extension ("12345.pdf").
 * @param {string} s
 */
function idSegment(s) {
  if (idLike(s)) return true;
  const m = ID_EXT.exec(s);
  return m !== null && idLike(m[1]);
}

/**
 * A path with its id-like segments as ":id". The first segment stays as it is: a pattern with no
 * literal segment ("/:id") matches every path of its length.
 * @param {string} p
 */
export function idPattern(p) {
  return p === '/' ? p : '/' + p.slice(1).split('/').map((s, i) => (i > 0 && idSegment(s) ? ':id' : s)).join('/');
}

/**
 * True when a pattern has no literal segment ("/:id", "/:a/:b", "/:id/*"): as a retired row it
 * matches every path of its length, bait paths too. --apply refuses such a row unless it has
 * "broad": true.
 * @param {string} p
 */
export function broadPattern(p) {
  const c = compilePattern(p);
  return c !== null && c.segs.length > 0 && c.segs.every((s) => s.startsWith(':') && s.length > 1);
}

/** @param {string} p */
const broadNote = (p) =>
  `the pattern has no literal segment, so it matches every path of ${count(/** @type {import('../scope.js').Pattern} */ (compilePattern(p)).segs.length, 'segment')}; --apply refuses the row unless you add "broad": true to it`;

/**
 * Reads a log file line by line (a .gz file is decompressed). The format "auto" is found from the
 * first line that is not empty: "{" gives json, else combined.
 * @param {string} file
 * @param {string} name for messages
 * @param {'auto' | 'combined' | 'json'} format
 * @param {(line: string, format: 'combined' | 'json') => void} onLine
 * @returns {Promise<'combined' | 'json' | null>} the format used; null: the file has no line
 */
async function readLog(file, name, format, onLine) {
  let st;
  try {
    st = fs.statSync(file);
    if (st.isFile()) fs.closeSync(fs.openSync(file, 'r')); // a file that this user cannot read stops here
  } catch (e) {
    throw new Error(`log ${name}: ${/** @type {{ code?: string }} */ (e).code ?? firstLine(e)}`);
  }
  if (!st.isFile()) throw new Error(`log ${name}: not a file`);
  /** @type {'combined' | 'json' | null} */
  let fmt = format === 'auto' ? null : format;
  const raw = fs.createReadStream(file);
  const input = /\.gz$/i.test(file) ? raw.pipe(zlib.createGunzip()) : raw;
  await new Promise((resolve, reject) => {
    const rl = readline.createInterface({ input, crlfDelay: Infinity });
    let failed = false;
    /** @param {unknown} e */
    const fail = (e) => {
      if (failed) return;
      failed = true; // before close(): it emits "close" at once, which must not resolve
      reject(new Error(`log ${name}: ${firstLine(e)}`));
      rl.close();
      raw.destroy();
      if (input !== raw) input.destroy();
    };
    raw.on('error', fail);
    if (input !== raw) input.on('error', fail);
    rl.on('error', fail); // readline passes on the errors of its input
    rl.on('line', (line) => {
      if (failed || line.length > MAX_LOG_LINE) return;
      const l = line.trim();
      if (l === '') return;
      if (!fmt) fmt = l.startsWith('{') ? 'json' : 'combined';
      try {
        onLine(l, fmt);
      } catch (e) {
        fail(e);
      }
    });
    rl.on('close', () => {
      if (!failed) resolve(undefined);
    });
  });
  return fmt;
}

// ---- the review file ------------------------------------------------------------------------------

/**
 * @typedef {object} BackfillCandidate
 * @property {string} pattern
 * @property {string[]} methods
 * @property {'server' | 'client'} origin
 * @property {'scan' | 'log' | 'scan+log'} source
 * @property {string | null} firstRelease the oldest release tag in the window that declared it; "log" for a log-only row
 * @property {string | null} lastRelease the newest such tag; "log" for a log-only row
 * @property {string | null} lastReleaseDate the date of lastRelease; the last-seen date for a log-only row
 * @property {number} hits log lines that matched it
 * @property {string | null} lastSeen the date of the newest such line
 * @property {string[]} files the source files that declared it
 * @property {string[]} notes the mount calls of those files; when they have none, the mount calls of
 *   the other files at the same tags (server rows); first, a note when the pattern has no literal segment
 * @property {boolean} accept true: --apply adds the row
 * @property {boolean} [broad] true: --apply adds the row although its pattern has no literal segment
 */

/**
 * @typedef {object} BackfillReview
 * @property {1} version
 * @property {string} generated YYYY-MM-DD
 * @property {number} days
 * @property {BackfillCandidate[]} candidates
 */

/**
 * @typedef {object} LogStats
 * @property {string} name
 * @property {'combined' | 'json' | null} format
 * @property {number} lines
 * @property {number} read lines in the format
 * @property {number} badTime lines in the format but for a time that does not read
 * @property {number} withUser read lines with a user
 * @property {number} kept 2xx lines with a user in the window, with a usable path that is not a static file
 * @property {number} covered kept lines whose path is live or in the ledger
 */

/**
 * @typedef {object} BackfillOptions
 * @property {string} dir the app root (the folder of the config file)
 * @property {import('./release.js').ReleaseSource} release
 * @property {ReadonlyArray<import('./ledger.js').LiveRoute>} live
 * @property {import('./ledger.js').Ledger} ledger
 * @property {string} today YYYY-MM-DD
 * @property {number} [days] default 180
 * @property {ReadonlyArray<string | { file: string, name?: string }>} [logs]
 * @property {'auto' | 'combined' | 'json'} [logFormat] default auto (per file)
 * @property {string} [userField]
 * @property {(s: string) => void} [note]
 */

/**
 * Builds the review file. It reads git and the logs and writes nothing.
 * A scan row is left out when a live or ledger pattern matches it, also with the path of a mount
 * call of the same tag before it (a router mounted in another file), or when a live or ledger
 * pattern ends with its segments.
 * @param {BackfillOptions} o
 * @returns {Promise<{ review: BackfillReview, from: string, tags: ReleaseTag[], scanCovered: number, scanMounted: number, logs: LogStats[], logCapped: number }>}
 */
export async function backfill(o) {
  const days = o.days ?? BACKFILL_DAYS;
  if (!Number.isInteger(days) || days < 1) throw new Error('days is not a whole number of 1 or more');
  if (addDays(o.today, 0) !== o.today) throw new Error(`${JSON.stringify(o.today)} is not a valid date`);
  const from = addDays(o.today, -days);
  const note = o.note ?? (() => {});
  const known = [...o.live.map((r) => r.pattern), ...o.ledger.routes.map((r) => r.pattern)].map(compilePattern).filter((p) => p !== null);
  /** @param {string} p a path or a pattern */
  const covered = (p) => known.some((k) => matchPattern(/** @type {import('../scope.js').Pattern} */ (k), p));

  // 1. The static scan of the release tags in the window.
  /**
   * @typedef {{ pattern: string, origin: 'server' | 'client', methods: Set<string>, first: ReleaseTag, last: ReleaseTag, files: Set<string>,
   *   notes: Set<string>, tagNotes: Set<string>, prefixes: Set<string>, hits: number, lastSeen: string | null }} Entry
   */
  /** @type {Map<string, Entry>} */
  const scan = new Map();
  /** @type {ReleaseTag[]} */
  let tags = [];
  if (o.release.source === 'git') {
    tags = releaseTags(o.dir, o.release).filter((t) => t.date !== null && t.date >= from && t.date <= o.today);
    /** @type {Map<string, ReturnType<typeof scanSource>>} */
    const cache = new Map();
    const none = { routes: [], mounts: [], prefixes: [] };
    for (const tag of tags) {
      let files;
      try {
        files = sourceFiles(o.dir, tag.name);
      } catch (e) {
        note(`tag ${tag.name} skipped: ${/** @type {Error} */ (e).message}`);
        continue;
      }
      const need = [...new Set(files.map((f) => f.oid))].filter((x) => !cache.has(x));
      if (need.length) {
        await catFile(o.dir, need, (oid, body) => cache.set(oid, scanSource(body.toString('utf8'))));
        for (const x of need) if (!cache.has(x)) cache.set(x, none);
      }
      // the mount calls of every file at the tag: a router file is often mounted from another file
      /** @type {string[]} */
      const tagNotes = [];
      /** @type {Set<string>} */
      const tagPrefixes = new Set();
      for (const f of files) {
        const s = cache.get(f.oid) ?? none;
        for (const n of s.mounts) tagNotes.push(`${f.path}: ${n}`);
        for (const p of s.prefixes) tagPrefixes.add(p);
      }
      for (const f of files) {
        const s = cache.get(f.oid) ?? none;
        for (const r of s.routes) {
          const k = `${r.origin} ${r.pattern}`;
          let e = scan.get(k);
          if (!e) {
            e = { pattern: r.pattern, origin: r.origin, methods: new Set(), first: tag, last: tag, files: new Set(), notes: new Set(), tagNotes: new Set(), prefixes: new Set(), hits: 0, lastSeen: null };
            scan.set(k, e);
          }
          e.last = tag;
          for (const m of r.methods) e.methods.add(m);
          e.files.add(f.path);
          for (const n of s.mounts) e.notes.add(`${f.path}: ${n}`);
          if (r.origin === 'server') {
            for (const n of tagNotes) e.tagNotes.add(n);
            for (const p of tagPrefixes) e.prefixes.add(p);
          }
        }
      }
    }
  } else {
    note('the release source is "version": there are no release tags to scan');
  }
  /** @param {string} s */
  const isParam = (s) => s.startsWith(':') && s.length > 1;
  /**
   * A live or ledger pattern with more segments ends with the segments of p: p is likely that route
   * without the prefix that a mount call adds.
   * @param {string} p
   */
  const endsLive = (p) => {
    const c = compilePattern(p);
    if (!c || c.star || c.segs.length === 0) return false;
    return known.some((k) => {
      const kp = /** @type {import('../scope.js').Pattern} */ (k);
      const off = kp.segs.length - c.segs.length;
      return !kp.star && off > 0 && c.segs.every((s, i) => (isParam(kp.segs[off + i]) ? isParam(s) : kp.segs[off + i] === s));
    });
  };
  /** @param {string} prefix @param {string} p */
  const join = (prefix, p) => (p === '/' ? prefix : prefix.replace(/\/+$/, '') + p);
  /** @type {Entry[]} */
  const kept = [];
  let scanCovered = 0;
  let scanMounted = 0;
  for (const e of scan.values()) {
    if (covered(e.pattern)) scanCovered++;
    else if (e.origin === 'server' && ([...e.prefixes].some((m) => covered(join(m, e.pattern))) || endsLive(e.pattern))) scanMounted++;
    else kept.push(e);
  }
  const keptPatterns = kept.map((e) => compilePattern(e.pattern));

  // 2. The access logs.
  /** @type {Map<string, { methods: Set<string>, hits: number, lastSeen: string }>} */
  const groups = new Map();
  /** @type {Map<string, 'covered' | number[]>} */
  const decided = new Map();
  /** @type {LogStats[]} */
  const logs = [];
  let logCapped = 0;
  for (const l of o.logs ?? []) {
    const file = typeof l === 'string' ? l : l.file;
    const name = typeof l === 'string' ? l : l.name ?? l.file;
    /** @type {LogStats} */
    const st = { name, format: null, lines: 0, read: 0, badTime: 0, withUser: 0, kept: 0, covered: 0 };
    st.format = await readLog(file, name, o.logFormat ?? 'auto', (line, fmt) => {
      st.lines++;
      const rec = fmt === 'json' ? jsonRecord(line, o.userField) : combinedRecord(line);
      if (rec === 'time') {
        st.badTime++;
        return;
      }
      if (!rec) return;
      st.read++;
      if (rec.user === null) return;
      st.withUser++;
      if (rec.status < 200 || rec.status > 299 || rec.date < from || rec.date > o.today) return;
      const p = logPath(rec.target);
      if (p === null || ASSET.test(p)) return;
      st.kept++;
      let d = decided.get(p);
      if (d === undefined) {
        if (covered(p)) d = 'covered';
        else {
          /** @type {number[]} */
          const idx = [];
          keptPatterns.forEach((k, i) => {
            if (k && matchPattern(k, p)) idx.push(i);
          });
          d = idx;
        }
        if (decided.size >= PATH_CACHE) decided.clear();
        decided.set(p, d);
      }
      if (d === 'covered') {
        st.covered++;
        return;
      }
      if (d.length) {
        for (const i of d) {
          const e = kept[i];
          e.hits++;
          e.methods.add(rec.method);
          if (e.lastSeen === null || rec.date > e.lastSeen) e.lastSeen = rec.date;
        }
        return;
      }
      const key = idPattern(p);
      let g = groups.get(key);
      if (!g) {
        if (groups.size >= MAX_LOG_ROWS) {
          logCapped++;
          return;
        }
        groups.set(key, (g = { methods: new Set(), hits: 0, lastSeen: rec.date }));
      }
      g.methods.add(rec.method);
      g.hits++;
      if (rec.date > g.lastSeen) g.lastSeen = rec.date;
    });
    logs.push(st);
  }

  // 3. The review rows, sorted by pattern (server before client).
  /** @type {BackfillCandidate[]} */
  const candidates = [];
  for (const e of kept) {
    // no mount call in the declaring files: the route can be on a router that another file mounts
    const notes = [...(e.notes.size > 0 ? e.notes : e.tagNotes)].sort();
    candidates.push({
      pattern: e.pattern,
      methods: normalizeMethods(e.methods),
      origin: e.origin,
      source: e.hits > 0 ? 'scan+log' : 'scan',
      firstRelease: e.first.name,
      lastRelease: e.last.name,
      lastReleaseDate: e.last.date,
      hits: e.hits,
      lastSeen: e.lastSeen,
      files: [...e.files].sort(),
      notes: broadPattern(e.pattern) ? [broadNote(e.pattern), ...notes] : notes,
      accept: false,
    });
  }
  for (const [pattern, g] of groups) {
    candidates.push({
      pattern,
      methods: normalizeMethods(g.methods),
      origin: 'server',
      source: 'log',
      firstRelease: 'log',
      lastRelease: 'log',
      lastReleaseDate: g.lastSeen,
      hits: g.hits,
      lastSeen: g.lastSeen,
      files: [],
      notes: [],
      accept: false,
    });
  }
  candidates.sort((a, b) => (a.pattern !== b.pattern ? (a.pattern < b.pattern ? -1 : 1) : a.origin === b.origin ? 0 : a.origin === 'server' ? -1 : 1));
  return { review: { version: 1, generated: o.today, days, candidates }, from, tags, scanCovered, scanMounted, logs, logCapped };
}

/**
 * Checks a parsed review file. A row must have "accept": true or false; an accepted row must also
 * have a path pattern, methods, an origin, release names and a last-release date. An accepted
 * pattern with no literal segment ("/:id") needs "broad": true.
 * @param {unknown} v
 * @returns {BackfillReview}
 */
export function parseReview(v) {
  if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Error('the review file is not a JSON object');
  const o = /** @type {Record<string, unknown>} */ (v);
  if (o.version !== 1) throw new Error('the review file has no "version": 1');
  if (!Array.isArray(o.candidates)) throw new Error('the review file has no "candidates" list');
  /** @type {BackfillCandidate[]} */
  const candidates = [];
  for (const e of o.candidates) {
    if (!e || typeof e !== 'object' || Array.isArray(e)) throw new Error('a review row is not an object');
    const r = /** @type {Record<string, unknown>} */ (e);
    const where = `review row ${JSON.stringify(r.pattern)}`;
    if (r.accept !== true && r.accept !== false) throw new Error(`${where}: accept is not true or false`);
    if (r.accept === true) {
      if (typeof r.pattern !== 'string' || compilePattern(r.pattern) === null) throw new Error(`${where}: pattern is not a path pattern`);
      if (r.broad !== undefined && typeof r.broad !== 'boolean') throw new Error(`${where}: broad is not true or false`);
      if (broadPattern(r.pattern) && r.broad !== true) {
        throw new Error(`${where}: the pattern has no literal segment, so it matches every path of its length (bait paths too); change it to the full path, or add "broad": true to the row`);
      }
      if (!Array.isArray(r.methods) || r.methods.length === 0 || r.methods.some((m) => typeof m !== 'string' || m === '')) throw new Error(`${where}: methods is not a list of methods`);
      if (r.origin !== 'server' && r.origin !== 'client') throw new Error(`${where}: origin is not server or client`);
      for (const f of ['firstRelease', 'lastRelease']) {
        if (r[f] !== null && typeof r[f] !== 'string') throw new Error(`${where}: ${f} is not a string`);
      }
      if (typeof r.lastReleaseDate !== 'string' || !DATE.test(r.lastReleaseDate) || addDays(r.lastReleaseDate, 0) !== r.lastReleaseDate) {
        throw new Error(`${where}: lastReleaseDate is not a YYYY-MM-DD date`);
      }
    }
    candidates.push(/** @type {BackfillCandidate} */ (/** @type {unknown} */ (r)));
  }
  return { version: 1, generated: String(o.generated ?? ''), days: Number(o.days ?? 0), candidates };
}

/**
 * Adds the accepted rows of a review file to the ledger as retired rows. A pattern that the ledger
 * already has (any origin, any status) is skipped. Existing rows do not change.
 * @param {import('./ledger.js').Ledger} ledger
 * @param {unknown} review
 * @returns {{ ledger: import('./ledger.js').Ledger, added: import('./ledger.js').LedgerRow[], skipped: string[] }}
 */
export function applyReview(ledger, review) {
  const r = parseReview(review);
  const have = new Set(ledger.routes.map((x) => x.pattern));
  /** @type {import('./ledger.js').LedgerRow[]} */
  const added = [];
  /** @type {string[]} */
  const skipped = [];
  for (const c of r.candidates) {
    if (c.accept !== true) continue;
    if (have.has(c.pattern)) {
      skipped.push(c.pattern);
      continue;
    }
    have.add(c.pattern);
    added.push({
      pattern: c.pattern,
      methods: normalizeMethods(c.methods),
      origin: c.origin,
      status: 'retired',
      firstRelease: c.firstRelease,
      lastRelease: c.lastRelease,
      lastReleaseDate: c.lastReleaseDate,
    });
  }
  return { ledger: parseLedger({ version: 1, routes: [...ledger.routes, ...added] }), added, skipped };
}

// ---- the commands ---------------------------------------------------------------------------------

/**
 * @typedef {object} CommandIo
 * @property {(s: string) => void} out
 * @property {(s: string) => void} err
 * @property {(file: string) => string} rel a file name for messages
 */

/** @param {number} n @param {string} one @param {string} [many] */
const count = (n, one, many = one + 's') => `${n} ${n === 1 ? one : many}`;

/**
 * "seep-routes backfill": writes the review file and changes nothing else.
 * @param {import('./config.js').RoutesConfig} cfg
 * @param {{ live: ReadonlyArray<import('./ledger.js').LiveRoute>, today: string, days: number, logs: string[], logFormat: 'auto' | 'combined' | 'json', userField?: string, out: string }} a
 * @param {CommandIo} io
 * @returns {Promise<number>}
 */
export async function runBackfill(cfg, a, io) {
  const res = await backfill({
    dir: cfg.dir,
    release: cfg.release,
    live: a.live,
    ledger: readLedger(cfg.ledger),
    today: a.today,
    days: a.days,
    logs: a.logs.map((file) => ({ file, name: io.rel(file) })),
    logFormat: a.logFormat,
    userField: a.userField,
    note: (s) => io.err(`seep-routes: note: ${s}\n`),
  });
  fs.writeFileSync(a.out, JSON.stringify(res.review, null, 2) + '\n');
  const c = res.review.candidates;
  const n = (/** @type {string} */ s) => c.filter((x) => x.source === s).length;
  const t = res.tags;
  io.out(`seep-routes: window ${res.from} to ${a.today} (${count(a.days, 'day')}).\n`);
  if (cfg.release.source === 'git') {
    const mounted = res.scanMounted > 0 ? `, and ${res.scanMounted} more that a live or ledger route has under a mount prefix` : '';
    io.out(`seep-routes: scan: ${count(t.length, 'release tag')}${t.length ? ` (${t[0].name}${t.length > 1 ? ' to ' + t[t.length - 1].name : ''})` : ''}; ${count(res.scanCovered, 'found route')} left out (live or in the ledger)${mounted}.\n`);
  }
  for (const l of res.logs) {
    io.out(`seep-routes: log ${l.name} (${l.format ?? 'empty'}): ${count(l.lines, 'line')}, ${l.read} in the format, ${l.withUser} with a user, ${l.kept} kept (2xx, signed in, in the window); ${l.covered} of them live or in the ledger.\n`);
    if (l.lines > 0 && l.read === 0 && l.badTime === 0) {
      const need =
        l.format === 'json'
          ? 'a JSON line needs a method (method, request_method, req.method), a path (path, url, uri, request_uri, req.url), a status (status, statusCode, status_code, res.statusCode) and a time (time, timestamp, @timestamp, ts)'
          : 'a combined line needs the address, the remote-user column, the time in [ ], the request in quotes and the status';
      io.out(`seep-routes: note: no line of ${l.name} is in the ${l.format} format, so it gives no candidates: ${need} (see the package README, "Backfill once").\n`);
    }
    if (l.badTime > 0) {
      io.out(`seep-routes: note: ${count(l.badTime, 'line')} of ${l.name} ${l.badTime === 1 ? 'has' : 'have'} a time that does not read (ISO 8601, a combined-log time, or epoch seconds, milliseconds, microseconds or nanoseconds), so ${l.badTime === 1 ? 'it gives' : 'they give'} no candidates.\n`);
    }
    if (l.read > 0 && l.withUser === 0) {
      io.out(`seep-routes: note: no line of ${l.name} has a user, so it gives no candidates. Log a user ID (see the package README, "Backfill once").\n`);
    }
    if (l.format === 'combined' && l.withUser > 0) {
      io.out(`seep-routes: note: in ${l.name}, the remote-user column is not proof of a signed-in session: nginx fills it from any Basic Authorization header, also one that a scanner sends. Check each log row.\n`);
    }
  }
  if (res.logCapped > 0) {
    io.out(`seep-routes: note: the log rows reached the cap of ${MAX_LOG_ROWS}; ${count(res.logCapped, 'more log line')} gave no row. Use fewer days, or check the paths that the rows show.\n`);
  }
  io.out(`seep-routes: wrote ${io.rel(a.out)}: ${count(c.length, 'candidate')}: ${n('scan')} from the scan, ${n('log')} from the logs, ${n('scan+log')} from both.\n`);
  io.out(`seep-routes: next: review the file, set "accept": true on the rows to keep, then run "seep-routes backfill --apply" and "seep-routes emit".\n`);
  return 0;
}

/**
 * "seep-routes backfill --apply [FILE]": adds the accepted rows to the ledger as retired rows.
 * @param {import('./config.js').RoutesConfig} cfg
 * @param {{ file: string }} a
 * @param {CommandIo} io
 * @returns {number}
 */
export function runApply(cfg, a, io) {
  let text;
  try {
    text = fs.readFileSync(a.file, 'utf8');
  } catch (e) {
    throw new Error(`the review file ${io.rel(a.file)} cannot be read (${/** @type {{ code?: string }} */ (e).code ?? firstLine(e)})`);
  }
  let v;
  try {
    v = JSON.parse(text);
  } catch {
    throw new Error(`the review file ${io.rel(a.file)} is not JSON`);
  }
  const { ledger, added, skipped } = applyReview(readLedger(cfg.ledger), v);
  const ledgerName = io.rel(cfg.ledger);
  for (const p of skipped) io.out(`seep-routes: skipped ${p}: the pattern is already in ${ledgerName}.\n`);
  if (added.length === 0) {
    io.out(`seep-routes: no row to add from ${io.rel(a.file)} (no new row has "accept": true); ${ledgerName} did not change.\n`);
    return 0;
  }
  fs.writeFileSync(cfg.ledger, formatLedger(ledger));
  io.out(`seep-routes: added ${count(added.length, 'retired row')} to ${ledgerName} from ${io.rel(a.file)}.\n`);
  for (const r of added) io.out(`+ ${r.origin} ${r.methods.join(',')} ${r.pattern} (last release ${r.lastRelease ?? 'none'} of ${r.lastReleaseDate})\n`);
  io.out('seep-routes: next: run "seep-routes emit". A row expires 3 months after its last-release date; emit leaves out rows past that date.\n');
  return 0;
}
