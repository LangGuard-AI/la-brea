// seep-routes on a temporary git repo with release tags (design section 15): update marks a
// removed route retired with the last tag and its date; check exits non-zero with a text and a
// JSON diff and passes on the updated ledger; emit writes expiry dates and leaves out drop rows
// and expired rows; the version release source records the run date.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync, execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import express5 from 'express5';
import { main, currentRoutes, addMonths, emitRoutes, updateLedger, parseReleaseSource } from '../src/routes/index.js';
import { parseRoutesFile } from '../src/scope.js';
import { createSeep } from '../src/core.js';

const BIN = fileURLToPath(new URL('../bin/seep-routes.js', import.meta.url));
const isDeno = typeof (/** @type {any} */ (globalThis).Deno) !== 'undefined';

/** @param {string} cwd @param {string[]} args */
function cli(cwd, args) {
  const argv = isDeno ? ['run', '-A', '--no-config', BIN, ...args] : [BIN, ...args];
  const r = spawnSync(process.execPath, argv, { cwd, encoding: 'utf8', env: { ...process.env, NO_COLOR: '1' } });
  return { code: r.status, out: r.stdout, err: r.stderr };
}

/** @param {string} dir @param {string[]} args @param {string} date ISO time */
function git(dir, args, date) {
  execFileSync('git', ['-c', 'commit.gpgsign=false', '-c', 'tag.gpgsign=false', ...args], {
    cwd: dir,
    stdio: 'pipe',
    env: {
      ...process.env,
      GIT_CONFIG_GLOBAL: os.devNull,
      GIT_CONFIG_NOSYSTEM: '1',
      GIT_AUTHOR_NAME: 'Test',
      GIT_AUTHOR_EMAIL: 'test@example.com',
      GIT_COMMITTER_NAME: 'Test',
      GIT_COMMITTER_EMAIL: 'test@example.com',
      GIT_AUTHOR_DATE: date,
      GIT_COMMITTER_DATE: date,
    },
  });
}

const CONFIG = `import fs from 'node:fs';
const d = JSON.parse(fs.readFileSync(new URL('./routes.json', import.meta.url), 'utf8'));
export default { routes: d.server, clientRoutes: d.client, release: d.release };
`;

/** @param {string} dir @param {any} d */
const writeRoutes = (dir, d) => fs.writeFileSync(path.join(dir, 'routes.json'), JSON.stringify(d));
/** @param {string} dir */
const ledger = (dir) => JSON.parse(fs.readFileSync(path.join(dir, 'seep-routes.json'), 'utf8'));
/** @param {any} l @param {string} p */
const row = (l, p) => l.routes.find((/** @type {any} */ r) => r.pattern === p && r.origin === 'server');

test('seep-routes: update, check and emit with git tags', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'seep-routes-'));
  try {
    git(dir, ['init', '-q', '-b', 'main'], '2026-10-01T12:00:00Z');
    fs.writeFileSync(path.join(dir, 'seep-routes.config.mjs'), CONFIG);
    writeRoutes(dir, { server: ['GET /a', 'GET /b', 'POST /login', 'GET /files/*', 'GET *'], client: [{ path: '/app/:id' }, { path: '*' }] });
    git(dir, ['add', '-A'], '2026-10-01T12:00:00Z');
    git(dir, ['commit', '-q', '-m', 'one'], '2026-10-01T12:00:00Z');
    git(dir, ['tag', '-a', 'v1.0.0', '-m', 'v1.0.0'], '2026-10-05T12:00:00Z');

    assert.equal(cli(dir, ['check']).code, 1, 'no ledger yet: every route is new');
    const u1 = cli(dir, ['update']);
    assert.equal(u1.code, 0, u1.err);
    assert.match(u1.out, /release v1\.0\.0 of 2026-10-05/);
    let l = ledger(dir);
    assert.deepEqual(l.routes.map((/** @type {any} */ r) => `${r.origin} ${r.methods.join(',')} ${r.pattern} ${r.status}`), [
      'server GET /a live',
      'server GET /b live',
      'server GET /files/* live',
      'server POST /login live',
      'client GET /app/:id live',
    ]);
    assert.deepEqual(row(l, '/a'), { pattern: '/a', methods: ['GET'], origin: 'server', status: 'live', firstRelease: 'v1.0.0', lastRelease: 'v1.0.0', lastReleaseDate: '2026-10-05' });
    assert.equal(cli(dir, ['check']).code, 0);

    // A release later: /b goes, /c comes.
    writeRoutes(dir, { server: ['GET /a', 'GET /c', 'POST /login', 'GET /files/*'], client: [{ path: '/app/:id' }] });
    git(dir, ['commit', '-q', '-am', 'two'], '2026-10-20T12:00:00Z');
    const c1 = cli(dir, ['check']);
    assert.equal(c1.code, 1);
    assert.match(c1.out, /routes differ from seep-routes\.json/);
    assert.match(c1.out, /^\+ server GET \/c$/m);
    assert.match(c1.out, /^- server GET \/b$/m);
    const c2 = cli(dir, ['check', '--json']);
    assert.equal(c2.code, 1);
    const j = JSON.parse(c2.out);
    assert.equal(j.ok, false);
    assert.deepEqual(j.added.map((/** @type {any} */ r) => r.pattern), ['/c']);
    assert.deepEqual(j.removed.map((/** @type {any} */ r) => r.pattern), ['/b']);
    assert.deepEqual(j.changed, []);

    assert.equal(cli(dir, ['update']).code, 0);
    l = ledger(dir);
    assert.deepEqual(row(l, '/b'), { pattern: '/b', methods: ['GET'], origin: 'server', status: 'retired', firstRelease: 'v1.0.0', lastRelease: 'v1.0.0', lastReleaseDate: '2026-10-05' });
    assert.equal(row(l, '/c').status, 'live');
    const c3 = cli(dir, ['check', '--json']);
    assert.equal(c3.code, 0);
    assert.equal(JSON.parse(c3.out).ok, true);

    // A lightweight tag takes the commit date; a tag outside the pattern is not a release.
    git(dir, ['tag', 'v1.1.0'], '2026-10-21T12:00:00Z');
    git(dir, ['tag', 'build-7'], '2026-10-22T12:00:00Z');
    assert.equal(cli(dir, ['update']).code, 0);
    l = ledger(dir);
    assert.equal(row(l, '/a').lastRelease, 'v1.1.0');
    assert.equal(row(l, '/a').lastReleaseDate, '2026-10-20');
    assert.equal(row(l, '/a').firstRelease, 'v1.0.0');
    assert.equal(row(l, '/b').lastRelease, 'v1.0.0', 'a retired row keeps the last release that shipped it');

    // A drop row leaves the emit file at once.
    l.routes.push({ pattern: '/vuln', methods: ['POST'], origin: 'server', status: 'retired', firstRelease: 'v1.0.0', lastRelease: 'v1.1.0', lastReleaseDate: '2026-10-20', drop: true });
    fs.writeFileSync(path.join(dir, 'seep-routes.json'), JSON.stringify(l));
    const e1 = cli(dir, ['emit', '--today', '2026-12-28']);
    assert.equal(e1.code, 0, e1.err);
    const emitted = JSON.parse(fs.readFileSync(path.join(dir, 'seep-routes.emit.json'), 'utf8'));
    assert.deepEqual(emitted, { version: 1, retiredPaths: [{ path: '/b', expires: '2027-01-05' }], clientRoutes: ['/app/:id'] });
    assert.doesNotThrow(() => parseRoutesFile(emitted));
    const s = createSeep({ routes: path.join(dir, 'seep-routes.emit.json'), logger: false }, { env: {} });
    assert.equal(s.offReason, 'no-site', 'the package reads the emit file');

    assert.equal(cli(dir, ['emit', '--today', '2027-01-05', '--out', 'later.json']).code, 0);
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(dir, 'later.json'), 'utf8')).retiredPaths, [], 'a row past expiry is left out');

    // check still passes: drop rows and retired rows are not live routes.
    assert.equal(cli(dir, ['check']).code, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('seep-routes: the version release source records the run date', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'seep-routes-v-'));
  try {
    fs.writeFileSync(path.join(dir, 'seep-routes.config.js'), CONFIG);
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'app', version: '2.0.0', type: 'module' }));
    writeRoutes(dir, { server: ['GET /x', 'GET /y'], release: 'version' });
    const before = new Date().toISOString().slice(0, 10);
    assert.equal(cli(dir, ['update']).code, 0);
    writeRoutes(dir, { server: ['GET /x'], release: 'version' });
    assert.equal(cli(dir, ['update']).code, 0);
    const after = new Date().toISOString().slice(0, 10);
    const l = ledger(dir);
    for (const r of l.routes) {
      assert.equal(r.lastRelease, '2.0.0');
      assert.ok([before, after].includes(r.lastReleaseDate), r.lastReleaseDate);
    }
    assert.equal(row(l, '/y').status, 'retired');
    const e = cli(dir, ['emit']);
    assert.equal(e.code, 0);
    const emitted = JSON.parse(fs.readFileSync(path.join(dir, 'seep-routes.emit.json'), 'utf8'));
    assert.deepEqual(emitted.retiredPaths, [{ path: '/y', expires: addMonths(row(l, '/y').lastReleaseDate, 3) }]);
    assert.equal(emitted.clientRoutes, undefined, 'no client routes declared: no clientRoutes key');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('seep-routes: usage errors exit 2; --help exits 0; list prints the routes', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'seep-routes-u-'));
  try {
    assert.equal(cli(dir, ['frobnicate']).code, 2);
    assert.equal(cli(dir, ['check']).code, 2, 'no config file');
    const h = cli(dir, ['--help']);
    assert.equal(h.code, 0);
    assert.match(h.out, /Usage: seep-routes/);
    fs.writeFileSync(path.join(dir, 'seep-routes.config.mjs'), CONFIG);
    writeRoutes(dir, { server: ['GET /x', '/regex(\\d+)'], client: ['/c/:id'] });
    /** @type {string[]} */
    const out = [];
    /** @type {string[]} */
    const err = [];
    const code = await main(['list', '--json'], { cwd: dir, out: (s) => out.push(s), err: (s) => err.push(s) });
    assert.equal(code, 0);
    assert.deepEqual(JSON.parse(out.join('')).routes.map((/** @type {any} */ r) => `${r.origin} ${r.pattern}`), ['server /regex(\\d+)', 'server /x', 'client /c/:id']);
    assert.equal(cli(dir, ['emit', '--today', 'soon']).code, 2);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('currentRoutes: the live app routes and the declared routes merge; client routes are GET', async () => {
  const app = express5();
  app.get('/a', (/** @type {any} */ _q, /** @type {any} */ r) => r.end());
  app.post('/b', (/** @type {any} */ _q, /** @type {any} */ r) => r.end());
  const { live, notes, hasClientRoutes } = await currentRoutes({
    file: '', dir: '', app: () => app, framework: undefined, routes: ['PUT /b', 'GET /extra'], clientRoutes: async () => [{ path: '/dash' }],
    ledger: '', emit: '', release: parseReleaseSource(undefined),
  });
  assert.deepEqual(notes, []);
  assert.equal(hasClientRoutes, true);
  assert.deepEqual(live.map((r) => `${r.origin} ${r.methods.join(',')} ${r.pattern}`), ['server GET /a', 'server POST,PUT /b', 'server GET /extra', 'client GET /dash']);
});

test('ledger: expiry is last-release date + 3 months (clamped); a route that never shipped is left out', () => {
  assert.equal(addMonths('2026-11-30', 3), '2027-02-28');
  assert.equal(addMonths('2027-11-30', 3), '2028-02-29');
  assert.equal(addMonths('2026-10-05', 3), '2027-01-05');
  const { ledger: l } = updateLedger({ version: 1, routes: [] }, [{ pattern: '/n', methods: ['GET'], origin: 'server' }], { name: null, date: null });
  const { ledger: l2 } = updateLedger(l, [], { name: null, date: null });
  assert.equal(l2.routes[0].status, 'retired');
  assert.deepEqual(emitRoutes(l2, { today: '2026-12-28', clientRoutes: false }).retiredPaths, []);
});
