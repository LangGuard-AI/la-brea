// seep-routes backfill (design section 14, "Route history", D18 and D19) on a temporary git repo:
// the static scan of the release tags in the window (annotated and lightweight tag dates, the
// window boundary), live and ledger exclusion, template literals with "${" ignored, JSX client
// routes, mounts as notes; combined and JSON logs (user field rules, 2xx only, the window, id
// grouping, query stripped, refused paths skipped); --apply adds only accepted rows and keeps the
// existing rows; emit after --apply gives the expiry dates of D19.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { spawnSync, execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  main,
  scanSource,
  parseCombinedLine,
  parseJsonLine,
  logPath,
  idPattern,
  broadPattern,
  addDays,
  applyReview,
  formatLedger,
  parseLedger,
  BACKFILL_FILE,
  MAX_LOG_ROWS,
} from '../src/routes/index.js';

const BIN = fileURLToPath(new URL('../bin/seep-routes.js', import.meta.url));
const isDeno = typeof (/** @type {any} */ (globalThis).Deno) !== 'undefined';

/** @param {string} cwd @param {string[]} args */
function cli(cwd, args) {
  const argv = isDeno ? ['run', '-A', '--no-config', BIN, ...args] : [BIN, ...args];
  const r = spawnSync(process.execPath, argv, { cwd, encoding: 'utf8', env: { ...process.env, NO_COLOR: '1' } });
  return { code: r.status, out: r.stdout, err: r.stderr };
}

/** @param {string} cwd @param {string[]} args */
async function run(cwd, args) {
  /** @type {string[]} */
  const out = [];
  /** @type {string[]} */
  const err = [];
  const code = await main(args, { cwd, out: (s) => out.push(s), err: (s) => err.push(s) });
  return { code, out: out.join(''), err: err.join('') };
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

/** @param {string} dir @param {Record<string, string | null>} files null removes the file */
function writeFiles(dir, files) {
  for (const [f, body] of Object.entries(files)) {
    const p = path.join(dir, f);
    if (body === null) {
      fs.rmSync(p, { force: true });
      continue;
    }
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, body);
  }
}

const TODAY = '2026-12-29';
const FROM = addDays(TODAY, -180);
const V12_DATE = '2026-11-15';
const MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

/** A combined-log time. @param {string} date @param {string} [time] @param {string} [zone] */
function clf(date, time = '10:00:00', zone = '+0000') {
  const [y, m, d] = date.split('-');
  return `${d}/${MON[Number(m) - 1]}/${y}:${time} ${zone}`;
}

/** @param {string} user @param {string} date @param {string} req @param {number} status @param {string} [time] @param {string} [zone] */
const line = (user, date, req, status, time, zone) => `198.51.100.7 - ${user} [${clf(date, time, zone)}] "${req} HTTP/1.1" ${status} 512 "-" "Mozilla/5.0"`;

const CONFIG = `import fs from 'node:fs';
const d = JSON.parse(fs.readFileSync(new URL('./routes.json', import.meta.url), 'utf8'));
export default { routes: d.server, clientRoutes: d.client };
`;

const APP_V10 = ["const h = (req, res) => res.end();", "app.get('/a', h);", "app.get('/ancient', h);", ''].join('\n');

const APP_V11 = [
  "const h = (req, res) => res.end();",
  "app.get('/a', h);",
  "app.get('/gone-a', h);",
  "app.get('/both', h);",
  "router.route('/book').get(h).post(h);",
  '',
].join('\n');

const APP_V12 = [
  "import express from 'express';",
  'const app = express();',
  'const h = (req, res) => res.end();',
  "app.get('/a', h);",
  "app.get('/both', h);",
  'app.post("/new-gone", h);',
  "app.get('/in-ledger', h);",
  'app.get(`/tpl`, h);',
  "app.get(`/orders/${'x'}`, h);",
  "// app.get('/commented', h);",
  "/* app.get('/blocked', h); */",
  'const cache = new Map();',
  "cache.get('/not-a-route');",
  "router.route('/book').get(h).post(h);",
  "app.route('/any');",
  "app.del('/old-del', h);",
  "app.use('/api', api);",
  "app.route('/hono', sub);",
  "const v1 = new Hono().basePath('/v1');",
  "const admin = new Router({ prefix: '/admin' });",
  'export default app;',
  '',
].join('\n');

const CLIENT_V12 = [
  'export const routes = (',
  '  <Routes>',
  '    <Route path="/dash/:tab" element={<Dash />} />',
  "    <Route element={<Settings />} path='/settings' />",
  '    <Route path={"/reports"} element={<R />} />',
  '    <Route path="relative" element={<X />} />',
  '    <Route path="*" element={<NotFound />} />',
  '  </Routes>',
  ');',
  '',
].join('\n');

/**
 * The test repo: three v* tags (v1.0.0 annotated just before the window, v1.1.0 annotated on the
 * window's first day, v1.2.0 lightweight), a build-* tag and a v* tag dated after today.
 */
function makeRepo() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'seep-backfill-'));
  git(dir, ['init', '-q', '-b', 'main'], `${addDays(FROM, -20)}T12:00:00Z`);
  writeFiles(dir, {
    'seep-routes.config.mjs': CONFIG,
    'routes.json': JSON.stringify({ server: ['GET /a', 'GET /users/:id', 'GET /api/things'], client: [{ path: '/settings' }] }),
    'src/app.js': APP_V10,
  });
  git(dir, ['add', '-A'], `${addDays(FROM, -10)}T12:00:00Z`);
  git(dir, ['commit', '-q', '-m', 'one'], `${addDays(FROM, -10)}T12:00:00Z`);
  // The commit is in the window, but the annotated tag date is not: the tag is out.
  git(dir, ['tag', '-a', 'v1.0.0', '-m', 'v1.0.0'], `${addDays(FROM, -1)}T12:00:00Z`);

  writeFiles(dir, { 'src/app.js': APP_V11 });
  git(dir, ['commit', '-q', '-am', 'two'], `${addDays(FROM, -5)}T12:00:00Z`);
  // The commit is before the window; the annotated tag is on its first day: the tag is in.
  git(dir, ['tag', '-a', 'v1.1.0', '-m', 'v1.1.0'], `${FROM}T00:30:00Z`);

  writeFiles(dir, { 'src/build.js': "app.get('/build-only', h);\n" });
  git(dir, ['add', '-A'], `${addDays(FROM, 10)}T12:00:00Z`);
  git(dir, ['commit', '-q', '-m', 'build'], `${addDays(FROM, 10)}T12:00:00Z`);
  git(dir, ['tag', 'build-1'], `${addDays(FROM, 10)}T12:00:00Z`);

  writeFiles(dir, {
    'src/build.js': null,
    'src/app.js': APP_V12,
    'src/client.jsx': CLIENT_V12,
    'src/notes.txt': "app.get('/txt', h);\n",
    'src/x.test.js': "app.get('/from-test-file', h);\n",
    'test/x.js': "app.get('/from-test-dir', h);\n",
    'node_modules/pkg/index.js': "app.get('/from-node-modules', h);\n",
    'dist/bundle.js': "app.get('/from-dist', h);\n",
    'src/big.js': "app.get('/big', h);\n" + '//' + 'x'.repeat(1024 * 1024) + '\n',
  });
  git(dir, ['add', '-A'], `${V12_DATE}T12:00:00Z`);
  git(dir, ['commit', '-q', '-m', 'three'], `${V12_DATE}T12:00:00Z`);
  git(dir, ['tag', 'v1.2.0'], `${V12_DATE}T12:00:00Z`);
  git(dir, ['tag', '-a', 'v2.0.0-rc.1', '-m', 'rc'], '2027-01-10T12:00:00Z');

  const ledger = parseLedger({
    version: 1,
    routes: [
      { pattern: '/a', methods: ['GET'], origin: 'server', status: 'live', firstRelease: 'v1.0.0', lastRelease: 'v1.2.0', lastReleaseDate: V12_DATE },
      { pattern: '/in-ledger', methods: ['GET'], origin: 'server', status: 'retired', firstRelease: 'v1.0.0', lastRelease: 'v1.1.0', lastReleaseDate: '2026-10-01' },
    ],
  });
  fs.writeFileSync(path.join(dir, 'seep-routes.json'), formatLedger(ledger));

  const access = [
    line('alice', '2026-12-20', 'GET /orders/12345?x=1', 200),
    line('bob', '2026-12-21', 'GET /orders/67890', 200, '23:30:00', '-0200'), // 2026-12-22 UTC
    line('-', '2026-12-21', 'GET /orders/11111', 200), // no user
    line('alice', '2026-12-21', 'GET /missing', 404),
    line('alice', '2026-12-21', 'GET /cached', 304),
    line('alice', '2026-01-01', 'GET /old-window', 200),
    line('alice', FROM, 'GET /edge-in', 200, '00:00:00'),
    line('alice', addDays(FROM, -1), 'GET /edge-out', 200, '23:59:59'),
    line('alice', '2026-12-21', 'GET /users/42', 200), // live
    line('alice', '2026-12-22', 'HEAD /both', 200), // a scan candidate
    line('alice', '2026-12-21', 'GET /x/%2Fy', 200), // refused: escape
    line('alice', '2026-12-21', 'GET /a/../etc', 200), // refused: dot-dot
    line('alice', '2026-12-21', 'GET /assets/app-4f3a.js', 200), // static file
    line('alice', '2026-12-21', 'POST /profile/', 201),
    line('alice', '2026-12-21', 'GET /in-ledger', 200), // in the ledger
    'not a log line',
    '',
  ].join('\n');
  fs.writeFileSync(path.join(dir, 'access.log'), access);

  const json = [
    { time: '2026-12-01T08:00:00Z', method: 'get', url: '/reports/9f8e7d6c5b4a39281706f5e4d3c2b1a0?tab=1', status: 200, userId: 'u1' },
    { timestamp: Date.UTC(2026, 11, 5, 12), req: { method: 'POST', url: '/items/550e8400-e29b-41d4-a716-446655440000', user: { id: 'u2' } }, res: { statusCode: 201 } },
    { ts: Date.UTC(2026, 11, 6, 12) / 1000, request_method: 'DELETE', uri: 'https://app.example.com/items/550e8400-e29b-41d4-a716-446655440001?x=1', status_code: '204', username: 'carol' },
    { '@timestamp': '2026-12-02T00:00:00Z', method: 'GET', path: '/empty-user', statusCode: 200, user: '' },
    { time: '2026-12-02T00:00:00Z', method: 'GET', path: '/dash-user', status: 200, uid: '-' },
    { time: '2026-12-02T00:00:00Z', method: 'GET', path: '/pad', status: 200, user: 'u1', pad: 'x'.repeat(70 * 1024) },
    { time: '2026-12-02T00:00:00Z', method: 'GET', path: '/json-404', status: 404, user: 'u1' },
    { time: '2026-12-02T00:00:00Z', method: 'GET', path: '/api/things', status: 200, user: 'u1' },
    { time: '2026-12-03T00:00:00Z', method: 'GET', path: '/reports/0123456789abcdef', status: 200, user_id: 7, account: 'acc-1' },
  ]
    .map((o) => JSON.stringify(o))
    .concat(['not json', ''])
    .join('\n');
  fs.writeFileSync(path.join(dir, 'app.jsonl'), json);
  fs.writeFileSync(path.join(dir, 'app.jsonl.gz'), zlib.gzipSync(json));
  return dir;
}

/** @param {any} c */
const show = (c) => `${c.origin} ${c.source} ${c.methods.join(',')} ${c.pattern} ${c.firstRelease}..${c.lastRelease} ${c.lastReleaseDate} ${c.hits} ${c.lastSeen}`;
/** @param {string} dir @param {string} f */
const readJson = (dir, f) => JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'));

test('backfill: scan, logs, exclusion, --apply and emit on a temporary git repo', async () => {
  assert.equal(FROM, '2026-07-02');
  const dir = makeRepo();
  try {
    const ledgerBefore = fs.readFileSync(path.join(dir, 'seep-routes.json'));
    const r = await run(dir, ['backfill', '--today', TODAY, '--log', 'access.log', '--log', 'app.jsonl']);
    assert.equal(r.code, 0, r.err);
    assert.equal(r.err, '');
    assert.deepEqual(fs.readFileSync(path.join(dir, 'seep-routes.json')), ledgerBefore, 'backfill does not change the ledger');
    const review = readJson(dir, BACKFILL_FILE);
    assert.equal(review.version, 1);
    assert.equal(review.generated, TODAY);
    assert.equal(review.days, 180);
    assert.deepEqual(review.candidates.map(show), [
      `server scan * /any v1.2.0..v1.2.0 ${V12_DATE} 0 null`,
      `server scan GET,POST /book v1.1.0..v1.2.0 ${V12_DATE} 0 null`,
      `server scan+log GET /both v1.1.0..v1.2.0 ${V12_DATE} 1 2026-12-22`,
      `client scan GET /dash/:tab v1.2.0..v1.2.0 ${V12_DATE} 0 null`,
      `server log GET /edge-in log..log ${FROM} 1 ${FROM}`,
      `server scan GET /gone-a v1.1.0..v1.1.0 ${FROM} 0 null`,
      'server log DELETE,POST /items/:id log..log 2026-12-06 2 2026-12-06',
      `server scan POST /new-gone v1.2.0..v1.2.0 ${V12_DATE} 0 null`,
      `server scan DELETE /old-del v1.2.0..v1.2.0 ${V12_DATE} 0 null`,
      'server log GET /orders/:id log..log 2026-12-22 2 2026-12-22',
      'server log POST /profile log..log 2026-12-21 1 2026-12-21',
      `client scan GET /reports v1.2.0..v1.2.0 ${V12_DATE} 0 null`,
      'server log GET /reports/:id log..log 2026-12-03 2 2026-12-03',
      `server scan GET /tpl v1.2.0..v1.2.0 ${V12_DATE} 0 null`,
    ]);
    const both = review.candidates.find((/** @type {any} */ c) => c.pattern === '/both');
    assert.deepEqual(both.files, ['src/app.js']);
    assert.deepEqual(both.notes, ['src/app.js: basePath("/v1")', 'src/app.js: prefix("/admin")', 'src/app.js: route("/hono")', 'src/app.js: use("/api")']);
    assert.equal(both.accept, false);
    const dash = review.candidates.find((/** @type {any} */ c) => c.pattern === '/dash/:tab');
    assert.deepEqual([dash.files, dash.notes], [['src/client.jsx'], []]);
    const orders = review.candidates.find((/** @type {any} */ c) => c.pattern === '/orders/:id');
    assert.deepEqual([orders.files, orders.notes, Object.keys(orders)], [
      [],
      [],
      ['pattern', 'methods', 'origin', 'source', 'firstRelease', 'lastRelease', 'lastReleaseDate', 'hits', 'lastSeen', 'files', 'notes', 'accept'],
    ]);
    assert.match(r.out, /window 2026-07-02 to 2026-12-29 \(180 days\)/);
    assert.match(r.out, /scan: 2 release tags \(v1\.1\.0 to v1\.2\.0\); 3 found routes left out \(live or in the ledger\)/);
    assert.match(r.out, /log access\.log \(combined\): 16 lines, 15 in the format, 14 with a user/);
    assert.match(r.out, /in access\.log, the remote-user column is not proof of a signed-in session/);
    assert.match(r.out, /log app\.jsonl \(json\): 9 lines/, 'the line over 64 KiB is skipped');
    assert.match(r.out, /wrote seep-routes\.backfill\.json: 14 candidates: 8 from the scan, 5 from the logs, 1 from both/);
    assert.match(r.out, /backfill --apply/);

    // The same input gives the same bytes.
    const first = fs.readFileSync(path.join(dir, BACKFILL_FILE));
    assert.equal((await run(dir, ['backfill', '--today', TODAY, '--log', 'access.log', '--log', 'app.jsonl', '--out', 'again.json'])).code, 0);
    assert.deepEqual(fs.readFileSync(path.join(dir, 'again.json')), first);

    // One day less: v1.1.0 (dated on the first day of the 180-day window) and the log line of
    // that day are out.
    assert.equal((await run(dir, ['backfill', '--today', TODAY, '--days', '179', '--log', 'access.log', '--out', 'd179.json'])).code, 0);
    const d179 = readJson(dir, 'd179.json');
    assert.equal(d179.days, 179);
    const pats = d179.candidates.map((/** @type {any} */ c) => c.pattern);
    assert.ok(!pats.includes('/gone-a') && !pats.includes('/edge-in'), pats.join(' '));
    assert.equal(d179.candidates.find((/** @type {any} */ c) => c.pattern === '/book').firstRelease, 'v1.2.0');

    // --user-field: only that field gives the user; a .gz log is read.
    assert.equal((await run(dir, ['backfill', '--today', TODAY, '--log', 'app.jsonl.gz', '--user-field', 'account', '--out', 'uf.json'])).code, 0);
    assert.deepEqual(readJson(dir, 'uf.json').candidates.filter((/** @type {any} */ c) => c.source !== 'scan').map(show), ['server log GET /reports/:id log..log 2026-12-03 1 2026-12-03']);

    // A log with no user field gives no candidates, and the summary says so.
    fs.writeFileSync(path.join(dir, 'anon.log'), [line('-', '2026-12-20', 'GET /anon', 200), line('-', '2026-12-21', 'GET /anon2', 200)].join('\n') + '\n');
    const anon = await run(dir, ['backfill', '--today', TODAY, '--log', 'anon.log', '--log-format', 'combined', '--out', 'anon.json']);
    assert.equal(anon.code, 0, anon.err);
    assert.match(anon.out, /no line of anon\.log has a user, so it gives no candidates/);
    assert.equal(readJson(dir, 'anon.json').candidates.filter((/** @type {any} */ c) => c.source !== 'scan').length, 0);

    // --apply: a reviewer accepts five rows; /old-del reached the ledger in the meantime.
    for (const c of review.candidates) c.accept = ['/gone-a', '/new-gone', '/orders/:id', '/both', '/old-del'].includes(c.pattern);
    fs.writeFileSync(path.join(dir, BACKFILL_FILE), JSON.stringify(review, null, 2));
    const before = parseLedger(readJson(dir, 'seep-routes.json'));
    const oldDel = { pattern: '/old-del', methods: ['DELETE'], origin: 'server', status: 'retired', firstRelease: 'v1.2.0', lastRelease: 'v1.2.0', lastReleaseDate: '2026-11-20' };
    fs.writeFileSync(path.join(dir, 'seep-routes.json'), formatLedger({ version: 1, routes: [...before.routes, /** @type {any} */ (oldDel)] }));
    const existing = readJson(dir, 'seep-routes.json').routes;
    const ap = await run(dir, ['backfill', '--apply']);
    assert.equal(ap.code, 0, ap.err);
    assert.match(ap.out, /skipped \/old-del: the pattern is already in seep-routes\.json/);
    assert.match(ap.out, /added 4 retired rows to seep-routes\.json from seep-routes\.backfill\.json/);
    assert.match(ap.out, /seep-routes emit/);
    const after = readJson(dir, 'seep-routes.json');
    for (const row of existing) assert.deepEqual(after.routes.find((/** @type {any} */ x) => x.pattern === row.pattern), row, `${row.pattern} did not change`);
    assert.deepEqual(after.routes.find((/** @type {any} */ x) => x.pattern === '/gone-a'), {
      pattern: '/gone-a', methods: ['GET'], origin: 'server', status: 'retired', firstRelease: 'v1.1.0', lastRelease: 'v1.1.0', lastReleaseDate: FROM,
    });
    assert.deepEqual(after.routes.find((/** @type {any} */ x) => x.pattern === '/orders/:id'), {
      pattern: '/orders/:id', methods: ['GET'], origin: 'server', status: 'retired', firstRelease: 'log', lastRelease: 'log', lastReleaseDate: '2026-12-22',
    });
    assert.equal(after.routes.length, existing.length + 4);
    assert.equal(fs.readFileSync(path.join(dir, 'seep-routes.json'), 'utf8'), formatLedger(parseLedger(after)), 'the ledger formatter wrote the file');

    // A second --apply adds nothing and does not write.
    const ledgerNow = fs.readFileSync(path.join(dir, 'seep-routes.json'));
    const ap2 = await run(dir, ['backfill', '--apply', BACKFILL_FILE]);
    assert.equal(ap2.code, 0, ap2.err);
    assert.match(ap2.out, /no row to add/);
    assert.deepEqual(fs.readFileSync(path.join(dir, 'seep-routes.json')), ledgerNow);

    // emit: expiry = last-release date + 3 months (D19); /gone-a (2026-07-02) expired at once.
    const e = await run(dir, ['emit', '--today', TODAY]);
    assert.equal(e.code, 0, e.err);
    assert.deepEqual(readJson(dir, 'seep-routes.emit.json').retiredPaths, [
      { path: '/both', expires: '2027-02-15' },
      { path: '/in-ledger', expires: '2027-01-01' },
      { path: '/new-gone', expires: '2027-02-15' },
      { path: '/old-del', expires: '2027-02-20' },
      { path: '/orders/:id', expires: '2027-03-22' },
    ]);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('backfill: errors exit 2 with one line; backfill options belong to backfill', () => {
  const dir = makeRepo();
  try {
    /** @param {string[]} args */
    const fails = (args) => {
      const r = cli(dir, args);
      assert.equal(r.code, 2, `${args.join(' ')}: ${r.out}${r.err}`);
      return r;
    };
    const missing = fails(['backfill', '--today', TODAY, '--log', 'missing.log']);
    assert.equal(missing.err, 'seep-routes: log missing.log: ENOENT\n');
    assert.ok(!fs.existsSync(path.join(dir, BACKFILL_FILE)), 'no review file after an error');
    // A log that cannot be read, a truncated .gz and a .gz that is not gzip: one line, exit 2.
    const gz = fs.readFileSync(path.join(dir, 'app.jsonl.gz'));
    fs.writeFileSync(path.join(dir, 'cut.jsonl.gz'), gz.subarray(0, gz.length - 12));
    assert.match(fails(['backfill', '--today', TODAY, '--log', 'cut.jsonl.gz']).err, /^seep-routes: log cut\.jsonl\.gz: [^\n]+\n$/);
    fs.writeFileSync(path.join(dir, 'plain.log.gz'), 'not gzip data\n'.repeat(20));
    assert.match(fails(['backfill', '--today', TODAY, '--log', 'plain.log.gz']).err, /^seep-routes: log plain\.log\.gz: [^\n]+\n$/);
    if (process.platform !== 'win32' && process.getuid?.() !== 0) {
      for (const f of ['locked.log', 'locked.log.gz']) {
        fs.copyFileSync(path.join(dir, f.endsWith('.gz') ? 'app.jsonl.gz' : 'access.log'), path.join(dir, f));
        fs.chmodSync(path.join(dir, f), 0o000);
        assert.equal(fails(['backfill', '--today', TODAY, '--log', f]).err, `seep-routes: log ${f}: EACCES\n`);
      }
    }
    assert.ok(!fs.existsSync(path.join(dir, BACKFILL_FILE)), 'no review file after an error');
    fails(['backfill', '--days', '0']);
    fails(['backfill', '--days', 'x']);
    fails(['backfill', '--log-format', 'xml']);
    fails(['list', '--log', 'access.log']);
    fails(['backfill', '--apply', '--days', '3']);
    fs.writeFileSync(path.join(dir, 'bad.json'), JSON.stringify({ version: 1, generated: TODAY, days: 180, candidates: [{ pattern: '/x', accept: 'yes' }] }));
    const bad = fails(['backfill', '--apply', 'bad.json']);
    assert.equal(bad.err, 'seep-routes: review row "/x": accept is not true or false\n');
    fs.writeFileSync(path.join(dir, 'bad2.json'), JSON.stringify({ version: 1, candidates: [{ pattern: '/*', methods: ['GET'], origin: 'server', firstRelease: null, lastRelease: null, lastReleaseDate: TODAY, accept: true }] }));
    assert.match(fails(['backfill', '--apply', 'bad2.json']).err, /^seep-routes: review row "\/\*": pattern is not a path pattern\n$/);
    const ok = cli(dir, ['backfill', '--today', TODAY]);
    assert.equal(ok.code, 0, ok.err);
    assert.match(ok.out, /wrote seep-routes\.backfill\.json/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('scanSource: server calls, route chains, JSX routes and mounts; comments and ${} templates ignored', () => {
  const src = [
    "app.get('/a', h); app.get(`/t/${id}`, h); app.get(`/plain`, h);",
    "// app.get('/c1', h)",
    "/* app.get('/c2', h) */",
    'app.post("/b/:id?", h); m.get(\'/no-handler\'); const s = "http://example.com/x"; app.put(\'/after-url\', h);',
    "router.route('/r').get(h).put(function (req, res) { res.send('(') }); router.route('/r2'); app.route('/m', sub);",
    "app.use('/api', r); app.use(express.json()); h.basePath('/v1'); new Router({ prefix: '/k' }); app.use('/', r);",
    'const x = <Routes><Route path="/c/:id" element={<C a={1} />} /><Route element={<X/>} path=\'/s\' /><Route path={\'/q\'} /><Route path="rel" /><Route path="*" /></Routes>;',
    "app.get('*', h); app.all('/any', h); app.get('/files/*', h); app.delete('/d', h); app.head('/hd', h);",
    "fastify.get<{ Params: { id: string } }>('/typed/:id', opts, h); if (a.get < b) f('/no', 1);",
  ].join('\n');
  const s = scanSource(src);
  assert.deepEqual(s.routes.map((r) => `${r.origin} ${r.methods.join(',')} ${r.pattern}`), [
    'server GET /a',
    'server * /any',
    'server POST /b',
    'server POST /b/:id',
    'client GET /c/:id',
    'server DELETE /d',
    'server GET /files/*',
    'server HEAD /hd',
    'server GET /plain',
    'server PUT /after-url',
    'client GET /q',
    'server GET,PUT /r',
    'server * /r2',
    'client GET /s',
    'server GET /typed/:id',
  ].sort((a, b) => {
    const pa = a.split(' ')[2];
    const pb = b.split(' ')[2];
    return pa < pb ? -1 : pa > pb ? 1 : 0;
  }));
  assert.deepEqual(s.mounts, ['basePath("/v1")', 'prefix("/k")', 'route("/m")', 'use("/api")']);
});

test('log lines: combined and JSON fields, user rules, paths and ids', () => {
  assert.deepEqual(parseCombinedLine(line('alice', '2026-12-20', 'GET /x?y=1', 200)), { method: 'GET', target: '/x?y=1', status: 200, date: '2026-12-20', user: 'alice' });
  assert.equal(parseCombinedLine(line('-', '2026-12-20', 'GET /x', 200))?.user, null);
  assert.equal(parseCombinedLine(line('bob', '2026-12-31', 'GET /x', 200, '23:30:00', '-0100'))?.date, '2027-01-01');
  assert.equal(parseCombinedLine('example.com:443 ' + line('carol', '2026-12-20', 'GET /v', 200))?.user, 'carol', 'vhost_combined');
  assert.equal(parseCombinedLine('198.51.100.7 - - [20/Dec/2026:10:00:00 +0000] "-" 400 0'), null);
  assert.equal(parseCombinedLine('garbage'), null);

  assert.deepEqual(parseJsonLine('{"time":1766232000,"method":"post","path":"/p","status":"201","user":"u"}'), { method: 'POST', target: '/p', status: 201, date: '2025-12-20', user: 'u' });
  assert.equal(parseJsonLine('{"ts":"2026-12-20T10:00:00+05:00","method":"GET","url":"/p","statusCode":200,"username":"n"}')?.date, '2026-12-20');
  assert.equal(parseJsonLine('{"ts":1797760800000,"method":"GET","url":"/p","statusCode":200}')?.date, '2026-12-20', 'epoch milliseconds');
  assert.equal(parseJsonLine('{"time":"2026-12-20T00:00:00Z","method":"GET","url":"/p","status":200,"user":"","userId":"u2"}')?.user, 'u2', 'the first non-empty user field');
  assert.equal(parseJsonLine('{"time":"2026-12-20T00:00:00Z","method":"GET","url":"/p","status":200,"user":"u"}', 'account')?.user, null, '--user-field only');
  assert.equal(parseJsonLine('{"time":"2026-12-20T00:00:00Z","method":"GET","url":"/p","status":200,"ctx":{"uid":"z"}}', 'ctx.uid')?.user, 'z', 'a dotted user field');
  assert.equal(parseJsonLine('{"time":"2026-12-20T00:00:00Z","url":"/p","status":200,"user":"u"}'), null, 'no method');
  assert.equal(parseJsonLine('[1,2]'), null);

  assert.equal(logPath('/a/b/?q=1#f'), '/a/b');
  assert.equal(logPath('https://www.example.com/a?b'), '/a');
  assert.equal(logPath('/%61%62c'), '/abc');
  assert.equal(logPath('//x//y'), '/x/y');
  assert.equal(logPath('/x/%2Fy'), null);
  assert.equal(logPath('/a/../b'), null);
  assert.equal(logPath('/caf\u00e9'), null);
  assert.equal(logPath('/a/:b'), null, 'reads as a pattern');
  assert.equal(logPath('/a/*'), null, 'reads as a pattern');
  assert.equal(idPattern('/u/123/doc/550e8400-e29b-41d4-a716-446655440000/v/0123456789abcdef/abc123'), '/u/:id/doc/:id/v/:id/abc123');
  assert.equal(idPattern('/'), '/');
});

test('log lines: times in UTC whatever the machine, epoch units, combined times in JSON; deep users; ids', () => {
  /** @param {unknown} time */
  const date = (time) => parseJsonLine(JSON.stringify({ time, method: 'GET', path: '/p', status: 200, user: 'u' }))?.date ?? null;
  assert.equal(date('2026-12-28T23:30:00'), '2026-12-28', 'an ISO time with no offset is UTC');
  assert.equal(date('2026-12-28 23:30:00.123'), '2026-12-28');
  assert.equal(date('2026-12-28T23:30:00-02:00'), '2026-12-29');
  assert.equal(date('28/Dec/2026:23:30:00 -0200'), '2026-12-29', 'a combined-log time');
  assert.equal(date(1767000000), '2025-12-29', 'seconds');
  assert.equal(date(1767000000123), '2025-12-29', 'milliseconds');
  assert.equal(date(1767000000123456), '2025-12-29', 'microseconds');
  assert.equal(date('1767000000123456789'), '2025-12-29', 'nanoseconds');
  assert.equal(date('yesterday'), null);

  // A deep user value does not throw: a runtime whose stack it exceeds gives no user, the line still reads.
  const deep = `{"time":"2026-12-20T00:00:00Z","method":"GET","path":"/p","status":200,"user":${'['.repeat(30000)}${']'.repeat(30000)}}`;
  assert.ok(deep.length < 64 * 1024);
  const rec = parseJsonLine(deep);
  assert.deepEqual(rec && [rec.method, rec.target, rec.date, rec.user === null || typeof rec.user === 'string'], ['GET', '/p', '2026-12-20', true]);

  // Generated ids (cuid, ULID, nanoid) and ids with a file extension group; the first segment stays.
  assert.equal(idPattern('/projects/cjld2cjxh0000qzrmn831i7rn'), '/projects/:id');
  assert.equal(idPattern('/o/01ARZ3NDEKTSV4RRFFQ69G5FAV/items'), '/o/:id/items');
  assert.equal(idPattern('/s/V1StGXR8_Z5jdHi6B-myT'), '/s/:id');
  assert.equal(idPattern('/invoices/12345.pdf'), '/invoices/:id');
  assert.equal(idPattern('/docs/getting-started-with-the-api'), '/docs/getting-started-with-the-api', 'no digit: a word');
  assert.equal(idPattern('/12345'), '/12345');
  assert.equal(idPattern('/12345/edit/67890'), '/12345/edit/:id');
  assert.equal(broadPattern('/:id'), true);
  assert.equal(broadPattern('/:a/:b/*'), true);
  assert.equal(broadPattern('/:id/avatar'), false);
  assert.equal(broadPattern('/'), false);
});

test('scanSource: Koa route names, path arrays, client route objects; mount prefixes', () => {
  const src = [
    "router.get('user', '/users/:id', show); router.post('login', '/login', h); cache.get('k', 'v', x);",
    "app.get(['/a1', '/a2'], h); app.put([\"/b1\"], h); app.get(['/c1'].concat(x));",
    "const routes = [{ path: '/vue', component: Vue }, { component: () => import('./X.vue'), path: '/lazy' },",
    "  { path: '/rr', element: <Home a={1} />, children: [{ path: 'child', element: <C /> }] }];",
    "fetch({ path: '/api/not-a-route', method: 'GET' });",
    "app.use('/api', api); r.basePath('/v2');",
  ].join('\n');
  const s = scanSource(src);
  assert.deepEqual(s.routes.map((r) => `${r.origin} ${r.methods.join(',')} ${r.pattern}`).sort(), [
    'client GET /lazy',
    'client GET /rr',
    'client GET /vue',
    'server GET /a1',
    'server GET /a2',
    'server GET /users/:id',
    'server POST /login',
    'server PUT /b1',
  ]);
  assert.deepEqual(s.prefixes, ['/api', '/v2']);
});

test('backfill: routers mounted from another file are matched with their prefix; broad patterns', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'seep-backfill-mount-'));
  try {
    const at = `${V12_DATE}T12:00:00Z`;
    git(dir, ['init', '-q', '-b', 'main'], at);
    writeFiles(dir, {
      'seep-routes.config.mjs': CONFIG,
      'routes.json': JSON.stringify({ server: ['GET /api/users', 'GET /api/users/:id', 'GET /admin/report'], client: [] }),
      'src/app.js': "app.use('/api/users', usersRouter);\napp.get('/:a/:b/:c', h);\n",
      'src/routes/users.js': "router.get('/', list);\nrouter.get('/:id', show);\nrouter.get('/:id/avatar', avatar);\n",
      'src/routes/legacy.js': "router.get('/report', report);\n",
    });
    git(dir, ['add', '-A'], at);
    git(dir, ['commit', '-q', '-m', 'one'], at);
    git(dir, ['tag', 'v1.0.0'], at);
    fs.writeFileSync(path.join(dir, 'seep-routes.json'), formatLedger(parseLedger({ version: 1, routes: [] })));
    const r = await run(dir, ['backfill', '--today', TODAY]);
    assert.equal(r.code, 0, r.err);
    assert.match(r.out, /0 found routes left out \(live or in the ledger\), and 3 more that a live or ledger route has under a mount prefix/);
    const review = readJson(dir, BACKFILL_FILE);
    assert.deepEqual(review.candidates.map((/** @type {any} */ c) => [c.pattern, c.files, c.notes]), [
      ['/:a/:b/:c', ['src/app.js'], [
        'the pattern has no literal segment, so it matches every path of 3 segments; --apply refuses the row unless you add "broad": true to it',
        'src/app.js: use("/api/users")',
      ]],
      ['/:id/avatar', ['src/routes/users.js'], ['src/app.js: use("/api/users")']],
    ]);
    // --apply refuses the broad row until it has "broad": true.
    for (const c of review.candidates) c.accept = true;
    fs.writeFileSync(path.join(dir, BACKFILL_FILE), JSON.stringify(review, null, 2));
    const refused = await run(dir, ['backfill', '--apply']);
    assert.equal(refused.code, 2);
    assert.match(refused.err, /review row "\/:a\/:b\/:c": the pattern has no literal segment/);
    review.candidates[0].broad = true;
    fs.writeFileSync(path.join(dir, BACKFILL_FILE), JSON.stringify(review, null, 2));
    const ap = await run(dir, ['backfill', '--apply']);
    assert.equal(ap.code, 0, ap.err);
    assert.match(ap.out, /added 2 retired rows/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('backfill: the summary counts lines in the format, times that do not read, and the row cap', async () => {
  const dir = makeRepo();
  try {
    const nginx = [{ time_local: '28/Dec/2026:13:55:36 +0000', request: 'GET /x HTTP/1.1', status: 200, remote_user: 'a' }, { time_local: '28/Dec/2026:13:55:37 +0000', request: 'GET /y HTTP/1.1', status: 200, remote_user: 'a' }];
    fs.writeFileSync(path.join(dir, 'nginx.jsonl'), nginx.map((o) => JSON.stringify(o)).join('\n') + '\n');
    const a = await run(dir, ['backfill', '--today', TODAY, '--log', 'nginx.jsonl', '--out', 'n.json']);
    assert.equal(a.code, 0, a.err);
    assert.match(a.out, /log nginx\.jsonl \(json\): 2 lines, 0 in the format, 0 with a user/);
    assert.match(a.out, /no line of nginx\.jsonl is in the json format, so it gives no candidates: a JSON line needs a method/);

    fs.writeFileSync(path.join(dir, 'badtime.jsonl'), JSON.stringify({ time: 'yesterday', method: 'GET', path: '/x', status: 200, user: 'u' }) + '\n');
    const b = await run(dir, ['backfill', '--today', TODAY, '--log', 'badtime.jsonl', '--out', 'b.json']);
    assert.match(b.out, /note: 1 line of badtime\.jsonl has a time that does not read/);

    const many = [];
    for (let i = 0; i < MAX_LOG_ROWS + 3; i++) many.push(JSON.stringify({ time: '2026-12-20T00:00:00Z', method: 'GET', path: `/p${i}`, status: 200, user: 'u' }));
    fs.writeFileSync(path.join(dir, 'many.jsonl'), many.join('\n') + '\n');
    const c = await run(dir, ['backfill', '--today', TODAY, '--log', 'many.jsonl', '--out', 'm.json']);
    assert.equal(c.code, 0, c.err);
    assert.equal(readJson(dir, 'm.json').candidates.filter((/** @type {any} */ x) => x.source === 'log').length, MAX_LOG_ROWS);
    assert.match(c.out, new RegExp(`the log rows reached the cap of ${MAX_LOG_ROWS}; 3 more log lines gave no row`));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('applyReview: only accepted rows, existing patterns skipped, bad rows refused', () => {
  const ledger = parseLedger({ version: 1, routes: [{ pattern: '/x', methods: ['GET'], origin: 'server', status: 'live', firstRelease: 'v1', lastRelease: 'v2', lastReleaseDate: '2026-12-01' }] });
  const row = { methods: ['get'], origin: 'server', source: 'scan', firstRelease: 'v1', lastRelease: 'v1', lastReleaseDate: '2026-10-01', hits: 0, lastSeen: null, files: [], notes: [] };
  const { ledger: l, added, skipped } = applyReview(ledger, {
    version: 1,
    generated: TODAY,
    days: 180,
    candidates: [
      { ...row, pattern: '/x', accept: true },
      { ...row, pattern: '/y', accept: true },
      { ...row, pattern: '/y', origin: 'client', accept: true },
      { ...row, pattern: '/z', accept: false },
    ],
  });
  assert.deepEqual(skipped, ['/x', '/y']);
  assert.deepEqual(added.map((r) => r.pattern), ['/y']);
  assert.deepEqual(l.routes.map((r) => `${r.pattern} ${r.status} ${r.methods.join(',')}`), ['/x live GET', '/y retired GET']);
  assert.throws(() => applyReview(ledger, { version: 2, candidates: [] }), /version/);
  assert.throws(() => applyReview(ledger, { version: 1, candidates: [{ ...row, pattern: '/w', lastReleaseDate: '2026-02-30', accept: true }] }), /lastReleaseDate/);
  assert.throws(() => applyReview(ledger, { version: 1, candidates: [{ ...row, pattern: '/w', origin: 'edge', accept: true }] }), /origin/);
});
