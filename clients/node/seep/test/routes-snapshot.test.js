// Route snapshots against real frameworks (design section 15): the snapshot equals the declared
// routes, with no catch-all entries, and a GET /files/* method handler stays.

import test from 'node:test';
import assert from 'node:assert/strict';
import express4 from 'express4';
import express5 from 'express5';
import Koa2 from 'koa2';
import Koa3 from 'koa3';
import Router from '@koa/router';
import { Hono as Hono4 } from 'hono4';
import { Hono as Hono5 } from 'hono';
import {
  snapshotExpress, snapshotConnect, snapshotKoa, snapshotHono, snapshotApp, normalizePattern, flattenClientRoutes, detectFramework,
} from '../src/routes/index.js';
import { fallback as expressFallback } from '../src/adapters/express.js';
import { fallback as honoFallback } from '../src/adapters/hono.js';

const ok = (/** @type {any} */ _req, /** @type {any} */ res) => res.end('ok');

/** @param {import('../src/routes/snapshot.js').Snapshot} s */
const table = (s) => s.routes.map((r) => `${r.methods.join(',')} ${r.pattern}`);

test('normalizePattern: parameters, optional parts, wildcards and catch-alls', () => {
  assert.deepEqual(normalizePattern('/users/:id(\\d+)', 'express4').patterns, ['/users/:id']);
  assert.deepEqual(normalizePattern('/users/:id?', 'express4').patterns, ['/users', '/users/:id']);
  assert.deepEqual(normalizePattern('/files/*', 'express4').patterns, ['/files/*']);
  assert.deepEqual(normalizePattern('/files/*path', 'p2r8').patterns, ['/files/*']);
  assert.deepEqual(normalizePattern('/users{/:id}', 'p2r8').patterns, ['/users', '/users/:id']);
  assert.deepEqual(normalizePattern('/post/:id{[0-9]+}', 'hono').patterns, ['/post/:id']);
  assert.deepEqual(normalizePattern('/a//b/', 'auto').patterns, ['/a/b']);
  for (const [p, syn] of /** @type {const} */ ([['*', 'express4'], ['/*', 'hono'], ['/{*splat}', 'p2r8'], ['/*splat', 'p2r8'], ['/:pathMatch(.*)*', 'auto'], ['**', 'auto'], ['/(.*)', 'express4']])) {
    const n = normalizePattern(p, syn);
    assert.equal(n.catchAll, true, p);
    assert.deepEqual(n.patterns, [], p);
  }
});

for (const [name, express] of /** @type {const} */ ([['Express 4', express4], ['Express 5', express5]])) {
  test(`${name}: routes, a mounted router and nested routers; middleware and the SPA catch-all are dropped`, () => {
    const app = express();
    app.use(express.json());
    app.use((_req, _res, next) => next());
    app.get('/', ok);
    app.get('/health', ok);
    app.route('/items').get(ok).post(ok);
    app.all('/any', ok);
    app.get('/files/*' + (name === 'Express 5' ? 'path' : ''), ok);
    const api = express.Router();
    api.get('/users/:id', ok);
    api.put('/users/:id', ok);
    const admin = express.Router({ mergeParams: true });
    admin.delete('/sessions/:sid', ok);
    admin.use((_req, _res, next) => next());
    api.use('/admin', admin);
    const org = express.Router({ mergeParams: true });
    org.get('/members', ok);
    api.use('/orgs/:org', org);
    app.use('/api', api);
    app.use(express.static('/nonexistent'));
    app.use(expressFallback((/** @type {any} */ _req, /** @type {any} */ res) => res.end('shell'), { logger: false }));
    app.get(name === 'Express 5' ? '/{*splat}' : '*', ok);
    const s = snapshotExpress(app);
    assert.deepEqual(s.notes, []);
    assert.deepEqual(table(s), [
      'GET /',
      '* /any',
      'DELETE /api/admin/sessions/:sid',
      'GET /api/orgs/:org/members',
      'GET,PUT /api/users/:id',
      'GET /files/*',
      'GET /health',
      'GET,POST /items',
    ]);
    assert.equal(detectFramework(app), 'express');
    assert.deepEqual(snapshotApp(app), s);
  });

  test(`${name}: a mounted app gives a note; a router given alone is read`, () => {
    const app = express();
    const sub = express();
    sub.get('/x', ok);
    app.use('/sub', sub);
    const s = snapshotExpress(app);
    assert.deepEqual(s.routes, []);
    assert.match(s.notes[0], /mounted at \/sub/);
    const r = express.Router();
    r.get('/a/:b', ok);
    assert.deepEqual(table(snapshotExpress(r)), ['GET /a/:b']);
  });
}

test('Connect: the snapshot is the declared list; catch-alls are dropped', () => {
  const s = snapshotConnect(['GET /', 'GET,POST /login', '/api/:v/*', { path: '/hook', methods: ['post'] }, 'GET /files/*', 'GET *', '/*']);
  assert.deepEqual(s.notes, []);
  assert.deepEqual(table(s), ['GET /', '* /api/:v/*', 'GET /files/*', 'POST /hook', 'GET,POST /login']);
});

for (const [name, Koa] of /** @type {const} */ ([['Koa 2', Koa2], ['Koa 3', Koa3]])) {
  test(`${name} with @koa/router: prefix, nested routers, all(); middleware layers are dropped`, () => {
    const app = new Koa();
    app.use(async (_ctx, next) => next());
    const router = new Router();
    router.use(async (_ctx, next) => next());
    router.get('/', (ctx) => { ctx.body = 'x'; });
    router.get('/files/{*path}', (ctx) => { ctx.body = 'x'; });
    router.post('/login', (ctx) => { ctx.body = 'x'; });
    router.all('/any', (ctx) => { ctx.body = 'x'; });
    const api = new Router({ prefix: '/api' });
    api.get('/users/:id', (ctx) => { ctx.body = 'x'; });
    api.patch('/users/:id', (ctx) => { ctx.body = 'x'; });
    const nested = new Router();
    nested.get('/teams/:team', (ctx) => { ctx.body = 'x'; });
    api.use('/orgs/:org', nested.routes());
    app.use(router.routes());
    app.use(router.allowedMethods());
    app.use(api.routes());
    app.use(async (ctx) => { ctx.body = 'shell'; });
    const s = snapshotKoa(app);
    assert.deepEqual(s.notes, []);
    assert.deepEqual(table(s), [
      'GET /',
      '* /any',
      'GET /api/orgs/:org/teams/:team',
      'GET,PATCH /api/users/:id',
      'GET /files/*',
      'POST /login',
    ]);
    assert.equal(detectFramework(app), 'koa');
    assert.deepEqual(table(snapshotKoa([router])), ['GET /', '* /any', 'GET /files/*', 'POST /login']);
  });
}

for (const [name, Hono] of /** @type {const} */ ([['Hono 4', Hono4], ['Hono 5', Hono5]])) {
  test(`${name}: app.routes with route groups and basePath; middleware and the SPA catch-all are dropped`, () => {
    const app = new Hono();
    app.use('*', async (_c, next) => { await next(); });
    app.use('/api/*', async (_c, next) => { await next(); });
    app.get('/', (c) => c.text('x'));
    app.get('/files/*', (c) => c.text('x'));
    app.on(['GET', 'POST'], '/form', (c) => c.text('x'));
    app.all('/any', (c) => c.text('x'));
    const api = new Hono();
    api.get('/users/:id{[0-9]+}', (c) => c.text('x'));
    api.delete('/users/:id', (c) => c.text('x'));
    app.route('/api', api);
    const v2 = new Hono().basePath('/v2');
    v2.get('/ping', (c) => c.text('x'));
    app.route('/', v2);
    app.all('*', honoFallback((/** @type {any} */ c) => c.html('shell'), { logger: false }));
    app.get('*', (c) => c.text('x'));
    const s = snapshotHono(app);
    assert.deepEqual(s.notes, []);
    assert.deepEqual(table(s), [
      'GET /',
      '* /any',
      'DELETE,GET /api/users/:id',
      'GET /files/*',
      'GET,POST /form',
      'GET /v2/ping',
    ]);
    assert.equal(detectFramework(app), 'hono');
  });
}

test('client routes: react-router objects, vue-router records and Angular routes flatten; catch-alls go', () => {
  const react = [{ path: '/', children: [{ index: true }, { path: 'app/:id', children: [{ path: 'edit' }] }, { path: '*' }] }];
  assert.deepEqual(table(flattenClientRoutes(react)), ['GET /', 'GET /app/:id', 'GET /app/:id/edit']);
  const vue = [{ path: '/dash' }, { path: '/users/:id', children: [{ path: 'posts' }] }, { path: '/:pathMatch(.*)*' }];
  assert.deepEqual(table(flattenClientRoutes(vue)), ['GET /dash', 'GET /users/:id', 'GET /users/:id/posts']);
  const angular = [{ path: '', children: [{ path: 'settings' }] }, { path: 'reports/:year' }, { path: '**' }];
  assert.deepEqual(table(flattenClientRoutes(angular)), ['GET /', 'GET /reports/:year', 'GET /settings']);
});
