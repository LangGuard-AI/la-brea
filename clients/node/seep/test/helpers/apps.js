// The same small app on each P2 framework: a header from earlier middleware (X-App), a body
// parser, GET /health, GET /api/users/:id (a mounted router or prefix), an error handler, and
// either no hook, the miss hook, the fallback hook, or the SPA shell alone. Each factory gives a
// Node.js request listener.

import express4 from 'express4';
import express5 from 'express5';
import connect from 'connect';
import bodyParser from 'body-parser';
import Koa2 from 'koa2';
import Koa3 from 'koa3';
import koaBodyparser from 'koa-bodyparser';
import { bodyParser as koaBodyParser6 } from '@koa/bodyparser';
import Router from '@koa/router';
import { Hono as Hono4 } from 'hono4';
import { Hono as Hono5 } from 'hono';
import { getRequestListener } from '@hono/node-server';
import * as ex from '../../src/adapters/express.js';
import * as cn from '../../src/adapters/connect.js';
import * as ko from '../../src/adapters/koa.js';
import * as ho from '../../src/adapters/hono.js';

export const SHELL = '<!doctype html><title>app</title><div id="root"></div>\n';

/**
 * @typedef {object} AppOptions
 * @property {'none' | 'miss' | 'fallback' | 'shell'} hook
 * @property {any} [seep] the package instance; undefined: the zero-argument form
 * @property {boolean} [keepRaw] Express and Connect: keepRaw on the body parsers (default true)
 * @property {boolean} [etag] Express: the etag setting (default on)
 * @property {Function} [appNotFound] Hono: the app's own not-found handler
 */

/**
 * @typedef {object} Framework
 * @property {string} name
 * @property {(o: AppOptions) => (req: any, res: any) => void} make
 * @property {(native: any) => unknown} readTag where app code reads the tag
 * @property {boolean} [jsonEtag] JSON bait gets an ETag by default
 */

/** @param {any} express @param {AppOptions} o */
function expressApp(express, o) {
  const app = express();
  if (o.etag === false) app.set('etag', false);
  app.use((/** @type {any} */ _req, /** @type {any} */ res, /** @type {any} */ next) => {
    res.setHeader('X-App', '1');
    next();
  });
  const raw = o.keepRaw === false ? {} : { verify: ex.keepRaw };
  app.use(express.json(raw));
  app.use(express.urlencoded({ extended: true, ...raw }));
  app.get('/health', (/** @type {any} */ _req, /** @type {any} */ res) => res.type('text').send('ok'));
  const api = express.Router();
  api.get('/users/:id', (/** @type {any} */ req, /** @type {any} */ res) => res.json({ id: req.params.id }));
  app.use('/api', api);
  const shell = (/** @type {any} */ req, /** @type {any} */ res) => {
    if (req.path === '/boom') throw new Error('boom');
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.end(SHELL);
  };
  if (o.hook === 'miss') app.use(o.seep === undefined ? ex.seep() : ex.seep(o.seep));
  if (o.hook === 'fallback') app.use(ex.fallback(shell, o.seep));
  if (o.hook === 'shell') app.use(shell);
  app.use((/** @type {any} */ err, /** @type {any} */ _req, /** @type {any} */ res, /** @type {any} */ _next) => {
    res.status(500).type('text').send('error: ' + err.message);
  });
  return app;
}

/** @param {AppOptions} o */
function connectApp(o) {
  const app = connect();
  app.use((/** @type {any} */ req, /** @type {any} */ res, /** @type {any} */ next) => {
    res.setHeader('X-App', '1');
    req.testRes = res; // the test reads res.seep through the request
    next();
  });
  const raw = o.keepRaw === false ? {} : { verify: cn.keepRaw };
  app.use(bodyParser.json(raw));
  app.use(bodyParser.urlencoded({ extended: true, ...raw }));
  app.use('/health', (/** @type {any} */ req, /** @type {any} */ res, /** @type {any} */ next) => {
    if (req.url !== '/') return next();
    res.setHeader('Content-Type', 'text/plain');
    res.end('ok');
  });
  app.use('/api/users', (/** @type {any} */ req, /** @type {any} */ res, /** @type {any} */ next) => {
    const m = /^\/([^/?]+)$/.exec(String(req.url).split('?')[0]);
    if (!m) return next();
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ id: m[1] }));
  });
  const shell = (/** @type {any} */ req, /** @type {any} */ res) => {
    if (String(req.url).split('?')[0] === '/boom') throw new Error('boom');
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.end(SHELL);
  };
  if (o.hook === 'miss') app.use(o.seep === undefined ? cn.seep() : cn.seep(o.seep));
  if (o.hook === 'fallback') app.use(cn.fallback(shell, o.seep));
  if (o.hook === 'shell') app.use(shell);
  app.use((/** @type {any} */ err, /** @type {any} */ _req, /** @type {any} */ res, /** @type {any} */ _next) => {
    res.statusCode = 500;
    res.setHeader('Content-Type', 'text/plain');
    res.end('error: ' + err.message);
  });
  return app;
}

/** @param {any} Koa @param {() => any} parser @param {AppOptions} o */
function koaApp(Koa, parser, o) {
  const app = new Koa();
  app.silent = true;
  if (o.hook === 'miss') app.use(o.seep === undefined ? ko.seep() : ko.seep(o.seep));
  app.use(async (/** @type {any} */ ctx, /** @type {any} */ next) => {
    try {
      await next();
    } catch (e) {
      ctx.status = 500;
      ctx.type = 'text';
      ctx.body = 'error: ' + /** @type {Error} */ (e).message;
    }
  });
  app.use(async (/** @type {any} */ ctx, /** @type {any} */ next) => {
    ctx.set('X-App', '1');
    await next();
  });
  app.use(parser());
  const router = new Router();
  router.get('/health', (/** @type {any} */ ctx) => {
    ctx.type = 'text';
    ctx.body = 'ok';
  });
  router.get('/api/users/:id', (/** @type {any} */ ctx) => {
    ctx.body = { id: ctx.params.id };
  });
  router.get('/api/gone/:id', (/** @type {any} */ ctx) => {
    ctx.status = 404; // an entity 404 with no body: not a route miss
  });
  app.use(router.routes());
  const shell = async (/** @type {any} */ ctx) => {
    if (ctx.path === '/boom') throw new Error('boom');
    ctx.type = 'html';
    ctx.body = SHELL;
  };
  if (o.hook === 'fallback') app.use(ko.fallback(shell, o.seep));
  if (o.hook === 'shell') app.use(shell);
  return app.callback();
}

/** @param {any} Hono @param {AppOptions} o */
export function honoApp(Hono, o) {
  const app = new Hono();
  app.use('*', async (/** @type {any} */ c, /** @type {any} */ next) => {
    await next();
    c.header('X-App', '1');
  });
  app.get('/health', (/** @type {any} */ c) => c.text('ok'));
  const api = new Hono();
  api.get('/users/:id', (/** @type {any} */ c) => c.json({ id: c.req.param('id') }));
  app.route('/api', api);
  app.onError((/** @type {any} */ e, /** @type {any} */ c) => c.text('error: ' + e.message, 500));
  const shell = (/** @type {any} */ c) => {
    if (c.req.path === '/boom') throw new Error('boom');
    return c.html(SHELL);
  };
  if (o.hook === 'miss') {
    if (o.appNotFound) app.notFound(o.seep === undefined ? ho.seep(o.appNotFound) : ho.seep(o.appNotFound, o.seep));
    else app.notFound(o.seep === undefined ? ho.seep() : ho.seep(o.seep));
  } else if (o.appNotFound) {
    app.notFound(o.appNotFound);
  }
  if (o.hook === 'fallback') app.all('*', ho.fallback(shell, o.seep));
  if (o.hook === 'shell') app.all('*', shell);
  return app;
}

const readExpress = (/** @type {any} */ req) => req.res?.locals?.seep;

/** @type {Framework[]} */
export const FRAMEWORKS = [
  { name: 'Express 4', make: (o) => expressApp(express4, o), readTag: readExpress, jsonEtag: true },
  { name: 'Express 5', make: (o) => expressApp(express5, o), readTag: readExpress, jsonEtag: true },
  { name: 'Connect', make: (o) => connectApp(o), readTag: (req) => req.testRes?.seep },
  { name: 'Koa 2', make: (o) => koaApp(Koa2, koaBodyparser, o), readTag: (ctx) => ctx.state?.seep },
  { name: 'Koa 3', make: (o) => koaApp(Koa3, () => koaBodyParser6(), o), readTag: (ctx) => ctx.state?.seep },
  { name: 'Hono 4 (Node.js server)', make: (o) => getRequestListener(honoApp(Hono4, o).fetch, { overrideGlobalObjects: false }), readTag: (c) => c.get('seep') },
  { name: 'Hono 5 (Node.js server)', make: (o) => getRequestListener(honoApp(Hono5, o).fetch, { overrideGlobalObjects: false }), readTag: (c) => c.get('seep') },
];

export { Hono4, Hono5 };
