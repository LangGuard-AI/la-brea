// Scope rules: canonicalization (design section 15), path patterns, retired paths with expiry,
// the routes file and the real-user signals.

import test from 'node:test';
import assert from 'node:assert/strict';
import { canonicalTarget, matchOnlyPath, compilePattern, matchPattern, matchRetired, parseExpiry, parseRoutesFile, realUserSignal } from '../src/scope.js';
import { headerGetter } from '../src/core.js';

/** @param {string} raw */
const path = (raw) => {
  const c = canonicalTarget(raw);
  return c.ok ? c.path : null;
};

test('/%2eenv, //.env and /./.env match /.env', () => {
  for (const raw of ['/.env', '/%2eenv', '/%2Eenv', '//.env', '/./.env', '///./.env', '/%2e%65%6e%76']) assert.equal(path(raw), '/.env', raw);
});

test('%2F, a .. segment and an escaped .. are refused', () => {
  for (const raw of ['/a%2Fb', '/a%2fb', '/a/../.env', '/%2e%2e/.env', '/.%2e/.env', '/..', '/a/%zz', '/%00']) {
    assert.equal(canonicalTarget(raw).ok, false, raw);
  }
});

test('the match-only path decodes every escape for the exclusion checks; a .. or a bad escape gives null', () => {
  assert.equal(matchOnlyPath('/v1/users/a%40example.com?x=%2F'), '/v1/users/a@example.com');
  assert.equal(matchOnlyPath('/v1/search/my%20report'), '/v1/search/my report');
  assert.equal(matchOnlyPath('/files/r%C3%A9sum%C3%A9.pdf'), '/files/r\u00e9sum\u00e9.pdf');
  assert.equal(matchOnlyPath('//a/./b%2Fc'), '/a/b/c');
  for (const raw of ['/a/%zz', '/a/%2', '/a/%2e%2e%2fb', '/a/..%2Fb', '/caf\u00e9', 'x/%20', '/a%20#b']) assert.equal(matchOnlyPath(raw), null, raw);
});

test('shape: bytes 0x21-0x7E, origin-form, at most 2048 bytes, no fragment', () => {
  assert.equal(canonicalTarget('/caf\u00e9').ok, false);
  assert.equal(canonicalTarget('/a b').ok, false);
  assert.equal(canonicalTarget('http://example.com/.env').ok, false);
  assert.equal(canonicalTarget('*').ok, false);
  assert.equal(canonicalTarget('/x#y').ok, false);
  assert.equal(canonicalTarget('/' + 'a'.repeat(2047)).ok, true);
  assert.equal(canonicalTarget('/' + 'a'.repeat(2048)).ok, false);
});

test('the canonical target keeps the query as received', () => {
  const c = canonicalTarget('//x/./login?next=%2F&a=%41');
  assert.ok(c.ok);
  assert.equal(c.path, '/x/login');
  assert.equal(c.target, '/x/login?next=%2F&a=%41');
  const d = canonicalTarget('/a/.');
  assert.ok(d.ok);
  assert.equal(d.path, '/a/');
});

test('patterns: exact, :param segments and a trailing /*', () => {
  const exact = /** @type {any} */ (compilePattern('/old/page'));
  assert.equal(matchPattern(exact, '/old/page'), true);
  assert.equal(matchPattern(exact, '/old/page/'), true);
  assert.equal(matchPattern(exact, '/old/pages'), false);
  const param = /** @type {any} */ (compilePattern('/users/:id/edit'));
  assert.equal(matchPattern(param, '/users/42/edit'), true);
  assert.equal(matchPattern(param, '/users/edit'), false);
  const star = /** @type {any} */ (compilePattern('/files/*'));
  assert.equal(matchPattern(star, '/files/a'), true);
  assert.equal(matchPattern(star, '/files/a/b/c'), true);
  assert.equal(matchPattern(star, '/file'), false);
  assert.equal(compilePattern('/*'), null);
  assert.equal(compilePattern('*'), null);
  assert.equal(compilePattern('relative'), null);
});

test('retired paths apply before their expiry and not after', () => {
  const rf = parseRoutesFile({ version: 1, retiredPaths: [{ path: '/old/:id', expires: '2027-03-28' }, { path: '/legacy/*', expires: '2027-01-01T12:00:00Z' }] });
  const before = Date.UTC(2027, 2, 27, 23, 59);
  const at = Date.UTC(2027, 2, 28);
  assert.ok(matchRetired(rf.retired, '/old/7', before));
  assert.equal(matchRetired(rf.retired, '/old/7', at), null);
  assert.ok(matchRetired(rf.retired, '/legacy/a/b', Date.UTC(2027, 0, 1, 11)));
  assert.equal(matchRetired(rf.retired, '/legacy/a/b', Date.UTC(2027, 0, 1, 12)), null);
  assert.equal(rf.clientRoutes, null);
  assert.equal(parseExpiry('2027-03-28'), Date.UTC(2027, 2, 28));
  assert.ok(Number.isNaN(parseExpiry('next year')));
});

test('the routes file: client routes, and refusals', () => {
  const rf = parseRoutesFile({ version: 1, clientRoutes: ['/app', '/app/:id', '/*'] });
  assert.equal(rf.clientRoutes?.length, 2);
  assert.throws(() => parseRoutesFile({ version: 2 }));
  assert.throws(() => parseRoutesFile({ version: 1, retiredPaths: [{ path: '/x' }] }));
  assert.throws(() => parseRoutesFile({ version: 1, clientRoutes: ['nope'] }));
  assert.throws(() => parseRoutesFile([]));
});

test('real-user signals', () => {
  /** @param {Record<string, string>} h */
  const sig = (h, ru = false) => realUserSignal(headerGetter(h), ru);
  assert.equal(sig({}), null);
  assert.equal(sig({}, true), 'session');
  assert.equal(sig({ authorization: 'Bearer x' }), 'authorization');
  assert.equal(sig({ 'proxy-authorization': 'Basic x' }), 'authorization');
  assert.equal(sig({ 'sec-fetch-site': 'none' }), 'sec-fetch-site');
  assert.equal(sig({ host: 'www.example.com', referer: 'https://www.example.com/page' }), 'referer');
  assert.equal(sig({ host: 'www.example.com:8443', referer: 'https://WWW.example.com/page' }), 'referer');
  assert.equal(sig({ host: 'www.example.com', referer: 'https://other.example.com/' }), null);
  assert.equal(sig({ host: 'www.example.com', referer: 'not a url' }), null);
});
