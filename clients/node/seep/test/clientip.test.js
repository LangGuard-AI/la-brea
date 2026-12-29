// Client address: canonical text, presets, the right-to-left walk, edge ranges and the guard.

import test from 'node:test';
import assert from 'node:assert/strict';
import { canonicalIp, createDerive, parseNets, Guard, clientKey, prefixKey, parseAddr, isGlobal } from '../src/clientip.js';
import { headerGetter } from '../src/core.js';

/** @param {Record<string, string>} h */
const H = (h) => headerGetter(h);

test('each runtime peer form gives the same canonical address', () => {
  for (const p of ['203.0.113.9', '::ffff:203.0.113.9', '[::ffff:203.0.113.9]', '::FFFF:203.0.113.9']) assert.equal(canonicalIp(p), '203.0.113.9', p);
  for (const p of ['2001:db8::9', '2001:DB8:0:0:0:0:0:9', '[2001:db8::9]', '2001:0db8::0009']) assert.equal(canonicalIp(p), '2001:db8::9', p);
  assert.equal(canonicalIp('fe80::1%eth0'), null);
  assert.equal(canonicalIp('203.0.113.09'), null);
  assert.equal(canonicalIp('example.com'), null);
});

test('IPv6 text matches the URL serializer (RFC 5952)', () => {
  for (const s of ['2001:db8:0:1:0:0:0:1', '2001:db8::1:0:0:1', '2001:0:0:1::1', '2001:db8:1:2:3:4:5:6', '2001:db8::', '1::', '::1:2:3:4:5:6:7']) {
    const url = new URL('http://[' + s + ']').hostname.slice(1, -1);
    assert.equal(canonicalIp(s), url, s);
  }
});

test('global: private, loopback, CGNAT and special ranges are not; documentation only in tests', () => {
  const g = (/** @type {string} */ s, doc = false) => isGlobal(/** @type {any} */ (parseAddr(s)), doc);
  for (const s of ['10.1.2.3', '172.16.0.1', '192.168.1.1', '127.0.0.1', '100.64.0.1', '169.254.1.1', '::1', 'fd00::1', 'fe80::1', '224.0.0.1', '0.0.0.0']) assert.equal(g(s, true), false, s);
  assert.equal(g('203.0.113.9'), false);
  assert.equal(g('203.0.113.9', true), true);
  assert.equal(g('2001:db8::9', true), true);
  assert.equal(g('8.8.8.8'), true);
});

test('no proxy setting: the socket peer; a spoofed X-Forwarded-For is ignored', () => {
  const d = createDerive({ docNets: true });
  const r = d('203.0.113.9', H({ 'x-forwarded-for': '198.51.100.99' }));
  assert.equal(r.ip, '203.0.113.9');
});

test('a private peer with no proxy setting forwards nothing and warns once', () => {
  /** @type {string[]} */
  const warned = [];
  const once = new Set();
  const d = createDerive({ docNets: true, warnOnce: (k, m) => { if (!once.has(k)) { once.add(k); warned.push(m); } } });
  assert.equal(d('10.0.0.5', H({ 'x-forwarded-for': '203.0.113.9' })).addr, null);
  assert.equal(d('10.0.0.6', H({})).why, 'private-peer');
  assert.equal(warned.length, 1);
});

test('an edge-range peer with no trustedProxies forwards nothing', () => {
  const d = createDerive({ docNets: true });
  assert.equal(d('104.16.0.1', H({ 'x-forwarded-for': '203.0.113.9' })).why, 'edge-peer');
});

test('trustedProxies: right-to-left walk; the leftmost entry the client sets is never used', () => {
  const d = createDerive({ docNets: true, trusted: parseNets(['10.0.0.0/8', '198.51.100.7'], 't') });
  assert.equal(d('10.0.0.5', H({ 'x-forwarded-for': '192.0.2.5, 203.0.113.9, 198.51.100.7' })).ip, '203.0.113.9');
  assert.equal(d('10.0.0.5', H({ 'x-forwarded-for': '10.0.0.9, 10.0.0.8' })).why, 'xff');
  assert.equal(d('10.0.0.5', H({})).why, 'xff');
  assert.equal(d('10.0.0.5', H({ 'x-forwarded-for': 'junk' })).why, 'xff');
});

test('preset aws-alb: the entry the load balancer appends', () => {
  const d = createDerive({ proxy: 'aws-alb', docNets: true });
  assert.equal(d('10.0.1.20', H({ 'x-forwarded-for': '192.0.2.5, 203.0.113.9' })).ip, '203.0.113.9');
  assert.equal(d('203.0.113.50', H({ 'x-forwarded-for': '192.0.2.5' })).ip, '203.0.113.50');
});

test('preset cloudfront+alb: skip the CloudFront edge entry only when it is one', () => {
  const d = createDerive({ proxy: 'cloudfront+alb', docNets: true });
  assert.equal(d('10.0.1.20', H({ 'x-forwarded-for': '192.0.2.5, 203.0.113.9, 13.32.0.10' })).ip, '203.0.113.9');
  assert.equal(d('10.0.1.20', H({ 'x-forwarded-for': '13.32.0.10, 203.0.113.9' })).ip, '203.0.113.9');
});

test('preset gcp-alb: skip the trailing forwarding-rule address', () => {
  const d = createDerive({ proxy: 'gcp-alb', docNets: true });
  assert.equal(d('35.191.0.5', H({ 'x-forwarded-for': '192.0.2.5, 203.0.113.9, 198.51.100.200' })).ip, '203.0.113.9');
  assert.equal(d('203.0.113.50', H({ 'x-forwarded-for': '192.0.2.5, 198.51.100.200' })).ip, '203.0.113.50');
});

test('preset cloudflare: CF-Connecting-IP only from a Cloudflare peer', () => {
  const d = createDerive({ proxy: 'cloudflare', docNets: true });
  assert.equal(d('173.245.48.10', H({ 'cf-connecting-ip': '203.0.113.9', 'x-forwarded-for': '192.0.2.5' })).ip, '203.0.113.9');
  assert.equal(d('203.0.113.50', H({ 'cf-connecting-ip': '192.0.2.5' })).ip, '203.0.113.50');
  assert.equal(d('173.245.48.10', H({})).why, 'xff');
});

test('a derived client inside an edge range forwards nothing', () => {
  const d = createDerive({ proxy: 'aws-alb', docNets: true });
  assert.equal(d('10.0.1.20', H({ 'x-forwarded-for': '151.101.1.1' })).why, 'edge-client');
});

test('client and prefix keys: IPv4 address and /24, IPv6 /64 and /48', () => {
  const a = /** @type {any} */ (parseAddr('203.0.113.9'));
  const b = /** @type {any} */ (parseAddr('2001:db8:1:2:3:4:5:6'));
  assert.equal(clientKey(a), '203.0.113.9');
  assert.equal(prefixKey(a), '203.0.113.0/24');
  assert.equal(clientKey(b), '2001:db8:1:2::/64');
  assert.equal(prefixKey(b), '2001:db8:1::/48');
});

test('the concentration guard trips past 20% of the last 1000 suspects for that network only, and clears', () => {
  const g = new Guard();
  for (let i = 0; i < 800; i++) assert.equal(g.add(`198.51.${i % 250}.0/24`), false);
  for (let i = 0; i < 200; i++) assert.equal(g.add('203.0.113.0/24'), false);
  assert.equal(g.add('203.0.113.0/24'), true);
  assert.equal(g.add('198.51.7.0/24'), false, 'another network is not hot');
  assert.equal(g.tripped, true);
  assert.deepEqual(g.hotList(), ['203.0.113.0/24']);
  for (let i = 0; i < 1000; i++) g.add(`192.0.${i % 250}.0/24`);
  assert.equal(g.tripped, false);
});
