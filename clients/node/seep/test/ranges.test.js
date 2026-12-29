import test from 'node:test';
import assert from 'node:assert/strict';
import * as ranges from '../src/ranges.js';
import { parseNets } from '../src/clientip.js';
import { build, SOURCES } from '../tools/update-ranges.mjs';

const MAX_AGE_DAYS = 90;
const LISTS = ['cloudflare', 'cloudfront', 'fastly', 'gcpLb', 'googlebot', 'bingbot'];

test('src/ranges.js is fresh', () => {
  assert.match(ranges.UPDATED, /^\d{4}-\d{2}-\d{2}$/);
  const age = (Date.now() - Date.parse(`${ranges.UPDATED}T00:00:00Z`)) / 86_400_000;
  assert.ok(age > -1, `UPDATED ${ranges.UPDATED} is in the future`);
  assert.ok(
    age <= MAX_AGE_DAYS,
    `src/ranges.js is ${Math.floor(age)} days old: run npm run update-ranges in clients/node/seep`,
  );
});

test('every list parses and has no duplicates', () => {
  for (const name of LISTS) {
    const list = ranges[name];
    assert.ok(list.length > 0, `${name} is empty`);
    parseNets(list, name);
    assert.equal(new Set(list).size, list.length, `${name} has duplicates`);
  }
});

const fixture = {
  cloudflare: ['198.51.100.0/24\n192.0.2.0/24\n', '2001:db8:1::/48\n'],
  cloudfront: [
    JSON.stringify({
      prefixes: [
        { ip_prefix: '203.0.113.0/25', service: 'CLOUDFRONT' },
        { ip_prefix: '203.0.113.128/25', service: 'EC2' },
      ],
      ipv6_prefixes: [{ ipv6_prefix: '2001:db8:2::/48', service: 'CLOUDFRONT' }],
    }),
  ],
  fastly: [JSON.stringify({ addresses: ['192.0.2.128/25'], ipv6_addresses: ['2001:db8:3::/48'] })],
  googlebot: [JSON.stringify({ prefixes: [{ ipv6Prefix: '2001:db8:4::/64' }, { ipv4Prefix: '198.51.100.64/27' }] })],
  bingbot: [JSON.stringify({ prefixes: [{ ipv4Prefix: '203.0.113.32/28' }, { ipv4Prefix: '203.0.113.32/28' }] })],
};

async function load(text) {
  return import(`data:text/javascript;base64,${Buffer.from(text).toString('base64')}`);
}

test('build writes sorted, checked lists from each source format', async () => {
  const out = await load(build(fixture, {}, '2026-12-29'));
  assert.equal(out.UPDATED, '2026-12-29');
  assert.deepEqual(out.cloudflare, ['192.0.2.0/24', '198.51.100.0/24', '2001:db8:1::/48']);
  assert.deepEqual(out.cloudfront, ['203.0.113.0/25', '2001:db8:2::/48']);
  assert.deepEqual(out.fastly, ['192.0.2.128/25', '2001:db8:3::/48']);
  assert.deepEqual(out.gcpLb, ['35.191.0.0/16', '130.211.0.0/22']);
  assert.deepEqual(out.googlebot, ['198.51.100.64/27', '2001:db8:4::/64']);
  assert.deepEqual(out.bingbot, ['203.0.113.32/28']);
  assert.ok(Object.isFrozen(out.cloudflare));
});

test('build is deterministic', () => {
  assert.equal(build(fixture, {}, '2026-12-29'), build(fixture, {}, '2026-12-29'));
});

test('build refuses bad input', () => {
  const bad = (patch) => ({ ...fixture, ...patch });
  assert.throws(() => build(bad({ fastly: ['not json'] }), {}, '2026-12-29'), /fastly: the reply is not JSON/);
  assert.throws(() => build(bad({ fastly: ['{"addresses":1}'] }), {}, '2026-12-29'), /unknown format/);
  assert.throws(() => build(bad({ cloudflare: ['192.0.2.1/24\n', ''] }), {}, '2026-12-29'), /host bits/);
  assert.throws(() => build(bad({ cloudflare: ['192.0.2.300/24\n', ''] }), {}, '2026-12-29'), /cloudflare/);
  assert.throws(() => build(bad({ cloudflare: ['192.0.2.7\n', ''] }), {}, '2026-12-29'), /not a CIDR/);
  assert.throws(() => build(bad({ cloudflare: ['', ''] }), {}, '2026-12-29'), /cloudflare: the list is empty/);
  assert.throws(() => build(bad({ bingbot: undefined }), {}, '2026-12-29'), /bingbot/);
  assert.throws(() => build(fixture, {}, '29-12-2026'), /YYYY-MM-DD/);
});

test('build refuses a list that shrank by more than half, unless forced', () => {
  const current = { fastly: ['a', 'b', 'c', 'd', 'e'] };
  assert.throws(() => build(fixture, current, '2026-12-29'), /fastly: 2 entries, 5 before/);
  assert.doesNotThrow(() => build(fixture, current, '2026-12-29', { force: true }));
});

test('every downloaded list has a source', () => {
  assert.deepEqual(Object.keys(SOURCES).sort(), LISTS.filter((n) => n !== 'gcpLb').sort());
});
