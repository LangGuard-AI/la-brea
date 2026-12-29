// The shared Seep-Auth vectors (internal/core/testdata/seep-v1-vectors.json): La Brea's Go tests
// read the same file.

import test from 'node:test';
import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { vectors, ROOT } from './helpers/env.js';
import { credentialShaped, bodyKind } from '../src/body.js';
import { canonical, deriveKey, header, isWireAscii, mac, rawField } from '../src/sign.js';
import { spkiPin } from '../src/tls.js';
import { canonicalIp } from '../src/clientip.js';

test('K_site matches the vectors', () => {
  for (const k of vectors.keys) {
    assert.equal(deriveKey(ROOT, k.site, k.gen).toString('base64url'), k.key, `${k.site}@${k.gen}`);
  }
});

test('canonical string, sig and header match the vectors', () => {
  for (const q of vectors.requests) {
    const fields = [q.site, String(q.gen), String(q.ts), q.rid, q.ip, q.bs, q.raw];
    assert.equal(canonical(fields, q.method, q.target), q.canonical);
    const key = deriveKey(ROOT, q.site, q.gen);
    assert.equal(mac(key, q.canonical), q.sig);
    assert.equal(header(key, { site: q.site, gen: q.gen, ts: q.ts, rid: q.rid, ip: q.ip, bs: q.bs, raw: q.raw }, q.method, q.target), q.header);
  }
});

test('the raw field of the vectors: base64url of the raw target, or -', () => {
  const post = vectors.requests.find((/** @type {any} */ q) => q.method === 'POST');
  assert.equal(rawField('//x/./login', post.target), post.raw);
  assert.equal(rawField('/.env', '/.env'), '-');
});

test('the attested IPs of the vectors are canonical', () => {
  for (const q of vectors.requests) if (q.ip !== '-') assert.equal(canonicalIp(q.ip), q.ip);
  assert.equal(canonicalIp('::ffff:203.0.113.9'), '203.0.113.9');
  assert.equal(canonicalIp('2001:0db8:0000:0000:0000:0000:0000:0009'), '2001:db8::9');
});

test('a non-ASCII target or field is refused before signing', () => {
  const key = deriveKey(ROOT, 'acme-www', 3);
  const f = { site: 'acme-www', gen: 3, ts: 1798200000, rid: 'AAECAwQFBgcICQoLDA0ODw', ip: '203.0.113.9', bs: /** @type {const} */ ('none'), raw: '-' };
  assert.equal(header(key, f, 'GET', '/caf\u00e9'), null);
  assert.equal(header(key, f, 'GET', '/a b'), null);
  assert.equal(header(key, f, 'GET', '/a\tb'), null);
  assert.equal(header(key, f, 'GET', ''), null);
  assert.equal(header(key, { ...f, ip: '203.0.113.9;x=1' }, 'GET', '/.env'), null);
  assert.equal(isWireAscii('/.env?x=%41'), true);
  assert.equal(isWireAscii('/\u0100'), false);
  assert.equal(isWireAscii('/\x7f'), false);
});

test('the SPKI pin of the vector certificate (from its DER, as cert.raw gives it) matches the pin vector', () => {
  const x = new X509Certificate(vectors.pin.cert);
  assert.equal(spkiPin(x.raw), vectors.pin.pin);
  assert.equal(spkiPin(vectors.pin.cert), vectors.pin.pin);
  assert.equal(spkiPin(x), vectors.pin.pin);
});

// The shared credential vectors (internal/core/testdata/seep-creds-vectors.json): La Brea's sink
// (TestSeepCredsVectors) reads the same file, so the dry-run report counts what the sink logs.
test('the dry-run credential check gives the result of La Brea\'s sink for each vector', () => {
  const file = fileURLToPath(new URL('../../../../internal/core/testdata/seep-creds-vectors.json', import.meta.url));
  const cv = JSON.parse(fs.readFileSync(file, 'utf8'));
  assert.ok(cv.vectors.length > 0);
  for (const v of cv.vectors) {
    assert.equal(credentialShaped(Buffer.from(v.body, 'utf8'), bodyKind(v.ctype), cv.user_fields, cv.pass_fields), v.ok, `${v.ctype} ${v.body}`);
  }
});
