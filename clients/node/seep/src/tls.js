// The TLS client to the seep listener (design section 6): node:https and node:tls only, the site
// certificates as the only trust anchors, TLS 1.3, no SNI, and an SPKI pin check in place of the
// hostname check.

import https from 'node:https';
import { X509Certificate, createHash } from 'node:crypto';

/** Error code of a pin mismatch. It stops forwards until restart. */
export const PIN_ERROR = 'ERR_SEEP_PIN';

/**
 * The pin of a certificate: base64 of the SHA-256 of its SubjectPublicKeyInfo (DER). The input is
 * a PEM string, DER bytes (cert.raw of a peer certificate) or an X509Certificate. cert.pubkey is the
 * raw EC point, not the SPKI, so it is never used.
 * @param {string | Uint8Array | X509Certificate} cert
 * @returns {string}
 */
export function spkiPin(cert) {
  const x = cert instanceof X509Certificate ? cert : new X509Certificate(typeof cert === 'string' ? cert : Buffer.from(cert));
  const spki = x.publicKey.export({ type: 'spki', format: 'der' });
  return createHash('sha256').update(spki).digest('base64');
}

/**
 * The checkServerIdentity function: it compares the SPKI SHA-256 of the peer certificate with the
 * pins and makes no hostname check. It runs only after the chain check against `ca` passes.
 * @param {ReadonlyArray<string>} pins
 * @returns {(host: string, cert: { raw?: Uint8Array }) => Error | undefined}
 */
export function pinCheck(pins) {
  const list = [...pins];
  return (_host, cert) => {
    let pin = '';
    try {
      pin = cert && cert.raw ? spkiPin(cert.raw) : '';
    } catch {
      pin = '';
    }
    if (pin !== '' && list.includes(pin)) return undefined;
    const e = /** @type {Error & { code?: string }} */ (new Error('seep: the certificate of the seep endpoint does not match the pin'));
    e.code = PIN_ERROR;
    return e;
  };
}

/**
 * One keep-alive agent bound to the endpoint. The options come only from the site file: no TLS
 * setting of the app can reach them.
 * @param {{ cas: ReadonlyArray<string>, pins: ReadonlyArray<string>, maxSockets?: number }} o
 * @returns {https.Agent}
 */
export function createAgent(o) {
  return new https.Agent({
    keepAlive: true,
    keepAliveMsecs: 30_000,
    maxSockets: o.maxSockets ?? 17,
    maxFreeSockets: 4,
    maxCachedSessions: 0,
    scheduling: 'lifo',
    ca: [...o.cas],
    rejectUnauthorized: true,
    minVersion: 'TLSv1.3',
    checkServerIdentity: pinCheck(o.pins),
  });
}

/** TLS option names that a config object must not carry. */
export const TLS_KEYS = Object.freeze([
  'ca', 'cert', 'key', 'pfx', 'passphrase', 'rejectUnauthorized', 'servername', 'checkServerIdentity',
  'minVersion', 'maxVersion', 'secureProtocol', 'secureOptions', 'ciphers', 'ecdhCurve', 'agent', 'tls',
  'insecure', 'pin', 'pins', 'endpoint', 'host', 'port', 'NODE_TLS_REJECT_UNAUTHORIZED',
]);
