// The health reply of the seep listener (GET /.seep/health, ip=- and raw=-): the protocol, the
// operator's state, La Brea's floor and jitter, its time, the bait manifest and the credential field
// names its sinks use.

/** The health path. */
export const HEALTH_PATH = '/.seep/health';

/** Health states: on, hold-only (bait paths and suspects get the local hold) and off. */
export const STATES = Object.freeze(['on', 'hold-only', 'off']);

/** The floor and jitter used before the first health reply: La Brea's defaults. */
export const DEFAULT_FLOOR_MS = 750;
export const DEFAULT_JITTER = 0.25;

/** The longest floor La Brea takes (-floor). */
const FLOOR_MAX_MS = 10_000;

/** Content types a bait entry can have. */
export const BAIT_TYPES = Object.freeze(['application/octet-stream', 'application/json']);

/**
 * @typedef {object} BaitEntry
 * @property {string} path
 * @property {ReadonlyArray<string>} methods GET, HEAD
 * @property {string} lastModified an RFC 1123 HTTP-date
 * @property {string} contentType
 */

/**
 * @typedef {object} Health
 * @property {'v1'} protocol
 * @property {'on' | 'hold-only' | 'off'} state
 * @property {number} floorMs
 * @property {number} jitter
 * @property {number} time La Brea's clock, Unix seconds
 * @property {BaitEntry[]} manifest
 * @property {string[]} userFields lowercase field names
 * @property {string[]} passFields lowercase field names
 */

/** @param {unknown} v */
const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

/** @param {unknown} v @param {string} what @returns {string[]} */
function names(v, what) {
  if (v === undefined) return [];
  if (!Array.isArray(v) || v.some((x) => typeof x !== 'string' || x === '' || x.length > 64)) throw new Error(`health: ${what} is not a list of names`);
  return v.map((x) => x.toLowerCase());
}

/**
 * Validates a health reply. It throws on a reply that breaks the contract.
 * @param {unknown} v the parsed JSON body
 * @returns {Health}
 */
export function parseHealth(v) {
  if (!isObj(v)) throw new Error('health: not a JSON object');
  const o = /** @type {Record<string, unknown>} */ (v);
  if (o.protocol !== 'v1') throw new Error(`health: protocol ${JSON.stringify(o.protocol)}, want v1`);
  if (typeof o.state !== 'string' || !STATES.includes(o.state)) throw new Error(`health: state ${JSON.stringify(o.state)}`);
  if (!Number.isInteger(o.floor_ms) || /** @type {number} */ (o.floor_ms) < 0 || /** @type {number} */ (o.floor_ms) > FLOOR_MAX_MS) {
    throw new Error(`health: floor_ms ${JSON.stringify(o.floor_ms)}`);
  }
  if (typeof o.jitter !== 'number' || !(o.jitter >= 0 && o.jitter <= 1)) throw new Error(`health: jitter ${JSON.stringify(o.jitter)}`);
  if (!Number.isInteger(o.time)) throw new Error(`health: time ${JSON.stringify(o.time)}`);
  const list = o.manifest ?? [];
  if (!Array.isArray(list) || list.length > 64) throw new Error('health: manifest is not a list');
  /** @type {BaitEntry[]} */
  const manifest = [];
  for (const e of list) {
    if (!isObj(e)) throw new Error('health: a manifest entry is not an object');
    const m = /** @type {Record<string, unknown>} */ (e);
    if (typeof m.path !== 'string' || !/^\/[\x21-\x7e]{0,2047}$/.test(m.path) || /[?#%]/.test(m.path)) throw new Error(`health: manifest path ${JSON.stringify(m.path)}`);
    const methods = m.methods ?? ['GET', 'HEAD'];
    if (!Array.isArray(methods) || methods.length === 0 || methods.some((x) => x !== 'GET' && x !== 'HEAD')) throw new Error(`health: manifest methods of ${m.path}`);
    if (typeof m.last_modified !== 'string' || Number.isNaN(Date.parse(m.last_modified))) throw new Error(`health: last_modified of ${m.path}`);
    if (typeof m.content_type !== 'string' || !BAIT_TYPES.includes(m.content_type)) throw new Error(`health: content_type of ${m.path}`);
    manifest.push({ path: m.path, methods: [...new Set(/** @type {string[]} */ (methods))], lastModified: m.last_modified, contentType: m.content_type });
  }
  return {
    protocol: 'v1',
    state: /** @type {Health['state']} */ (o.state),
    floorMs: /** @type {number} */ (o.floor_ms),
    jitter: o.jitter,
    time: /** @type {number} */ (o.time),
    manifest,
    userFields: names(o.user_fields, 'user_fields'),
    passFields: names(o.pass_fields, 'pass_fields'),
  };
}

/**
 * The next health time from now: 60 s with 10% jitter either way.
 * @param {number} everyMs
 * @param {() => number} random
 */
export function nextHealthDelay(everyMs, random) {
  return Math.round(everyMs * (0.9 + 0.2 * random()));
}
