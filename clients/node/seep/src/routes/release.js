// The release source of the route ledger (design section 14, "Route history"): git tags by
// default (pattern v*, configurable; the date is the annotated tag date, else the tagged commit's
// date), or the package.json version (the date is the day update runs).

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

/**
 * @typedef {object} ReleaseSource
 * @property {'git' | 'version'} source
 * @property {string} tagPattern a git glob for release tags
 */

export const DEFAULT_RELEASE = Object.freeze({ source: /** @type {'git'} */ ('git'), tagPattern: 'v*' });

/**
 * @param {string} cwd
 * @param {string[]} args
 */
function git(cwd, args) {
  return execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
}

/**
 * The UTC date of a git raw date ("1700000000 +0100").
 * @param {string} raw
 * @returns {string | null}
 */
function rawDate(raw) {
  const s = Number(raw.trim().split(/\s+/)[0]);
  return raw.trim() !== '' && Number.isFinite(s) ? new Date(s * 1000).toISOString().slice(0, 10) : null;
}

/**
 * The current release: the newest tag that matches the pattern and is reachable from HEAD, with
 * its date; or the package.json version with today's date. No matching tag gives
 * { name: null, date: null }.
 * @param {ReleaseSource} src
 * @param {{ cwd: string, today: string }} o
 * @returns {import('./ledger.js').Release}
 */
export function currentRelease(src, o) {
  if (src.source === 'version') {
    const file = path.join(o.cwd, 'package.json');
    let pkg;
    try {
      pkg = JSON.parse(fs.readFileSync(file, 'utf8'));
    } catch {
      throw new Error(`release source version: ${file} cannot be read`);
    }
    if (!pkg || typeof pkg.version !== 'string' || pkg.version === '') throw new Error(`release source version: ${file} has no version`);
    return { name: pkg.version, date: o.today };
  }
  try {
    git(o.cwd, ['rev-parse', '--git-dir']);
  } catch {
    throw new Error(`release source git: ${o.cwd} is not in a git repository (or git is not installed)`);
  }
  let tag;
  try {
    tag = git(o.cwd, ['describe', '--tags', '--abbrev=0', '--match', src.tagPattern, 'HEAD']).trim();
  } catch {
    return { name: null, date: null };
  }
  if (tag === '') return { name: null, date: null };
  const line = git(o.cwd, ['for-each-ref', '--format=%(objecttype)%09%(taggerdate:raw)%09%(committerdate:raw)%09%(*committerdate:raw)', `refs/tags/${tag}`]).split('\n')[0] ?? '';
  const [type, tagger = '', committer = '', derefCommitter = ''] = line.split('\t');
  const date = type === 'tag' ? rawDate(tagger) ?? rawDate(derefCommitter) : rawDate(committer);
  return { name: tag, date };
}

/**
 * Checks the release setting of the config: a string ("git", "version") or { source, tagPattern }.
 * @param {unknown} v
 * @returns {ReleaseSource}
 */
export function parseReleaseSource(v) {
  if (v === undefined || v === null) return { ...DEFAULT_RELEASE };
  const o = typeof v === 'string' ? { source: v } : v;
  if (typeof o !== 'object') throw new Error('release: give "git", "version" or { source, tagPattern }');
  const r = /** @type {Record<string, unknown>} */ (o);
  const source = r.source ?? 'git';
  if (source !== 'git' && source !== 'version') throw new Error('release.source: give git or version');
  const tagPattern = r.tagPattern ?? DEFAULT_RELEASE.tagPattern;
  if (typeof tagPattern !== 'string' || tagPattern === '' || tagPattern.startsWith('-')) throw new Error('release.tagPattern is not a tag pattern');
  return { source, tagPattern };
}
