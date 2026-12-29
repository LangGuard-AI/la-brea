// seep-routes: check, update and emit the route-history ledger (design section 14, D18, D19), and
// the one-time backfill of its history.

import fs from 'node:fs';
import path from 'node:path';
import { loadConfig, currentRoutes } from './config.js';
import { readLedger, formatLedger, diffLedger, diffEmpty, formatDiff, updateLedger, emitRoutes, utcDate } from './ledger.js';
import { currentRelease } from './release.js';
import { BACKFILL_FILE, BACKFILL_DAYS, runBackfill, runApply } from './backfill.js';

export const USAGE = `Usage: seep-routes <command> [options]

Commands:
  check    Compare the live routes with seep-routes.json. Exit 1 and print the diff when they differ.
  update   Write seep-routes.json: new routes live, removed routes retired with their last release.
  emit     Write seep-routes.emit.json for the build: retired paths with their expiry, client routes.
  list     Print the live routes that the config gives.
  backfill Once, by a person: write a review file of past routes that are not live, from the
           release tags (a static scan) and the access logs of the last 180 days. It changes
           nothing else.
  backfill --apply [FILE]
           Add the rows of the review file that have "accept": true to seep-routes.json as
           retired rows (default FILE: seep-routes.backfill.json beside the config).

Options:
  --config FILE      the config module (default: seep-routes.config.js in the working directory)
  --json             check and list: print JSON
  --out FILE         emit: the output file (default: the emit setting of the config);
                     backfill: the review file (default: seep-routes.backfill.json beside the config)
  --today YYYY-MM-DD emit, backfill and the version release source: the date to use (default: today, UTC)
  --days N           backfill: the window in days (default: 180)
  --log FILE         backfill: an access log; give it again for more files (.gz files are read too)
  --log-format F     backfill: auto, combined or json (default: auto, found for each file)
  --user-field NAME  backfill: the user field of JSON logs (default: the first of user, userId,
                     user_id, uid, username, req.user that is not empty)
  --help             print this text

Exit codes: 0 done, 1 check found a difference, 2 usage or config error.
`;

const COMMANDS = ['check', 'update', 'emit', 'list', 'backfill'];
const LOG_FORMATS = ['auto', 'combined', 'json'];

/**
 * @typedef {object} Io
 * @property {string} [cwd]
 * @property {(s: string) => void} [out]
 * @property {(s: string) => void} [err]
 */

/**
 * Parses the arguments.
 * @param {string[]} argv
 */
function parseArgs(argv) {
  /**
   * @type {{ cmd?: string, json: boolean, config?: string, out?: string, today?: string, help: boolean,
   *   days?: number, logs: string[], logFormat?: 'auto' | 'combined' | 'json', userField?: string,
   *   apply: boolean, applyFile?: string }}
   */
  const a = { json: false, help: false, logs: [], apply: false };
  /** @type {Set<string>} the backfill options given */
  const backfillOnly = new Set();
  let days;
  let logFormat;
  for (let i = 0; i < argv.length; i++) {
    const x = argv[i];
    const val = () => {
      const v = argv[++i];
      if (v === undefined || v.startsWith('--')) throw new Error(`${x} needs a value`);
      return v;
    };
    if (x === '--json') a.json = true;
    else if (x === '--help' || x === '-h') a.help = true;
    else if (x === '--config') a.config = val();
    else if (x === '--out') a.out = val();
    else if (x === '--today') a.today = val();
    else if (x === '--days') {
      days = val();
      backfillOnly.add(x);
    } else if (x === '--log') {
      a.logs.push(val());
      backfillOnly.add(x);
    } else if (x === '--log-format') {
      logFormat = val();
      backfillOnly.add(x);
    } else if (x === '--user-field') {
      a.userField = val();
      backfillOnly.add(x);
    } else if (x === '--apply') {
      a.apply = true;
      backfillOnly.add(x);
      const v = argv[i + 1];
      if (v !== undefined && !v.startsWith('--') && (a.cmd !== undefined || !COMMANDS.includes(v))) a.applyFile = argv[++i];
    } else if (x.startsWith('--')) throw new Error(`unknown option ${x}`);
    else if (a.cmd === undefined) a.cmd = x;
    else throw new Error(`unexpected argument ${x}`);
  }
  if (a.today !== undefined && !/^\d{4}-\d{2}-\d{2}$/.test(a.today)) throw new Error('--today is not a YYYY-MM-DD date');
  if (backfillOnly.size > 0 && a.cmd !== undefined && a.cmd !== 'backfill') throw new Error(`${[...backfillOnly][0]} is a backfill option`);
  if (days !== undefined) {
    if (!/^\d{1,5}$/.test(days) || Number(days) < 1) throw new Error('--days is not a whole number of 1 or more');
    a.days = Number(days);
  }
  if (logFormat !== undefined) {
    if (!LOG_FORMATS.includes(logFormat)) throw new Error(`--log-format: give ${LOG_FORMATS.join(', ')}`);
    a.logFormat = /** @type {'auto' | 'combined' | 'json'} */ (logFormat);
  }
  if (a.apply) {
    const other = [...backfillOnly].filter((o) => o !== '--apply');
    if (a.out !== undefined) other.push('--out');
    if (a.today !== undefined) other.push('--today');
    if (other.length) throw new Error(`backfill --apply takes no ${other[0]}`);
  }
  return a;
}

/**
 * Runs the CLI. It returns the exit code and never calls process.exit.
 * @param {string[]} argv
 * @param {Io} [io]
 * @returns {Promise<number>}
 */
export async function main(argv, io = {}) {
  const cwd = io.cwd ?? process.cwd();
  const out = io.out ?? ((s) => process.stdout.write(s));
  const err = io.err ?? ((s) => process.stderr.write(s));
  let a;
  try {
    a = parseArgs(argv);
  } catch (e) {
    err(`seep-routes: ${/** @type {Error} */ (e).message}\n${USAGE}`);
    return 2;
  }
  if (a.help) {
    out(USAGE);
    return 0;
  }
  if (!a.cmd || !COMMANDS.includes(a.cmd)) {
    err(a.cmd ? `seep-routes: unknown command ${a.cmd}\n${USAGE}` : USAGE);
    return 2;
  }
  const today = a.today ?? utcDate();
  /** @type {Awaited<ReturnType<typeof currentRoutes>> | undefined} */
  let cache;
  /** @param {import('./config.js').RoutesConfig} c */
  const currentRoutesOnce = async (c) => (cache ??= await currentRoutes(c));
  try {
    const cfg = await loadConfig(cwd, a.config);
    const rel = (/** @type {string} */ f) => path.relative(cwd, f) || f;
    const needsRoutes = a.cmd !== 'emit' && !(a.cmd === 'backfill' && a.apply);
    for (const n of (needsRoutes ? await currentRoutesOnce(cfg) : { notes: [] }).notes) err(`seep-routes: note: ${n}\n`);
    switch (a.cmd) {
      case 'list': {
        const { live } = await currentRoutesOnce(cfg);
        if (a.json) out(JSON.stringify({ routes: live }, null, 2) + '\n');
        else for (const r of live) out(`${r.origin} ${r.methods.join(',')} ${r.pattern}\n`);
        return 0;
      }
      case 'check': {
        const { live } = await currentRoutesOnce(cfg);
        const d = diffLedger(readLedger(cfg.ledger), live);
        const ok = diffEmpty(d);
        if (a.json) {
          out(JSON.stringify({ ok, ledger: rel(cfg.ledger), added: d.added, removed: d.removed, changed: d.changed }, null, 2) + '\n');
        } else if (ok) {
          out(`seep-routes: the routes match ${rel(cfg.ledger)}.\n`);
        } else {
          out(`seep-routes: the routes differ from ${rel(cfg.ledger)}. Run "seep-routes update" and commit the ledger.\n`);
          for (const l of formatDiff(d)) out(l + '\n');
        }
        return ok ? 0 : 1;
      }
      case 'update': {
        const { live } = await currentRoutesOnce(cfg);
        const release = currentRelease(cfg.release, { cwd: cfg.dir, today });
        const { ledger, diff } = updateLedger(readLedger(cfg.ledger), live, release);
        fs.writeFileSync(cfg.ledger, formatLedger(ledger));
        const lines = formatDiff(diff);
        out(`seep-routes: wrote ${rel(cfg.ledger)} (release ${release.name ?? 'none'}${release.date ? ' of ' + release.date : ''}; ${lines.length} change${lines.length === 1 ? '' : 's'}).\n`);
        for (const l of lines) out(l + '\n');
        return 0;
      }
      case 'emit': {
        const ledger = readLedger(cfg.ledger);
        const file = a.out ? path.resolve(cwd, a.out) : cfg.emit;
        const emitted = emitRoutes(ledger, { today, clientRoutes: cfg.clientRoutes !== undefined });
        fs.writeFileSync(file, JSON.stringify(emitted, null, 2) + '\n');
        out(`seep-routes: wrote ${rel(file)} (${emitted.retiredPaths?.length ?? 0} retired path(s)${emitted.clientRoutes ? `, ${emitted.clientRoutes.length} client route(s)` : ''}).\n`);
        return 0;
      }
      case 'backfill': {
        const io = { out, err, rel };
        const review = (/** @type {string | undefined} */ f) => (f ? path.resolve(cwd, f) : path.join(cfg.dir, BACKFILL_FILE));
        if (a.apply) return runApply(cfg, { file: review(a.applyFile) }, io);
        const { live } = await currentRoutesOnce(cfg);
        return await runBackfill(
          cfg,
          {
            live,
            today,
            days: a.days ?? BACKFILL_DAYS,
            logs: a.logs.map((f) => path.resolve(cwd, f)),
            logFormat: a.logFormat ?? 'auto',
            userField: a.userField,
            out: review(a.out),
          },
          io,
        );
      }
      default:
        return 2;
    }
  } catch (e) {
    err(`seep-routes: ${String(/** @type {Error} */ (e)?.message ?? e)}\n`);
    return 2;
  }
}
