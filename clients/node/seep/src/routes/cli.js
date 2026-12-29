// seep-routes: check, update and emit the route-history ledger (design section 14, D18, D19).

import fs from 'node:fs';
import path from 'node:path';
import { loadConfig, currentRoutes } from './config.js';
import { readLedger, formatLedger, diffLedger, diffEmpty, formatDiff, updateLedger, emitRoutes, utcDate } from './ledger.js';
import { currentRelease } from './release.js';

export const USAGE = `Usage: seep-routes <command> [options]

Commands:
  check    Compare the live routes with seep-routes.json. Exit 1 and print the diff when they differ.
  update   Write seep-routes.json: new routes live, removed routes retired with their last release.
  emit     Write seep-routes.emit.json for the build: retired paths with their expiry, client routes.
  list     Print the live routes that the config gives.

Options:
  --config FILE      the config module (default: seep-routes.config.js in the working directory)
  --json             check and list: print JSON
  --out FILE         emit: the output file (default: the emit setting of the config)
  --today YYYY-MM-DD emit and the version release source: the date to use (default: today, UTC)
  --help             print this text

Exit codes: 0 done, 1 check found a difference, 2 usage or config error.
`;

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
  /** @type {{ cmd?: string, json: boolean, config?: string, out?: string, today?: string, help: boolean }} */
  const a = { json: false, help: false };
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
    else if (x.startsWith('--')) throw new Error(`unknown option ${x}`);
    else if (a.cmd === undefined) a.cmd = x;
    else throw new Error(`unexpected argument ${x}`);
  }
  if (a.today !== undefined && !/^\d{4}-\d{2}-\d{2}$/.test(a.today)) throw new Error('--today is not a YYYY-MM-DD date');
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
  if (!a.cmd || !['check', 'update', 'emit', 'list'].includes(a.cmd)) {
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
    for (const n of (a.cmd === 'emit' ? { notes: [] } : await currentRoutesOnce(cfg)).notes) err(`seep-routes: note: ${n}\n`);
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
      default:
        return 2;
    }
  } catch (e) {
    err(`seep-routes: ${String(/** @type {Error} */ (e)?.message ?? e)}\n`);
    return 2;
  }
}
