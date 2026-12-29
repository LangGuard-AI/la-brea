// The optional startup route check (routeCheck: "log", design section 14): it compares the live
// server route table with the ledger, logs drift once and never blocks or fails a request.

import path from 'node:path';
import { readLedger, diffLedger, diffEmpty, formatDiff, LEDGER_FILE } from './ledger.js';
import { snapshotApp } from './snapshot.js';

/** @type {WeakSet<object>} */
const done = new WeakSet();

/**
 * Runs the route check once per package instance, after the current request, when the config
 * sets routeCheck: "log". getApp gives the app; null for a framework with no route table.
 * @param {any} seep the package instance (it has cfg and log)
 * @param {() => unknown} getApp
 * @param {'express' | 'koa' | 'hono' | 'connect'} framework
 */
export function routeSelfCheck(seep, getApp, framework) {
  if (!seep || seep.cfg?.routeCheck !== 'log' || done.has(seep)) return;
  done.add(seep);
  setImmediate(() => {
    try {
      if (framework === 'connect' || framework === 'hono') {
        seep.log.info(`seep: routeCheck needs the app's route table, which the ${framework} adapter cannot read; run "seep-routes check" in CI.`);
        return;
      }
      const dir = seep.cfg.routesFile ? path.dirname(seep.cfg.routesFile) : process.cwd();
      const file = path.join(dir, LEDGER_FILE);
      const ledger = readLedger(file);
      if (ledger.routes.length === 0) {
        seep.log.info(`seep: routeCheck found no route ledger at ${file}.`);
        return;
      }
      const snap = snapshotApp(getApp(), framework);
      const live = snap.routes.map((r) => ({ ...r, origin: /** @type {const} */ ('server') }));
      const d = diffLedger(ledger, live, { origins: ['server'] });
      if (diffEmpty(d)) return;
      const lines = formatDiff(d);
      seep.log.warn(`seep: the live routes differ from ${file} (${lines.slice(0, 20).join('; ')}${lines.length > 20 ? '; ...' : ''}). Run "seep-routes update" and commit the ledger.`);
    } catch (e) {
      seep.log.warn(`seep: the route check failed: ${String(/** @type {Error} */ (e)?.message ?? e).slice(0, 200)}`);
    }
  });
}
