#!/usr/bin/env node
// seep-routes: check, update, list, emit and backfill the route-history ledger. Run it through a package script
// ("routes-check": "seep-routes check"), never through npx: npx can fetch a public package of
// the same name when this one is not installed.

import { main } from '../src/routes/cli.js';

main(process.argv.slice(2)).then(
  (code) => {
    // The app module of the config can hold open handles (a database pool); exit when the output is out.
    process.stdout.write('', () => process.exit(code));
  },
  (e) => {
    process.stderr.write(`seep-routes: ${String(e?.message ?? e)}\n`, () => process.exit(2));
  },
);
