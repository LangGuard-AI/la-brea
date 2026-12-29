// Child process of tls.test.js: it runs with the test CA in the runtime's extra-CA setting
// (NODE_EXTRA_CA_CERTS, DENO_CERT) and tries one health check against the port in argv.
// It prints the result as JSON.

import { createSeep } from '../../src/core.js';
import { siteB64, internals } from './env.js';

const port = Number(process.argv[process.argv.length - 1]);
const s = createSeep({ site: siteB64({ port }), logger: false }, internals());
await s.ready();
const st = s.stats();
await s.close();
process.stdout.write(JSON.stringify({ healthOk: st.healthOk, healthFail: st.healthFail, pinned: st.pinned }) + '\n');
