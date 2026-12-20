# CVE-2026-143945 recordings (Node 26.15.0 `JSON.parse` use-after-free)

Every `.resp` here is what real Node wrote, byte for byte: the official `node-v26.15.0-linux-x64` build
(`process.versions.v8` = `14.6.202.34-node.58`), on loopback, with no network. The app was the public PoC's
`server.js` (`POST /api/process` writes `customLogic` to `/tmp/poc_<ms>.js` and runs
`node FILE CMD` with `execSync`, timeout 15 s) plus one route La Brea adds, `POST /api/validate`, which
parses the body, answers `{"valid":true,"rule":...}` or `{"valid":false,"error":...,"line":...}`, and reuses the
body with `split('\n')` to quote the failing line. That reuse is what makes the crash reachable on 26.15.0; the
PoC's own route never reuses the body and so only shows the error. The app is not in the repository.
`internal/nodeapi/replay_test.go` replays every `POST` here against the emulation.

| Files | What |
|---|---|
| 001–005 | `GET /`, `/info`, an unknown path, `Connection: close`, `GET` on a `POST` route. |
| 010–012 | The PoC's probe and the checks on missing fields. |
| 020 | The PoC's sandbox probe (`typeof` checks and `process.versions.v8`). |
| 021 | The PoC's first leak stage. |
| 030, 031 | The PoC's full chain, with a command that works and one that exits 3. |
| 040–053 | Malformed bodies: V8's error messages, positions, lines and columns. |
| 060, 061 | The trigger on `/api/process`: an error, and the server keeps answering. |
| 070–077 | `/api/validate`, keep-alive, `POST /`, a query string on `/info` (404: the app matches `req.url` exactly). |
| 080 | The trigger on `/api/validate` (`'[1,\n'` × 10000 + `'1]'`): no bytes, then FIN. Node died of SIGSEGV; the next connection was refused. |
| 090–097 | `customLogic` that is not the PoC: `execSync` that works and fails (Node's full error dump), a syntax error, `process.argv[3]`, `throw`, the 15 s timeout, a `null` body, a number. |

Changed after recording:

- **021, 030, 031 requests are cut.** The PoC has no licence, and the repository never ships a working
  exploit. Each keeps `'use strict';`, the `let CMD = ...` line (030, 031) and the first marker the emulation keys on,
  followed by a comment; `Content-Length` was fixed to match. The responses are as Node sent them.
- Nothing else. The recorder's ephemeral port is in `Host:`.

Not replayed (`replayGaps`): 092 (a `SyntaxError` in the script) and 094 (`throw`). The emulation does not
model Node's stack output for those yet.

26.15.1 never crashed in the lab. On 26.15.0 the crash was seen only
when the failed body was reused (`split`), with nested arrays that hold elements. `'['` × N, nested objects, and
bodies without newlines did not crash. Standalone thresholds varied from run to run; over HTTP, 10000 crashed.
