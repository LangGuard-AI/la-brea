Made-up payload stages in the shape of the Vite bots of 2026-12-24 (the report's G2 and G4), with
documentation values only: no real URL, address or command of the bots.

- exec-stage1.js: finds a require (process.getBuiltinModule, bound), runs one command and gives
  the result as an RCE_B64 ack (G4 shape).
- inflate-stage1.js: inflates its first argument (base64url raw deflate) and runs it as a
  Function (G2 shape).
- loop-stage2.js: a second stage with a loop: the reader does not follow it, but logs its text.
- ack-stage2.js: a second stage the reader follows.

The tests build the requests from them (base64url, raw deflate) as the bots do.
