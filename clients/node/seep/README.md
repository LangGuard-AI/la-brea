# labrea-seep

labrea-seep connects your web app to a La Brea deployment (the "404 seep"). When a request finds no
route in your app and looks like a scan, the package sends it to La Brea over a private TLS channel.
It then writes La Brea's answer through your app's own response. The visitor sees your site only: no
redirect and no other host name. When La Brea has nothing for the request, the visitor gets your
app's own 404.

La Brea can answer in two ways:

- **Credential sinks.** A scanner that posts a user name and a password to a path your app does not
  have gets a 401. La Brea records the credentials.
- **Bait files** (sites with the `bait` profile only). A scanner that asks for a leaked
  configuration file gets one. Its credentials work only at La Brea, so the scanner's next steps are
  recorded there.

Real users do not wait and send nothing to La Brea, except on a bait path (see
[Which requests go to La Brea](#which-requests-go-to-la-brea)). Without `SEEP_SITE` the package is
off and your app works as before, so development and test machines need no change.

The La Brea operator runs the La Brea side. This guide is for the team that owns the web app.

## Contents

- [Before you start](#before-you-start)
- [1. Install the package](#1-install-the-package)
- [2. Set SEEP_SITE](#2-set-seep_site)
- [3. Add one line](#3-add-one-line)
- [4. Start in dry-run](#4-start-in-dry-run)
- [5. Turn it on](#5-turn-it-on)
- [6. Check that it works](#6-check-that-it-works)
- [Apps that answer every path with an SPA shell](#apps-that-answer-every-path-with-an-spa-shell)
- [Request bodies](#request-bodies)
- [Behind a proxy, load balancer or CDN](#behind-a-proxy-load-balancer-or-cdn)
- [Configuration](#configuration)
- [Which requests go to La Brea](#which-requests-go-to-la-brea)
- [The tag and onResult](#the-tag-and-onresult)
- [Retired paths and seep-routes](#retired-paths-and-seep-routes)
- [Rotate the site file](#rotate-the-site-file)
- [The operator's kill switch](#the-operators-kill-switch)
- [Limits and failure behaviour](#limits-and-failure-behaviour)
- [What leaves your app](#what-leaves-your-app)
- [Troubleshooting](#troubleshooting)

## Before you start

You need:

- **Fixed egress addresses.** La Brea accepts the app's connections only from the addresses that the
  operator registers for your site: one or more IPv4 or IPv6 addresses, for example a NAT gateway's
  Elastic IP. Serverless functions, edge workers and platforms with shared or changing egress
  addresses cannot use the package.
- **A direct path to La Brea.** The package connects straight to the endpoint in the site file. It
  does not use `HTTPS_PROXY`, and a TLS-inspecting egress proxy stops it (the certificate is pinned).
  Let the egress firewall allow the endpoint's address and port.
- **A correct clock.** La Brea refuses requests from a host whose clock is more than 30 s off. Use
  NTP.
- **A runtime:** Node.js 22.12 or later, Bun, or Deno. Bun is not tested in this release.
- **A framework:** Express 4 or 5, Connect 3, Koa 2 or 3, or Hono 4 or 5. The package has no
  dependencies of its own.

Give the operator:

- the egress addresses of every instance of the app (each NAT address, each region);
- the app's public domain names, for example `shop.example.com`.

You get from the operator:

- the package file, `labrea-seep-0.1.0.tgz`. The operator downloads it from the 404 seep card of La
  Brea's status page;
- the site file, for example `seep-shop@1.json`. It holds your site's key. Treat it as a secret;
- the site's profile: `quiet` (credential sinks) or `bait` (credential sinks and bait files).

## 1. Install the package

Put the package file in your repository, for example in `vendor/`, and commit it. The install reads
it from there, so every build gets the same bytes. No registry is used.

| Package manager | Add the package | Install from the lockfile (CI, image build) |
|---|---|---|
| npm | `npm install ./vendor/labrea-seep-0.1.0.tgz` | `npm ci` |
| pnpm | `pnpm add ./vendor/labrea-seep-0.1.0.tgz` | `pnpm install --frozen-lockfile` |
| Yarn | add `"labrea-seep": "file:vendor/labrea-seep-0.1.0.tgz"` to `dependencies` in `package.json`, then `yarn install` | `yarn install --immutable` (Yarn 1: `--frozen-lockfile`) |
| Bun | add `"labrea-seep": "file:vendor/labrea-seep-0.1.0.tgz"` to `dependencies` in `package.json`, then `bun install` | `bun install --frozen-lockfile` |
| Deno | unpack the file into a folder (below), add `"labrea-seep": "file:./vendor/labrea-seep"` to `dependencies` in `package.json`, then `deno install` | `deno install --frozen` |

npm and pnpm write the same `file:` line into `package.json` themselves. To install from a folder
(the last row of the table), unpack the file into the repository and commit the folder:

```sh
mkdir -p vendor/labrea-seep
tar -xzf labrea-seep-0.1.0.tgz -C vendor/labrea-seep --strip-components=1
```

Any package manager can use the unpacked folder in the same way.

Rules:

- Always install from the file. Never run `npm install labrea-seep` (or the same with another
  package manager) without the path: the name is not reserved on the public registry, so that
  command can install somebody else's package.
- In a container image build, copy `vendor/` into the image before the install step.
- To update, put the new file in `vendor/`, delete the old one, and run the "Add the package" step
  again with the new file name.

The package is ES modules only, with TypeScript types. A CommonJS app on Node.js 22.12 or later can
`require()` it: `const { seep } = require('labrea-seep/express');`. TypeScript finds the types of
the subpaths (`labrea-seep/express` and the others) with `moduleResolution` set to `node16`,
`nodenext` or `bundler`.

## 2. Set SEEP_SITE

`SEEP_SITE` holds the site file as one line of base64:

| System | Command |
|---|---|
| Linux | `base64 -w0 seep-shop@1.json` |
| macOS | `base64 -i seep-shop@1.json` |
| Windows (PowerShell) | `[Convert]::ToBase64String([IO.File]::ReadAllBytes("seep-shop@1.json"))` |

Put the output in your platform's secret store and give it to the app as the environment variable
`SEEP_SITE`. Do not put the site file or the value in the repository or in the image.

The package checks the value at start. A value that is not valid gives one log line, and the package
stays off. It never stops the app.

## 3. Add one line

Add the miss hook. With no argument, `seep()` reads the `SEEP_*` variables.

| Framework | Import | The one line | Where |
|---|---|---|---|
| Express 4/5 | `import { seep } from 'labrea-seep/express';` | `app.use(seep());` | after the routes and static files, before the error handler |
| Connect | `import { seep } from 'labrea-seep/connect';` | `app.use(seep());` | last, before the error handler |
| Koa 2/3 | `import { seep } from 'labrea-seep/koa';` | `app.use(seep());` | first, before the routes |
| Hono | `import { seep } from 'labrea-seep/hono';` | `app.notFound(seep());` | in place of `app.notFound()` |

Express:

```js
import express from 'express';
import { seep } from 'labrea-seep/express';

const app = express();
app.get('/', (req, res) => res.send('home'));
app.use(seep()); // after the routes, before the error handler
app.use((err, req, res, next) => res.status(500).send('error'));
```

Connect:

```js
import connect from 'connect';
import { seep } from 'labrea-seep/connect';

const app = connect();
app.use('/health', (req, res) => res.end('ok'));
app.use(seep()); // last
```

Koa:

```js
import Koa from 'koa';
import Router from '@koa/router';
import { seep } from 'labrea-seep/koa';

const app = new Koa();
const router = new Router();
app.use(seep()); // first: it acts after the routes have run
router.get('/', (ctx) => { ctx.body = 'home'; });
app.use(router.routes());
```

Hono:

```js
import { Hono } from 'hono';
import { seep } from 'labrea-seep/hono';

const app = new Hono();
app.get('/', (c) => c.text('home'));
app.notFound(seep()); // or app.notFound(seep(myNotFound)) to keep your own handler
```

What the app's 404 is, for each framework, after the package passes a request on:

- Express: `next()`, so the next handler or Express's own 404 answers as before. A route that
  matched and calls `next()` (for example when it does not find the record) is not a route miss:
  the package calls `next()` at once. A route on all methods (`app.all`) or on a path with `*` does
  not count, because such routes are usually middleware. Express answers `OPTIONS` itself for a path
  that a route has, so the package passes every `OPTIONS` request on at once.
- Connect: `next()`, so Connect's own 404 answers as before.
- Koa: the package leaves `ctx` as it is, so Koa sends its own 404. A route that sets
  `ctx.status = 404` itself, or throws a 404, is not a route miss: the package does not act.
- Hono: Hono's default 404, or the handler you give to `seep()`. A route handler that calls
  `c.notFound()` is not a route miss: the package runs the not-found handler at once. Middleware
  (`app.use`, or a handler that takes `next`) and routes on a path that ends in `*` do not count.

Hono reads the client's socket address from the server adapter. Serve the app in the usual way for
your runtime:

- Node.js: `serve({ fetch: app.fetch, port: 3000 })` from `@hono/node-server`;
- Bun: `export default app`, or `Bun.serve({ fetch: app.fetch })`;
- Deno: `Deno.serve(app.fetch)`.

If your code wraps `app.fetch` (for example `(req) => app.fetch(req)`), pass the server's second
argument on (`(req, info) => app.fetch(req, info)`), or give the adapter a `getConnInfo` function:
`app.notFound(seep({ getConnInfo }))`. It gets the Hono context and returns
`{ remote: { address } }`, as the helper of `@hono/node-server/conninfo` (and of Hono 4's `hono/bun`
and `hono/deno`) does. Without the socket address, the package forwards nothing.

One instance serves the whole process. `seep()` and `fallback()` with no config share it. If you
give a config object, make the instance once and pass it to each hook:

```js
import { createSeep } from 'labrea-seep';
import { seep } from 'labrea-seep/express';

const s = createSeep({ proxy: 'aws-alb', excludePaths: ['/hooks/partner'] });
app.use(seep(s));
```

## 4. Start in dry-run

Set `SEEP_MODE=dry-run` and deploy. In dry-run the package runs its health check against La Brea and
makes every decision, but it forwards nothing and holds nothing. Every request gets your app's
answer at once. The health check already shows on the operator's status page, so you can do the
checks of step 6 (all but the test request) now.

Every 10 minutes it logs one line, `seep: dry-run report {...}`, with the counts since the last
report:

| Field | What it holds | What to do |
|---|---|---|
| `bait` | requests on the site's bait paths, by path | none: these go to La Brea |
| `suspects` | route misses that would go to La Brea, by path | look for paths of your own app |
| `forwards`, `bodyBytes` | how many requests and body bytes would go to La Brea | check the load and the egress cost |
| `credentialPosts` | POSTs with a user field and a password field, by the same rules as La Brea's credential sinks (also one JSON object down, and form keys such as `user[email]`), by path, client type and content type | if one is your own client (a mobile app, a CLI, a partner), exclude it: `excludePaths` or `isRealUser` |
| `topIps`, `topPrefixes` | the client addresses and /24 networks with the most suspects | one address or network on top is often your own proxy: check the proxy setting |
| `realUserThenSuspect` | paths that a client (the same address and User-Agent) hit in the 30 minutes after it looked like a real user | likely your own paths: exclude them, or record them with seep-routes |
| `retired` | requests on retired paths (seep-routes) | none |
| `droppedBait` | bait paths that are also retired paths of your app | none: the package does not relay them |
| `holds` | requests that would get the local hold, by reason | see [Troubleshooting](#troubleshooting) |
| `caps` | requests over the package's limits | raise `maxSuspects`, or check for a flood |

Keep dry-run on for a period with normal traffic, for example one to two weeks, and fix what the
report shows.

## 5. Turn it on

Remove `SEEP_MODE`, or set `SEEP_MODE=on`, and deploy. Requests from scanners now go to La Brea.
Until the first health check passes, scanners get the local hold (a short wait) and then your app's
404.

## 6. Check that it works

1. **The app log.** At start the package logs one line:
   `seep: on for site shop@1, endpoint <address>:<port>, package 0.1.0.` (in dry-run:
   `seep: dry-run for site ...`). After the first health check:
   `seep: La Brea sets the state on.` There must be no `seep: the health check fails` line.
2. **A check from an app host.** This script makes its own instance, waits for one health check and
   prints the result. Save it in the app's root folder (where `node_modules` is) on a host that uses
   the app's egress address, set the same `SEEP_SITE`, and run it (Node.js: `node seep-check.mjs`;
   Bun: `bun seep-check.mjs`; Deno: `deno run -A seep-check.mjs`):

   ```js
   // seep-check.mjs
   import { createSeep } from 'labrea-seep';

   const s = createSeep();
   await s.ready();
   const h = s.healthState();
   console.log('state:', s.stats().state);
   console.log('bait paths:', h ? h.manifest.map((e) => e.path).join(' ') || 'none' : 'no health reply');
   await s.close();
   ```

   `state: on` means that La Brea accepts the site. A `bait` site also lists its bait paths.
   `state: pending` means that the health check failed: the log line before it gives the reason.
   `state: off` means that the package is off (`SEEP_SITE` is missing or not valid, or `SEEP_MODE` is
   `off`), or that the operator set the site `off`. The log line before it tells which.
   `state: hold-only` is also the operator's kill switch.
3. **The operator's view.** The 404 seep card of La Brea's status page lists each site with its last
   health check and the package version, for example `labrea-seep/0.1.0`. Ask the operator to
   confirm it.
4. **A test request.** From a host outside your network, with a public address, ask for a path that
   your app does not have. Use a command-line client: a browser counts as a real user, so the
   package does not forward its requests.

   ```sh
   curl -s -o /dev/null -w '%{http_code} %{time_total}\n' https://shop.example.com/seep-test-4kq9
   ```

   You get your app's 404. It takes longer than a normal 404, because La Brea holds each reply. The
   operator sees a `request` event whose `seep` field names your site and whose `ip` is the test
   host's address. Requests from private addresses, loopback, `excludeIps` and verified search
   crawlers never go to La Brea, so a test from inside your own network can show nothing.

## Apps that answer every path with an SPA shell

Some apps send the same HTML page (the shell of a single-page app) with status 200 for every path
that no server route has. Such an app has no route miss, so the miss hook never runs. Use the
fallback hook instead: wrap the handler that sends the shell, in the same place, with the same
method and path.

| Framework | Import | Fallback-hook form |
|---|---|---|
| Express 4/5 | `import { fallback } from 'labrea-seep/express';` | `app.get('/{*splat}', fallback(sendShell));` (Express 4: `'*'`) |
| Connect | `import { fallback } from 'labrea-seep/connect';` | `app.use(fallback(sendShell));` |
| Koa 2/3 | `import { fallback } from 'labrea-seep/koa';` | `app.use(fallback(sendShell));` |
| Hono | `import { fallback } from 'labrea-seep/hono';` | `app.get('*', fallback(sendShell));` |

Express:

```js
const sendShell = (req, res) => res.sendFile(path.resolve('dist/index.html'));
app.get('/{*splat}', fallback(sendShell)); // was: app.get('/{*splat}', sendShell)
```

Connect:

```js
const sendShell = (req, res) => { res.setHeader('Content-Type', 'text/html'); res.end(shell); };
app.use(fallback(sendShell)); // was: app.use(sendShell)
```

Koa:

```js
const sendShell = (ctx) => { ctx.type = 'html'; ctx.body = shell; };
app.use(fallback(sendShell)); // was: app.use(sendShell)
```

Hono:

```js
app.get('*', fallback((c) => c.html(shell))); // was: app.get('*', (c) => c.html(shell))
```

The wrapped handler still answers every request that the package passes on, with the same bytes as
before. An error that it throws goes to your error handling as before.

In this mode a GET or HEAD is a client-side page view in most cases, so:

- Without client routes, every GET and HEAD that is not on a bait path gets the shell at once and
  goes nowhere. Only bait paths and other methods (for example a POST) can go to La Brea.
- With client routes (the `clientRoutes` of seep-routes, see
  [Retired paths and seep-routes](#retired-paths-and-seep-routes)), a GET or HEAD that matches a
  client route gets the shell at once. Any other GET or HEAD is a route miss, and it can go to La
  Brea.

## Request bodies

For a POST, PUT or PATCH, the package sends a JSON body (`application/json` or `application/*+json`)
or a form body (`application/x-www-form-urlencoded`) of 64 KiB or less. It sends no other body (for
example `multipart/form-data`). La Brea needs the body to find credentials.

The package takes the body in this order: the bytes as received, if the framework kept them; else
the value that a body parser made, which it encodes again; else the request stream, if nothing read
it. To send the bytes as received:

- Express: `app.use(express.json({ verify: keepRaw }))`, and
  `app.use(express.urlencoded({ extended: true, verify: keepRaw }))`. Import `keepRaw` from
  `labrea-seep/express`.
- Connect: `app.use(bodyParser.json({ verify: keepRaw }))`, and the same for
  `bodyParser.urlencoded`. Import `keepRaw` from `labrea-seep/connect`.
- Koa: nothing to do with `koa-bodyparser` or `@koa/bodyparser`: they keep `ctx.request.rawBody`.
- Hono: nothing to do: Hono keeps the body, so your handler can still read it. The package reads a
  body only when `Content-Length` gives its size (64 KiB or less) and the request has no
  `Transfer-Encoding`. A chunked body is not read and not sent.

Without these steps the package still works. It encodes the parsed value again, so the bytes can
differ a little from what the client sent.

## Behind a proxy, load balancer or CDN

La Brea records the client's address, so the package must find the real one. It reads the socket
address. It never uses `req.ip` or a framework's "trust proxy" setting, because the client can set
the leftmost `X-Forwarded-For` entry.

Behind a proxy the socket address is the proxy's. Then set one of these:

| Layout | Setting |
|---|---|
| AWS Application Load Balancer | `SEEP_PROXY=aws-alb` |
| Amazon CloudFront in front of an AWS Application Load Balancer | `SEEP_PROXY=cloudfront+alb` |
| Google Cloud external Application Load Balancer | `SEEP_PROXY=gcp-alb` |
| Cloudflare | `SEEP_PROXY=cloudflare` |
| Another proxy that appends the client's address to `X-Forwarded-For`, for example nginx, HAProxy, Caddy, Envoy or a Kubernetes ingress controller | `SEEP_TRUSTED_PROXIES=<its addresses or CIDRs>`, comma-separated, for example `127.0.0.1` for a proxy on the same host, or the CIDR of the proxy's subnet |

How the settings work:

- `SEEP_TRUSTED_PROXIES`: when the socket address is a trusted proxy, the package reads
  `X-Forwarded-For` from right to left and takes the first address that is not a trusted proxy.
- `aws-alb`: when the socket address is private, the package reads `X-Forwarded-For` from right to
  left.
- `cloudfront+alb`: the same, and it skips a CloudFront address at the right end.
- `gcp-alb`: when the socket address is a Google load balancer address, it skips the last entry (the
  load balancer's own address) and reads from the entry before it.
- `cloudflare`: when the socket address is a Cloudflare address, it takes `CF-Connecting-IP`.
- A preset and `SEEP_TRUSTED_PROXIES` work together: the right-to-left walk also skips every trusted
  address. For more than one layer, for example a CDN in front of your own proxy, list the inner
  layers in `SEEP_TRUSTED_PROXIES`.

Without a setting that covers it, a private socket address, or one of a CDN, gives one warning in
the log, and the package forwards nothing. If one /24 network (IPv6: one /48) sends more than 20% of
the last 1000 suspect requests, the package stops forwarding that network's requests and logs a
warning. Requests from other networks still go to La Brea. If every client shows as that one
network, the proxy setting is wrong in most cases, and every client looks like the proxy.

For a `bait` site behind a CDN or a shared cache, add a rule that does not cache the site's bait
paths (the check script in step 6 lists them). Each scanner gets its own bait. A cache could give one
scanner's bait to another.

## Configuration

Every setting is optional. A `SEEP_*` variable sets a key, and a config object sets the same key
(`seep({...})`, `fallback(handler, {...})` or `createSeep({...})`). The config object wins.

| Key | Variable | Default | Values |
|---|---|---|---|
| `site` | `SEEP_SITE` | none: the package is off | the site file as one line of base64; two, comma-separated (or an array), during a rotation |
| `mode` | `SEEP_MODE` | `on` | `on`, `dry-run`, `off` |
| `proxy` | `SEEP_PROXY` | none: the socket address only | `aws-alb`, `cloudfront+alb`, `gcp-alb`, `cloudflare` |
| `trustedProxies` | `SEEP_TRUSTED_PROXIES` | none | addresses or CIDRs (comma-separated, or an array) |
| `excludeIps` | `SEEP_EXCLUDE_IPS` | none | addresses or CIDRs whose requests always get your app's 404 at once, for example your own scanners and monitors |
| `excludePaths` | `SEEP_EXCLUDE_PATHS` | none | path patterns that always get your app's 404 at once: an exact path, `:name` for one segment, a trailing `/*` for the rest. A bare `/*` is refused |
| `routes` | `SEEP_ROUTES` | `seep-routes.emit.json` in the working directory, when it is there | the path of a routes file (relative to the working directory), the parsed object, or `false` |
| `maxSuspects` | `SEEP_MAX_SUSPECTS` | `128` | suspect requests in progress in one process, 1 to 4096 |
| `isRealUser` | - | the adapter's session check (below) | `(req) => boolean`, synchronous. It gets the Express or Connect `req`, the Koa `ctx` or the Hono `c`. A promise that it returns counts as a real user |
| `sinkReply` | - | 401 with `{"message":"Unauthorized"}` | `{ status, body, contentType }`: status 200 to 599; an object or array is sent as JSON, a string as text, bytes as `application/octet-stream` |
| `baitEtag` | - | `auto` | `auto` (an ETag on JSON bait where the framework adds one: Express with its `etag` setting on), `true`, `false` |
| `routeCheck` | - | `off` | `off`, `log` (see [Without CI](#without-ci)) |
| `onResult` | - | none | `(tag, req) => void`, synchronous (see [The tag and onResult](#the-tag-and-onresult)) |
| `logger` | - | the console | an object with `info`, `warn` and `error`; `false` or `null` for no output |
| `getConnInfo` | - | none | an option of the Hono hooks only, not of `createSeep()`: a connection-info function (see [3. Add one line](#3-add-one-line)) |

The session check of each adapter, which `isRealUser` replaces:

- Express and Connect: `req.isAuthenticated()` is true (Passport), or `req.user` is set.
- Koa: `ctx.isAuthenticated()` is true, or `ctx.state.user` is set.
- Hono: `c.get('user')` or `c.get('jwtPayload')` is set.

A check that throws, or that returns a promise, counts as a real user. The package catches the
promise's rejection.

```js
app.use(seep({
  proxy: 'aws-alb',                                   // or SEEP_PROXY=aws-alb
  isRealUser: (req) => Boolean(req.user) || req.get('x-app-client') === 'ios',
  excludePaths: ['/hooks/partner', '/api/v1/:id/callback'],
}));
```

A config object refuses keys it does not know and TLS settings (`ca`, `rejectUnauthorized`,
`servername`, `agent` and others): the TLS settings come only from the site file. A refused key
gives one log line, and the package stays off.

Where the runtime has a permission model, allow the app to read the `SEEP_*` variables and the
routes file, and to connect to the endpoint. A refused read gives one log line. Without `SEEP_SITE`
the package stays off.

The package exports more for tests and metrics: `createSeep()`, `defaultSeep()` (the instance that
the hooks use with no config), and on an instance `stats()`, `healthState()`, `reportNow()`,
`ready()` and `close()`. `close()` stops the health check and gives requests in a hold your app's 404
at once. The types are in `index.d.ts`.

## Which requests go to La Brea

The package acts only on a route miss (the fallback hook: on a request that reaches the wrapped
handler). It then decides in this order:

1. **Off.** No valid `SEEP_SITE`, `SEEP_MODE=off`, or the operator set the site `off`: your app's
   404 at once.
2. **Exclusions.** Your app's 404 at once, with nothing sent, when:
   - the client address cannot be found, or is not a public address;
   - the address is in `excludeIps`;
   - the path matches `excludePaths`, or a retired path that has not expired. For this check the
     package also decodes escapes such as `%20`, `%40` or UTF-8, so `/v1/users/a%40example.com`
     matches `/v1/*`. It never forwards the decoded path;
   - the client is a verified search crawler (a Googlebot or Bingbot User-Agent, from that crawler's
     published address ranges);
   - in the fallback hook, the GET or HEAD is a client page view (see
     [Apps that answer every path with an SPA shell](#apps-that-answer-every-path-with-an-spa-shell)).
3. **Bait path.** A GET or HEAD of one of the site's bait paths goes to La Brea, whatever the
   request carries.
4. **Real user.** On any other path, your app's 404 at once, with nothing sent, when one of these is
   true:
   - the session check (or `isRealUser`) is true;
   - the request has an `Authorization` or `Proxy-Authorization` header;
   - the request has a `Sec-Fetch-Site` header (all current browsers send it);
   - the `Referer` host is the request's host.
5. **Suspect.** All other misses go to La Brea. A request with a malformed target (for example `..`,
   an encoded `/` or an escape of a character outside letters, digits and `-._~`) that no exclusion
   matches gets the local hold and your app's 404, and goes nowhere.

Clients of your own that are not browsers (mobile apps, command-line tools, partner systems) send
none of these signals. Cover them with `isRealUser` or `excludePaths`, or the package can send their
requests to La Brea. The dry-run report shows them.

What the visitor then gets:

- A bait hit: the file, with the headers of a static file (`Last-Modified`, `ETag`, and 304 and 206
  replies as a static file server gives them). The package serves a file only for a method and path
  of the site's bait list (the health check gives it). Any other reply with a file gets the local
  hold and your app's 404.
- A credential sink hit: `sinkReply` (default 401 `{"message":"Unauthorized"}`).
- Anything else: your app's 404. La Brea held the reply first, so a suspect's 404 always takes at
  least a short time. When La Brea is not reachable, the package waits the same time itself (the
  local hold) and then sends your app's 404.

## The tag and onResult

After a request that went to La Brea, or got the local hold, the package records a tag where your
code can read it:

| Framework | Where |
|---|---|
| Express | `res.locals.seep` |
| Connect | `res.seep` |
| Koa | `ctx.state.seep` |
| Hono | `c.get('seep')` |

The tag is `bait` (a bait file was sent), `sink` (a credential sink reply was sent) or `miss` (your
app's 404 was sent after La Brea or the local hold). A request that the package passed on at once has
no tag. Put the tag in your access log, so your security team can tell these replies from real
exposures.

`onResult` gets the same tag and the request:

```js
app.use(seep({
  onResult: (tag, req) => console.info(JSON.stringify({ seep: tag, path: req.originalUrl })),
}));
```

`onResult` must be synchronous: the package does not wait for a promise that it returns. An
exception in `onResult`, or the rejection of a promise that it returns, is ignored.

## Retired paths and seep-routes

A path that your app served in an earlier release, and no longer has, still gets requests from real
users: old bookmarks, cached links, older app versions. Such requests are not scans. The `seep-routes`
command keeps a history of your routes, so the package can pass them on at once, with no hold and
nothing sent. Each retired path expires 3 months after the last release that served it. After that
it is an ordinary route miss.

The files:

| File | What | In git |
|---|---|---|
| `seep-routes.config.js` (or `.mjs`) | tells `seep-routes` where your routes are | yes |
| `seep-routes.json` | the route history (the ledger): one row per path pattern, with its methods, first and last release, the last release's date, `live` or `retired`, and `server` or `client` | yes |
| `seep-routes.emit.json` | what the package reads at run time: the retired paths with their expiry dates, and the client routes | made by the build |
| `seep-routes.backfill.json` | the review file of a one-time backfill (see [Backfill once](#backfill-once)) | no: it can hold access-log paths |

### The config module

Put `seep-routes.config.js` in the app's root folder. In a CommonJS app, name it
`seep-routes.config.mjs`. The module that it imports must not start the server or connect to a
database when it is imported; export the app from a module of its own, or give a function that
makes it.

```js
// seep-routes.config.js
import { app } from './src/app.js';

export default {
  app,                                      // Express app or Router, Koa app or @koa/router router, Hono app
  routes: ['GET /legacy/:id', 'POST /hooks/partner'], // routes the app table does not show
  clientRoutes: [{ path: '/account/:tab' }],          // SPA routes, for the fallback hook
  release: { source: 'git', tagPattern: 'v*' },       // or 'version'
};
```

| Key | Default | Values |
|---|---|---|
| `app` | none | the app, or a function (it can be async) that returns it. Express 4/5 (nested routers too), Koa with `@koa/router` or `koa-router` (or the router itself), Hono |
| `framework` | found from the app | `express`, `connect`, `koa`, `hono`. Connect has no route table: set `connect` and list the routes in `routes` |
| `routes` | none | more server routes: `'GET /x'`, `'GET,POST /x'`, `'/x'` (any method), or `{ path, methods }` |
| `clientRoutes` | none | the client router's routes (react-router route objects, vue-router `getRoutes()`, the Angular Router config), or a function that returns them |
| `ledger` | `seep-routes.json` | the ledger file, relative to the config file |
| `emit` | `seep-routes.emit.json` | the emit file, relative to the config file |
| `release` | `git` with tags `v*` | `'git'`, `'version'`, or `{ source, tagPattern }` |

The config must give `app`, `routes` or `clientRoutes`. A route that `seep-routes` cannot read (a
regular expression, an app mounted inside another app) gives a note: list it in `routes`.

The release source:

- `git`: the newest tag that matches `tagPattern` and that `HEAD` can reach. Its date is the date of
  the annotated tag, else the date of the tagged commit.
- `version`: the `version` of `package.json`, dated the day `update` runs.

### The commands

Run `seep-routes` through package scripts. Do not use `npx seep-routes` or `npm exec seep-routes`:
when the package is not installed, they can fetch a public package of that name.

```json
{
  "scripts": {
    "routes-check": "seep-routes check",
    "routes-update": "seep-routes update",
    "routes-emit": "seep-routes emit"
  }
}
```

A package manager that installs no command for a `file:` folder runs the file instead:
`"routes-check": "node ./vendor/labrea-seep/bin/seep-routes.js check"` (with `bun` or
`deno run -A` in place of `node` on those runtimes), and the same for `update` and `emit`.

| Command | What it does | Exit code |
|---|---|---|
| `seep-routes check [--json]` | compares the app's routes with the ledger and prints the difference (`+` new, `-` removed, `~` changed methods) | 0 same, 1 different |
| `seep-routes update` | writes the ledger: new routes `live`, removed routes `retired` with the current release as their last release | 0 |
| `seep-routes emit [--out FILE] [--today YYYY-MM-DD]` | writes the emit file: each retired path with its expiry (last-release date + 3 months), and the client routes. It leaves out rows past their expiry and rows with `"drop": true` | 0 |
| `seep-routes list [--json]` | prints the routes of the config | 0 |
| `seep-routes backfill [--days N] [--log FILE]... [--log-format F] [--user-field NAME] [--out FILE] [--today YYYY-MM-DD]` | once: writes a review file of past routes that are not live (see [Backfill once](#backfill-once)). It changes nothing else | 0 |
| `seep-routes backfill --apply [FILE]` | adds the accepted rows of the review file to the ledger as `retired` rows | 0 |

All commands take `--config FILE`. A usage or config error exits with 2.

How to use them:

1. Once: `npm run routes-update`, then commit `seep-routes.json`.
2. In each change that adds or removes routes: `npm run routes-update`, then commit the ledger with
   the change. Do it before the release that ships the change gets its tag (`git`) or its version
   (`version`): a removed route then records the last release that served it.
3. In CI: `npm run routes-check`. It fails when the routes changed and the ledger did not.
4. In the build that makes the release: `npm run routes-emit`, and ship `seep-routes.emit.json` in
   the app's working directory (or set `SEEP_ROUTES` to its path).

To remove a retired row at once, for example a path that you removed because it was vulnerable, set
`"drop": true` on its row in `seep-routes.json` and build again. The package checks the expiry dates
at run time, so an entry expires without a new build.

### CI

Add the check as one step after the dependency install. The table shows npm; `pnpm run`, `yarn run`,
`bun run` and `deno task` work the same way. `check` does not need git tags. A job that also runs
`update` with the `git` release source needs the release tags in the clone:

| CI system | Check step | Tags in the clone (for `update` only) |
|---|---|---|
| GitHub Actions | `- run: npm run routes-check` | `actions/checkout` with `fetch-depth: 0` |
| GitLab CI | `script: [npm run routes-check]` | variable `GIT_DEPTH: 0` |
| Jenkins | `sh 'npm run routes-check'` in a stage | `git fetch --tags` before the step |
| CircleCI | `- run: npm run routes-check` | `git fetch --tags` after `checkout` |
| Azure Pipelines | `- script: npm run routes-check` | `checkout: self` with `fetchDepth: 0` and `fetchTags: true` |
| Bitbucket Pipelines | `script: [npm run routes-check]` | `clone: depth: full` |

### Without CI

- A git pre-push hook that runs `npm run routes-check`.
- A release script that runs `npm run routes-update` and commits the ledger.
- `routeCheck: 'log'` in the config object: at the first route miss after start, the package compares
  the app's server routes with `seep-routes.json` and logs one warning when they differ. It never
  stops the app. It works with Express and Koa; Connect and Hono have no route table that it can
  read.

### Backfill once

A new ledger knows only the routes of the current release. The routes that earlier releases
removed are not in it, so the package relays requests on those paths as suspect misses.
`seep-routes backfill` finds such routes once. A person runs it and reviews the result. It is not a
CI step.

It reads two sources in a window of the last 180 days (`--days N`; `--today` sets the last day):

- **The release tags.** For each tag of the release source (`git` with `tagPattern`) whose date is
  in the window, a static scan reads the `.js`, `.mjs`, `.cjs`, `.ts`, `.mts`, `.cts`, `.jsx` and
  `.tsx` files under the folder of the config file. No code runs. The scan skips `node_modules/`,
  `dist/`, `build/`, `coverage/`, `test/`, `tests/`, `__tests__/`, `*.test.*`, `*.spec.*`, files
  over 1 MiB and comments. It finds server routes (`.get('/x', handler)` and the other method
  calls, also with a Koa route name, `.get('name', '/x', handler)`, or an array of paths,
  `.get(['/a', '/b'], handler)`; `.route('/x')` chains) and client routes (JSX
  `<Route path="/x">`, and route objects such as `{ path: '/x', component: X }` with a
  `component`, `element`, `children`, `lazy`, `loader`, `loadChildren`, `loadComponent`,
  `redirect` or `redirectTo` key). It reads only paths that start with `/`: nested child routes
  and Angular route paths have none, so add those by hand. A template literal with `${...}` is not
  read. Mount calls (`use('/x', ...)`, `route('/x', ...)`, `basePath('/x')`, `prefix: '/x'`) go
  into the notes of the row; the scan does not add their prefix to the paths. The `version` release
  source has no tags, so there is no scan.
- **Access logs** (`--log FILE`, once for each file; `.gz` files are read too). Only lines with a
  2xx status, a user and a time in the window count. The path loses its query and is canonicalized
  as the package does it; a path that the package refuses is skipped. Id-like segments become
  `:id`: all digits, a UUID, hex of 16 or more characters, or a generated id (20 or more letters,
  digits, `_` and `-`, with a letter and a digit, as cuid, ULID and nanoid make), also with a file
  extension (`12345.pdf`). The first segment stays as it is. Static files (`.js`, `.css`, `.map`,
  images, fonts) are skipped. The logs give at most 5000 rows; the summary says when they reach
  that number.

A path that a live route matches, or that `seep-routes.json` has (any status), is left out. A scan
row is also left out when a live or ledger route matches it with the path of a mount call of the
same tag before it (`router.get('/:id')` in one file and `app.use('/api/users', router)` in another
give `/api/users/:id`), or when a live or ledger route ends with its segments. The summary counts
these rows. The backfill never changes a ledger row.

The log formats (`--log-format`; the default `auto` looks at the first line of each file):

| Format | Fields |
|---|---|
| `combined` | the combined or common log format of nginx and Apache. The user is the remote-user column (`%u`, `$remote_user`); `-` is no user |
| `json` | one JSON object per line. Method: `method`, `request_method`, `req.method`. Path: `path`, `url`, `uri`, `request_uri`, `req.url`. Status: `status`, `statusCode`, `status_code`, `res.statusCode`. Time: `time`, `timestamp`, `@timestamp`, `ts` (ISO 8601 text, which is UTC when it has no offset; a combined-log time such as `28/Dec/2026:13:55:36 +0000`; or an epoch time in seconds, milliseconds, microseconds or nanoseconds). User: the `--user-field NAME` field (a key or a dotted path), else the first one of `user`, `userId`, `user_id`, `uid`, `username`, `req.user` that is not empty |

For each log the summary gives the lines, the lines in the format, the lines with a user and the
lines kept. It adds a note when no line is in the format (it names the fields that a line needs),
when lines have a time that does not read, and when no line has a user. A log without a user field
gives no log candidates.

Most combined logs have no user. Apache fills the remote-user column (`%u`) only with HTTP
authentication. nginx fills `$remote_user` from any `Authorization: Basic` header, also on a
location with no `auth_basic`, so a scanner that sends such a header with its probes shows as a
user. A remote user in a combined log is therefore not proof of a signed-in session, and the
summary says so: check each log row. nginx (`log_format ... escape=json`) and Apache (`LogFormat`)
can write a JSON line with a user ID, for example from a response header that the app sets and the
proxy removes from the reply.

The rows of the review file:

| Field | What |
|---|---|
| `pattern`, `methods`, `origin` | the route, as the ledger writes it |
| `source` | `scan`, `log` or `scan+log` |
| `firstRelease`, `lastRelease`, `lastReleaseDate` | the oldest and the newest tag in the window that had the route, and the date of the newest. A log-only row has `log` and the date of its last log line |
| `hits`, `lastSeen` | the log lines that matched the route, and the date of the newest |
| `files`, `notes` | the files that declared the route, and the mount calls in them. When those files have no mount call, `notes` lists the mount calls of the other files at the same tags (server rows): the route can be on a router that one of them mounts. A pattern with no literal segment gets a note first |
| `accept` | `false`. Set it to `true` to add the row |
| `broad` | not written. Add `"broad": true` to accept a row whose pattern has no literal segment (`/:id`) |

How to use it:

1. Run `update` first, so that the ledger has the live routes.
2. Use a clone with the release tags: run `git fetch --tags` (a shallow clone has no tags, and
   the scan then finds none). Copy the access logs of the window from the servers to `logs/` in
   the app's root folder. Do not commit them.
3. In the app's root folder, run the backfill with those logs:

   ```sh
   ./node_modules/.bin/seep-routes backfill --log logs/access.log --log logs/access.log.1 --log logs/access.log.2.gz
   ```

   (or `node ./vendor/labrea-seep/bin/seep-routes.js backfill ...`, as for the other commands). It
   writes `seep-routes.backfill.json` beside the config file (`--out FILE` for another file) and
   prints a summary. A second run writes the file again, and your `accept` changes in it are lost:
   give a second run `--out FILE` with another name.
4. Review each row. Set `"accept": true` on the rows that were routes of the app. A route of a
   router that the app mounts on a prefix shows the path without the prefix (see `notes`): change
   `pattern` to the full path before you accept the row. A pattern with no literal segment
   (`/:id`) matches every path of its length, bait paths such as `/.env` too, so a retired row
   with it lets every such probe pass with no hold. `--apply` refuses such a row: change the
   pattern to the full path, or add `"broad": true` to the row when you are sure.
5. Run `seep-routes backfill --apply` (or `--apply FILE`). It adds each accepted row to
   `seep-routes.json` as a `retired` row with its methods, origin, first and last release and
   last-release date. It skips a pattern that the ledger already has, and says so. The other rows
   do not change. Commit the ledger.
6. Run `seep-routes emit` as usual. A row expires 3 months after its last-release date. A row that
   is older stays in the ledger, but `emit` leaves it out at once.

The review file can hold paths from the access logs. Do not commit it when the team does not want
that data in the repo; delete it after `--apply`.

## Rotate the site file

The operator rotates the site key with a new generation, for example `shop@2`:

1. The operator adds `shop@2` beside `shop@1` and gives you the new site file.
2. You set `SEEP_SITE` to both values, comma-separated, and deploy:
   `SEEP_SITE="$(base64 -w0 seep-shop@1.json),$(base64 -w0 seep-shop@2.json)"`. The package signs
   with the newer key and trusts both certificates.
3. The operator removes `shop@1`.
4. At your next deploy, set `SEEP_SITE` to the `shop@2` value alone.

Deploy step 2 before step 3. While both generations are listed, La Brea presents the older
certificate, so an app that has only the new file cannot connect.

## The operator's kill switch

The operator can set your site to `hold-only` or `off` with no change on your side. The package
reads the state at each health check (about every minute) and logs
`seep: La Brea sets the state hold-only.` (or `off`, or `on`).

| State | What the package does |
|---|---|
| `on` | normal operation |
| `hold-only` | forwards nothing. Bait paths and suspect requests get the local hold, then your app's 404 |
| `off` | forwards nothing and holds nothing. Every route miss gets your app's 404 at once |

To stop the package from your side, set `SEEP_MODE=off` (or remove `SEEP_SITE`) and restart the app.

## Limits and failure behaviour

| Item | Value |
|---|---|
| Health check | every 60 s, ±10% |
| Connect timeout | 2 s |
| Deadline for one request to La Brea | 8 s; then your app's 404 |
| Request body | 64 KiB at most; 2 s with no data, or 5 s in all, ends the read (the request is then sent with no body) |
| Reply from La Brea | 256 KiB at most |
| Per client (an IPv4 address, or an IPv6 /64) | 2 requests in progress, 16 more waiting |
| Per process | 16 requests to La Brea in progress; 128 suspect requests in all (`maxSuspects`) |
| Over a limit | your app's 404 at once |
| Breaker | after 5 failures in a row (connect, TLS or health), it forwards nothing for 60 s, then tries a health check |

| Failure | What happens |
|---|---|
| No `SEEP_SITE` | The package is off. One info line at start. |
| Invalid site file or setting | One error line at start. The package stays off. |
| La Brea not reachable | Suspects and bait paths get the local hold, then your app's 404. |
| Certificate does not match the pin (for example a TLS-inspecting proxy) | No request data is sent. Forwards stop until the app restarts. One error line. |
| Clock more than 30 s off | La Brea refuses the requests. The package logs the difference. |
| An error inside the package | Your app's 404. The package never throws into your app. |
| The client goes away during a hold | The package stops and writes nothing. |

Each held request keeps its connection open for a short time. With the default limit, up to 128 held
requests per process can be open at the same time, above your normal load. Size the connection
limits of a proxy in front of the app (for example `worker_connections` in nginx) for that. Each
instance of the app has its own limits; La Brea also limits each site.

The package connects with `node:https` and `node:tls` only, never with `fetch`, on every runtime. It
loads nothing from the network at import, and it has no install scripts and no dependencies.

## What leaves your app

For each request that goes to La Brea, the package sends:

- the client's address (as the package found it), the method, the path and the query;
- the `User-Agent`, `Accept`, `Accept-Language` and `Content-Type` headers;
- for a POST, PUT or PATCH, a JSON or form body of 64 KiB or less. Credentials in it reach La Brea in
  clear: that is what a credential sink is for.

It never sends cookies, `Authorization`, your `Host` name, trace headers that an APM agent adds, or
any other header. Every minute it also sends a health check, which carries the package version.

Your app's tracing can record the connection to La Brea as an outbound call. Add the endpoint to the
ignore list of your APM agent.

## Troubleshooting

The package logs each problem once, when it starts or when the state changes, not for each request.
All its lines start with `seep:`.

| Log line | Cause and fix |
|---|---|
| `SEEP_SITE is not set; the package is off ...` | Set `SEEP_SITE`. |
| `SEEP_SITE value 1 is not base64 ...`, `... is not base64 of a site file (JSON) from labrea -seep-kit` | Encode the site file again with the command in step 2, as one line. |
| `... pin does not match the certificate in ca` | The site file was changed. Ask the operator for a new copy. |
| `unknown config key ...` | A misspelt key in the config object. |
| `the config object carries ...: TLS settings come only from the site file` | Remove the TLS keys from the config object. |
| `the socket peer is not a public address and no proxy setting covers it ...` | The app is behind a proxy. Set `SEEP_PROXY` or `SEEP_TRUSTED_PROXIES`. |
| `the socket peer is a CDN edge address ...`, `a derived client address is a CDN edge address ...` | Set the preset of your CDN, or list the proxy layers in `SEEP_TRUSTED_PROXIES`. |
| `the health check fails: no reply (connect)` | La Brea is not reachable from this host: the egress address is not registered for the site, the site was removed, a firewall blocks the endpoint, or the endpoint is wrong. Give the operator the egress address. |
| `the health check fails: no reply (deadline)` | The connection opened, but no reply came in 8 s. Ask the operator. |
| `the health check fails: status 401` | La Brea refuses the requests: the generation of the site file is no longer listed, the site file is not the one made for this site, or the clock is off. |
| `health checks have failed for 24 hours ...` | As above. |
| `the certificate of the seep endpoint does not match the pin ...` | A TLS-inspecting proxy is in the path. Exempt the endpoint from inspection, then restart the app. |
| `this host's clock is N s off La Brea's ...` | Fix the clock (NTP). |
| `La Brea is not reachable; forwards stop for 60 s ...` | The breaker is open. It tries again by itself. |
| `one network (...) sends more than 20% of the last 1000 suspects; forwards from it stop ...` | Most suspects come from one network: one network floods the app, or, if every client shows as that network, the proxy setting is wrong. |
| `La Brea sets the state hold-only.`, `... the state off.` | The operator's kill switch. |
| `the bait path ... is a retired path of this app; the package drops it.` | Information: a retired path wins over a bait path. |
| `the runtime refused the read of ...` | The runtime's permission model blocks the read. Allow it. |

Nothing reaches La Brea, and the log shows no problem:

- The test came from a browser (`Sec-Fetch-Site`), with a session, or from a private address. Test
  with `curl` from a public address.
- The route is not a miss: a catch-all route answers it. Use the fallback hook, or move `seep()`
  (Express and Connect: after all routes; Koa: first).
- The app is in dry-run. The log line at start shows the mode.
- Hono: the adapter cannot read the socket address (see [3. Add one line](#3-add-one-line)).

## Licence

Apache License 2.0: see `LICENSE` in the package. This licence applies to the package only. La Brea
itself is under a different licence.
