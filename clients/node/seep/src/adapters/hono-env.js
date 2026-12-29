// What the Hono adapter reads from the server adapter's env: the socket peer and the raw target.
// Not a public entry point.

/**
 * The request target after the authority of a request URL ("http://h:1/a?b" gives "/a?b").
 * @param {string} url
 */
export function afterAuthority(url) {
  const s = url.indexOf('://');
  if (s < 0) return url.startsWith('/') ? url : '/' + url;
  const i = url.indexOf('/', s + 3);
  return i < 0 ? '/' : url.slice(i);
}

/**
 * The raw request target: the Node.js server keeps the unparsed target (incoming.url); other
 * servers give the request URL, and the target is the part after the authority.
 * @param {any} c
 */
export function targetOf(c) {
  const inc = c.env && typeof c.env === 'object' ? c.env.incoming : undefined;
  if (inc && typeof inc.url === 'string') return inc.url;
  return afterAuthority(String(c.req?.url ?? c.req?.raw?.url ?? '/'));
}

/**
 * The socket peer of a Hono request: getConnInfo when given, else from the server adapter's env:
 * incoming.socket (@hono/node-server), remoteAddr (Deno.serve handler info) or requestIP()
 * (Bun.serve).
 * @param {any} c
 * @param {((c: any) => any) | undefined} getConnInfo
 * @returns {string | undefined}
 */
export function peerOf(c, getConnInfo) {
  if (getConnInfo) {
    try {
      const a = getConnInfo(c)?.remote?.address;
      return typeof a === 'string' ? a : undefined;
    } catch {
      return undefined;
    }
  }
  const env = c.env;
  if (!env || typeof env !== 'object') return undefined;
  const inc = env.incoming;
  if (inc && inc.socket) return inc.socket.remoteAddress;
  if (env.remoteAddr && typeof env.remoteAddr.hostname === 'string') return env.remoteAddr.hostname;
  if (typeof env.requestIP === 'function') {
    try {
      const a = env.requestIP(c.req.raw)?.address;
      return typeof a === 'string' ? a : undefined;
    } catch {
      return undefined;
    }
  }
  return undefined;
}
