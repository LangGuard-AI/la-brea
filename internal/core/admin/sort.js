"use strict";
// Sortable tables on the status page. Each table in index.html with data-sort has a button in each
// sortable header (th data-col); app.js wires the buttons, sets aria-sort and the arrow, and keeps each
// table's sort ({col, dir}, dir "asc" or "desc") in localStorage. The functions here touch no page and
// no browser state, so admin_sort_test.go runs them under node.
// This file loads first (all three scripts are deferred, so they run in order and share one global
// scope). The SORTS value functions call app.js's helpers (whereText, details, sinkLevel) only when
// they run, after all three files ran.

// Caps on what a key reads: a sort needs only the start of a long value (a command, an event's
// details), and no address is longer than 64 characters (brackets, zone, prefix and port included).
const SORT_TEXT_MAX = 256;
const SORT_IP_MAX = 64;
const sortCollator = new Intl.Collator(undefined, { sensitivity: "accent", numeric: true }); // case-insensitive

// SORTS lists each sortable table's columns: the type a column sorts by and the value it sorts on.
// ctx is what a value needs from the render: active, the set of active adversaries.
const SORTS = {
  adv: {
    id: ["text", (a) => a.id],
    addr: ["ip", (a) => (a.ips || [])[0]],
    status: ["text", (a, ctx) => (ctx.active && ctx.active.has(a) ? "Active" : "Idle")],
    stage: ["stage", (a) => a.stage],
    where: ["text", (a) => whereText(a.last)],
    cmd: ["text", (a) => a.last && a.last.cmd],
    seen: ["time", (a) => a.last_seen],
    slowed: ["num", (a) => a.slowed_ms],
    steps: ["num", (a) => a.steps],
    issued: ["num", (a) => a.issued],
    model: ["num", (a) => a.model_calls],
  },
  wl: { entry: ["ip", (p) => p] },
  listeners: { name: ["text", (l) => l.name], addr: ["ip", (l) => l.addr] },
  plugins: { name: ["text", (p) => p.name], state: ["text", (p) => p.state], about: ["text", (p) => p.about] },
  sinks: { // a row is [name, stats]; stats is null for a sink that is not configured
    sink: ["text", ([n]) => n],
    host: ["text", ([, k]) => k && k.host],
    status: ["num", ([, k]) => sinkLevel(k)], // 0 OK, 1 backlog, 2 dropping
    queued: ["num", ([, k]) => k && k.pending],
    dropped: ["num", ([, k]) => k && k.dropped],
    spooled: ["num", ([, k]) => k && k.spooled],
  },
  counts: { event: ["text", ([k]) => k], count: ["num", ([, v]) => v] }, // a row is [event, count]
  events: {
    time: ["time", (e) => e.ts],
    event: ["text", (e) => e.event],
    adversary: ["text", (e) => e.adversary],
    details: ["text", (e) => details(e)],
  },
  asn: { // a row is one network: {as (0 none known), name, country, advs and ips (sets), stage, seen}
    as: ["num", (r) => r.as || null],
    name: ["text", (r) => r.name],
    country: ["text", (r) => r.country],
    advs: ["num", (r) => r.advs.size],
    addrs: ["num", (r) => r.ips.size],
    stage: ["stage", (r) => r.stage],
    seen: ["time", (r) => r.seen],
  },
  seep: { // a row is a seep site, as /api/seep sends it, with its addresses from /api/seep/sites (app.js, seepRows)
    site: ["text", (x) => x.site],
    profile: ["text", (x) => x.profile],
    state: ["text", (x) => x.state],
    addrs: ["ip", (x) => (x.addrs || [])[0]],
    health: ["time", (x) => x.health],
    package: ["text", (x) => x.package],
  },
  creds: { // a row is a credential tried, as /api/status?adv= sends it
    realm: ["text", (c) => c.realm],
    user: ["text", (c) => c.user],
    secret: ["text", (c) => c.password || c.nt_hash],
    result: ["text", (c) => (c.ok ? "Accepted" : "Refused")],
    tries: ["num", (c) => c.n],
    last: ["time", (c) => c.last],
  },
};

function ipv4Bytes(s) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (!m) return null;
  const b = m.slice(1).map(Number);
  return b.every((x) => x <= 255) ? b : null;
}
function ipv6Bytes(s) {
  if (!s.includes(":") || !/^[0-9a-f:.]+$/i.test(s)) return null;
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const words = (part, last) => {
    if (part === "") return [];
    const out = [];
    const gs = part.split(":");
    for (let i = 0; i < gs.length; i++) {
      const v4 = last && i === gs.length - 1 && gs[i].includes(".") ? ipv4Bytes(gs[i]) : null;
      if (v4) out.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
      else if (/^[0-9a-f]{1,4}$/i.test(gs[i])) out.push(parseInt(gs[i], 16));
      else return null;
    }
    return out;
  };
  const head = words(halves[0], halves.length === 1), tail = halves.length === 2 ? words(halves[1], true) : [];
  if (!head || !tail) return null;
  const n = head.length + tail.length;
  if (halves.length === 2 ? n > 7 : n !== 8) return null;
  return [...head, ...Array(8 - n).fill(0), ...tail].flatMap((w) => [w >> 8, w & 255]);
}
// ipKey is the sort key of an address as the page shows one: a bare IPv4 or IPv6 address, a CIDR, or a
// listener address with a port ("192.0.2.1:22", "[2001:db8::1]:22", ":22" for every address). The key
// is [kind, 16 address bytes, prefix length, port]: kind 0 no host, 1 IPv4 (and IPv4-mapped IPv6), 2
// IPv6, so IPv4 sorts before IPv6. null when s is not an address.
function ipKey(s) {
  if (s.length > SORT_IP_MAX) return null;
  let host = s, port = -1, bits = -1, m;
  if ((m = /^\[([^\]]*)\](?::(\d{1,5}))?$/.exec(s))) { host = m[1]; if (m[2]) port = Number(m[2]); }
  else if ((m = /^([^:]*):(\d{1,5})$/.exec(s))) { host = m[1]; port = Number(m[2]); } // IPv4 or no host, with a port
  if ((m = /^(.*)\/(\d{1,3})$/.exec(host))) { host = m[1]; bits = Number(m[2]); }
  host = host.replace(/%[^%]*$/, ""); // an IPv6 zone
  if (host === "") return port >= 0 && bits < 0 ? [0, ...Array(16).fill(0), -1, port] : null;
  const v4 = ipv4Bytes(host);
  const b = v4 ? [...Array(10).fill(0), 255, 255, ...v4] : ipv6Bytes(host);
  if (!b) return null;
  const mapped = b.slice(0, 12).every((x, i) => x === (i < 10 ? 0 : 255));
  if (mapped && !v4 && bits >= 96) bits -= 96;
  if (bits > (mapped ? 32 : 128)) return null;
  return [mapped ? 1 : 2, ...b, bits < 0 ? (mapped ? 32 : 128) : bits, port];
}

// sortKey turns a cell's value into a key of the column's type: a number for num, time (milliseconds)
// and stage (its number: 3 or "3 · Credentials and discovery"), an ipKey or the text for ip, the text
// for text. null for an empty value or one that does not parse: those sort last.
function sortKey(type, v) {
  if (v === null || v === undefined) return null;
  if (type === "num" || type === "stage" || type === "time") {
    let n;
    if (typeof v === "number") n = v;
    else if (v instanceof Date) n = v.getTime();
    else {
      const s = String(v).trim();
      if (!s) return null;
      n = type === "time" ? Date.parse(s) : type === "stage" ? parseInt(s, 10) : Number(s);
    }
    return Number.isFinite(n) ? n : null;
  }
  const s = String(v).trim();
  if (!s) return null;
  if (type === "ip") return ipKey(s) || s.slice(0, SORT_TEXT_MAX);
  return s.slice(0, SORT_TEXT_MAX);
}
function cmpKeys(type, a, b) {
  if (typeof a === "number" && typeof b === "number") return a - b;
  const aa = Array.isArray(a), ba = Array.isArray(b);
  if (aa && ba) {
    for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return a[i] - b[i];
    return 0;
  }
  if (aa !== ba) return aa ? -1 : 1; // in an address column, addresses before other text
  return sortCollator.compare(a, b);
}

// sortRows returns rows ordered by key(row) as type, ascending or descending ("desc"). Descending is
// the exact reverse of ascending; rows with an empty key go last either way, in the order they came.
function sortRows(rows, key, type, dir) {
  const full = [], empty = [];
  rows.forEach((r, i) => {
    const k = sortKey(type, key(r));
    (k === null ? empty : full).push({ r, k, i });
  });
  full.sort((x, y) => cmpKeys(type, x.k, y.k) || x.i - y.i);
  if (dir === "desc") full.reverse();
  return full.concat(empty).map((x) => x.r);
}
// groupRows keeps each group's rows together, in the order they came: the groups follow their first row.
function groupRows(rows, group) {
  const first = new Map();
  const g = rows.map((r, i) => {
    const k = group(r);
    if (!first.has(k)) first.set(k, first.size);
    return { r, i, o: first.get(k) };
  });
  return g.sort((x, y) => x.o - y.o || x.i - y.i).map((x) => x.r);
}
// nextSort is a table's sort after a click on column col: a new column sorts ascending, and each
// further click on it turns the direction.
function nextSort(cur, col) {
  return { col, dir: cur && cur.col === col && cur.dir === "asc" ? "desc" : "asc" };
}
// loadSort reads a table's saved sort; null when none is saved, or the saved one names a column the
// table no longer has. saveSort keeps it. A browser that refuses storage just keeps no sort.
function loadSort(storage, table, cols) {
  try {
    const v = JSON.parse(storage.getItem("labrea.sort." + table) || "null");
    if (v && typeof v === "object" && cols.includes(v.col) && (v.dir === "asc" || v.dir === "desc")) return { col: v.col, dir: v.dir };
  } catch { /* unreadable: no sort */ }
  return null;
}
function saveSort(storage, table, s) {
  try { storage.setItem("labrea.sort." + table, JSON.stringify({ col: s.col, dir: s.dir })); } catch { /* not kept */ }
}
