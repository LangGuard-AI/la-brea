"use strict";
// Renders /api/status every 5 s. Everything an attacker could have influenced (events, fingerprints,
// commands) and everything a lookup service returns goes in through textContent, never innerHTML.
// The lookups (reverse DNS, RDAP, the threat intelligence tabs) run here, in the operator's browser:
// La Brea does not make them. admin.go's CSP lists their hosts. The one exception is the 0-Day check
// (otx.go): with an OTX API key set, La Brea itself looks up the first address of each new adversary
// in OTX. The page shows its result (zeroChip, otxText) and its settings (the 0-Day check card).
// map.js (loaded first) draws the map and an adversary's path from /api/world and /api/status?adv=.
// sort.js (loaded before map.js) orders each table's rows by the column picked in its header.
// The page has five views, picked by the address's hash: #overview (the default), #map, #networks,
// #system and #adv/ID, an adversary's page (route).
const $ = (id) => document.getElementById(id);
const ACTIVE_MS = 15 * 60 * 1000;
const TAGS = new Set(["ts", "event", "adversary", "persona", "sensor"]);
const STAGES = ["Recon", "Attack attempts", "Code execution", "Credentials and discovery", "Lateral movement", "Domain and high-value data"];

// Internet scanning services: the reverse DNS suffixes their scanners resolve to, and the User-Agent
// substrings they send (lowercase). A name counts only when it resolves back to the address
// (forward-confirmed), as anyone can set their own reverse DNS; a User-Agent alone is only a claim.
// Services that publish their ranges are also matched by address on the server (scanners.txt).
// shortcut: FOFA, ZoomEye, Netlas and Criminal IP publish no ranges and have no reverse DNS of their
// own, so they go unlabelled; add a curated list to scanners.txt if operators need them.
const SCANNERS = [
  ["Censys", ["censys-scanner.com"], ["censysinspect/"]],
  ["Shodan", ["shodan.io"], []],
  ["Shadowserver", ["shadowserver.org", "shadowserver.io"], []],
  ["Driftnet", ["internet-measurement.com"], ["internetmeasurement/"]],
  ["Palo Alto Cortex Xpanse", [], ["expanse, a palo alto networks company", "hello from palo alto networks"]],
  ["Modat", ["scanner.modat.io"], ["modatscanner/"]],
  ["Internet Census Group", ["internet-census.org"], []],
  ["LeakIX", ["leakix.org"], ["l9scan/", "l9explore/", "l9tcpid/", "leakix/"]],
  ["ONYPHE", ["probe.onyphe.net"], []],
  ["BinaryEdge", ["binaryedge.ninja"], []],
  ["OnlyScans", ["scanners.onlyscans.net"], ["keydrop.io/", "onlyscans.com"]],
  ["Recyber", ["recyber.net"], []],
  ["Stretchoid", ["stretchoid.com"], []],
  ["IPIP.net", ["security.ipip.net"], ["security.ipip.net"]],
  ["Nokia Deepfield Genome", [], ["genomecrawlerd/"]],
];

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  if (cls) e.className = cls;
  return e;
}
function row(tbody, cells) { // tbody null: the row is only returned
  const tr = el("tr");
  for (const c of cells) tr.append(c instanceof Node ? c : el("td", String(c)));
  if (tbody) tbody.append(tr);
  return tr;
}
function td(text, cls) { return el("td", text, cls); }
function compact(n) { return new Intl.NumberFormat(undefined, { notation: "compact", maximumFractionDigits: 1 }).format(n); }
function ago(t, now) {
  const s = Math.max(0, Math.round((now - new Date(t)) / 1000));
  if (s < 60) return s + " s ago";
  if (s < 3600) return Math.floor(s / 60) + " min ago";
  if (s < 86400) return Math.floor(s / 3600) + " h " + Math.floor((s % 3600) / 60) + " min ago";
  return Math.floor(s / 86400) + " d ago";
}
function span(ms) {
  const m = Math.floor(ms / 60000);
  return m < 60 ? m + " min" : m < 1440 ? Math.floor(m / 60) + " h " + (m % 60) + " min" : Math.floor(m / 1440) + " d " + Math.floor((m % 1440) / 60) + " h";
}
// dur is span down to seconds and milliseconds: a delay is often shorter than a minute. Each band is
// picked after rounding, so 59.95 s is "1 min 0 s", never "60 s".
function dur(ms) {
  ms = Math.max(0, Math.round(Number(ms) || 0));
  if (ms < 1000) return ms + " ms";
  if (Math.round(ms / 100) < 100) return (Math.round(ms / 100) / 10).toFixed(1) + " s";
  const s = Math.round(ms / 1000);
  if (s < 60) return s + " s";
  if (s < 3600) return Math.floor(s / 60) + " min " + (s % 60) + " s";
  return span(s * 1000);
}
// when is a time of day for today, and a date and time for an older one.
function when(t) {
  if (!t) return "";
  const d = new Date(t);
  return d.toDateString() === new Date().toDateString() ? d.toLocaleTimeString() : d.toLocaleString();
}
function status(level, icon, label) {
  const p = el("span", "", "status " + level);
  const i = el("span", icon);
  i.setAttribute("aria-hidden", "true");
  p.append(i, document.createTextNode(label));
  return p;
}
function setHealth(level, icon, label) { $("health").replaceChildren(status(level, icon, label)); }
function details(e) {
  return Object.keys(e).filter((k) => !TAGS.has(k)).map((k) => {
    const v = typeof e[k] === "object" ? JSON.stringify(e[k]) : String(e[k]);
    return k + "=" + (v.length > 200 ? v.slice(0, 200) + "…" : v);
  }).join("  ");
}
function cut(s, n) { return s.length > n ? s.slice(0, n) + "…" : s; }
function link(href, text) {
  const a = el("a", text);
  a.href = href;
  a.target = "_blank";
  a.rel = "noopener noreferrer";
  return a;
}
// kv is a definition list of [label, value] pairs; empty values are left out.
function kv(pairs) {
  const dl = el("dl", undefined, "kv");
  for (const [k, v] of pairs) {
    if (v === undefined || v === null || v === "" || (Array.isArray(v) && !v.length)) continue;
    const dd = el("dd");
    dd.append(v instanceof Node ? v : document.createTextNode(Array.isArray(v) ? v.join(", ") : String(v)));
    dl.append(el("dt", k), dd);
  }
  return dl;
}
function stageText(n) { return n + " · " + (STAGES[n] || ""); }
// whereText is the host or service it last touched, and the company inside the maze by its brand once
// /api/world knows it (map.js), else by its ID.
function whereText(l) {
  if (!l || !l.where) return "";
  const b = l.world ? brandOf(l.world) : "";
  return l.where + (l.world ? (b ? " in " + b : " (world " + l.world + ")") : "");
}
// actions lists its last few actions, newest first. All of it came from the adversary, so it goes in as text.
function actions(recent) {
  const rs = Array.isArray(recent) ? recent.filter((r) => r && typeof r === "object").slice(-5).reverse() : [];
  if (!rs.length) return "";
  const ul = el("ul", undefined, "acts");
  for (const r of rs) {
    const li = el("li");
    const t = el("span", when(r.at), "muted");
    if (r.at) t.title = new Date(r.at).toLocaleString();
    li.append(t, " ", el("code", String(r.event || "")));
    const w = whereText({ where: r.where, world: r.world });
    if (w) li.append(el("span", " at " + w, "muted"));
    if (r.what) li.append(el("pre", String(r.what), "cmd"));
    if (r.reply) li.append(el("div", "↳ " + String(r.reply), "reply")); // what La Brea sent back
    ul.append(li);
  }
  return ul;
}
function heldText(a) { return dur(a.held_ms) + " with at least one request or connection held"; }
// slowedText is the time La Brea's delays made it wait, and that as a share of its engaged time.
// Waits on parallel requests add up, so the share can pass 100%.
function slowedText(a, engaged) {
  if (a.slowed_ms == null) return "";
  const s = Number(a.slowed_ms) || 0;
  if (engaged <= 0) return dur(s);
  const pct = (100 * s) / engaged;
  return dur(s) + ", " + (s > 0 && pct < 1 ? "under 1%" : Math.round(pct) + "%") + " of its engaged time" + (s > engaged ? " (waits on parallel requests add up)" : "");
}
const isIP = (ip) => typeof ip === "string" && /^[0-9a-f.:]+$/i.test(ip);
// isPublic says whether an address is worth asking an outside service about: not private, loopback,
// link-local, shared (CGNAT), documentation, benchmarking, multicast or reserved.
function isPublic(ip) {
  const v4 = /^(?:::ffff:)?(\d+)\.(\d+)\.(\d+)\.\d+$/i.exec(ip);
  if (v4) {
    const [a, b, c] = v4.slice(1).map(Number);
    return !(a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b < 128) || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168) || (a === 192 && b === 0 && (c === 0 || c === 2)) ||
      (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) || (a === 203 && b === 0 && c === 113));
  }
  const g = ip.split(":").map((x) => parseInt(x || "0", 16));
  return (g[0] & 0xe000) === 0x2000 && !(g[0] === 0x2001 && g[1] === 0xdb8); // global unicast, not documentation
}
const NOT_PUBLIC = "A private or reserved address: there is nothing to look up.";

// ---- lookups, cached per address for this page's life ----
const cache = new Map(); // kind + " " + ip -> {state: "loading" | "ok" | "error", data, error}
const queue = [];
let running = 0;
function pump() {
  while (running < 4 && queue.length) {
    running++;
    queue.shift()().finally(() => { running--; pump(); });
  }
}
// lookup starts fn(ip) once per kind and address, and re-renders when it settles.
function lookup(kind, ip, fn) {
  const k = kind + " " + ip;
  let c = cache.get(k);
  if (!c) {
    c = { state: "loading" };
    cache.set(k, c);
    queue.push(() => fn(ip).then((d) => { c.state = "ok"; c.data = d; }, (e) => { c.state = "error"; c.error = e; }).finally(redraw));
    pump();
  }
  return c;
}
let redrawSoon = 0;
function redraw() {
  if (redrawSoon) return;
  redrawSoon = setTimeout(() => { redrawSoon = 0; if (state.s) render(state.s); }, 200);
}
class LookupError extends Error {
  constructor(message, status) { super(message); this.status = status; }
}
async function getJSON(url, headers) {
  let r;
  try {
    r = await fetch(url, { headers: headers || {}, credentials: "omit", referrerPolicy: "no-referrer", signal: AbortSignal.timeout(15000) });
  } catch (e) {
    throw new LookupError(e.name === "TimeoutError" ? "The service did not answer in time; reopen the tab after a reload to try again." :
      "The browser could not reach the service, or it refused a request from a web page.");
  }
  if (r.status === 401 || r.status === 403) throw new LookupError("The service refused the request: check the key under Lookup keys.", r.status);
  if (r.status === 429) throw new LookupError("The service's rate limit was reached; try again later.");
  if (r.status === 404) return null;
  if (!r.ok) throw new LookupError("The service answered " + r.status + ".");
  return r.json();
}
function reverseName(ip) {
  if (ip.includes(".") && !ip.includes(":")) return ip.split(".").reverse().join(".") + ".in-addr.arpa";
  const [head, tail = ""] = ip.split("::");
  const h = head ? head.split(":") : [], t = tail ? tail.split(":") : [];
  const groups = ip.includes("::") ? [...h, ...Array(8 - h.length - t.length).fill("0"), ...t] : h;
  return groups.map((g) => g.padStart(4, "0")).join("").split("").reverse().join(".") + ".ip6.arpa";
}
async function doh(name, type) {
  const j = await getJSON("https://cloudflare-dns.com/dns-query?name=" + encodeURIComponent(name) + "&type=" + type, { accept: "application/dns-json" });
  const code = { PTR: 12, A: 1, AAAA: 28 }[type];
  return ((j && j.Answer) || []).filter((a) => a.type === code).map((a) => String(a.data).replace(/\.$/, "").toLowerCase());
}
// rdns is the address's reverse DNS names, each with whether it resolves back to the address.
async function rdns(ip) {
  const names = (await doh(reverseName(ip), "PTR")).slice(0, 4);
  const out = [];
  for (const n of names) {
    const back = await doh(n, ip.includes(":") ? "AAAA" : "A").catch(() => []);
    out.push({ name: n, confirmed: back.includes(ip.toLowerCase()) });
  }
  return out;
}
// scannerOf says which scanning service an adversary is, and how that is known: its address is in the
// service's published ranges (the server checks, scanners.txt), its reverse DNS is the service's and
// resolves back, or SANS ISC lists it under the service. Its User-Agent alone is only a claim.
function scannerOf(a) {
  if (a.scanner) return { name: a.scanner, confirmed: true, by: "its address is in " + a.scanner + "'s published scanner ranges" };
  const bare = (x) => x.toLowerCase().replace(/[^a-z]/g, "");
  for (const ip of a.ips || []) {
    const c = cache.get("isc " + ip);
    const feeds = Object.keys((c && c.data && c.data.ip && c.data.ip.threatfeeds) || {}).map(bare);
    for (const [name] of SCANNERS) if (feeds.some((f) => f.startsWith(bare(name)))) return { name, confirmed: true, by: "SANS ISC lists it as a " + name + " scanner" };
  }
  let claim = "";
  for (const ip of a.ips || []) {
    const r = cache.get("rdns " + ip);
    for (const n of (r && r.data) || []) {
      for (const [name, sfx] of SCANNERS) {
        if (sfx.some((x) => n.name === x || n.name.endsWith("." + x))) {
          if (n.confirmed) return { name, confirmed: true, by: "its reverse DNS is " + name + "'s and resolves back to the address" };
          claim = claim || name;
        }
      }
    }
  }
  const fp = (a.first || "").toLowerCase();
  for (const [name, , uas] of SCANNERS) if (uas.some((u) => fp.includes(u))) claim = claim || name;
  return claim ? { name: claim, confirmed: false } : null;
}
function scannerChip(sc) {
  if (!sc) return null;
  const c = el("span", sc.confirmed ? "Scanner: " + sc.name : "Claims " + sc.name, sc.confirmed ? "chip scan" : "chip claim");
  c.title = sc.confirmed ? "Known: " + sc.by : "Only its User-Agent or an unconfirmed reverse DNS name says so: anyone can claim it";
  return c;
}

// ---- the 0-Day check (otx.go) ----
// With an OTX API key set (Settings), La Brea looks up the first public address of each new adversary
// in OTX once. zero_day: OTX had that address in no pulse when La Brea first saw the adversary. The
// flag stays: it records what OTX knew then. otx is the check's state: pending, seen, unseen or error.
function zeroChip() {
  const c = el("span", "", "chip zd");
  const i = el("span", "◆ "); // a mark and a word: colour is never the only sign
  i.setAttribute("aria-hidden", "true");
  c.append(i, "0-Day");
  c.title = "0-Day: OTX had its first address in no pulse when La Brea first saw it";
  return c;
}
function pulseText(n) { return n + (n === 1 ? " pulse" : " pulses"); }
// otxText is the check's result in words, or "" when the adversary has none.
function otxText(a) {
  const o = a.otx || {};
  const ip = o.addr || "its first address";
  const at = o.checked ? ", checked " + when(o.checked) : "";
  if (o.state === "unseen") return "OTX had " + ip + " in no pulse when La Brea first saw it" + at;
  if (o.state === "seen") return "Seen before: OTX had " + ip + " in " + pulseText(o.pulses || 0) + " when La Brea first saw it" + at;
  if (o.state === "pending") {
    const next = o.next ? when(o.next) : "";
    return o.tries ? "Check of " + ip + " pending: " + o.tries + (o.tries === 1 ? " try" : " tries") + " failed" + (next ? ", the next not before " + next : "")
      : "Check of " + ip + " pending" + (next ? ", not before " + next : "");
  }
  if (o.state === "error") return "Check of " + ip + " failed: OTX gave no answer for 24 hours (" + (o.tries || 0) + " tries). The 0-Day check card under Settings shows the last error";
  return "";
}
// otxFact is the Facts row: the 0-Day badge, then the result in words.
function otxFact(a) {
  const t = otxText(a);
  if (!t) return "";
  const s = el("span");
  if (a.zero_day) s.append(zeroChip(), " ");
  s.append(t);
  return s;
}

// isc asks SANS ISC about an address, once more after a pause: it turns some requests away at random.
const isc = (ip) => {
  const url = "https://isc.sans.edu/api/ip/" + encodeURIComponent(ip) + "?json";
  return getJSON(url).catch(() => new Promise((r) => setTimeout(r, 2000)).then(() => getJSON(url)));
};

// ipinfo asks IPinfo about an address. With a token it tries the lookup API first, which paid plans
// answer with privacy flags (Core: anonymous or not; Plus: VPN, proxy, Tor or relay and the service's
// name; Max: residential proxies too), then the Lite API any token gets (AS and country). Without a
// token it asks the legacy API, which answers a limited number of requests without one. The token
// goes in a header, never in the URL.
function ipinfo(ip) {
  const key = localStorage.getItem("labrea.key.ipinfo");
  const x = encodeURIComponent(ip);
  if (!key) return getJSON("https://ipinfo.io/" + x + "/json");
  const h = { authorization: "Bearer " + key };
  return getJSON("https://api.ipinfo.io/lookup/" + x, h)
    .catch((e) => { if (e.status === 401 || e.status === 403) return null; throw e; }) // a plan without the lookup API
    .then((j) => j || getJSON("https://api.ipinfo.io/lite/" + x, h));
}
// linkOnly is the tab of a service that turns away requests from other web pages (it sends no CORS
// header for this page): a link to its own page for the address, and why there is nothing more.
const linkOnly = (name, url) => (a, ip) => isPublic(ip)
  ? [el("p", name + " does not answer lookups from other web pages, so this tab only links to its page for the address.", "muted"), link(url + encodeURIComponent(ip), "Open in " + name)]
  : el("p", NOT_PUBLIC, "muted");

// ---- whitelist ----
async function setWhitelisted(entry, on) {
  const r = await fetch("/api/whitelist", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ entry, on }) });
  if (!r.ok) throw new Error((await r.text()).trim() || String(r.status));
  await refresh();
}
function hostPrefix(ip) { return ip + (ip.includes(":") ? "/128" : "/32"); }
function wlButton(a) {
  const b = el("button", a.whitelisted ? "Remove" : "Whitelist");
  b.type = "button";
  const mine = (state.s.whitelist || []).filter((p) => a.ips.some((ip) => p === hostPrefix(ip)));
  b.setAttribute("aria-label", (a.whitelisted ? "Take off the whitelist: " : "Whitelist ") + a.ips.join(", "));
  if (a.whitelisted && !mine.length) {
    b.disabled = true;
    b.title = "Whitelisted by a CIDR or -feed-ignore: change it there";
  }
  b.onclick = async () => {
    b.disabled = true;
    try {
      for (const e of a.whitelisted ? mine : a.ips) await setWhitelisted(e, !a.whitelisted);
    } catch (e) { $("wl-err").textContent = " " + e.message; }
  };
  return b;
}

// ---- the adversary page ----
// view is the view shown (route); sel the adversary last opened, which stays picked on the other views
// (the map rings it); path, creds and recent its path, the credentials it tried and its last actions
// with their replies, from /api/status?adv=;
// pathWorld the company its path shows (null: the one it is in now); tab its lookup tab (null: none
// picked, so nothing is looked up until the operator asks); mapWorld the company the map shows ("" the
// root); place the map place picked, whose adversaries are listed under the map.
const state = { s: null, view: "overview", sel: null, ip: null, tab: null, path: null, creds: null, recent: null, pathWorld: null, mapWorld: "", place: null };
// KNOWN are the adversary fields the page shows in its own words; facts lists any other as it came, so
// a field a newer server sends shows without a change here.
const KNOWN = new Set(["id", "stage", "steps", "first", "created", "last_seen", "held", "issued", "model_calls", "model_tokens", "lures", "depth",
  "ips", "n_ips", "slowed_ms", "held_ms", "holds", "last", "at", "whitelisted", "scanner", "cluster_id", "cluster_size", "cluster_rules", "operator", "zero_day", "otx",
  "asn", "as_name", "country"]); // the AS of its first address: the Network row shows it from s.asn
// asText is an address's network from the AS table (-asn-db), or "" without one.
function asText(ip) {
  const x = state.s && state.s.asn && state.s.asn[ip];
  return x ? "AS" + x.as + " " + x.name + (x.country ? " (" + x.country + ")" : "") : "";
}
function facts(a, ip) {
  const r = lookup("rdns", ip, rdns);
  if (!a.scanner) lookup("isc", ip, isc); // SANS ISC knows scanners that have no reverse DNS of their own
  const names = r.state === "ok" ? (r.data.length ? r.data.map((n) => n.name + (n.confirmed ? "" : " (does not resolve back)")) : ["None"]) : [r.state === "error" ? r.error.message : "Looking up…"];
  const l = a.last || {};
  const cmd = l.cmd ? el("pre", l.cmd, "cmd") : "None yet";
  const sc = scannerOf(a);
  const engaged = Math.max(0, new Date(a.last_seen) - new Date(a.created)) || 0;
  return kv([
    ["Stage", stageText(a.stage) + " (the furthest it got; it never goes down)"],
    ["Where", whereText(l) ? whereText(l) + (a.at && a.at.node ? " · " + zoneText(a.at, l.world) : "") : "Not seen past first contact"],
    ["Last command", cmd],
    ["Ran", l.cmd ? l.cmd_via + (l.cmd_on ? " on " + l.cmd_on : "") + ", " + new Date(l.cmd_at).toLocaleString() : ""],
    ["Reverse DNS", names],
    ["Network", asText(ip)],
    ["Scanner", sc && scannerChip(sc)],
    ["0-Day check", otxFact(a)],
    ["Whitelisted", a.whitelisted ? "Yes" : ""],
    ["Addresses", a.n_ips > a.ips.length ? a.ips.join(", ") + " and " + (a.n_ips - a.ips.length) + " more" : a.ips.join(", ")],
    ["First contact", a.lures ? a.first + " via lure " + a.lures.join(", ") : a.first],
    ["First seen", new Date(a.created).toLocaleString()],
    ["Last seen", new Date(a.last_seen).toLocaleString()],
    ["Engaged", dur(engaged) + " from first to last contact, idle time included"],
    ["Slowed down", slowedText(a, engaged)],
    ["Held open", a.held_ms != null ? el("span", heldText(a), "held-open") : ""],
    ["Holds", a.holds != null ? a.holds + (a.holds === 1 ? " request or message held" : " requests and messages held") : ""],
    ["Steps in this stage", a.steps],
    ["Requests held now", a.held],
    ["Issued secrets", a.issued],
    ["Model calls", a.model_calls ? a.model_calls + " (" + compact(a.model_tokens) + " tokens)" : ""],
    ["Deepest world", a.depth || ""],
    ["Cluster", a.cluster_size > 1 ? (a.cluster_id || a.id).slice(0, 8) + " · " + a.cluster_size + " adversaries · linked by " + (a.cluster_rules || []).join(", ") : ""],
    ["Operator", a.operator ? "Yes: its address is in -operator-nets" : ""],
    ...Object.entries(a).filter(([k, v]) => !KNOWN.has(k) && v != null).map(([k, v]) => [k, cut(typeof v === "object" ? JSON.stringify(v) : String(v), 300)]),
  ]);
}
const TABS = {
  whois: (a, ip) => show(lookup("rdap", ip, (x) => getJSON("https://rdap.org/ip/" + encodeURIComponent(x))), (j) => {
    if (!j) return el("p", "The registry has no record of this address.", "muted");
    const all = [];
    const walk = (o) => { for (const e of o.entities || []) { all.push(e); walk(e); } };
    walk(j);
    const vc = (e, f) => {
      const v = ((e.vcardArray || [])[1] || []).find((x) => x[0] === f);
      return v ? (Array.isArray(v[3]) ? v[3].filter(Boolean).join(" ") : String(v[3])) : "";
    };
    const role = (r) => all.filter((e) => (e.roles || []).includes(r));
    const org = all.find((e) => vc(e, "kind") === "org") || role("registrant")[0] || all.find((e) => !(e.roles || []).includes("abuse") && vc(e, "fn"));
    const range = j.startAddress ? j.startAddress + " – " + j.endAddress : "";
    const bare = (x) => x.replace(/[^0-9a-z.:]/gi, "");
    const abuse = role("abuse")[0];
    const ev = (act) => { const e = (j.events || []).find((x) => x.eventAction === act); return e ? new Date(e.eventDate).toLocaleDateString() : ""; };
    const cidrs = (j.cidr0_cidrs || []).map((c) => (c.v4prefix || c.v6prefix) + "/" + c.length);
    return [kv([
      ["Network", j.name],
      ["Handle", j.handle && bare(j.handle) !== bare(range) ? j.handle : ""], // RIPE's handle is the range itself
      ["Range", range],
      ["CIDR", cidrs],
      ["Type", j.type],
      ["Country", j.country],
      ["Organization", org ? vc(org, "fn") + (org.handle && org.handle !== vc(org, "fn") ? " (" + org.handle + ")" : "") : ""],
      ["Origin AS", (j.arin_originas0_originautnums || []).map((n) => "AS" + n)],
      ["Abuse contact", abuse ? [vc(abuse, "fn"), vc(abuse, "email"), vc(abuse, "tel")].filter(Boolean).join(" · ") : ""],
      ["Registered", ev("registration")],
      ["Last changed", ev("last changed")],
      ["Remarks", cut(((j.remarks || [])[0] || {}).description?.join(" ") || "", 400)],
    ]), el("p", "From the registry over RDAP (rdap.org).", "muted")];
  }),
  ipinfo: (a, ip) => {
    if (!isPublic(ip)) return el("p", NOT_PUBLIC, "muted");
    return [show(lookup("ipinfo", ip, ipinfo), (j) => {
      if (!j || typeof j !== "object") return el("p", "IPinfo has no data on this address.", "muted");
      const an = (j.anonymous && typeof j.anonymous === "object") ? j.anonymous : {}, as = j.as || {}, geo = j.geo || {};
      const kinds = [["is_res_proxy", "Residential proxy"], ["is_vpn", "VPN"], ["is_tor", "Tor"], ["is_proxy", "Proxy"], ["is_relay", "Relay"]]
        .filter(([f]) => an[f]).map(([, t]) => t);
      if (j.is_anonymous && !kinds.length) kinds.push("Anonymizer"); // Core says only that it is one
      const svc = an.name ? cut(String(an.name), 80) : "";
      const top = el("p");
      kinds.forEach((t, i) => top.append(el("span", t + (i === 0 && svc ? ": " + svc : ""), "chip anon")));
      if (j.is_hosting) top.append(el("span", "Hosting", "chip"));
      const asText = (n, name, dom) => (n ? n + " " + (name || "") + (dom ? " (" + dom + ")" : "") : "");
      const flags = "is_anonymous" in j; // only paid plans answer with them
      const res = "is_res_proxy" in an; // only Max checks residential proxies
      return [top.childNodes.length ? top : null, kv([
        ["Privacy", flags ? kinds.join(", ") || (res ? "Not known as a VPN, proxy, Tor, relay or residential proxy" : "Not known as a VPN, proxy, Tor or relay (residential proxies not checked)") : ""],
        ["Service", svc],
        ["Seen as a proxy", an.last_seen ? an.last_seen + ", on " + (an.percent_days_seen ?? "?") + "% of the last 7 days" : ""],
        ["Hosting", "is_hosting" in j ? (j.is_hosting ? "Yes" : "No") : ""],
        ["Host name", j.hostname],
        ["AS", asText(as.asn, as.name, as.domain) || asText(j.asn, j.as_name, j.as_domain) || j.org],
        ["AS type", as.type],
        ["Country", geo.country ? geo.country + " (" + geo.country_code + ")" : j.country_code ? j.country + " (" + j.country_code + ")" : j.country],
        ["City", [geo.city || j.city, geo.region || j.region].filter(Boolean).join(", ")],
        ["Anycast", j.is_anycast || j.anycast ? "Yes" : ""],
        ["Mobile", j.is_mobile ? "Yes" : ""],
      ]), flags ? (res ? null : el("p", "Residential proxy detection needs an IPinfo Max token" + (j.anonymous ? "." : "; the kind and service name need Plus."), "muted"))
        : el("p", (localStorage.getItem("labrea.key.ipinfo") ? "" : "No IPinfo token under Lookup keys, so this is IPinfo's limited answer. ") +
        "VPN, proxy, Tor, relay, hosting and residential proxy flags need a token from a paid IPinfo plan.", "muted")];
    }), link("https://ipinfo.io/" + encodeURIComponent(ip), "Open in IPinfo")].flat(); // the link even when the lookup fails
  },
  shodan: (a, ip) => show(lookup("shodan", ip, (x) => getJSON("https://internetdb.shodan.io/" + encodeURIComponent(x))), (j) => [
    j ? kv([["Open ports", (j.ports || []).join(", ") || "None seen"], ["Host names", j.hostnames], ["Tags", j.tags], ["Vulnerabilities", (j.vulns || []).slice(0, 40)], ["Software (CPE)", (j.cpes || []).slice(0, 20)]])
      : el("p", "Shodan has no data on this address.", "muted"),
    link("https://www.shodan.io/host/" + encodeURIComponent(ip), "Open in Shodan"),
  ]),
  otx: (a, ip) => {
    const key = localStorage.getItem("labrea.key.otx");
    const kind = ip.includes(":") ? "IPv6" : "IPv4";
    // La Brea's own check (otx.go) first: OTX can have more pulses now than when La Brea first saw it
    const own = otxText(a) ? el("p", "La Brea's 0-Day check" + (a.zero_day ? " marked it 0-Day: " : ": ") + otxText(a) + ". This tab asks OTX now, from this browser.", "muted") : null;
    return [own, show(lookup("otx", ip, (x) => getJSON("https://otx.alienvault.com/api/v1/indicators/" + kind + "/" + encodeURIComponent(x) + "/general", key ? { "X-OTX-API-KEY": key } : {})), (j) => {
      const pulses = ((j && j.pulse_info && j.pulse_info.pulses) || []).slice(0, 10);
      const list = el("ul");
      for (const p of pulses) {
        const li = el("li");
        if (/^[0-9a-f]{24}$/.test(p.id)) li.append(link("https://otx.alienvault.com/pulse/" + p.id, cut(String(p.name), 160)));
        else li.textContent = cut(String(p.name), 160);
        li.append(el("span", " · " + new Date(p.created).toLocaleDateString(), "muted"));
        list.append(li);
      }
      return [kv([
        ["Pulses", j && j.pulse_info ? String(j.pulse_info.count) : "0"],
        ["AS", j && j.asn],
        ["Country", j && j.country_name],
        ["Recent pulses", pulses.length ? list : ""],
      ]), link("https://otx.alienvault.com/indicator/ip/" + encodeURIComponent(ip), "Open in OTX")];
    })].flat();
  },
  isc: (a, ip) => show(lookup("isc", ip, isc), (j) => {
    const d = (j && j.ip) || {};
    const feeds = Object.entries(d.threatfeeds || {}).map(([k, v]) => k + " (last " + (v.lastseen || "?") + ")");
    return [kv([
      ["Reports", d.count ? d.count + " reports, " + (d.attacks || 0) + " targets, " + d.mindate + " to " + d.maxdate : "None"],
      ["Comment", d.comment],
      ["AS", d.as ? "AS" + d.as + " " + (d.asname || "") + (d.ascountry ? " (" + d.ascountry + ")" : "") : ""],
      ["Network", d.network],
      ["Abuse contact", d.asabusecontact],
      ["Lists", feeds],
      ["Web logs", d.weblogs ? d.weblogs.count + " requests, " + d.weblogs.firstseen + " to " + d.weblogs.lastseen : ""],
      ["SSH", d.ssh ? d.ssh.attempts + " login attempts, " + d.ssh.start + " to " + d.ssh.end : ""],
    ]), link("https://isc.sans.edu/ipinfo/" + encodeURIComponent(ip), "Open in SANS ISC")];
  }),
  vt: (a, ip) => {
    const key = localStorage.getItem("labrea.key.vt");
    const gui = link("https://www.virustotal.com/gui/ip-address/" + encodeURIComponent(ip), "Open in VirusTotal");
    if (!key) return [el("p", "Add a VirusTotal API key under Lookup keys (a free account has one).", "muted"), gui];
    return show(lookup("vt", ip, (x) => getJSON("https://www.virustotal.com/api/v3/ip_addresses/" + encodeURIComponent(x), { "x-apikey": key })), (j) => {
      const d = (j && j.data && j.data.attributes) || {};
      const st = d.last_analysis_stats || {};
      const flagged = Object.entries(d.last_analysis_results || {}).filter(([, r]) => r.category === "malicious" || r.category === "suspicious")
        .slice(0, 15).map(([engine, r]) => engine + ": " + r.result);
      return [kv([
        ["Detections", (st.malicious || 0) + " malicious, " + (st.suspicious || 0) + " suspicious, " + (st.harmless || 0) + " harmless, " + (st.undetected || 0) + " undetected"],
        ["Reputation", d.reputation],
        ["Owner", d.as_owner ? d.as_owner + (d.asn ? " (AS" + d.asn + ")" : "") : ""],
        ["Network", d.network],
        ["Country", d.country],
        ["Tags", d.tags],
        ["Flagged by", flagged],
        ["Last analysis", d.last_analysis_date ? new Date(d.last_analysis_date * 1000).toLocaleString() : ""],
      ]), gui];
    });
  },
  greynoise: linkOnly("GreyNoise", "https://viz.greynoise.io/ip/"), // its API answers only its own pages' origins
  abuseipdb: linkOnly("AbuseIPDB", "https://www.abuseipdb.com/check/"), // its API sends no CORS header at all
};
// show renders a lookup: its result through fn once it is in.
function show(c, fn) {
  if (c.state === "loading") return el("p", "Looking up…", "muted");
  if (c.state === "error") return el("p", c.error instanceof LookupError ? c.error.message : "The lookup failed.", "status critical");
  return fn(c.data);
}
// fill redraws box from fn only when sig changed, so the 5 s poll keeps a selection, a scroll and the
// focus in it: the scroll of its drawing, and the focus on the element with the same data-k.
const sigs = {};
function fill(box, sig, fn) {
  sig = JSON.stringify(sig);
  if (sigs[box.id] === sig) return;
  sigs[box.id] = sig;
  const old = box.querySelector(".scroll");
  const sx = old ? old.scrollLeft : 0;
  const f = box.contains(document.activeElement) ? document.activeElement.dataset.k : undefined;
  box.replaceChildren(...[fn()].flat().filter(Boolean));
  const nb = box.querySelector(".scroll");
  if (nb && sx) nb.scrollLeft = sx;
  if (f !== undefined) for (const b of box.querySelectorAll("[data-k]")) if (b.dataset.k === f) b.focus({ preventScroll: true });
}
function credRows() {
  const cs = state.creds;
  if (!cs) return row(null, [Object.assign(td("Loading…", "muted"), { colSpan: 6 })]);
  if (!cs.length) return row(null, [Object.assign(td("None tried yet", "muted"), { colSpan: 6 })]);
  return sorted("creds", cs).map((c) => {
    const pw = td("", "mono pw"); // in clear on purpose: a tried password is an IOC
    if (c.password) pw.textContent = c.password;
    else if (c.nt_hash) pw.append(el("span", "NT hash ", "muted"), c.nt_hash);
    else pw.append(el("span", "empty", "muted"));
    const res = td("");
    res.append(c.ok ? el("span", "Accepted", "chip ok") : el("span", "Refused", "muted"));
    const last = td(when(c.last), "time");
    if (c.first) last.title = "First tried " + new Date(c.first).toLocaleString();
    return row(null, [td(c.realm, "mono"), td(c.user, "mono"), pw, res, td(c.n, "num"), last]);
  });
}
function renderDetail(advs, now) {
  const a = advs.find((x) => x.id === state.sel);
  $("d-title").replaceChildren("Adversary " + state.sel, ...(a && a.zero_day ? [" ", zeroChip()] : []));
  $("d-gone").hidden = !!a;
  $("d-body").hidden = !a;
  $("d-pick").hidden = !a;
  if (!a) { $("d-wl").replaceChildren(); delete sigs["d-wl"]; return; }
  const sel = $("d-ip");
  if (!a.ips.includes(state.ip)) state.ip = a.ips[0];
  if (sel.dataset.for !== a.id + a.ips.join()) {
    sel.replaceChildren(...a.ips.map((ip) => el("option", ip)));
    sel.dataset.for = a.id + a.ips.join();
  }
  sel.value = state.ip;
  fill($("d-wl"), [a.id, a.ips, a.whitelisted, state.s.whitelist], () => wlButton(a));
  const l = a.last || {};
  $("d-head").textContent = [stageText(a.stage), whereText(l) ? "last at " + whereText(l) : "not seen past first contact",
    "seen " + ago(a.last_seen, now), a.n_ips > 1 ? a.n_ips + " addresses" : ""].filter(Boolean).join(" · ");
  const st = (kinds) => kinds.map((k) => (cache.get(k + " " + state.ip) || {}).state);
  // held_ms grows on every poll while a hold is open, so its figure is updated in place rather than by a redraw
  fill($("d-facts"), [{ ...a, held_ms: null }, state.ip, st(["rdns", "isc"]), MAP.v, asText(state.ip)], () => facts(a, state.ip));
  const ho = $("d-facts").querySelector(".held-open");
  if (ho && a.held_ms != null && ho.textContent !== heldText(a)) ho.textContent = heldText(a);
  const recent = state.recent || l.recent; // the list's carry no replies
  fill($("d-acts"), [recent, MAP.v], () => actions(recent) || el("p", "None yet", "muted"));
  fill($("creds"), [state.creds, sortState.creds], credRows);
  fill($("d-path"), [a.id, a.at, l.world, a.depth, rootName(), MAP.v, state.path, pathWorld(a), state.s.worlds], () => pathTab(a)); // map.js
  const tabs = [...$("tabs").children];
  tabs.forEach((b, i) => {
    const on = b.dataset.tab === state.tab;
    b.setAttribute("aria-selected", String(on));
    b.tabIndex = on || (!state.tab && i === 0) ? 0 : -1;
  });
  fill($("panel"), [state.tab, state.ip, a.id, a.zero_day, a.otx, st(["rdap", "ipinfo", "shodan", "otx", "vt", "isc"]), ["vt", "ipinfo"].map((k) => !!localStorage.getItem("labrea.key." + k))],
    () => !isIP(state.ip) ? el("p", "No address", "muted") : state.tab ? TABS[state.tab](a, state.ip) : el("p", "Pick a service to look up " + state.ip + ".", "muted"));
}

// ---- sortable tables (sort.js) ----
// sortState is each table's sort, {col, dir} or null; it lives across the 5 s poll and in localStorage.
const sortState = {};
function initSort() {
  for (const t of document.querySelectorAll("table[data-sort]")) {
    const name = t.dataset.sort;
    sortState[name] = loadSort(localStorage, name, Object.keys(SORTS[name] || {}));
    for (const th of t.querySelectorAll("th[data-col]")) {
      th.querySelector("button").onclick = () => {
        sortState[name] = nextSort(sortState[name], th.dataset.col);
        saveSort(localStorage, name, sortState[name]);
        showSort(t);
        if (state.s) render(state.s);
        if (name === "seep") renderSeep(); // drawn with the Settings view, not by render
      };
    }
    showSort(t);
  }
}
// showSort marks the sorted column: aria-sort for assistive technology, an arrow for the eye.
function showSort(t) {
  const s = sortState[t.dataset.sort];
  for (const th of t.querySelectorAll("th[data-col]")) {
    const on = !!s && s.col === th.dataset.col;
    if (on) th.setAttribute("aria-sort", s.dir === "asc" ? "ascending" : "descending");
    else th.removeAttribute("aria-sort");
    th.querySelector(".arrow").textContent = on ? (s.dir === "asc" ? "▲" : "▼") : "";
  }
}
// sorted orders a table's rows by the column picked in its header; with none picked, by dflt, or as
// they come.
function sorted(table, rows, dflt, ctx) {
  const s = sortState[table];
  const c = s && SORTS[table] && SORTS[table][s.col];
  if (!c) return dflt ? dflt(rows) : rows;
  return sortRows(rows, (r) => c[1](r, ctx || {}), c[0], s.dir);
}
// sinkLevel is an outbound sink's health: 0 OK, 1 backlog, 2 dropping; null when it is not configured.
function sinkLevel(k) {
  if (!k) return null;
  return k.dropped ? 2 : k.pending > 1000 || k.spooled || k.error ? 1 : 0; // error: the feed push's last try failed
}

// ---- the page ----
function render(s) {
  state.s = s;
  const now = new Date(s.now);
  $("persona").textContent = s.company ? s.persona + " as " + s.company : s.persona;
  const advs = s.adversaries || [];
  const real = advs.filter((a) => !a.operator); // the operator's own traffic is not an adversary
  const hideOp = $("f-op").checked;
  const active = advs.filter((a) => now - new Date(a.last_seen) < ACTIVE_MS);
  $("t-active").textContent = compact(active.filter((a) => !a.operator).length);
  $("t-adv").textContent = compact(real.length);
  $("t-clusters").textContent = compact(new Set(real.map((a) => a.cluster_id || a.id)).size);
  $("t-inflight").textContent = compact(s.inflight);
  $("t-events").textContent = compact(Object.values(s.counts || {}).reduce((a, b) => a + b, 0));
  // the event counts run from counts_since, which a restart with -seed-file keeps (tracker.jsonl)
  const since = s.counts_since ? "since " + when(s.counts_since) : "";
  $("t-events-since").textContent = since;
  $("t-events-since").title = s.counts_since ? new Date(s.counts_since).toLocaleString() : "";
  $("counts-since").textContent = since ? "All counts in this table are " + since + "." : "";
  $("counts-since").hidden = !since;
  $("t-model").textContent = s.model ? compact(advs.reduce((a, x) => a + x.model_calls, 0)) : "Off";
  const zd = real.filter((a) => a.zero_day).length; // the 0-Day check: Off with no OTX API key and none found
  $("t-zd").textContent = zd || (s.otx && s.otx.on) ? compact(zd) : "Off";
  $("t-zd").parentNode.classList.toggle("hot", zd > 0);
  // the tracker keeps an adversary until it is idle for adversary_window_s: the table, and the tiles
  // marked with the window, count only those
  const win = s.adversary_window_s ? "last " + span(s.adversary_window_s * 1000).replace(/ 0 (min|h)$/, "") : "";
  $("adv-window").textContent = win ? "This table keeps the adversaries seen in the " + win + ". The tiles marked " + win +
    ", the stage bars, the map and Networks count only these." : "";
  $("t-uptime").textContent = span(now - new Date(s.started));
  $("t-floor").textContent = s.floor_ms ? s.floor_ms + " ms" : "Off"; // no reply on a tarpit listener comes sooner
  const act = active.filter((a) => !a.operator);
  const top = act.length ? Math.max(...act.map((a) => a.stage)) : 0;
  $("headline").textContent = !act.length ? "No adversaries active now" : act.length + (act.length === 1 ? " adversary" : " adversaries") +
    " active now; the furthest got to stage " + top + ", " + (STAGES[top] || "").toLowerCase();

  let shown = (hideOp ? real : advs).filter((a) => a.operator || !($("f-wl").checked && a.whitelisted)); // the operator's nets are whitelisted
  for (const a of shown) for (const ip of a.ips.slice(0, 4)) if (isIP(ip)) lookup("rdns", ip, rdns);
  shown = shown.filter((a) => !($("f-scan").checked && (scannerOf(a) || {}).confirmed));
  if ($("f-zd").checked) shown = shown.filter((a) => a.zero_day);
  const group = $("f-group").checked;
  const byCluster = !group && $("f-cluster").checked;
  const cid = (a) => a.cluster_id || a.id;
  if (sortState.adv) { // the picked column orders the rows inside each group, and the groups by their first row
    shown = sorted("adv", shown, null, { active: new Set(active) });
    if (group) shown = groupRows(shown, (a) => a.ips[0]);
    else if (byCluster) shown = groupRows(shown, cid);
  } else if (group) shown = shown.slice().sort((x, y) => x.ips[0].localeCompare(y.ips[0], undefined, { numeric: true }) || new Date(y.last_seen) - new Date(x.last_seen));
  else if (byCluster) shown = shown.slice().sort((x, y) => cid(x).localeCompare(cid(y)) || new Date(y.last_seen) - new Date(x.last_seen));
  $("t-slowed").textContent = dur(shown.reduce((n, a) => n + (Number(a.slowed_ms) || 0), 0));
  for (const w of document.querySelectorAll(".tile .win")) w.textContent = w.previousElementSibling.textContent === "Off" ? "" : win; // after t-slowed
  const per = STAGES.map((_, i) => shown.filter((a) => a.stage === i).length);
  const most = Math.max(1, ...per);
  $("stages").replaceChildren(...STAGES.map((name, i) => {
    const li = el("li", undefined, i >= 4 ? "hot" : "");
    const bar = el("span", undefined, "bar");
    bar.setAttribute("aria-hidden", "true");
    const f = el("span");
    f.style.setProperty("--v", String(Math.round((100 * per[i]) / most))); // CSSOM, which the CSP allows; a style attribute it would not
    bar.append(f);
    li.append(el("span", i + " · " + name), bar, el("span", String(per[i]), "num"));
    return li;
  }));
  const adv = $("adv");
  adv.replaceChildren();
  let last = null;
  for (const a of shown) {
    if (group && a.ips[0] !== last) {
      last = a.ips[0];
      const n = shown.filter((x) => x.ips[0] === last).length;
      row(adv, [Object.assign(td(last + " · " + n + (n === 1 ? " adversary" : " adversaries"), "group mono"), { colSpan: 12 })]);
    } else if (byCluster && cid(a) !== last) {
      last = cid(a);
      const n = shown.filter((x) => cid(x) === last).length;
      const rules = (a.cluster_rules || []).join(", ");
      row(adv, [Object.assign(td("Cluster " + last.slice(0, 8) + " · " + n + (n === 1 ? " adversary" : " adversaries") + (rules ? " · " + rules : ""), "group mono"), { colSpan: 12 })]);
    }
    const on = active.includes(a);
    const id = el("a", a.id, "mono");
    id.href = "#adv/" + encodeURIComponent(a.id);
    id.setAttribute("aria-label", "Show adversary " + a.id);
    const idc = td("");
    idc.append(id);
    if (a.zero_day) idc.append(" ", zeroChip());
    if (!byCluster && a.cluster_size > 1) idc.append(el("span", "Cluster " + cid(a).slice(0, 8), "chip cl"));
    const addr = td("", "mono");
    addr.append(el("div", a.ips[0] + (a.n_ips > 1 ? " +" + (a.n_ips - 1) : "")));
    const r = cache.get("rdns " + a.ips[0]);
    if (r && r.state === "ok" && r.data.length) addr.append(el("div", cut(r.data[0].name, 48), "muted small"));
    if (asText(a.ips[0])) addr.append(el("div", cut(asText(a.ips[0]), 48), "muted small"));
    const sc = scannerOf(a);
    if (sc) addr.append(scannerChip(sc));
    if (a.operator) addr.append(el("span", "Operator", "chip op"));
    else if (a.whitelisted) addr.append(el("span", "Whitelisted", "chip wl"));
    const st = td("");
    st.append(status(on ? "active" : "muted", on ? "●" : "○", on ? "Active" : "Idle"));
    const stage = td(stageText(a.stage));
    stage.title = "The furthest it got; it never goes down";
    const l = a.last || {};
    const cmd = td(l.cmd ? cut(l.cmd, 80) : "", "mono details");
    if (l.cmd) cmd.title = l.cmd_via + (l.cmd_on ? " on " + l.cmd_on : "");
    const wl = td("");
    wl.append(wlButton(a));
    const slow = td(a.slowed_ms != null ? dur(a.slowed_ms) : "", "num time");
    if (a.held_ms != null) slow.title = "Held open " + dur(a.held_ms) + " over " + (a.holds || 0) + " holds";
    const where = td(whereText(l), "mono");
    const seen = td(ago(a.last_seen, now), "time");
    for (const [c, k] of [[stage, "Stage"], [where, "Where"], [cmd, "Last command"], [seen, "Last seen"], [slow, "Slowed"]]) c.dataset.label = k; // the narrow layout's cards
    const tr = row(adv, [idc, addr, st, stage, where, cmd, seen, slow, td(a.steps, "num wide"), td(a.issued, "num wide"), td(a.model_calls, "num wide"), wl]);
    if (a.id === state.sel) tr.className = "sel";
  }
  if (!shown.length) row(adv, [Object.assign(td(advs.length ? "None match the filters" : "No adversaries yet", "muted"), { colSpan: 12 })]);
  renderMap(shown, hideOp ? real : advs);
  if (state.view === "adv") renderDetail(advs, now);
  renderASN(shown, now);

  const wl = $("wl");
  wl.replaceChildren();
  for (const p of sorted("wl", s.whitelist || [])) {
    const b = el("button", "Remove");
    b.type = "button";
    b.setAttribute("aria-label", "Take " + p + " off the whitelist");
    b.onclick = () => setWhitelisted(p, false).catch((e) => { $("wl-err").textContent = " " + e.message; });
    const c = td("", "num");
    c.append(b);
    row(wl, [td(p, "mono"), c]);
  }
  if (!(s.whitelist || []).length) row(wl, [td("No addresses whitelisted", "muted")]);

  const ls = $("listeners");
  ls.replaceChildren();
  for (const l of sorted("listeners", s.listeners || [])) row(ls, [td(l.name), td(l.addr, "mono")]);
  const PLUGIN_STATE = { serving: ["good", "✓", "Serving"], refused: ["critical", "✕", "Refused"], off: ["", "–", "Off"] };
  const pt = $("plugins");
  pt.replaceChildren();
  // an older server sends only the serving names
  const shipped = s.shipped || (s.plugins || []).map((name) => ({ name, state: "serving", about: "" }));
  for (const p of sorted("plugins", shipped)) {
    const st = td("");
    st.append(status(...(PLUGIN_STATE[p.state] || ["", "", p.state])));
    if (p.why) st.title = p.why;
    const about = td(p.about);
    if (p.why) about.append(el("div", p.why, "note"));
    row(pt, [td(p.name, "mono nowrap"), st, about]);
  }
  if (!shipped.length) row(pt, [Object.assign(td("None", "muted"), { colSpan: 3 })]);
  const ts = s.tracker_store;
  const store = $("store");
  if (!ts) store.replaceChildren(el("span", "Not kept (no -seed-file)", "muted"));
  else {
    store.replaceChildren(ts.saved ? "Saved " + ago(ts.saved, now) + " · " + (ts.adversaries || 0) + " adversaries" + (ts.truncated ? " · cut at the size cap" : "") + (ts.pins_dropped ? " · " + ts.pins_dropped + " pins left out" : "") : "Not saved yet");
    if (ts.error) store.append(" ", status("critical", "✕", ts.error));
  }

  const sk = $("sinks");
  sk.replaceChildren();
  const sinks = [["Export", s.export], ["Webhook", s.webhook]];
  if (s.feed_push) sinks.push(["Feed push", s.feed_push]);
  if (s.model) sinks.push(["Model", { host: s.model.host + " (" + s.model.name + ", " + s.model.api + " API)" }]);
  const worst = Math.max(0, ...sinks.map(([, k]) => sinkLevel(k) || 0));
  for (const [name, k] of sorted("sinks", sinks)) {
    if (!k) { row(sk, [td(name), Object.assign(td("Not configured", "muted"), { colSpan: 5 })]); continue; }
    const c = td("");
    const lv = sinkLevel(k);
    c.append(lv === 2 ? status("critical", "✕", "Dropping") : k.error ? status("warning", "!", "Failing") : lv === 1 ? status("warning", "!", "Backlog") : status("good", "✓", "OK"));
    if (k.error) c.append(el("div", cut(String(k.error), 160), "muted small"));
    if (k.last_ok && !String(k.last_ok).startsWith("0001")) c.append(el("div", "Last push " + ago(k.last_ok, now), "muted small")); // Go's zero time: never
    row(sk, [td(name), td(k.host, "mono"), c, td(k.pending ?? "–", "num"), td(k.dropped ?? "–", "num"), td(k.spooled ?? "–", "num")]);
  }

  const cs = $("counts");
  cs.replaceChildren();
  const byCount = (r) => r.sort((a, b) => b[1] - a[1]); // the most frequent first by default
  for (const [k, v] of sorted("counts", Object.entries(s.counts || {}), byCount)) row(cs, [td(k, "mono"), td(v.toLocaleString(), "num")]);
  const opn = Object.values(s.operator_counts || {}).reduce((a, b) => a + b, 0);
  if (opn) row(cs, [Object.assign(td("Operator events (not counted above): " + opn.toLocaleString(), "muted"), { colSpan: 2 })]);

  const ev = $("events");
  ev.replaceChildren();
  for (const e of sorted("events", (s.events || []).filter((x) => !(hideOp && x.operator)), (r) => r.reverse())) { // newest first by default
    row(ev, [td(new Date(e.ts).toLocaleTimeString(), "time"), td(e.event, "mono"), td(e.adversary ?? "", "mono"), td(details(e), "details mono")]);
  }

  showOTX(s.otx); // the 0-Day check card (Settings) follows each poll

  if (worst === 2) setHealth("critical", "✕", "Serving, telemetry is being dropped");
  else if (worst === 1) setHealth("warning", "!", "Serving, an outbound sink needs attention (System)");
  else setHealth("good", "✓", "Serving · updated " + now.toLocaleTimeString());
}

// renderASN counts the adversaries shown (the overview's filters apply) by the network of each address.
function renderASN(shown, now) {
  const asn = state.s.asn; // address -> {as, name, country}; absent without -asn-db
  $("asn-none").hidden = !!asn;
  const by = new Map();
  for (const a of shown) {
    for (const ip of a.ips) {
      const x = asn && asn[ip];
      const k = x ? x.as : 0;
      if (!by.has(k)) by.set(k, { as: k, name: x ? x.name : "", country: x ? x.country : "", ips: new Set(), advs: new Set(), stage: 0, seen: a.last_seen });
      const r = by.get(k);
      r.ips.add(ip);
      r.advs.add(a.id);
      r.stage = Math.max(r.stage, a.stage);
      if (new Date(a.last_seen) > new Date(r.seen)) r.seen = a.last_seen;
    }
  }
  const t = $("asn");
  t.replaceChildren();
  for (const r of sorted("asn", [...by.values()], (rs) => rs.sort((x, y) => y.advs.size - x.advs.size || x.as - y.as))) { // the most adversaries first by default
    row(t, [td(r.as ? "AS" + r.as : "None", "mono"), td(r.name || (asn ? "Not in the AS table" : "")), td(r.country), td(r.advs.size, "num"),
      td(r.ips.size, "num"), td(stageText(r.stage)), td(ago(r.seen, now), "time")]);
  }
  if (!by.size) row(t, [Object.assign(td("No adversaries match the filters", "muted"), { colSpan: 7 })]);
}

// route shows the view the address's hash names. Opening another adversary drops what the page held of
// the last one and asks for its path and credentials now, not at the next poll.
function route() {
  const h = decodeURIComponent(location.hash.slice(1));
  const id = h.startsWith("adv/") ? h.slice(4) : "";
  if (id && id !== state.sel) {
    Object.assign(state, { sel: id, ip: null, tab: null, path: null, creds: null, recent: null, pathWorld: null });
    const na = $("nav-adv");
    na.textContent = id.slice(0, 8);
    na.href = "#adv/" + encodeURIComponent(id);
    na.setAttribute("aria-label", "Adversary " + id);
    na.hidden = false;
    if (state.s) refresh().catch(() => {});
  }
  state.view = id ? "adv" : ["map", "networks", "system", "settings"].includes(h) ? h : "overview";
  if (state.view === "settings" && state.s) loadSettings().catch(() => {});
  for (const v of document.querySelectorAll("[data-view]")) v.hidden = v.dataset.view !== state.view;
  for (const a of $("nav").querySelectorAll("a")) {
    if (a.getAttribute("href") === "#" + (id ? "adv/" + encodeURIComponent(id) : state.view)) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  }
  const slot = $(state.view === "map" ? "slot-map" : "slot-overview"); // one map, shown on the overview and on its own view
  if ($("map-sec").parentNode !== slot) slot.append($("map-sec"));
  $("map-sec").hidden = state.view !== "map" && state.view !== "overview";
  window.scrollTo(0, 0);
  if (state.s) render(state.s);
}

async function refresh() {
  const adv = state.sel; // with an adversary open, ask for its path too
  const r = await fetch("/api/status" + (adv ? "?adv=" + encodeURIComponent(adv) : ""), { credentials: "same-origin" });
  if (r.status === 401) {
    $("status").hidden = true;
    $("nav").hidden = true;
    $("logout").hidden = true;
    $("login").hidden = false;
    $("bad").hidden = !location.search.includes("bad=1");
    $("health").replaceChildren();
    return;
  }
  if (!r.ok) throw new Error(r.status);
  const s = await r.json();
  // an answer for an adversary changed meanwhile keeps the path already shown
  if (adv && adv === state.sel) {
    state.path = s.path && s.path.id === adv ? s.path : { id: adv, hops: [], dropped: 0 };
    state.creds = Array.isArray(s.creds) ? s.creds : [];
    state.recent = Array.isArray(s.recent) ? s.recent : null;
  }
  render(s);
  $("login").hidden = true;
  $("status").hidden = false;
  $("nav").hidden = false;
  $("logout").hidden = false;
  checkWorld(s);
  if (state.view === "settings" && !set.v) loadSettings().catch(() => {});
  if (!state.modelLoaded) { // the form is filled once, so a poll never overwrites what is being typed
    state.modelLoaded = true;
    loadModel().catch(() => { state.modelLoaded = false; });
  }
}

// ---- model fallback settings (/api/model) ----
// The key goes to La Brea once, when saved or tested, and never comes back: the form only says
// whether one is set.
const AUTHS = ["bearer", "x-api-key", "api-key"];
function modelMsg(level, icon, label) {
  if (level) $("m-msg").replaceChildren(status(level, icon, label)); else $("m-msg").replaceChildren();
}
function syncAuth() {
  const a = $("m-auth").value;
  $("m-header").hidden = $("m-header").labels[0].hidden = a !== "other";
  $("m-header").required = a === "other";
  $("m-key").disabled = a === "none";
}
function showModel(v) {
  state.model = v;
  const now = $("m-now");
  if (v.on) now.replaceChildren(status("good", "✓", "In use: " + v.started + (v.source === "admin" ? " · set on this page" + (v.saved ? " " + when(v.saved) : "") : " · from the start flags")));
  else now.replaceChildren(status("muted", "○", v.source === "admin" ? "Off: turned off on this page" : "Off: no model flags"));
  if (v.source === "admin" && !v.file) now.append(" ", status("warning", "!", "Kept in memory only (no -seed-file): a restart goes back to the start flags"));
  $("m-flags").hidden = v.source !== "admin";
  $("m-flags").textContent = v.flags ? "Forget these settings (use the start flags)" : "Forget these settings (fallback turns off)";
  $("m-off").disabled = !v.on;
  $("m-url").value = v.url || "";
  $("m-model").value = v.model || "";
  $("m-api").value = v.api || "chat";
  const h = (v.key_header || "").toLowerCase();
  $("m-auth").value = v.on && !v.key_set ? "none" : AUTHS.includes(h) ? h : h ? "other" : v.api === "messages" ? "x-api-key" : "bearer";
  $("m-header").value = $("m-auth").value === "other" ? v.key_header : "";
  $("m-key").value = "";
  $("m-key").placeholder = v.key_set ? "Set: leave empty to keep it" : "";
  $("m-body").value = v.body || "";
  syncAuth();
}
function modelForm(action) {
  const a = $("m-auth").value;
  return {
    action, url: $("m-url").value.trim(), model: $("m-model").value.trim(), api: $("m-api").value,
    key_header: a === "other" ? $("m-header").value.trim() : a === "none" ? "" : a,
    key: a === "none" ? "" : $("m-key").value.trim(), no_key: a === "none", body: $("m-body").value.trim(),
  };
}
async function modelPost(body) {
  const r = await fetch("/api/model", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const t = await r.text();
  if (!r.ok) throw new Error(t.trim() || "HTTP " + r.status);
  return JSON.parse(t);
}
async function loadModel() {
  const r = await fetch("/api/model", { credentials: "same-origin" });
  if (!r.ok) throw new Error("HTTP " + r.status);
  showModel(await r.json());
}
async function modelAction(body, busy, done) {
  const buttons = [...$("model-sec").querySelectorAll("button")];
  buttons.forEach((b) => { b.disabled = true; });
  modelMsg("muted", "…", busy);
  try {
    const v = await modelPost(body);
    if (body.action === "test") {
      if (v.ok) modelMsg("good", "✓", "The model replied (" + v.tokens + " tokens): " + cut(v.reply || "", 200));
      else {
        // the hint (why La Brea could not reach the model) first, then the error as it came
        modelMsg("critical", "✕", "Test failed: " + (v.hint || v.err || "no reply"));
        if (v.hint) $("m-msg").append(el("span", "Error: " + v.err, "small muted detail"));
      }
    } else {
      showModel(v);
      modelMsg("good", "✓", done);
      refresh().catch(() => {});
    }
  } catch (err) {
    modelMsg("critical", "✕", err.message);
  } finally {
    buttons.forEach((b) => { b.disabled = false; });
    if (state.model) $("m-off").disabled = !state.model.on;
  }
}
$("m-auth").onchange = syncAuth;
$("m-form").onsubmit = (e) => { e.preventDefault(); modelAction(modelForm("save"), "Saving", "Saved: in use now"); };
$("m-test").onclick = () => { if ($("m-form").reportValidity()) modelAction(modelForm("test"), "Testing: one call to the model", ""); };
$("m-off").onclick = () => modelAction({ action: "off" }, "Turning off", "Turned off");
$("m-flags").onclick = () => modelAction({ action: "flags" }, "Forgetting these settings", state.model && state.model.flags ? "Forgotten: the start flags apply" : "Forgotten: the fallback is off");

// ---- the 0-Day check's settings (/api/otx, otx.go) ----
// The key goes to La Brea once, when saved, and never comes back: the card only says whether one is
// set and where it comes from. /api/status sends the same view as "otx", so the card follows each poll;
// the key field is emptied only after a save. busy: a POST is in flight, so a poll does not enable the
// buttons.
const otxCard = { v: null, busy: false };
function otxMsg(level, icon, label) {
  if (level) $("otx-msg").replaceChildren(status(level, icon, label)); else $("otx-msg").replaceChildren();
}
function showOTX(v) {
  $("otx-sec").hidden = !v;
  if (!v || otxCard.busy) return;
  otxCard.v = v;
  fill($("otx-now"), [v], () => {
    const src = v.source === "admin" ? "key set on this page" + (v.saved ? " " + when(v.saved) : "") : "key from $LABREA_OTX_KEY";
    const out = [v.on ? status("good", "✓", "On: " + src + " · lookups go to " + v.host)
      : status("muted", "○", v.off ? "Off: turned off on this page" : "Off: no OTX API key")];
    if (v.saved && !v.file) out.push(" ", status("warning", "!", "Kept in memory only (no -seed-file): a restart goes back to " + (v.env ? "$LABREA_OTX_KEY" : "no key")));
    if (v.paused_until) out.push(" ", status("warning", "!", "OTX asked La Brea to wait: lookups start again at " + when(v.paused_until)));
    return out;
  });
  fill($("otx-stats"), [v], () => kv([
    ["0-Day adversaries", String(v.zero_day || 0)],
    ["Lookups done", (v.done || 0) + " since the start" + (v.last_ok ? ", the last " + when(v.last_ok) : "")],
    ["Pending", (v.pending || 0) + (v.queue_full ? " · the full queue left " + v.queue_full + " for a later scan since the start" : "")],
    ["Errors", (v.errors || 0) + " since the start" + (v.failed ? " · " + v.failed + (v.failed === 1 ? " adversary" : " adversaries") + " failed for 24 hours" : "")],
    ["Last error", v.last_error ? cut(String(v.last_error), 300) : ""],
  ]));
  $("otx-off").disabled = !v.on;
  $("otx-clear").hidden = !v.saved;
  $("otx-clear").textContent = v.env ? "Forget the saved setting (use $LABREA_OTX_KEY)" : "Forget the saved key (the check turns off)";
  $("otx-key").placeholder = v.key_set ? "Set: leave empty to keep it" : v.env ? "Empty: use $LABREA_OTX_KEY" : "";
}
async function otxAction(body, busy, done) {
  const buttons = [...$("otx-sec").querySelectorAll("button")];
  buttons.forEach((b) => { b.disabled = true; });
  otxCard.busy = true;
  otxMsg("muted", "…", busy);
  try {
    const v = await (await postJSON("/api/otx", body)).json();
    $("otx-key").value = "";
    otxCard.busy = false;
    showOTX(v);
    otxMsg("good", "✓", done);
    refresh().catch(() => {});
  } catch (err) {
    otxMsg("critical", "✕", err.message);
  } finally {
    otxCard.busy = false;
    buttons.forEach((b) => { b.disabled = false; });
    if (otxCard.v) $("otx-off").disabled = !otxCard.v.on;
  }
}
$("otx-form").onsubmit = (e) => { e.preventDefault(); otxAction({ action: "save", key: $("otx-key").value.trim() }, "Saving", "Saved: new adversaries are looked up in OTX"); };
$("otx-off").onclick = () => otxAction({ action: "off" }, "Turning off", "Turned off: new adversaries are not looked up");
$("otx-clear").onclick = () => otxAction({ action: "clear" }, "Forgetting the saved setting", otxCard.v && otxCard.v.env ? "Forgotten: $LABREA_OTX_KEY applies" : "Forgotten: the check is off");
async function poll() {
  try {
    await refresh();
  } catch {
    setHealth("critical", "✕", "Status unavailable, retrying");
  }
  setTimeout(poll, 5000);
}

// The Settings view (settings.go): flags saved for the next start, the restart that applies them, and
// lure kits. It is drawn when opened and after each change, not on every poll, so edits stay put.
const set = { v: null };
async function postJSON(url, body) {
  const r = await fetch(url, { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  if (!r.ok) throw new Error((await r.text()).trim() || "HTTP " + r.status);
  return r;
}
async function loadSettings() {
  const r = await fetch("/api/settings", { credentials: "same-origin" });
  if (!r.ok) throw new Error("HTTP " + r.status);
  set.v = await r.json();
  renderSettings();
  loadSeep().catch((err) => { $("seep-err").hidden = false; $("seep-err").textContent = "404 seep: " + err.message; });
}
// The 404 seep card: the package (labrea-seep) to download, and each seep site with its app's last
// health check and the package version that check came with. With seep on, it is also the sites
// editor (/api/seep/sites): add, change and remove a site, make a new generation of one (a new key
// beside the old), and download a site's kit. Every value from the server goes in as text.
// v is /api/seep; f is /api/seep/sites (null: no editor); edit is the site the form changes (null: add).
const seepCard = { v: null, f: null, edit: null };
async function loadSeep() {
  const r = await fetch("/api/seep", { credentials: "same-origin" });
  if (!r.ok) throw new Error("HTTP " + r.status);
  const v = await r.json();
  let f = null;
  if (v.on) {
    const e = await fetch("/api/seep/sites", { credentials: "same-origin" });
    if (e.ok) f = await e.json();
  }
  seepCard.v = v;
  seepCard.f = f;
  renderSeep();
}
function seepMsg(t, level) {
  $("seep-msg").textContent = t;
  $("seep-msg").className = "status wrap " + (level || "");
}
// seepRows are the rows of the sites table: the sites file's lines with each one's last health check,
// or, with no editor, the sites in use as /api/seep lists them.
function seepRows(v, f) {
  if (!f) return v.sites;
  const health = new Map(v.sites.map((x) => [x.site, x]));
  return f.sites.map((l) => {
    const h = health.get(l.site) || {};
    return { site: l.site, profile: l.profile, state: l.mode, addrs: l.addrs, health: h.health, package: h.package, bait: h.bait, line: l };
  });
}
// seepActions is a row's last cell: its kit to download and, when La Brea can write the sites file,
// Edit, New generation and Remove.
function seepActions(l, edit) {
  const c = el("td");
  if (!l) return c;
  const d = el("div", undefined, "rowbtn");
  if (l.kit) {
    const a = el("a", "Download kit", "btn");
    a.href = "/api/seep/kit?" + new URLSearchParams({ site: l.site });
    a.download = "seep-" + l.site + ".json";
    a.setAttribute("aria-label", "Download the kit of " + l.site);
    d.append(a);
  } else {
    d.append(el("span", "no kit", "muted"));
  }
  const button = (text, label, fn) => {
    const b = el("button", text);
    b.type = "button";
    b.setAttribute("aria-label", label + " " + l.site);
    b.onclick = fn;
    d.append(b);
  };
  if (edit) {
    button("Edit", "Edit", () => seepEditStart(l));
    button("New generation", "Make a new generation of", () => {
      if (confirm("Make a new generation of " + l.name + ", with a new key, beside " + l.site + "?")) seepPost({ action: "generation", site: l.site });
    });
    button("Remove", "Remove", () => {
      if (confirm("Remove " + l.site + "? Its app can no longer reach La Brea with this kit.")) seepPost({ action: "remove", site: l.site });
    });
  }
  c.append(d);
  return c;
}
function renderSeep() {
  const v = seepCard.v;
  if (!v) return;
  const f = seepCard.f;
  const err = v.error ? "The package cannot be served: " + v.error : f && f.error ? "The sites file fails the checks: " + f.error : "";
  $("seep-err").hidden = !err;
  $("seep-err").textContent = err;
  $("seep-file").textContent = v.file || "the package";
  $("seep-dl").download = v.file || "";
  $("seep-cmd").textContent = v.file ? "npm install ./" + v.file : "";
  // seep off (no -seep-listen), or on with a sites file that lists no site: each has its own steps
  const rows = seepRows(v, f);
  $("seep-off").hidden = v.on;
  $("seep-empty").hidden = !v.on || rows.length > 0;
  const edit = !!f && f.writable;
  $("seep-ro").hidden = !f || f.writable;
  if (f && !f.writable) {
    $("seep-ro").replaceChildren(...status("", "!", " La Brea cannot write " + f.file + " (" + f.why + "), so you cannot change the sites here. " +
      "Run install.sh again: it moves the file to /var/lib/labrea/seep-sites, which La Brea can write. " +
      "Or move the file there yourself, set -seep-sites to that path in /etc/labrea/labrea.conf, and restart La Brea.").childNodes);
  }
  $("seep-table").hidden = !v.on || !rows.length;
  $("seep-rows").replaceChildren(...sorted("seep", rows).map((x) => row(null, [
    td(x.site, "mono"),
    td(x.profile === "bait" && x.bait === 0 ? "bait (no bait files: -enable-plugins seep-bait)" : x.profile),
    td(x.state),
    td((x.addrs || []).join(", "), "mono"),
    td(x.health ? when(x.health) : "never", "time"),
    td(x.package || "", "mono"),
    seepActions(x.line, edit),
  ])));
  // the security group rules each site needs, one per address; two generations often share them
  const seen = new Set(), allow = [];
  for (const l of f ? f.sites : []) {
    const cmds = (l.allow || []).filter((c) => !seen.has(c));
    cmds.forEach((c) => seen.add(c));
    if (cmds.length) allow.push("# " + l.site, ...cmds);
  }
  $("seep-allow").hidden = !allow.length;
  $("seep-allow-cmd").textContent = allow.join("\n");
  $("seep-port").textContent = (f && f.port) || v.port || "9443";
  $("seep-form").hidden = !edit;
  $("seep-ep").hidden = !edit || !f.endpoint_ok;
  $("seep-ep-bad").hidden = !edit || f.endpoint_ok;
  $("seep-ep-addr").textContent = f ? f.endpoint : "";
}
function seepEditStart(l) {
  seepCard.edit = l.site;
  $("seep-name").value = l.site;
  $("seep-name").disabled = true;
  $("seep-profile").value = l.profile;
  $("seep-addrs").value = l.addrs.join(", ");
  $("seep-domains").value = l.domains.join(", ");
  $("seep-dedicated").checked = l.dedicated;
  $("seep-mode").value = l.mode;
  $("seep-save").textContent = "Save " + l.site;
  $("seep-cancel").hidden = false;
  seepMsg("");
  $("seep-addrs").focus();
}
function seepEditEnd() {
  seepCard.edit = null;
  $("seep-form").reset();
  $("seep-name").disabled = false;
  $("seep-save").textContent = "Add site";
  $("seep-cancel").hidden = true;
}
async function seepPost(body) {
  seepMsg("Saving…");
  try {
    const r = await postJSON("/api/seep/sites", body);
    seepCard.f = await r.json();
    const id = seepCard.f.done;
    seepEditEnd();
    renderSeep();
    seepMsg({
      add: "Added " + id + ". Download its kit and give it to the app's owners as a secret.",
      change: "Saved " + id + ".",
      remove: "Removed " + id + ".",
      generation: "Made " + id + ". Download its kit and give the app both kits (comma-separated in SEEP_SITE). When the app runs with both, remove " + body.site + ".",
    }[body.action], "ok");
    loadSeep().catch(() => {}); // the sites in use now, and their health checks
  } catch (err) { seepMsg(err.message, "critical"); }
}
$("seep-form").onsubmit = (e) => {
  e.preventDefault();
  const body = { profile: $("seep-profile").value, addrs: $("seep-addrs").value.trim(), domains: $("seep-domains").value.trim(), dedicated: $("seep-dedicated").checked, mode: $("seep-mode").value };
  if (seepCard.edit) Object.assign(body, { action: "change", site: seepCard.edit });
  else Object.assign(body, { action: "add", name: $("seep-name").value.trim() });
  seepPost(body);
};
$("seep-cancel").onclick = () => { seepEditEnd(); seepMsg(""); };
const allSettings = () => (set.v.groups || []).flatMap((g) => g.settings);
// what to save: each setting's value for the next start, changed by change, where it differs from the command line's
function savedMap(change) {
  const m = {};
  for (const x of allSettings()) {
    const v = x.name in change ? change[x.name] : x.next ?? x.now;
    if (v !== x.conf) m[x.name] = v;
  }
  return m;
}
async function saveSettings(m) {
  set.v = await (await postJSON("/api/settings", { settings: m })).json();
  renderSettings();
}
function field(x, on) {
  const d = el("div", undefined, "field");
  const id = "s-" + x.name;
  const lab = el("label");
  lab.htmlFor = id;
  lab.append(el("code", "-" + x.name));
  let input;
  if (x.choices) {
    input = el("select");
    for (const c of x.choices.includes(x.conf) ? x.choices : [...x.choices, x.conf]) input.append(Object.assign(el("option", c || "(default)"), { value: c }));
  } else {
    input = Object.assign(el("input"), { autocomplete: "off", spellcheck: false });
  }
  Object.assign(input, { id, disabled: !on });
  input.dataset.name = x.name;
  input.value = x.next ?? x.now;
  const conf = el("p", undefined, "conf");
  const showConf = () => {
    conf.hidden = input.value === x.conf;
    const use = el("button", "Use it");
    use.type = "button";
    use.disabled = !on;
    use.onclick = () => { input.value = x.conf; showConf(); };
    conf.replaceChildren(document.createTextNode("Command line: " + (x.conf === "" ? "(empty)" : x.conf)), use);
  };
  showConf();
  input.oninput = showConf;
  d.append(lab, input, conf, el("p", x.usage, "note"));
  return d;
}
function renderSettings() {
  const v = set.v;
  const on = !!v.path;
  $("set-err").textContent = "";
  $("set-none").hidden = on;
  const n = allSettings().filter((x) => x.next !== undefined && x.next !== x.now).length;
  $("set-pending").hidden = !v.pending;
  $("set-pending-text").textContent = (n === 1 ? "1 change waits" : n + " changes wait") + " for a restart." + (v.restart ? "" : " Restart La Brea yourself: it is not run by systemd or Docker here, so this page cannot.");
  $("set-restart").hidden = !v.restart;
  $("set-failed").hidden = !v.failed;
  if (v.failed) {
    const now = Object.fromEntries(allSettings().map((x) => [x.name, x.now]));
    const d = Object.entries(v.dropped || {}).filter(([k, x]) => now[k] !== x).map(([k, x]) => "-" + k + "=" + x).join(" ");
    $("set-failed").replaceChildren(...status("", "✕", " La Brea did not start with the changes saved here, so the start at " + when(v.failed) + " dropped them" + (d ? ": " + d : "") + ". The service log says why (journalctl -u labrea, or docker compose logs labrea).").childNodes);
  }
  $("set-fields").replaceChildren(...(v.groups || []).map((g) => {
    const f = el("fieldset");
    f.append(el("legend", g.group), ...g.settings.map((x) => field(x, on)));
    return f;
  }));
  $("set-save").disabled = !on;
  $("set-fixed").replaceChildren(...(v.fixed || []).flatMap((x) => {
    const dt = el("dt", undefined);
    dt.append(el("code", "-" + x.name));
    dt.title = x.usage;
    return [dt, el("dd", x.value, "mono")];
  }));
  $("lure-off").hidden = v.lure;
  for (const i of $("lure-form").querySelectorAll("input, button")) i.disabled = !v.lure;
}
$("set-form").onsubmit = async (e) => {
  e.preventDefault();
  $("set-err").textContent = "";
  const m = {};
  for (const x of allSettings()) {
    const v = $("s-" + x.name).value.trim();
    if (v !== x.conf) m[x.name] = v;
  }
  try { await saveSettings(m); } catch (err) { $("set-err").textContent = " " + err.message; }
};
$("set-discard").onclick = async () => {
  const m = {};
  for (const x of allSettings()) if (x.now !== x.conf) m[x.name] = x.now;
  try { await saveSettings(m); } catch (err) { $("set-err").textContent = " " + err.message; }
};
$("set-restart").onclick = async () => {
  if (!confirm("Restart La Brea now? It drops the connections it holds, and is back in a few seconds.")) return;
  const before = set.v.started;
  $("set-restart").disabled = true;
  $("set-pending-text").textContent = "Restarting…";
  try {
    await postJSON("/api/restart", {});
    for (let i = 0; i < 90; i++) { // about 2 minutes
      await new Promise((ok) => setTimeout(ok, 1500));
      const r = await fetch("/api/settings", { credentials: "same-origin" }).catch(() => null);
      if (r && r.ok && (await r.json()).started !== before) {
        await loadSettings();
        refresh().catch(() => {});
        return;
      }
    }
    $("set-pending-text").textContent = "La Brea is not back yet: check the service (journalctl -u labrea, or docker compose ps and docker compose logs labrea).";
  } catch (err) {
    $("set-pending-text").textContent = "Restart failed: " + err.message;
  } finally {
    $("set-restart").disabled = false;
  }
};
$("lure-host").value = localStorage.getItem("labrea.lureHost") || "";
$("lure-form").onsubmit = async (e) => {
  e.preventDefault();
  const name = $("lure-name").value.trim(), host = $("lure-host").value.trim().toLowerCase();
  const msg = (t, level) => { $("lure-msg").textContent = t; $("lure-msg").className = "status wrap " + (level || ""); };
  msg("Making the kit…");
  try {
    const r = await postJSON("/api/lure", { name, host });
    const url = URL.createObjectURL(await r.blob());
    const a = Object.assign(el("a"), { href: url, download: "lure-" + name + ".zip" });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
    localStorage.setItem("labrea.lureHost", host);
    let t = "Downloaded lure-" + name + ".zip.";
    const l = allSettings().find((x) => x.name === "lures");
    const cur = l ? (l.next ?? l.now).split(",").filter(Boolean) : [];
    if ($("lure-accept").checked && l && !cur.includes(name)) {
      await saveSettings(savedMap({ lures: [...cur, name].join(",") }));
      t += " " + name + " is added to Lures: restart to accept its credentials.";
    }
    msg(t, "ok");
  } catch (err) { msg(err.message, "critical"); }
};

for (const f of ["f-group", "f-cluster", "f-wl", "f-scan", "f-op", "f-zd"]) $(f).onchange = () => {
  if (f === "f-group" && $(f).checked) $("f-cluster").checked = false; // two groupings exclude each other
  if (f === "f-cluster" && $(f).checked) $("f-group").checked = false;
  if (state.s) render(state.s);
};
$("map-world").onchange = (e) => { state.mapWorld = e.target.value; if (state.s) render(state.s); };
$("d-ip").onchange = (e) => { state.ip = e.target.value; render(state.s); };
$("tabs").onclick = (e) => {
  const t = e.target.closest("[data-tab]");
  if (t) { state.tab = t.dataset.tab; render(state.s); }
};
$("tabs").onkeydown = (e) => { // arrow keys move between tabs, as the tabs pattern does
  const tabs = [...$("tabs").children];
  const i = Math.max(0, tabs.findIndex((b) => b.dataset.tab === state.tab));
  const j = e.key === "ArrowRight" ? (i + 1) % tabs.length : e.key === "ArrowLeft" ? (i + tabs.length - 1) % tabs.length : -1;
  if (j < 0) return;
  state.tab = tabs[j].dataset.tab;
  render(state.s);
  tabs[j].focus();
};
$("wl-form").onsubmit = async (e) => {
  e.preventDefault();
  $("wl-err").textContent = "";
  try {
    await setWhitelisted($("wl-entry").value.trim(), true);
    $("wl-entry").value = "";
  } catch (err) { $("wl-err").textContent = " " + err.message; }
};
for (const [id, k] of [["k-ipinfo", "ipinfo"], ["k-otx", "otx"], ["k-vt", "vt"]]) {
  $(id).value = localStorage.getItem("labrea.key." + k) || "";
  $(id).onchange = () => {
    const v = $(id).value.trim();
    if (v) localStorage.setItem("labrea.key." + k, v); else localStorage.removeItem("labrea.key." + k);
    for (const key of [...cache.keys()]) if (key.startsWith(k + " ")) cache.delete(key); // look again with the new key
    if (state.s) render(state.s);
  };
}
// The theme follows the system's unless the operator picks one here; the pick stays in this browser.
const THEMES = ["system", "light", "dark"];
function setTheme(t) {
  if (t === "light" || t === "dark") document.documentElement.dataset.theme = t;
  else delete document.documentElement.dataset.theme;
  $("theme").textContent = "Theme: " + t;
}
let theme = THEMES.includes(localStorage.getItem("labrea.theme")) ? localStorage.getItem("labrea.theme") : "system";
setTheme(theme);
$("theme").onclick = () => {
  theme = THEMES[(THEMES.indexOf(theme) + 1) % THEMES.length];
  localStorage.setItem("labrea.theme", theme);
  setTheme(theme);
};
window.onhashchange = route;
route();
initSort();
poll();
