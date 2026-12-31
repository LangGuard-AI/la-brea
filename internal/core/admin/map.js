"use strict";
// The map of La Brea's own world: the fake company as an attacker meets it, from the internet inward.
// It is not geography. One renderer draws two views: the map section (how many of the table's
// adversaries are at each place now) and an adversary's Path tab (where it has been, in the order it
// got there). Places and their names come from /api/world and each adversary's "at", never from names
// written here: a deployment seed renames everything.
// The SVG is built with createElementNS, every name in it goes in through textContent, and its colours
// come from classes in style.css, so dark mode works and the CSP needs no inline style.
// This file loads before app.js (both deferred, so they run in order and share one global scope). Its
// functions use app.js's helpers ($, el, kv, compact, state, render) only when called, after both ran.

const SVG = "http://www.w3.org/2000/svg";
// Fixed geometry, so the same place always lands in the same spot and a redraw never moves it.
const NW = 132, NH = 22, PITCH = 160, ROW = 28, TOP = 36, LEFT = 20, PER_COL = 8;
// MAP holds /api/world, its worlds by ID, a version that redraw checks compare, and the last fetch time.
const MAP = { w: null, byId: new Map(), v: 0, at: 0, busy: false };

const lc = (x) => String(x == null ? "" : x).toLowerCase();
const tierOf = (t) => Math.min(4, Math.max(1, Math.round(Number(t)) || 1));
function svg(tag, attrs, cls, text) {
  const e = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, String(v));
  if (cls) e.setAttribute("class", cls); // className is read-only on SVG elements
  if (text !== undefined) e.textContent = text;
  return e;
}
// fit cuts a label to n characters; the full name goes in the node's <title>.
function fit(s, n) { return s.length > n ? s.slice(0, Math.max(1, n - 1)) + "…" : s; }

// ---- the map data ----
// tidyWorld keeps only the fields the map uses, as strings and numbers, whatever the server sent.
function tidyWorld(j) {
  const o = j && typeof j === "object" ? j : {};
  const list = (x) => (Array.isArray(x) ? x.filter((y) => y && typeof y === "object") : []);
  const nodes = (x) => {
    const seen = new Set();
    return list(x).map((n) => ({ id: lc(n.id), label: String(n.label || n.id || ""), zone: n.zone === "edge" ? "edge" : "net",
      group: String(n.group || ""), addr: n.addr ? String(n.addr) : "", exposed: n.exposed === true }))
      .filter((n) => n.id && !seen.has(n.id) && seen.add(n.id));
  };
  const roles = new Set();
  return {
    brand: String(o.brand || ""),
    nodes: nodes(o.nodes),
    roles: list(o.roles).map((r) => ({ role: lc(r.role), tier: tierOf(r.tier), windows: !!r.windows, dc: !!r.dc, story: r.story ? String(r.story) : "" }))
      .filter((r) => r.role && !roles.has(r.role) && roles.add(r.role)),
    worlds: list(o.worlds).map((w) => ({ id: lc(w.id), parent: lc(w.parent), role: String(w.role || ""), story: String(w.story || ""),
      depth: Number(w.depth) || 0, brand: String(w.brand || ""), domain: String(w.domain || ""), hosts: nodes(w.hosts) })).filter((w) => w.id),
  };
}
async function fetchWorld() {
  MAP.busy = true;
  MAP.at = Date.now();
  try {
    const r = await fetch("/api/world", { credentials: "same-origin" });
    if (!r.ok) return; // a 401 shows at the next status poll; anything else is tried again later
    MAP.w = tidyWorld(await r.json());
    MAP.byId = new Map(MAP.w.worlds.map((w) => [w.id, w]));
    MAP.v++;
    if (state.s) render(state.s);
  } catch { /* tried again later */ } finally { MAP.busy = false; }
}
// checkWorld fetches /api/world after the first good status, then again at most every 30 s while the
// status names a company inside the maze that the map data does not know yet. The server knows a
// company once some adversary has seen its gateway, so a new one can appear at any time.
function checkWorld(s) {
  if (MAP.busy) return;
  if (!MAP.at) { fetchWorld(); return; }
  if (Date.now() - MAP.at >= 30000 && (!MAP.w || unknownWorld(s))) fetchWorld();
}
function unknownWorld(s) {
  const ids = new Set(Object.keys(s.worlds || {}).map(lc));
  for (const a of s.adversaries || []) {
    if (a.last && a.last.world) ids.add(lc(a.last.world));
    if (a.at && a.at.zone === "world") ids.add(lc(a.at.node).replace(/^world:/, ""));
  }
  for (const h of (state.path && Array.isArray(state.path.hops) && state.path.hops) || []) {
    if (h && h.world) ids.add(lc(h.world));
    if (h && h.kind === "world") ids.add(lc(h.node));
  }
  ids.delete("");
  for (const id of ids) if (!MAP.byId.has(id)) return true;
  return false;
}
function rootName() { return (MAP.w && MAP.w.brand) || (state.s && (state.s.company || state.s.persona)) || "This company"; }
// brandOf is a company's brand, or "" while the map data does not know it.
function brandOf(id) { id = lc(id); return id ? (MAP.byId.get(id) || {}).brand || "" : rootName(); }
function worldName(id) { return brandOf(id) || "world " + id; }
function loaded(id) { return !!(state.s && state.s.worlds && Object.hasOwn(state.s.worlds, id)); }
// childOf is the child of company v on the way down to company w, or "" when w is not below v.
function childOf(v, w) {
  const seen = new Set();
  while (w && !seen.has(w)) {
    seen.add(w);
    const d = MAP.byId.get(w);
    if (!d) return "";
    if (d.parent === v) return w;
    w = d.parent;
  }
  return "";
}
// netNode is the map's record of a company server in company w, if it lists it.
function netNode(id, w) {
  const list = w ? (MAP.byId.get(w) || {}).hosts || [] : (MAP.w && MAP.w.nodes) || [];
  return list.find((n) => n.id === id);
}
// placeLabel and zoneText describe a place: its name, and what it is to the attacker.
function placeLabel(at, w) {
  const n = lc(at && at.node);
  if ((at && at.zone === "world") || n.startsWith("world:")) return worldName(n.replace(/^world:/, ""));
  const m = netNode(n, lc(w));
  return m ? m.label : n.replace(/^(svc|pod):/, "");
}
function zoneText(at, w) {
  if (!at) return "";
  const n = lc(at.node);
  if (at.zone === "edge") { // the map lists only this company's services: one in the maze has no listener
    const m = lc(w) ? null : netNode(n, "");
    return m ? (m.exposed ? "public service" : "service reached only from inside") : "service";
  }
  if (at.zone === "maze") return "maze tier " + (at.tier || "?") + (at.role ? ", " + at.role : "");
  if (at.zone === "world") return "another company";
  if (n.startsWith("pod:")) return "pod in the cluster";
  const m = netNode(n, lc(w));
  if (!m) return "host the map does not list";
  if (m.group === "cluster") return "cluster node" + (m.addr ? " " + m.addr : "");
  if (m.group === "cloud") return "cloud tenant";
  return "company server" + (m.addr ? " " + m.addr : "");
}
// hopAt is where a hop is on the map. The server always sends it; the guess only covers a reply without.
function hopAt(h) {
  if (h.at && h.at.node) return h.at;
  const n = lc(h.node);
  if (h.kind === "world") return { node: "world:" + n, zone: "world" };
  if (["site", "service", "listener", "vhost"].includes(h.kind)) return { node: "svc:" + n.split(" ")[0], zone: "edge" };
  return { node: h.kind === "pod" ? "pod:" + n : n, zone: "net" };
}

// ---- one view of the map ----
// view collects what one view of company v draws: the fixed places from /api/world, plus any place an
// adversary is at or reached that the map data does not list. path: draw maze hosts and pods one by
// one; the overview counts them on their role and on the cluster's pods.
function view(v, path) {
  const d = MAP.w || { nodes: [], roles: [], worlds: [] };
  const me = MAP.byId.get(v);
  const vw = {
    v, path,
    edge: v ? [] : d.nodes.filter((n) => n.zone === "edge"),
    net: v ? (me ? me.hosts : []) : d.nodes.filter((n) => n.zone !== "edge"),
    roles: d.roles.slice(),
    kids: d.worlds.filter((w) => w.parent === v && w.id !== v),
    otherEdge: new Map(), otherNet: new Map(), pods: new Map(), maze: new Map(), strange: new Set(), gates: new Map(),
    anyPod: false, moreNet: false, keep: "",
  };
  vw.ids = new Set([...vw.edge, ...vw.net].map((n) => n.id));
  return vw;
}
// place is the node a place in company v counts on, adding the place to the view if the map lacks it.
// order is its first reach on the path, so a crowded column keeps the latest hosts.
function place(vw, at, order) {
  const node = lc(at && at.node);
  if (!node) return "";
  if (at.zone === "world" || node.startsWith("world:")) {
    const id = node.replace(/^world:/, "");
    if (!vw.kids.some((w) => w.id === id)) vw.strange.add(id);
    return "world:" + id;
  }
  if (at.zone === "maze") {
    const role = lc(at.role) || "unknown role";
    let r = vw.roles.find((x) => x.role === role);
    if (!r) vw.roles.push(r = { role, tier: tierOf(at.tier), story: "" });
    if (!vw.path) return "maze:" + role;
    const id = "mh:" + node;
    if (!vw.maze.has(id)) vw.maze.set(id, { label: node, role, tier: at.tier || r.tier, order });
    return id;
  }
  if (at.zone === "edge" || node.startsWith("svc:")) {
    if (!vw.ids.has(node)) vw.otherEdge.set(node, node.replace(/^svc:/, ""));
    return node;
  }
  if (node.startsWith("pod:")) {
    vw.anyPod = true;
    if (!vw.path) return "pods";
    vw.pods.set(node, (netNode(node, vw.v) || {}).label || node.slice(4));
    return node;
  }
  if (vw.ids.has(node) || vw.otherNet.has(node)) return node;
  if (vw.otherNet.size >= PER_COL) { vw.moreNet = true; return "net:more"; } // hosts the map does not list, past a column's worth
  vw.otherNet.set(node, node);
  return node;
}
function nodeItem(id, label, title, kind) { return { id, label: label || id, title: title || label || id, kind }; }
function roleTitle(r) {
  return r.role + ": maze tier " + r.tier + (r.dc ? ", domain controllers" : "") +
    (r.story ? ", a gateway to a " + r.story : "") + ". One node stands for all its generated hosts.";
}
function worldTitle(w) {
  return (w.brand || w.id) + (w.domain ? " (" + w.domain + ")" : "") + (w.story ? ": a " + w.story : "") +
    (w.role ? ", behind the " + w.role + " gateway" : "") + ", depth " + w.depth + (loaded(w.id) ? ", loaded now" : ", not loaded now");
}
// groupRank puts subnets first in address order, then the cluster, the cloud and anything else.
function groupRank(g) { return g.includes("/") ? 0 : g === "cluster" ? 1 : g === "cloud" ? 2 : 3; }
function groupTitle(g) { return g === "cluster" ? "Cluster" : g === "cloud" ? "Cloud" : g || "Other"; }
const byAddr = (x, y) => (x.addr || "~").localeCompare(y.addr || "~", undefined, { numeric: true }) || x.label.localeCompare(y.label);

// columns lays the view out by zone and tier, never by hop count: the tier is bounded, the hops are not.
// Columns with nothing in them are left out.
function columns(vw) {
  const cols = [];
  const parent = vw.v ? (MAP.byId.get(vw.v) || {}).parent || "" : "";
  if (!vw.v) cols.push({ title: "Internet", items: [nodeItem("internet", "Internet", "The internet: adversaries not yet past first contact")] });
  else if (vw.gates.size) {
    cols.push({ title: "Way in", items: [...vw.gates].map(([id, name]) => nodeItem(id, name, name + ": the gateway host in " + worldName(parent) + " it came through")) });
  } else {
    const me = MAP.byId.get(vw.v) || {};
    const from = "From " + worldName(parent);
    cols.push({ title: "Way in", items: [nodeItem("wayin", from, from + (me.story ? " (" + me.story + " gateway)" : ""))] });
  }

  // a service a tarpit listener serves is open to the internet: coloured, and its title says so
  const edge = vw.edge.map((n) => nodeItem(n.id, n.label, n.label + (n.addr ? " on " + n.addr : "") +
    (n.exposed ? ": open to the internet" : ": reached only from inside"), n.exposed ? "pub" : undefined));
  if (vw.otherEdge.size) {
    edge.push({ frame: "Other services", items: [...vw.otherEdge].sort().map(([id, l]) => nodeItem(id, l, l + ": a service the map does not list")) });
  }
  cols.push({ title: vw.v ? "Services" : "Public services", items: edge });

  const groups = new Map();
  let pods = 0;
  for (const n of vw.net) {
    if (n.group === "pods") { pods++; continue; }
    if (!groups.has(n.group)) groups.set(n.group, []);
    groups.get(n.group).push(n);
  }
  const net = [...groups.keys()].sort((x, y) => groupRank(x) - groupRank(y) || x.localeCompare(y, undefined, { numeric: true }))
    .map((g) => ({ frame: groupTitle(g), key: g, items: groups.get(g).sort(byAddr).map((n) => nodeItem(n.id, n.label, n.label + (n.addr ? " " + n.addr : ""))) }));
  if (pods || vw.anyPod) {
    let c = net.find((f) => f.key === "cluster");
    if (!c) net.push(c = { frame: "Cluster", key: "cluster", items: [] });
    c.items.push(nodeItem("pods", pods ? "Pods (" + pods + ")" : "Pods", (pods ? pods + " pods" : "Pods") + " in the cluster"));
    for (const [id, l] of vw.pods) c.items.push(nodeItem(id, l, l + ": a pod in the cluster"));
  }
  if (vw.otherNet.size) {
    const items = [...vw.otherNet].sort().map(([id, l]) => nodeItem(id, l, l + ": a host the map does not list"));
    if (vw.moreNet) items.push(nodeItem("net:more", "More hosts", "More hosts the map does not list"));
    net.push({ frame: "Other hosts", items });
  }
  cols.push({ title: "Company network", items: net });

  for (let t = 1; t <= 4; t++) {
    const roles = vw.roles.filter((r) => tierOf(r.tier) === t);
    let hosts = [...vw.maze].filter(([, m]) => roles.some((r) => r.role === m.role));
    let hidden = 0;
    if (hosts.length > PER_COL) { // keep the host it is on now, then the latest it reached
      const keep = new Set(hosts.slice().sort((x, y) => (y[0] === vw.keep) - (x[0] === vw.keep) || y[1].order - x[1].order).slice(0, PER_COL).map(([id]) => id));
      hidden = hosts.length - keep.size;
      hosts = hosts.filter(([id]) => keep.has(id));
    }
    const items = [];
    for (const r of roles) {
      items.push(nodeItem("maze:" + r.role, r.story ? r.story + " gateway" : r.role, roleTitle(r), "role"));
      for (const [id, m] of hosts) if (m.role === r.role) items.push(nodeItem(id, m.label, m.label + ": maze tier " + m.tier + ", " + m.role));
    }
    if (hidden) items.push({ more: "+" + hidden + " more", title: hidden + " more hosts it reached in this tier; the list below has every one" });
    cols.push({ title: "Maze tier " + t, items });
  }

  const kids = vw.kids.map((w) => nodeItem("world:" + w.id, w.brand || w.id, worldTitle(w)));
  for (const id of vw.strange) if (!vw.kids.some((w) => w.id === id)) kids.push(nodeItem("world:" + id, id, "A company inside the maze the map has no details of yet"));
  cols.push({ title: "Other companies", items: kids });
  return cols.filter((c) => c.items.length);
}
function labels(cols) {
  const out = new Map();
  for (const c of cols) for (const it of c.items) for (const n of it.frame ? it.items : [it]) if (n.id) out.set(n.id, n.label);
  return out;
}

// drawNode draws one place. o.counts: adversaries here now (overview), a click on a place with some picks
// it (o.picked); o.zd: the 0-Day adversaries among them, whose count is red with a mark; o.badge: the
// order it first reached the place (path); o.ring: the place it is now; o.seen: places it reached, the
// rest dim (path).
function drawNode(n, x, y, o) {
  const cnt = (o.counts && o.counts.get(n.id)) || 0;
  const z = (o.zd && o.zd.get(n.id)) || 0;
  const c = cnt ? (z ? "◆" : "") + compact(cnt) : ""; // a mark and a colour: colour is never the only sign
  const b = o.badge ? String(o.badge.get(n.id) || "") : "";
  const now = o.ring === n.id;
  let cls = n.kind === "pub" ? "node pub" : "node"; // pub: open to the internet
  if (o.path) cls += o.seen.has(n.id) ? " seen" : o.live.has(n.id) ? "" : " dim";
  if (cnt) cls += o.picked === n.id ? " hit picked" : " hit"; // the buttons under the map do the same from the keyboard
  if (z) cls += " zd";
  const g = svg("g", {}, cls);
  if (cnt) g.onclick = () => pickPlace(n.id);
  const zt = z ? (z === 1 ? "A 0-Day adversary is" : z + " 0-Day adversaries are") + " here now" : "";
  g.append(svg("title", {}, undefined, [n.title, zt, now ? "The adversary last opened is here now" : ""].filter(Boolean).join(". ") + (zt || now ? "." : "")));
  g.append(svg("rect", { x, y, width: NW, height: NH, rx: 4 }, "box"));
  let tx = x + 6;
  if (b) { // the order number, inside the node so it never covers a neighbour
    const w = b.length * 7 + 9;
    const p = svg("g", {}, "badge");
    p.append(svg("rect", { x: x + 3, y: y + 3, width: w, height: NH - 6, rx: 8 }));
    p.append(svg("text", { x: x + 3 + w / 2, y: y + 15, "text-anchor": "middle" }, undefined, b));
    g.append(p);
    tx += w + 2;
  }
  const room = 18 - (b ? b.length + 2 : 0) - (c ? c.length + 2 : 0) - (now ? 4 : 0);
  g.append(svg("text", { x: tx, y: y + 15 }, "lbl", fit(n.label, Math.max(4, room))));
  let right = x + NW - 3;
  if (c) {
    const w = c.length * 7 + 10 + (z ? 3 : 0); // the mark is wider than a digit
    const p = svg("g", {}, z ? "count zd" : "count");
    p.append(svg("title", {}, undefined, cnt + (cnt === 1 ? " adversary here now" : " adversaries here now") + (z ? (cnt === 1 ? ": 0-Day" : ", " + z + " of them 0-Day") : "")));
    p.append(svg("rect", { x: right - w, y: y + 3, width: w, height: NH - 6, rx: 8 }));
    p.append(svg("text", { x: right - w / 2, y: y + 15, "text-anchor": "middle" }, undefined, c));
    g.append(p);
    right -= w + 4;
  }
  if (now) { // a ring and a word: colour is never the only sign
    g.append(svg("rect", { x: x - 4, y: y - 4, width: NW + 8, height: NH + 8, rx: 7 }, "now"));
    g.append(svg("text", { x: right - 2, y: y + 15, "text-anchor": "end" }, "nowt", "now"));
  }
  return g;
}
// drawCols places the columns left to right a fixed pitch apart, and returns the SVG parts, where each
// node went and the size.
function drawCols(cols, o) {
  const parts = [], pos = new Map();
  let x = LEFT, h = TOP;
  cols.forEach((c, ci) => {
    parts.push(svg("text", { x, y: 18 }, "colh", c.title));
    let y = TOP;
    const put = (n) => {
      if (n.more !== undefined) {
        const m = svg("text", { x: x + 6, y: y + 15 }, "more");
        m.append(svg("title", {}, undefined, n.title), n.more);
        parts.push(m);
      } else {
        parts.push(drawNode(n, x, y, o));
        pos.set(n.id, { x, y, col: ci });
      }
      y += ROW;
    };
    for (const it of c.items) {
      if (!it.frame) { put(it); continue; }
      const y0 = y, at = parts.length;
      parts.push(null); // the frame goes under its nodes
      y += 20;
      for (const n of it.items) put(n);
      parts[at] = svg("rect", { x: x - 6, y: y0, width: NW + 12, height: y - y0, rx: 6 }, "frame");
      parts.push(svg("text", { x, y: y0 + 14 }, "frameh", fit(it.frame, 22)));
      y += 10;
    }
    h = Math.max(h, y);
    x += PITCH;
  });
  return { parts, pos, w: x - PITCH + NW + 32, h: h + 6 }; // room on the right for a loop beside the last column
}
function size(el2, w, top, h) {
  el2.setAttribute("width", w);
  el2.setAttribute("height", h - top);
  el2.setAttribute("viewBox", "0 " + top + " " + w + " " + (h - top));
}

// ---- the map section: how many adversaries are at each place now ----
// worldOptions lists the companies in tree order with their depth, for the selector.
function worldOptions() {
  const ws = (MAP.w && MAP.w.worlds) || [];
  const out = [["", 0]], seen = new Set([""]);
  const walk = (p, d) => {
    for (const w of ws.filter((x) => x.parent === p && !seen.has(x.id)).sort((x, y) => worldName(x.id).localeCompare(worldName(y.id)))) {
      seen.add(w.id);
      out.push([w.id, d]);
      walk(w.id, d + 1);
    }
  };
  walk("", 1);
  for (const w of ws) if (!seen.has(w.id)) { seen.add(w.id); out.push([w.id, 1]); } // its parent is not known yet
  return out;
}
function renderWorldSelect(shown) {
  const ws = (MAP.w && MAP.w.worlds) || [];
  $("map-wl").hidden = !ws.length;
  if (!ws.length) { state.mapWorld = ""; return; }
  const n = new Map();
  for (const a of shown) { const w = lc(a.last && a.last.world); n.set(w, (n.get(w) || 0) + 1); }
  const opts = worldOptions();
  const sel = $("map-world");
  const ids = opts.map(([id]) => id).join();
  if (sel.dataset.ids !== ids) { // rebuilt only when the companies change, so an open list stays open
    sel.replaceChildren(...opts.map(([id]) => Object.assign(el("option"), { value: id })));
    sel.dataset.ids = ids;
  }
  opts.forEach(([id, depth], k) => {
    const c = n.get(id) || 0;
    const t = "\u00a0\u00a0".repeat(depth) + worldName(id) + " · " + c + (c === 1 ? " adversary" : " adversaries") + (id && loaded(id) ? " · loaded" : "");
    if (sel.options[k].textContent !== t) sel.options[k].textContent = t;
  });
  if (!opts.some(([id]) => id === state.mapWorld)) state.mapWorld = "";
  sel.value = state.mapWorld;
}
// renderMap counts the table's adversaries (shown, after its filters) on the places of the company in
// view, and rings where the adversary last opened is. It redraws only on a change, as the adversary page does, so
// the 5 s poll keeps the scroll position and the focus on the selector.
function renderMap(shown, advs) {
  renderWorldSelect(shown);
  const v = state.mapWorld || "";
  const vw = view(v, false);
  const where = (a) => { // the node a counts on in this view, or "" when it is in no company shown here
    const w = lc(a.last && a.last.world);
    if (w === v) return a.at && a.at.node ? place(vw, a.at) : v ? "" : "internet";
    const k = childOf(v, w);
    if (k) return "world:" + k;
    if (!v && w && !MAP.byId.has(w)) { vw.strange.add(w); return "world:" + w; }
    return "";
  };
  const counts = new Map(), who = new Map(), zd = new Map(); // zd: the 0-Day adversaries at each place
  for (const a of shown) {
    const id = where(a);
    if (!id) continue;
    counts.set(id, (counts.get(id) || 0) + 1);
    if (a.zero_day) zd.set(id, (zd.get(id) || 0) + 1);
    if (!who.has(id)) who.set(id, []);
    who.get(id).push(a);
  }
  const open = state.sel && advs.find((x) => x.id === state.sel);
  const ring = open ? where(open) : "";
  // sorted: the table's order follows recency, and two adversaries swapping places in it change nothing here
  const byKey = (x, y) => (x[0] < y[0] ? -1 : x[0] > y[0] ? 1 : 0);
  const sig = JSON.stringify([v, MAP.v, [...counts].sort(byKey), [...zd].sort(byKey), ring, [...vw.otherEdge.keys()].sort(), [...vw.otherNet.keys()].sort(),
    [...vw.strange].sort(), vw.moreNet, vw.roles.map((r) => r.role).sort(), Object.keys((state.s && state.s.worlds) || {}).sort(), rootName(), state.place]);
  if (sig !== renderMap.sig) {
    renderMap.sig = sig;
    drawMap(vw, v, counts, ring, zd);
  }
  renderHere(who, renderMap.names);
}
function drawMap(vw, v, counts, ring, zd) {
  const cols = columns(vw);
  const d = drawCols(cols, { counts, ring, picked: state.place, zd });
  $("map-g").replaceChildren(...d.parts);
  size($("map"), d.w, 0, d.h);
  const names = labels(cols);
  renderMap.names = names;
  const here = [...counts].filter(([id]) => names.has(id)).sort((x, y) => y[1] - x[1]).map(([id, c]) => names.get(id) + " " + c);
  $("map-t").textContent = "Map of " + worldName(v) + " as an attacker meets it";
  const zh = [...zd].filter(([id]) => names.has(id)).sort((x, y) => y[1] - x[1]).map(([id, c]) => names.get(id) + " " + c);
  $("map-d").textContent = (here.length ? "Adversaries in the table here now: " + here.join(", ") + "." : "None of the adversaries in the table is here now.") +
    (zh.length ? " 0-Day adversaries among them: " + zh.join(", ") + "." : "") +
    (ring && names.has(ring) ? " The adversary last opened is at " + names.get(ring) + "." : "");
}
function pickPlace(id) { state.place = state.place === id ? null : id; render(state.s); }
// renderHere lists the places with adversaries now as buttons, and who is at the one picked.
function renderHere(who, names) {
  const places = [...who].filter(([id]) => names && names.has(id)).sort((x, y) => y[1].length - x[1].length || names.get(x[0]).localeCompare(names.get(y[0])));
  if (state.place && !places.some(([id]) => id === state.place)) state.place = null; // everyone left it
  const at = state.place ? who.get(state.place) : [];
  const zdOf = (as) => as.filter((a) => a.zero_day).length;
  fill($("here"), [places.map(([id, as]) => [id, names.get(id), as.length, zdOf(as)]), state.place, at.map((a) => [a.id, a.ips[0], a.stage, a.last_seen, !!a.zero_day])], () => {
    if (!places.length) return null;
    const nav = el("div", undefined, "crumbs");
    nav.setAttribute("role", "group");
    nav.setAttribute("aria-label", "Places with adversaries now");
    nav.append(el("span", "Who is where:", "muted"));
    for (const [id, as] of places) {
      const b = el("button", names.get(id) + " · " + as.length + (zdOf(as) ? " (" + zdOf(as) + " 0-Day)" : ""));
      b.type = "button";
      b.dataset.k = id;
      b.setAttribute("aria-pressed", String(id === state.place));
      b.onclick = () => pickPlace(id);
      nav.append(b);
    }
    if (!state.place) return nav;
    const h = el("h4", "At " + names.get(state.place) + ": " + at.length + (at.length === 1 ? " adversary" : " adversaries"));
    const ul = el("ul", undefined, "acts");
    for (const a of at) {
      const li = el("li");
      const l = el("a", a.id, "mono");
      l.href = "#adv/" + encodeURIComponent(a.id);
      l.dataset.k = "adv " + a.id;
      li.append(l, el("span", " · " + a.ips[0] + " · stage " + stageText(a.stage) + " · last seen " + when(a.last_seen), "muted"));
      if (a.zero_day) li.append(" ", zeroChip());
      ul.append(li);
    }
    return [nav, h, ul];
  });
}

// ---- the Path tab: where one adversary has been ----
function hopsOf(a) {
  const p = state.path;
  return p && p.id === a.id && Array.isArray(p.hops) ? p.hops.filter((h) => h && typeof h === "object") : [];
}
// pathWorlds lists the companies on its path in the order it first reached them, starting at the root.
function pathWorlds(a) {
  const out = [""];
  const add = (w) => { if (!out.includes(w)) out.push(w); };
  for (const h of hopsOf(a)) { add(lc(h.world)); if (h.kind === "world") add(lc(h.node)); }
  add(lc(a.last && a.last.world));
  return out;
}
// pathWorld is the company the Path tab shows: the one picked in its breadcrumb, else the one it is in now.
function pathWorld(a) { return pathWorlds(a).includes(state.pathWorld) ? state.pathWorld : lc(a.last && a.last.world); }
// gateOf is the host in the parent company that the first move into company w came from, if known.
function gateOf(hops, w) {
  const inW = new Set(hops.filter((h) => lc(h.world) === w).map((h) => lc(h.node)));
  const h = hops.find((x) => lc(x.world) === w && x.from && !inW.has(lc(x.from)));
  return h ? lc(h.from) : "";
}
// mazeChain is its longest run of maze hosts, each reached from the one before (by its known "from",
// else the previous maze host in time), counted from the company server it started from.
function mazeChain(hops) {
  const isMaze = (h) => hopAt(h).zone === "maze";
  const at = new Map();
  hops.forEach((h, i) => { const k = lc(h.world) + " " + lc(h.node); if (!at.has(k)) at.set(k, i); });
  const memo = new Map();
  const chain = (i, seen) => {
    if (memo.has(i)) return memo.get(i);
    if (seen.has(i)) return 1; // a loop: stop counting
    seen.add(i);
    const h = hops[i];
    const j = h.from ? at.get(lc(h.world) + " " + lc(h.from)) : undefined;
    let r = 1;
    if (j !== undefined) r = j !== i && isMaze(hops[j]) ? 1 + chain(j, seen) : 1;
    else {
      let k = i - 1;
      while (k >= 0 && !(isMaze(hops[k]) && lc(hops[k].world) === lc(h.world))) k--;
      if (k >= 0) r = 1 + chain(k, seen);
    }
    memo.set(i, r);
    return r;
  };
  let best = 0;
  hops.forEach((h, i) => { if (isMaze(h)) best = Math.max(best, chain(i, new Set())); });
  return best;
}
// ortho joins points with straight runs and rounded corners.
function ortho(pts) {
  let d = "M" + pts[0][0] + " " + pts[0][1];
  for (let i = 1; i < pts.length - 1; i++) {
    const [px, py] = pts[i - 1], [x, y] = pts[i], [nx, ny] = pts[i + 1];
    const r = Math.min(6, Math.hypot(x - px, y - py) / 2, Math.hypot(nx - x, ny - y) / 2);
    d += "L" + (x - Math.sign(x - px) * r) + " " + (y - Math.sign(y - py) * r) + "Q" + x + " " + y + " " + (x + Math.sign(nx - x) * r) + " " + (y + Math.sign(ny - y) * r);
  }
  return d + "L" + pts[pts.length - 1].join(" ");
}
// arc is an edge from node a to node b, drawn only through the gaps between columns so it never runs
// under a place: a gentle S to the next column, a loop beside the column for a move within it, a run
// down the gap for a move back one column, and for anything further a run up a's gap, along a lane
// above the column titles and down b's gap. k gives each its own lane, so they do not lie on top of
// each other. top is how high it goes, for the view box.
function arc(a, b, k) {
  const ay = a.y + NH / 2, by = b.y + NH / 2;
  const gap = PITCH - NW, j = ((k % 3) - 1) * 3; // j: a small shift, so runs down one gap stay apart
  if (b.col === a.col + 1) {
    const x1 = a.x + NW, x2 = b.x - 1, c = (x2 - x1) / 2;
    return { d: `M${x1} ${ay}C${x1 + c} ${ay} ${x2 - c} ${by} ${x2} ${by}`, top: 0 };
  }
  if (b.col === a.col) {
    const x = a.x + NW, c = Math.min(26, 12 + Math.abs(by - ay) / 6);
    return { d: `M${x} ${ay}C${x + c} ${ay} ${x + c} ${by} ${x + 1} ${by}`, top: 0 };
  }
  if (b.col === a.col - 1) {
    const g = a.x - gap / 2 + j;
    return { d: ortho([[a.x, ay], [g, ay], [g, by], [b.x + NW + 1, by]]), top: 0 };
  }
  const fwd = b.col > a.col, lane = -8 - 8 * k;
  const g1 = (fwd ? a.x + NW + gap / 2 : a.x - gap / 2) + j, g2 = (fwd ? b.x - gap / 2 : b.x + NW + gap / 2) + j;
  return { d: ortho([[fwd ? a.x + NW : a.x, ay], [g1, ay], [g1, lane], [g2, lane], [g2, by], [fwd ? b.x - 1 : b.x + NW + 1, by]]), top: lane };
}
function pathTab(a) {
  const p = state.path;
  if (!p || p.id !== a.id) return el("p", "Loading its path…", "muted");
  const hops = hopsOf(a);
  if (!hops.length) return el("p", "No places recorded yet: it has not got past first contact.", "muted");
  const dropped = Math.max(0, Math.floor(Number(p.dropped)) || 0);
  const num = (i) => (i ? i + 1 + dropped : 1); // its order of first reach over the whole path
  const here = lc(a.last && a.last.world);
  const worlds = pathWorlds(a);
  const v = pathWorld(a);
  const isNow = (h) => !!a.at && lc(h.world) === here && lc(hopAt(h).node) === lc(a.at.node);

  // the places this company's part of the path reached, and the node each counts on
  const vw = view(v, true);
  const hv = hops.map((h, i) => ({ h, i })).filter(({ h }) => lc(h.world) === v);
  const ids = new Map();
  for (const { h, i } of hv) ids.set(i, place(vw, hopAt(h), i));
  const ring = here === v && a.at && a.at.node ? place(vw, a.at, Infinity) : "";
  vw.keep = ring;
  const inV = new Map();
  for (const { h, i } of hv) if (!inV.has(lc(h.node))) inV.set(lc(h.node), ids.get(i));
  if (v) for (const { h } of hv) { // gateway hosts in the parent company it came through
    const f = lc(h.from);
    if (f && !inV.has(f) && vw.gates.size < 4) vw.gates.set("gw:" + f, f);
  }
  const seen = new Set([...ids.values(), ...vw.gates.keys()]);
  const badge = new Map();
  for (const { i } of hv) { const id = ids.get(i); if (!badge.has(id)) badge.set(id, num(i)); }
  const live = new Set(["internet", "wayin"]); // where it came from, and role and pod nodes over hosts it reached: neither reached nor dim
  for (const [, m] of vw.maze) live.add("maze:" + m.role);
  if (vw.pods.size) live.add("pods");
  const cols = columns(vw);
  const d = drawCols(cols, { path: true, seen, badge, ring, live });

  // the moves: solid where La Brea knows where it came from, dashed to the next place in time
  const edges = new Map();
  let prev = v ? (vw.gates.size ? "" : "wayin") : "internet";
  for (const { h, i } of hv) {
    const to = ids.get(i);
    if (!d.pos.has(to)) continue; // past a crowded column's cap: in the list only
    const f = lc(h.from);
    let src = "", known = false;
    if (h.kind === "world") {
      const g = gateOf(hops, lc(h.node));
      if (g && inV.has(g)) { src = inV.get(g); known = true; }
    } else if (f && inV.has(f)) { src = inV.get(f); known = true; }
    else if (f && vw.gates.has("gw:" + f)) { src = "gw:" + f; known = true; }
    if (!src) src = prev;
    const k = src + ">" + to;
    if (src && src !== to && d.pos.has(src) && !(edges.has(k) && !edges.get(k).seq)) edges.set(k, { from: src, to, seq: !known });
    prev = to;
  }
  let top = 0, over = 0;
  const lines = svg("g");
  for (const e of edges.values()) {
    const p1 = d.pos.get(e.from), p2 = d.pos.get(e.to);
    const r = arc(p1, p2, over);
    if (p2.col !== p1.col && p2.col !== p1.col + 1) over++; // the next long move gets its own lane
    top = Math.min(top, r.top);
    lines.append(svg("path", { d: r.d, "marker-end": e.seq ? "url(#p-seq)" : "url(#p-arr)" }, e.seq ? "edge seq" : "edge"));
  }
  const defs = svg("defs");
  for (const [id, cls] of [["p-arr", "arr"], ["p-seq", "arr seq"]]) {
    const m = svg("marker", { id, viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 6, markerHeight: 6, orient: "auto" });
    m.append(svg("path", { d: "M0 0L10 5L0 10z" }, cls));
    defs.append(m);
  }
  const names = labels(cols);
  const pic = svg("svg", { role: "img", "aria-labelledby": "path-t path-d", "aria-describedby": "path-list" }, "map");
  pic.append(svg("title", { id: "path-t" }, undefined, "Path of adversary " + a.id + " in " + worldName(v)),
    svg("desc", { id: "path-d" }, undefined, hv.length + (hv.length === 1 ? " place" : " places") + " reached in " + worldName(v) +
      (ring && names.has(ring) ? "; it is at " + names.get(ring) + " now" : "") + ". The list below gives every place in order."),
    defs, lines, ...d.parts);
  size(pic, d.w, Math.min(0, Math.floor(top) - 8), d.h);

  // summary
  const tiers = hops.map(hopAt).filter((x) => x.zone === "maze").map((x) => Number(x.tier) || 0);
  const chain = mazeChain(hops);
  const depth = Math.max(Number(a.depth) || 0, ...worlds.map((w) => (MAP.byId.get(w) || {}).depth || 0));
  const out = [kv([
    ["Now", a.at && a.at.node ? placeLabel(a.at, here) + " (" + zoneText(a.at, here) + ") in " + worldName(here) : "Not seen past first contact"],
    ["Places reached", String(hops.length + dropped)],
    ["Deepest maze tier", tiers.length ? Math.max(...tiers) + " of 4" : ""],
    ["Longest maze chain", chain ? chain + (chain === 1 ? " hop" : " hops") + " from a company server" : ""],
    ["Companies", worlds.length > 1 ? worlds.map(worldName).join(" › ") + " (depth " + depth + ")" : ""],
  ])];
  if (worlds.length > 1) { // one button per company on its path; the pressed one is drawn
    const nav = el("nav", undefined, "crumbs");
    nav.setAttribute("aria-label", "Companies on its path");
    worlds.forEach((w, k) => {
      if (k) {
        const s = el("span", (MAP.byId.get(w) || {}).parent === worlds[k - 1] ? "›" : "·", "muted");
        s.setAttribute("aria-hidden", "true");
        nav.append(s);
      }
      const b = el("button", worldName(w));
      b.type = "button";
      b.dataset.k = w;
      b.setAttribute("aria-pressed", String(w === v));
      b.onclick = () => { state.pathWorld = w; render(state.s); };
      nav.append(b);
    });
    out.push(nav);
  }
  const box = el("div", undefined, "scroll");
  box.append(pic);
  out.push(box);
  if (dropped) out.push(el("p", "+" + dropped + " earlier places not kept (the path keeps the first and the 31 latest).", "note"));
  out.push(el("p", "A solid outline is a place it reached, numbered in the order it first got there; a dashed outline is one it did not reach. " +
    "The ring and the word now mark where it is now. A solid arrow is a move La Brea knows; a dashed arrow only leads to the next place in time.", "note"));

  // every place, in order, as text
  const ol = el("ol", undefined, "hops");
  ol.id = "path-list";
  hops.forEach((h, i) => {
    const li = el("li");
    li.value = num(i);
    const at = hopAt(h), w = lc(h.world);
    const name = placeLabel(at, w);
    li.append(el("code", name + (h.kind !== "host" && h.node && lc(h.node) !== lc(name) ? " (" + h.node + ")" : "")));
    const bits = [zoneText(at, w)];
    if (worlds.length > 1) bits.push("in " + worldName(w));
    if (h.from) bits.push("from " + h.from);
    if (h.via) bits.push("via " + h.via);
    if (h.first) bits.push("first " + when(h.first));
    if (h.n > 1) bits.push("×" + h.n);
    li.append(document.createTextNode(" " + bits.filter(Boolean).join(" · ")));
    if (isNow(h)) li.append(el("strong", " (now)"));
    ol.append(li);
  });
  out.push(ol);
  return out;
}
