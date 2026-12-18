"use strict";
// Renders /api/status every 5 s. Everything an attacker could have influenced (events, fingerprints)
// goes in through textContent, never innerHTML.
const $ = (id) => document.getElementById(id);
const ACTIVE_MS = 15 * 60 * 1000;
const TAGS = new Set(["ts", "event", "adversary", "persona", "sensor"]);

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  if (cls) e.className = cls;
  return e;
}
function row(tbody, cells) {
  const tr = el("tr");
  for (const c of cells) tr.append(c instanceof Node ? c : el("td", String(c)));
  tbody.append(tr);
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

function render(s) {
  const now = new Date(s.now);
  $("persona").textContent = s.company ? s.persona + " as " + s.company : s.persona;
  const advs = s.adversaries || [];
  const active = advs.filter((a) => now - new Date(a.last_seen) < ACTIVE_MS);
  $("t-active").textContent = compact(active.length);
  $("t-adv").textContent = compact(advs.length);
  $("t-inflight").textContent = compact(s.inflight);
  $("t-events").textContent = compact(Object.values(s.counts || {}).reduce((a, b) => a + b, 0));
  $("t-model").textContent = s.model ? compact(advs.reduce((a, x) => a + x.model_calls, 0)) : "Off";
  $("t-uptime").textContent = span(now - new Date(s.started));

  const adv = $("adv");
  adv.replaceChildren();
  for (const a of advs) {
    const on = active.includes(a);
    const st = td("");
    st.append(status(on ? "active" : "muted", on ? "●" : "○", on ? "Active" : "Idle"));
    row(adv, [td(a.id, "mono"), st, td(a.stage, "num"), td(a.steps, "num"), td(a.lures ? a.first + " via lure " + a.lures.join(", ") : a.first, "mono"),
      td(ago(a.created, now)), td(ago(a.last_seen, now)), td(a.held, "num"), td(a.issued, "num"), td(a.model_calls, "num")]);
  }
  if (!advs.length) row(adv, [Object.assign(td("No adversaries yet", "muted"), { colSpan: 10 })]);

  const ls = $("listeners");
  ls.replaceChildren();
  for (const l of s.listeners || []) row(ls, [td(l.name), td(l.addr, "mono")]);
  $("plugins").textContent = (s.plugins || []).join(", ") || "None";

  const sk = $("sinks");
  sk.replaceChildren();
  let worst = 0;
  const sinks = [["Export", s.export], ["Webhook", s.webhook]];
  if (s.model) sinks.push(["Model", { host: s.model.host + " (" + s.model.name + ")" }]);
  for (const [name, k] of sinks) {
    if (!k) { row(sk, [td(name), Object.assign(td("Not configured", "muted"), { colSpan: 5 })]); continue; }
    const c = td("");
    if (k.dropped) { c.append(status("critical", "✕", "Dropping")); worst = Math.max(worst, 2); }
    else if (k.pending > 1000 || k.spooled) { c.append(status("warning", "!", "Backlog")); worst = Math.max(worst, 1); }
    else c.append(status("good", "✓", "OK"));
    row(sk, [td(name), td(k.host, "mono"), c, td(k.pending ?? "–", "num"), td(k.dropped ?? "–", "num"), td(k.spooled ?? "–", "num")]);
  }

  const cs = $("counts");
  cs.replaceChildren();
  for (const [k, v] of Object.entries(s.counts || {}).sort((a, b) => b[1] - a[1])) row(cs, [td(k, "mono"), td(v.toLocaleString(), "num")]);

  const ev = $("events");
  ev.replaceChildren();
  for (const e of (s.events || []).slice().reverse()) {
    row(ev, [td(new Date(e.ts).toLocaleTimeString(), "time"), td(e.event, "mono"), td(e.adversary ?? "", "mono"), td(details(e), "details mono")]);
  }

  if (worst === 2) setHealth("critical", "✕", "Serving, telemetry is being dropped");
  else if (worst === 1) setHealth("warning", "!", "Serving, telemetry backlog");
  else setHealth("good", "✓", "Serving · updated " + now.toLocaleTimeString());
}

async function poll() {
  try {
    const r = await fetch("/api/status", { credentials: "same-origin" });
    if (r.status === 401) {
      $("status").hidden = true;
      $("logout").hidden = true;
      $("login").hidden = false;
      $("bad").hidden = !location.search.includes("bad=1");
      $("health").replaceChildren();
      return;
    }
    if (!r.ok) throw new Error(r.status);
    render(await r.json());
    $("login").hidden = true;
    $("status").hidden = false;
    $("logout").hidden = false;
  } catch {
    setHealth("critical", "✕", "Status unavailable, retrying");
  }
  setTimeout(poll, 5000);
}
poll();
