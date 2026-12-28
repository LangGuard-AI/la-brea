// The status page's sort functions, run under node by TestAdminSortJS (admin_sort_test.go). The test
// puts admin/sort.js (as the page serves it) before this part, then COLS: each sortable table's
// columns as index.html lists them.
const assert = require("node:assert/strict");
let passed = 0;
function check(name, fn) {
  try {
    fn();
    passed++;
  } catch (e) {
    console.error("FAIL " + name);
    throw e;
  }
}
const ord = (type, vals, dir) => sortRows(vals, (v) => v, type, dir || "asc");

check("numbers sort by value, empty values last", () => {
  assert.deepEqual(ord("num", [10, 9, "100", 2.5, null, "", 0, undefined, "x"]), [0, 2.5, 9, 10, "100", null, "", undefined, "x"]);
  assert.deepEqual(ord("num", [1, null, 3, 2], "desc"), [3, 2, 1, null]);
});

check("times sort by time", () => {
  const vals = ["2026-12-24T10:00:00Z", "2026-12-24T09:59:59.5Z", "", "not a time", "2026-12-24T10:30:00+01:00"];
  assert.deepEqual(ord("time", vals), ["2026-12-24T10:30:00+01:00", "2026-12-24T09:59:59.5Z", "2026-12-24T10:00:00Z", "", "not a time"]);
  assert.deepEqual(ord("time", vals, "desc"), ["2026-12-24T10:00:00Z", "2026-12-24T09:59:59.5Z", "2026-12-24T10:30:00+01:00", "", "not a time"]);
});

check("addresses sort by address: IPv4 before IPv6, text after addresses", () => {
  const vals = ["203.0.113.9", "198.51.100.10", "", "198.51.100.9", "2001:db8::10", "not-an-address", "2001:db8::9",
    "::ffff:192.0.2.1", "192.0.2.200", "2001:db8:0:0:0:0:0:a", "2001:DB8::B"];
  assert.deepEqual(ord("ip", vals), ["::ffff:192.0.2.1", "192.0.2.200", "198.51.100.9", "198.51.100.10", "203.0.113.9",
    "2001:db8::9", "2001:db8:0:0:0:0:0:a", "2001:DB8::B", "2001:db8::10", "not-an-address", ""]);
});

check("listener addresses and CIDRs sort by address, then prefix, then port", () => {
  const vals = ["192.0.2.10:8080", "[2001:db8::1]:22", ":5173", "192.0.2.10:443", ":22", "198.51.100.0/24", "198.51.100.0/23",
    "2001:db8::/32", "192.0.2.10", "[2001:db8::1]:3389"];
  assert.deepEqual(ord("ip", vals), [":22", ":5173", "192.0.2.10", "192.0.2.10:443", "192.0.2.10:8080", "198.51.100.0/23",
    "198.51.100.0/24", "2001:db8::/32", "[2001:db8::1]:22", "[2001:db8::1]:3389"]);
});

check("what is not an address is text", () => {
  for (const s of ["192.0.2.256", "1.2.3", "2001:db8::1::2", "2001:db8:1:2:3:4:5:6:7", "192.0.2.1/33", "2001:db8::/129", "x".repeat(80) + "::1", "gggg::1"]) {
    assert.equal(ipKey(s), null, s);
  }
  assert.deepEqual(ipKey("::ffff:192.0.2.1"), ipKey("192.0.2.1"));
  assert.deepEqual(ipKey("2001:db8::1%eth0"), ipKey("2001:db8::1"));
});

check("stage sorts by stage order", () => {
  assert.deepEqual(ord("stage", [3, 0, "2 · Code execution", null, 5, 1]), [0, 1, "2 · Code execution", 3, 5, null]);
});

check("text sorts without regard to case", () => {
  assert.deepEqual(ord("text", ["b", "A", "B", "a"]), ["A", "a", "b", "B"]);
  assert.deepEqual(ord("text", ["beta", "Alpha", "alpha2", "ALPHA10", "", "gamma", "   "]), ["Alpha", "alpha2", "ALPHA10", "beta", "gamma", "", "   "]);
  assert.deepEqual(ord("text", ["b", "", "a", "c"], "desc"), ["c", "b", "a", ""]);
});

check("a text key reads only the first SORT_TEXT_MAX characters", () => {
  const a = "x".repeat(SORT_TEXT_MAX) + "b", b = "x".repeat(SORT_TEXT_MAX) + "a";
  assert.deepEqual(ord("text", [a, b]), [a, b]);
  assert.deepEqual(ord("text", ["x".repeat(SORT_TEXT_MAX - 1) + "b", "x".repeat(SORT_TEXT_MAX - 1) + "a"]), ["x".repeat(SORT_TEXT_MAX - 1) + "a", "x".repeat(SORT_TEXT_MAX - 1) + "b"]);
});

check("descending is the exact reverse of ascending, ties included", () => {
  const evs = [{ id: 1, ts: "2026-12-24T10:00:00Z" }, { id: 2, ts: "2026-12-24T10:00:01Z" }, { id: 3, ts: "2026-12-24T10:00:01Z" }];
  const [type, fn] = SORTS.events.time;
  assert.deepEqual(sortRows(evs, fn, type, "asc").map((e) => e.id), [1, 2, 3]);
  assert.deepEqual(sortRows(evs, fn, type, "desc").map((e) => e.id), [3, 2, 1]);
});

check("a click sorts ascending, a second click descending", () => {
  let s = nextSort(null, "seen");
  assert.deepEqual(s, { col: "seen", dir: "asc" });
  s = nextSort(s, "seen");
  assert.deepEqual(s, { col: "seen", dir: "desc" });
  s = nextSort(s, "seen");
  assert.deepEqual(s, { col: "seen", dir: "asc" });
  assert.deepEqual(nextSort({ col: "seen", dir: "desc" }, "id"), { col: "id", dir: "asc" });
});

check("each table's sort is saved apart, and a bad saved sort is ignored", () => {
  const m = new Map();
  const st = { getItem: (k) => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, String(v)) };
  const cols = (t) => Object.keys(SORTS[t]);
  saveSort(st, "adv", { col: "seen", dir: "desc" });
  saveSort(st, "events", { col: "time", dir: "asc" });
  assert.deepEqual(loadSort(st, "adv", cols("adv")), { col: "seen", dir: "desc" });
  assert.deepEqual(loadSort(st, "events", cols("events")), { col: "time", dir: "asc" });
  assert.equal(loadSort(st, "wl", cols("wl")), null);
  for (const bad of ["{not json", "[]", "7", JSON.stringify({ col: "__proto__", dir: "asc" }), JSON.stringify({ col: "gone", dir: "asc" }),
    JSON.stringify({ col: "seen", dir: "up" })]) {
    m.set("labrea.sort.adv", bad);
    assert.equal(loadSort(st, "adv", cols("adv")), null, bad);
  }
  const refuses = { getItem() { throw new Error("storage refused"); }, setItem() { throw new Error("storage refused"); } };
  assert.equal(loadSort(refuses, "adv", cols("adv")), null);
  saveSort(refuses, "adv", { col: "id", dir: "asc" });
});

check("grouped rows keep the sorted order inside each group, and groups follow their first row", () => {
  const rows = [{ id: "a", g: "x", n: 3 }, { id: "b", g: "y", n: 5 }, { id: "c", g: "x", n: 9 }, { id: "d", g: "z", n: 1 }];
  const s = sortRows(rows, (r) => r.n, "num", "desc");
  assert.deepEqual(s.map((r) => r.id), ["c", "b", "a", "d"]);
  assert.deepEqual(groupRows(s, (r) => r.g).map((r) => r.id), ["c", "a", "b", "d"]);
});

check("every sortable header has a column in SORTS, and every column a header", () => {
  assert.deepEqual(Object.keys(SORTS).sort(), Object.keys(COLS).sort());
  for (const [table, cols] of Object.entries(COLS)) {
    assert.deepEqual(Object.keys(SORTS[table]).sort(), cols.slice().sort(), table);
    for (const [col, spec] of Object.entries(SORTS[table])) {
      assert.ok(["num", "time", "ip", "stage", "text"].includes(spec[0]), table + "." + col);
      assert.equal(typeof spec[1], "function", table + "." + col);
    }
  }
});

check("the adversary table's columns", () => {
  const advs = [
    { id: "b2", ips: ["198.51.100.10"], stage: 3, last_seen: "2026-12-24T10:00:00Z", slowed_ms: null, steps: 4, issued: 0, model_calls: 0, last: { cmd: "uname -a" } },
    { id: "A1", ips: ["198.51.100.9", "203.0.113.4"], stage: 1, last_seen: "2026-12-24T11:00:00Z", slowed_ms: 2500, steps: 12, issued: 2, model_calls: 1 },
    { id: "c3", ips: ["2001:db8::1"], stage: 5, last_seen: "2026-12-24T09:00:00Z", slowed_ms: 900, steps: 0, issued: 1, model_calls: 0, last: { cmd: "Get-ChildItem" } },
  ];
  const by = (col, dir, ctx) => {
    const [type, fn] = SORTS.adv[col];
    return sortRows(advs, (a) => fn(a, ctx || {}), type, dir).map((a) => a.id);
  };
  assert.deepEqual(by("id", "asc"), ["A1", "b2", "c3"]);
  assert.deepEqual(by("addr", "asc"), ["A1", "b2", "c3"]);
  assert.deepEqual(by("addr", "desc"), ["c3", "b2", "A1"]);
  assert.deepEqual(by("stage", "desc"), ["c3", "b2", "A1"]);
  assert.deepEqual(by("seen", "desc"), ["A1", "b2", "c3"]);
  assert.deepEqual(by("slowed", "asc"), ["c3", "A1", "b2"]);
  assert.deepEqual(by("slowed", "desc"), ["A1", "c3", "b2"]);
  assert.deepEqual(by("cmd", "asc"), ["c3", "b2", "A1"]);
  assert.deepEqual(by("steps", "asc"), ["c3", "b2", "A1"]);
  assert.deepEqual(by("issued", "desc"), ["A1", "c3", "b2"]);
  assert.deepEqual(by("model", "desc"), ["A1", "c3", "b2"]);
  assert.deepEqual(by("status", "asc", { active: new Set([advs[2]]) }), ["c3", "b2", "A1"]);
});

check("the networks and credentials tables' columns", () => {
  const run = (table, col, rows, dir) => {
    const [type, fn] = SORTS[table][col];
    return sortRows(rows, (r) => fn(r, {}), type, dir);
  };
  const nets = [
    { as: 64501, name: "EXAMPLE-CLOUD", country: "ZZ", advs: new Set(["a"]), ips: new Set(["198.51.100.1", "198.51.100.2"]), stage: 2, seen: "2026-12-24T10:00:00Z" },
    { as: 0, name: "", country: "", advs: new Set(["b", "c"]), ips: new Set(["192.0.2.1"]), stage: 0, seen: "2026-12-24T09:00:00Z" },
    { as: 64496, name: "EXAMPLE-NET", country: "ZZ", advs: new Set(["d", "e", "f"]), ips: new Set(["203.0.113.1"]), stage: 4, seen: "2026-12-24T11:00:00Z" },
  ];
  assert.deepEqual(run("asn", "as", nets, "asc").map((r) => r.as), [64496, 64501, 0]); // no AS known: last either way
  assert.deepEqual(run("asn", "as", nets, "desc").map((r) => r.as), [64501, 64496, 0]);
  assert.deepEqual(run("asn", "advs", nets, "desc").map((r) => r.as), [64496, 0, 64501]);
  assert.deepEqual(run("asn", "addrs", nets, "desc").map((r) => r.as), [64501, 64496, 0]); // a tie: descending is the exact reverse
  assert.deepEqual(run("asn", "stage", nets, "desc").map((r) => r.as), [64496, 64501, 0]);
  assert.deepEqual(run("asn", "seen", nets, "asc").map((r) => r.as), [0, 64501, 64496]);
  const creds = [
    { realm: "ssh", user: "root", password: "Winter2026!", ok: false, n: 4, last: "2026-12-24T10:00:00Z" },
    { realm: "ad", user: "adm.k.ito", nt_hash: "31d6cfe0d16ae931b73c59d7e0c089c0", ok: true, n: 1, last: "2026-12-24T11:00:00Z" },
    { realm: "drupal", user: "admin", ok: false, n: 2, last: "2026-12-24T09:00:00Z" },
  ];
  assert.deepEqual(run("creds", "secret", creds, "asc").map((c) => c.realm), ["ad", "ssh", "drupal"]); // an empty password last
  assert.deepEqual(run("creds", "result", creds, "asc").map((c) => c.realm), ["ad", "ssh", "drupal"]);
  assert.deepEqual(run("creds", "tries", creds, "desc").map((c) => c.realm), ["ssh", "drupal", "ad"]);
  assert.deepEqual(run("creds", "last", creds, "desc").map((c) => c.realm), ["ad", "ssh", "drupal"]);
  assert.deepEqual(run("creds", "user", creds, "asc").map((c) => c.realm), ["ad", "drupal", "ssh"]);
});

check("the other tables' columns", () => {
  const run = (table, col, rows, dir) => {
    const [type, fn] = SORTS[table][col];
    return sortRows(rows, (r) => fn(r, {}), type, dir);
  };
  const sinks = [["Export", { host: "collector.example.net", pending: 5, dropped: 0, spooled: 0 }], ["Webhook", null], ["Model", { host: "models.example.net (m1)" }]];
  assert.deepEqual(run("sinks", "queued", sinks, "asc").map((r) => r[0]), ["Export", "Webhook", "Model"]);
  assert.deepEqual(run("sinks", "host", sinks, "desc").map((r) => r[0]), ["Model", "Export", "Webhook"]);
  assert.deepEqual(run("sinks", "sink", sinks, "asc").map((r) => r[0]), ["Export", "Model", "Webhook"]);
  const counts = [["request", 5], ["ssh_cmd", 12], ["adversary_detected", 1]];
  assert.deepEqual(run("counts", "count", counts, "desc").map((r) => r[0]), ["ssh_cmd", "request", "adversary_detected"]);
  assert.deepEqual(run("counts", "event", counts, "asc").map((r) => r[0]), ["adversary_detected", "request", "ssh_cmd"]);
  const ls = [{ name: "web", addr: "192.0.2.10:8080" }, { name: "ssh", addr: ":22" }, { name: "dns", addr: "[2001:db8::53]:53" }];
  assert.deepEqual(run("listeners", "addr", ls, "asc").map((r) => r.name), ["ssh", "web", "dns"]);
  assert.deepEqual(run("listeners", "name", ls, "asc").map((r) => r.name), ["dns", "ssh", "web"]);
  assert.deepEqual(run("wl", "entry", ["203.0.113.9/32", "2001:db8::/48", "198.51.100.0/24"], "asc"), ["198.51.100.0/24", "203.0.113.9/32", "2001:db8::/48"]);
  const evs = [{ ts: "2026-12-24T10:00:00Z", event: "request", adversary: "b2" }, { ts: "2026-12-24T10:00:02Z", event: "ssh_cmd" }, { ts: "2026-12-24T10:00:01Z", event: "Edr", adversary: "A1" }];
  assert.deepEqual(run("events", "adversary", evs, "asc").map((e) => e.event), ["Edr", "request", "ssh_cmd"]);
  assert.deepEqual(run("events", "event", evs, "asc").map((e) => e.event), ["Edr", "request", "ssh_cmd"]);
  assert.deepEqual(run("events", "time", evs, "desc").map((e) => e.event), ["ssh_cmd", "Edr", "request"]);
});

console.log("sort tests passed: " + passed);
