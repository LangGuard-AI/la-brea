// Screenshots of the status page for the website (assets/status-*.webp). The status page shows
// things the site must not publish (the persona's name, host names, internal addresses, the reply
// floor), so before each capture this replaces them in the page, then checks the page's visible
// text against denylist.txt with the build's own rules, and saves nothing if a rule is broken.
//
//   LABREA_ADMIN_TOKEN=... labrea -seed-file S -listen 127.0.0.1:18090 -admin-listen 127.0.0.1:19090 \
//     -operator-nets none   (so requests from this machine count as an attacker's)
//   (send it some requests, then)
//   node tools/status-shots.js http://127.0.0.1:19090 "$LABREA_ADMIN_TOKEN" ADVERSARY_ID
//
// Needs Playwright with Chromium (which also encodes the WebP files) and the site's bundle.
const { chromium } = require("playwright");
const { execFileSync } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");

const [base, token, adv] = process.argv.slice(2);
if (!base || !token || !adv) {
  console.error("usage: node tools/status-shots.js URL TOKEN ADVERSARY_ID");
  process.exit(2);
}
const site = path.join(__dirname, "..");
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "status-shots-"));

// Runs in the page: stop its refresh, then replace what could help spot a running La Brea.
function redact() {
  const last = setTimeout(() => {}, 0);
  for (let i = 0; i <= last; i++) { clearTimeout(i); clearInterval(i); }
  const [, persona, brand] = document.querySelector("#persona").textContent.match(/^\s*(\S+)\s+as\s+(.+?)\s*$/);
  const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const rules = [
    [new RegExp(esc(persona), "gi"), "persona"],
    [new RegExp(esc(brand) + "(pay)?", "gi"), (s) => (s[0] === s[0].toUpperCase() ? "Example" : "example")],
    // generated host names (initials, kind, two digits) become kind and a letter: RSP-DC01 is DC-A
    [/\b([A-Za-z]{2,4})-([A-Za-z][A-Za-z0-9-]*?)(\d{2})\b/g,
      (s, pre, kind, n) => (pre === pre.toUpperCase() ? kind.toUpperCase() : kind) + "-" + "JABCDEFGHI"[+n % 10]],
    [/\b10\.\d+\.(\d+)\.(\d+)(\/\d+)?/g, (s, n, h, len) => "198.51.100." + ((+n * 32 + (len ? 0 : +h % 32)) % 256) + (len ? "/27" : "")],
    [/\b127\.0\.0\.1\b/g, "203.0.113.7"],
    [/\b750ms or 1s\b/g, "1s or 2s"],
    [/\b750 ?ms\b/g, (s) => (s.includes(" ") ? "1 s" : "1s")],
    [/\b937\.5 ?ms\b/g, "1.25 s"],
    [/\bcorp\b/g, "ad"],
    // the emulated product's listener names (vcenter, vcenter-vami); the plug-in's name may stay
    [/\bvcenter\b(?!-vmdir)/gi, (s) => (s[0] === "V" ? "Appliance" : "appliance")],
    // the seep listener's usual port, in flag help and examples
    [/\b9443\b/g, "18443"],
    [/A leaked \.env/g, "A leaked config file"],
    [/CVE-\d{4}-\d{4,}/g, "a known CVE"],
  ];
  const fix = (s) => rules.reduce((t, [re, to]) => t.replace(re, to), s);
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let n; (n = walk.nextNode());) n.nodeValue = fix(n.nodeValue);
  for (const i of document.querySelectorAll("input, textarea")) {
    i.value = fix(i.value);
    if (i.placeholder) i.placeholder = fix(i.placeholder);
  }
  const svg = [...document.querySelectorAll("svg text")].map((t) => t.textContent).join("\n");
  const fields = [...document.querySelectorAll("input, textarea")].map((i) => i.value + " " + i.placeholder).join("\n");
  return document.body.innerText + "\n" + svg + "\n" + fields;
}

// Runs in the page: rename words the check found (the persona's themed server names, which a seed
// may give some servers) to server-A, server-B and so on, and return the text again.
function rename(words) {
  const fix = (s) => words.reduce((t, w, i) => t.replace(new RegExp("\\b" + w + "\\b", "gi"),
    (m) => (m === m.toUpperCase() ? "SERVER-" : "server-") + "ABCDEFGHIJ"[i % 10]), s);
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let n; (n = walk.nextNode());) n.nodeValue = fix(n.nodeValue);
  for (const i of document.querySelectorAll("input, textarea")) i.value = fix(i.value);
  const svg = [...document.querySelectorAll("svg text")].map((t) => t.textContent).join("\n");
  const fields = [...document.querySelectorAll("input, textarea")].map((i) => i.value + " " + i.placeholder).join("\n");
  return document.body.innerText + "\n" + svg + "\n" + fields;
}

// Runs in a blank page: scale the PNG src to w pixels wide and encode it as WebP at quality 0.82.
// Returns the data URL and the height.
async function toWebp({ src, w }) {
  const img = new Image();
  img.src = src;
  await img.decode();
  const h = Math.round((img.height * w) / img.width);
  const c = document.createElement("canvas");
  c.width = w;
  c.height = h;
  const x = c.getContext("2d");
  x.imageSmoothingQuality = "high";
  x.drawImage(img, 0, 0, w, h);
  return [c.toDataURL("image/webp", 0.82), h];
}

// The rules the text breaks, by the site build's own check.
function hits(text) {
  const f = path.join(tmp, "text.txt");
  fs.writeFileSync(f, text);
  const out = execFileSync("bundle", ["exec", "ruby", "-e",
    'require "jekyll"; load "_plugins/labrea.rb"; puts LaBrea::Rules.new("denylist.txt", "..").check(File.read(ARGV[0], encoding: "UTF-8"))', f],
    { cwd: site, encoding: "utf8" });
  return out.split("\n").filter(Boolean);
}

(async () => {
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 }, deviceScaleFactor: 2, colorScheme: "dark" });
  const encoder = await browser.newPage();
  await page.goto(base + "/");
  await page.fill("#token", token);
  await Promise.all([page.waitForNavigation(), page.press("#token", "Enter")]);
  const shots = [
    { name: "overview", hash: "overview", until: "#adv",
      before: async () => {
        await page.uncheck("#f-wl");
        await page.uncheck("#f-op");
        // Recent events hold issued fake credentials; the shot stops above them, so take them out
        await page.locator("#events").evaluate((e) => e.closest("section, .card").remove());
      } },
    { name: "adversary", hash: "adv/" + adv, until: "#d-path" },
    { name: "settings", hash: "settings", until: "#seep-h" },
  ];
  let failed = false;
  for (const s of shots) {
    await page.goto(base + "/#" + s.hash);
    await page.reload(); // a fresh page: the last shot stopped its timers
    await page.waitForTimeout(2500);
    if (s.before) { await s.before(); await page.waitForTimeout(800); }
    let text = await page.evaluate(redact);
    let bad = hits(text);
    const words = bad.filter((h) => /^[a-z][a-z0-9-]*$/.test(h));
    if (words.length) bad = hits((text = await page.evaluate(rename, words)));
    bad = bad.map((h) => (h.startsWith("re:") ? h + " (" + [...new Set(text.match(new RegExp(h.slice(3), "gi")))].slice(0, 5).join(", ") + ")" : h));
    if (bad.length) {
      console.error(`${s.name}: not saved, the page still shows: ${bad.join("; ")}`);
      failed = true;
      continue;
    }
    await page.evaluate(() => window.scrollTo(0, 0));
    const end = await page.locator(s.until).first().evaluate((e) => {
      const c = e.closest("section, .card") || e;
      return c.getBoundingClientRect().bottom + window.scrollY;
    });
    const png = await page.screenshot({ fullPage: true, clip: { x: 0, y: 0, width: 1280, height: Math.ceil(end + 16) } });
    const webp = path.join(site, "assets", "status-" + s.name + ".webp");
    const [data, h] = await encoder.evaluate(toWebp, { src: "data:image/png;base64," + png.toString("base64"), w: 1600 });
    if (!data.startsWith("data:image/webp;base64,")) throw new Error("this Chromium cannot encode WebP");
    fs.writeFileSync(webp, Buffer.from(data.slice(data.indexOf(",") + 1), "base64"));
    console.log(webp, h);
  }
  await browser.close();
  fs.rmSync(tmp, { recursive: true, force: true });
  process.exit(failed ? 1 : 0);
})();
