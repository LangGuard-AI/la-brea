# The project site

A static site for GitHub Pages, built by a small Go program (its own module, one dependency:
goldmark). `.github/workflows/pages.yml` builds it on every change and deploys it from `main`.

```
cd site
go test ./...
go run . -repo .. -out _site
python3 -m http.server -d _site 8000    # then open http://127.0.0.1:8000/
```

- `pages/*.md`: the hand-written pages (Home, Quickstart, Architecture, Deploy, LaBrea Network).
  Raw HTML is allowed in them; the architecture diagram is inline SVG.
- `docs.html` is rendered at build time from the repository's own markdown: the sections that
  `docs` in `main.go` lists, by heading. A heading that is gone fails the build.
- `layout.html` and `static/`: the page frame, the stylesheet, the logo and the favicon.

## The fingerprint check

The site is public and La Brea is a deception server, so the build refuses to publish anything that
would help someone spot a running La Brea (`rules.go`):

- `denylist.txt` lists terms and patterns: the reply floor, the status page's port and API, the
  plug-in ports, banners, emulated CVEs, internal names.
- The build adds terms from the repository itself: each persona's name, brand, partners, people and
  host names, and the plug-ins' names. A new host name is covered with no edit.
- Any IPv4 address outside 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 and loopback is a hit.

In the rendered docs, a block (a paragraph, list item, table row or code block) that holds a hit is
left out, and the build log lists each one. Then every file written is checked again, hand-written
pages too: one hit fails the build.

To publish another section, add its heading to `docs`, build, and read the page and the log. Add a
section only if it describes the operator's side. What attackers see (ports, timings, banners, the
default company, emulation limits) stays in the source. If a common word among the themed host
names drops a block it should not, add it to `denylist.txt` as `!word`.
