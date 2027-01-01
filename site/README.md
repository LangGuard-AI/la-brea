# The project site

The site for labrea.langguard.ai: a Jekyll site, with one plugin of its own (`_plugins/labrea.rb`).
Netlify builds and hosts it: `netlify.toml` at the repository's root sets the folder, the build
command (the tests, then the build) and the output, and `.ruby-version` here sets Ruby.
`.github/workflows/site.yml` also tests and builds it and keeps the built site as the `site`
artifact.

```
cd site
bundle install
bundle exec ruby test/labrea_test.rb
bundle exec jekyll build      # into _site/
bundle exec jekyll serve      # then open http://127.0.0.1:4000/
```

- `index.md`, `why.md`, `quickstart.md`, `architecture.md`, `docs/index.md` (the docs overview),
  `docs/deploy.md`, `docs/status-page.md`, `lures.md`, `auto-blocking/index.md`,
  `auto-blocking/aws-waf.md`, `plugins.md`, `network.md`, `404.html`: the hand-written pages. The
  home page's picture and its comparison graphics (`diff-*.html`), the architecture diagram, the
  lure and 404 seep diagrams, and the auto blocking and AWS WAF diagrams are inline SVG in
  `_includes/`.
- `netlify.toml` also holds the redirects for pages that moved: `/aws-waf/` goes to
  `/auto-blocking/aws-waf/`, `/deploy/` to `/docs/deploy/` and `/status-page/` to
  `/docs/status-page/`. The operator reference was at `/docs/` and is now at `/docs/reference/`. A
  server redirect cannot see the part of a link after `#`, so `assets/docs-anchors.js`, which only
  the docs overview loads, sends an old `/docs/#section` link on to the page that holds the section.
- Docs: every page whose URL starts with `/docs/` has the docs sidebar, from `docs_nav` in
  `_config.yml`: Overview, Deployment (`/docs/deploy/`), UI (`/docs/status-page/`) and Reference
  (`/docs/reference/`).
- `/docs/reference/` has no source file here. The plugin renders it at build time from the
  repository's own markdown: the sections that `repo_docs` in `_config.yml` lists, by heading. A
  heading that is gone fails the build.
- `{% repo_section FILE "Heading" LEVEL %}` puts one section of the repository's markdown in a
  page, rendered and filtered in the same way, with its heading at LEVEL (2 if left out). FILE is
  relative to the repository's root. `/docs/status-page/` ends with README.md's "Status page
  settings" this way. A heading that is gone fails the build.
- `_layouts/default.html` and `assets/`: the page frame, the stylesheet, the logo and the favicon.
  A page loads more scripts with `scripts:` in its front matter.
- Search and share tags: each page sets `title` and `description` in its front matter, and the
  layout makes the title, the description, the canonical link, the Open Graph and X card tags and,
  on the home page only, the JSON-LD from them. Each description must be different; the tests check
  it. `sitemap.xml` lists every HTML page, `robots.txt` names the sitemap, and `404.html` is the page
  Netlify shows for an address that does not exist. A page with `robots: noindex` (the 404 page) has
  no canonical link and is not in the sitemap.
- `assets/social-card.png` (1200x630, the picture that a shared link shows) and
  `assets/apple-touch-icon.png` (180x180) come from `tools/social-card.html` and
  `tools/apple-touch-icon.html`. To make them again, in `tools/` (the card uses the Ubuntu Sans font
  if it is installed):

  ```
  chromium --headless --hide-scrollbars --force-device-scale-factor=1 --window-size=1200,630 --screenshot=../assets/social-card.png social-card.html
  chromium --headless --hide-scrollbars --force-device-scale-factor=0.5 --window-size=360,360 --screenshot=../assets/apple-touch-icon.png apple-touch-icon.html
  ```
- `_data/stats.yml`: the two figures of the counter at the top of the home page (adversaries found,
  hours wasted). To change a figure, change it there only. The page shows the final values, and
  `assets/counter.js` counts up to them. With reduced motion, the values do not move.
- `_config.yml` also holds the nav.

## The fingerprint check

The site is public and La Brea is a deception server, so the build refuses to publish anything that
would help someone spot a running La Brea:

- `denylist.txt` lists terms and patterns: the reply floor, the status page's port and API, the
  plug-in ports, banners, emulated CVEs, internal names.
- The plugin adds terms from the repository itself: each persona's name, brand, partners, people
  and host names, and the plug-ins' names. A new host name is covered with no edit.
- Any IPv4 address outside 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 and loopback is a hit.

In `/docs/reference/` and in each `repo_section`, a block (a paragraph, list item, table row or
code block) that holds a hit is left out, and the build log lists each one. After the build, every
file written is checked again, the hand-written pages too. One hit fails the build and deletes
`_site/`, so nothing is left to publish by mistake.

To publish another section, add its heading to `repo_docs` (or a `repo_section` tag to a page),
build, and read the page and the log.
Add a section only if it describes the operator's side. What attackers see (ports, timings,
banners, the default company, emulation limits) stays in the source. If a common word among the
themed host names drops a block it should not, add it to `denylist.txt` as `!word`.

The site's own domain is in `_config.yml` (`url`). Only the head tags, `sitemap.xml` and `robots.txt`
print it, because the canonical link, the share card and the sitemap need absolute URLs
(`absolute_url`). `denylist.txt` refuses other internal names, the company's included. The only
exceptions are the brand, the site's own URLs, the source repository's URL, the demo page that the
Protect Me Now button opens, and the publisher (LangGuard, https://langguard.ai) in the home page's
JSON-LD. Keep links in the pages relative (`relative_url`).
