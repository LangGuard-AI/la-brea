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

- `index.md`, `quickstart.md`, `architecture.md`, `deploy.md`, `status-page.md`, `lures.md`,
  `auto-blocking/index.md`, `auto-blocking/aws-waf.md`, `plugins.md`, `network.md`: the
  hand-written pages. The home page's picture and its comparison graphics (`diff-*.html`), the
  architecture diagram, the lure and 404 seep diagrams, and the auto blocking and AWS WAF diagrams
  are inline SVG in `_includes/`.
- `netlify.toml` also holds the redirects for pages that moved: `/aws-waf/` goes to
  `/auto-blocking/aws-waf/`.
- `/docs/` has no source file here. The plugin renders it at build time from the repository's own
  markdown: the sections that `repo_docs` in `_config.yml` lists, by heading. A heading that is
  gone fails the build.
- `_layouts/default.html` and `assets/`: the page frame, the stylesheet, the logo and the favicon.
  A page loads more scripts with `scripts:` in its front matter.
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

In `/docs/`, a block (a paragraph, list item, table row or code block) that holds a hit is left
out, and the build log lists each one. After the build, every file written is checked again, the
hand-written pages too. One hit fails the build and deletes `_site/`, so nothing is left to publish
by mistake.

To publish another section, add its heading to `repo_docs`, build, and read the page and the log.
Add a section only if it describes the operator's side. What attackers see (ports, timings,
banners, the default company, emulation limits) stays in the source. If a common word among the
themed host names drops a block it should not, add it to `denylist.txt` as `!word`.

The site's own domain is in `_config.yml` (`url`) but no page prints it: `denylist.txt` refuses
internal names, the company's included. The only exceptions are the brand, the source repository's
URL and the demo page that the Protect Me Now button opens. Keep links relative (`relative_url`).
