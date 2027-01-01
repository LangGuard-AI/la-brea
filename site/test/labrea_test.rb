require "minitest/autorun"
require "minitest/mock"
require "jekyll"
require "tmpdir"
require "uri"
require_relative "../_plugins/labrea"

class LaBreaTest < Minitest::Test
  RULES = LaBrea::Rules.new(File.expand_path("../denylist.txt", __dir__), File.expand_path("../..", __dir__))

  def test_rules
    ["listens on 10.0.2.10", "a floor of 750ms", "port 9090", "see BWP-WEB01",
     "the brindlewoodpay.co.uk site", "CVE-2026-123456", "Server: Microsoft-IIS/10.0", "FIN-FS03",
     "the LangGuard gateway", "https://langguard.ai/pricing/"].each do |bad|
      refute_empty RULES.check(bad), bad
    end
    ["curl http://127.0.0.1:8080/", "from 203.0.113.10 and 198.51.100.7", "a corporate network",
     "30,000 relationships", "SHA-256 and P-256", "Go 1.24.7", "La Brea by LangGuard",
     "github.com/LangGuard-AI/la-brea", '<a href="https://langguard.ai/demo/">Protect Me Now</a>'].each do |ok|
      assert_empty RULES.check(ok), ok
    end
  end

  def test_delimit
    f = Object.new.extend(LaBrea::Filters)
    { 0 => "0", 999 => "999", 1479 => "1,479", 1_234_567 => "1,234,567", "2500" => "2,500" }.each do |n, want|
      assert_equal want, f.delimit(n), n.inspect
    end
  end

  def test_section
    src = "# Top\n## A\nkeep\n```\n# not a heading\n```\n### Sub\nalso\n## B\nno\n"
    assert_equal "## A\nkeep\n```\n# not a heading\n```\n### Sub\nalso", LaBrea::Docs.section(src, "A")
    assert_raises(ArgumentError) { LaBrea::Docs.section(src, "Gone") }
  end

  def test_filter
    src = "- fine\n- the admin page on 9090\n\n| Group | Flag |\n|---|---|\n| Core | `-floor` (default `750ms`) |\n| | `-listen` |\n\nSee [the maze](#the-maze).\n"
    doc = Kramdown::Document.new(src, input: "GFM")
    assert_equal 2, LaBrea::Docs.filter(doc.root, RULES).size
    LaBrea::Docs.unlink(doc.root)
    out = doc.to_html
    ["fine", "<td>Core</td>", "See the maze."].each { |want| assert_includes out, want }
    assert_empty RULES.check_html(out)
  end

  HOME = File.expand_path("../index.md", __dir__)
  INCLUDES = File.expand_path("../_includes", __dir__)
  TILES = ["Slow on purpose", "Remembers each bot", "Model last, not first", "Nothing gets out",
           "Finds who is after you", "Threat intel built in"].freeze

  def test_home_different
    src = File.read(HOME, encoding: "UTF-8")
    assert_includes src, '<h2 id="what-makes-la-brea-different">What makes La Brea different</h2>'
    refute_match(/^## What it does\s*$/, src)
    ["## How it stays safe", "## Who it's for"].each { |h| assert_includes src, "\n#{h}\n", h }
    (["A typical honeypot stack", "La Brea"] + TILES).each { |t| assert_includes src, "<h3>#{t}</h3>", t }
    assert_includes src, ">Hard to tell from a real company</h3>"
    rows = src.scan(%r{<tr><th scope="row">[^<]+</th><td class="diff-often">Often</td><td class="diff-avoided">Avoided</td></tr>})
    assert_equal 8, rows.size
    # a keyboard user can scroll the table box on a narrow screen
    assert_includes src, '<div class="diff-scroll" tabindex="0" role="region" aria-labelledby="hard-to-tell-from-a-real-company">'
    assert_empty RULES.check_html(src)
  end

  # The section's pictures: inline, nothing loaded from elsewhere, and each one named or hidden.
  def test_home_graphics
    files = File.read(HOME, encoding: "UTF-8").scan(/\{% include (diff-[\w-]+\.html)/).flatten.uniq
    assert_equal 9, files.size
    files.each do |f|
      html = File.read(File.join(INCLUDES, f), encoding: "UTF-8")
      refute_match(/<img|<image|(?:href|src)="(?:https?:)?\/\//, html, f)
      html.scan(/<svg\b[^>]*>/).each do |tag|
        assert tag.include?('aria-hidden="true"') || (tag.include?('role="img"') && tag.match?(/aria-label="[^"]+"/)), "#{f}: #{tag}"
      end
      assert_empty RULES.check_html(html), f
    end
  end

  # The site's own URLs and the publisher in the home page's JSON-LD pass; any other LangGuard mention
  # still fails.
  def test_rules_site_urls
    ['<link rel="canonical" href="https://labrea.langguard.ai/quickstart/">', "Sitemap: https://labrea.langguard.ai/sitemap.xml",
     '"publisher": {"@type": "Organization", "name": "LangGuard", "url": "https://langguard.ai"}'].each do |ok|
      assert_empty RULES.check(ok), ok
    end
    ["LangGuard", '"name": "LangGuard gateway"', '"url": "https://langguard.ai/pricing/"', "labrea.langguard.ai"].each do |bad|
      refute_empty RULES.check(bad), bad
    end
  end

  # The search and share tests read the site as built once, into a temporary folder.
  SITE = File.expand_path("..", __dir__)
  URL = YAML.safe_load_file(File.join(SITE, "_config.yml"))["url"]

  def self.built
    @built ||= begin
      require "tmpdir"
      dest = Dir.mktmpdir("labrea-site-")
      Minitest.after_run { FileUtils.rm_rf(dest) }
      Jekyll.logger.log_level = :error
      Jekyll::Site.new(Jekyll.configuration("source" => SITE, "destination" => dest, "disable_disk_cache" => true)).process
      dest
    end
  end

  # Each built page's URL and HTML.
  def pages
    dest = self.class.built
    Dir.glob(File.join(dest, "**", "*.html")).sort.to_h do |f|
      ["/" + f.delete_prefix("#{dest}/").delete_suffix("index.html"), File.read(f, encoding: "UTF-8")]
    end
  end

  def meta(html, key)
    v = html[/<meta (?:name|property)="#{Regexp.escape(key)}" content="([^"]*)">/, 1]
    v && CGI.unescapeHTML(v)
  end

  def noindex?(html) = meta(html, "robots").to_s.include?("noindex")

  def test_seo_head
    card = "#{URL}/assets/social-card.png"
    pages.each do |url, html|
      title = html[%r{<title>([^<]+)</title>}, 1]
      refute_nil title, url
      assert_operator CGI.unescapeHTML(title).length, :<=, 65, "#{url}: title too long"
      desc = meta(html, "description").to_s
      refute_empty desc, url
      assert_operator desc.length, :<=, 160, "#{url}: description too long"
      assert_equal url == "/" ? "website" : "article", meta(html, "og:type"), url
      assert_equal CGI.unescapeHTML(title), meta(html, "og:title"), url
      assert_equal desc, meta(html, "og:description"), url
      assert_equal card, meta(html, "og:image"), url
      assert_equal card, meta(html, "twitter:image"), url
      assert_equal "summary_large_image", meta(html, "twitter:card"), url
      refute_empty meta(html, "og:image:alt").to_s, url
      canonical = html[/<link rel="canonical" href="([^"]+)">/, 1]
      if noindex?(html)
        assert_nil canonical, url
      else
        assert_equal URL + url, canonical, url
        assert_equal canonical, meta(html, "og:url"), url
      end
      assert_equal url == "/" ? 1 : 0, html.scan("application/ld+json").size, url
    end
    data = JSON.parse(pages["/"][%r{<script type="application/ld\+json">(.*?)</script>}m, 1])
    assert_equal "#{URL}/", data["url"]
    assert_equal({ "@type" => "Organization", "name" => "LangGuard", "url" => "https://langguard.ai" }, data["publisher"])
  end

  def test_seo_unique
    { "title" => ->(h) { h[%r{<title>([^<]+)</title>}, 1] }, "description" => ->(h) { meta(h, "description") } }.each do |what, get|
      dup = pages.group_by { |_, h| get.(h) }.select { |_, v| v.size > 1 }.map { |t, v| "#{v.map(&:first).join(', ')}: #{t}" }
      assert_empty dup, "pages with the same #{what}"
    end
  end

  def test_seo_sitemap
    locs = File.read(File.join(self.class.built, "sitemap.xml")).scan(%r{<loc>([^<]+)</loc>}).flatten
    want = pages.reject { |_, h| noindex?(h) }.keys.map { |u| URL + u }
    assert_equal want.sort, locs.sort
    assert_includes locs, "#{URL}/docs/"
    assert_includes locs, "#{URL}/docs/reference/"
    refute_includes locs, "#{URL}/404.html"
  end

  def test_seo_robots
    lines = File.readlines(File.join(self.class.built, "robots.txt"), chomp: true)
    assert_includes lines, "User-agent: *"
    assert_includes lines, "Sitemap: #{URL}/sitemap.xml"
  end

  def test_seo_images
    { "social-card.png" => [1200, 630], "apple-touch-icon.png" => [180, 180] }.each do |f, size|
      png = File.binread(File.join(SITE, "assets", f))
      assert_equal "\x89PNG\r\n\x1a\n".b, png[0, 8], f
      assert_equal size, png[16, 8].unpack("NN"), f
    end
    assert_operator File.size(File.join(SITE, "assets", "social-card.png")), :<, 300 * 1024
  end

  # The repo_section tag and the operator reference share Docs.build: the same filter, the same
  # unlinking, headings moved to the level asked for. A heading that is gone fails.
  def test_repo_section
    Dir.mktmpdir do |root|
      File.write(File.join(root, "X.md"), "# Top\n## Sec\nkeep this\n\n- fine\n- the admin page on 9090\n\n### Sub\nSee [the maze](#the-maze).\n## Next\nnot this\n")
      html, dropped = LaBrea::Docs.build(root, [{ "file" => "X.md", "sections" => ["Sec"] }], RULES, top: 3)
      assert_equal 1, dropped.size
      ['<h3 id="sec">Sec</h3>', '<p class="source"><em>Source: <code>X.md</code></em></p>', "<p>keep this</p>",
       "<li>fine</li>", '<h4 id="sub">Sub</h4>', "<p>See the maze.</p>"].each { |want| assert_includes html, want }
      refute_includes html, "not this"
      assert_empty RULES.check_html(html)

      site = Struct.new(:source, :config).new(SITE, { "repo_root" => root })
      render = ->(tag) { Liquid::Template.parse(tag).render!({}, registers: { site: site }) }
      LaBrea.stub(:rules, RULES) do
        assert_equal %(<div class="repo-doc">\n#{html}</div>\n), render.(%({% repo_section X.md "Sec" 3 %}))
        assert_includes render.(%({% repo_section X.md "Sec" %})), '<h2 id="sec">Sec</h2>'
        e = assert_raises(RuntimeError) { render.(%({% repo_section X.md "Gone" %})) }
        assert_includes e.message, "no section"
      end
    end
    assert_raises(Liquid::SyntaxError) { Liquid::Template.parse(%({% repo_section X.md Sec %})) }
  end

  NAV = [["/", "Home"], ["/why/", "Why"], ["/quickstart/", "Quickstart"], ["/docs/", "Docs"], ["/architecture/", "Architecture"],
         ["/lures/", "Lures"], ["/auto-blocking/", "Auto Blocking"], ["/plugins/", "Plug-ins"], ["/network/", "LaBrea Network"]].freeze

  # Why comes right after Home, before Quickstart. Deploy and Status page are under Docs.
  def test_nav
    assert_equal NAV, YAML.safe_load_file(File.join(SITE, "_config.yml"))["nav"].map { |n| [n["url"], n["title"]] }
    pages.each do |url, html|
      nav = html[%r{<nav class="wrap" aria-label="Site">(.*?)</nav>}m, 1]
      refute_nil nav, url
      assert_equal NAV, nav.scan(%r{<a href="([^"]+)"[^>]*>([^<]+)</a>}), url
    end
  end

  def test_home_buttons
    cta = pages["/"][%r{<div class="cta">(.*?)</div>}m, 1]
    assert_equal [["btn", "/why/", "Why"], ["btn primary", "/quickstart/", "Quickstart"], ["btn", "/architecture/", "How it works"]],
                 cta.scan(%r{<a class="([^"]+)" href="([^"]+)">([^<]+)</a>})
  end

  DOCS = %w[/docs/ /docs/deploy/ /docs/status-page/ /docs/reference/].freeze

  # Every docs page has the docs sidebar with its own link marked, and Docs marked in the nav. No
  # other page has the sidebar.
  def test_docs_sidebar
    DOCS.each { |u| assert pages.key?(u), "#{u} is not built" }
    pages.each do |url, html|
      side = html.scan(%r{<nav class="docs-nav" aria-label="Docs">(.*?)</nav>}m).flatten
      unless DOCS.include?(url)
        assert_empty side, url
        next
      end
      assert_equal 1, side.size, url
      assert_equal DOCS, side[0].scan(/href="([^"]+)"/).flatten, url
      assert_equal [url], side[0].scan(/<a href="([^"]+)" aria-current="page">/).flatten, url
      assert_equal %w[Deployment UI Reference], side[0].scan(%r{<span class="docs-nav-group">([^<]+)</span>}).flatten, url
      assert_includes html, '<a href="/docs/" aria-current="page">Docs</a>', url
    end
  end

  # /docs/status-page/ ends with README.md's "Status page settings": HTML, not escaped or a code
  # block, under the page's own h2, filtered like the operator reference (which no longer has it).
  def test_status_page_settings
    html = pages["/docs/status-page/"]
    body = html[%r{<div class="docs-body">(.*)</main>}m, 1]
    h2 = body.index('<h2 id="settings-reference">Settings reference</h2>')
    h3 = body.index(%(<div class="repo-doc">\n<h3 id="status-page-settings">Status page settings</h3>\n\n<p class="source"><em>Source: <code>README.md</code></em></p>))
    refute_nil h2
    refute_nil h3
    assert_operator h2, :<, h3
    assert_includes body[h3..], "<p>The status page's Settings view changes these flags without editing <code>labrea.conf</code>"
    assert(body[h3..].scan(/<h([1-6])\b/).flatten.all? { |l| l.to_i >= 3 }, "a heading above h3 in the section")
    refute_match(%r{&lt;/?(?:p|h\d|div|code|em|ul|li|table)\b}, body)
    assert_empty RULES.check_html(html)
    refute_includes pages["/docs/reference/"], 'id="status-page-settings"'
    assert_includes pages["/docs/reference/"], '<h1>Operator reference</h1>'
  end

  def test_ids_unique
    pages.each do |url, html|
      ids = html.scan(/\sid="([^"]+)"/).flatten
      assert_empty ids.tally.select { |_, n| n > 1 }.keys, url
    end
  end

  # An old link to /docs/#section goes on (assets/docs-anchors.js, on the overview only) when the
  # overview has no element with that id, so the overview must not use the other pages' ids.
  def test_docs_old_anchors
    ids = ->(u) { pages[u].scan(/\sid="([^"]+)"/).flatten - ["main"] }
    assert_empty ids.("/docs/") & (ids.("/docs/reference/") + ids.("/docs/status-page/"))
    assert_includes ids.("/docs/status-page/"), "status-page-settings"
    assert_includes File.read(File.join(SITE, "assets", "docs-anchors.js")), '"status-page-settings"'
    pages.each do |url, html|
      n = html.scan(%(<script src="/assets/docs-anchors.js" defer blocking="render"></script>)).size
      assert_equal url == "/docs/" ? 1 : 0, n, url
    end
  end

  # Moved pages redirect, with a 301, from their old paths.
  def test_netlify_redirects
    toml = File.read(File.join(SITE, "..", "netlify.toml"))
    got = toml.split("[[redirects]]").drop(1).map { |b| [b[/^\s*from = "([^"]+)"/, 1], b[/^\s*to = "([^"]+)"/, 1], b[/^\s*status = (\d+)/, 1]] }
    [["/deploy", "/docs/deploy/"], ["/deploy/*", "/docs/deploy/"], ["/status-page", "/docs/status-page/"],
     ["/status-page/*", "/docs/status-page/"], ["/aws-waf", "/auto-blocking/aws-waf/"], ["/aws-waf/*", "/auto-blocking/aws-waf/"]].each do |from, to|
      assert_includes got, [from, to, "301"]
    end
  end

  # Every link and source on the site that stays on it names a built file, and every #part an id on
  # that page. Links that leave the site are not checked.
  def test_links
    dest = self.class.built
    ids = pages.transform_values { |h| h.scan(/\sid="([^"]+)"/).flatten.map { |i| CGI.unescapeHTML(i) } }
    bad = []
    pages.each do |url, html|
      html.scan(/\s(?:href|src)="([^"]*)"/).flatten.map { |v| CGI.unescapeHTML(v) }.uniq.each do |v|
        link = v.start_with?("#{URL}/") ? v.delete_prefix(URL) : v
        next if link.start_with?("//") || link.match?(/\A[a-z][a-z0-9+.-]*:/i)
        path, frag = link.split("#", 2)
        path = path.to_s.empty? ? url : URI.join("https://site.test#{url}", path).path
        file = File.join(dest, path.end_with?("/") ? "#{path}index.html" : path)
        if !File.file?(file)
          bad << "#{url}: #{v} (no file)"
        elsif frag && !frag.empty? && !ids.fetch(path, []).include?(CGI.unescape(frag.gsub("+", "%2B")))
          bad << "#{url}: #{v} (no id #{frag.inspect} on #{path})"
        end
      end
    end
    assert_empty bad
  end
end
