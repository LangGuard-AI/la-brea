require "minitest/autorun"
require "jekyll"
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
end
