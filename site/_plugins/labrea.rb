# La Brea's site plugin. La Brea is a deception server and this site is public, so:
#
# - /docs/reference/ is rendered at build time from the sections of the repository's own markdown
#   that _config.yml's repo_docs lists, and the repo_section tag puts one such section in a page
#   (/docs/status-page/ has one). Both go through Docs.build, so every block that would help
#   someone spot a running La Brea is left out (Rules);
# - after the build, every file written is checked again, and one hit fails the build.
require "cgi"
require "fileutils"
require "ipaddr"
require "kramdown"

module LaBrea
  # What the site must never hold: denylist.txt's terms, and terms read from the repository at build
  # time (the personas' names and people, their host names, the plug-ins' names), so a new host or
  # plug-in is covered without an edit. Any IPv4 address outside the documentation ranges is a hit.
  class Rules
    IPV4 = /\b\d{1,3}(?:\.\d{1,3}){3}\b/
    OK_NETS = %w[192.0.2.0/24 198.51.100.0/24 203.0.113.0/24 127.0.0.0/8 0.0.0.0/32].map { |n| IPAddr.new(n) }

    attr_reader :rules

    # denylist: a term a line, matched as a whole word without regard to case; ~term matches
    # anywhere; re:EXPR is a regular expression; !word keeps a common word the repository gives
    # from being a term; # starts a comment.
    def initialize(denylist, repo)
      @rules = {}
      allow = {}
      File.readlines(denylist, chomp: true, encoding: "UTF-8").map(&:strip).each do |l|
        case l
        when "", /\A#/ then next
        when /\Are:(.*)/ then @rules[l] = Regexp.new(Regexp.last_match(1), Regexp::IGNORECASE)
        when /\A!(.*)/ then allow[Regexp.last_match(1).downcase] = true
        when /\A~(.*)/ then term(Regexp.last_match(1), substring: true)
        else term(l)
        end
      end
      n = @rules.size
      derive(repo, allow)
      raise "no terms read from the personas in #{repo}" if @rules.size == n
    end

    # The rules s breaks, sorted.
    def check(s)
      hits = @rules.select { |_, re| re.match?(s) }.keys
      s.scan(IPV4).each do |m|
        a = IPAddr.new(m) rescue next
        hits << "address #{m} (use 192.0.2.0/24, 198.51.100.0/24 or 203.0.113.0/24)" unless OK_NETS.any? { |n| n.include?(a) }
      end
      hits.uniq.sort
    end

    # check for a file as written and as its text reads with the tags out.
    def check_html(s)
      (check(s) + check(CGI.unescapeHTML(s.gsub(/<[^>]*>/, " ")))).uniq.sort
    end

    private

    # A whole term must not touch a letter or digit at an end that is a letter or digit; a
    # substring term matches anywhere ("brand" inside "brandpay.example").
    def term(t, substring: false)
      t = t.strip.delete_prefix('"').delete_suffix('"').delete_prefix("'").delete_suffix("'")
      return if t.length < 3 || @rules.key?(t.downcase)
      q = Regexp.escape(t)
      unless substring
        q = "(?:^|[^A-Za-z0-9])#{q}" if t[0] =~ /[A-Za-z0-9]/
        q = "#{q}(?:$|[^A-Za-z0-9])" if t[-1] =~ /[A-Za-z0-9]/
      end
      @rules[t.downcase] = Regexp.new(q, Regexp::IGNORECASE)
    end

    # The personas' directory names, identity (brand, initials, partners, people), host names
    # (world.yaml's hostname and host_names) and the hyphenated plug-in names, but not allowed words.
    def derive(repo, allow)
      add = ->(t, sub) { term(t, substring: sub) unless allow[t.strip.downcase] }
      list = ->(v) { v.strip.delete_prefix("[").delete_suffix("]").split(",") }
      Dir.children(File.join(repo, "personas")).sort.each do |p|
        dir = File.join(repo, "personas", p)
        next unless File.directory?(dir)
        add.(p, true)
        block(File.read(File.join(dir, "persona.yaml"), encoding: "UTF-8"), "identity").each do |l|
          k, v = l.strip.split(":", 2)
          case k
          when "brand", "partners", "people" then list.(v).each { |t| add.(t, true) }
          when "initials" then add.(v, false)
          end
        end
        world = File.read(File.join(dir, "world.yaml"), encoding: "UTF-8")
        world.scan(/^hostname:(.*)$/) { |(v)| add.(v, false) }
        block(world, "host_names").join("\n").scan(/\[([^\]]*)\]/) { |(v)| list.(v).each { |t| add.(t, false) } }
      end
      Dir.children(File.join(repo, "plugins")).sort.each do |p|
        add.(p, false) if p.include?("-") && File.directory?(File.join(repo, "plugins", p))
      end
    end

    # The lines of the top-level YAML key k's value, up to the next top-level line.
    def block(yaml, k)
      out, inside = [], false
      yaml.each_line(chomp: true) do |l|
        if !l.empty? && l[0] != " " && l[0] != "#"
          break if inside
          inside = l.start_with?("#{k}:")
        elsif inside
          out << l
        end
      end
      out
    end
  end

  module Docs
    module_function

    # The markdown of the section under heading h, its heading moved to level top (2 unless given)
    # and its sub-headings with it, none deeper than 6. Headings inside fenced code do not count.
    def section(src, h, top = 2)
      start = level = nil
      fence = nil
      out = []
      src.split("\n", -1).each do |l|
        t = l.strip
        if fence
          fence = nil if t.start_with?(fence)
        elsif t.start_with?("```", "~~~")
          fence = t[0, 3]
        elsif (n = l[/\A(\#{1,6}) /, 1]&.length)
          break if start && n <= level
          start, level = true, n if !start && l[n..].strip == h
          l = "#" * [n - level + top, 6].min + l[n..] if start
        end
        out << l if start
      end
      raise ArgumentError, "no section #{h.inspect}" unless start
      out.join("\n").rstrip
    end

    # The HTML of the sections that list names (each {"file" => ..., "sections" => [headings]}),
    # each under a heading of level top with a line that names its source. Every block that breaks
    # a rule is left out (filter) and links that stay on the site become their text (unlink).
    # Returns the HTML and what was left out. The docs page and the repo_section tag both use it,
    # so no section reaches the site without the filter. A heading that is gone raises.
    def build(root, list, rules, top: 2)
      md = list.map do |d|
        src = File.read(File.join(root, d["file"]), encoding: "UTF-8")
        d["sections"].map do |h|
          head, rest = section(src, h, top).split("\n", 2)
          "#{head}\n\n*Source: `#{d['file']}`*\n{: .source}\n\n#{rest}\n\n"
        end
      rescue ArgumentError => e
        raise "#{d['file']}: #{e.message}"
      end.join
      doc = Kramdown::Document.new(md, input: "GFM", hard_wrap: false, auto_ids: true, syntax_highlighter: nil,
                                                  smart_quotes: %w[apos apos quot quot])
      dropped = filter(doc.root, rules)
      unlink(doc.root)
      [doc.to_html, dropped]
    end

    # Removes from el's tree each block (a paragraph, list item, table row, code block, heading or
    # quote) whose text breaks a rule, and lists and tables left empty. Returns what it removed.
    def filter(el, rules)
      dropped = []
      el.children.dup.each do |c|
        hits = rules.check(text(c))
        if hits.any?
          if %i[ul ol table thead tbody tfoot].include?(c.type)
            dropped.concat(filter(c, rules))
          else
            dropped << "#{c.type} #{plain(c)[0, 60].inspect}: #{hits.join(', ')}"
            keep_label(c, el, rules)
            el.children.delete(c)
            next
          end
        end
        el.children.delete(c) if empty?(c)
      end
      dropped
    end

    # Moves a removed table row's first cell to the next row when that row's first cell is empty:
    # the docs' tables name a group once, in its first row.
    def keep_label(row, parent, rules)
      return unless row.type == :tr
      nxt = parent.children[parent.children.index(row) + 1]
      from, to = row.children.first, nxt&.children&.first
      return if to.nil? || from.nil? || !to.children.empty? || rules.check(text(from)).any?
      to.children.concat(from.children)
    end

    def empty?(el)
      (%i[ul ol].include?(el.type) && el.children.empty?) ||
        (el.type == :table && el.children.none? { |s| s.type == :tbody && s.children.any? })
    end

    # Everything of el a reader could see: its text, code and links' destinations, a piece a line.
    def text(el)
      parts = []
      walk = lambda do |e|
        parts << e.value if e.value.is_a?(String)
        parts << e.attr["href"] if e.attr["href"]
        parts << e.attr["src"] if e.attr["src"]
        e.children.each(&walk)
      end
      walk.(el)
      parts.join("\n")
    end

    # el's text as it reads, for the build log and the contents list.
    def plain(el)
      return el.value.lines.first.to_s.strip if el.type == :codeblock
      parts = []
      walk = ->(e) { parts << e.value if %i[text codespan].include?(e.type); e.children.each(&walk) }
      walk.(el)
      parts.join.gsub(/\s+/, " ").strip
    end

    # Replaces every link that does not leave the site with its text, and removes images: the docs
    # link to files and sections that are not published.
    def unlink(el)
      el.children = el.children.flat_map do |c|
        unlink(c)
        case c.type
        when :img then []
        when :a then c.attr["href"].to_s.start_with?("https://") ? [c] : c.children
        else [c]
        end
      end
    end

    # The operator reference: a contents list, then each section under an h2 that names its source.
    def render(root, list, rules)
      html, dropped = build(root, list, rules)
      toc = html.scan(%r{<h2 id="([^"]+)">(.*?)</h2>}).map { |id, t| %(<li><a href="##{id}">#{t}</a></li>) }.join
      [<<~HTML + html, dropped]
        <h1>Operator reference</h1>
        <p class="lead">This reference comes straight from the operator docs in the La Brea source and is rebuilt with the site, so it matches the code. It holds only part of them. Anything that would help someone spot a running La Brea is left out, including whole sections on ports, timings and the default company. The full manual ships with the source. The reference for the status page's Settings view is at the end of the Status page.</p>
        <nav aria-label="On this page" class="toc"><h2 class="toc-title">On this page</h2><ul>#{toc}</ul></nav>
      HTML
    end
  end

  # Liquid filters for the pages.
  module Filters
    # A whole number with a comma between each group of three digits: 1479 becomes "1,479".
    def delimit(n)
      n.to_i.to_s.gsub(/(\d)(?=(?:\d{3})+\z)/, '\1,')
    end
  end

  def self.rules(site)
    @rules ||= {}
    @rules[site.source] ||= Rules.new(File.join(site.source, "denylist.txt"), File.expand_path(site.config["repo_root"], site.source))
  end

  class DocsPage < Jekyll::Generator
    safe true

    def generate(site)
      body, dropped = Docs.render(File.expand_path(site.config["repo_root"], site.source), site.config["repo_docs"], LaBrea.rules(site))
      dropped.each { |d| Jekyll.logger.info "docs:", "left out #{d}" }
      page = Jekyll::PageWithoutAFile.new(site, site.source, "docs/reference", "index.html")
      page.content = body
      page.data.merge!("layout" => "default", "title" => "Operator reference", "render_with_liquid" => false,
                       "description" => "Built from the La Brea source: Docker, telemetry export and webhooks, the STIX and TAXII feed, the EC2 script and the configuration reference.")
      site.pages << page
    end
  end

  # {% repo_section FILE "Heading" LEVEL %}: one section of the repository's markdown (FILE is
  # relative to repo_root), its heading at LEVEL (2 to 6, 2 if left out), rendered and filtered as
  # on the operator reference (Docs.build). The build log lists each block left out. A heading
  # that is gone fails the build. The HTML is in one div, so the page's markdown leaves it as it is.
  class RepoSection < Liquid::Tag
    SYNTAX = /\A\s*(\S+)\s+"([^"]+)"(?:\s+([2-6]))?\s*\z/

    def initialize(name, markup, options)
      super
      m = SYNTAX.match(markup) or raise Liquid::SyntaxError, %(repo_section: use {% repo_section FILE "Heading" LEVEL %}, not #{markup.strip.inspect})
      @file, @heading, @top = m[1], m[2], (m[3] || "2").to_i
    end

    def render(context)
      site = context.registers[:site]
      html, dropped = Docs.build(File.expand_path(site.config["repo_root"], site.source),
                                 [{ "file" => @file, "sections" => [@heading] }], LaBrea.rules(site), top: @top)
      page = context.registers[:page]
      where = (page && page["path"]) || @file
      dropped.each { |d| Jekyll.logger.info "docs:", "#{where}: left out #{d}" }
      %(<div class="repo-doc">\n#{html}</div>\n)
    end
  end
end

Liquid::Template.register_filter(LaBrea::Filters)
Liquid::Template.register_tag("repo_section", LaBrea::RepoSection)

# Code blocks and tables scroll sideways on a phone: keyboard users must be able to focus them.
Jekyll::Hooks.register [:pages, :documents], :post_render do |page|
  page.output = page.output.gsub(/<(pre|table)(?=[\s>])/, '<\1 tabindex="0"') if page.output_ext == ".html"
end

Jekyll::Hooks.register :site, :post_write do |site|
  rules = LaBrea.rules(site)
  bad = Dir.glob(File.join(site.dest, "**", "*.{html,css,js,svg,txt,xml,json}"), File::FNM_DOTMATCH).sort.filter_map do |f|
    hits = rules.check_html(File.read(f, encoding: "UTF-8"))
    "#{f.delete_prefix(site.dest + '/')}: #{hits.join(', ')}" if hits.any?
  end
  bad.each { |b| Jekyll.logger.error "fingerprint check:", b }
  if bad.any?
    FileUtils.rm_rf(site.dest) # nothing left to publish by mistake
    raise "fingerprint check failed in #{bad.size} files; the build was deleted"
  end
  Jekyll.logger.info "fingerprint check:", "passed (#{rules.rules.size} rules)"
end
