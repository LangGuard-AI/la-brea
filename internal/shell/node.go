package shell

import (
	"net"
	"net/url"
	"strconv"
	"strings"
)

// cmdNode is node given a script: -e or -p code, or a file. It runs no JavaScript. It covers what
// bots run with it, a downloader that fetches its next stage from addresses written in it (maybe
// in base64 layers) and keeps quiet when every fetch fails, as each does under the persona's
// egress. Each address is an egress attempt. Other code goes to the model.
func cmdNode(c *call) int {
	a := c.args[1:]
	var code string
	switch {
	case len(a) >= 2 && (a[0] == "-e" || a[0] == "--eval" || a[0] == "-p" || a[0] == "--print"):
		code = a[1]
	case len(a) >= 1 && !strings.HasPrefix(a[0], "-"):
		d, err := c.h.read(c.path(a[0]))
		if err != nil {
			return uncov
		}
		code = d
	default:
		return uncov
	}
	fetches, wait := false, 130.0 // a connection that times out, unless the code sets its own timeout
	var urls []string
	for _, l := range append([]string{code}, DecodeLayers(code, 3)...) {
		fetches = fetches || jsFetches(l)
		urls = append(urls, ScanText([]byte(l)).URLs...)
		if t, ok := jsTimeout(l); ok {
			wait = min(wait, t)
		}
	}
	if !fetches || len(urls) == 0 {
		return uncov
	}
	seen := map[string]bool{}
	for _, u := range urls {
		hp, ok := dialTarget(u)
		if !ok || seen[hp] || len(seen) >= keepMax {
			continue
		}
		seen[hp] = true
		c.s.out.Targets = append(c.s.out.Targets, hp)
		if c.h.Egress == "timeout" {
			c.s.out.Sleep += wait
		}
	}
	return 0
}

// jsFetches reports whether code loads a network module or calls fetch.
func jsFetches(code string) bool {
	for _, m := range []string{"http", "https", "net", "tls", "node:http", "node:https", "node:net", "node:tls"} {
		for _, f := range []string{"require('%')", `require("%")`, "from '%'", `from "%"`} {
			if strings.Contains(code, strings.Replace(f, "%", m, 1)) {
				return true
			}
		}
	}
	return strings.Contains(code, "fetch(")
}

// jsTimeout is the first timeout the code sets (r.setTimeout(4000, ...)), in seconds.
func jsTimeout(code string) (float64, bool) {
	i := strings.Index(code, "setTimeout(")
	if i < 0 {
		return 0, false
	}
	s := code[i+len("setTimeout("):]
	n := 0
	for n < len(s) && n < 7 && s[n] >= '0' && s[n] <= '9' {
		n++
	}
	ms, err := strconv.Atoi(s[:n])
	if err != nil || ms <= 0 {
		return 0, false
	}
	return float64(ms) / 1000, true
}

// dialTarget is the host:port a URL connects to.
func dialTarget(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "", false
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "ws": "80", "https": "443", "wss": "443"}[strings.ToLower(u.Scheme)]
	}
	if port == "" {
		return "", false
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port), true
}
