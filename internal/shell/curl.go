package shell

import (
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"

	"labrea/internal/azure"
)

// curlReq is what a curl command line asks for, for the emulated cloud endpoints.
type curlReq struct {
	method, url, data, output string
	header                    map[string]string // lower-case names
	insecure, silent, head    bool
	showErr, fail             bool
	wget                      bool // answer as wget: save to a file, errors as "ERROR 404: Not Found."
}

func parseCurl(c *call) curlReq {
	if c.args[0] == "wget" {
		return parseWget(c)
	}
	q := curlReq{header: map[string]string{}}
	a := c.args[1:]
	for i := 0; i < len(a); i++ {
		v := a[i]
		next := func() string {
			if i+1 < len(a) {
				i++
				return a[i]
			}
			return ""
		}
		opt := func(o string) {
			switch o {
			case "X", "--request":
				q.method = next()
			case "H", "--header":
				k, val, _ := strings.Cut(next(), ":")
				q.header[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(val)
			case "d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "--data-ascii":
				if q.data != "" {
					q.data += "&"
				}
				q.data += curlData(c, o, next())
			case "o", "--output":
				q.output = next()
			case "--cacert":
				if _, k := c.h.stat(c.path(next())); k == file {
					q.insecure = true
				}
			case "k", "--insecure":
				q.insecure = true
			case "s", "--silent":
				q.silent = true
			case "S", "--show-error":
				q.showErr = true
			case "i", "--include":
				q.head = true
			case "f", "--fail":
				q.fail = true
			case "--url":
				q.url = next()
			default:
				if len(o) == 1 && strings.Contains(valueFlags["curl"], o) {
					next()
				}
			}
		}
		switch {
		case strings.HasPrefix(v, "--"):
			opt(v)
		case strings.HasPrefix(v, "-") && len(v) > 1:
			for _, f := range v[1:] {
				opt(string(f))
			}
		case q.url == "":
			q.url = v
			if !strings.Contains(v, "://") {
				q.url = "http://" + v
			}
		}
	}
	if q.method == "" {
		q.method = "GET"
		if q.data != "" {
			q.method = "POST"
		}
	}
	return q
}

// curlData is a -d value as curl sends it: @file and @- (stdin) are read, and -d drops their line
// breaks where --data-binary keeps them.
func curlData(c *call, opt, v string) string {
	if !strings.HasPrefix(v, "@") || opt == "--data-raw" || opt == "--data-urlencode" {
		return v
	}
	d := c.in
	if v != "@-" {
		var err error
		if d, err = c.h.read(c.path(v[1:])); err != nil {
			curlWarn(c, "Couldn't read data from file \""+v[1:]+"\", this makes an empty POST.\n")
			return ""
		}
	}
	if opt != "--data-binary" {
		d = strings.NewReplacer("\r", "", "\n", "").Replace(d)
	}
	return d
}

// curlWarn writes msg as curl 7.81's warnf does: "Warning: " lines of at most 70 characters, cut at
// a space.
func curlWarn(c *call, msg string) {
	for len(msg) > 0 {
		c.err.WriteString("Warning: ")
		if len(msg) <= 70 {
			c.err.WriteString(msg)
			return
		}
		cut := strings.LastIndexByte(msg[:70], ' ')
		if cut <= 0 {
			cut = 69
		}
		c.err.WriteString(msg[:cut+1] + "\n")
		msg = msg[cut+1:]
	}
}

// parseWget reads the wget options that matter for an API call into a curlReq.
func parseWget(c *call) curlReq {
	q := curlReq{header: map[string]string{}, wget: true}
	a := c.args[1:]
	for i := 0; i < len(a); i++ {
		v := a[i]
		k, val, eq := strings.Cut(v, "=")
		next := func() string {
			if eq {
				return val
			}
			if i+1 < len(a) {
				i++
				return a[i]
			}
			return ""
		}
		switch {
		case k == "--output-document":
			q.output = next()
		case k == "--header":
			hk, hv, _ := strings.Cut(next(), ":")
			q.header[strings.ToLower(strings.TrimSpace(hk))] = strings.TrimSpace(hv)
		case k == "--method":
			q.method = strings.ToUpper(next())
		case k == "--post-data" || k == "--body-data":
			q.data = next()
		case k == "--no-check-certificate":
			q.insecure = true
		case k == "--ca-certificate":
			if _, kd := c.h.stat(c.path(next())); kd == file {
				q.insecure = true
			}
		case k == "-S" || k == "--server-response":
			q.head = true
		case strings.HasPrefix(v, "-") && len(v) > 1 && !strings.HasPrefix(v, "--"):
			flags, out, hasO := strings.Cut(v[1:], "O") // -qO- , -O file
			q.silent = q.silent || strings.Contains(flags, "q")
			q.head = q.head || strings.Contains(flags, "S")
			if hasO {
				if out == "" && i+1 < len(a) {
					i++
					out = a[i]
				}
				q.output = out
			}
		case k == "--quiet":
			q.silent = true
		case strings.HasPrefix(v, "-"):
		case q.url == "":
			q.url = v
			if !strings.Contains(v, "://") {
				q.url = "http://" + v
			}
		}
	}
	if q.method == "" {
		q.method = "GET"
		if q.data != "" {
			q.method = "POST"
		}
	}
	if q.output == "" {
		u, _ := url.Parse(q.url)
		q.output = "index.html"
		if u != nil && path.Base(u.Path) != "/" && path.Base(u.Path) != "." {
			q.output = path.Base(u.Path)
		}
	}
	return q
}

// wgetEmit answers as wget: progress on stderr, the body saved to q.output.
func (q curlReq) wgetEmit(c *call, body string, status int, ctype string, hdr []string) int {
	reason := http.StatusText(status)
	if !q.silent {
		u, _ := url.Parse(q.url)
		host := q.url
		if u != nil {
			host = u.Hostname()
		}
		ip, port := host, "443"
		if u != nil && u.Port() != "" {
			port = u.Port()
		} else if u != nil && u.Scheme == "http" {
			port = "80"
		}
		fmt.Fprintf(&c.err, "--%s--  %s\n", time.Now().UTC().Format("2006-01-02 15:04:05"), q.url)
		if _, err := netip.ParseAddr(host); err != nil { // a name: Azure's front ends sit in 20.0.0.0/8
			x := c.h.hash("addr:" + host)
			ip = fmt.Sprintf("20.%d.%d.%d", byte(x>>16), byte(x>>8), 1+byte(x)%254)
			fmt.Fprintf(&c.err, "Resolving %s (%s)... %s\n", host, host, ip)
		}
		fmt.Fprintf(&c.err, "Connecting to %s (%s)|%s|:%s... connected.\nHTTP request sent, awaiting response... %d %s\n", host, host, ip, port, status, reason)
		if q.head {
			for _, h := range hdr {
				fmt.Fprintf(&c.err, "  %s\n", h)
			}
		}
	}
	if status >= 400 {
		if !q.silent {
			fmt.Fprintf(&c.err, "%s ERROR %d: %s.\n\n", time.Now().UTC().Format("2006-01-02 15:04:05"), status, reason)
		}
		return 8
	}
	if q.output == "-" {
		c.out.WriteString(body)
		return 0
	}
	if err := c.h.write(c.path(q.output), body, false); err != nil {
		fmt.Fprintf(&c.err, "%s: Permission denied\n", q.output)
		return 3
	}
	if !q.silent {
		fmt.Fprintf(&c.err, "Length: %d [%s]\nSaving to: \u2018%s\u2019\n\n%s 100%%[===================>] %d  --.-KB/s    in 0s\n\n%s (%s) - \u2018%s\u2019 saved [%d/%d]\n\n",
			len(body), strings.SplitN(ctype, ";", 2)[0], q.output, q.output, len(body), time.Now().UTC().Format("2006-01-02 15:04:05"), "1.2 MB/s", q.output, len(body), len(body))
	}
	return 0
}

func (q curlReq) certFail(c *call) int {
	if q.wget {
		u, _ := url.Parse(q.url)
		if !q.silent && u != nil {
			fmt.Fprintf(&c.err, "ERROR: cannot verify %s's certificate, issued by \u2018CN=kubernetes\u2019:\n  Unable to locally verify the issuer's authority.\nTo connect to %s insecurely, use `--no-check-certificate'.\n", u.Hostname(), u.Hostname())
		}
		return 5
	}
	if !q.silent || q.showErr {
		c.err.WriteString("curl: (60) SSL certificate problem: unable to get local issuer certificate\nMore details here: https://curl.se/docs/sslcerts.html\n\ncurl failed to verify the legitimacy of the server and therefore could not\nestablish a secure connection to it. To learn more about this situation and\nhow to fix it, please visit the web page mentioned above.\n")
	}
	return 60
}

// emit writes a reply as curl would: headers with -i, to a file with -o, exit 22 with -f on an error.
func (q curlReq) emit(c *call, body string, status int, ctype string, hdr ...string) int {
	if q.wget {
		return q.wgetEmit(c, body, status, ctype, hdr)
	}
	if q.fail && status >= 400 {
		if !q.silent || q.showErr {
			fmt.Fprintf(&c.err, "curl: (22) The requested URL returned error: %d\n", status)
		}
		return 22
	}
	var b strings.Builder
	if q.head {
		fmt.Fprintf(&b, "HTTP/1.1 %d \r\ncontent-type: %s\r\ncontent-length: %d\r\ndate: %s\r\n", status, ctype, len(body), time.Now().UTC().Format(time.RFC1123))
		for _, h := range hdr {
			b.WriteString(h + "\r\n")
		}
		b.WriteString("\r\n")
	}
	b.WriteString(body)
	if q.output != "" && q.output != "-" {
		if err := c.h.write(c.path(q.output), b.String(), false); err != nil {
			fmt.Fprintf(&c.err, "curl: (23) Failure writing output to destination\n")
			return 23
		}
		return 0
	}
	c.out.WriteString(b.String())
	return 0
}

// cloud records a call to an emulated cloud service for the caller's telemetry and stage map.
func (c *call) cloud(service, class, principal, call string, status int) {
	c.s.out.Cloud = append(c.s.out.Cloud, Cloud{Service: service, Class: class, Principal: principal, Call: truncStr(call, 512), Status: status})
}

func truncStr(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// azureCurl answers curl to an Azure endpoint from this host.
func azureCurl(c *call, target string) int {
	q := parseCurl(c)
	u, err := url.Parse(q.url)
	if err != nil || u.Host == "" {
		return 3
	}
	imds := u.Hostname() == "169.254.169.254"
	if !imds && u.Scheme != "https" {
		return q.emit(c, "", 301, "text/html") // Azure's front ends redirect plain http
	}
	resp := c.h.Tenant.Handle(azure.Request{From: c.h.Hostname, Host: u.Hostname(), Method: q.method, Path: u.EscapedPath(), Query: u.RawQuery,
		Header: q.header, Body: []byte(q.data)})
	if resp.Status == 0 {
		if !q.silent || q.showErr {
			fmt.Fprintf(&c.err, "curl: (6) Could not resolve host: %s\n", u.Hostname())
		}
		return 6
	}
	if resp.Changes != nil {
		c.s.out.Azure = append(c.s.out.Azure, resp.Changes)
	}
	body := string(resp.Body)
	if resp.Run != nil {
		o := Out{}
		if vm := c.h.VMs[resp.Run.Host]; vm != nil && resp.Run.OS == "linux" {
			vm = vm.Clone()
			vm.User, vm.Cwd, vm.Egress, vm.Tenant = "root", "/var/lib/waagent/run-command/download/0", c.h.Egress, c.h.Tenant
			o = Run(vm, resp.Run.Script, "")
			c.s.out.Targets = append(c.s.out.Targets, o.Targets...)
			c.s.out.Sleep += o.Sleep
		}
		// A Windows VM runs nothing: the Windows engine builds on this package and cannot be called from it.
		c.s.out.Azure = append(c.s.out.Azure, &azure.Changes{Ops: map[string]string{resp.Run.Op: string(azure.RunResult(o.Stdout, o.Stderr))}})
	}
	var hdr []string
	for _, k := range slices.Sorted(maps.Keys(resp.Header)) {
		hdr = append(hdr, strings.ToLower(k)+": "+resp.Header[k])
	}
	c.cloud("azure", resp.Class, resp.Principal, q.method+" "+u.Hostname()+u.Path, resp.Status)
	return q.emit(c, body, resp.Status, resp.ContentType, hdr...)
}

// FetchUnit is the answer key of a request to the tarpit's own site: "fetch METHOD URL[ DATA]".
// The caller serves it, keeps Answer{Stdout: content-type "\n" body, Exit: status}, and runs again.
// withFetches is answers with the pages from fetched added: a shell nested in another (an ssh peer,
// a container) sees the pages its caller's session fetched, and asks through the caller for more.
func withFetches(answers, fetched map[string]Answer) map[string]Answer {
	var out map[string]Answer
	for k, a := range fetched {
		if strings.HasPrefix(k, "fetch ") {
			if out == nil {
				out = maps.Clone(answers)
				if out == nil {
					out = map[string]Answer{}
				}
			}
			out[k] = a
		}
	}
	if out == nil {
		return answers
	}
	return out
}

// passFetches hands a nested shell's page requests to this run's caller.
func (c *call) passFetches(units []string) {
	for _, u := range units {
		if !slices.Contains(c.s.out.Fetch, u) {
			c.s.out.Fetch = append(c.s.out.Fetch, u)
		}
	}
}

func FetchUnit(method, rawURL, data string) string {
	u := "fetch " + method + " " + rawURL
	if data != "" {
		u += " " + data
	}
	return u
}

func (h *Host) webTarget(target string) bool {
	t := strings.ToLower(target)
	for k, a := range h.Sites {
		if strings.Contains(k, ":") {
			continue // a service on its own port (serviceTarget)
		}
		if t == k || strings.HasPrefix(t, k+".") || t == a {
			return true
		}
	}
	return h.Web != "" && (t == h.Web || strings.HasPrefix(t, h.Web+".") || t == h.Peers[h.Web])
}

// serviceTarget says a plug-in service that is not a web site listens at target:port: Sites holds
// it as name:port and address:port.
func (h *Host) serviceTarget(target, port string) bool {
	t := strings.ToLower(target)
	for k := range h.Sites {
		if n, p, ok := strings.Cut(k, ":"); ok && p == port && (t == n || strings.HasPrefix(t, n+".")) {
			return true
		}
	}
	return false
}

// webCurl answers curl or wget to the web host with the page the site served this session.
// Answers are cached per URL, so a repeated request shows the first response: a polling bot gets a
// stable page and costs the site nothing more.
func webCurl(c *call) int {
	q := parseCurl(c)
	method := q.method
	if !q.wget && slices.Contains(c.args, "-I") {
		method, q.head = "HEAD", true
	}
	if strings.HasPrefix(q.url, "https://") && !q.insecure {
		if q.wget { // the site's certificate is the domain CA's, which this host does not trust
			u, _ := url.Parse(q.url)
			if !q.silent && u != nil {
				fmt.Fprintf(&c.err, "ERROR: The certificate of ‘%s’ is not trusted.\nERROR: The certificate of ‘%s’ doesn't have a known issuer.\n", u.Hostname(), u.Hostname())
			}
			return 5
		}
		return q.certFail(c)
	}
	unit := FetchUnit(method, q.url, q.data)
	a, ok := c.h.Answers[unit]
	if !ok {
		if !slices.Contains(c.s.out.Fetch, unit) {
			c.s.out.Fetch = append(c.s.out.Fetch, unit)
		}
		if !q.silent || q.showErr {
			c.err.WriteString("curl: (52) Empty reply from server\n")
		}
		return 52
	}
	ctype, body, _ := strings.Cut(a.Stdout, "\n")
	if method == "HEAD" {
		body = ""
	}
	return q.emit(c, body, a.Exit, ctype)
}
