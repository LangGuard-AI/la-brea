package core

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Service is a network service a plug-in runs on a world host. It is reached through ssh tunnels to
// that host's ports, on an address of the tarpit's own (-plugin-listen NAME=ADDR), and, for an http
// service, on the core web listener under its vhosts. The plug-in's modules answer it by naming it
// (match.listener: NAME).
type Service struct {
	Name   string `yaml:"name"`
	Engine string `yaml:"engine"` // the core engine that speaks it (engines)
	Host   string `yaml:"host"`   // the world host that runs it
	Ports  []int  `yaml:"ports"`  // its ports on that host
	// VHosts are host names under the company's domain the core web listener hands to it, as an
	// Application Gateway's multi-site listener would; everything else stays the IIS site's. http only.
	VHosts []string `yaml:"vhosts"`
	// Headers go on every reply, in place of the persona's IIS headers; NotFound is the server's
	// own 404 page, a file of the plug-in. http only.
	Headers  map[string]string `yaml:"headers"`
	NotFound string            `yaml:"not_found"`
	// TLS: the service speaks TLS on its ports. The core terminates it with the host's certificate
	// (its plug-in's, or one made for the host) on tunnels, and on -plugin-listen unless -plugin-tls
	// gives one.
	TLS bool `yaml:"tls"`

	plugin   *Plugin
	notFound []byte
}

// engines are the core's protocol engines a service can name: http answers with the plug-in's
// modules; vite is the Vite dev server (vite.go); node a Node.js JSON API (node.go). A raw-protocol engine (LDAP, say) adds its name
// here and its connection handler to serviceConn.
var engines = map[string]bool{"http": true, "vite": true, "vmdir": true, "node": true}

var serviceName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// prepareServices checks the plug-in's services against the world; their names against the core's own
// listeners and each other.
func (pl *Plugin) prepareServices(p *Persona) error {
	file := filepath.Join(pl.dir, "plugin.yaml")
	seen := map[string]bool{}
	for _, sv := range pl.Services {
		sv.plugin = pl
		bad := func(f string, a ...any) error {
			return fmt.Errorf("%s service %s: %s", file, sv.Name, fmt.Sprintf(f, a...))
		}
		if !serviceName.MatchString(sv.Name) || listeners[sv.Name] || seen[sv.Name] {
			return bad("needs a unique name of lowercase letters, digits and - that is no core listener's")
		}
		seen[sv.Name] = true
		if !engines[sv.Engine] {
			return bad("unknown engine %q", sv.Engine)
		}
		if p.world.Host(sv.Host) == nil && p.world.WinHost(sv.Host) == nil {
			return bad("host %q is not a world host", sv.Host)
		}
		if len(sv.Ports) == 0 || slices.ContainsFunc(sv.Ports, func(n int) bool { return n < 1 || n > 65535 }) {
			return bad("needs ports between 1 and 65535")
		}
		if sv.Engine != "http" && (len(sv.VHosts) > 0 || len(sv.Headers) > 0 || sv.NotFound != "") {
			return bad("vhosts, headers and not_found are for http services")
		}
		dom := strings.ToLower(p.world.Domain)
		for i, v := range sv.VHosts {
			v = strings.ToLower(v)
			if dom == "" || !strings.HasSuffix(v, "."+dom) {
				return bad("vhost %q is not a name under the company's domain %s (write it under the persona's)", v, dom)
			}
			sv.VHosts[i] = v
		}
		if sv.NotFound != "" {
			var err error
			if sv.notFound, err = p.read(filepath.Join(pl.dir, sv.NotFound)); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkServices refuses two plug-ins' services with one name, or one vhost.
func checkServices(pls []*Plugin) error {
	names, vhosts := map[string]string{}, map[string]string{}
	for _, pl := range pls {
		for _, sv := range pl.Services {
			if o, ok := names[sv.Name]; ok {
				return fmt.Errorf("plug-ins %s and %s both have a service %s", o, pl.Name, sv.Name)
			}
			names[sv.Name] = pl.Name
			for _, v := range sv.VHosts {
				if o, ok := vhosts[v]; ok {
					return fmt.Errorf("plug-ins %s and %s both claim vhost %s", o, pl.Name, v)
				}
				vhosts[v] = pl.Name
			}
		}
	}
	return nil
}

// service is the serving plug-ins' service named name, nil if none.
func (s *Server) service(name string) *Service {
	for _, pl := range s.enabled {
		for _, sv := range pl.Services {
			if sv.Name == name {
				return sv
			}
		}
	}
	return nil
}

// Services are the names of the serving plug-ins' services, for -plugin-listen.
func (s *Server) Services() []string {
	var out []string
	for _, pl := range s.enabled {
		for _, sv := range pl.Services {
			out = append(out, sv.Name)
		}
	}
	return out
}

// serviceAt is the serving service that listens on host:port, nil if none.
func (s *Server) serviceAt(host string, port int) *Service {
	for _, pl := range s.enabled {
		for _, sv := range pl.Services {
			if strings.EqualFold(sv.Host, host) && slices.Contains(sv.Ports, port) {
				return sv
			}
		}
	}
	return nil
}

// webService is the serving http service on port 80 that a shell's curl on host from reaches at
// target (its host's name or address, one of its vhosts, or localhost on its own host), nil if none.
func (s *Server) webService(from, target string) *Service {
	t := strings.TrimSuffix(strings.ToLower(strings.Trim(target, "[]")), ".")
	for _, pl := range s.enabled {
		for _, sv := range pl.Services {
			h := s.P.world.Host(sv.Host)
			if sv.Engine != "http" || !slices.Contains(sv.Ports, 80) || h == nil {
				continue
			}
			name := strings.ToLower(sv.Host)
			local := strings.EqualFold(from, sv.Host) && (t == "localhost" || t == "127.0.0.1")
			if local || t == h.Addr || t == name || strings.HasPrefix(t, name+".") || slices.Contains(sv.VHosts, t) {
				return sv
			}
		}
	}
	return nil
}

// serviceSites are the names and addresses of the serving http services on port 80 as a shell on
// host from reaches them (shell.Host.Sites): curl to one is answered by the service. Node services
// are keyed with their ports (name:port), as they are not web sites.
func (s *Server) serviceSites(from string) map[string]string {
	out := map[string]string{}
	for _, pl := range s.enabled {
		for _, sv := range pl.Services {
			h := s.P.world.Host(sv.Host)
			if sv.Engine == "node" && h != nil {
				for _, p := range sv.Ports {
					port := ":" + strconv.Itoa(p)
					out[strings.ToLower(sv.Host)+port], out[h.Addr+port] = h.Addr, h.Addr
					if strings.EqualFold(from, sv.Host) {
						out["localhost"+port], out["127.0.0.1"+port] = "127.0.0.1", "127.0.0.1"
					}
				}
			}
			if sv.Engine != "http" || !slices.Contains(sv.Ports, 80) || h == nil {
				continue
			}
			out[strings.ToLower(sv.Host)] = h.Addr
			for _, v := range sv.VHosts {
				out[v] = h.Addr
			}
			if strings.EqualFold(from, sv.Host) {
				out["localhost"] = "127.0.0.1"
			}
		}
	}
	return out
}

// vhost is the serving http service that claims a request's Host, nil for the IIS site's.
func (s *Server) vhost(r *http.Request) *Service {
	h := bareHost(r.Host)
	if h == "" || net.ParseIP(h) != nil {
		return nil
	}
	for _, pl := range s.enabled {
		for _, sv := range pl.Services {
			if slices.Contains(sv.VHosts, h) {
				return sv
			}
		}
	}
	return nil
}

// bareHost is a Host header as a vhost matches it: in lower case, without a port or a trailing dot.
func bareHost(h string) string {
	h = strings.ToLower(h)
	if hp, _, err := net.SplitHostPort(h); err == nil {
		h = hp
	}
	return strings.TrimSuffix(h, ".")
}

// module is the service's module of kind, nil if none.
func (sv *Service) module(kind string) *Module {
	for _, m := range sv.plugin.Modules {
		if m.Match.Listener == sv.Name && m.Respond.Kind == kind {
			return m
		}
	}
	return nil
}

// ServePlugin answers service name on ln, an address of the tarpit's own that poses as the
// service's host (a port-forward).
func (s *Server) ServePlugin(name string, ln net.Listener) error {
	sv := s.service(name)
	if sv == nil {
		return fmt.Errorf("no serving plug-in has a service %q", name)
	}
	if sv.Engine == "http" {
		// The product is not Go: net/http's own replies (its 400s, OPTIONS *) close with no reply.
		srv := &http.Server{Handler: s.HTTPFront(name, BodyDeadline(s.Listener(name))), ConnState: s.ConnState, ReadHeaderTimeout: 30 * time.Second,
			IdleTimeout: 120 * time.Second, MaxHeaderBytes: 64 << 10, DisableGeneralOptionsHandler: true, ConnContext: TLSStateContext}
		return srv.Serve(goErrListener{ln, s, name})
	}
	return serve(ln, func(c net.Conn) {
		ip := remoteIP(c)
		a, _ := s.T.Resolve(nil, sv.plugin.Name+"|"+ip) // one host: a client of its LDAP is the one on its LDAPS
		s.serviceConn(c, a, ip, sv, false)
	})
}

// serviceConn serves one connection to a raw-protocol service. ip is where it came from: the
// client, or, through a tunnel, the host the tunnel leaves from. The feed records the client's
// address, as the web server does; a tunnel's is a world host's, which it never records (the ssh
// session it came over recorded the client's).
func (s *Server) serviceConn(c net.Conn, a *Adversary, ip string, sv *Service, tunnel bool) {
	from := "" // the client's address for the feed
	if !tunnel {
		from = ip
		s.T.See("ip", ip, sv.Name, s.T.Root(a).ID, ip, "", "")
	}
	switch sv.Engine {
	case "vite":
		if m := sv.module("vite"); m != nil {
			s.viteConn(c, a, ip, from, m)
		}
	case "node":
		if m := sv.module("node"); m != nil {
			s.nodeConn(c, a, ip, from, m)
		}
	case "vmdir": // LDAP and LDAPS share the plug-in's one directory, and a client's session on it
		if m := sv.plugin.vmdir(); m != nil {
			s.vmdirConn(c, a, ip, sv, m)
		}
	}
}

// serviceStep sends a test step's request to a raw-protocol service over an in-memory connection.
func (s *Server) serviceStep(sv *Service, req *http.Request) (*http.Response, *Adversary, error) {
	if h := req.Header.Get("Host"); h != "" {
		req.Host = h
	} else if req.Host == "" {
		req.Host = "localhost:" + strconv.Itoa(sv.Ports[0])
	}
	req.Header.Set("Connection", "close")
	ip, _, _ := net.SplitHostPort(req.RemoteAddr)
	a, _ := s.T.Resolve(nil, sv.plugin.Name+"|"+ip)
	cli, srv := net.Pipe()
	go func() {
		defer srv.Close()
		s.serviceConn(srv, a, ip, sv, false)
	}()
	go req.Write(cli)
	res, err := http.ReadResponse(bufio.NewReader(cli), req)
	if err != nil {
		cli.Close()
		if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
			err = fmt.Errorf("service %s closed the connection without a reply", sv.Name)
		}
		return nil, a, err
	}
	b, _ := io.ReadAll(res.Body)
	cli.Close()
	res.Body = io.NopCloser(bytes.NewReader(b))
	return res, a, nil
}

// ParsePairs reads NAME=VALUE[,NAME=VALUE] (-plugin-listen, -plugin-tls).
func ParsePairs(s string) (map[string]string, error) {
	out := map[string]string{}
	if s == "" {
		return out, nil
	}
	for _, kv := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(kv), "=")
		if !ok || !serviceName.MatchString(k) || v == "" {
			return nil, fmt.Errorf("%q: want NAME=VALUE, NAME a service's name", kv)
		}
		if _, dup := out[k]; dup {
			return nil, fmt.Errorf("%s given twice", k)
		}
		out[k] = v
	}
	return out, nil
}
