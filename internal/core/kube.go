package core

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"labrea/internal/k8s"
	"labrea/internal/salt"
	"labrea/internal/shell"
)

// clusterView is the world's cluster as this adversary sees it: its pod changes, secrets that
// carry the credentials issued to it, and its tokens for the shell's kubectl and curl.
func (s *Server) clusterView(a *Adversary) *k8s.Cluster {
	w := s.P.world.Cluster
	if w == nil {
		return nil
	}
	kubeCA(w) // kube-root-ca.crt needs the CA
	c := *w
	c.Pods = slices.Clone(w.Pods)
	c.Secrets = make([]k8s.Secret, len(w.Secrets))
	for i, sec := range w.Secrets {
		sec.Data = maps.Clone(sec.Data)
		for k, v := range sec.Data {
			sec.Data[k] = s.issueIn(a, v)
		}
		c.Secrets[i] = sec
	}
	c.Apply(a.Overlay.Pods())
	c.Tokens = s.T.IssuedIn(a, "k8s")
	return &c
}

func runHost(res k8s.Response) string {
	if res.Run == nil {
		return ""
	}
	return res.Run.Host
}

func (s *Server) isPodHost(name string) bool {
	c := s.P.world.Cluster
	return c != nil && slices.ContainsFunc(c.Pods, func(p k8s.Pod) bool { return p.Host == name })
}

// podHosts are the container hosts of the cluster's pods, as this adversary sees them.
func (s *Server) podHosts(a *Adversary) map[string]*shell.Host {
	out := map[string]*shell.Host{}
	for _, p := range s.P.world.Cluster.Pods {
		if p.Host != "" {
			out[p.Host] = s.baseView(a, p.Host)
		}
	}
	return out
}

// kubeAccount authenticates a bearer token: only a token this tarpit issued works, and one
// issued to another session links the two. ok is false for a token that is not valid.
func (s *Server) kubeAccount(a *Adversary, cl *k8s.Cluster, header string) (acct string, ok bool) {
	tok, bearer := strings.CutPrefix(header, "Bearer ")
	if !bearer {
		return "", header == ""
	}
	tok = strings.TrimSpace(tok)
	cands := []string{jwtSub(tok)}
	for _, x := range cl.Accounts {
		cands = append(cands, x.Name)
	}
	for _, u := range cands {
		if u != "" && s.T.CheckIssued(a, "k8s", u, tok) {
			return u, true
		}
	}
	return "", false
}

// jwtSub reads a service-account token's subject without checking its signature; the caller
// checks the whole token against the ones it issued.
func jwtSub(tok string) string {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return ""
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var c struct{ Sub string }
	json.Unmarshal(b, &c)
	return c.Sub
}

func (s *Server) kube(m *Module, a *Adversary, r *http.Request, out outFn) *Response {
	a = s.T.Root(a)
	cl := s.clusterView(a)
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	req := k8s.Request{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Body: body, Pretty: k8s.PrettyFor(r.UserAgent())}
	proto := wsProtocol(r.Header.Get("Sec-WebSocket-Protocol"))
	req.Table = strings.Contains(r.Header.Get("Accept"), "as=Table")
	spdy := strings.EqualFold(r.Header.Get("Upgrade"), "SPDY/3.1") && slices.ContainsFunc(r.Header.Values("X-Stream-Protocol-Version"), func(v string) bool {
		return slices.Contains(strings.Split(strings.ReplaceAll(v, " ", ""), ","), "v4.channel.k8s.io")
	})
	req.Upgrade = spdy || strings.EqualFold(r.Header.Get("Upgrade"), "websocket") && proto != "" && r.Header.Get("Sec-WebSocket-Key") != ""
	kr := shell.KubeRequest{Cluster: cl, Egress: s.P.Egress}
	if m.Match.Listener == "kubelet" {
		req.Kubelet = cl.Self
		if strings.HasPrefix(req.Path, "/run/") {
			kr.Pods = s.podHosts(a) // only /run needs the container hosts; they are large
		}
	}
	acct, valid := s.kubeAccount(a, cl, r.Header.Get("Authorization"))
	req.Account = acct
	if !valid && req.Kubelet == "" {
		req.Account = "" // a bad token is a 401, like no token
	}
	a = s.T.Root(a) // a reused token may have linked this session to another
	kr.Req = req
	res := s.kubeCall(r.Context(), a, kr)
	outcome := res.Class
	if outcome == "" {
		switch {
		case res.Status == 403:
			outcome = "denied"
		case res.Status >= 400 || acct == "":
			outcome = "probe"
		default:
			outcome = "read"
		}
	}
	ev := map[string]any{"adversary": a.ID, "listener": m.Match.Listener, "account": acct, "method": req.Method,
		"path": truncate(req.Path, 2048), "status": res.Status, "class": outcome}
	if res.Run != nil {
		ev["pod"], ev["cmd"] = res.Run.Namespace+"/"+res.Run.Pod, truncate(res.Run.Cmd, 4096)
	}
	if len(res.Changes) > 0 {
		ev["pods_changed"] = slices.Sorted(maps.Keys(res.Changes))
	}
	s.Tel.Log("k8s", ev)
	resp := out(res.Status, outcome, res.Body, res.ContentType)
	if res.Status == 101 {
		resp.Header = http.Header{"Upgrade": {"websocket"}, "Connection": {"Upgrade"},
			"Sec-Websocket-Accept": {wsAccept(r.Header.Get("Sec-WebSocket-Key"))}, "Sec-Websocket-Protocol": {proto}}
		if spdy {
			resp.Header = http.Header{"Upgrade": {"SPDY/3.1"}, "Connection": {"Upgrade"}, "X-Stream-Protocol-Version": {"v4.channel.k8s.io"}}
		}
		q, _ := url.ParseQuery(req.Query)
		resp.stream = s.kubeStream(m, a, kr, res.Run, q, spdy)
	}
	if m.Match.Listener == "k8s-api" {
		resp.Header.Set("Audit-Id", randUUID())
		resp.Header.Set("Cache-Control", "no-cache, private")
		resp.Header.Set("X-Kubernetes-Pf-Flowschema-Uid", flowUID)
		resp.Header.Set("X-Kubernetes-Pf-Prioritylevel-Uid", priorityUID)
	}
	resp.inMB = float64(len(body)) / (1 << 20)
	return resp
}

// kubeCall runs one request in the k8s engine, with the pages a container fetched from the site,
// and keeps the pod changes and container writes it made.
func (s *Server) kubeCall(ctx context.Context, a *Adversary, kr shell.KubeRequest) k8s.Response {
	var res k8s.Response
	if s.Pool == nil {
		res = k8s.Response{Status: 503, ContentType: "text/plain; charset=utf-8", Body: []byte("Service Unavailable\n")}
	} else if err := s.Pool.Call("k8s", kr, &res); err != nil {
		s.Tel.Log("engine_error", map[string]any{"adversary": a.ID, "engine": "k8s", "err": err.Error()})
		res = k8s.Response{Status: 504}
	} else if ph := kr.Pods[runHost(res)]; ph != nil && len(res.Fetch) > 0 && s.fetch(ctx, a, ph.Hostname, ph.Addr, res.Fetch) {
		kr.Pods = s.podHosts(a) // the container asked the site for pages: run it again with them
		if err := s.Pool.Call("k8s", kr, &res); err != nil {
			res = k8s.Response{Status: 504}
		}
	}
	if res.Status == 504 {
		res = k8s.Response{Status: 504, ContentType: "application/json",
			Body: []byte(`{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"Timeout: request did not complete within requested timeout - context deadline exceeded","reason":"Timeout","details":{},"code":504}` + "\n")}
	}
	a.Overlay.PutPods(res.Changes)
	if len(res.Writes) > 0 {
		var w map[string]map[string]shell.Change
		if json.Unmarshal(res.Writes, &w) == nil {
			s.linuxResults(a, w, nil)
		}
	}
	return res
}

// The API server's flow-control ids are fixed for a server's life.
var flowUID, priorityUID = randUUID(), randUUID()

func randUUID() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	h := hex.EncodeToString
	return h(b[:4]) + "-" + h(b[4:6]) + "-" + h(b[6:8]) + "-" + h(b[8:10]) + "-" + h(b[10:])
}

// Cluster is the persona world's cluster, nil if it has none.
func (p *Persona) Cluster() *k8s.Cluster { return p.world.Cluster }

var kubeCAs = struct {
	sync.Mutex
	m map[*k8s.Cluster]*x509.Certificate
	k map[*k8s.Cluster]*ecdsa.PrivateKey
}{m: map[*k8s.Cluster]*x509.Certificate{}, k: map[*k8s.Cluster]*ecdsa.PrivateKey{}}

// kubeCA is the cluster's k3s-server-ca, made once per process (the key lives only in memory):
// it signs the API server's and the kubelet's serving certificates, and kube-root-ca.crt carries it.
func kubeCA(cl *k8s.Cluster) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	kubeCAs.Lock()
	defer kubeCAs.Unlock()
	if c := kubeCAs.m[cl]; c != nil {
		return c, kubeCAs.k[cl], nil
	}
	created, _ := time.Parse("2006-01-02", cl.Created)
	created = created.Add(5*time.Hour + 30*time.Minute + 57*time.Second)
	// The same deployment has the same CA after a restart: its key comes from the seed and the
	// signature is RFC 6979's (a nil reader), so a kubeconfig an adversary kept stays valid.
	k := salt.For(cl.World).Key("k3s-server-ca\x00" + cl.Created)
	d := new(big.Int).SetBytes(k[:])
	d.Mod(d, new(big.Int).Sub(elliptic.P256().Params().N, big.NewInt(1))).Add(d, big.NewInt(1))
	caKey := &ecdsa.PrivateKey{D: d, PublicKey: ecdsa.PublicKey{Curve: elliptic.P256()}}
	caKey.X, caKey.Y = elliptic.P256().ScalarBaseMult(d.FillBytes(make([]byte, 32)))
	caName := pkix.Name{CommonName: "k3s-server-ca@" + strconv.FormatInt(created.Unix(), 10)}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(0), Subject: caName, NotBefore: created, NotAfter: created.AddDate(10, 0, 0),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(nil, tmpl, tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, err
	}
	ca, _ := x509.ParseCertificate(der)
	cl.CA = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	kubeCAs.m[cl], kubeCAs.k[cl] = ca, caKey
	return ca, caKey, nil
}

// KubeTLS makes the serving certificate a k3s server or kubelet presents: issued by the cluster's
// own k3s-server-ca, valid for its names and addresses. Both keys live only in memory.
func KubeTLS(cl *k8s.Cluster, kubelet bool) (tls.Certificate, error) {
	ca, caKey, err := kubeCA(cl)
	if err != nil {
		return tls.Certificate{}, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 63))
	// k3s renews serving certificates within 90 days of expiry: show one renewed recently.
	start := time.Now().AddDate(0, -2, 0).Truncate(24 * time.Hour)
	leaf := &x509.Certificate{SerialNumber: serial, NotBefore: start, NotAfter: start.AddDate(1, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if kubelet {
		leaf.Subject = pkix.Name{CommonName: cl.Self}
		leaf.DNSNames = []string{cl.Self, "localhost"}
		for _, n := range cl.Nodes {
			if n.Name == cl.Self {
				leaf.IPAddresses = append(leaf.IPAddresses, net.ParseIP(n.Addr))
			}
		}
	} else {
		leaf.Subject = pkix.Name{CommonName: "k3s", Organization: []string{"k3s"}}
		leaf.DNSNames = []string{"kubernetes", "kubernetes.default", "kubernetes.default.svc", "kubernetes.default.svc.cluster.local", "localhost", cl.Nodes[0].Name}
		host, _, _ := strings.Cut(cl.API, ":")
		leaf.IPAddresses = []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP(host)}
		if svc, _, _ := strings.Cut(cl.Service, ":"); svc != "" {
			leaf.IPAddresses = append(leaf.IPAddresses, net.ParseIP(svc))
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
