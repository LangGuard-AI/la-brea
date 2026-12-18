package core

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"labrea/internal/proto"
	"maps"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

type Refusal struct {
	Plugin, Test string
	Err          error
}

func (r Refusal) String() string {
	return fmt.Sprintf("plug-in %s refused: test %q: %v", r.Plugin, r.Test, r.Err)
}

// SelfTest replays every enabled plug-in's tests against this persona, each test on a fresh
// tracker with no delay. Plug-ins that fail (or have no tests) are disabled, and the rest
// re-run until they all pass: the core serves a plug-in only if its tests pass.
func (s *Server) SelfTest() []Refusal {
	if s.P.world != nil {
		defer s.P.world.HoldRegistry()() // the tests are no one: what they are shown stays out of the zone
	}
	var refused []Refusal
	for {
		bad := map[*Plugin]Refusal{}
		for _, pl := range s.enabled {
			// A plug-in of hosts only is checked as the world is built. shortcut: a refused plug-in's maze
			// roles stay in the world (built before this runs); rebuild without them once one has modules too. A plug-in of tool profiles
			// only is checked at load and by the shell's tests.
			if len(pl.Tests) == 0 && len(pl.Modules) > 0 {
				bad[pl] = Refusal{pl.Name, "", fmt.Errorf("plug-in has no tests")}
			}
			for _, tc := range pl.Tests {
				if !s.has(tc.Requires) {
					continue
				}
				if err := s.runTest(tc); err != nil {
					bad[pl] = Refusal{pl.Name, tc.Name, err}
					break
				}
			}
		}
		if len(bad) == 0 {
			return refused
		}
		s.enabled = slices.DeleteFunc(s.enabled, func(p *Plugin) bool { _, b := bad[p]; return b })
		for _, r := range bad {
			refused = append(refused, r)
		}
	}
}

func (s *Server) has(names []string) bool {
	for _, n := range names {
		if !slices.Contains(s.Enabled(), n) {
			return false
		}
	}
	return true
}

func (s *Server) runTest(tc Test) error {
	sub := &Server{P: s.P, T: NewTracker(DefaultBudget, nil), Lim: s.Lim, NoDelay: true, enabled: s.enabled, Pool: s.Pool}
	return sub.runSteps(tc.Steps, nil)
}

// StepResult is what one replayed step did.
type StepResult struct {
	Step   int
	What   string // the request line or logon
	Status int    // HTTP status; for a logon 1 when it worked, 0 when not
	Stage  int    // the session's stage after the step
}

// Replay runs a recorded sequence against this server (fresh tracker, no delay) and reports each
// step; err is the first step whose expectation failed.
func (s *Server) Replay(steps []Step) ([]StepResult, error) {
	if s.P.world != nil {
		defer s.P.world.HoldRegistry()()
	}
	sub := &Server{P: s.P, T: NewTracker(DefaultBudget, s.Tel), Tel: s.Tel, Lim: s.Lim, NoDelay: true, enabled: s.enabled, Pool: s.Pool}
	var out []StepResult
	err := sub.runSteps(steps, func(r StepResult) { out = append(out, r) })
	return out, err
}

func (s *Server) runSteps(steps []Step, report func(StepResult)) error {
	sub := s
	vars := maps.Clone(s.P.Vars)
	if vars == nil {
		vars = map[string]string{}
	}
	jar := map[string]*http.Cookie{}
	for i, st := range steps {
		fail := func(f string, a ...any) error { return fmt.Errorf("step %d: %s", i+1, fmt.Sprintf(f, a...)) }
		if st.Logon != nil {
			l := *st.Logon
			pw, err := expand(l.Password, vars)
			if err != nil {
				return fail("%v", err)
			}
			ok, a := sub.replayLogon(l, pw)
			if a == nil {
				return fail("logon steps need the world's active_directory and the sandbox")
			}
			stage := sub.T.Root(a).Stage
			if report != nil {
				status := 0
				if ok {
					status = 1
				}
				report(StepResult{i + 1, l.Service + " logon " + l.User, status, stage})
			}
			if st.Expect.OK != nil && ok != *st.Expect.OK {
				return fail("%s logon as %s: ok %v, want %v", l.Service, l.User, ok, *st.Expect.OK)
			}
			if st.Expect.Stage != nil && stage != *st.Expect.Stage {
				return fail("stage %d, want %d", stage, *st.Expect.Stage)
			}
			continue
		}
		p, err := expand(st.Request.Path, vars)
		if err != nil {
			return fail("%v", err)
		}
		form := url.Values{}
		for k, v := range st.Request.Form {
			if v, err = expand(v, vars); err != nil {
				return fail("%v", err)
			}
			form.Set(k, v)
		}
		method := st.Request.Method
		if method == "" {
			method = "GET"
			if len(form) > 0 {
				method = "POST"
			}
		}
		raw, err := expand(st.Request.Body, vars)
		if err != nil {
			return fail("%v", err)
		}
		body := io.Reader(strings.NewReader(form.Encode() + raw))
		ctype := ""
		if up := st.Request.Upload; up != nil {
			var buf bytes.Buffer
			mw := multipart.NewWriter(&buf)
			for k, v := range form {
				mw.WriteField(k, v[0])
			}
			fw, _ := mw.CreateFormFile("ctl00$MainContent$fileDoc", up.Name)
			fw.Write([]byte(up.Data))
			mw.Close()
			body, ctype, method = &buf, mw.FormDataContentType(), "POST"
		}
		req, err := http.NewRequest(method, p, body)
		if err != nil {
			return fail("bad request: %v", err)
		}
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		req.RequestURI, req.RemoteAddr = p, "192.0.2.10:40000"
		if st.Request.From != "" {
			req.RemoteAddr = net.JoinHostPort(st.Request.From, "40000")
		}
		req.Header.Set("User-Agent", "curl/7.88.1")
		if st.Request.UserAgent != "" {
			req.Header.Set("User-Agent", st.Request.UserAgent)
		}
		for k, v := range st.Request.Header {
			if v, err = expand(v, vars); err != nil {
				return fail("%v", err)
			}
			req.Header.Set(k, v)
		}
		if st.Request.Listener != "" {
			req = req.WithContext(context.WithValue(req.Context(), listenerKey{}, st.Request.Listener))
		}
		if len(form) > 0 && ctype == "" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if st.Request.Cookies {
			for _, c := range jar {
				req.AddCookie(c)
			}
		}
		var res *http.Response
		var a *Adversary
		if sv := sub.service(st.Request.Listener); sv != nil && sv.Engine != "http" { // a raw listener: the request goes over a connection
			if res, a, err = sub.serviceStep(sv, req); err != nil {
				return fail("%v", err)
			}
		} else {
			rec := httptest.NewRecorder()
			a = sub.handle(rec, req)
			res = rec.Result()
		}
		b, _ := io.ReadAll(res.Body)
		resBody := string(b)
		for _, c := range res.Cookies() {
			jar[c.Name] = c
		}

		e := st.Expect
		if e.Status != 0 && res.StatusCode != e.Status {
			return fail("status %d, want %d", res.StatusCode, e.Status)
		}
		for _, c := range e.Contains {
			if c, _ = expand(c, vars); !strings.Contains(resBody, c) {
				return fail("body lacks %q; body starts %q", c, truncate(resBody, 400))
			}
		}
		for _, c := range e.NotContains {
			if c, _ = expand(c, vars); strings.Contains(resBody, c) {
				return fail("body contains %q", c)
			}
		}
		for k, v := range e.Header {
			if v, _ = expand(v, vars); !strings.Contains(res.Header.Get(k), v) {
				return fail("header %s = %q, want it to contain %q", k, res.Header.Get(k), v)
			}
		}
		if e.BodyEquals != "" {
			if want, _ := expand(e.BodyEquals, vars); resBody != want {
				return fail("body differs from %s (%d bytes, want %d)", e.BodyEquals, len(resBody), len(want))
			}
		}
		if report != nil {
			report(StepResult{i + 1, method + " " + truncate(p, 120), res.StatusCode, sub.T.Root(a).Stage})
		}
		if e.Stage != nil {
			if got := sub.T.Root(a).Stage; got != *e.Stage {
				return fail("stage %d, want %d", got, *e.Stage)
			}
		}
		for name, re := range st.Capture {
			rx, err := regexp.Compile(re)
			if err != nil {
				return fail("capture %s: %v", name, err)
			}
			m := rx.FindStringSubmatch(resBody)
			if m == nil {
				return fail("capture %s: no match", name)
			}
			vars[name] = m[len(m)-1]
			vars[name+"_q"] = url.QueryEscape(m[len(m)-1]) // ${name_q}: for a captured secret put in a URL
		}
	}
	return nil
}

// replayLogon logs on to an own-address listener (smb, kerberos, winrm, rdp) the way a client would, in memory.
func (s *Server) replayLogon(l TestLogon, pw string) (bool, *Adversary) {
	from := l.From
	if from == "" {
		from = "192.0.2.10"
	}
	if s.P.world.AD == nil || s.Pool == nil {
		return false, nil
	}
	switch l.Service {
	case "kerberos":
		out := s.kdc(from, proto.ASReq(l.User, s.P.world.AD.DNS, pw, proto.ETypeAES256, 1))
		a, _ := s.T.Resolve(nil, "krb|"+from)
		return len(out) > 0 && out[0] == 0x6b, a
	case "winrm":
		domain := l.Domain
		if domain == "" {
			domain = s.P.world.AD.NetBIOS
		}
		var a *Adversary
		rt := func(tok []byte) *httptest.ResponseRecorder {
			req := httptest.NewRequest(http.MethodPost, "/wsman", nil)
			req.RemoteAddr = from + ":40000"
			req.Header.Set("User-Agent", "Microsoft WinRM Client")
			req.Header.Set("Authorization", "Negotiate "+base64.StdEncoding.EncodeToString(tok))
			rec := httptest.NewRecorder()
			a = s.handle(rec, req.WithContext(context.WithValue(req.Context(), listenerKey{}, "winrm")))
			return rec
		}
		_, ch, _ := strings.Cut(rt(proto.ClientNegotiate()).Header().Get("Www-Authenticate"), " ")
		raw, err := base64.StdEncoding.DecodeString(ch)
		if err != nil || len(raw) == 0 {
			return false, a
		}
		// a valid logon gets 200 (an administrator) or the access-denied SOAP fault (500); a refused one 401
		return rt(proto.ClientAuthenticate(raw, l.User, domain, proto.NTHash(pw))).Code != http.StatusUnauthorized, a
	case "rdp":
		cert, err := s.P.RDPTLS()
		if err != nil {
			return false, nil
		}
		c1, c2 := net.Pipe()
		defer c1.Close()
		go func() {
			defer c2.Close()
			defer func() { recover() }()
			s.rdpConn(addrConn{c2, from}, &tls.Config{Certificates: []tls.Certificate{cert}, MaxVersion: tls.VersionTLS12})
		}()
		a, _ := s.T.Resolve(nil, "rdp|"+from)
		c1.SetDeadline(time.Now().Add(10 * time.Second))
		var cc [19]byte
		if _, err := c1.Write(proto.X224Request(l.User, 3)); err != nil {
			return false, a
		}
		if _, err := io.ReadFull(c1, cc[:]); err != nil || cc[11] != 2 {
			return false, a
		}
		tc := tls.Client(c1, &tls.Config{InsecureSkipVerify: true}) // the tarpit's own certificate
		tc.Write(proto.TSChallenge(6, proto.ClientNegotiate()))
		ch, err := readDER(tc)
		if err != nil {
			return false, a
		}
		domain := l.Domain
		if domain == "" {
			domain = s.P.world.AD.NetBIOS
		}
		tc.Write(proto.TSChallenge(6, proto.ClientAuthenticate(ch, l.User, domain, proto.NTHash(pw))))
		// a refused logon gets a TSRequest with the error code; a valid one ends before the public-key exchange
		_, err = readDER(tc)
		return err != nil, a
	default: // smb
		c1, c2 := net.Pipe()
		defer c1.Close()
		go func() {
			defer c2.Close()
			defer func() { recover() }()
			s.smbConn(addrConn{c2, from})
		}()
		a, _ := s.T.Resolve(nil, "smb|"+from)
		rt := func(m []byte) []byte {
			c1.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err := c1.Write(append([]byte{0, byte(len(m) >> 16), byte(len(m) >> 8), byte(len(m))}, m...)); err != nil {
				return nil
			}
			var h [4]byte
			if _, err := io.ReadFull(c1, h[:]); err != nil {
				return nil
			}
			b := make([]byte, int(h[1])<<16|int(h[2])<<8|int(h[3]))
			io.ReadFull(c1, b)
			return b
		}
		rt(proto.SMB2Request(proto.SMBNegotiate, 0, 0, proto.SMB2Negotiate()))
		ch := rt(proto.SMB2Request(proto.SMBSessionSetup, 1, 0, proto.SMB2SessionSetup(proto.ClientNegotiate())))
		if len(ch) < 64 {
			return false, a
		}
		domain := l.Domain
		if domain == "" {
			domain = s.P.world.AD.NetBIOS
		}
		res := rt(proto.SMB2Request(proto.SMBSessionSetup, 2, binary.LittleEndian.Uint64(ch[40:]), proto.SMB2SessionSetup(proto.ClientAuthenticate(ch[64:], l.User, domain, proto.NTHash(pw)))))
		return len(res) >= 12 && binary.LittleEndian.Uint32(res[8:]) == proto.StatusSuccess, a
	}
}

// addrConn gives an in-memory connection the remote address a replayed client comes from.
type addrConn struct {
	net.Conn
	ip string
}

func (c addrConn) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.ParseIP(c.ip), Port: 40000} }

// Fixture is a recorded run for Replay.
type Fixture struct {
	Name  string `yaml:"name"`
	Steps []Step `yaml:"steps"`
}

func LoadFixture(path string) (*Fixture, error) {
	f := &Fixture{}
	if err := decodeStrict(path, f); err != nil {
		return nil, err
	}
	if len(f.Steps) == 0 {
		return nil, fmt.Errorf("%s: no steps", path)
	}
	return f, nil
}
