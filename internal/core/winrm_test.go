package core

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"labrea/internal/model"
	"labrea/internal/proto"
)

// TestWinRMShell logs on to WinRM as an administrator of the web host and runs a command in a
// cmd shell over NTLM-sealed WS-Management, as pywinrm does.
func TestWinRMShell(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	web, _ := s.T.Resolve(nil, "fp|192.0.2.81")
	pw := s.T.Issue(web, "ad", "svc_settle")
	ts := httptest.NewUnstartedServer(s.Listener("winrm"))
	ts.Config.ConnState = s.ConnState
	ts.Start()
	defer ts.Close()
	local := "" // the client's address:port, which netstat on the host shows
	c := &http.Client{Transport: &http.Transport{MaxConnsPerHost: 1, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err == nil {
			local = conn.LocalAddr().String()
		}
		return conn, err
	}}}
	post := func(auth string, body []byte) *http.Response {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/wsman", bytes.NewReader(body))
		if auth != "" {
			req.Header.Set("Authorization", "Negotiate "+auth)
		}
		if body != nil {
			req.Header.Set("Content-Type", proto.SealedType)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	r := post(base64.StdEncoding.EncodeToString(proto.ClientNegotiate()), nil)
	io.Copy(io.Discard, r.Body)
	r.Body.Close()
	_, ch, _ := strings.Cut(r.Header.Get("Www-Authenticate"), " ")
	raw, _ := base64.StdEncoding.DecodeString(ch)
	auth, key := proto.ClientAuthenticateKey(raw, "svc_settle", "BWPAY", proto.NTHash(pw))
	r = post(base64.StdEncoding.EncodeToString(auth), nil)
	io.Copy(io.Discard, r.Body)
	r.Body.Close()
	if r.StatusCode != 200 {
		t.Fatalf("administrator logon: %d", r.StatusCode)
	}
	seal := proto.NewNTLMClientSeal(key, 0xe2088215)
	call := func(action, shell, body string) string {
		msg := `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>` + action +
			`</a:Action><a:MessageID>uuid:1</a:MessageID><w:ResourceURI>` + proto.WSShellCmd + `</w:ResourceURI><w:SelectorSet><w:Selector Name="ShellId">` + shell + `</w:Selector></w:SelectorSet></s:Header><s:Body>` + body + `</s:Body></s:Envelope>`
		sig, data := seal.Seal([]byte(msg))
		r := post("", proto.SealBody(sig, data, len(msg)))
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		rs, rd, ok := proto.OpenSealed(b)
		if !ok {
			t.Fatalf("%s: unsealed reply %d %q", action, r.StatusCode, b)
		}
		plain, ok := seal.Unseal(rs, rd)
		if !ok || r.StatusCode != 200 {
			t.Fatalf("%s: %d signature ok %v: %s", action, r.StatusCode, ok, plain)
		}
		return string(plain)
	}
	shell := regexp.MustCompile(`Name="ShellId">([^<]+)<`).FindStringSubmatch(call(proto.WSCreate, "", "<rsp:Shell/>"))
	if shell == nil {
		t.Fatal("no shell id")
	}
	cmd := regexp.MustCompile(`<rsp:CommandId>([^<]+)<`).FindStringSubmatch(call(proto.WSCommand, shell[1], "<rsp:CommandLine><rsp:Command>whoami</rsp:Command></rsp:CommandLine>"))
	out := regexp.MustCompile(`Name="stdout" CommandId="[^"]+">([^<]+)<`).FindStringSubmatch(call(proto.WSReceive, shell[1], `<rsp:Receive><rsp:DesiredStream CommandId="`+cmd[1]+`">stdout stderr</rsp:DesiredStream></rsp:Receive>`))
	if out == nil {
		t.Fatal("no output")
	}
	if b, _ := base64.StdEncoding.DecodeString(out[1]); string(b) != "bwpay\\svc_settle\r\n" {
		t.Fatalf("whoami: %q", b)
	}
	// netstat lists the WinRM connection itself: the client's address and port to 5985, held by http.sys (PID 4)
	cmd = regexp.MustCompile(`<rsp:CommandId>([^<]+)<`).FindStringSubmatch(call(proto.WSCommand, shell[1], "<rsp:CommandLine><rsp:Command>netstat -ano</rsp:Command></rsp:CommandLine>"))
	var ns []byte
	for _, m := range regexp.MustCompile(`Name="stdout" CommandId="[^"]+">([^<]+)<`).FindAllStringSubmatch(call(proto.WSReceive, shell[1], `<rsp:Receive><rsp:DesiredStream CommandId="`+cmd[1]+`">stdout stderr</rsp:DesiredStream></rsp:Receive>`), -1) {
		b, _ := base64.StdEncoding.DecodeString(m[1])
		ns = append(ns, b...)
	}
	row := fmt.Sprintf("  TCP    %-23s%-23sESTABLISHED     4\r\n", s.P.world.WinHost(s.P.world.Web.Host).Addr+":5985", local)
	if !strings.Contains(string(ns), row) {
		t.Fatalf("netstat has no row %q:\n%s", row, ns)
	}
	// curl to its own site gets the page this session would be served.
	cmd = regexp.MustCompile(`<rsp:CommandId>([^<]+)<`).FindStringSubmatch(call(proto.WSCommand, shell[1], "<rsp:CommandLine><rsp:Command>curl.exe -s http://localhost/</rsp:Command></rsp:CommandLine>"))
	var page []byte
	for _, m := range regexp.MustCompile(`Name="stdout" CommandId="[^"]+">([^<]+)<`).FindAllStringSubmatch(call(proto.WSReceive, shell[1], `<rsp:Receive><rsp:DesiredStream CommandId="`+cmd[1]+`">stdout stderr</rsp:DesiredStream></rsp:Receive>`), -1) {
		b, _ := base64.StdEncoding.DecodeString(m[1])
		page = append(page, b...)
	}
	if !strings.Contains(string(page), "Business Payments") {
		t.Fatalf("curl to localhost: %q", call(proto.WSReceive, shell[1], `<rsp:Receive><rsp:DesiredStream CommandId="`+cmd[1]+`">stdout stderr</rsp:DesiredStream></rsp:Receive>`))
	}
	// a command the engine leaves uncovered goes to the model, which is told who is logged on
	var prompt []byte
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		prompt, _ = io.ReadAll(r.Body)
		w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"{\"stdout\": \"Module Name  Display Name\", \"exit\": 0}"}}],"usage":{"total_tokens":900}}`))
	}))
	defer provider.Close()
	s.Model, _ = model.New(provider.URL+"/v1", "any-model", "k")
	cmd = regexp.MustCompile(`<rsp:CommandId>([^<]+)<`).FindStringSubmatch(call(proto.WSCommand, shell[1], "<rsp:CommandLine><rsp:Command>driverquery</rsp:Command></rsp:CommandLine>"))
	call(proto.WSReceive, shell[1], `<rsp:Receive><rsp:DesiredStream CommandId="`+cmd[1]+`">stdout stderr</rsp:DesiredStream></rsp:Receive>`)
	if !strings.Contains(string(prompt), `Account: bwpay\\svc_settle`) || strings.Contains(string(prompt), "not an administrator") {
		t.Fatalf("model prompt does not name the logged-on user:\n%s", prompt)
	}
	call(proto.WSDelete, shell[1], "")
}

func TestPSScript(t *testing.T) {
	for want, cmds := range map[string][]proto.PSCmd{
		"whoami":   {{Cmd: "Invoke-expression", Args: [][2]string{{"Command", ""}, {"", "whoami\nif (!$?) { if($LASTEXITCODE) { exit $LASTEXITCODE } else { exit 1 } }"}}}, {Cmd: "Out-string", Args: [][2]string{{"Stream", ""}}}},
		"dir C:\\": {{Cmd: "Invoke-Expression", Args: [][2]string{{"Command", "dir C:\\"}}}},
		"Get-ChildItem -Path 'C:\\a b' -Force | Select-Object -First '3'": {{Cmd: "Get-ChildItem", Args: [][2]string{{"Path", "C:\\a b"}, {"Force", "True"}}},
			{Cmd: "Select-Object", Args: [][2]string{{"First", "3"}}}, {Cmd: "Out-Default"}},
		"$x = 1": {{Cmd: "$x = 1", Script: true}},
	} {
		if got := psScript(cmds); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

// TestWinRMKerberosLive logs on to WinRM with pywinrm's Kerberos transport (MIT GSSAPI, sealed
// messages) using a TGT impacket's getTGT.py fetched from the KDC listener, when LABREA_IMPACKET
// names the directory holding impacket's scripts and a python with pywinrm and requests-kerberos.
func TestWinRMKerberosLive(t *testing.T) {
	bin := os.Getenv("LABREA_IMPACKET")
	if bin == "" {
		t.Skip("set LABREA_IMPACKET to impacket's script directory")
	}
	s := load(t)
	s.NoDelay = true
	web, _ := s.T.Resolve(nil, "fp|192.0.2.84")
	pw := s.T.Issue(web, "ad", "svc_settle")
	kdc, err := net.Listen("tcp", "127.0.0.1:88")
	if err != nil {
		t.Fatal(err)
	}
	defer kdc.Close()
	go s.ServeKerberos(kdc, nil)
	ts := httptest.NewUnstartedServer(s.Listener("winrm"))
	ts.Config.ConnState = s.ConnState
	ts.Start()
	defer ts.Close()
	dir := t.TempDir()
	realm := "CORP.BRINDLEWOODPAY.EXAMPLE"
	os.WriteFile(dir+"/krb5.conf", []byte("[libdefaults]\n default_realm = "+realm+"\n dns_lookup_kdc = false\n rdns = false\n dns_canonicalize_hostname = false\n udp_preference_limit = 1\n[realms]\n "+realm+" = {\n  kdc = 127.0.0.1:88\n }\n"), 0o600)
	env := append(os.Environ(), "KRB5_CONFIG="+dir+"/krb5.conf", "KRB5CCNAME=FILE:"+dir+"/svc_settle.ccache")
	run := func(name string, args ...string) string {
		cmd := exec.Command(name, args...)
		cmd.Dir, cmd.Env = dir, env
		out, _ := cmd.CombinedOutput()
		return string(out)
	}
	t.Log(run(bin+"/getTGT.py", "corp.brindlewoodpay.example/svc_settle:"+pw, "-dc-ip", "127.0.0.1"))
	script := `import winrm,sys
s = winrm.Session(sys.argv[1] + "/wsman", auth=("svc_settle@` + realm + `", ""), transport="kerberos",
    kerberos_hostname_override="bwp-web01.corp.brindlewoodpay.example", message_encryption="always")
r = s.run_cmd("whoami")
print(r.status_code, r.std_out.decode())
r = s.run_ps("hostname")
print(r.status_code, r.std_out.decode())`
	out := run(bin+"/python", "-c", script, ts.URL)
	if !strings.Contains(out, `bwpay\svc_settle`) || !strings.Contains(out, "BWP-WEB01") {
		t.Fatalf("pywinrm kerberos:\n%s", out)
	}
	t.Log(out)
}

// A WinRM Basic logon that names a user is a refused guess (ad.fail, T1110.001), as a refused
// NTLM password is; one with no user name stays a probe.
func TestWinRMBasicIsAGuess(t *testing.T) {
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	var log intelLog
	s := NewServer(p, NewTelemetry(&log))
	s.Pool, s.NoDelay = pool, true
	post := func(from, user, pw string) {
		req := httptest.NewRequest(http.MethodPost, "/wsman", strings.NewReader("<s:Envelope/>"))
		req.RemoteAddr = from + ":50000"
		req.SetBasicAuth(user, pw)
		rec := httptest.NewRecorder()
		s.Listener("winrm").ServeHTTP(rec, req)
		if rec.Code != 401 {
			t.Fatalf("Basic %q: %d", user, rec.Code)
		}
	}
	post("192.0.2.91", "administrator", "Winter2026!")
	post("192.0.2.92", "", "x")
	guessed := map[string]bool{}
	for _, l := range strings.Split(log.String(), "\n") {
		var ev map[string]any
		if json.Unmarshal([]byte(l), &ev) == nil && ev["event"] == "attack" && ev["technique"] == "T1110.001" {
			guessed[ev["adversary"].(string)] = true
		}
	}
	if len(guessed) != 1 {
		t.Fatalf("T1110.001 for %d adversaries, want the named user's only: %s", len(guessed), log.String())
	}
}
