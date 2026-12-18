package content

import (
	"encoding/base64"
	"regexp"
	"strings"
	"testing"
)

func TestSanitize(t *testing.T) {
	jwtPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"kubernetes/serviceaccount","sub":"system:serviceaccount:payments:deployer"}`))
	jwt := "eyJhbGciOiJSUzI1NiJ9." + jwtPayload + ".c2lnbmF0dXJlLXNpZ25hdHVyZS1zaWduYXR1cmU"
	secrets := []string{"Pg$ecret-2026", "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", jwt,
		"MIIEvQIBADANBgkqhkiG9w0BAQEFAASC", "31d6cfe0d16ae931b73c59d7e0c089c0", "$6$rounds=5000$saltsalt$hashhashhashhash", "hunter2hunter2", "8.8.4.4"}
	in := `
seed: 1
# capture of acme-corp.com, 2026-11
hosts:
  - hostname: db01.acme-corp.com
    addr: 10.1.3.15
    files:
      /etc/app.conf: "Host=db01.acme-corp.com;Port=5432;Username=app;Password=Pg$ecret-2026;"
      /root/.aws/credentials: "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
      /var/run/secrets/token: "` + jwt + `"
      /root/key.pem: "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n"
      /tmp/dump.txt: "Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::"
      /etc/shadow: "root:$6$rounds=5000$saltsalt$hashhashhashhash:19700:0:99999:7:::"
      /opt/app/.env: "API_TOKEN=hunter2hunter2\nUPSTREAM=8.8.4.4\nKEEP=${issued:postgres:postgres}\n"
      /home/jdoe@acme-corp.com/notes: "ping 10.1.4.10 and 192.168.1.1"
`
	out, found, err := Sanitize([]byte(in), Map{Names: map[string]string{"acme-corp.com": "brindlewoodpay.example", "acme": "Brindlewood"}, Nets: map[string]string{"10.1.": "10.20."}})
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, sec := range secrets {
		if strings.Contains(s, sec) {
			t.Errorf("secret survived: %q", sec)
		}
	}
	for _, want := range []string{"Password=${issued:postgres:app}", "${issued:awskey:", "${issued:awssecret:", "${issued:k8s:system:serviceaccount:payments:deployer}",
		"[private key removed]", "Administrator:500:[hash removed]:::", "root:[hash removed]:19700", "API_TOKEN=${issued:secret:api_token}",
		"KEEP=${issued:postgres:postgres}", "db01.brindlewoodpay.example", "10.20.3.15", "10.20.4.10", "192.168.1.1", "UPSTREAM=203.0.113.",
		"/home/jdoe@brindlewoodpay.example/notes", "capture of brindlewoodpay.example"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in:\n%s", want, s)
		}
	}
	if strings.Contains(strings.ToLower(s), "acme") {
		t.Errorf("a real name survived:\n%s", s)
	}
	for _, f := range found {
		for _, sec := range secrets {
			if strings.Contains(f.Path+f.Hash, sec) {
				t.Errorf("report leaks %q", sec)
			}
		}
	}
}

func TestSanitizeBase64AndSecretFields(t *testing.T) {
	pem := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsecretkeymaterial\n-----END RSA PRIVATE KEY-----\n"
	kubeconfig := "users:\n- name: admin\n  user:\n    client-key-data: " + base64.StdEncoding.EncodeToString([]byte(pem)) + "\n    server: https://k8s.acme-corp.com:6443\n"
	in := `
hosts:
  - hostname: k8s01
    files:
      /root/.kube/config: "` + strings.ReplaceAll(kubeconfig, "\n", `\n`) + `"
cluster:
  secrets:
    - name: db
      data: {username: ` + base64.StdEncoding.EncodeToString([]byte("app")) + `, password: ` + base64.StdEncoding.EncodeToString([]byte("hunter2!x")) + `}
app:
  api_token: plainvalue123
  token_url: https://login.acme-corp.com/token
tables:
  - credential: {secret_column: password}
`
	out, found, err := Sanitize([]byte(in), Map{Names: map[string]string{"acme-corp.com": "brindlewoodpay.example"}})
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, sec := range []string{"secretkeymaterial", base64.StdEncoding.EncodeToString([]byte(pem))[:40], "hunter2!x", base64.StdEncoding.EncodeToString([]byte("hunter2!x")), "plainvalue123"} {
		if strings.Contains(s, sec) {
			t.Errorf("secret survived: %q\n%s", sec, s)
		}
	}
	m := regexp.MustCompile(`client-key-data: ([A-Za-z0-9+/=]+)`).FindStringSubmatch(s)
	if m == nil {
		t.Fatalf("client-key-data gone:\n%s", s)
	}
	if dec, _ := base64.StdEncoding.DecodeString(m[1]); string(dec) != "[private key removed]\n" {
		t.Errorf("client-key-data decodes to %q", dec)
	}
	for _, want := range []string{"username: app", "password: '${issued:secret:password}'", "api_token: ${issued:secret:api_token}", "token_url: https://login.brindlewoodpay.example/token", "secret_column: password"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in:\n%s", want, s)
		}
	}
	if len(found) == 0 {
		t.Fatal("no findings")
	}
}

func FuzzSanitize(f *testing.F) {
	f.Add("a: \"Password=x1234567;User Id=sa\"\nb: [AKIAIOSFODNN7EXAMPLE, 1.2.3.4]\n")
	f.Fuzz(func(t *testing.T, in string) {
		out, _, err := Sanitize([]byte(in), Map{Names: map[string]string{"x": "y"}, Nets: map[string]string{"1.": "10."}})
		if err == nil && strings.Contains(string(out), "AKIAIOSFODNN7EXAMPLE") {
			t.Fatal("aws key survived")
		}
	})
}

func TestSanitizeProsePassword(t *testing.T) {
	in := "notes: \"Rotated: the password is now Summer2026! for svc. Password is required. password is incorrect\"\n"
	out, found, err := Sanitize([]byte(in), Map{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "Summer2026") || !strings.Contains(string(out), "Password is required") || !strings.Contains(string(out), "password is incorrect") || len(found) != 1 {
		t.Fatalf("%s %+v", out, found)
	}
}
