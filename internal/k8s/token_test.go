package k8s

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"labrea/internal/salt"
)

// A kubeconfig token is a token Secret the admin made or a kubectl create token one, per deployment;
// the Secret exists only for the first, under the name the token names; a pod's is a projected token.
func TestTokens(t *testing.T) {
	defer salt.Set(nil)
	claims := func(tok string) map[string]any {
		p := strings.Split(tok, ".")
		b, _ := base64.RawURLEncoding.DecodeString(p[1])
		var m map[string]any
		if len(p) != 3 || json.Unmarshal(b, &m) != nil || len(p[2]) != 342 {
			t.Fatalf("not a k3s service-account JWT: %s", tok)
		}
		return m
	}
	variants := map[bool]bool{}
	for i := 0; len(variants) < 2; i++ {
		salt.Set([]byte(fmt.Sprint("seed", i)))
		c := testCluster()
		c.Pods[0].ServiceAccount = "api"
		c.Accounts = append(c.Accounts, Account{Name: "system:serviceaccount:payments:deployer"}, Account{Name: "system:serviceaccount:payments:api"})
		c.Secrets = nil
		if err := c.Check(); err != nil {
			t.Fatal(err)
		}
		uid := str(c.saObj("payments", "deployer"), "metadata", "uid")
		m := claims(c.Token("payments", "deployer"))
		name, _ := m["kubernetes.io/serviceaccount/secret.name"].(string)
		variants[name != ""] = true
		var list struct{ Items []obj }
		json.Unmarshal(c.Handle(Request{Method: "GET", Path: "/api/v1/namespaces/payments/secrets", Account: "admin"}).Body, &list)
		if name != "" { // a Secret of the admin's: the legacy claims, and the Secret listed under that name
			if len(list.Items) != 1 || str(list.Items[0], "metadata", "name") != name || str(list.Items[0], "type") != SATokenType ||
				m["kubernetes.io/serviceaccount/service-account.uid"] != uid || m["iss"] != "kubernetes/serviceaccount" || m["exp"] != nil || strings.Contains(name[len("deployer"):], "-token-") {
				t.Fatalf("token Secret %q: %v\n%v", name, m, list.Items)
			}
		} else if exp, _ := m["exp"].(float64); len(list.Items) != 0 || m["iss"] != "https://kubernetes.default.svc.cluster.local" ||
			time.Unix(int64(exp), 0).Before(time.Now()) || dig(m, "kubernetes.io", "serviceaccount", "uid") != uid {
			t.Fatalf("kubectl create token: %v, secrets %v", m, list.Items)
		}
		if m := claims(c.Token("payments", "api")); dig(m, "kubernetes.io", "pod", "name") != "api-1" || dig(m, "kubernetes.io", "warnafter") == nil {
			t.Fatalf("a pod's token: %v", m)
		}
	}
}
