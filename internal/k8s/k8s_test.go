package k8s

import (
	"encoding/json"
	"strings"
	"testing"
)

func testCluster() *Cluster {
	c := &Cluster{Version: "v1.28.5+k3s1", API: "10.0.0.1:6443", Created: "2025-02-03",
		Nodes:      []Node{{Name: "n1", Addr: "10.0.0.1"}, {Name: "n2", Addr: "10.0.0.2"}},
		Namespaces: []string{"default", "kube-system", "payments"},
		Pods: []Pod{{Name: "api-1", Namespace: "payments", Node: "n2", Host: "api", User: "app", Containers: []Container{{Name: "api", Image: "x"}}},
			{Name: "dns-1", Namespace: "kube-system", Node: "n1", Containers: []Container{{Name: "dns", Image: "y"}}}},
		Secrets: []Secret{{Name: "db", Namespace: "payments", Data: map[string]string{"password": "pw"}},
			{Name: "root", Namespace: "kube-system", Data: map[string]string{"k": "v"}}},
		Accounts: []Account{{Name: "dep", Namespaces: []string{"payments"}, Read: []string{"pods", "secrets"}, Write: []string{"pods"}},
			{Name: "admin", Namespaces: []string{"*"}, Read: []string{"*"}, Write: []string{"*"}}}}
	if err := c.Check(); err != nil {
		panic(err)
	}
	return c
}

func TestAPI(t *testing.T) {
	c := testCluster()
	get := func(acct, path string) Response {
		path, q, _ := strings.Cut(path, "?")
		return c.Handle(Request{Method: "GET", Path: path, Query: q, Account: acct, Pretty: true})
	}
	cases := []struct {
		acct, path string
		status     int
		has, class string
	}{
		{"", "/version", 200, `"gitVersion": "v1.28.5+k3s1"`, ""},
		{"", "/api/v1/namespaces", 401, "Unauthorized", ""},
		{"dep", "/api/v1/namespaces/payments/secrets", 200, `"password": "cHc="`, "lateral"},
		{"dep", "/api/v1/namespaces/kube-system/secrets", 403, `User \"dep\" cannot list resource \"secrets\" in API group \"\" in the namespace \"kube-system\"`, ""},
		{"dep", "/api/v1/secrets", 403, "at the cluster scope", ""},
		{"dep", "/api/v1/namespaces", 403, `cannot list resource \"namespaces\"`, ""},
		{"admin", "/api/v1/namespaces/kube-system/secrets", 200, `"name": "root"`, "deep"},
		{"admin", "/api/v1/namespaces/payments/secrets/nope", 404, `secrets \"nope\" not found`, ""},
		{"admin", "/api/v1/nodes", 200, `"kubeletVersion": "v1.28.5+k3s1"`, ""},
		{"admin", "/api/v1/nodes/n1", 200, `"kernelVersion": "6.8.0-1021-azure"`, ""}, // installed Feb 2025, not rebooted since
		{"admin", "/api/v1/pods", 200, `"dns-1"`, ""},
		{"admin", "/api/v1/namespaces/payments/serviceaccounts", 200, `"default"`, ""},
		{"admin", "/api/v1/namespaces/payments/configmaps", 200, `"ConfigMapList"`, ""},
		{"admin", "/apis/apps/v1/deployments", 200, `"kind": "DeploymentList"`, ""},
		{"admin", "/api/v1/pods?fieldSelector=spec.nodeName%3Dn1,status.phase!%3DFailed", 200, `"dns-1"`, ""},
		{"admin", "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/n1", 200, `"holderIdentity": "n1"`, ""},
		{"admin", "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices?labelSelector=kubernetes.io/service-name%3Dkubernetes", 200, `"10.0.0.1"`, ""},
		{"admin", "/api/v1/namespaces/kube-system/services/kube-dns", 200, `"clusterIP": "10.43.0.10"`, ""},
		{"admin", "/api/v1/namespaces/default/services/kubernetes", 200, `"targetPort": 6443`, ""},
		{"admin", "/api/v1/namespaces/default/endpoints/kubernetes", 200, `"ip": "10.0.0.1"`, ""},
		{"admin", "/api/v1/namespaces/payments/configmaps/kube-root-ca.crt", 200, `"ca.crt"`, ""},
		{"admin", "/api/v1/namespaces/kube-system/configmaps/coredns", 200, `"NodeHosts": "10.0.0.1 n1`, ""},
	}
	for _, tc := range cases {
		r := get(tc.acct, tc.path)
		if strings.Contains(tc.path, "nodeName") && strings.Contains(string(r.Body), "api-1") {
			t.Errorf("fieldSelector kept a pod on another node")
		}
		if r.Status != tc.status || !strings.Contains(string(r.Body), tc.has) || r.Class != tc.class {
			t.Errorf("%s %s: %d class %q\n%s", tc.acct, tc.path, r.Status, r.Class, r.Body)
		}
	}
	body := `{"metadata":{"name":"p"},"spec":{"containers":[{"name":"c","image":"alpine"}]}}`
	r := c.Handle(Request{Method: "POST", Path: "/api/v1/namespaces/payments/pods", Account: "dep", Body: []byte(body)})
	if r.Status != 201 || r.Changes["payments/p"] == nil {
		t.Fatalf("create: %d %v", r.Status, r.Changes)
	}
	c.Apply(r.Changes)
	if r := c.Handle(Request{Method: "POST", Path: "/api/v1/namespaces/payments/pods", Account: "dep", Body: []byte(body)}); r.Status != 409 {
		t.Fatalf("duplicate create: %d", r.Status)
	}
	review := `{"spec":{"resourceAttributes":{"namespace":"payments","verb":"create","resource":"pods","subresource":"exec"}}}`
	r = c.Handle(Request{Method: "POST", Path: "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", Account: "dep", Body: []byte(review)})
	var rv struct{ Status struct{ Allowed bool } }
	json.Unmarshal(r.Body, &rv)
	if r.Status != 201 || rv.Status.Allowed {
		t.Fatalf("access review: %d %s", r.Status, r.Body)
	}
}

func TestKubelet(t *testing.T) {
	c := testCluster()
	r := c.Handle(Request{Method: "GET", Path: "/pods", Kubelet: "n2"})
	if !strings.Contains(string(r.Body), "api-1") || strings.Contains(string(r.Body), "dns-1") || r.Class != "discover" {
		t.Fatalf("pods on n2: %s", r.Body)
	}
	r = c.Handle(Request{Method: "POST", Path: "/run/payments/api-1/api", Body: []byte("cmd=id"), Kubelet: "n2"})
	if r.Run == nil || r.Run.Cmd != "id" || r.Run.Host != "api" || r.Run.User != "app" || r.Class != "lateral" {
		t.Fatalf("run: %+v", r)
	}
	if r := c.Handle(Request{Method: "POST", Path: "/run/kube-system/dns-1/dns", Body: []byte("cmd=id"), Kubelet: "n2"}); r.Status != 404 || r.Run != nil {
		t.Fatalf("pod on another node ran: %d", r.Status)
	}
	if r := c.Handle(Request{Method: "POST", Path: "/run/payments/api-1/nope", Body: []byte("cmd=id"), Kubelet: "n2"}); r.Status != 500 {
		t.Fatalf("unknown container: %d", r.Status)
	}
}

func FuzzHandle(f *testing.F) {
	f.Add("GET", "/api/v1/namespaces/payments/secrets", "watch=1", "", "dep", "")
	f.Add("POST", "/api/v1/namespaces/payments/pods", "", `{"metadata":{"name":"p"},"spec":{"containers":[{}]}}`, "dep", "")
	f.Add("POST", "/run/payments/api-1/api", "cmd=id", "cmd=x", "", "n2")
	f.Add("POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", "", `{"spec":{}}`, "admin", "")
	f.Fuzz(func(t *testing.T, method, path, query, body, acct, kubelet string) {
		c := testCluster()
		r := c.Handle(Request{Method: method, Path: path, Query: query, Body: []byte(body), Account: acct, Kubelet: kubelet})
		if r.Status < 200 || r.Status > 599 {
			t.Fatalf("status %d", r.Status)
		}
		if acct == "dep" && r.Status == 200 && strings.Contains(path, "kube-system") && kubelet == "" {
			t.Fatalf("RBAC let dep into kube-system: %s", path)
		}
		c.Apply(r.Changes)
	})
}

func TestDiscoveryTableExec(t *testing.T) {
	c := testCluster()
	if r := c.Handle(Request{Method: "GET", Path: "/api/v1", Account: "dep"}); !strings.Contains(string(r.Body), `"name":"pods/exec"`) {
		t.Fatalf("discovery: %s", r.Body)
	}
	r := c.Handle(Request{Method: "GET", Path: "/api/v1/namespaces/payments/pods", Account: "dep", Table: true})
	if !strings.Contains(string(r.Body), `"kind":"Table"`) || !strings.Contains(string(r.Body), `"cells":["api-1","1/1","Running",0,`) {
		t.Fatalf("table: %s", r.Body)
	}
	if r := c.Handle(Request{Method: "GET", Path: "/apis/apps/v1/namespaces/payments/deployments", Account: "dep"}); r.Status != 403 {
		t.Fatalf("apps without rights: %d %s", r.Status, r.Body)
	}
	if r := c.Handle(Request{Method: "GET", Path: "/apis/apps/v1/namespaces/payments/deployments", Account: "admin"}); !strings.Contains(string(r.Body), `"kind":"DeploymentList"`) {
		t.Fatalf("apps: %s", r.Body)
	}
	exec := "/api/v1/namespaces/payments/pods/api-1/exec"
	if r := c.Handle(Request{Method: "GET", Path: exec, Query: "command=id", Account: "dep", Upgrade: true}); r.Status != 403 {
		t.Fatalf("exec without create: %d", r.Status)
	}
	r = c.Handle(Request{Method: "GET", Path: exec, Query: "command=sh&command=-c&command=echo+'a+b'", Account: "admin", Upgrade: true})
	if r.Status != 101 || r.Run == nil || r.Run.Cmd != `sh -c 'echo '\''a b'\'''` {
		t.Fatalf("exec: %d %+v", r.Status, r.Run)
	}
	if r := c.Handle(Request{Method: "GET", Path: exec, Query: "command=id", Account: "admin"}); r.Status != 400 {
		t.Fatalf("exec without upgrade: %d", r.Status)
	}
}
