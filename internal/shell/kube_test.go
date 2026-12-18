package shell

import (
	"strings"
	"testing"

	"labrea/internal/k8s"
)

func kubeHost(t testing.TB) *Host {
	h := testHost(t)
	h.Sizes["/usr/local/bin/kubectl"] = 49582080
	h.Files["/opt/deploy/kubeconfig"] = "apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: AAAA\n    server: https://10.0.0.1:6443\n  name: c\ncontexts:\n- context:\n    cluster: c\n    namespace: payments\n    user: u\n  name: x\nusers:\n- name: u\n  user:\n    token: tok-dep\n"
	h.Files["/opt/deploy/multi"] = "clusters:\n- cluster: {server: 'https://10.9.9.9:6443'}\n  name: old\n- cluster: {server: 'https://10.0.0.1:6443', insecure-skip-tls-verify: true}\n  name: prod\ncontexts:\n- context: {cluster: old, user: nobody}\n  name: legacy\n- context: {cluster: prod, user: dep, namespace: payments}\n  name: prod\ncurrent-context: prod\nusers:\n- name: nobody\n  user: {token: x}\n- name: dep\n  user: {token: tok-dep}\n"
	pod := &Host{Hostname: "api-1", Addr: "10.42.1.5", Users: []User{{Name: "app", UID: 1001, GID: 1001, Home: "/app", Shell: "/bin/sh"}},
		Groups: []Group{{Name: "app", GID: 1001}}, Dirs: []string{"/app"}, Files: map[string]string{"/app/settings.json": "{\"k\": 1}\n"}}
	if err := pod.Fill(); err != nil {
		t.Fatal(err)
	}
	h.Cluster = &k8s.Cluster{Version: "v1.28.5+k3s1", API: "10.0.0.1:6443", Service: "10.43.0.1:443", Created: "2025-02-03",
		Nodes:      []k8s.Node{{Name: "n1", Addr: "10.0.0.1", Roles: []string{"control-plane", "master"}}, {Name: "n2", Addr: "10.0.0.2"}},
		Namespaces: []string{"default", "kube-system", "payments"},
		Pods: []k8s.Pod{{Name: "api-1", Namespace: "payments", Node: "n2", Host: "api-1", User: "app", Created: "2026-11-30",
			Containers: []k8s.Container{{Name: "api", Image: "x"}}}},
		Secrets:  []k8s.Secret{{Name: "db", Namespace: "payments", Data: map[string]string{"password": "pw"}}},
		Accounts: []k8s.Account{{Name: "system:serviceaccount:payments:deployer", Namespaces: []string{"payments"}, Read: []string{"pods", "secrets"}, Write: []string{"pods", "pods/exec"}}},
		Tokens:   map[string]string{"tok-dep": "system:serviceaccount:payments:deployer"}}
	h.Cluster.Check()
	h.Pods = map[string]*Host{"api-1": pod}
	return h
}

func TestKubectl(t *testing.T) {
	kc := "kubectl --kubeconfig /opt/deploy/kubeconfig "
	cases := []struct{ cmd, out, err string }{
		{"kubectl get pods", "", "The connection to the server localhost:8080 was refused"},
		{kc + "get pods", "NAME    READY   STATUS    RESTARTS   AGE\napi-1   1/1     Running   0", ""},
		{"kubectl --kubeconfig /opt/deploy/multi get pods", "api-1   1/1     Running", ""},
		{kc + "get secrets", "db                Opaque                                1      ", ""}, // and the deployer's token Secret
		{kc + "get secret db -o json", `"password": "cHc="`, ""},
		{kc + "get secret db -o yaml", "password: cHc=", ""},
		{kc + "-n kube-system get secrets", "", `Error from server (Forbidden): secrets is forbidden: User "system:serviceaccount:payments:deployer" cannot list resource "secrets" in API group "" in the namespace "kube-system"`},
		{kc + "get secrets -A", "", "at the cluster scope"},
		{kc + "auth can-i list secrets", "yes", ""},
		{kc + "auth can-i list secrets -n kube-system", "no", ""},
		{kc + "auth whoami", "system:serviceaccount:payments:deployer", ""},
		{kc + "version", "Server Version: v1.28.5+k3s1", ""},
		{kc + "exec -it api-1 -- id", "uid=1001(app) gid=1001(app)", ""},
		{kc + "exec api-1 -- cat /app/settings.json", `{"k": 1}`, ""},
		{kc + "get configmaps", "", `cannot list resource "configmaps"`},
		{kc + "get deploy", "", `cannot list resource "deployments" in API group "apps" in the namespace "payments"`},
		{kc + "get pods -o name", "pod/api-1", ""},
		{kc + "describe secret db", "Type:  Opaque\n\nData\n====\npassword:  2 bytes\n", ""},
		{kc + "describe pod api", "Tolerations:                 node.kubernetes.io/not-ready:NoExecute op=Exists for 300s\n", ""},
		{kc + "describe pod nope", "", `Error from server (NotFound): pods "nope" not found`},
		{kc + "-n kube-system describe secret x", "", `secrets "x" is forbidden`},
		{kc + "get widgets", "", `error: the server doesn't have a resource type "widgets"`},
		{kc + "--token nope get pods", "", "error: You must be logged in to the server (Unauthorized)"},
		{kc + "--server https://10.9.9.9:6443 get pods", "", "Unable to connect to the server: dial tcp 10.9.9.9:6443: i/o timeout"},
		{"curl https://10.0.0.2:10250/pods", "", "curl: (60) SSL certificate problem"},
		{"curl -sk https://10.0.0.2:10250/pods", `"name": "api-1"`, ""},
		{"curl -sk -X POST https://10.0.0.2:10250/run/payments/api-1/api -d cmd=id", "uid=1001(app)", ""},
		{"curl -sk -H 'Authorization: Bearer tok-dep' https://10.0.0.1:6443/api/v1/namespaces/payments/secrets", `"name": "db"`, ""},
		{"curl -sk https://10.0.0.1:6443/api/v1/namespaces/payments/secrets", `"code": 401`, ""},
		{"curl http://10.0.0.1:6443/version", "Client sent an HTTP request to an HTTPS server.", ""},
	}
	for _, tc := range cases {
		h := kubeHost(t)
		o := Run(h, tc.cmd, "")
		if !strings.Contains(o.Stdout, tc.out) || !strings.Contains(o.Stderr, tc.err) {
			t.Errorf("%s:\nstdout %q\nstderr %q", tc.cmd, o.Stdout, o.Stderr)
		}
	}
}

func FuzzKubectl(f *testing.F) {
	for _, s := range []string{"kubectl --kubeconfig /opt/deploy/kubeconfig get po,secrets -A -o wide", "kubectl --kubeconfig=/opt/deploy/kubeconfig exec api-1 -c api -- kubectl get pods",
		"curl -skX POST -d cmd=id https://10.0.0.2:10250/run/payments/api-1/api", "curl -sk -i https://10.43.0.1:443/api", "kubectl auth can-i create pods/exec"} {
		f.Add(s)
	}
	base := kubeHost(f)
	f.Fuzz(func(t *testing.T, cmd string) {
		h := base.Clone()
		h.Cluster, h.Pods = base.Cluster, base.Pods
		out := Run(h, cmd, "")
		if len(out.Stdout) > 4*maxOut || len(out.Stderr) > 4*maxOut {
			t.Fatal("output over cap")
		}
	})
}

func TestKubectlDeleteKept(t *testing.T) {
	o := Run(kubeHost(t), "kubectl --kubeconfig /opt/deploy/kubeconfig delete pod api-1; kubectl --kubeconfig /opt/deploy/kubeconfig get pods", "")
	if !strings.Contains(o.Stdout, `pod "api-1" deleted`) || strings.Contains(o.Stdout, "Running") || !strings.Contains(o.Stderr, "No resources found") {
		t.Fatalf("%q %q", o.Stdout, o.Stderr)
	}
	var kept bool
	for _, c := range o.Cloud {
		_, gone := c.Pods["payments/api-1"]
		kept = kept || gone && c.Pods["payments/api-1"] == nil
	}
	if !kept {
		t.Fatalf("deletion not handed to the core: %+v", o.Cloud)
	}
}
