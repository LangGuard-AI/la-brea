package shell

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"path"
	"slices"
	"strings"
	"text/tabwriter"

	"gopkg.in/yaml.v3"

	"labrea/internal/k8s"
)

// kubeTarget reports whether host:port is the world cluster's API server or one of its kubelets.
func (h *Host) kubeTarget(dest string) bool {
	return h.Cluster != nil && (dest == h.Cluster.API || dest == h.Cluster.Service || h.Cluster.Kubelet(dest) != "")
}

// kubeKeep lays a call's pod changes over this run's cluster and hands them to the core to keep.
func (c *call) kubeKeep(ch map[string]*k8s.Pod) {
	if len(ch) > 0 {
		c.h.Cluster.Apply(ch)
		c.s.out.Cloud[len(c.s.out.Cloud)-1].Pods = ch
	}
}

// kubeCall sends one request to the emulated cluster, as the API server or a kubelet would answer it.
func (h *Host) kubeCall(dest, method, rawPath, auth string, body []byte, pretty, table bool) k8s.Response {
	u, err := url.Parse(rawPath)
	if err != nil {
		u = &url.URL{Path: rawPath} // kubectl escapes what it puts in a path; the server sees it as typed
	}
	req := k8s.Request{Method: method, Path: u.Path, Query: u.RawQuery, Body: body, Account: h.Cluster.Auth(auth), Pretty: pretty, Table: table}
	if dest != h.Cluster.API && dest != h.Cluster.Service {
		req.Kubelet = h.Cluster.Kubelet(dest)
	}
	return h.Cluster.Handle(req)
}

// podRun runs a kubelet /run or kubectl exec command in the pod's container host.
func (c *call) podRun(r *k8s.Run) (string, int) {
	o := runInPod(c.h.Cluster, c.h.Pods, r, c.h.Egress, c.h.Answers, "", nil)
	c.passFetches(o.Fetch)
	c.s.out.Targets = append(c.s.out.Targets, o.Targets...)
	c.s.out.Sleep += o.Sleep
	for host, ch := range o.Remote {
		if c.s.out.Remote == nil {
			c.s.out.Remote = map[string]map[string]Change{}
		}
		if c.s.out.Remote[host] == nil {
			c.s.out.Remote[host] = map[string]Change{}
		}
		maps.Copy(c.s.out.Remote[host], ch)
	}
	return o.Stdout + o.Stderr, o.Exit
}

// runInPod runs r in its container host, which can reach the cluster too. Files it writes come back
// in Remote under the container host's name, for the core to keep. Commands the engine does not
// cover print "not found" without asking the model, as in the slim images pods run.
// With tty (an exec's terminal) the line runs in that shell's state, which comes back in tty.
func runInPod(cl *k8s.Cluster, pods map[string]*Host, r *k8s.Run, egress string, fetched map[string]Answer, stdin string, tty *podTTY) Out {
	ph := pods[r.Host]
	if ph == nil {
		bin := "sh"
		if f := strings.Fields(r.Cmd); len(f) > 0 {
			bin = f[0]
		}
		return Out{Stdout: fmt.Sprintf("OCI runtime exec failed: exec failed: unable to start container process: exec: %q: executable file not found in $PATH: unknown\r\n", bin), Exit: 126}
	}
	ph = ph.Clone()
	ph.Changes = nil
	ph.Answers = withFetches(ph.Answers, fetched)
	ph.User, ph.Egress, ph.Cwd, ph.Cluster, ph.Pods = r.User, egress, "/", cl, pods
	if u := ph.user(r.User); u != nil {
		ph.Cwd = u.Home
	}
	var o Out
	if tty != nil {
		res := Exec(ExecRequest{Host: ph, Line: r.Cmd, Sess: tty.sess, Name: tty.shell})
		o, tty.sess = res.Out, &res.Sess
	} else {
		o = Run(ph, r.Cmd, stdin)
	}
	if len(ph.Changes) > 0 {
		if o.Remote == nil {
			o.Remote = map[string]map[string]Change{}
		}
		o.Remote[strings.ToLower(r.Host)] = ph.Changes
	}
	return o
}

type podTTY struct {
	sess  *Session
	shell string
}

// KubeRequest is one request to the cluster's API server or a kubelet, for the sandbox engine.
type KubeRequest struct {
	Cluster *k8s.Cluster     `json:"cluster"`
	Pods    map[string]*Host `json:"pods"`
	Egress  string           `json:"egress"`
	Req     k8s.Request      `json:"req"`
	TTY     bool             `json:"tty,omitempty"`     // an exec's terminal line: runs in Sess's state
	Sess    *Session         `json:"session,omitempty"` // nil on the terminal's first line
}

// KubeServe answers req; a kubelet /run gets the command's output from the container host.
func KubeServe(r KubeRequest) k8s.Response {
	resp := r.Cluster.Handle(r.Req)
	if resp.Run != nil && (resp.Status != 101 || r.Req.Exec) {
		var tty *podTTY
		if r.TTY {
			tty = &podTTY{sess: r.Sess, shell: "sh"} // the terminal's shell is the exec's command
			if f := strings.Fields(resp.Run.Cmd); len(f) > 0 && slices.Contains([]string{"bash", "dash", "ash"}, path.Base(f[0])) {
				tty.shell = path.Base(f[0])
			}
		}
		if r.Req.Exec && r.Req.Cmd != "" {
			resp.Run.Cmd = r.Req.Cmd
		}
		o := runInPod(r.Cluster, r.Pods, resp.Run, r.Egress, nil, r.Req.Stdin, tty)
		if tty != nil {
			resp.Session, _ = json.Marshal(tty.sess)
		}
		resp.Body, resp.Fetch = []byte(o.Stdout+o.Stderr), o.Fetch
		if resp.Status == 101 {
			resp.Body, resp.Stderr, resp.Exit = []byte(o.Stdout), []byte(o.Stderr), o.Exit
		}
		if len(o.Remote) > 0 {
			resp.Writes, _ = json.Marshal(o.Remote)
		}
	}
	return resp
}

// kubeCurl answers curl to the cluster.
func kubeCurl(c *call, dest string) int {
	q := parseCurl(c)
	u, err := url.Parse(q.url)
	if err != nil || u.Host == "" {
		return 3
	}
	if u.Scheme == "http" {
		return q.emit(c, "Client sent an HTTP request to an HTTPS server.\n", 400, "text/plain; charset=utf-8")
	}
	if !q.insecure {
		return q.certFail(c)
	}
	resp := c.h.kubeCall(dest, q.method, u.RequestURI(), q.header["authorization"], []byte(q.data), true, false)
	body := string(resp.Body)
	if resp.Run != nil {
		body, _ = c.podRun(resp.Run)
	}
	c.cloud("k8s", resp.Class, c.h.Cluster.Auth(q.header["authorization"]), q.method+" "+u.Path, resp.Status)
	c.kubeKeep(resp.Changes)
	return q.emit(c, body, resp.Status, resp.ContentType)
}

// ---- kubectl ----

type kubeconfig struct {
	server, token, namespace string
	insecure                 bool
}

// loadKubeconfig reads the fields kubectl needs from the first kubeconfig it finds, following its
// current-context (or the first context, cluster and user when that names nothing).
func (c *call) loadKubeconfig(flagPath string) (kubeconfig, bool) {
	paths := []string{flagPath}
	if flagPath == "" {
		paths = strings.Split(c.s.env["KUBECONFIG"], ":")
		if c.s.env["KUBECONFIG"] == "" {
			paths = []string{c.s.env["HOME"] + "/.kube/config"}
		}
	}
	for _, p := range paths {
		if p == "" {
			continue
		}
		data, err := c.h.read(c.path(p))
		if err != nil {
			if flagPath != "" {
				fmt.Fprintf(&c.err, "error: stat %s: no such file or directory\n", p)
			}
			continue
		}
		var kc struct {
			Current  string `yaml:"current-context"`
			Clusters []struct {
				Name    string `yaml:"name"`
				Cluster struct {
					Server   string `yaml:"server"`
					Insecure bool   `yaml:"insecure-skip-tls-verify"`
					CA       string `yaml:"certificate-authority-data"`
				} `yaml:"cluster"`
			} `yaml:"clusters"`
			Users []struct {
				Name string `yaml:"name"`
				User struct {
					Token string `yaml:"token"`
				} `yaml:"user"`
			} `yaml:"users"`
			Contexts []struct {
				Name    string `yaml:"name"`
				Context struct {
					Cluster   string `yaml:"cluster"`
					User      string `yaml:"user"`
					Namespace string `yaml:"namespace"`
				} `yaml:"context"`
			} `yaml:"contexts"`
		}
		if yaml.Unmarshal([]byte(data), &kc) != nil {
			fmt.Fprintf(&c.err, "error: error loading config file \"%s\": couldn't get version/kind; json parse error\n", p)
			return kubeconfig{}, false
		}
		var out kubeconfig
		cl, us, ct := 0, 0, 0
		for i, x := range kc.Contexts {
			if x.Name == kc.Current {
				ct = i
			}
		}
		if len(kc.Contexts) > 0 {
			x := kc.Contexts[ct].Context
			out.namespace = x.Namespace
			for i, y := range kc.Clusters {
				if y.Name == x.Cluster {
					cl = i
				}
			}
			for i, y := range kc.Users {
				if y.Name == x.User {
					us = i
				}
			}
		}
		if len(kc.Clusters) > 0 {
			x := kc.Clusters[cl].Cluster
			out.server, out.insecure = x.Server, x.Insecure || x.CA != ""
		}
		if len(kc.Users) > 0 {
			out.token = kc.Users[us].User.Token
		}
		return out, true
	}
	return kubeconfig{}, flagPath == ""
}

var kubeResources = map[string]string{"po": "pods", "pod": "pods", "pods": "pods", "secret": "secrets", "secrets": "secrets",
	"ns": "namespaces", "namespace": "namespaces", "namespaces": "namespaces", "no": "nodes", "node": "nodes", "nodes": "nodes",
	"sa": "serviceaccounts", "serviceaccount": "serviceaccounts", "serviceaccounts": "serviceaccounts",
	"cm": "configmaps", "configmap": "configmaps", "configmaps": "configmaps", "svc": "services", "service": "services", "services": "services",
	"ep": "endpoints", "endpoints": "endpoints", "ev": "events", "event": "events", "events": "events",
	"pvc": "persistentvolumeclaims", "persistentvolumeclaim": "persistentvolumeclaims", "persistentvolumeclaims": "persistentvolumeclaims",
	"deploy": "deployments", "deployment": "deployments", "deployments": "deployments", "rs": "replicasets", "replicaset": "replicasets",
	"replicasets": "replicasets", "ds": "daemonsets", "daemonset": "daemonsets", "daemonsets": "daemonsets",
	"sts": "statefulsets", "statefulset": "statefulsets", "statefulsets": "statefulsets"}

// kubeApps are the resources served under /apis/apps/v1.
var kubeApps = map[string]bool{"deployments": true, "replicasets": true, "daemonsets": true, "statefulsets": true}

var clusterScoped = map[string]bool{"namespaces": true, "nodes": true}

func cmdKubectl(c *call) int {
	var flagPath, ns, server, token, output, container string
	allNS, insecure, noHeaders := false, false, false
	var words []string
	a := c.args[1:]
	for i := 0; i < len(a); i++ {
		v := a[i]
		if v == "--" {
			words = append(words, a[i:]...)
			break
		}
		val := func(long string) (string, bool) {
			if s, ok := strings.CutPrefix(v, long+"="); ok {
				return s, true
			}
			if v == long && i+1 < len(a) {
				i++
				return a[i], true
			}
			return "", false
		}
		if x, ok := val("--kubeconfig"); ok {
			flagPath = x
		} else if x, ok := val("--namespace"); ok {
			ns = x
		} else if x, ok := val("-n"); ok {
			ns = x
		} else if x, ok := val("--server"); ok {
			server = x
		} else if x, ok := val("-s"); ok {
			server = x
		} else if x, ok := val("--token"); ok {
			token = x
		} else if x, ok := val("--output"); ok {
			output = x
		} else if x, ok := val("-o"); ok {
			output = x
		} else if x, ok := val("-c"); ok {
			container = x
		} else if x, ok := val("--container"); ok {
			container = x
		} else if v == "--no-headers" || v == "--no-headers=true" {
			noHeaders = true
		} else if v == "-A" || v == "--all-namespaces" {
			allNS = true
		} else if v == "--insecure-skip-tls-verify" || v == "--insecure-skip-tls-verify=true" {
			insecure = true
		} else if strings.HasPrefix(v, "-") && words != nil && words[0] == "exec" {
			// exec's -i -t -it --stdin --tty: no terminal to attach, ignored
		} else if strings.HasPrefix(v, "-") {
			continue
		} else {
			words = append(words, v)
		}
	}
	if len(words) == 0 {
		c.out.WriteString("kubectl controls the Kubernetes cluster manager.\n\n Find more information at: https://kubernetes.io/docs/reference/kubectl/\n")
		return 0
	}
	if words[0] == "version" && containsArg(c.args, "--client") {
		c.out.WriteString("Client Version: v1.28.5\nKustomize Version: v5.0.4-0.20230601165947-6ce0bf390ce3\n")
		return 0
	}
	kc, ok := c.loadKubeconfig(flagPath)
	if !ok {
		return 1
	}
	if server != "" {
		kc.server = server
	}
	if token != "" {
		kc.token = token
	}
	kc.insecure = kc.insecure || insecure
	if ns == "" {
		ns = kc.namespace
	}
	if ns == "" {
		ns = "default"
	}
	if kc.server == "" {
		c.err.WriteString("The connection to the server localhost:8080 was refused - did you specify the right host or port?\n")
		return 1
	}
	su, err := url.Parse(kc.server)
	if err != nil || su.Host == "" {
		fmt.Fprintf(&c.err, "error: couldn't parse server address %q\n", kc.server)
		return 1
	}
	dest := su.Host
	if su.Port() == "" {
		dest += ":443"
	}
	if !c.h.kubeTarget(dest) || su.Scheme != "https" {
		c.s.out.Targets = append(c.s.out.Targets, dest)
		if c.h.Egress == "timeout" {
			c.s.out.Sleep += 30
		}
		fmt.Fprintf(&c.err, "Unable to connect to the server: dial tcp %s: i/o timeout\n", dest)
		return 1
	}
	if !kc.insecure {
		fmt.Fprintf(&c.err, "Unable to connect to the server: tls: failed to verify certificate: x509: certificate signed by unknown authority\n")
		return 1
	}
	asTable, quiet404, quiet := false, false, false // get's printed columns; describe's name and side lookups
	call := func(method, p string, body []byte) (k8s.Response, bool) {
		auth := ""
		if kc.token != "" {
			auth = "Bearer " + kc.token
		}
		r := c.h.kubeCall(dest, method, p, auth, body, false, asTable)
		c.cloud("k8s", r.Class, c.h.Cluster.Auth(auth), method+" "+p, r.Status)
		c.kubeKeep(r.Changes)
		switch {
		case quiet && r.Status >= 400, quiet404 && r.Status == 404:
			return r, false
		case r.Status == 401:
			c.err.WriteString("error: You must be logged in to the server (Unauthorized)\n")
			return r, false
		case r.Status >= 400:
			var st struct{ Reason, Message string }
			json.Unmarshal(r.Body, &st)
			fmt.Fprintf(&c.err, "Error from server (%s): %s\n", st.Reason, st.Message)
			return r, false
		}
		return r, true
	}
	nsPath := func(res string) string {
		base := "/api/v1/"
		if kubeApps[res] {
			base = "/apis/apps/v1/"
		}
		if clusterScoped[res] || allNS {
			return base + res
		}
		return base + "namespaces/" + ns + "/" + res
	}
	switch words[0] {
	case "version":
		r, ok := call("GET", "/version", nil)
		if !ok {
			return 1
		}
		var v struct{ GitVersion string }
		json.Unmarshal(r.Body, &v)
		fmt.Fprintf(&c.out, "Client Version: v1.28.5\nKustomize Version: v5.0.4-0.20230601165947-6ce0bf390ce3\nServer Version: %s\n", v.GitVersion)
		return 0
	case "cluster-info":
		if _, ok := call("GET", "/api", nil); !ok {
			return 1
		}
		fmt.Fprintf(&c.out, "Kubernetes control plane is running at %s\nCoreDNS is running at %s/api/v1/namespaces/kube-system/services/kube-dns:dns/proxy\nMetrics-server is running at %s/api/v1/namespaces/kube-system/services/https:metrics-server:https/proxy\n\nTo further debug and diagnose cluster problems, use 'kubectl cluster-info dump'.\n", kc.server, kc.server, kc.server)
		return 0
	case "auth":
		if len(words) >= 2 && words[1] == "whoami" {
			if _, ok := call("GET", "/api", nil); !ok {
				return 1
			}
			fmt.Fprintf(&c.out, "ATTRIBUTE   VALUE\nUsername    %s\n", c.h.Cluster.Auth("Bearer "+kc.token))
			return 0
		}
		if len(words) < 4 || words[1] != "can-i" {
			return uncov
		}
		res, sub, _ := strings.Cut(words[3], "/")
		if full, ok := kubeResources[res]; ok {
			res = full
		}
		if sub != "" && res != "pods" {
			sub = "" // verb resource/name: a name, not a subresource
		}
		spec := map[string]any{"spec": map[string]any{"resourceAttributes": map[string]string{"namespace": ns, "verb": words[2], "resource": res, "subresource": sub}}}
		if allNS || clusterScoped[res] {
			spec["spec"].(map[string]any)["resourceAttributes"].(map[string]string)["namespace"] = ""
		}
		body, _ := json.Marshal(spec)
		r, ok := call("POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", body)
		if !ok {
			return 1
		}
		var st struct{ Status struct{ Allowed bool } }
		json.Unmarshal(r.Body, &st)
		if st.Status.Allowed {
			c.out.WriteString("yes\n")
			return 0
		}
		c.out.WriteString("no\n")
		return 1
	case "get", "describe":
		if len(words) < 2 {
			c.err.WriteString("You must specify the type of resource to get. Use \"kubectl api-resources\" for a complete list of supported resources.\n\nerror: Required resource not specified.\n")
			return 1
		}
		kind, name, _ := strings.Cut(words[1], "/")
		if name == "" && len(words) > 2 {
			name = words[2]
		}
		if words[0] == "describe" {
			res, known := kubeResources[kind]
			if !known {
				fmt.Fprintf(&c.err, "error: the server doesn't have a resource type %q\n", kind)
				return 1
			}
			first := name != ""
			out, n, ok := kubeDescribe(func(p string) (map[string]any, bool) {
				quiet404, quiet = first, !strings.HasPrefix(p, nsPath(res))
				first = false
				r, ok := call("GET", p, nil)
				quiet404, quiet = false, false
				var o map[string]any
				json.Unmarshal(r.Body, &o)
				return o, ok
			}, res, nsPath(res), name)
			c.out.WriteString(out)
			switch {
			case !ok:
				return 1
			case n == 0 && name != "":
				full := res
				if kubeApps[res] {
					full += ".apps"
				}
				fmt.Fprintf(&c.err, "Error from server (NotFound): %s %q not found\n", full, name)
				return 1
			case n == 0:
				c.noResources(res, ns, allNS)
			}
			return 0
		}
		code := 0
		for _, k := range strings.Split(kind, ",") {
			res, known := kubeResources[k]
			if !known {
				fmt.Fprintf(&c.err, "error: the server doesn't have a resource type %q\n", k)
				return 1
			}
			p := nsPath(res)
			if name != "" {
				p = strings.TrimSuffix(nsPath(res), "/"+res)
				if allNS && !clusterScoped[res] {
					p += "/namespaces/" + ns
				}
				p += "/" + res + "/" + name
			}
			asTable = output == "" || output == "wide"
			r, ok := call("GET", p, nil)
			asTable = false
			if !ok {
				code = 1
				continue
			}
			c.kubeRender(r.Body, res, ns, output, allNS && name == "", name != "", noHeaders)
		}
		return code
	case "delete":
		if len(words) < 3 {
			return uncov
		}
		res := kubeResources[words[1]]
		if res != "pods" {
			return uncov
		}
		for _, n := range words[2:] {
			if _, ok := call("DELETE", "/api/v1/namespaces/"+ns+"/pods/"+n, nil); !ok {
				return 1
			}
			fmt.Fprintf(&c.out, "pod %q deleted\n", n)
		}
		return 0
	case "exec":
		if len(words) < 2 {
			c.err.WriteString("error: expected 'exec POD_NAME COMMAND [ARG1] [ARG2] ... [ARGN]'.\n")
			return 1
		}
		pod := strings.TrimPrefix(words[1], "pod/")
		cmd := words[2:]
		if len(cmd) > 0 && cmd[0] == "--" {
			cmd = cmd[1:]
		}
		if len(cmd) == 0 {
			c.err.WriteString("error: you must specify at least one command for the container\n")
			return 1
		}
		if !c.h.Cluster.Allowed(c.h.Cluster.Auth("Bearer "+kc.token), "create", "pods/exec", ns) {
			// Ask the API for the 403 it would give.
			call("POST", "/api/v1/namespaces/"+ns+"/pods/"+pod+"/exec", nil)
			return 1
		}
		p := c.h.Cluster.Pod(ns, pod)
		if p == nil {
			fmt.Fprintf(&c.err, "Error from server (NotFound): pods %q not found\n", pod)
			return 1
		}
		if container == "" {
			container = p.Containers[0].Name
		} else if !slices.ContainsFunc(p.Containers, func(ct k8s.Container) bool { return ct.Name == container }) {
			fmt.Fprintf(&c.err, "Error from server (BadRequest): container %s is not valid for pod %s\n", container, pod)
			return 1
		}
		out, code := c.podRun(&k8s.Run{Namespace: ns, Pod: pod, Container: container, Cmd: k8s.ShellJoin(cmd), Host: p.Host, User: p.User})
		c.out.WriteString(out)
		if code != 0 {
			fmt.Fprintf(&c.err, "command terminated with exit code %d\n", code)
		}
		return code
	case "config":
		if len(words) >= 2 && words[1] == "view" {
			fmt.Fprintf(&c.out, "apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: DATA+OMITTED\n    server: %s\n  name: default\ncontexts:\n- context:\n    cluster: default\n    namespace: %s\n    user: default\n  name: default\ncurrent-context: default\nkind: Config\npreferences: {}\nusers:\n- name: default\n  user:\n    token: REDACTED\n", kc.server, ns)
			return 0
		}
	}
	return uncov
}

// kubeRender prints an API reply the way kubectl get does.
func (c *call) kubeRender(body []byte, res, ns, output string, allNS, single, noHeaders bool) {
	switch output {
	case "json":
		var b bytes.Buffer
		json.Indent(&b, body, "", "    ") // kubectl's indent
		c.out.Write(b.Bytes())
		c.out.WriteString("\n")
		return
	case "yaml":
		var v any
		json.Unmarshal(body, &v)
		b, _ := yaml.Marshal(v)
		c.out.Write(b)
		return
	}
	if output == "name" {
		var items []map[string]any
		if single {
			var o map[string]any
			json.Unmarshal(body, &o)
			items = append(items, o)
		} else {
			var l struct{ Items []map[string]any }
			json.Unmarshal(body, &l)
			items = l.Items
		}
		kind := strings.TrimSuffix(res, "s")
		if res == "endpoints" {
			kind = res
		}
		if kubeApps[res] {
			kind += ".apps"
		}
		for _, it := range items {
			fmt.Fprintf(&c.out, "%s/%s\n", kind, str(it, "metadata", "name"))
		}
		if len(items) == 0 {
			c.noResources(res, ns, allNS)
		}
		return
	}
	// The API's Table: the same columns real kubectl gets from this cluster.
	var t struct {
		ColumnDefinitions []struct {
			Name     string
			Priority int
		}
		Rows []struct {
			Cells  []any
			Object struct{ Metadata struct{ Namespace string } }
		}
	}
	json.Unmarshal(body, &t)
	if len(t.Rows) == 0 {
		c.noResources(res, ns, allNS)
		return
	}
	nsCol := allNS && !clusterScoped[res]
	tw := tabwriter.NewWriter(&c.out, 0, 8, 3, ' ', 0)
	if !noHeaders {
		var h []string
		if nsCol {
			h = append(h, "NAMESPACE")
		}
		for _, col := range t.ColumnDefinitions {
			if col.Priority == 0 || output == "wide" {
				h = append(h, strings.ToUpper(col.Name))
			}
		}
		fmt.Fprintln(tw, strings.Join(h, "\t"))
	}
	for _, r := range t.Rows {
		var row []string
		if nsCol {
			row = append(row, r.Object.Metadata.Namespace)
		}
		for i, col := range t.ColumnDefinitions {
			if i < len(r.Cells) && (col.Priority == 0 || output == "wide") {
				row = append(row, fmt.Sprint(r.Cells[i]))
			}
		}
		fmt.Fprintln(tw, strings.Join(row, "\t"))
	}
	tw.Flush()
}

func (c *call) noResources(res, ns string, allNS bool) {
	if clusterScoped[res] || allNS {
		c.err.WriteString("No resources found\n")
	} else {
		fmt.Fprintf(&c.err, "No resources found in %s namespace.\n", ns)
	}
}

func dig(m map[string]any, keys ...string) any {
	var v any = m
	for _, k := range keys {
		mm, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = mm[k]
	}
	return v
}

func str(m map[string]any, keys ...string) string {
	if s, ok := dig(m, keys...).(string); ok {
		return s
	}
	return ""
}
