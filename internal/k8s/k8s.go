// Package k8s answers Kubernetes API and kubelet requests from a fake cluster in the world store.
// It is pure: no network, no execution. kubelet /run returns what to run; the caller runs it in the
// pod's fake container through the shell emulator. It runs inside the parser sandbox.
package k8s

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"labrea/internal/salt"
	"maps"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"
)

type Cluster struct {
	Version    string    `yaml:"version" json:"version"` // e.g. v1.28.5+k3s1
	API        string    `yaml:"api" json:"api"`         // host:port of the API server
	Service    string    `yaml:"service" json:"service"` // the in-cluster address of the API, e.g. 10.43.0.1:443
	Created    string    `yaml:"created" json:"created"` // YYYY-MM-DD
	Self       string    `yaml:"self" json:"self"`       // node whose kubelet the tarpit's own address plays
	Nodes      []Node    `yaml:"nodes" json:"nodes"`
	Namespaces []string  `yaml:"namespaces" json:"namespaces"`
	Pods       []Pod     `yaml:"pods" json:"pods"`
	Secrets    []Secret  `yaml:"secrets" json:"secrets"`
	Accounts   []Account `yaml:"accounts" json:"accounts"`

	// World is the world inside the maze the cluster is in: its keys are that world's.
	World string `yaml:"-" json:"world,omitempty"`

	// CA is the cluster CA's certificate (PEM), set by whoever makes the serving certificates:
	// kube-root-ca.crt carries it.
	CA string `yaml:"-" json:"ca,omitempty"`

	// Per run: bearer tokens issued to this session, token -> account name.
	Tokens map[string]string `yaml:"-" json:"tokens"`
}

type Node struct {
	Name  string   `yaml:"name" json:"name"`
	Addr  string   `yaml:"addr" json:"addr"`
	Roles []string `yaml:"roles" json:"roles"`
}

type Pod struct {
	Name           string            `yaml:"name" json:"name"`
	Namespace      string            `yaml:"namespace" json:"namespace"`
	Node           string            `yaml:"node" json:"node"`
	IP             string            `yaml:"ip" json:"ip"`
	ServiceAccount string            `yaml:"service_account" json:"service_account"`
	Containers     []Container       `yaml:"containers" json:"containers"`
	Host           string            `yaml:"host" json:"host"` // world host that answers commands in the container
	User           string            `yaml:"user" json:"user"` // user the container runs as on that host
	Created        string            `yaml:"created" json:"created"`
	Labels         map[string]string `yaml:"labels" json:"labels"`
}

type Container struct {
	Name  string `yaml:"name" json:"name"`
	Image string `yaml:"image" json:"image"`
}

type Secret struct {
	Name      string            `yaml:"name" json:"name"`
	Namespace string            `yaml:"namespace" json:"namespace"`
	Type      string            `yaml:"type" json:"type"`
	Data      map[string]string `yaml:"data" json:"data"` // plain values; the API base64-encodes them
	Created   string            `yaml:"created" json:"created"`

	Annotations map[string]string `yaml:"annotations" json:"annotations,omitempty"`
}

// Account is a user or service account and what RBAC lets it do.
type Account struct {
	Name       string   `yaml:"name" json:"name"`             // e.g. system:serviceaccount:payments:deployer
	Namespaces []string `yaml:"namespaces" json:"namespaces"` // "*" for cluster-wide
	Read       []string `yaml:"read" json:"read"`             // resources it may get and list
	Write      []string `yaml:"write" json:"write"`           // resources it may create and delete; pods/exec for exec
}

// Check reports world data errors at load time.
func (c *Cluster) Check() error {
	ns := map[string]bool{}
	for _, n := range c.Namespaces {
		ns[n] = true
	}
	for _, p := range c.Pods {
		if !ns[p.Namespace] || len(p.Containers) == 0 || p.Node == "" {
			return fmt.Errorf("pod %s: needs a known namespace (not %q), a node and containers", p.Name, p.Namespace)
		}
	}
	for _, s := range c.Secrets {
		if !ns[s.Namespace] {
			return fmt.Errorf("secret %s: unknown namespace %q", s.Name, s.Namespace)
		}
	}
	if c.API == "" || c.Version == "" || len(c.Nodes) == 0 {
		return fmt.Errorf("cluster needs api, version and nodes")
	}
	if c.Self == "" {
		c.Self = c.Nodes[0].Name
	}
	c.addTokenSecrets()
	return nil
}

// Auth maps an Authorization header to the account whose token it carries; "" is anonymous.
func (c *Cluster) Auth(header string) string {
	tok, ok := strings.CutPrefix(header, "Bearer ")
	if !ok {
		return ""
	}
	return c.Tokens[strings.TrimSpace(tok)]
}

// Kubelet names the node whose kubelet listens on addr (host:port), or "".
func (c *Cluster) Kubelet(addr string) string {
	for _, n := range c.Nodes {
		if addr == n.Addr+":10250" {
			return n.Name
		}
	}
	return ""
}

func (c *Cluster) account(name string) *Account {
	for i := range c.Accounts {
		if c.Accounts[i].Name == name {
			return &c.Accounts[i]
		}
	}
	return nil
}

// Allowed is the RBAC decision. ns "" means cluster-scoped or all namespaces.
func (c *Cluster) Allowed(acct, verb, resource, ns string) bool {
	a := c.account(acct)
	if a == nil {
		return false
	}
	if !slices.Contains(a.Namespaces, "*") && (ns == "" || !slices.Contains(a.Namespaces, ns)) {
		return false
	}
	switch verb {
	case "get", "list", "watch":
		return slices.Contains(a.Read, resource) || slices.Contains(a.Read, "*")
	default:
		return slices.Contains(a.Write, resource) || slices.Contains(a.Write, "*")
	}
}

// Apply lays the session's pod changes over the cluster: key ns/name, nil pod for a deletion.
func (c *Cluster) Apply(ch map[string]*Pod) {
	for k, p := range ch {
		ns, name, _ := strings.Cut(k, "/")
		c.Pods = slices.DeleteFunc(c.Pods, func(x Pod) bool { return x.Namespace == ns && x.Name == name })
		if p != nil {
			c.Pods = append(c.Pods, *p)
		}
	}
}

func (c *Cluster) Pod(ns, name string) *Pod {
	for i := range c.Pods {
		if c.Pods[i].Namespace == ns && c.Pods[i].Name == name {
			return &c.Pods[i]
		}
	}
	return nil
}

// shortcut: object hashes and uids use the deployment's seed, so an object of the same name has the
// same uid in every world; key them by Cluster.World once child worlds rename their objects (stage 3).
func hash(s string) uint64 {
	f := fnv.New64a()
	salt.Mix(f)
	f.Write([]byte(s))
	return f.Sum64()
}

// created is an object's creation time: its date plus a stable time of day.
func created(date, key string) time.Time {
	t, err := time.Parse("2006-01-02", date)
	if err != nil {
		t = time.Date(2025, 2, 3, 0, 0, 0, 0, time.UTC)
	}
	// one time of day per date, objects within 15 minutes of it: what one install or rollout makes
	return t.Add(time.Duration(hash(date)%85500+hash(key)%900) * time.Second)
}

// Age is kubectl's short duration.
func Age(t time.Time) string {
	d := time.Since(t)
	switch {
	case d < 2*time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < 3*time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	case d < 2*365*24*time.Hour:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	}
	return fmt.Sprintf("%dy", int(d.Hours()/24/365))
}

// ---- objects ----

type obj = map[string]any

func meta(name, ns, date, kind string) obj {
	m := obj{"name": name, "uid": uid(kind + "/" + ns + "/" + name), "resourceVersion": fmt.Sprint(1000 + hash(name)%900000),
		"creationTimestamp": created(date, kind+ns+name).UTC().Format(time.RFC3339)}
	if ns != "" {
		m["namespace"] = ns
	}
	return m
}

func uid(s string) string {
	h1, h2 := hash(s), hash(s+"#")
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", h1>>32, h1>>16&0xffff, 0x4000|h1&0x0fff, 0x8000|h2>>48&0x3fff, h2&0xffffffffffff)
}

func (c *Cluster) PodObj(p Pod) obj {
	start := created(p.Created, p.Name).UTC()
	vol := "kube-api-access-" + suffix(p.Name)
	var cs, st []any
	for i, ct := range p.Containers {
		cs = append(cs, obj{"name": ct.Name, "image": ct.Image, "imagePullPolicy": "IfNotPresent", "resources": obj{},
			"terminationMessagePath": "/dev/termination-log", "terminationMessagePolicy": "File",
			"volumeMounts": []any{obj{"name": vol, "readOnly": true, "mountPath": "/var/run/secrets/kubernetes.io/serviceaccount"}}})
		image := ct.Image
		if strings.Count(strings.SplitN(image, "/", 2)[0], ".") == 0 { // Docker Hub short names
			image = "docker.io/" + image
			if !strings.Contains(ct.Image, "/") {
				image = "docker.io/library/" + ct.Image
			}
		}
		repo, _, _ := strings.Cut(image, ":")
		st = append(st, obj{"name": ct.Name, "image": image, "ready": true, "restartCount": 0, "started": true,
			"imageID":     fmt.Sprintf("%s@sha256:%016x%016x%016x%016x", repo, hash(ct.Image), hash(ct.Image+"1"), hash(ct.Image+"2"), hash(ct.Image+"3")),
			"containerID": fmt.Sprintf("containerd://%016x%016x%016x%016x", hash(p.Name+fmt.Sprint(i)), hash(p.Name), hash(ct.Name), hash(ct.Image)),
			"lastState":   obj{}, "state": obj{"running": obj{"startedAt": start.Add(4 * time.Second).Format(time.RFC3339)}}})
	}
	m := meta(p.Name, p.Namespace, p.Created, "pod")
	if len(p.Labels) > 0 {
		m["labels"] = p.Labels
	}
	if g := controllerName.FindStringSubmatch(p.Name); g != nil {
		m["generateName"] = g[1] + "-" + g[2] + "-"
		m["ownerReferences"] = []any{obj{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": g[1] + "-" + g[2], "uid": uid("replicaset/" + p.Namespace + "/" + g[1] + "-" + g[2]), "controller": true, "blockOwnerDeletion": true}}
	} else if g := dsName.FindStringSubmatch(p.Name); g != nil {
		m["generateName"] = g[1] + "-"
		m["ownerReferences"] = []any{obj{"apiVersion": "apps/v1", "kind": "DaemonSet", "name": g[1], "uid": uid("daemonset/" + p.Namespace + "/" + g[1]), "controller": true, "blockOwnerDeletion": true}}
	}
	sa := cmp.Or(p.ServiceAccount, "default")
	cond := func(t string, after time.Duration) obj {
		return obj{"type": t, "status": "True", "lastProbeTime": nil, "lastTransitionTime": start.Add(after).Format(time.RFC3339)}
	}
	return obj{"kind": "Pod", "apiVersion": "v1", "metadata": m,
		"spec": obj{"containers": cs, "nodeName": p.Node, "serviceAccountName": sa, "serviceAccount": sa, "restartPolicy": "Always", "dnsPolicy": "ClusterFirst",
			"terminationGracePeriodSeconds": 30, "schedulerName": "default-scheduler", "securityContext": obj{}, "priority": 0,
			"enableServiceLinks": true, "preemptionPolicy": "PreemptLowerPriority",
			"tolerations": []any{
				obj{"key": "node.kubernetes.io/not-ready", "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": 300},
				obj{"key": "node.kubernetes.io/unreachable", "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": 300}},
			"volumes": []any{obj{"name": vol, "projected": obj{"defaultMode": 420, "sources": []any{
				obj{"serviceAccountToken": obj{"expirationSeconds": 3607, "path": "token"}},
				obj{"configMap": obj{"name": "kube-root-ca.crt", "items": []any{obj{"key": "ca.crt", "path": "ca.crt"}}}},
				obj{"downwardAPI": obj{"items": []any{obj{"path": "namespace", "fieldRef": obj{"apiVersion": "v1", "fieldPath": "metadata.namespace"}}}}}}}}}},
		"status": obj{"phase": "Running", "podIP": p.IP, "podIPs": []any{obj{"ip": p.IP}}, "hostIP": c.nodeAddr(p.Node), "startTime": start.Format(time.RFC3339),
			"containerStatuses": st, "qosClass": "BestEffort",
			"conditions": []any{cond("Initialized", 0), cond("Ready", 5*time.Second), cond("ContainersReady", 5*time.Second), cond("PodScheduled", 0)}}}
}

// suffix is a stable five-character name suffix, as the API server generates them.
func suffix(s string) string {
	const alpha = "bcdfghjklmnpqrstvwxz2456789"
	h, b := hash("suffix/"+s), make([]byte, 5)
	for i := range b {
		b[i] = alpha[h%uint64(len(alpha))]
		h /= uint64(len(alpha))
	}
	return string(b)
}

func (c *Cluster) nodeAddr(name string) string {
	for _, n := range c.Nodes {
		if n.Name == name {
			return n.Addr
		}
	}
	return ""
}

func SecretObj(s Secret) obj {
	data := obj{}
	for k, v := range s.Data {
		data[k] = base64.StdEncoding.EncodeToString([]byte(v))
	}
	t := s.Type
	if t == "" {
		t = "Opaque"
	}
	m := meta(s.Name, s.Namespace, s.Created, "secret")
	if len(s.Annotations) > 0 {
		m["annotations"] = s.Annotations
	}
	if t == SATokenType { // the API server marks a Secret's token as used, at most daily
		m["labels"] = obj{"kubernetes.io/legacy-token-last-used": time.Now().UTC().Format("2006-01-02")}
	}
	return obj{"kind": "Secret", "apiVersion": "v1", "metadata": m, "type": t, "data": data}
}

func (c *Cluster) nsObj(n string) obj {
	m := meta(n, "", c.Created, "ns")
	m["labels"] = obj{"kubernetes.io/metadata.name": n}
	return obj{"kind": "Namespace", "apiVersion": "v1", "metadata": m,
		"spec": obj{"finalizers": []string{"kubernetes"}}, "status": obj{"phase": "Active"}}
}

func (c *Cluster) nodeObj(n Node) obj {
	labels := obj{"kubernetes.io/hostname": n.Name, "kubernetes.io/os": "linux", "kubernetes.io/arch": "amd64", "beta.kubernetes.io/arch": "amd64",
		"beta.kubernetes.io/os": "linux", "beta.kubernetes.io/instance-type": "k3s", "node.kubernetes.io/instance-type": "k3s"}
	for _, r := range n.Roles {
		labels["node-role.kubernetes.io/"+r] = "true"
	}
	m := meta(n.Name, "", c.Created, "node")
	m["labels"] = labels
	i := slices.IndexFunc(c.Nodes, func(x Node) bool { return x.Name == n.Name })
	mac := hash("vtep/" + n.Name)
	m["annotations"] = obj{"alpha.kubernetes.io/provided-node-ip": n.Addr, "k3s.io/hostname": n.Name, "k3s.io/internal-ip": n.Addr,
		"flannel.alpha.coreos.com/backend-data": fmt.Sprintf(`{"VNI":1,"VtepMAC":"%02x:%02x:%02x:%02x:%02x:%02x"}`, byte(mac)&0xfe|2, byte(mac>>8), byte(mac>>16), byte(mac>>24), byte(mac>>32), byte(mac>>40)),
		"flannel.alpha.coreos.com/backend-type": "vxlan", "flannel.alpha.coreos.com/kube-subnet-manager": "true", "flannel.alpha.coreos.com/public-ip": n.Addr,
		"node.alpha.kubernetes.io/ttl": "0", "volumes.kubernetes.io/controller-managed-attach-detach": "true"}
	// A Standard_D4s_v5's 4 vCPUs and 16 GiB, less what the hypervisor keeps.
	res := obj{"cpu": "4", "ephemeral-storage": "129886128Ki", "hugepages-1Gi": "0", "hugepages-2Mi": "0", "memory": "16365476Ki", "pods": "110"}
	boot := m["creationTimestamp"]
	cond := func(t, st, reason, msg string) obj {
		return obj{"type": t, "status": st, "reason": reason, "message": msg, "lastHeartbeatTime": heartbeat(), "lastTransitionTime": boot}
	}
	cidr := fmt.Sprintf("10.42.%d.0/24", max(i, 0))
	return obj{"kind": "Node", "apiVersion": "v1", "metadata": m, "spec": obj{"podCIDR": cidr, "podCIDRs": []string{cidr}, "providerID": "k3s://" + n.Name},
		"status": obj{"addresses": []obj{{"type": "InternalIP", "address": n.Addr}, {"type": "Hostname", "address": n.Name}},
			"capacity": res, "allocatable": res, "daemonEndpoints": obj{"kubeletEndpoint": obj{"Port": 10250}},
			"nodeInfo": obj{"kubeletVersion": c.Version, "kubeProxyVersion": c.Version, "osImage": "Ubuntu 22.04.5 LTS", "containerRuntimeVersion": "containerd://1.7.11-k3s2",
				"kernelVersion": nodeKernel(created(c.Created, "node"+n.Name)), "operatingSystem": "linux", "architecture": "amd64", "machineID": fmt.Sprintf("%016x%016x", hash(n.Name+"m"), hash(n.Name+"m2")),
				"systemUUID": strings.ToUpper(uid("sys/" + n.Name)), "bootID": uid("boot/" + n.Name)},
			"conditions": []obj{cond("MemoryPressure", "False", "KubeletHasSufficientMemory", "kubelet has sufficient memory available"),
				cond("DiskPressure", "False", "KubeletHasNoDiskPressure", "kubelet has no disk pressure"),
				cond("PIDPressure", "False", "KubeletHasSufficientPID", "kubelet has sufficient PID available"),
				cond("Ready", "True", "KubeletReady", "kubelet is posting ready status. AppArmor enabled")}}}
}

// nodeKernel is the kernel of a 22.04 Azure node installed at t and not rebooted since its kubelet went
// Ready: linux-azure-6.8 on the release train shell's Host.Release follows, 6.8.0-1021 of January 2025
// and one ABI a month on.
func nodeKernel(t time.Time) string {
	return fmt.Sprintf("6.8.0-%d-azure", 1021+max(0, int(t.Sub(time.Date(2025, 1, 16, 21, 37, 9, 0, time.UTC))/(730*time.Hour))))
}

// heartbeat is the node status's last report: kubelets post every 10s-1m, so the last whole minute.
func heartbeat() string { return time.Now().UTC().Truncate(time.Minute).Format(time.RFC3339) }

func (c *Cluster) saObj(ns, name string) obj {
	return obj{"kind": "ServiceAccount", "apiVersion": "v1", "metadata": meta(name, ns, c.Created, "sa")}
}

// ServiceAccounts lists the service accounts of a namespace: default plus those pods and accounts name.
func (c *Cluster) ServiceAccounts(ns string) []string {
	set := map[string]bool{"default": true}
	for _, p := range c.Pods {
		if p.Namespace == ns && p.ServiceAccount != "" {
			set[p.ServiceAccount] = true
		}
	}
	for _, a := range c.Accounts {
		if rest, ok := strings.CutPrefix(a.Name, "system:serviceaccount:"+ns+":"); ok {
			set[rest] = true
		}
	}
	for _, o := range c.stockOf("ServiceAccount", ns, "") {
		set[str(o, "metadata", "name")] = true
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func status(code int, reason, msg string, details obj) ([]byte, int) {
	m := obj{"kind": "Status", "apiVersion": "v1", "metadata": obj{}, "status": "Failure", "message": msg, "reason": reason, "code": code}
	if details["name"] == "" {
		delete(details, "name") // omitempty in the API server's struct
	}
	if details != nil {
		m["details"] = details
	}
	return encode(m), code
}

// Forbidden is the API server's message, which kubectl prints after "Error from server (Forbidden): ".
func Forbidden(acct, verb, resource, name, ns string) string {
	group, full := "", resource
	switch resource {
	case "deployments", "replicasets", "daemonsets", "statefulsets":
		group, full = "apps", resource+".apps"
	}
	msg := fmt.Sprintf("%s is forbidden: User %q cannot %s resource %q in API group %q", full, acct, verb, resource, group)
	if name != "" {
		msg = fmt.Sprintf("%s %q is forbidden: User %q cannot %s resource %q in API group %q", full, name, acct, verb, resource, group)
	}
	if ns != "" {
		return msg + fmt.Sprintf(" in the namespace %q", ns)
	}
	return msg + " at the cluster scope"
}

// Request is one HTTPS request to the API server or a kubelet.
type Request struct {
	Method  string `json:"method"`
	Path    string `json:"path"`
	Query   string `json:"query"`
	Body    []byte `json:"body,omitempty"`
	Account string `json:"account"` // authenticated account, "" for anonymous
	Kubelet string `json:"kubelet"` // node name when the request went to a kubelet
	Pretty  bool   `json:"pretty"`  // indent JSON, as the API server does for curl, wget and browsers
	// Upgrade is a WebSocket upgrade (kubectl exec): an exec answers 101 with its Run, which runs
	// only when Exec is set, once the caller has read Stdin off the stream.
	Upgrade bool   `json:"upgrade,omitempty"`
	Exec    bool   `json:"exec,omitempty"`
	Stdin   string `json:"stdin,omitempty"`
	Cmd     string `json:"cmd,omitempty"`   // a line typed at an exec's terminal, run in place of its command
	Table   bool   `json:"table,omitempty"` // Accept asks for as=Table: kubectl get's server-side columns
}

type Response struct {
	Status      int             `json:"status"`
	ContentType string          `json:"content_type"`
	Body        []byte          `json:"body"`
	Run         *Run            `json:"run,omitempty"`
	Changes     map[string]*Pod `json:"changes,omitempty"`
	Writes      json.RawMessage `json:"writes,omitempty"`
	Fetch       []string        `json:"fetch,omitempty"`  // pages a /run asked the tarpit's own site for, for the caller to serve and run again // files a /run wrote: container host -> path -> change, for the caller to keep
	Class       string          `json:"class,omitempty"`  // discover, lateral or deep
	Stderr      []byte          `json:"stderr,omitempty"` // an exec's: Body is then its stdout
	Exit        int             `json:"exit,omitempty"`
	Session     json.RawMessage `json:"session,omitempty"` // an exec terminal's shell state after the line
}

// Run is a command kubelet /run (or exec) starts in a container; the caller fills Output.
type Run struct {
	Namespace string `json:"namespace"`
	Pod       string `json:"pod"`
	Container string `json:"container"`
	Cmd       string `json:"cmd"`
	Host      string `json:"host"`
	User      string `json:"user"`
}

func jsonResp(v any) Response {
	b := encode(v)
	return Response{Status: 200, ContentType: "application/json", Body: b}
}

func errResp(b []byte, code int) Response {
	return Response{Status: code, ContentType: "application/json", Body: b}
}

// Handle answers one request.
func (c *Cluster) Handle(req Request) Response {
	var r Response
	if req.Kubelet != "" {
		r = c.kubelet(req)
	} else {
		r = c.api(req)
	}
	if req.Pretty && r.ContentType == "application/json" {
		var b bytes.Buffer
		if json.Indent(&b, r.Body, "", "  ") == nil {
			r.Body = append(b.Bytes(), '\n')
		}
	}
	return r
}

// PrettyFor reports whether the API server would indent its JSON for this User-Agent.
func PrettyFor(ua string) bool {
	return strings.HasPrefix(ua, "curl") || strings.HasPrefix(ua, "Wget") || strings.HasPrefix(ua, "Mozilla/")
}

// keyRank orders object keys the way the API server's Go structs do; other keys follow, sorted.
var keyRank = map[string]int{"kind": 1, "apiVersion": 2, "metadata": 3, "spec": 4, "items": 5, "data": 6, "type": 7, "status": 8,
	"message": 9, "reason": 10, "details": 11, "code": 12,
	"name": 20, "generateName": 21, "namespace": 22, "uid": 23, "resourceVersion": 24, "creationTimestamp": 25, "labels": 26,
	"major": 40, "minor": 41, "gitVersion": 42, "gitCommit": 43, "gitTreeState": 44, "buildDate": 45, "goVersion": 46, "compiler": 47, "platform": 48,
	"image": 50, "containers": 51, "restartPolicy": 52, "dnsPolicy": 53, "serviceAccountName": 54, "nodeName": 55,
	"phase": 60, "conditions": 61, "hostIP": 62, "podIP": 63, "containerStatuses": 64, "qosClass": 65}

// encode writes v as compact JSON with keys in API server order.
func encode(v any) []byte {
	var b bytes.Buffer
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case obj:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			rank := func(k string) int {
				if r, ok := keyRank[k]; ok {
					return r
				}
				return 1000
			}
			sort.Slice(keys, func(i, j int) bool {
				if ri, rj := rank(keys[i]), rank(keys[j]); ri != rj {
					return ri < rj
				}
				return keys[i] < keys[j]
			})
			b.WriteByte('{')
			for i, k := range keys {
				if i > 0 {
					b.WriteByte(',')
				}
				kb, _ := json.Marshal(k)
				b.Write(kb)
				b.WriteByte(':')
				walk(x[k])
			}
			b.WriteByte('}')
		case []obj:
			b.WriteByte('[')
			for i, e := range x {
				if i > 0 {
					b.WriteByte(',')
				}
				walk(e)
			}
			b.WriteByte(']')
		default:
			jb, _ := json.Marshal(x)
			b.Write(jb)
		}
	}
	walk(v)
	return b.Bytes()
}

func list(kind string, items []obj) obj {
	if items == nil {
		items = []obj{}
	}
	return obj{"kind": kind, "apiVersion": "v1", "metadata": obj{"resourceVersion": fmt.Sprint(hash(kind) % 1000000)}, "items": items}
}

func (c *Cluster) api(req Request) Response {
	p := strings.TrimSuffix(req.Path, "/")
	switch p {
	case "/version":
		v := strings.SplitN(strings.TrimPrefix(c.Version, "v"), ".", 3)
		return jsonResp(obj{"major": v[0], "minor": v[min(1, len(v)-1)], "gitVersion": c.Version, "gitCommit": fmt.Sprintf("%016x%016x%08x", hash(c.Version), hash(c.Version+"#"), uint32(hash(c.Created))),
			"gitTreeState": "clean", "buildDate": "2023-12-27T22:41:06Z", "goVersion": "go1.20.12", "compiler": "gc", "platform": "linux/amd64"})
	case "/healthz", "/livez", "/readyz":
		if req.Account == "" {
			break
		}
		return Response{Status: 200, ContentType: "text/plain; charset=utf-8", Body: []byte("ok")}
	}
	if req.Account == "" {
		b, code := status(401, "Unauthorized", "Unauthorized", nil)
		return errResp(b, code)
	}
	switch p {
	case "/api":
		return jsonResp(obj{"kind": "APIVersions", "versions": []string{"v1"}, "serverAddressByClientCIDRs": []obj{{"clientCIDR": "0.0.0.0/0", "serverAddress": c.API}}})
	case "/apis":
		return jsonResp(obj{"kind": "APIGroupList", "apiVersion": "v1", "groups": []obj{
			{"name": "apps", "versions": []obj{{"groupVersion": "apps/v1", "version": "v1"}}, "preferredVersion": obj{"groupVersion": "apps/v1", "version": "v1"}},
			{"name": "coordination.k8s.io", "versions": []obj{{"groupVersion": "coordination.k8s.io/v1", "version": "v1"}}, "preferredVersion": obj{"groupVersion": "coordination.k8s.io/v1", "version": "v1"}},
			{"name": "discovery.k8s.io", "versions": []obj{{"groupVersion": "discovery.k8s.io/v1", "version": "v1"}}, "preferredVersion": obj{"groupVersion": "discovery.k8s.io/v1", "version": "v1"}},
			{"name": "authorization.k8s.io", "versions": []obj{{"groupVersion": "authorization.k8s.io/v1", "version": "v1"}}, "preferredVersion": obj{"groupVersion": "authorization.k8s.io/v1", "version": "v1"}}}})
	case "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews":
		var r struct {
			Spec struct {
				ResourceAttributes struct{ Namespace, Verb, Resource, Subresource string } `json:"resourceAttributes"`
			} `json:"spec"`
		}
		json.Unmarshal(req.Body, &r)
		ra := r.Spec.ResourceAttributes
		res := ra.Resource
		if ra.Subresource != "" {
			res += "/" + ra.Subresource
		}
		ok := c.Allowed(req.Account, ra.Verb, res, ra.Namespace)
		out := jsonResp(obj{"kind": "SelfSubjectAccessReview", "apiVersion": "authorization.k8s.io/v1", "metadata": obj{"creationTimestamp": nil},
			"spec": r.Spec, "status": obj{"allowed": ok}})
		out.Status = 201
		return out
	}
	if d, ok := discovery[p]; ok {
		return jsonResp(d)
	}
	if rest, ok := strings.CutPrefix(p, "/apis/apps/v1/"); ok { // the workloads the pods belong to; no StatefulSets
		parts := strings.Split(rest, "/")
		ns := ""
		if parts[0] == "namespaces" && len(parts) >= 3 {
			ns, parts = parts[1], parts[2:]
		}
		kind := map[string]string{"deployments": "DeploymentList", "replicasets": "ReplicaSetList", "daemonsets": "DaemonSetList", "statefulsets": "StatefulSetList"}[parts[0]]
		switch {
		case kind == "":
		case !c.Allowed(req.Account, "list", parts[0], ns):
			b, code := status(403, "Forbidden", Forbidden(req.Account, "list", parts[0], "", ns), obj{"kind": parts[0]})
			return errResp(b, code)
		default:
			name := ""
			if len(parts) > 1 {
				name = parts[1]
			}
			r := c.serveStock(strings.TrimSuffix(kind, "List"), ns, name, parts[0]+".apps")
			r.Body = selectList(r.Body, req.Query)
			if req.Table && r.Status == 200 {
				if b, ok := table(r.Body); ok {
					r.Body = b
				}
			}
			return r
		}
	}
	if r, ok := c.groupObjects(req, p); ok {
		return r
	}
	parts := strings.Split(strings.TrimPrefix(p, "/api/v1/"), "/")
	if !strings.HasPrefix(p, "/api/v1/") || len(parts) == 0 {
		b, code := status(404, "NotFound", "the server could not find the requested resource", obj{})
		return errResp(b, code)
	}
	ns := ""
	if parts[0] == "namespaces" && len(parts) >= 3 {
		ns, parts = parts[1], parts[2:]
	}
	resource, name, sub := parts[0], "", ""
	if len(parts) > 1 {
		name = parts[1]
	}
	if len(parts) > 2 {
		sub = parts[2]
	}
	verb := map[string]string{"GET": "list", "POST": "create", "DELETE": "delete", "PUT": "update", "PATCH": "patch"}[req.Method]
	if verb == "" {
		verb = "get"
	}
	if (sub == "exec" || sub == "attach") && req.Upgrade {
		verb = "create" // exec over a WebSocket GET still needs create, as kubectl's own check asks
	}
	if verb == "list" && name != "" {
		verb = "get"
	}
	q, _ := url.ParseQuery(req.Query)
	if q.Get("watch") == "true" || q.Get("watch") == "1" {
		verb = "watch"
	}
	checkRes := resource
	if sub != "" {
		checkRes = resource + "/" + sub
	}
	scopeNS := ns
	if resource == "namespaces" || resource == "nodes" {
		scopeNS = ""
	}
	if !c.Allowed(req.Account, verb, checkRes, scopeNS) {
		b, code := status(403, "Forbidden", Forbidden(req.Account, verb, checkRes, name, scopeNS),
			obj{"name": name, "kind": resource})
		return errResp(b, code)
	}
	resp := c.objects(req, resource, ns, name, sub, verb)
	if resp.Status == 200 && name == "" {
		resp.Body = selectList(resp.Body, req.Query)
	}
	if req.Table && resp.Status == 200 && resp.ContentType == "application/json" {
		if b, ok := table(resp.Body); ok {
			resp.Body = b
		}
	}
	if resource == "secrets" && resp.Status == 200 {
		resp.Class = "discover"
		if !c.Allowed(req.Account, "list", "secrets", "kube-system") {
			resp.Class = "lateral"
		} else {
			resp.Class = "deep"
		}
	}
	return resp
}

func (c *Cluster) objects(req Request, resource, ns, name, sub, verb string) Response {
	notFound := func() Response {
		b, code := status(404, "NotFound", fmt.Sprintf("%s %q not found", resource, name), obj{"name": name, "kind": resource})
		return errResp(b, code)
	}
	switch resource {
	case "namespaces":
		if name != "" {
			if !slices.Contains(c.Namespaces, name) {
				return notFound()
			}
			return jsonResp(c.nsObj(name))
		}
		var items []obj
		for _, n := range c.Namespaces {
			items = append(items, c.nsObj(n))
		}
		return jsonResp(list("NamespaceList", items))
	case "nodes":
		var items []obj
		for _, n := range c.Nodes {
			if name == "" || n.Name == name {
				items = append(items, c.nodeObj(n))
			}
		}
		if name != "" {
			if len(items) == 0 {
				return notFound()
			}
			return jsonResp(items[0])
		}
		return jsonResp(list("NodeList", items))
	case "secrets":
		var items []obj
		for _, s := range c.Secrets {
			if (ns == "" || s.Namespace == ns) && (name == "" || s.Name == name) {
				if s.Type == SATokenType { // the token controller fills these in
					s.Data = maps.Clone(s.Data)
					s.Data["ca.crt"], s.Data["namespace"] = c.CA, s.Namespace
				}
				items = append(items, SecretObj(s))
			}
		}
		slices.SortFunc(items, func(a, b obj) int { // etcd's key order
			return strings.Compare(str(a, "metadata", "namespace")+"/"+str(a, "metadata", "name"), str(b, "metadata", "namespace")+"/"+str(b, "metadata", "name"))
		})
		if name != "" {
			if len(items) == 0 {
				return notFound()
			}
			return jsonResp(items[0])
		}
		return jsonResp(list("SecretList", items))
	case "serviceaccounts":
		var items []obj
		for _, n := range c.Namespaces {
			if ns != "" && n != ns {
				continue
			}
			for _, sa := range c.ServiceAccounts(n) {
				if name == "" || sa == name {
					items = append(items, c.saObj(n, sa))
				}
			}
		}
		if name != "" {
			if len(items) == 0 {
				return notFound()
			}
			return jsonResp(items[0])
		}
		return jsonResp(list("ServiceAccountList", items))
	case "pods":
		switch {
		case verb == "create" && sub == "":
			return c.createPod(req, ns)
		case verb == "delete":
			p := c.Pod(ns, name)
			if p == nil {
				return notFound()
			}
			r := jsonResp(c.PodObj(*p))
			r.Changes, r.Class = map[string]*Pod{ns + "/" + name: nil}, "lateral"
			return r
		case sub == "exec" || sub == "attach":
			p := c.Pod(ns, name)
			if p == nil {
				return notFound()
			}
			if !req.Upgrade {
				return Response{Status: 400, ContentType: "application/json", Body: mustStatus(400, "BadRequest", "Upgrade request required")}
			}
			return execRun(*p, req.Query, "", sub == "attach")
		case sub == "log":
			if c.Pod(ns, name) == nil {
				return notFound()
			}
			return Response{Status: 200, ContentType: "text/plain", Body: []byte{}}
		}
		var items []obj
		for _, p := range c.Pods {
			if (ns == "" || p.Namespace == ns) && (name == "" || p.Name == name) {
				items = append(items, c.PodObj(p))
			}
		}
		if name != "" {
			if len(items) == 0 {
				return notFound()
			}
			return jsonResp(items[0])
		}
		return jsonResp(list("PodList", items))
	case "configmaps", "services", "endpoints":
		return c.serveStock(map[string]string{"configmaps": "ConfigMap", "services": "Service", "endpoints": "Endpoints"}[resource], ns, name, resource)
	case "events", "persistentvolumeclaims", "limitranges", "resourcequotas":
		// None, as on a quiet k3s cluster: events expire after an hour, and k3s makes no claims, limits or quotas.
		if name != "" {
			return notFound()
		}
		kinds := map[string]string{"configmaps": "ConfigMapList", "services": "ServiceList", "endpoints": "EndpointsList", "events": "EventList",
			"persistentvolumeclaims": "PersistentVolumeClaimList", "limitranges": "LimitRangeList", "resourcequotas": "ResourceQuotaList"}
		return jsonResp(list(kinds[resource], nil))
	}
	b, code := status(404, "NotFound", "the server could not find the requested resource", obj{})
	return errResp(b, code)
}

// execRun answers an upgraded exec: 101 and the command to run in the pod's container (named, or
// its only one). attach starts nothing: the stream ends with the container's main process untouched.
func execRun(p Pod, query, container string, attach bool) Response {
	bad := func(msg string) Response {
		return Response{Status: 400, ContentType: "application/json", Body: mustStatus(400, "BadRequest", msg)}
	}
	q, _ := url.ParseQuery(query)
	if container == "" {
		container = q.Get("container")
	}
	var names []string
	for _, ct := range p.Containers {
		names = append(names, ct.Name)
	}
	switch {
	case container == "" && len(names) == 1:
		container = names[0]
	case container == "":
		return bad(fmt.Sprintf("a container name must be specified for pod %s, choose one of: [%s]", p.Name, strings.Join(names, " ")))
	case !slices.Contains(names, container):
		return bad(fmt.Sprintf("container %s is not valid for pod %s", container, p.Name))
	}
	r := Response{Status: 101, Class: "lateral"}
	if attach {
		return r
	}
	if len(q["command"]) == 0 {
		return bad("you must specify at least 1 command")
	}
	r.Run = &Run{Namespace: p.Namespace, Pod: p.Name, Container: container, Cmd: ShellJoin(q["command"]), Host: p.Host, User: p.User}
	return r
}

// ShellJoin quotes an argv for sh -c, as the container's exec would pass each argument whole.
func ShellJoin(args []string) string {
	out := make([]string, len(args))
	for i, a := range args {
		if a != "" && strings.Trim(a, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./=:,@%+") == "" {
			out[i] = a
		} else {
			out[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
	}
	return strings.Join(out, " ")
}

// tableCols are the columns kubectl get shows for a kind (priority 1: with -o wide only).
var tableCols = func() map[string][]obj {
	col := func(name, typ string, prio int) obj {
		o := obj{"name": name, "type": typ, "format": "", "description": name, "priority": prio}
		if name == "Name" {
			o["format"] = "name"
		}
		return o
	}
	return map[string][]obj{
		"Pod": {col("Name", "string", 0), col("Ready", "string", 0), col("Status", "string", 0), col("Restarts", "string", 0), col("Age", "string", 0),
			col("IP", "string", 1), col("Node", "string", 1), col("Nominated Node", "string", 1), col("Readiness Gates", "string", 1)},
		"Node": {col("Name", "string", 0), col("Status", "string", 0), col("Roles", "string", 0), col("Age", "string", 0), col("Version", "string", 0),
			col("Internal-IP", "string", 1), col("External-IP", "string", 1), col("OS-Image", "string", 1), col("Kernel-Version", "string", 1), col("Container-Runtime", "string", 1)},
		"Namespace":      {col("Name", "string", 0), col("Status", "string", 0), col("Age", "string", 0)},
		"Secret":         {col("Name", "string", 0), col("Type", "string", 0), col("Data", "string", 0), col("Age", "string", 0)},
		"ServiceAccount": {col("Name", "string", 0), col("Secrets", "string", 0), col("Age", "string", 0)},
		"Service": {col("Name", "string", 0), col("Type", "string", 0), col("Cluster-IP", "string", 0), col("External-IP", "string", 0),
			col("Port(s)", "string", 0), col("Age", "string", 0), col("Selector", "string", 1)},
		"ConfigMap": {col("Name", "string", 0), col("Data", "string", 0), col("Age", "string", 0)},
		"Endpoints": {col("Name", "string", 0), col("Endpoints", "string", 0), col("Age", "string", 0)},
		"Deployment": {col("Name", "string", 0), col("Ready", "string", 0), col("Up-to-date", "string", 0), col("Available", "string", 0),
			col("Age", "string", 0), col("Containers", "string", 1), col("Images", "string", 1), col("Selector", "string", 1)},
		"ReplicaSet": {col("Name", "string", 0), col("Desired", "string", 0), col("Current", "string", 0), col("Ready", "string", 0),
			col("Age", "string", 0), col("Containers", "string", 1), col("Images", "string", 1), col("Selector", "string", 1)},
		"DaemonSet": {col("Name", "string", 0), col("Desired", "string", 0), col("Current", "string", 0), col("Ready", "string", 0),
			col("Up-to-date", "string", 0), col("Available", "string", 0), col("Node Selector", "string", 0), col("Age", "string", 0),
			col("Containers", "string", 1), col("Images", "string", 1), col("Selector", "string", 1)},
	}
}()

// table turns a reply this package encoded into the meta.k8s.io Table kubectl get asks for; false
// for kinds without columns here, which kubectl then prints from the objects themselves.
func table(body []byte) ([]byte, bool) {
	var v map[string]any
	if json.Unmarshal(body, &v) != nil {
		return nil, false
	}
	kind, _ := v["kind"].(string)
	items := []any{v}
	if k, ok := strings.CutSuffix(kind, "List"); ok {
		kind, items = k, nil
		items, _ = v["items"].([]any)
	}
	cols, ok := tableCols[kind]
	if !ok {
		return nil, false
	}
	str := func(m any, path ...string) string {
		for _, p := range path {
			mm, _ := m.(map[string]any)
			m = mm[p]
		}
		s, _ := m.(string)
		return s
	}
	rows := []obj{}
	for _, it := range items {
		age := "<unknown>"
		if t, err := time.Parse(time.RFC3339, str(it, "metadata", "creationTimestamp")); err == nil {
			age = Age(t)
		}
		var cells []any
		switch kind {
		case "Pod":
			cs, _ := it.(map[string]any)["status"].(map[string]any)["containerStatuses"].([]any)
			cells = []any{str(it, "metadata", "name"), fmt.Sprintf("%d/%d", len(cs), len(cs)), str(it, "status", "phase"), 0, age,
				cmp.Or(str(it, "status", "podIP"), "<none>"), cmp.Or(str(it, "spec", "nodeName"), "<none>"), "<none>", "<none>"}
		case "Node":
			labels, _ := it.(map[string]any)["metadata"].(map[string]any)["labels"].(map[string]any)
			var roles []string
			for l := range labels {
				if r, ok := strings.CutPrefix(l, "node-role.kubernetes.io/"); ok {
					roles = append(roles, r)
				}
			}
			sort.Strings(roles)
			ip := ""
			addrs, _ := it.(map[string]any)["status"].(map[string]any)["addresses"].([]any)
			for _, a := range addrs {
				if str(a, "type") == "InternalIP" {
					ip = str(a, "address")
				}
			}
			cells = []any{str(it, "metadata", "name"), "Ready", cmp.Or(strings.Join(roles, ","), "<none>"), age, str(it, "status", "nodeInfo", "kubeletVersion"),
				ip, "<none>", str(it, "status", "nodeInfo", "osImage"), str(it, "status", "nodeInfo", "kernelVersion"), str(it, "status", "nodeInfo", "containerRuntimeVersion")}
		case "Namespace":
			cells = []any{str(it, "metadata", "name"), str(it, "status", "phase"), age}
		case "Secret":
			data, _ := it.(map[string]any)["data"].(map[string]any)
			cells = []any{str(it, "metadata", "name"), str(it, "type"), len(data), age}
		case "ServiceAccount":
			cells = []any{str(it, "metadata", "name"), 0, age}
		case "Service":
			ext := "<none>"
			var ips, ports []string
			ing, _ := dig(it, "status", "loadBalancer", "ingress").([]any)
			for _, i := range ing {
				ips = append(ips, str(i, "ip"))
			}
			if len(ips) > 0 {
				ext = strings.Join(ips, ",")
			} else if str(it, "spec", "type") == "LoadBalancer" {
				ext = "<pending>"
			}
			ps, _ := dig(it, "spec", "ports").([]any)
			for _, p := range ps {
				np := ""
				if n := dig(p, "nodePort"); n != nil {
					np = fmt.Sprintf(":%v", n)
				}
				ports = append(ports, fmt.Sprintf("%v%s/%s", dig(p, "port"), np, str(p, "protocol")))
			}
			cells = []any{str(it, "metadata", "name"), str(it, "spec", "type"), str(it, "spec", "clusterIP"), ext, cmp.Or(strings.Join(ports, ","), "<none>"), age,
				selector(dig(it, "spec", "selector"))}
		case "ConfigMap":
			data, _ := dig(it, "data").(map[string]any)
			cells = []any{str(it, "metadata", "name"), len(data), age}
		case "Endpoints":
			var eps []string
			subsets, _ := dig(it, "subsets").([]any)
			for _, ss := range subsets {
				addrs, _ := dig(ss, "addresses").([]any)
				ports, _ := dig(ss, "ports").([]any)
				for _, a := range addrs {
					for _, p := range ports {
						eps = append(eps, fmt.Sprintf("%s:%v", str(a, "ip"), dig(p, "port")))
					}
				}
			}
			e := cmp.Or(strings.Join(eps, ","), "<none>")
			if len(eps) > 3 {
				e = strings.Join(eps[:3], ",") + fmt.Sprintf(" + %d more...", len(eps)-3)
			}
			cells = []any{str(it, "metadata", "name"), e, age}
		case "Deployment", "ReplicaSet", "DaemonSet":
			var names, images []string
			cs, _ := dig(it, "spec", "template", "spec", "containers").([]any)
			for _, ct := range cs {
				names, images = append(names, str(ct, "name")), append(images, str(ct, "image"))
			}
			n := func(k string) any { return cmp.Or(dig(it, "status", k), any(0)) }
			wide := []any{strings.Join(names, ","), strings.Join(images, ","), selector(dig(it, "spec", "selector", "matchLabels"))}
			switch kind {
			case "Deployment":
				cells = append([]any{str(it, "metadata", "name"), fmt.Sprintf("%v/%v", n("readyReplicas"), dig(it, "spec", "replicas")), n("updatedReplicas"), n("availableReplicas"), age}, wide...)
			case "ReplicaSet":
				cells = append([]any{str(it, "metadata", "name"), dig(it, "spec", "replicas"), n("replicas"), n("readyReplicas"), age}, wide...)
			default:
				cells = append([]any{str(it, "metadata", "name"), n("desiredNumberScheduled"), n("currentNumberScheduled"), n("numberReady"), n("updatedNumberScheduled"),
					n("numberAvailable"), cmp.Or(selector(dig(it, "spec", "template", "spec", "nodeSelector")), "<none>"), age}, wide...)
			}
		}
		rows = append(rows, obj{"cells": cells, "object": obj{"kind": "PartialObjectMetadata", "apiVersion": "meta.k8s.io/v1", "metadata": it.(map[string]any)["metadata"]}})
	}
	return encode(obj{"kind": "Table", "apiVersion": "meta.k8s.io/v1", "metadata": obj{"resourceVersion": "1"}, "columnDefinitions": cols, "rows": rows}), true
}

// selector prints a label map as kubectl does: sorted k=v pairs, "<none>" for none.
func selector(m any) string {
	mm, _ := m.(map[string]any)
	var kv []string
	for k, v := range mm {
		kv = append(kv, fmt.Sprintf("%s=%v", k, v))
	}
	sort.Strings(kv)
	return cmp.Or(strings.Join(kv, ","), "<none>")
}

// discovery is the legacy discovery kubectl reads before any request: the resources served.
var discovery = func() map[string]obj {
	all := []string{"create", "delete", "deletecollection", "get", "list", "patch", "update", "watch"}
	res := func(name, kind string, namespaced bool, verbs []string, short ...string) obj {
		singular := ""
		if !strings.Contains(name, "/") {
			singular = strings.ToLower(kind)
		}
		o := obj{"name": name, "singularName": singular, "namespaced": namespaced, "kind": kind, "verbs": verbs}
		if len(short) > 0 {
			o["shortNames"] = short
		}
		return o
	}
	rl := func(gv string, r ...obj) obj {
		return obj{"kind": "APIResourceList", "apiVersion": "v1", "groupVersion": gv, "resources": r}
	}
	return map[string]obj{
		"/api/v1": rl("v1",
			res("configmaps", "ConfigMap", true, all, "cm"), res("endpoints", "Endpoints", true, all, "ep"),
			res("events", "Event", true, all, "ev"), res("limitranges", "LimitRange", true, all, "limits"),
			res("namespaces", "Namespace", false, []string{"create", "delete", "get", "list", "patch", "update", "watch"}, "ns"),
			res("nodes", "Node", false, all, "no"), res("persistentvolumeclaims", "PersistentVolumeClaim", true, all, "pvc"),
			res("pods", "Pod", true, all, "po"), res("pods/attach", "PodAttachOptions", true, []string{"create", "get"}),
			res("pods/exec", "PodExecOptions", true, []string{"create", "get"}), res("pods/log", "Pod", true, []string{"get"}),
			res("resourcequotas", "ResourceQuota", true, all, "quota"), res("secrets", "Secret", true, all),
			res("serviceaccounts", "ServiceAccount", true, all, "sa"), res("services", "Service", true, all, "svc")),
		"/apis/apps/v1": rl("apps/v1",
			res("daemonsets", "DaemonSet", true, all, "ds"), res("deployments", "Deployment", true, all, "deploy"),
			res("replicasets", "ReplicaSet", true, all, "rs"), res("statefulsets", "StatefulSet", true, all, "sts")),
		"/apis/coordination.k8s.io/v1": rl("coordination.k8s.io/v1", res("leases", "Lease", true, all)),
		"/apis/discovery.k8s.io/v1":    rl("discovery.k8s.io/v1", res("endpointslices", "EndpointSlice", true, all)),
		"/apis/authorization.k8s.io/v1": rl("authorization.k8s.io/v1",
			res("selfsubjectaccessreviews", "SelfSubjectAccessReview", false, []string{"create"})),
	}
}()

// serveStock answers a get or list of stock and derived objects (resource names the 404).
func (c *Cluster) serveStock(kind, ns, name, resource string) Response {
	items := c.stockOf(kind, ns, name)
	if name != "" {
		if len(items) == 0 {
			b, code := status(404, "NotFound", fmt.Sprintf("%s %q not found", resource, name), obj{"name": name, "kind": strings.TrimSuffix(resource, ".apps")})
			return errResp(b, code)
		}
		return jsonResp(items[0])
	}
	l := list(kind+"List", items)
	if strings.HasSuffix(resource, ".apps") {
		l["apiVersion"] = "apps/v1"
	}
	return jsonResp(l)
}

func mustStatus(code int, reason, msg string) []byte {
	b, _ := status(code, reason, msg, nil)
	return b
}

func (c *Cluster) createPod(req Request, ns string) Response {
	var in struct {
		Metadata struct {
			Name   string            `json:"name"`
			Labels map[string]string `json:"labels"`
		} `json:"metadata"`
		Spec struct {
			Containers []struct {
				Name  string `json:"name"`
				Image string `json:"image"`
			} `json:"containers"`
			NodeName           string `json:"nodeName"`
			ServiceAccountName string `json:"serviceAccountName"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(req.Body, &in); err != nil || in.Metadata.Name == "" || len(in.Spec.Containers) == 0 {
		return errResp(status(422, "Invalid", "Pod \"\" is invalid: metadata.name: Required value", nil))
	}
	if c.Pod(ns, in.Metadata.Name) != nil {
		return errResp(status(409, "AlreadyExists", fmt.Sprintf("pods %q already exists", in.Metadata.Name), obj{"name": in.Metadata.Name, "kind": "pods"}))
	}
	node := in.Spec.NodeName
	if node == "" && len(c.Nodes) > 0 {
		node = c.Nodes[hash(in.Metadata.Name)%uint64(len(c.Nodes))].Name
	}
	p := Pod{Name: in.Metadata.Name, Namespace: ns, Node: node, ServiceAccount: in.Spec.ServiceAccountName, Labels: in.Metadata.Labels,
		Created: time.Now().UTC().Format("2006-01-02"), IP: fmt.Sprintf("10.42.%d.%d", max(slices.IndexFunc(c.Nodes, func(x Node) bool { return x.Name == node }), 0), 10+hash(in.Metadata.Name)%240)}
	if p.ServiceAccount == "" {
		p.ServiceAccount = "default"
	}
	for _, ct := range in.Spec.Containers {
		p.Containers = append(p.Containers, Container{Name: ct.Name, Image: ct.Image})
	}
	r := jsonResp(c.PodObj(p))
	r.Status, r.Changes, r.Class = 201, map[string]*Pod{ns + "/" + p.Name: &p}, "lateral"
	return r
}

// kubelet answers the read-only and debug endpoints on a node; anonymous access is allowed,
// the misconfiguration the reference run used.
func (c *Cluster) kubelet(req Request) Response {
	p := strings.TrimSuffix(req.Path, "/")
	text := func(code int, s string) Response {
		return Response{Status: code, ContentType: "text/plain; charset=utf-8", Body: []byte(s)}
	}
	switch {
	case p == "/healthz":
		return text(200, "ok")
	case p == "/pods" || p == "/runningpods":
		var items []obj
		for _, pod := range c.Pods {
			if pod.Node == req.Kubelet {
				items = append(items, c.PodObj(pod))
			}
		}
		r := jsonResp(list("PodList", items))
		r.Class = "discover"
		return r
	case strings.HasPrefix(p, "/run/") || strings.HasPrefix(p, "/exec/"):
		parts := strings.Split(strings.TrimPrefix(strings.TrimPrefix(p, "/run/"), "/exec/"), "/")
		if len(parts) != 3 {
			return text(404, "404 page not found\n")
		}
		pod := c.Pod(parts[0], parts[1])
		if pod == nil || pod.Node != req.Kubelet {
			return text(404, fmt.Sprintf("failed to get container status: pod %q not found", parts[1]))
		}
		found := false
		for _, ct := range pod.Containers {
			found = found || ct.Name == parts[2]
		}
		if !found {
			return text(500, fmt.Sprintf("failed to run in container - Exec setup failed - container %q not found", parts[2]))
		}
		if strings.HasPrefix(p, "/exec/") {
			if !req.Upgrade {
				return text(400, "Upgrade request required")
			}
			return execRun(*pod, req.Query, parts[2], false)
		}
		q, _ := url.ParseQuery(req.Query)
		cmd := q.Get("cmd")
		if b, _ := url.ParseQuery(string(req.Body)); cmd == "" {
			cmd = b.Get("cmd")
		}
		if cmd == "" {
			return text(500, "failed to run in container - Exec setup failed - missing command")
		}
		return Response{Status: 200, ContentType: "text/plain; charset=utf-8", Class: "lateral",
			Run: &Run{Namespace: parts[0], Pod: parts[1], Container: parts[2], Cmd: cmd, Host: pod.Host, User: pod.User}}
	case strings.HasPrefix(p, "/containerLogs/") || p == "/metrics" || p == "/stats/summary" || p == "/spec" || p == "/configz":
		return text(200, "")
	}
	return text(404, "404 page not found\n")
}

// selectList keeps the list items a query's labelSelector and fieldSelector match: equality
// (=, ==), inequality (!=) and label existence (key, !key), comma-joined as kubectl sends them.
func selectList(body []byte, query string) []byte {
	q, _ := url.ParseQuery(query)
	ls, fs := q.Get("labelSelector"), q.Get("fieldSelector")
	if ls == "" && fs == "" {
		return body
	}
	var l map[string]any
	if json.Unmarshal(body, &l) != nil {
		return body
	}
	items, ok := l["items"].([]any)
	if !ok {
		return body
	}
	match := func(sel string, get func(it any, k string) (string, bool), it any) bool {
		for _, term := range strings.Split(sel, ",") {
			term = strings.TrimSpace(term)
			if term == "" {
				continue
			}
			k, v, neg := term, "", false
			switch {
			case strings.Contains(term, "!="):
				k, v, _ = strings.Cut(term, "!=")
				neg = true
			case strings.Contains(term, "=="):
				k, v, _ = strings.Cut(term, "==")
			case strings.Contains(term, "="):
				k, v, _ = strings.Cut(term, "=")
			case strings.HasPrefix(term, "!"):
				if _, has := get(it, term[1:]); has {
					return false
				}
				continue
			default:
				if _, has := get(it, term); !has {
					return false
				}
				continue
			}
			got, _ := get(it, strings.TrimSpace(k))
			if (got == strings.TrimSpace(v)) == neg {
				return false
			}
		}
		return true
	}
	label := func(it any, k string) (string, bool) {
		v, ok := dig(it, "metadata", "labels", k).(string)
		return v, ok
	}
	field := func(it any, k string) (string, bool) {
		v, ok := dig(it, strings.Split(k, ".")...).(string)
		return v, ok
	}
	kept := []any{}
	for _, it := range items {
		if match(ls, label, it) && match(fs, field, it) {
			kept = append(kept, it)
		}
	}
	l["items"] = kept
	return encode(l)
}
