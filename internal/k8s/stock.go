package k8s

import (
	"cmp"
	"embed"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// k3s/ holds k3s v1.28.5+k3s1's own manifests (coredns, local-storage, metrics-server) and the
// Service and Deployment its traefik HelmChart renders: what every k3s cluster has besides the
// persona's workloads. k3s is Apache-2.0 (github.com/k3s-io/k3s), as are these files.
//
//go:embed k3s/*.yaml
var k3sFS embed.FS

// stock are the Services, ConfigMaps, ServiceAccounts and Deployment templates k3s makes itself,
// with this cluster's addresses filled in, plus default/kubernetes and every namespace's
// kube-root-ca.crt.
func (c *Cluster) stock() []obj {
	dns := c.svcIP(10)
	repl := strings.NewReplacer("%{CLUSTER_DNS}%", dns, "%{CLUSTER_DNS_LIST}%", "["+dns+"]", "%{CLUSTER_DOMAIN}%", "cluster.local",
		"%{CLUSTER_DNS_IPFAMILYPOLICY}%", "SingleStack", "%{DEFAULT_LOCAL_STORAGE_PATH}%", "/var/lib/rancher/k3s/storage",
		"%{PREFERRED_ADDRESS_TYPES}%", "InternalIP,ExternalIP,Hostname", "%{SYSTEM_DEFAULT_REGISTRY}%", "")
	files, _ := k3sFS.ReadDir("k3s")
	var out []obj
	for _, f := range files {
		b, _ := k3sFS.ReadFile("k3s/" + f.Name())
		dec := yaml.NewDecoder(strings.NewReader(repl.Replace(string(b))))
		for {
			var o obj
			if dec.Decode(&o) != nil {
				break
			}
			if k, _ := o["kind"].(string); k == "Service" || k == "ConfigMap" || k == "ServiceAccount" || k == "Deployment" {
				out = append(out, o)
			}
		}
	}
	var hosts []string
	for _, n := range c.Nodes {
		hosts = append(hosts, n.Addr+" "+n.Name)
	}
	for _, o := range out {
		if str(o, "kind") == "ConfigMap" && str(o, "metadata", "name") == "coredns" {
			o["data"].(obj)["NodeHosts"] = strings.Join(hosts, "\n")
		}
	}
	host := c.svcIP(1)
	api, _, _ := strings.Cut(c.API, ":")
	out = append(out, obj{"kind": "Service", "apiVersion": "v1",
		"metadata":   obj{"name": "kubernetes", "namespace": "default", "labels": obj{"component": "apiserver", "provider": "kubernetes"}},
		"spec":       obj{"clusterIP": host, "ports": []any{obj{"name": "https", "port": 443, "protocol": "TCP", "targetPort": 6443}}},
		"_endpoints": []any{api}})
	for _, ns := range c.Namespaces {
		out = append(out, obj{"kind": "ConfigMap", "apiVersion": "v1", "metadata": obj{"name": "kube-root-ca.crt", "namespace": ns,
			"annotations": obj{"kubernetes.io/description": "Contains a CA bundle that can be used to verify the kube-apiserver when using internal endpoints such as the internal service IP or kubernetes.default.svc. No other usage is guaranteed across distributions of Kubernetes clusters."}},
			"data": obj{"ca.crt": c.CA}})
	}
	for _, o := range out {
		m := o["metadata"].(obj)
		name, ns := str(o, "metadata", "name"), str(o, "metadata", "namespace")
		kind := strings.ToLower(str(o, "kind"))
		for k, v := range meta(name, ns, c.Created, kind) {
			if m[k] == nil {
				m[k] = v
			}
		}
		if kind == "service" {
			c.serviceDefaults(o)
		}
	}
	return out
}

// svcIP is the n-th address of the service network (the API's in-cluster address is the 1st).
func (c *Cluster) svcIP(n int) string {
	host, _, _ := strings.Cut(cmp.Or(c.Service, "10.43.0.1:443"), ":") // k3s's default service network
	return fmt.Sprintf("%s.%d", host[:strings.LastIndex(host, ".")+1-1], n)
}

// serviceDefaults fills what the API server and k3s's service load balancer add to a Service.
func (c *Cluster) serviceDefaults(o obj) {
	sp := o["spec"].(obj)
	name := str(o, "metadata", "name")
	if sp["type"] == nil {
		sp["type"] = "ClusterIP"
	}
	if sp["clusterIP"] == nil {
		h := hash("svc/" + str(o, "metadata", "namespace") + "/" + name)
		sp["clusterIP"] = fmt.Sprintf("%s.%d.%d", strings.Join(strings.Split(c.svcIP(0), ".")[:2], "."), 1+h%254, 1+h/254%253)
	}
	sp["clusterIPs"] = []any{sp["clusterIP"]}
	if sp["ipFamilyPolicy"] == nil {
		sp["ipFamilyPolicy"] = "SingleStack"
	}
	sp["ipFamilies"], sp["sessionAffinity"], sp["internalTrafficPolicy"] = []any{"IPv4"}, "None", "Cluster"
	o["status"] = obj{"loadBalancer": obj{}}
	ports, _ := sp["ports"].([]any)
	for i, p := range ports {
		p := p.(obj)
		if p["targetPort"] == nil {
			p["targetPort"] = p["port"]
		}
		if sp["type"] == "LoadBalancer" {
			p["nodePort"] = 30000 + int(hash(name+fmt.Sprint(i))%2768)
		}
	}
	if sp["type"] == "LoadBalancer" { // klipper-lb answers on every node
		sp["externalTrafficPolicy"], sp["allocateLoadBalancerNodePorts"] = "Cluster", true
		var ing []any
		for _, n := range c.Nodes {
			ing = append(ing, obj{"ip": n.Addr})
		}
		o["status"] = obj{"loadBalancer": obj{"ingress": ing}}
	}
}

// endpoints are a Service's addresses: the API server's, or the pods its selector picks, with
// named target ports resolved from the stock deployments' container ports.
func (c *Cluster) endpoints(svc obj, stock []obj) obj {
	name, ns := str(svc, "metadata", "name"), str(svc, "metadata", "namespace")
	ports, _ := svc["spec"].(obj)["ports"].([]any)
	named := map[string]any{}
	for _, d := range stock {
		if str(d, "kind") == "Deployment" {
			cs, _ := dig(d, "spec", "template", "spec", "containers").([]any)
			for _, ct := range cs {
				ps, _ := ct.(obj)["ports"].([]any)
				for _, p := range ps {
					named[str(p, "name")] = p.(obj)["containerPort"]
				}
			}
		}
	}
	var eps []any
	for _, p := range ports {
		port := p.(obj)["targetPort"]
		if s, ok := port.(string); ok {
			port = named[s]
		}
		if port != nil {
			eps = append(eps, obj{"name": p.(obj)["name"], "port": port, "protocol": p.(obj)["protocol"]})
		}
	}
	var addrs []any
	if a, ok := svc["_endpoints"].([]any); ok {
		for _, ip := range a {
			addrs = append(addrs, obj{"ip": ip})
		}
	} else if sel, _ := svc["spec"].(obj)["selector"].(obj); len(sel) > 0 {
		for _, p := range c.Pods {
			match := p.Namespace == ns
			for k, v := range sel {
				match = match && p.Labels[k] == fmt.Sprint(v)
			}
			if match {
				addrs = append(addrs, obj{"ip": p.IP, "nodeName": p.Node, "targetRef": obj{"kind": "Pod", "name": p.Name, "namespace": p.Namespace, "uid": uid("pod/" + p.Namespace + "/" + p.Name)}})
			}
		}
	}
	e := obj{"kind": "Endpoints", "apiVersion": "v1", "metadata": meta(name, ns, c.Created, "endpoints")}
	if len(addrs) > 0 {
		e["subsets"] = []any{obj{"addresses": addrs, "ports": eps}}
	}
	return e
}

var controllerName = regexp.MustCompile(`^(.+)-([bcdfghjklmnpqrstvwxz2-9]{8,10})-([bcdfghjklmnpqrstvwxz2-9]{5})$`)
var dsName = regexp.MustCompile(`^(.+)-([bcdfghjklmnpqrstvwxz2-9]{5})$`)

// workloads are the Deployments, ReplicaSets and DaemonSets the pods' names show they belong to
// (name-<template hash>-<suffix>, name-<suffix>), using k3s's own template where it has one.
func (c *Cluster) workloads(stock []obj) []obj {
	type group struct {
		kind, name, ns, hash string
		pods                 []Pod
	}
	var order []string
	groups := map[string]*group{}
	for _, p := range c.Pods {
		g := &group{ns: p.Namespace}
		if m := controllerName.FindStringSubmatch(p.Name); m != nil {
			g.kind, g.name, g.hash = "Deployment", m[1], m[2]
		} else if m := dsName.FindStringSubmatch(p.Name); m != nil {
			g.kind, g.name = "DaemonSet", m[1]
		} else {
			continue
		}
		k := g.kind + "/" + g.ns + "/" + g.name
		if groups[k] == nil {
			groups[k] = g
			order = append(order, k)
		}
		groups[k].pods = append(groups[k].pods, p)
	}
	var out []obj
	for _, k := range order {
		g := groups[k]
		p := g.pods[0]
		labels := obj{}
		for k, v := range p.Labels {
			if k != "pod-template-hash" && k != "controller-revision-hash" && k != "pod-template-generation" {
				labels[k] = v
			}
		}
		if len(labels) == 0 {
			labels["app"] = g.name
		}
		var cs []any
		for _, ct := range p.Containers {
			cs = append(cs, obj{"name": ct.Name, "image": ct.Image, "imagePullPolicy": "IfNotPresent"})
		}
		spec := obj{"selector": obj{"matchLabels": labels}, "template": obj{"metadata": obj{"labels": maps.Clone(labels)},
			"spec": obj{"containers": cs, "serviceAccountName": cmp.Or(p.ServiceAccount, "default")}}}
		for _, s := range stock { // k3s's own deployment: its spec, our pods' images
			if str(s, "kind") == g.kind && str(s, "metadata", "name") == g.name && str(s, "metadata", "namespace") == g.ns {
				spec = s["spec"].(obj)
			}
		}
		n := len(g.pods)
		m := meta(g.name, g.ns, p.Created, strings.ToLower(g.kind))
		m["labels"] = labels
		m["generation"] = 1
		if g.kind == "Deployment" {
			m["annotations"] = obj{"deployment.kubernetes.io/revision": "1"}
			if _, ok := spec["strategy"]; !ok {
				spec["strategy"] = obj{"type": "RollingUpdate", "rollingUpdate": obj{"maxUnavailable": "25%", "maxSurge": "25%"}}
				spec["revisionHistoryLimit"], spec["progressDeadlineSeconds"] = 10, 600
			}
		} else if _, ok := spec["updateStrategy"]; !ok {
			m["annotations"] = obj{"deprecated.daemonset.template.generation": "1"}
			spec["updateStrategy"] = obj{"type": "RollingUpdate", "rollingUpdate": obj{"maxUnavailable": 1, "maxSurge": 0}}
			spec["revisionHistoryLimit"] = 10
		}
		o := obj{"kind": g.kind, "apiVersion": "apps/v1", "metadata": m, "spec": spec}
		if g.kind == "Deployment" {
			spec["replicas"] = n
			o["status"] = obj{"observedGeneration": 1, "replicas": n, "updatedReplicas": n, "readyReplicas": n, "availableReplicas": n,
				"conditions": []any{obj{"type": "Available", "status": "True", "reason": "MinimumReplicasAvailable", "message": "Deployment has minimum availability."},
					obj{"type": "Progressing", "status": "True", "reason": "NewReplicaSetAvailable", "message": fmt.Sprintf("ReplicaSet %q has successfully progressed.", g.name+"-"+g.hash)}}}
			rsLabels := maps.Clone(labels)
			rsLabels["pod-template-hash"] = g.hash
			rm := meta(g.name+"-"+g.hash, g.ns, p.Created, "replicaset")
			rm["labels"] = rsLabels
			rm["annotations"] = obj{"deployment.kubernetes.io/desired-replicas": fmt.Sprint(n), "deployment.kubernetes.io/max-replicas": fmt.Sprint(n + 1), "deployment.kubernetes.io/revision": "1"}
			rm["ownerReferences"] = []any{obj{"apiVersion": "apps/v1", "kind": "Deployment", "name": g.name, "uid": m["uid"], "controller": true, "blockOwnerDeletion": true}}
			out = append(out, obj{"kind": "ReplicaSet", "apiVersion": "apps/v1", "metadata": rm,
				"spec":   obj{"replicas": n, "selector": obj{"matchLabels": rsLabels}, "template": spec["template"]},
				"status": obj{"replicas": n, "fullyLabeledReplicas": n, "readyReplicas": n, "availableReplicas": n, "observedGeneration": 1}})
		} else {
			o["status"] = obj{"currentNumberScheduled": n, "desiredNumberScheduled": n, "numberAvailable": n, "numberReady": n, "updatedNumberScheduled": n, "numberMisscheduled": 0, "observedGeneration": 1}
		}
		out = append(out, o)
	}
	return out
}

func str(o any, path ...string) string {
	s, _ := dig(o, path...).(string)
	return s
}

func dig(o any, path ...string) any {
	for _, p := range path {
		m, ok := o.(obj)
		if !ok {
			return nil
		}
		o = m[p]
	}
	return o
}

// stockOf lists the objects of one kind (stock and derived) in ns ("" for all), or the one named.
func (c *Cluster) stockOf(kind, ns, name string) []obj {
	stock := c.stock()
	all := slices.Clone(stock)
	switch kind {
	case "Endpoints":
		all = nil
		for _, s := range stock {
			if str(s, "kind") == "Service" {
				all = append(all, c.endpoints(s, stock))
			}
		}
	case "Deployment", "ReplicaSet", "DaemonSet":
		all = c.workloads(stock)
	}
	var out []obj
	for _, o := range all {
		if str(o, "kind") == kind && (ns == "" || str(o, "metadata", "namespace") == ns) && (name == "" || str(o, "metadata", "name") == name) {
			delete(o, "_endpoints")
			out = append(out, o)
		}
	}
	slices.SortStableFunc(out, func(a, b obj) int {
		return strings.Compare(str(a, "metadata", "namespace")+"/"+str(a, "metadata", "name"), str(b, "metadata", "namespace")+"/"+str(b, "metadata", "name"))
	})
	return out
}

// groupObjects answers the coordination.k8s.io node leases and discovery.k8s.io EndpointSlices
// kubectl describe node and describe service read; false for any other path.
func (c *Cluster) groupObjects(req Request, p string) (Response, bool) {
	var rest, group string
	for _, g := range []string{"coordination.k8s.io", "discovery.k8s.io"} {
		if r, ok := strings.CutPrefix(p, "/apis/"+g+"/v1/"); ok {
			rest, group = r, g
		}
	}
	if group == "" {
		return Response{}, false
	}
	parts := strings.Split(rest, "/")
	ns := ""
	if parts[0] == "namespaces" && len(parts) >= 3 {
		ns, parts = parts[1], parts[2:]
	}
	resource, name := parts[0], ""
	if len(parts) > 1 {
		name = parts[1]
	}
	if (group == "coordination.k8s.io") != (resource == "leases") || (group == "discovery.k8s.io") != (resource == "endpointslices") {
		return Response{}, false
	}
	verb := "list"
	if name != "" {
		verb = "get"
	}
	if !c.Allowed(req.Account, verb, resource, ns) {
		b, code := status(403, "Forbidden", Forbidden(req.Account, verb, resource, name, ns), obj{"name": name, "kind": resource})
		return errResp(b, code), true
	}
	var items []obj
	if resource == "leases" {
		for _, n := range c.Nodes {
			if ns == "" || ns == "kube-node-lease" {
				m := meta(n.Name, "kube-node-lease", c.Created, "lease")
				m["ownerReferences"] = []any{obj{"apiVersion": "v1", "kind": "Node", "name": n.Name, "uid": uid("node//" + n.Name)}}
				items = append(items, obj{"kind": "Lease", "apiVersion": "coordination.k8s.io/v1", "metadata": m,
					"spec": obj{"holderIdentity": n.Name, "leaseDurationSeconds": 40, "renewTime": time.Now().UTC().Truncate(10 * time.Second).Format("2006-01-02T15:04:05.000000Z")}})
			}
		}
	} else {
		q, _ := url.ParseQuery(req.Query)
		svc, _ := strings.CutPrefix(q.Get("labelSelector"), "kubernetes.io/service-name=")
		for _, e := range c.stockOf("Endpoints", ns, svc) {
			sname, sns := str(e, "metadata", "name"), str(e, "metadata", "namespace")
			m := meta(sname+"-"+suffix(sname)[:5], sns, c.Created, "endpointslice")
			m["labels"] = obj{"kubernetes.io/service-name": sname, "endpointslice.kubernetes.io/managed-by": "endpointslice-controller.k8s.io"}
			m["generateName"] = sname + "-"
			var eps, ports []any
			subsets, _ := dig(e, "subsets").([]any)
			for _, ss := range subsets {
				addrs, _ := dig(ss, "addresses").([]any)
				for _, a := range addrs {
					ep := obj{"addresses": []any{str(a, "ip")}, "conditions": obj{"ready": true, "serving": true, "terminating": false}}
					if n := str(a, "nodeName"); n != "" {
						ep["nodeName"] = n
					}
					if t := dig(a, "targetRef"); t != nil {
						ep["targetRef"] = t
					}
					eps = append(eps, ep)
				}
				ports, _ = dig(ss, "ports").([]any)
			}
			items = append(items, obj{"kind": "EndpointSlice", "apiVersion": "discovery.k8s.io/v1", "metadata": m, "addressType": "IPv4", "endpoints": eps, "ports": ports})
		}
	}
	if name != "" {
		for _, it := range items {
			if str(it, "metadata", "name") == name {
				return jsonResp(it), true
			}
		}
		b, code := status(404, "NotFound", fmt.Sprintf("%s.%s %q not found", resource, group, name), obj{"name": name, "group": group, "kind": resource})
		return errResp(b, code), true
	}
	l := list(map[string]string{"leases": "LeaseList", "endpointslices": "EndpointSliceList"}[resource], items)
	l["apiVersion"] = group + "/v1"
	return jsonResp(l), true
}
