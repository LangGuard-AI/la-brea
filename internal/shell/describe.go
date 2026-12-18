package shell

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"maps"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"labrea/internal/k8s"
)

// describe prints API objects the way kubectl describe does. get fetches a path from the API
// (false after printing its error); the layouts follow kubectl 1.28-1.32's describers.
type describer struct {
	w   *tabwriter.Writer
	get func(p string) (map[string]any, bool)
}

func (d *describer) line(level int, format string, args ...any) {
	fmt.Fprintf(d.w, strings.Repeat("  ", level)+format, args...)
}

func describeTime(v any) string {
	s, _ := v.(string)
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return "<unset>"
	}
	return t.Format(time.RFC1123Z)
}

func sortedKeys(m map[string]any) []string {
	return slices.Sorted(maps.Keys(m))
}

// multiline prints a "k=v" (labels, sep "=") or "k: v" (annotations, sep ": ") map, one per line.
func (d *describer) multiline(level int, title string, m any, sep string) {
	mm, _ := m.(map[string]any)
	d.line(level, "%s:\t", title)
	if len(mm) == 0 {
		fmt.Fprint(d.w, "<none>\n")
		return
	}
	for i, k := range sortedKeys(mm) {
		if i > 0 {
			d.line(level, "\t")
		}
		v := fmt.Sprint(mm[k])
		if sep == ": " && (len(v) > 140 || strings.Contains(v, "\n")) { // kubectl's long annotations: key, then the value's start
			fmt.Fprintf(d.w, "%s:\n", k)
			d.line(level, "\t  %s...\n", strings.ReplaceAll(v[:min(138, len(v))], "\n", " "))
			continue
		}
		fmt.Fprintf(d.w, "%s%s%s\n", k, sep, v)
	}
}

func list(v any) []any { l, _ := v.([]any); return l }

func selectorString(m any) string {
	mm, _ := m.(map[string]any)
	if len(mm) == 0 {
		return "<none>"
	}
	var out []string
	for _, k := range sortedKeys(mm) {
		out = append(out, fmt.Sprintf("%s=%v", k, mm[k]))
	}
	return strings.Join(out, ",")
}

func (d *describer) events() { d.line(0, "Events:\t<none>\n") }

func (d *describer) object(kind string, o map[string]any) {
	name, ns := str(o, "metadata", "name"), str(o, "metadata", "namespace")
	labels, ann := dig(o, "metadata", "labels"), dig(o, "metadata", "annotations")
	head := func(withNS bool) {
		d.line(0, "Name:\t%s\n", name)
		if withNS {
			d.line(0, "Namespace:\t%s\n", ns)
		}
		d.multiline(0, "Labels", labels, "=")
		d.multiline(0, "Annotations", ann, ": ")
	}
	switch kind {
	case "pods":
		d.pod(o)
	case "services":
		head(true)
		d.service(o)
	case "deployments":
		d.line(0, "Name:\t%s\n", name)
		d.line(0, "Namespace:\t%s\n", ns)
		d.line(0, "CreationTimestamp:\t%s\n", describeTime(dig(o, "metadata", "creationTimestamp")))
		d.multiline(0, "Labels", labels, "=")
		d.multiline(0, "Annotations", ann, ": ")
		d.line(0, "Selector:\t%s\n", selectorString(dig(o, "spec", "selector", "matchLabels")))
		n := func(k string) int { f, _ := dig(o, "status", k).(float64); return int(f) }
		want, _ := dig(o, "spec", "replicas").(float64)
		d.line(0, "Replicas:\t%d desired | %d updated | %d total | %d available | %d unavailable\n", int(want), n("updatedReplicas"), n("replicas"), n("availableReplicas"), n("unavailableReplicas"))
		d.line(0, "StrategyType:\t%s\n", str(o, "spec", "strategy", "type"))
		d.line(0, "MinReadySeconds:\t%d\n", 0)
		if ru, ok := dig(o, "spec", "strategy", "rollingUpdate").(map[string]any); ok {
			d.line(0, "RollingUpdateStrategy:\t%v max unavailable, %v max surge\n", ru["maxUnavailable"], ru["maxSurge"])
		}
		d.template(dig(o, "spec", "template"))
		d.line(0, "Conditions:\n  Type\tStatus\tReason\n")
		d.line(1, "----\t------\t------\n")
		for _, c := range list(dig(o, "status", "conditions")) {
			d.line(1, "%v \t%v\t%v\n", str(c.(map[string]any), "type"), str(c.(map[string]any), "status"), str(c.(map[string]any), "reason"))
		}
		d.line(0, "OldReplicaSets:\t<none>\n")
		rs := "<none>"
		if l, ok := d.get("/apis/apps/v1/namespaces/" + ns + "/replicasets"); ok {
			for _, it := range list(l["items"]) {
				r := it.(map[string]any)
				for _, ref := range list(dig(r, "metadata", "ownerReferences")) {
					if str(ref.(map[string]any), "name") == name {
						have, _ := dig(r, "status", "replicas").(float64)
						want, _ := dig(r, "spec", "replicas").(float64)
						rs = fmt.Sprintf("%s (%d/%d replicas created)", str(r, "metadata", "name"), int(have), int(want))
					}
				}
			}
		}
		d.line(0, "NewReplicaSet:\t%s\n", rs)
		d.events()
	case "replicasets", "daemonsets":
		d.line(0, "Name:\t%s\n", name)
		if kind == "replicasets" {
			d.line(0, "Namespace:\t%s\n", ns)
		}
		d.line(0, "Selector:\t%s\n", selectorString(dig(o, "spec", "selector", "matchLabels")))
		if kind == "daemonsets" {
			d.line(0, "Node-Selector:\t%s\n", selectorString(dig(o, "spec", "template", "spec", "nodeSelector")))
		}
		d.multiline(0, "Labels", labels, "=")
		d.multiline(0, "Annotations", ann, ": ")
		n := func(k string) int { f, _ := dig(o, "status", k).(float64); return int(f) }
		running := 0
		if kind == "replicasets" {
			if refs := list(dig(o, "metadata", "ownerReferences")); len(refs) > 0 {
				r := refs[0].(map[string]any)
				d.line(0, "Controlled By:\t%s/%s\n", str(r, "kind"), str(r, "name"))
			}
			want, _ := dig(o, "spec", "replicas").(float64)
			d.line(0, "Replicas:\t%d current / %d desired\n", n("replicas"), int(want))
			running = n("readyReplicas")
		} else {
			d.line(0, "Desired Number of Nodes Scheduled: %d\n", n("desiredNumberScheduled"))
			d.line(0, "Current Number of Nodes Scheduled: %d\n", n("currentNumberScheduled"))
			d.line(0, "Number of Nodes Scheduled with Up-to-date Pods: %d\n", n("updatedNumberScheduled"))
			d.line(0, "Number of Nodes Scheduled with Available Pods: %d\n", n("numberAvailable"))
			d.line(0, "Number of Nodes Misscheduled: %d\n", n("numberMisscheduled"))
			running = n("numberReady")
		}
		d.line(0, "Pods Status:\t%d Running / 0 Waiting / 0 Succeeded / 0 Failed\n", running)
		d.template(dig(o, "spec", "template"))
		d.events()
	case "nodes":
		d.node(o)
	case "secrets":
		head(true)
		d.line(0, "\nType:\t%s\n\nData\n====\n", str(o, "type"))
		data, _ := o["data"].(map[string]any)
		for _, k := range sortedKeys(data) {
			s, _ := data[k].(string)
			if b, err := base64.StdEncoding.DecodeString(s); err == nil && k == "token" && str(o, "type") == k8s.SATokenType {
				d.line(0, "%s:\t%s\n", k, b) // kubectl prints a service account's token
				continue
			}
			d.line(0, "%s:\t%d bytes\n", k, len(s)*3/4-strings.Count(s, "="))
		}
	case "serviceaccounts":
		head(true)
		d.line(0, "Image pull secrets:\t<none>\n")
		d.line(0, "Mountable secrets:\t<none>\n")
		toks := []string{} // the token Secrets made for this account, as kubectl finds them
		if l, ok := d.get("/api/v1/namespaces/" + ns + "/secrets"); ok {
			for _, it := range list(l["items"]) {
				s, _ := it.(map[string]any)
				if str(s, "type") == k8s.SATokenType && str(s, "metadata", "annotations", "kubernetes.io/service-account.name") == name &&
					str(s, "metadata", "annotations", "kubernetes.io/service-account.uid") == str(o, "metadata", "uid") {
					toks = append(toks, str(s, "metadata", "name"))
				}
			}
		}
		if len(toks) == 0 {
			toks = []string{"<none>"}
		}
		d.line(0, "Tokens:\t%s\n", strings.Join(toks, "\n\t"))
		d.events()
	case "configmaps":
		head(true)
		d.line(0, "\nData\n====\n")
		data, _ := o["data"].(map[string]any)
		for _, k := range sortedKeys(data) {
			d.line(0, "%s:\n----\n%v\n\n", k, data[k])
		}
		d.line(0, "\nBinaryData\n====\n\n")
		d.events()
	case "namespaces":
		d.line(0, "Name:\t%s\n", name)
		d.multiline(0, "Labels", labels, "=")
		d.multiline(0, "Annotations", ann, ": ")
		d.line(0, "Status:\t%s\n\nNo resource quota.\n\nNo LimitRange resource.\n", str(o, "status", "phase"))
	case "endpoints":
		head(true)
		d.line(0, "Subsets:\n")
		for _, ss := range list(o["subsets"]) {
			var ips []string
			for _, a := range list(dig(ss.(map[string]any), "addresses")) {
				ips = append(ips, str(a.(map[string]any), "ip"))
			}
			d.line(1, "Addresses:\t%s\n", strings.Join(ips, ","))
			d.line(1, "NotReadyAddresses:\t<none>\n")
			d.line(1, "Ports:\n")
			d.line(2, "Name\tPort\tProtocol\n")
			d.line(2, "----\t----\t--------\n")
			for _, p := range list(dig(ss.(map[string]any), "ports")) {
				pm := p.(map[string]any)
				d.line(2, "%s\t%v\t%s\n", cmpOr(str(pm, "name"), "<unset>"), pm["port"], str(pm, "protocol"))
			}
			d.line(0, "\n")
		}
		d.events()
	default:
		head(ns != "")
		d.events()
	}
}

func cmpOr(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func (d *describer) pod(o map[string]any) {
	name, ns := str(o, "metadata", "name"), str(o, "metadata", "namespace")
	d.line(0, "Name:\t%s\n", name)
	d.line(0, "Namespace:\t%s\n", ns)
	if p, ok := dig(o, "spec", "priority").(float64); ok {
		d.line(0, "Priority:\t%d\n", int(p))
	}
	if pc := str(o, "spec", "priorityClassName"); pc != "" {
		d.line(0, "Priority Class Name:\t%s\n", pc)
	}
	if sa := str(o, "spec", "serviceAccountName"); sa != "" {
		d.line(0, "Service Account:\t%s\n", sa)
	}
	if n := str(o, "spec", "nodeName"); n != "" {
		d.line(0, "Node:\t%s/%s\n", n, str(o, "status", "hostIP"))
	} else {
		d.line(0, "Node:\t<none>\n")
	}
	if st := dig(o, "status", "startTime"); st != nil {
		d.line(0, "Start Time:\t%s\n", describeTime(st))
	}
	d.multiline(0, "Labels", dig(o, "metadata", "labels"), "=")
	d.multiline(0, "Annotations", dig(o, "metadata", "annotations"), ": ")
	d.line(0, "Status:\t%s\n", str(o, "status", "phase"))
	d.line(0, "IP:\t%s\n", str(o, "status", "podIP"))
	if ips := list(dig(o, "status", "podIPs")); len(ips) > 0 {
		d.line(0, "IPs:\n")
		for _, ip := range ips {
			d.line(1, "IP:\t%s\n", str(ip.(map[string]any), "ip"))
		}
	} else {
		d.line(0, "IPs:\t<none>\n")
	}
	for _, ref := range list(dig(o, "metadata", "ownerReferences")) {
		r := ref.(map[string]any)
		if r["controller"] == true {
			d.line(0, "Controlled By:\t%s/%s\n", str(r, "kind"), str(r, "name"))
		}
	}
	statuses := map[string]map[string]any{}
	for _, cs := range list(dig(o, "status", "containerStatuses")) {
		statuses[str(cs.(map[string]any), "name")] = cs.(map[string]any)
	}
	d.line(0, "Containers:\n")
	for _, ct := range list(dig(o, "spec", "containers")) {
		d.container(ct.(map[string]any), statuses, "")
	}
	d.line(0, "Conditions:\n  Type\tStatus\n")
	for _, c := range list(dig(o, "status", "conditions")) {
		d.line(1, "%v \t%v \n", str(c.(map[string]any), "type"), str(c.(map[string]any), "status"))
	}
	d.volumes(dig(o, "spec", "volumes"), 0, "")
	d.line(0, "QoS Class:\t%s\n", str(o, "status", "qosClass"))
	d.multiline(0, "Node-Selectors", dig(o, "spec", "nodeSelector"), "=")
	d.tolerations(dig(o, "spec", "tolerations"), 0)
	d.events()
}

// container prints one container; statuses is nil in a pod template, where names get a leading space.
func (d *describer) container(ct map[string]any, statuses map[string]map[string]any, lead string) {
	st := statuses[str(ct, "name")]
	d.line(1, "%s%s:\n", lead, str(ct, "name"))
	if st != nil {
		d.line(2, "Container ID:\t%s\n", str(st, "containerID"))
	}
	d.line(2, "Image:\t%s\n", str(ct, "image"))
	if st != nil {
		d.line(2, "Image ID:\t%s\n", str(st, "imageID"))
	}
	var ports, host []string
	for _, p := range list(ct["ports"]) {
		pm := p.(map[string]any)
		hp, _ := pm["hostPort"].(float64)
		ports = append(ports, fmt.Sprintf("%v/%s", pm["containerPort"], cmpOr(str(pm, "protocol"), "TCP")))
		host = append(host, fmt.Sprintf("%d/%s", int(hp), cmpOr(str(pm, "protocol"), "TCP")))
	}
	if len(ports) > 1 {
		d.line(2, "Ports:\t%s\n", strings.Join(ports, ", "))
		d.line(2, "Host Ports:\t%s\n", strings.Join(host, ", "))
	} else {
		d.line(2, "Port:\t%s\n", cmpOr(strings.Join(ports, ""), "<none>"))
		d.line(2, "Host Port:\t%s\n", cmpOr(strings.Join(host, ""), "<none>"))
	}
	for _, k := range []string{"command", "args"} {
		if l := list(ct[k]); len(l) > 0 {
			d.line(2, "%s:\n", strings.ToUpper(k[:1])+k[1:])
			for _, a := range l {
				d.line(3, "%v\n", a)
			}
		}
	}
	if st != nil {
		if r, ok := dig(st, "state", "running").(map[string]any); ok {
			d.line(2, "State:\tRunning\n")
			d.line(3, "Started:\t%s\n", describeTime(r["startedAt"]))
		}
		if t, ok := dig(st, "lastState", "terminated").(map[string]any); ok {
			d.line(2, "Last State:\tTerminated\n")
			d.line(3, "Reason:\t%s\n", str(t, "reason"))
			d.line(3, "Exit Code:\t%v\n", t["exitCode"])
			d.line(3, "Started:\t%s\n", describeTime(t["startedAt"]))
			d.line(3, "Finished:\t%s\n", describeTime(t["finishedAt"]))
		}
		d.line(2, "Ready:\t%s\n", map[bool]string{true: "True", false: "False"}[st["ready"] == true])
		rc, _ := st["restartCount"].(float64)
		d.line(2, "Restart Count:\t%d\n", int(rc))
	}
	for _, k := range []string{"limits", "requests"} {
		if m, ok := dig(ct, "resources", k).(map[string]any); ok && len(m) > 0 {
			d.line(2, "%s:\n", strings.ToUpper(k[:1])+k[1:])
			for _, r := range sortedKeys(m) {
				d.line(3, "%s:\t%v\n", r, m[r])
			}
		}
	}
	for _, k := range []string{"livenessProbe", "readinessProbe", "startupProbe"} {
		if p, ok := ct[k].(map[string]any); ok {
			d.line(2, "%s:\t%s\n", map[string]string{"livenessProbe": "Liveness", "readinessProbe": "Readiness", "startupProbe": "Startup"}[k], probe(p))
		}
	}
	if env := list(ct["env"]); len(env) > 0 {
		d.line(2, "Environment:\n")
		for _, e := range env {
			em := e.(map[string]any)
			if v, ok := em["value"]; ok {
				d.line(3, "%s:\t%v\n", str(em, "name"), v)
			} else if r, ok := dig(em, "valueFrom", "secretKeyRef").(map[string]any); ok {
				d.line(3, "%s:\t<set to the key '%s' in secret '%s'>\tOptional: false\n", str(em, "name"), str(r, "key"), str(r, "name"))
			} else {
				d.line(3, "%s:\t\n", str(em, "name"))
			}
		}
	} else {
		d.line(2, "Environment:\t<none>\n")
	}
	if mounts := list(ct["volumeMounts"]); len(mounts) > 0 {
		d.line(2, "Mounts:\n")
		for _, m := range mounts {
			mm := m.(map[string]any)
			mode := "rw"
			if mm["readOnly"] == true {
				mode = "ro"
			}
			d.line(3, "%s from %s (%s)\n", str(mm, "mountPath"), str(mm, "name"), mode)
		}
	} else {
		d.line(2, "Mounts:\t<none>\n")
	}
}

func probe(p map[string]any) string {
	n := func(k string, def int) int {
		if f, ok := p[k].(float64); ok {
			return int(f)
		}
		return def
	}
	what := "unknown"
	switch {
	case p["httpGet"] != nil:
		h := p["httpGet"].(map[string]any)
		what = fmt.Sprintf("http-get %s://%s:%v%s", strings.ToLower(cmpOr(str(h, "scheme"), "HTTP")), str(h, "host"), h["port"], str(h, "path"))
	case p["tcpSocket"] != nil:
		what = fmt.Sprintf("tcp-socket %s:%v", str(p["tcpSocket"].(map[string]any), "host"), p["tcpSocket"].(map[string]any)["port"])
	case p["exec"] != nil:
		var cmd []string
		for _, c := range list(dig(p, "exec", "command")) {
			cmd = append(cmd, fmt.Sprint(c))
		}
		what = "exec [" + strings.Join(cmd, " ") + "]"
	}
	return fmt.Sprintf("%s delay=%ds timeout=%ds period=%ds #success=%d #failure=%d", what,
		n("initialDelaySeconds", 0), n("timeoutSeconds", 1), n("periodSeconds", 10), n("successThreshold", 1), n("failureThreshold", 3))
}

func (d *describer) volumes(v any, level int, lead string) {
	vols := list(v)
	if len(vols) == 0 {
		d.line(level, "Volumes:\t<none>\n")
		return
	}
	d.line(level, "Volumes:\n")
	for _, x := range vols {
		vm := x.(map[string]any)
		d.line(1, "%s%s:\n", lead, str(vm, "name"))
		l := 2
		switch {
		case vm["projected"] != nil:
			d.line(l, "Type:\tProjected (a volume that contains injected data from multiple sources)\n")
			for _, s := range list(dig(vm, "projected", "sources")) {
				sm := s.(map[string]any)
				switch {
				case sm["serviceAccountToken"] != nil:
					e, _ := dig(sm, "serviceAccountToken", "expirationSeconds").(float64)
					d.line(l, "TokenExpirationSeconds:\t%d\n", int(e))
				case sm["configMap"] != nil:
					d.line(l, "ConfigMapName:\t%s\n", str(sm, "configMap", "name"))
					d.line(l, "ConfigMapOptional:\t<nil>\n")
				case sm["downwardAPI"] != nil:
					d.line(l, "DownwardAPI:\ttrue\n")
				}
			}
		case vm["configMap"] != nil:
			d.line(l, "Type:\tConfigMap (a volume populated by a ConfigMap)\n")
			d.line(l, "Name:\t%s\n", str(vm, "configMap", "name"))
			d.line(l, "Optional:\t%v\n", dig(vm, "configMap", "optional") == true)
		case vm["secret"] != nil:
			d.line(l, "Type:\tSecret (a volume populated by a Secret)\n")
			d.line(l, "SecretName:\t%s\n", str(vm, "secret", "secretName"))
			d.line(l, "Optional:\t%v\n", dig(vm, "secret", "optional") == true)
		case vm["emptyDir"] != nil:
			d.line(l, "Type:\tEmptyDir (a temporary directory that shares a pod's lifetime)\n")
			d.line(l, "Medium:\t%s\n", str(vm, "emptyDir", "medium"))
			d.line(l, "SizeLimit:\t<unset>\n")
		case vm["hostPath"] != nil:
			d.line(l, "Type:\tHostPath (bare host directory volume)\n")
			d.line(l, "Path:\t%s\n", str(vm, "hostPath", "path"))
			d.line(l, "HostPathType:\t%s\n", str(vm, "hostPath", "type"))
		}
	}
}

func (d *describer) tolerations(v any, level int) {
	ts := list(v)
	d.line(level, "Tolerations:\t")
	if len(ts) == 0 {
		fmt.Fprint(d.w, "<none>\n")
		return
	}
	for i, t := range ts {
		tm := t.(map[string]any)
		if i > 0 {
			d.line(level, "\t")
		}
		s := str(tm, "key")
		if v := str(tm, "value"); v != "" {
			s += "=" + v
		}
		if e := str(tm, "effect"); e != "" {
			s += ":" + e
		}
		if str(tm, "operator") == "Exists" && str(tm, "value") == "" {
			s += " op=Exists"
		}
		if sec, ok := tm["tolerationSeconds"].(float64); ok {
			s += fmt.Sprintf(" for %ds", int(sec))
		}
		fmt.Fprintln(d.w, s)
	}
}

func (d *describer) template(t any) {
	tm, _ := t.(map[string]any)
	d.line(0, "Pod Template:\n")
	d.multiline(1, "Labels", dig(tm, "metadata", "labels"), "=")
	if a, ok := dig(tm, "metadata", "annotations").(map[string]any); ok && len(a) > 0 {
		d.multiline(1, "Annotations", a, ": ")
	}
	if sa := str(tm, "spec", "serviceAccountName"); sa != "" {
		d.line(1, "Service Account:\t%s\n", sa)
	}
	d.line(1, "Containers:\n")
	for _, ct := range list(dig(tm, "spec", "containers")) {
		d.container(ct.(map[string]any), nil, " ")
	}
	d.volumes(dig(tm, "spec", "volumes"), 1, " ")
	if tsc := list(dig(tm, "spec", "topologySpreadConstraints")); len(tsc) > 0 {
		d.line(1, "Topology Spread Constraints:\t")
		for i, t := range tsc {
			tm := t.(map[string]any)
			if i > 0 {
				d.line(1, "\t")
			}
			fmt.Fprintf(d.w, "%s:%s when max skew %v is exceeded for selector %s\n", str(tm, "topologyKey"), str(tm, "whenUnsatisfiable"), tm["maxSkew"],
				selectorString(dig(tm, "labelSelector", "matchLabels")))
		}
	}
	if pc := str(tm, "spec", "priorityClassName"); pc != "" {
		d.line(1, "Priority Class Name:\t%s\n", pc)
	}
	d.multiline(1, "Node-Selectors", dig(tm, "spec", "nodeSelector"), "=")
	d.tolerations(dig(tm, "spec", "tolerations"), 1)
}

func (d *describer) service(o map[string]any) {
	ns, name := str(o, "metadata", "namespace"), str(o, "metadata", "name")
	d.line(0, "Selector:\t%s\n", selectorString(dig(o, "spec", "selector")))
	typ := str(o, "spec", "type")
	d.line(0, "Type:\t%s\n", typ)
	if p := str(o, "spec", "ipFamilyPolicy"); p != "" {
		d.line(0, "IP Family Policy:\t%s\n", p)
	}
	join := func(v any, sep string) string {
		var out []string
		for _, x := range list(v) {
			if m, ok := x.(map[string]any); ok {
				x = m["ip"]
			}
			out = append(out, fmt.Sprint(x))
		}
		return strings.Join(out, sep)
	}
	if f := join(dig(o, "spec", "ipFamilies"), ","); f != "" {
		d.line(0, "IP Families:\t%s\n", f)
	}
	d.line(0, "IP:\t%s\n", str(o, "spec", "clusterIP"))
	d.line(0, "IPs:\t%s\n", cmpOr(join(dig(o, "spec", "clusterIPs"), ","), str(o, "spec", "clusterIP")))
	if ing := join(dig(o, "status", "loadBalancer", "ingress"), ", "); ing != "" {
		d.line(0, "LoadBalancer Ingress:\t%s\n", ing)
	}
	eps := map[string][]string{}
	if l, ok := d.get("/apis/discovery.k8s.io/v1/namespaces/" + ns + "/endpointslices?labelSelector=kubernetes.io%2Fservice-name%3D" + name); ok {
		for _, it := range list(l["items"]) {
			sl := it.(map[string]any)
			for _, p := range list(sl["ports"]) {
				pm := p.(map[string]any)
				for _, e := range list(sl["endpoints"]) {
					for _, a := range list(e.(map[string]any)["addresses"]) {
						eps[str(pm, "name")] = append(eps[str(pm, "name")], fmt.Sprintf("%v:%v", a, pm["port"]))
					}
				}
			}
		}
	}
	for _, p := range list(dig(o, "spec", "ports")) {
		pm := p.(map[string]any)
		pn := cmpOr(str(pm, "name"), "<unset>")
		proto := str(pm, "protocol")
		d.line(0, "Port:\t%s\t%v/%s\n", pn, pm["port"], proto)
		d.line(0, "TargetPort:\t%v/%s\n", pm["targetPort"], proto)
		if np, ok := pm["nodePort"]; ok {
			d.line(0, "NodePort:\t%s\t%v/%s\n", pn, np, proto)
		}
		d.line(0, "Endpoints:\t%s\n", cmpOr(strings.Join(eps[str(pm, "name")], ","), "<none>"))
	}
	d.line(0, "Session Affinity:\t%s\n", cmpOr(str(o, "spec", "sessionAffinity"), "None"))
	if typ == "LoadBalancer" || typ == "NodePort" {
		d.line(0, "External Traffic Policy:\t%s\n", cmpOr(str(o, "spec", "externalTrafficPolicy"), "Cluster"))
	}
	d.line(0, "Internal Traffic Policy:\t%s\n", cmpOr(str(o, "spec", "internalTrafficPolicy"), "Cluster"))
	d.events()
}

func (d *describer) node(o map[string]any) {
	name := str(o, "metadata", "name")
	d.line(0, "Name:\t%s\n", name)
	var roles []string
	labels, _ := dig(o, "metadata", "labels").(map[string]any)
	for _, k := range sortedKeys(labels) {
		if r, ok := strings.CutPrefix(k, "node-role.kubernetes.io/"); ok {
			roles = append(roles, r)
		}
	}
	d.line(0, "Roles:\t%s\n", cmpOr(strings.Join(roles, ","), "<none>"))
	d.multiline(0, "Labels", labels, "=")
	d.multiline(0, "Annotations", dig(o, "metadata", "annotations"), ": ")
	d.line(0, "CreationTimestamp:\t%s\n", describeTime(dig(o, "metadata", "creationTimestamp")))
	d.line(0, "Taints:\t<none>\n")
	d.line(0, "Unschedulable:\tfalse\n")
	if l, ok := d.get("/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/" + name); ok {
		d.line(0, "Lease:\n")
		d.line(1, "HolderIdentity:\t%s\n", str(l, "spec", "holderIdentity"))
		d.line(1, "AcquireTime:\t<unset>\n")
		rt, _ := time.Parse("2006-01-02T15:04:05.000000Z", str(l, "spec", "renewTime"))
		d.line(1, "RenewTime:\t%s\n", rt.Format(time.RFC1123Z))
	}
	d.line(0, "Conditions:\n")
	d.line(1, "Type\tStatus\tLastHeartbeatTime\tLastTransitionTime\tReason\tMessage\n")
	d.line(1, "----\t------\t-----------------\t------------------\t------\t-------\n")
	for _, c := range list(dig(o, "status", "conditions")) {
		cm := c.(map[string]any)
		d.line(1, "%v \t%v \t%s \t%s \t%v \t%v\n", str(cm, "type"), str(cm, "status"), describeTime(cm["lastHeartbeatTime"]), describeTime(cm["lastTransitionTime"]), str(cm, "reason"), str(cm, "message"))
	}
	d.line(0, "Addresses:\n")
	for _, a := range list(dig(o, "status", "addresses")) {
		d.line(1, "%s:\t%s\n", str(a.(map[string]any), "type"), str(a.(map[string]any), "address"))
	}
	for _, k := range []string{"capacity", "allocatable"} {
		if m, ok := dig(o, "status", k).(map[string]any); ok {
			d.line(0, "%s:\n", strings.ToUpper(k[:1])+k[1:])
			for _, r := range sortedKeys(m) {
				d.line(1, "%s:\t%v\n", r, m[r])
			}
		}
	}
	ni := func(k string) string { return str(o, "status", "nodeInfo", k) }
	d.line(0, "System Info:\n")
	for _, kv := range [][2]string{{"Machine ID", "machineID"}, {"System UUID", "systemUUID"}, {"Boot ID", "bootID"}, {"Kernel Version", "kernelVersion"},
		{"OS Image", "osImage"}, {"Operating System", "operatingSystem"}, {"Architecture", "architecture"}, {"Container Runtime Version", "containerRuntimeVersion"},
		{"Kubelet Version", "kubeletVersion"}, {"Kube-Proxy Version", "kubeProxyVersion"}} {
		d.line(1, "%s:\t%s\n", kv[0], ni(kv[1]))
	}
	if c := str(o, "spec", "podCIDR"); c != "" {
		d.line(0, "PodCIDR:\t%s\n", c)
		var cs []string
		for _, x := range list(dig(o, "spec", "podCIDRs")) {
			cs = append(cs, fmt.Sprint(x))
		}
		d.line(0, "PodCIDRs:\t%s\n", strings.Join(cs, ","))
	}
	if p := str(o, "spec", "providerID"); p != "" {
		d.line(0, "ProviderID:\t%s\n", p)
	}
	if l, ok := d.get("/api/v1/pods?fieldSelector=spec.nodeName%3D" + name + "%2Cstatus.phase%21%3DFailed%2Cstatus.phase%21%3DSucceeded"); ok {
		pods := list(l["items"])
		d.line(0, "Non-terminated Pods:\t(%d in total)\n", len(pods))
		d.line(1, "Namespace\tName\t\tCPU Requests\tCPU Limits\tMemory Requests\tMemory Limits\tAge\n")
		d.line(1, "---------\t----\t\t------------\t----------\t---------------\t-------------\t---\n")
		for _, p := range pods {
			pm := p.(map[string]any)
			age := "<unknown>"
			if t, err := time.Parse(time.RFC3339, str(pm, "metadata", "creationTimestamp")); err == nil {
				age = k8s.Age(t)
			}
			d.line(1, "%s\t%s\t\t0 (0%%)\t0 (0%%)\t0 (0%%)\t0 (0%%)\t%s\n", str(pm, "metadata", "namespace"), str(pm, "metadata", "name"), age)
		}
	}
	d.line(0, "Allocated resources:\n  (Total limits may be over 100 percent, i.e., overcommitted.)\n")
	d.line(1, "Resource\tRequests\tLimits\n")
	d.line(1, "--------\t--------\t------\n")
	for _, r := range []string{"cpu", "memory", "ephemeral-storage", "hugepages-1Gi", "hugepages-2Mi"} {
		d.line(1, "%s\t0 (0%%)\t0 (0%%)\n", r)
	}
	d.events()
}

// kubeDescribe runs kubectl describe KIND [NAME]: a name that is not found describes the objects
// whose names start with it, as kubectl does. get returns nil, false after any error, a 404 for
// path base+"/"+name unprinted; n is how many objects were described.
func kubeDescribe(get func(p string) (map[string]any, bool), res, base, name string) (out string, n int, ok bool) {
	var objs []map[string]any
	if name != "" {
		o, ok := get(base + "/" + name)
		if ok {
			objs = append(objs, o)
		} else if o["code"] != float64(404) { // only a missing name falls back to matching prefixes
			return "", 0, false
		}
	}
	prefixed := name != "" && objs == nil
	if objs == nil {
		l, ok := get(base)
		if !ok {
			return "", 0, false
		}
		for _, it := range list(l["items"]) {
			if strings.HasPrefix(str(it.(map[string]any), "metadata", "name"), name) {
				objs = append(objs, it.(map[string]any))
			}
		}
	}
	var b bytes.Buffer
	for i, o := range objs {
		if i > 0 && !prefixed {
			b.WriteString("\n\n")
		}
		d := &describer{w: tabwriter.NewWriter(&b, 0, 8, 2, ' ', 0), get: get}
		d.object(res, o)
		d.w.Flush()
		if prefixed { // kubectl prints name-prefix matches one per Fprintln
			b.WriteString("\n")
		}
	}
	return b.String(), len(objs), true
}
