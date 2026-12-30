package world

// The world's hosts and services vary with the deployment seed. A world file marks a host or a
// service optional with "optional: <per cent chance it is kept>"; an optional service's entry may
// also list the files that exist only for it (owns). Every persona host also gets 0 to maxExtras
// services from its kind's pool, and the cluster 0 to maxPodExtras pods. Without a seed the
// markers are taken out and nothing else changes. The rule that holds it together: everything the
// shells and the network show comes from one host record (procs, listen, services, files), and
// /etc/hosts, DNS and AD computers come from the world's host lists, so a change made here, before
// any of them is built, shows the same everywhere.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"maps"
	mrand "math/rand/v2"
	"path"
	"slices"
	"strconv"
	"strings"

	"labrea/internal/k8s"
	"labrea/internal/salt"
	"labrea/internal/shell"
	"labrea/internal/winshell"

	"gopkg.in/yaml.v3"
)

const (
	maxExtras    = 2    // extra services one host gets at most: a few, so it still reads as the persona's server
	maxPodExtras = 2    // extra pods the cluster gets at most
	maxMarks     = 1024 // optional markers one file may carry: a persona is trusted, the cap keeps a broken one cheap
	maxOwns      = 32   // files one optional service may own
	pidTries     = 64   // random tries for a free PID before the next free one up is taken
)

// procMark is one optional service: its chance and the files that are only its own.
type procMark struct {
	chance int
	owns   []string
}

// hostMarks are one host entry's markers; chance 0 is a core host.
type hostMarks struct {
	chance int
	procs  map[int]procMark // by the entry's place in procs
}

func (m *hostMarks) empty() bool { return m == nil || m.chance == 0 && len(m.procs) == 0 }

// hostVar is what the seed made of one host, for labrea -identity.
type hostVar struct {
	services []string // its own services, as the file gives them and the seed kept them
	gone     []string // optional ones left out
	extras   []string // added from its kind's pool
}

func mapValue(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

// takeKey removes key from mapping m and gives its value, nil if m has none.
func takeKey(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			v := m.Content[i+1]
			m.Content = append(m.Content[:i:i], m.Content[i+2:]...)
			return v
		}
	}
	return nil
}

func chance(v *yaml.Node) (int, error) {
	n, err := strconv.Atoi(v.Value)
	if err != nil || n < 1 || n > 99 {
		return 0, fmt.Errorf("optional: %q is not a per cent chance of 1-99", v.Value)
	}
	return n, nil
}

// takeHostMarks takes the markers out of one host mapping: the host's own (host: an entry of hosts
// or windows_hosts, not a maze role's, which is a kind) and its procs'.
func takeHostMarks(h *yaml.Node, host bool, budget *int) (*hostMarks, error) {
	m := &hostMarks{procs: map[int]procMark{}}
	if h.Kind != yaml.MappingNode {
		return m, nil
	}
	spend := func() error {
		if *budget--; *budget < 0 {
			return fmt.Errorf("more than %d optional markers", maxMarks)
		}
		return nil
	}
	if v := takeKey(h, "optional"); v != nil {
		if !host {
			return nil, fmt.Errorf("optional: a role's host is a kind of host; mark its procs")
		}
		c, err := chance(v)
		if err == nil {
			err = spend()
		}
		if err != nil {
			return nil, err
		}
		m.chance = c
	}
	ps := mapValue(h, "procs")
	if ps == nil || ps.Kind != yaml.SequenceNode {
		return m, nil
	}
	for i, p := range ps.Content {
		if p.Kind != yaml.MappingNode {
			continue
		}
		v, o := takeKey(p, "optional"), takeKey(p, "owns")
		if v == nil && o == nil {
			continue
		}
		if v == nil {
			return nil, fmt.Errorf("procs[%d]: owns needs optional", i)
		}
		c, err := chance(v)
		if err == nil {
			err = spend()
		}
		if err != nil {
			return nil, fmt.Errorf("procs[%d]: %w", i, err)
		}
		pm := procMark{chance: c}
		if o != nil && (o.Decode(&pm.owns) != nil || len(pm.owns) > maxOwns) {
			return nil, fmt.Errorf("procs[%d]: owns must be a list of at most %d paths", i, maxOwns)
		}
		m.procs[i] = pm
	}
	return m, nil
}

// takeMarks takes the markers out of a world file, so it decodes strictly as before, and gives
// them by lower-case host name; b comes back unchanged when it has none.
func takeMarks(b []byte) ([]byte, map[string]*hostMarks, error) {
	if !bytes.Contains(b, []byte("optional:")) && !bytes.Contains(b, []byte("owns:")) {
		return b, nil, nil
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, nil, err
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return b, nil, nil
	}
	out, budget := map[string]*hostMarks{}, maxMarks
	for _, key := range []string{"hosts", "windows_hosts"} {
		seq := mapValue(doc.Content[0], key)
		if seq == nil || seq.Kind != yaml.SequenceNode {
			continue
		}
		for _, h := range seq.Content {
			name := ""
			if v := mapValue(h, "hostname"); h.Kind == yaml.MappingNode && v != nil {
				name = v.Value
			}
			m, err := takeHostMarks(h, true, &budget)
			if err != nil {
				return nil, nil, fmt.Errorf("%s %s: %w", key, name, err)
			}
			if !m.empty() {
				out[strings.ToLower(name)] = m
			}
		}
	}
	if len(out) == 0 {
		return b, nil, nil
	}
	nb, err := yaml.Marshal(&doc)
	return nb, out, err
}

// kept rolls an optional thing's chance; the same seed and purpose always roll the same.
func kept(s salt.S, purpose string, chance int) bool {
	k := s.Key("optional\x00" + purpose)
	return int(binary.BigEndian.Uint32(k[:])%100) < chance
}

// named reports whether lower-case text names word as a whole word, case folded: a host name in an
// FQDN or a UNC path counts, inside a longer name it does not.
func named(text, word string) bool {
	w := strings.ToLower(word)
	if w == "" {
		return false
	}
	for i := 0; i < len(text); {
		j := strings.Index(text[i:], w)
		if j < 0 {
			return false
		}
		j += i
		if (j == 0 || !nameByte(text[j-1])) && (j+len(w) == len(text) || !nameByte(text[j+len(w)])) {
			return true
		}
		i = j + 1
	}
	return false
}

func nameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}

func lowerYAML(v any) string {
	b, err := yaml.Marshal(v)
	if err != nil {
		return ""
	}
	return strings.ToLower(string(b))
}

// keptText is every text of the world but the hosts in drop and the host skip: kept hosts as the
// file gives them (with plug-ins' crumbs), the domain, cluster, tenant, DNS, maze roles, tables
// and exports.
func (w *World) keptText(drop map[string]string, skip string) string {
	var b strings.Builder
	out := func(name string) bool {
		_, ok := drop[strings.ToLower(name)]
		return ok || strings.EqualFold(name, skip)
	}
	for _, h := range w.Hosts {
		if !out(h.Hostname) {
			b.WriteString(lowerYAML(h))
		}
	}
	for _, h := range w.WinHosts {
		if !out(h.Hostname) {
			b.WriteString(lowerYAML(h))
		}
	}
	for _, v := range []any{w.AD, w.Web, w.DB, w.Tables, w.Cluster, w.Tenant, w.Maze, w.DNSConf, w.Bulk, w.Hostname, w.WebAddr} {
		b.WriteString(lowerYAML(v))
	}
	return b.String()
}

// varyHosts is the seed's first pass, before the PIDs move: optional hosts and services are left
// out, and the cluster gets its extra pods. A host any kept text names stays, so no breadcrumb
// leads to a missing host; a service stays when its host's kept text names it, or any kept text
// names its host and port.
func (w *World) varyHosts() {
	s := w.salt()
	if !s.Active() {
		return
	}
	w.varied = map[string]*hostVar{}
	drop := map[string]string{} // lower-case name -> address
	roll := func(name, addr string) {
		n := strings.ToLower(name)
		if m := w.marks[n]; m != nil && m.chance > 0 && !w.plugged[n] && !kept(s, "host\x00"+n, m.chance) {
			drop[n] = addr
		}
	}
	for _, h := range w.Hosts {
		roll(h.Hostname, h.Addr)
	}
	for _, h := range w.WinHosts {
		roll(h.Hostname, h.Addr)
	}
	for again := len(drop) > 0; again; {
		again = false
		text := w.keptText(drop, "")
		for _, n := range slices.Sorted(maps.Keys(drop)) {
			if named(text, n) || drop[n] != "" && named(text, drop[n]) {
				delete(drop, n)
				again = true
			}
		}
	}
	w.dropped = slices.Sorted(maps.Keys(drop))
	w.Hosts = slices.DeleteFunc(w.Hosts, func(h *shell.Host) bool { _, ok := drop[strings.ToLower(h.Hostname)]; return ok })
	w.WinHosts = slices.DeleteFunc(w.WinHosts, func(h *winshell.Host) bool { _, ok := drop[strings.ToLower(h.Hostname)]; return ok })
	for _, h := range w.Hosts {
		if m := w.marks[strings.ToLower(h.Hostname)]; m != nil {
			w.hostVar(h.Hostname).gone = dropLinux(h, m.procs, s, "svc\x00"+strings.ToLower(h.Hostname), w.selfNames(h.Hostname, h.Addr), w.othersText(drop, h.Hostname))
		}
	}
	for _, h := range w.WinHosts {
		if m := w.marks[strings.ToLower(h.Hostname)]; m != nil {
			w.hostVar(h.Hostname).gone = dropWin(h, m.procs, s, "svc\x00"+strings.ToLower(h.Hostname), w.selfNames(h.Hostname, h.Addr), w.othersText(drop, h.Hostname))
		}
	}
	w.podExtras(s)
}

// selfNames are what another host's config calls a host by: its name, its FQDN and its address.
func (w *World) selfNames(host, addr string) []string {
	out := []string{host, addr}
	if w.AD != nil && w.AD.DNS != "" {
		out = append(out, host+"."+w.AD.DNS)
	}
	return out
}

// othersText is the kept text of the world but host's own, made when first asked for.
func (w *World) othersText(drop map[string]string, host string) func() string {
	text, done := "", false
	return func() string {
		if !done {
			text, done = w.keptText(drop, host), true
		}
		return text
	}
}

// refersTo reports whether lower-case text names one of ports at one of names: a scrape target
// "bwp-mon01:9100", a client's "10.20.3.40:9100".
func refersTo(text string, names, ports []string) bool {
	for _, n := range names {
		for _, p := range ports {
			if n != "" && named(text, n+":"+p) {
				return true
			}
		}
	}
	return false
}

// portOf is a socket's port: "9100" of "[::]:9100".
func portOf(local string) string { return local[strings.LastIndexByte(local, ':')+1:] }

func (w *World) hostVar(name string) *hostVar {
	n := strings.ToLower(name)
	if w.varied[n] == nil {
		w.varied[n] = &hostVar{}
	}
	return w.varied[n]
}

// linProg is a Linux process's program: its binary's base name, or the name a daemon gives itself
// ("postgres: 16/main: checkpointer").
func linProg(cmd string) string {
	f := strings.Fields(strings.TrimPrefix(cmd, "@"))
	if len(f) == 0 {
		return ""
	}
	return strings.TrimSuffix(path.Base(f[0]), ":")
}

// dropLinux leaves out the optional services the seed rolls out of h, each with its child
// processes, its sockets and the files it owns, unless a kept text names it: the rest of h by its
// program, or the rest of h or others (the world's other kept text; nil: none) by one of names
// and its port. It gives the programs left out.
func dropLinux(h *shell.Host, marks map[int]procMark, s salt.S, key string, names []string, others func() string) []string {
	pids, owned := map[int]bool{}, map[string]bool{}
	var gone []string
	for _, i := range slices.Sorted(maps.Keys(marks)) {
		if i >= len(h.Procs) || kept(s, key+"\x00"+strconv.Itoa(i), marks[i].chance) {
			continue
		}
		root, prog := h.Procs[i].PID, linProg(h.Procs[i].Cmd)
		tree := map[int]bool{root: true}
		for grew := true; grew; { // its children, theirs, and so on
			grew = false
			for _, p := range h.Procs {
				if tree[p.PPID] && !tree[p.PID] {
					tree[p.PID], grew = true, true
				}
			}
		}
		var b strings.Builder
		for p, d := range h.Files {
			if !slices.Contains(marks[i].owns, p) {
				b.WriteString(d + "\n")
			}
		}
		for k, v := range h.Env {
			b.WriteString(k + "=" + v + "\n")
		}
		for _, p := range h.Procs {
			if !tree[p.PID] {
				b.WriteString(p.Cmd + "\n")
			}
		}
		var ports []string
		for _, l := range h.Listen {
			if tree[l.PID] {
				ports = append(ports, portOf(l.Local))
			}
		}
		if own := strings.ToLower(b.String()); named(own, prog) || refersTo(own, names, ports) || others != nil && refersTo(others(), names, ports) {
			continue
		}
		maps.Copy(pids, tree)
		for _, f := range marks[i].owns {
			owned[f] = true
		}
		gone = append(gone, prog)
	}
	h.Procs = slices.DeleteFunc(h.Procs, func(p shell.Proc) bool { return pids[p.PID] })
	h.Listen = slices.DeleteFunc(h.Listen, func(l shell.Sock) bool { return pids[l.PID] })
	for f := range owned {
		delete(h.Files, f)
		delete(h.Meta, f)
		delete(h.Bins, f)
	}
	return gone
}

// dropWin is dropLinux for a Windows host: the image, its sockets and its services go, unless the
// rest of h names the image or one of its services by name or display name.
func dropWin(h *winshell.Host, marks map[int]procMark, s salt.S, key string, names []string, others func() string) []string {
	pids, owned := map[int]bool{}, map[string]bool{}
	var gone []string
	for _, i := range slices.Sorted(maps.Keys(marks)) {
		if i >= len(h.Procs) || kept(s, key+"\x00"+strconv.Itoa(i), marks[i].chance) {
			continue
		}
		p := h.Procs[i]
		var b strings.Builder
		for f, d := range h.Files {
			if !slices.Contains(marks[i].owns, f) {
				b.WriteString(d + "\n")
			}
		}
		for k, v := range h.Env {
			b.WriteString(k + "=" + v + "\n")
		}
		for j, o := range h.Procs {
			if j != i {
				b.WriteString(o.Name + "\n")
			}
		}
		words, ports := []string{p.Name}, []string(nil)
		for _, v := range h.Services {
			if v.PID == p.PID {
				words = append(words, v.Name, v.Display)
			}
		}
		for _, l := range h.Listen {
			if l.PID == p.PID {
				ports = append(ports, portOf(l.Local))
			}
		}
		own := strings.ToLower(b.String())
		if slices.ContainsFunc(words, func(x string) bool { return named(own, x) }) || refersTo(own, names, ports) || others != nil && refersTo(others(), names, ports) {
			continue
		}
		pids[p.PID] = true
		for _, f := range marks[i].owns {
			owned[strings.ToLower(f)] = true
		}
		gone = append(gone, p.Name)
	}
	h.Procs = slices.DeleteFunc(h.Procs, func(p winshell.Proc) bool { return pids[p.PID] })
	h.Listen = slices.DeleteFunc(h.Listen, func(l winshell.Sock) bool { return pids[l.PID] })
	h.Services = slices.DeleteFunc(h.Services, func(v winshell.Service) bool { return pids[v.PID] })
	for f := range h.Files {
		if owned[strings.ToLower(f)] {
			delete(h.Files, f)
		}
	}
	for f := range h.Bins {
		if owned[strings.ToLower(f)] {
			delete(h.Bins, f)
		}
	}
	return gone
}

// linProc is one process of a pool service: parent is the index of its parent in the service's
// list, -1 for init.
type linProc struct {
	user, cmd string
	parent    int
}

// linExtra is a service a Linux server's pool can add. Files may say ${pid} (its first process)
// and ${host}.
type linExtra struct {
	name   string
	procs  []linProc
	listen []string // "proto local"
	prog   string   // the socket's process as ss shows it (15 characters)
	files  map[string]string
	dirs   []string
	bins   map[string]int64
	user   *shell.User // the system account it runs as, made if the host has none
}

// linPool is what an Ubuntu 22.04 server may also run, from the distribution's own packages at
// their default settings; each needs its program in shell's unitNames. No Docker: a real docker.io
// install has a docker group, /run/docker.sock and a docker0 bridge, which the shell does not show.
var linPool = []linExtra{
	{name: "prometheus-node-exporter", procs: []linProc{{"prometheus", "/usr/bin/prometheus-node-exporter", -1}}, listen: []string{"tcp6 [::]:9100"}, prog: "prometheus-node", files: map[string]string{"/etc/default/prometheus-node-exporter": "# Set the command-line arguments to pass to the server.\n# Due to shell scaping, to pass backslashes for regexes, you need to double\n# them (\\\\d for \\d). If running under systemd, you need to double them again\n# (\\\\\\\\d to mean \\d), and escape newlines too.\nARGS=\"\"\n"}, dirs: []string{"/var/lib/prometheus", "/var/lib/prometheus/node-exporter"}, bins: map[string]int64{"/usr/bin/prometheus-node-exporter": 11670616}, user: &shell.User{Name: "prometheus", Gecos: "Prometheus daemon", Home: "/var/lib/prometheus", Shell: "/usr/sbin/nologin"}},
	{name: "redis-server", procs: []linProc{{"redis", "/usr/bin/redis-server 127.0.0.1:6379", -1}}, listen: []string{"tcp 127.0.0.1:6379", "tcp6 [::1]:6379"}, prog: "redis-server", files: map[string]string{"/etc/redis/redis.conf": "bind 127.0.0.1 -::1\nprotected-mode yes\nport 6379\ntcp-backlog 511\ntimeout 0\ntcp-keepalive 300\ndaemonize yes\nsupervised auto\npidfile /run/redis/redis-server.pid\nloglevel notice\nlogfile /var/log/redis/redis-server.log\ndatabases 16\nsave 3600 1 300 100 60 10000\ndbfilename dump.rdb\ndir /var/lib/redis\nappendonly no\n", "/run/redis/redis-server.pid": "${pid}\n"}, dirs: []string{"/etc/redis", "/var/lib/redis", "/var/log/redis", "/run/redis"}, bins: map[string]int64{"/usr/bin/redis-server": 1767280, "/usr/bin/redis-cli": 822536}, user: &shell.User{Name: "redis", Home: "/var/lib/redis", Shell: "/usr/sbin/nologin"}},
	{name: "zabbix-agent", procs: []linProc{{"zabbix", "/usr/sbin/zabbix_agentd -c /etc/zabbix/zabbix_agentd.conf", -1}, {"zabbix", "/usr/sbin/zabbix_agentd: collector [idle 1 sec]", 0}, {"zabbix", "/usr/sbin/zabbix_agentd: listener #1 [waiting for connection]", 0}, {"zabbix", "/usr/sbin/zabbix_agentd: active checks #1 [idle 1 sec]", 0}}, listen: []string{"tcp 0.0.0.0:10050", "tcp6 [::]:10050"}, prog: "zabbix_agentd", files: map[string]string{"/etc/zabbix/zabbix_agentd.conf": "PidFile=/run/zabbix/zabbix_agentd.pid\nLogFile=/var/log/zabbix-agent/zabbix_agentd.log\nLogFileSize=0\nServer=127.0.0.1\nServerActive=127.0.0.1\nHostname=${host}\nInclude=/etc/zabbix/zabbix_agentd.conf.d/*.conf\n", "/run/zabbix/zabbix_agentd.pid": "${pid}\n"}, dirs: []string{"/etc/zabbix", "/etc/zabbix/zabbix_agentd.conf.d", "/var/log/zabbix-agent", "/run/zabbix"}, bins: map[string]int64{"/usr/sbin/zabbix_agentd": 1019336}, user: &shell.User{Name: "zabbix", Home: "/nonexistent", Shell: "/usr/sbin/nologin"}},
	{name: "snmpd", procs: []linProc{{"Debian-snmp", "/usr/sbin/snmpd -LOw -u Debian-snmp -g Debian-snmp -I -smux mteTrigger mteTriggerConf -f -p /run/snmpd.pid", -1}}, listen: []string{"udp 0.0.0.0:161", "udp6 [::1]:161"}, prog: "snmpd", files: map[string]string{"/etc/snmp/snmpd.conf": "sysLocation    Server room\nsysContact     IT Operations\nsysServices    72\nmaster  agentx\nagentaddress  udp:161,udp6:[::1]:161\nview   systemonly  included   .1.3.6.1.2.1.1\nview   systemonly  included   .1.3.6.1.2.1.25.1\nrocommunity  public default -V systemonly\nrocommunity6 public default -V systemonly\nincludeDir /etc/snmp/snmpd.conf.d\n", "/run/snmpd.pid": "${pid}\n"}, dirs: []string{"/etc/snmp", "/etc/snmp/snmpd.conf.d", "/var/lib/snmp"}, bins: map[string]int64{"/usr/sbin/snmpd": 31104}, user: &shell.User{Name: "Debian-snmp", Home: "/var/lib/snmp", Shell: "/bin/false"}},
}

// winExtra is a service a Windows server's pool can add: its images (the first is the service's),
// sockets ("proto local", all the first image's), service name and display name.
type winExtra struct {
	name    string
	images  []string
	user    string
	memK    int
	listen  []string
	svc     [2]string
	files   map[string]string
	bins    map[string]int64
	dcOnly  bool
	members bool // member servers only
}

// winPool is what a Windows Server 2019 member server or DC may also run: monitoring agents and,
// on a DC, the roles a small company puts there.
var winPool = []winExtra{
	{name: "Zabbix Agent", images: []string{"zabbix_agentd.exe"}, user: `NT AUTHORITY\SYSTEM`, memK: 9240, listen: []string{"TCP 0.0.0.0:10050"}, svc: [2]string{"Zabbix Agent", "Zabbix Agent"}, files: map[string]string{`C:\Program Files\Zabbix Agent\zabbix_agentd.conf`: "LogFile=C:\\Program Files\\Zabbix Agent\\zabbix_agentd.log\r\nServer=127.0.0.1\r\nServerActive=127.0.0.1\r\nHostname=${host}\r\n"}, bins: map[string]int64{`C:\Program Files\Zabbix Agent\zabbix_agentd.exe`: 1712640}},
	{name: "windows_exporter", images: []string{"windows_exporter.exe"}, user: `NT AUTHORITY\SYSTEM`, memK: 30112, listen: []string{"TCP 0.0.0.0:9182"}, svc: [2]string{"windows_exporter", "windows_exporter"}, bins: map[string]int64{`C:\Program Files\windows_exporter\windows_exporter.exe`: 22312448}},
	{name: "SNMP Service", images: []string{"snmp.exe"}, user: `NT AUTHORITY\SYSTEM`, memK: 6120, listen: []string{"UDP 0.0.0.0:161"}, svc: [2]string{"SNMP", "SNMP Service"}, members: true, bins: map[string]int64{`C:\Windows\System32\snmp.exe`: 41472}},
	{name: "Splunk Universal Forwarder", images: []string{"splunkd.exe"}, user: `NT AUTHORITY\SYSTEM`, memK: 118404, listen: []string{"TCP 0.0.0.0:8089"}, svc: [2]string{"SplunkForwarder", "SplunkForwarder Service"}, members: true, files: map[string]string{`C:\Program Files\SplunkUniversalForwarder\etc\system\local\inputs.conf`: "[default]\r\nhost = ${host}\r\n\r\n[WinEventLog://Security]\r\ndisabled = 0\r\n"}, bins: map[string]int64{`C:\Program Files\SplunkUniversalForwarder\bin\splunkd.exe`: 61254144}},
	{name: "Microsoft Monitoring Agent", images: []string{"HealthService.exe", "MonitoringHost.exe"}, user: `NT AUTHORITY\SYSTEM`, memK: 64212, svc: [2]string{"HealthService", "Microsoft Monitoring Agent"}, bins: map[string]int64{`C:\Program Files\Microsoft Monitoring Agent\Agent\HealthService.exe`: 1953280, `C:\Program Files\Microsoft Monitoring Agent\Agent\MonitoringHost.exe`: 1013248}},
	{name: "DHCP Server", images: []string{"svchost.exe"}, user: `NT AUTHORITY\NETWORK SERVICE`, memK: 11804, listen: []string{"UDP 0.0.0.0:67"}, svc: [2]string{"DHCPServer", "DHCP Server"}, dcOnly: true},
	{name: "Network Policy Server", images: []string{"svchost.exe"}, user: `NT AUTHORITY\NETWORK SERVICE`, memK: 14536, listen: []string{"UDP 0.0.0.0:1812", "UDP 0.0.0.0:1813"}, svc: [2]string{"IAS", "Network Policy Server"}, dcOnly: true},
}

// port is a socket's port and protocol family: "tcp:9100", "udp:161".
func port(proto, local string) string {
	i := strings.LastIndexByte(local, ':')
	return strings.TrimRight(strings.ToLower(proto), "6") + ":" + local[i+1:]
}

func freePID(used func(int) bool, r *mrand.Rand, lo, n, step, shift int) int {
	p := 0
	for i := 0; i < pidTries; i++ {
		if p = (lo+r.IntN(n))*step + shift; !used(p) {
			return p
		}
	}
	for used(p) {
		p += step
	}
	return p
}

// goneOf is the programs the seed left out of host (dropLinux, dropWin): the pool does not add them
// back.
func (w *World) goneOf(host string) []string {
	if v := w.varied[strings.ToLower(host)]; v != nil {
		return v.gone
	}
	return nil
}

// linExtras adds 0 to maxExtras services from the Linux pool to h, from key's seed; shift is what
// the host's PIDs moved by. It gives what it added. A service the seed left out of h is not added.
func (w *World) linExtras(h *shell.Host, key string, shift int) []string {
	s := w.salt()
	if !s.Active() {
		return nil
	}
	r := rng(s, "extras\x00"+key)
	n, order := r.IntN(maxExtras+1), r.Perm(len(linPool))
	gone := w.goneOf(h.Hostname)
	var added []string
	for _, i := range order {
		if len(added) == n {
			break
		}
		e := linPool[i]
		left := slices.ContainsFunc(e.procs, func(q linProc) bool { return slices.Contains(gone, linProg(q.cmd)) }) // the seed left it out
		if left || slices.ContainsFunc(h.Procs, func(p shell.Proc) bool {
			return slices.ContainsFunc(e.procs, func(q linProc) bool { return linProg(q.cmd) == linProg(p.Cmd) })
		}) ||
			slices.ContainsFunc(e.listen, func(l string) bool {
				pr, lo, _ := strings.Cut(l, " ")
				return slices.ContainsFunc(h.Listen, func(o shell.Sock) bool { return port(o.Proto, o.Local) == port(pr, lo) })
			}) {
			continue
		}
		if e.user != nil && !slices.ContainsFunc(h.Users, func(u shell.User) bool { return u.Name == e.user.Name }) {
			id := 120 // above the image's own accounts and groups (shell's baseUsers, baseGroups)
			for slices.ContainsFunc(h.Users, func(u shell.User) bool { return u.UID == id || u.GID == id }) || slices.ContainsFunc(h.Groups, func(g shell.Group) bool { return g.GID == id }) {
				id++
			}
			u := *e.user
			u.UID, u.GID = id, id
			h.Users = append(h.Users, u)
		}
		used := func(p int) bool { return slices.ContainsFunc(h.Procs, func(q shell.Proc) bool { return q.PID == p }) }
		var pids []int
		for _, p := range e.procs {
			pid, ppid := 0, 1
			if p.parent >= 0 {
				ppid = pids[p.parent]
				pid = ppid + 1 + r.IntN(3)
				for used(pid) {
					pid++
				}
			} else {
				pid = freePID(used, r, 1100, 700, 1, shift)
			}
			pids = append(pids, pid)
			h.Procs = append(h.Procs, shell.Proc{PID: pid, PPID: ppid, User: p.user, Cmd: p.cmd})
		}
		for _, l := range e.listen {
			pr, lo, _ := strings.Cut(l, " ")
			h.Listen = append(h.Listen, shell.Sock{Proto: pr, Local: lo, PID: pids[0], Prog: e.prog})
		}
		if h.Files == nil {
			h.Files = map[string]string{}
		}
		for p, d := range e.files {
			h.Files[p] = strings.NewReplacer("${pid}", strconv.Itoa(pids[0]), "${host}", h.Hostname).Replace(d)
		}
		if h.Bins == nil {
			h.Bins = map[string]int64{}
		}
		maps.Copy(h.Bins, e.bins)
		for _, d := range e.dirs {
			if !slices.Contains(h.Dirs, d) {
				h.Dirs = append(h.Dirs, d)
			}
		}
		added = append(added, e.name+extraPorts(e.listen))
	}
	return added
}

func extraPorts(listen []string) string {
	if len(listen) == 0 {
		return ""
	}
	return " (" + strings.Join(listen, ", ") + ")"
}

// winExtras is linExtras for a Windows host: dc picks the DC pool.
func (w *World) winExtras(h *winshell.Host, key string, dc bool, shift int) []string {
	s := w.salt()
	if !s.Active() {
		return nil
	}
	r := rng(s, "extras\x00"+key)
	n, order := r.IntN(maxExtras+1), r.Perm(len(winPool))
	gone := w.goneOf(h.Hostname)
	var added []string
	for _, i := range order {
		if len(added) == n {
			break
		}
		e := winPool[i]
		if e.dcOnly && !dc || e.members && dc ||
			e.images[0] != "svchost.exe" && slices.ContainsFunc(gone, func(g string) bool { return strings.EqualFold(g, e.images[0]) }) || // the seed left it out
			slices.ContainsFunc(h.Services, func(v winshell.Service) bool { return strings.EqualFold(v.Name, e.svc[0]) }) ||
			e.images[0] != "svchost.exe" && slices.ContainsFunc(h.Procs, func(p winshell.Proc) bool { return strings.EqualFold(p.Name, e.images[0]) }) ||
			slices.ContainsFunc(e.listen, func(l string) bool {
				pr, lo, _ := strings.Cut(l, " ")
				return slices.ContainsFunc(h.Listen, func(o winshell.Sock) bool { return port(o.Proto, o.Local) == port(pr, lo) })
			}) {
			continue
		}
		used := func(p int) bool {
			return slices.ContainsFunc(h.Procs, func(q winshell.Proc) bool { return q.PID == p })
		}
		var pids []int
		for j, img := range e.images {
			pid := freePID(used, r, 800, 700, 4, shift) // above the base processes (winshell.baseProcs), moved as they are
			pids = append(pids, pid)
			h.Procs = append(h.Procs, winshell.Proc{PID: pid, Name: img, User: e.user, MemK: e.memK * (90 + r.IntN(21)) / 100 / (j + 1)})
		}
		for _, l := range e.listen {
			pr, lo, _ := strings.Cut(l, " ")
			h.Listen = append(h.Listen, winshell.Sock{Proto: pr, Local: lo, PID: pids[0]})
		}
		h.Services = append(h.Services, winshell.Service{Name: e.svc[0], Display: e.svc[1], PID: pids[0]})
		if h.Files == nil {
			h.Files = map[string]string{}
		}
		for p, d := range e.files {
			h.Files[p] = strings.ReplaceAll(d, "${host}", h.Hostname)
		}
		if h.Bins == nil {
			h.Bins = map[string]int64{}
		}
		maps.Copy(h.Bins, e.bins)
		added = append(added, e.name+extraPorts(e.listen))
	}
	return added
}

// podPool is what the cluster may also run, each one pod of a Deployment (no DaemonSets: one of
// those has a pod on every node): app is its Deployment, image its image, "@" the namespace's own
// registry path as its other pods have it (no such pod: the namespace gets none). Every image is the
// company's own distroless build: an extra pod has no container host, so kubectl exec answers that
// no program is found, which is true only of an image with no shell (not redis or pgbouncer).
var podPool = []struct{ ns, app, container, image string }{
	{"payments", "settlement-metrics", "exporter", "@/settlement-metrics:0.7.3"},
	{"payments", "payout-scheduler", "scheduler", "@/payout-scheduler:1.3.2"},
	{"payments", "ledger-archiver", "archiver", "@/ledger-archiver:1.0.4"},
	{"kyc", "kyc-webhook", "webhook", "@/kyc-webhook:0.4.1"},
}

// podAlphabet is what Kubernetes makes pod-template hashes and pod suffixes of.
const podAlphabet = "bcdfghjklmnpqrstvwxz2456789"

// podHash is a pod-template hash as Kubernetes makes it: SafeEncodeString of a 32-bit hash in
// decimal, each digit one of 456789bcdf. A value under 8 digits is drawn again: k8s reads a pod's
// Deployment from its name only with an 8 to 10 character hash.
func podHash(r *mrand.Rand) string {
	v := r.Uint32()
	for v < 10_000_000 {
		v = r.Uint32()
	}
	b := []byte(strconv.FormatUint(uint64(v), 10))
	for i, c := range b {
		b[i] = podAlphabet[int(c)%len(podAlphabet)]
	}
	return string(b)
}

// podExtras adds 0 to maxPodExtras pods from podPool to the cluster, in namespaces it has, on a
// node and in a pod subnet its pods there already use. They have no shell: their images have none.
func (w *World) podExtras(s salt.S) {
	c := w.Cluster
	if c == nil || len(c.Pods) == 0 {
		return
	}
	r := rng(s, "extras\x00cluster")
	n, order := r.IntN(maxPodExtras+1), r.Perm(len(podPool))
	rnd := func(k int) string {
		b := make([]byte, k)
		for i := range b {
			b[i] = podAlphabet[r.IntN(len(podAlphabet))]
		}
		return string(b)
	}
	var added []string
	for _, i := range order {
		if len(added) == n {
			break
		}
		e := podPool[i]
		var mates []k8s.Pod
		for _, p := range c.Pods {
			if p.Namespace == e.ns {
				mates = append(mates, p)
			}
		}
		if !slices.Contains(c.Namespaces, e.ns) || len(mates) == 0 || slices.ContainsFunc(c.Pods, func(p k8s.Pod) bool { return p.Labels["app"] == e.app || strings.HasPrefix(p.Name, e.app+"-") }) {
			continue
		}
		img := e.image
		if strings.HasPrefix(img, "@/") {
			reg := ""
			for _, m := range mates {
				for _, ct := range m.Containers {
					if j := strings.LastIndexByte(ct.Image, '/'); j > 0 && strings.Contains(ct.Image[:j], ".") && reg == "" {
						reg = ct.Image[:j]
					}
				}
			}
			if reg == "" {
				continue
			}
			img = reg + img[1:]
		}
		mate := mates[r.IntN(len(mates))]
		prefix := mate.IP[:strings.LastIndexByte(mate.IP, '.')+1]
		ip := ""
		for try := 0; try < pidTries && ip == ""; try++ {
			a := prefix + strconv.Itoa(2+r.IntN(250))
			if !slices.ContainsFunc(c.Pods, func(p k8s.Pod) bool { return p.IP == a }) {
				ip = a
			}
		}
		if ip == "" {
			continue
		}
		hash := podHash(r)
		p := k8s.Pod{Name: e.app + "-" + hash + "-" + rnd(5), Namespace: e.ns, Node: mate.Node, IP: ip, ServiceAccount: "default", Created: mate.Created,
			Labels: map[string]string{"app": e.app, "pod-template-hash": hash}, Containers: []k8s.Container{{Name: e.container, Image: img}}}
		c.Pods = append(c.Pods, p)
		added = append(added, "pod "+p.Namespace+"/"+p.Name+" ("+img+")")
	}
	w.pods = added
}

// varyExtras adds the pool services to the persona's Windows hosts (linux false) or its Linux
// servers (true), after their templates are kept for the maze: a generated copy draws its own.
func (w *World) varyExtras(linux bool, pods map[string]bool) {
	s := w.salt()
	if !s.Active() {
		return
	}
	if linux {
		for _, h := range w.Hosts {
			if pods[h.Hostname] || w.plugged[strings.ToLower(h.Hostname)] {
				continue
			}
			v := w.hostVar(h.Hostname)
			for _, p := range h.Procs {
				if n := linProg(p.Cmd); p.PPID == 1 && !slices.Contains(v.services, n) {
					v.services = append(v.services, n)
				}
			}
			v.extras = w.linExtras(h, "host\x00"+strings.ToLower(h.Hostname), s.Offset(h.Hostname, 400))
		}
		return
	}
	for _, h := range w.WinHosts {
		v := w.hostVar(h.Hostname)
		for _, p := range h.Procs {
			if !slices.Contains(v.services, p.Name) {
				v.services = append(v.services, p.Name)
			}
		}
		v.extras = w.winExtras(h, "host\x00"+strings.ToLower(h.Hostname), w.isDC(h.Hostname), 4*s.Offset(h.Hostname, 256))
	}
}

// report is what the seed chose, one line per host, for labrea -identity.
func (w *World) report() []string {
	if w.varied == nil {
		return nil
	}
	var out []string
	line := func(name string) {
		v := w.varied[strings.ToLower(name)]
		if v == nil {
			return
		}
		l := name + ": " + strings.Join(v.services, ", ")
		if len(v.services) == 0 {
			l = name + ": the image's services only"
		}
		if len(v.gone) > 0 {
			l += "; left out: " + strings.Join(v.gone, ", ")
		}
		if len(v.extras) > 0 {
			l += "; added: " + strings.Join(v.extras, ", ")
		}
		out = append(out, l)
	}
	for _, h := range w.WinHosts {
		line(h.Hostname)
	}
	for _, h := range w.Hosts {
		line(h.Hostname)
	}
	for _, n := range w.dropped {
		out = append(out, n+": left out (an optional host)")
	}
	if len(w.pods) > 0 {
		out = append(out, "cluster: added "+strings.Join(w.pods, ", "))
	}
	return out
}
