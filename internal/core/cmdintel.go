package core

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"labrea/internal/shell"
	"labrea/internal/vite"
)

// cmdTech is the ATT&CK technique running a program shows.
var cmdTech = map[string]string{
	"id": "T1033", "whoami": "T1033", "who": "T1033", "w": "T1033", "users": "T1033", "last": "T1033", "groups": "T1033",
	"uname": "T1082", "hostname": "T1082", "hostnamectl": "T1082", "lsb_release": "T1082", "lscpu": "T1082", "nproc": "T1082",
	"free": "T1082", "df": "T1082", "uptime": "T1082", "getconf": "T1082", "dmidecode": "T1082", "systemd-detect-virt": "T1082",
	"find": "T1083", "ls": "T1083", "locate": "T1083", "tree": "T1083",
	"ps": "T1057", "pgrep": "T1057", "top": "T1057",
	"crontab": "T1053.003",
	"ip":      "T1016", "ifconfig": "T1016", "route": "T1016", "arp": "T1016",
	"netstat": "T1049", "ss": "T1049",
	"getent":     "T1087.001",
	"systeminfo": "T1082", "ipconfig": "T1016", "tasklist": "T1057", // Windows
}

// cmdTextTech are techniques a command's text shows whatever program it runs: the files it reads
// or writes, and the code's own calls.
var cmdTextTech = []struct {
	id string
	re *regexp.Regexp
}{
	{"T1053.003", regexp.MustCompile(`@reboot|/etc/cron|/var/spool/cron|(\*/\d+|\*) \* \* \* \*`)},
	{"T1057", regexp.MustCompile(`/proc/(\[0-9\]\*|\*)/`)},
	{"T1552", regexp.MustCompile(`/proc/(\[0-9\]\*|\*|self|\d+)/environ`)},
	{"T1552.001", regexp.MustCompile(`(^|[^\w.])\.env\b|\.aws/credentials|\.git-credentials|\.netrc\b|\.npmrc\b|\.pypirc\b|\.docker/config\.json|\.kube/config|credentials\.json|\bauth\.json|\bid_(rsa|ecdsa|ed25519)\b|wp-config\.php|/run/secrets|\.tokens\.json|gh/hosts\.yml|\.claude\.json|(?i)\b(grep|findstr|select-string)\b[^\n|;]*(key|token|secret|passw|cred|sk-|AKIA)|\bweb\.config\b|\bapplicationhost\.config\b|\bunattend(ed)?\.xml\b|\bsysprep\.(inf|xml)\b`)},
	{"T1082", regexp.MustCompile(`/etc/os-release|/proc/version|/proc/cpuinfo|/etc/issue\b`)},
	{"T1087.001", regexp.MustCompile(`/etc/passwd\b`)},
}

// jsNet is code that loads a network module or calls fetch.
var jsNet = regexp.MustCompile(`require\(\s*['"](node:)?(https?|net|tls)['"]\s*\)|\bfetch\(`)

// winNet is a Windows download: certutil's URL cache, a BITS transfer, or a PowerShell, .NET or
// COM web call.
var winNet = regexp.MustCompile(`(?i)\bcertutil(\.exe)?\s[^\n&|;]*[-/](urlcache|verifyctl)\b|\bbitsadmin(\.exe)?\s[^\n&|;]*/(transfer|addfile)\b|\b(powershell|pwsh)(\.exe)?\s[^\n]*\b(wget|curl)\b|\b(invoke-webrequest|iwr|invoke-restmethod|irm|start-bitstransfer|downloadfile|downloadstring|downloaddata|downloadfileasync|downloadfiletaskasync)\b|\b(msxml2\.(server)?xmlhttp|winhttp\.winhttprequest)\b`)

// winFind is the argument after Windows find, a text filter (find "LISTENING", find /i "x"), where
// Linux find takes a path.
var winFind = regexp.MustCompile(`(?i)^("[^$/.~]|/(v|c|n|i|off(line)?)$)`)

// cmdWrappers run the program named after them (and their own options).
var cmdWrappers = map[string]bool{"sudo": true, "nohup": true, "setsid": true, "nice": true, "timeout": true, "exec": true,
	"command": true, "stdbuf": true, "time": true, "xargs": true, "busybox": true, "then": true, "else": true, "elif": true,
	"do": true, "if": true, "while": true, "until": true, "!": true}

// cmdTechniques are the ATT&CK techniques a shell command line or a script shows, by the programs
// it runs (cmdTech) and what it touches (cmdTextTech). A download needs a network call and a URL.
func cmdTechniques(text string) []string {
	var ids []string
	add := func(id string) {
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	urls := strings.Contains(text, "://")
	for _, seg := range strings.FieldsFunc(strings.ReplaceAll(text, `\n`, "\n"), func(r rune) bool { return strings.ContainsRune(";&|\n(){}`", r) }) {
		f := strings.Fields(seg)
		for len(f) > 0 && (cmdWrappers[f[0]] || strings.HasPrefix(f[0], "-") || strings.Trim(f[0], "0123456789.") == "" ||
			strings.Contains(f[0], "=") && !strings.ContainsAny(f[0][:strings.Index(f[0], "=")], `"'$/`)) {
			f = f[1:]
		}
		if len(f) == 0 || f[0] == "for" || f[0] == "case" || f[0] == "select" {
			continue
		}
		// C:\Windows\System32\curl.exe is curl, as Windows names programs
		name := strings.TrimSuffix(strings.ToLower(path.Base(strings.ReplaceAll(strings.Trim(f[0], `"'\`), `\`, "/"))), ".exe")
		if id, ok := cmdTech[name]; ok && !(name == "find" && len(f) > 1 && winFind.MatchString(f[1])) {
			add(id)
		}
		if (name == "curl" || name == "wget" || name == "tftp") && urls {
			add("T1105")
		}
	}
	for _, r := range cmdTextTech {
		if r.re.MatchString(text) {
			add(r.id)
		}
	}
	if urls && (jsNet.MatchString(text) || winNet.MatchString(text)) {
		add("T1105")
	}
	slices.Sort(ids)
	return ids
}

// mergeIDs is a with b's IDs it lacks, in a new slice.
func mergeIDs(a, b []string) []string {
	out := slices.Clone(a)
	for _, id := range b {
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

// payloadIntel reads what an exploit's payload ran: each command (child_process) with the layers
// it carries encoded, and each file it read. The network addresses in them go to the IOC feed,
// what they do to the ATT&CK techniques the adversary used; a decoded layer is logged
// (payload_decoded). It returns those techniques.
func (s *Server) payloadIntel(a *Adversary, pl *Plugin, trigger, service string, calls []vite.Call) []string {
	var ids []string
	for _, c := range calls {
		switch {
		case c.API == "fs.readFileSync" || c.API == "fs.readdirSync":
			id := "T1083"
			if c.API == "fs.readFileSync" {
				id = ""
				if t := cmdTechniques(c.Arg); slices.Contains(t, "T1552.001") {
					id = "T1552.001"
				}
			}
			if id != "" {
				ids = mergeIDs(ids, []string{id})
			}
			continue
		case !strings.HasPrefix(c.API, "child_process.") || c.Arg == "":
			continue
		}
		ids = mergeIDs(ids, s.textIntel(a, service, c.API, c.Arg, true))
	}
	s.recordAttack(a, pl, trigger, service, ids)
	return ids
}

// textIntel reads one payload text and the layers it carries encoded: their network addresses go
// to the IOC feed and a decoded layer is logged (payload_decoded). For a command line (cmd) it
// returns the ATT&CK techniques they show.
func (s *Server) textIntel(a *Adversary, service, api, text string, cmd bool) []string {
	var ids []string
	layers := shell.DecodeLayers(text, 3)
	for _, t := range append([]string{text}, layers...) {
		if cmd {
			ids = mergeIDs(ids, cmdTechniques(t))
		}
		s.textIOCs(a, service, t)
	}
	if len(layers) > 0 {
		var sums, texts []string
		for _, l := range layers {
			sum := sha256.Sum256([]byte(l))
			sums, texts = append(sums, hex.EncodeToString(sum[:])), append(texts, truncate(l, 1024))
		}
		s.Tel.Log("payload_decoded", map[string]any{"adversary": s.T.Root(a).ID, "service": service, "api": api, "sha256": sums, "layers": texts})
	}
	return ids
}

// textIOCs records the network addresses written in a payload's text as the adversary's: each
// URL's origin and its host (an IPv4 address with the port it dials, or a DNS name), and the bare
// IPv4 addresses and DNS names. The note is the text's SHA-256.
func (s *Server) textIOCs(a *Adversary, service, text string) {
	e := shell.ScanText([]byte(text))
	if len(e.URLs)+len(e.IPs)+len(e.Hosts) == 0 {
		return
	}
	adv := s.T.Root(a).ID
	sum := sha256.Sum256([]byte(text))
	note := hex.EncodeToString(sum[:])
	see := func(kind, v string) {
		if v != "" && !s.T.Holds(a, v) {
			s.T.See(kind, v, service, adv, "", "", note)
		}
	}
	for _, raw := range e.URLs {
		see("url", urlOrigin(raw))
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			continue
		}
		h := strings.ToLower(u.Hostname())
		ip, err := netip.ParseAddr(h)
		switch {
		case err != nil:
			see("domain", h)
		case ip.Is4():
			port := u.Port()
			if port == "" {
				port = map[string]string{"http": "80", "ws": "80", "https": "443", "wss": "443", "ftp": "21"}[strings.ToLower(u.Scheme)]
			}
			if port != "" {
				see("addr", h+":"+port)
			}
		}
	}
	for _, h := range e.Hosts {
		h, _, _ = strings.Cut(h, ":")
		see("domain", h)
	}
	for _, ip := range e.IPs {
		see("addr", ip)
	}
}
