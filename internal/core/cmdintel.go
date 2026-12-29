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
	"chpasswd": "T1098", "passwd": "T1098", "usermod": "T1098",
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

// authKeysFile is an account's authorized_keys, which sshd reads (AuthorizedKeysFile's default).
var authKeysFile = regexp.MustCompile(`/\.ssh/authorized_keys2?$`)

// persistTech are the persistence techniques a write of a Linux file shows, by its path
// (persistWrites): an SSH key, a systemd service, a shell's startup file, a cron table.
var persistTech = []struct {
	id string
	re *regexp.Regexp
}{
	{"T1098.004", authKeysFile},
	{"T1543.002", regexp.MustCompile(`^/(etc|lib|usr/lib)/systemd/(system|user)/.+\.service$|/\.config/systemd/user/.+\.service$`)},
	{"T1546.004", regexp.MustCompile(`/\.(bashrc|bash_profile|bash_login|bash_logout|profile|zshrc|zprofile|zshenv)$|^/etc/(profile|bash\.bashrc|zsh/zshrc|zshrc)$|^/etc/profile\.d/[^/]+$`)},
	{"T1053.003", regexp.MustCompile(`^/etc/cron(tab$|\.(d|hourly|daily|weekly|monthly)/[^/]+$)|^/var/spool/cron/.+`)},
}

// persistTechniques are the techniques of persistTech a write of file p shows.
func persistTechniques(p string) []string {
	var ids []string
	for _, r := range persistTech {
		if r.re.MatchString(p) {
			ids = append(ids, r.id)
		}
	}
	return ids
}

// jsNet is code that loads a network module (require, process.getBuiltinModule or a dynamic
// import, which work where require does not: in an ES module process) or calls fetch.
var jsNet = regexp.MustCompile(`(require|getBuiltinModule|import)\(\s*['"](node:)?(https?|net|tls)['"]\s*\)|\bfetch\(`)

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
func cmdTechniques(text string) []string { return textTechniques(text, true) }

// codeTechniques are the techniques JavaScript code shows: what it touches (cmdTextTech) and a
// download (a network module or fetch, and a URL). Its names are variables, not programs, so
// cmdTech does not apply (a parameter w is not the program w).
func codeTechniques(text string) []string { return textTechniques(text, false) }

// textTechniques are the techniques text shows; programs reads its segments as commands.
func textTechniques(text string, programs bool) []string {
	var ids []string
	add := func(id string) {
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	urls := strings.Contains(text, "://")
	var segs []string // the commands, each a program and its arguments
	if programs {
		segs = strings.FieldsFunc(strings.ReplaceAll(text, `\n`, "\n"), func(r rune) bool { return strings.ContainsRune(";&|\n(){}`", r) })
	}
	for _, seg := range segs {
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

// payloadIntel reads what an exploit's payload ran: each command (child_process) and Function body
// with the layers it carries encoded, and each file it read. The network addresses in them go to
// the IOC feed, what they do to the ATT&CK techniques the adversary used; a decoded layer is
// logged (payload_decoded). It returns those techniques.
func (s *Server) payloadIntel(a *Adversary, pl *Plugin, trigger, service string, calls []vite.Call) []string {
	var ids []string
	bodies := map[string]bool{} // the Function bodies read: the bot's stub runs each one twice
	for _, c := range calls {
		switch {
		case vite.IsCode(c.API) && c.Arg != "":
			if sum := callSum(c); !bodies[sum] {
				bodies[sum] = true
				ids = mergeIDs(ids, s.codeIntel(a, service, c, sum))
			}
			continue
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
		ids = mergeIDs(ids, s.textIntel(a, service, c.API, keptArg(c), true))
	}
	s.recordAttack(a, pl, trigger, service, ids)
	return ids
}

// keptArg is a call's argument as core reads it. When the engine cut the Arg (Sum is set), it ends
// at the last delimiter before the cut: a URL or address that the cut splits gives no false IOC,
// and a base64 string that it splits no false layer.
func keptArg(c vite.Call) string {
	if c.Sum == "" {
		return c.Arg
	}
	return c.Arg[:strings.LastIndexAny(c.Arg, " \t\r\n'\"`;,()[]{}<>")+1]
}

// textIntel reads one payload text and the layers it carries encoded: their network addresses go
// to the IOC feed and a decoded layer is logged (payload_decoded). For a command line (cmd) it
// returns the ATT&CK techniques they show.
func (s *Server) textIntel(a *Adversary, service, api, text string, cmd bool) []string {
	var tech func(string) []string
	if cmd {
		tech = cmdTechniques
	}
	ids, layers := s.layerIntel(a, service, text, "", tech)
	s.logDecoded(a, service, api, layers, nil)
	return ids
}

// callSum is the SHA-256 of a call's whole argument: Sum when the engine cut the Arg.
func callSum(c vite.Call) string {
	if c.Sum != "" {
		return c.Sum
	}
	h := sha256.Sum256([]byte(c.Arg))
	return hex.EncodeToString(h[:])
}

// codeIntel reads a Function body a payload built at run time (decoded, or joined from chunks it
// uploaded): JavaScript the dev server runs (T1059.007), and a decoded layer itself, logged with
// the layers it carries. sum is the whole body's SHA-256 (callSum), also when the engine cut the
// Arg; the IOCs in the body itself carry it as their note. A body that only stores a chunk of an
// upload (Store) is logged, but gives no IOCs: a URL cut at the chunk's end would be a false one.
// The code given to eval (API eval) is read in the same way.
func (s *Server) codeIntel(a *Adversary, service string, c vite.Call, sum string) []string {
	if c.Store {
		s.logDecoded(a, service, c.API, []string{c.Arg}, []string{sum})
		return []string{"T1059.007"}
	}
	text := keptArg(c)
	ids, layers := s.layerIntel(a, service, text, sum, codeTechniques)
	s.logDecoded(a, service, c.API, append([]string{text}, layers...), []string{sum})
	return mergeIDs([]string{"T1059.007"}, ids)
}

// layerIntel reads text and the layers it carries encoded: their addresses go to the IOC feed,
// with note (the text's SHA-256 when "") for those in text itself. It answers the layers and the
// techniques they show: tech reads text and each layer (nil for none). A layer of JavaScript code
// is code too; a command it runs is a child_process call, which core reads as a command line.
func (s *Server) layerIntel(a *Adversary, service, text, note string, tech func(string) []string) ([]string, []string) {
	var ids []string
	layers := shell.DecodeLayers(text, 3)
	if tech != nil {
		ids = tech(text)
	}
	s.noteIOCs(a, service, text, note)
	for _, l := range layers {
		if tech != nil {
			ids = mergeIDs(ids, tech(l))
		}
		s.textIOCs(a, service, l)
	}
	return ids, layers
}

// logDecoded logs decoded layers (payload_decoded), each cut to 1 KiB with the SHA-256 of all of
// it; sums gives the first ones' hashes, for a text cut before it got here.
func (s *Server) logDecoded(a *Adversary, service, api string, layers, sums []string) {
	if len(layers) == 0 {
		return
	}
	sums = slices.Clone(sums)
	texts := make([]string, len(layers))
	for i, l := range layers {
		if i >= len(sums) {
			sum := sha256.Sum256([]byte(l))
			sums = append(sums, hex.EncodeToString(sum[:]))
		}
		texts[i] = truncate(l, 1024)
	}
	s.Tel.Log("payload_decoded", map[string]any{"adversary": s.T.Root(a).ID, "service": service, "api": api, "sha256": sums, "layers": texts})
}

// textIOCs records the network addresses written in a payload's text as the adversary's: each
// URL's origin, its path (urlPath) and its host (an IPv4 address with the port it dials, or a DNS name), IPv4 addresses
// with a port, bare ones (all of them in a text with at most targetListMin, else only those it
// dials), DNS names and wallets. The note is the text's SHA-256.
func (s *Server) textIOCs(a *Adversary, service, text string) { s.noteIOCs(a, service, text, "") }

// noteIOCs is textIOCs with note in place of the text's SHA-256 when it is not "": the hash of a
// whole payload of which text is the start.
func (s *Server) noteIOCs(a *Adversary, service, text, note string) {
	e := shell.ScanText([]byte(text))
	if len(e.URLs)+len(e.IPs)+len(e.Hosts)+len(e.Wallets)+len(e.Bare)+len(e.Dial) == 0 {
		return
	}
	adv := s.T.Root(a).ID
	if note == "" {
		sum := sha256.Sum256([]byte(text))
		note = hex.EncodeToString(sum[:])
	}
	see := func(kind, v string) {
		if v != "" && !holdsIssued(s.T, a, v) {
			s.T.See(kind, v, service, adv, "", "", note)
		}
	}
	for _, raw := range e.URLs {
		see("url", urlOrigin(raw))
		see("url", urlPath(raw))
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
	// A text with more than targetListMin bare addresses, more than targetListMin of them public
	// (or none), holds a list of targets (a scan task, a victim list): its bare addresses are
	// recorded only where the text dials them, and the list as one "targets" event, which the feed
	// never reports. With a few public ones among local ones and netmasks (a config), the public
	// ones are recorded (shell.BareSplit).
	rec, list := shell.BareSplit(e.Bare, e.BareMore)
	addrs := slices.Concat(e.IPs, e.Dial, rec) // with a port, a URL's host, dialled, or kept
	for _, ip := range slices.Compact(slices.Sorted(slices.Values(addrs))) {
		see("addr", ip)
	}
	if list {
		s.T.SeeTargets(adv, service, note, e.Bare, e.BareMore)
	}
	seeWallets(s.T, a, e, service, adv, note)
}

// targetListMin is the most bare addresses a text may hold and still have them all recorded.
const targetListMin = shell.TargetListMin

// unescapeMax bounds the percent-decodings holdsIssued tries: a secret encoded more times than
// that is not found.
const unescapeMax = 4

// holdsIssued says whether v holds a secret issued or shown to a (Tracker.Holds), as written or
// percent-decoded (a URL's path keeps its escapes, and a secret can be written encoded).
func holdsIssued(t *Tracker, a *Adversary, v string) bool {
	for range unescapeMax {
		if t.Holds(a, v) {
			return true
		}
		u, err := url.PathUnescape(v)
		if err != nil || u == v {
			return false
		}
		v = u
	}
	return t.Holds(a, v)
}

// seeWallets records the cryptocurrency wallets in e as adv's. A wallet next to a mining pool or
// stratum key is a miner's payout address: it makes the adversary hostile ("payload").
func seeWallets(t *Tracker, a *Adversary, e *shell.Exe, service, adv, note string) {
	why := ""
	if e.Mining {
		why = "payload"
	}
	for _, w := range e.Wallets {
		if !t.Holds(a, w) {
			t.See("wallet", w, service, adv, "", why, note)
		}
	}
}
