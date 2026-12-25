package shell

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"
)

// Exe is what a dropped program's bytes say about it, read without running or loading anything:
// its format and machine, how it links, and the network indicators in its strings (the attacker's
// own C2 addresses, for the operator).
type Exe struct {
	Kind   string   `json:"kind"`             // elf | pe | script
	Arch   string   `json:"arch,omitempty"`   // x86-64, i386, aarch64, arm, ...
	Static bool     `json:"static,omitempty"` // ELF: no loader asked for
	Interp string   `json:"interp,omitempty"` // ELF: the loader it asks for; script: the #! line's program and argument
	Needed []string `json:"needed,omitempty"` // ELF: the shared libraries it needs
	DotNet bool     `json:"dotnet,omitempty"` // PE: a .NET assembly
	Go     bool     `json:"go,omitempty"`     // built by the Go toolchain: many threads, as ps shows it
	IPs    []string `json:"ips,omitempty"`
	Hosts  []string `json:"hosts,omitempty"`
	URLs   []string `json:"urls,omitempty"`
	// Wallets are cryptocurrency wallet addresses (wallet.go); Mining says one of them is next to a
	// mining pool or stratum key.
	Wallets []string `json:"wallets,omitempty"`
	Mining  bool     `json:"mining,omitempty"`
	// For ScanText and #! scripts only, and not logged (a text's IPs holds only addresses with a port;
	// a script's also the ones Dial and BareSplit give): Bare is the text's distinct bare IPv4
	// addresses (no port, not a URL's host), in the order written, at most bareMax (BareMore: more
	// were left out); Dial is the bare addresses that are a URL's host or that a dial word comes
	// before (dialBefore). A text with many bare addresses holds a list of targets, not the
	// addresses it connects to (BareSplit).
	Bare     []string `json:"-"`
	BareMore bool     `json:"-"`
	Dial     []string `json:"-"`
}

// Limits on what one inspection reads and keeps.
const (
	scanMax  = 8 << 20 // bytes read for the Go build marker
	headScan = 768 << 10
	tailScan = 256 << 10 // bytes scanned for strings: the head and the tail
	keepMax  = 16        // indicators kept of each kind
	bareMax  = 4096      // distinct bare addresses a text's Bare keeps: enough to tell a list, and to hash it
	dialMax  = 4096      // dialBefore checks an inspection makes, each reading at most 256 bytes (only in runs dialHint passes)
	phdrMax  = 64        // program headers read
	dynMax   = 512       // dynamic entries read
	neededOK = 32
)

// Inspect reads data as a program file: nil for anything that is not an ELF, a PE or a #! script.
// It is bounded and never panics on hostile input (it is fuzzed).
func Inspect(data []byte) *Exe {
	var e *Exe
	switch {
	case len(data) >= 4 && string(data[:4]) == "\x7fELF":
		e = inspectELF(data)
	case len(data) >= 2 && string(data[:2]) == "MZ":
		e = inspectPE(data)
	case len(data) >= 2 && string(data[:2]) == "#!":
		line, _, _ := strings.Cut(string(data[:min(len(data), 256)]), "\n")
		e = &Exe{Kind: "script", Interp: strings.TrimLeft(line[2:], " \t")} // a \r stays: bash names it as /bin/bash^M
		e.Interp = strings.TrimRight(e.Interp, " \t")
	default:
		return nil
	}
	e.indicators(data[:min(len(data), scanMax)])
	return e
}

var elfMachines = map[uint16]string{3: "i386", 62: "x86-64", 183: "aarch64", 40: "arm", 8: "mips", 20: "ppc", 21: "ppc64", 22: "s390", 243: "riscv"}

func inspectELF(d []byte) *Exe {
	e := &Exe{Kind: "elf", Arch: "unknown"}
	if len(d) < 52 || d[4] != 1 && d[4] != 2 {
		return e
	}
	var bo binary.ByteOrder = binary.LittleEndian
	if d[5] == 2 {
		bo = binary.BigEndian
	}
	if m, ok := elfMachines[bo.Uint16(d[18:])]; ok {
		e.Arch = m
	}
	is64 := d[4] == 2
	var phoff uint64
	var phentsize, phnum int
	if is64 {
		if len(d) < 64 {
			return e
		}
		phoff, phentsize, phnum = bo.Uint64(d[32:]), int(bo.Uint16(d[54:])), int(bo.Uint16(d[56:]))
	} else {
		phoff, phentsize, phnum = uint64(bo.Uint32(d[28:])), int(bo.Uint16(d[42:])), int(bo.Uint16(d[44:]))
	}
	type load struct{ vaddr, off, size uint64 }
	var loads []load
	var dynOff, dynSize uint64
	hasDyn := false
	for i := 0; i < min(phnum, phdrMax); i++ {
		o := phoff + uint64(i*phentsize)
		if phentsize < 32 || o >= uint64(len(d)) || o+uint64(phentsize) > uint64(len(d)) {
			break
		}
		p := d[o:]
		var typ uint32 = bo.Uint32(p)
		var off, vaddr, filesz uint64
		if is64 {
			if phentsize < 56 {
				break
			}
			off, vaddr, filesz = bo.Uint64(p[8:]), bo.Uint64(p[16:]), bo.Uint64(p[32:])
		} else {
			off, vaddr, filesz = uint64(bo.Uint32(p[4:])), uint64(bo.Uint32(p[8:])), uint64(bo.Uint32(p[16:]))
		}
		switch typ {
		case 1: // PT_LOAD
			loads = append(loads, load{vaddr, off, filesz})
		case 2: // PT_DYNAMIC
			dynOff, dynSize, hasDyn = off, filesz, true
		case 3: // PT_INTERP
			if off < uint64(len(d)) {
				s := d[off:min(uint64(len(d)), off+min(filesz, 256))]
				e.Interp = string(bytes.TrimRight(s, "\x00"))
			}
		}
	}
	e.Static = e.Interp == ""
	if !hasDyn || dynOff >= uint64(len(d)) {
		return e
	}
	// DT_NEEDED names are offsets into DT_STRTAB, an address mapped through the PT_LOAD segments.
	ent := uint64(8)
	if is64 {
		ent = 16
	}
	var strtab uint64
	var needed []uint64
	for i := uint64(0); i < min(dynSize/ent, dynMax); i++ {
		o := dynOff + i*ent
		if o+ent > uint64(len(d)) {
			break
		}
		var tag, val uint64
		if is64 {
			tag, val = bo.Uint64(d[o:]), bo.Uint64(d[o+8:])
		} else {
			tag, val = uint64(bo.Uint32(d[o:])), uint64(bo.Uint32(d[o+4:]))
		}
		switch tag {
		case 0:
			i = dynMax
		case 1:
			if len(needed) < neededOK {
				needed = append(needed, val)
			}
		case 5:
			strtab = val
		}
	}
	str := uint64(0)
	found := false
	for _, l := range loads {
		if strtab >= l.vaddr && strtab-l.vaddr < l.size {
			str, found = l.off+strtab-l.vaddr, true
			break
		}
	}
	if !found {
		return e
	}
	for _, n := range needed {
		o := str + n
		if o < str || o >= uint64(len(d)) {
			continue
		}
		s := d[o:min(uint64(len(d)), o+128)]
		if i := bytes.IndexByte(s, 0); i >= 0 {
			s = s[:i]
		}
		if len(s) > 0 {
			e.Needed = append(e.Needed, string(s))
		}
	}
	return e
}

var peMachines = map[uint16]string{0x14c: "i386", 0x8664: "x86-64", 0xaa64: "aarch64", 0x1c4: "arm"}

func inspectPE(d []byte) *Exe {
	e := &Exe{Kind: "pe", Arch: "unknown"}
	if len(d) < 0x40 {
		return e
	}
	o := uint64(binary.LittleEndian.Uint32(d[0x3c:]))
	if o+24 > uint64(len(d)) || string(d[o:o+4]) != "PE\x00\x00" {
		return e
	}
	if m, ok := peMachines[binary.LittleEndian.Uint16(d[o+4:])]; ok {
		e.Arch = m
	}
	opt := o + 24
	if opt+2 > uint64(len(d)) {
		return e
	}
	dirs := opt + 96 // PE32: data directories after 96 bytes of optional header
	if binary.LittleEndian.Uint16(d[opt:]) == 0x20b {
		dirs = opt + 112
	}
	if clr := dirs + 14*8; clr+8 <= uint64(len(d)) { // the CLR runtime header's directory
		e.DotNet = binary.LittleEndian.Uint32(d[clr:]) != 0
	}
	return e
}

// tlds are the top-level names (and dynamic-DNS suffixes) a C2 host name in a program's strings ends in.
// ScanText collects the network addresses written in text (a script, decoded code): its URLs,
// IPv4 addresses and DNS names, as Inspect does for a program's strings.
func ScanText(data []byte) *Exe {
	e := &Exe{Kind: "text"}
	e.indicators(data[:min(len(data), scanMax)])
	return e
}

// TargetListMin is the most bare addresses a text may hold and still have them all recorded.
const TargetListMin = 3

// notPublic are the IPv4 blocks IsGlobalUnicast and IsPrivate leave in that no one dials across
// the internet: "this network", shared (CGNAT) space, and 240/4, where netmasks fall.
var notPublic = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("240.0.0.0/4")}

// PublicIPv4 says whether ip is an IPv4 address a program could dial across the internet: not
// private, shared, link-local, reserved or a netmask. Documentation blocks count, as test data.
func PublicIPv4(ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && a.Is4() && a.IsGlobalUnicast() && !a.IsPrivate() && !slices.ContainsFunc(notPublic, func(p netip.Prefix) bool { return p.Contains(a) })
}

// BareSplit reads a text's bare addresses (Bare, BareMore). At most TargetListMin are all kept
// (rec). Past it, more than TargetListMin public ones, or none, are a list of targets (list): none
// is kept. Else (a config's few public addresses among local ones and netmasks) the public ones are
// kept and the others are not.
func BareSplit(bare []string, more bool) (rec []string, list bool) {
	if !more && len(bare) <= TargetListMin {
		return bare, false
	}
	pub := 0
	for _, b := range bare {
		if PublicIPv4(b) {
			pub++
		}
	}
	if more || pub > TargetListMin || pub == 0 {
		return nil, true
	}
	for _, b := range bare {
		if PublicIPv4(b) {
			rec = append(rec, b)
		}
	}
	return rec, false
}

var tlds = map[string]bool{}

func init() {
	for _, t := range strings.Fields("com net org io ru cn su info biz xyz top online site club live app dev cloud me cc tk pw co uk de fr nl in br ir kp onion") {
		tlds[t] = true
	}
}

// indicators collects the network addresses in the program's strings: printable runs of ASCII,
// and of UTF-16LE as Windows programs store theirs. The work is linear and bounded: the first
// 768 KiB and the last 256 KiB are read, tokens are checked by hand (no regexp over hostile runs),
// and the scan stops once every list is full.
func (e *Exe) indicators(d []byte) {
	e.Go = bytes.Contains(d, []byte("runtime.gopanic")) || bytes.Contains(d, []byte("\xff Go buildinf:"))
	if len(d) > headScan+tailScan {
		d = append(d[:headScan:headScan], d[len(d)-tailScan:]...)
	}
	seen := map[string]bool{}
	add := func(list *[]string, v string) {
		if len(*list) < keepMax && !seen[v] {
			seen[v] = true
			*list = append(*list, v)
		}
	}
	// a text or a #! script is read to its end, so that Bare counts all of its addresses
	lines := e.Kind == "text" || e.Kind == "script"
	full := func() bool {
		return !lines && len(e.URLs) >= keepMax && len(e.IPs) >= keepMax && len(e.Hosts) >= keepMax
	}
	bare, dials := map[string]bool{}, 0
	// ip, with no port, is at s[i] in a text; hint says s may hold a dial word (dialHint)
	bareIP := func(ip, s string, i int, hint bool) {
		w := wordStart(s, i)
		url := strings.Contains(s[w:i], "://") // a URL's host: the URL gives its port
		if !url && !bare[ip] {
			if len(bare) >= bareMax {
				e.BareMore = true
			} else {
				bare[ip] = true
				e.Bare = append(e.Bare, ip)
			}
		}
		if len(e.Dial) >= keepMax || slices.Contains(e.Dial, ip) {
			return
		}
		if url {
			e.Dial = append(e.Dial, ip)
		} else if hint && dials < dialMax {
			dials++
			if dialBefore(s, w, i) {
				e.Dial = append(e.Dial, ip)
			}
		}
	}
	nears := 0
	// wallets checks a token's parts (a miner's user is often wallet.worker): s[0] is d[at], and
	// each character of s is stride bytes of d (2 for a wide string).
	wallets := func(s string, start, end, at, stride int) {
		for p := start; p < end; {
			q := p
			for q < end && s[q] != '.' && s[q] != ':' && s[q] != '-' {
				q++
			}
			if tok := s[p:q]; len(e.Wallets) < keepMax && !seen[tok] {
				if w := wallet(tok); w != "" {
					near := false
					if nears < walletNearMax { // past it, a coin wallet is still kept; an Ethereum one is not
						nears++
						near = nearPool(d, at+p*stride, stride, q-p)
					}
					if w == "coin" || near {
						add(&e.Wallets, tok)
						e.Mining = e.Mining || near
					} else {
						// shortcut: a token turned down is not checked again, also where a later copy
						// of it is next to a pool setting
						seen[tok] = true
					}
				}
			}
			p = q + 1
		}
	}
	scan := func(s string, at, stride int) {
		hint, hinted := false, false
		for i := 0; ; {
			j := strings.Index(s[i:], "://")
			if j < 0 {
				break
			}
			j += i
			if u, ok := urlAt(s, j); ok {
				add(&e.URLs, u)
			}
			i = j + 3
		}
		for i := 0; i < len(s); { // tokens of hostChar, with where they lie in s
			if !hostChar(s[i]) {
				i++
				continue
			}
			start := i
			for i < len(s) && hostChar(s[i]) {
				i++
			}
			if i-start >= 26 {
				wallets(s, start, i, at, stride)
			}
			tok := strings.Trim(s[start:i], ".-:")
			if len(tok) < 4 || len(tok) > 259 || !strings.Contains(tok, ".") {
				continue
			}
			if ip, ok := ipToken(tok); ok {
				if lines && !strings.Contains(ip, ":") {
					if !hinted {
						hint, hinted = dialHint(s), true
					}
					bareIP(ip, s, start, hint)
				} else { // shortcut: a binary's bare addresses are all kept (up to keepMax): dial words are read in texts only
					add(&e.IPs, ip)
				}
			} else if hostToken(tok) && !dotNetName(tok) && !inPath(s, start, i) {
				add(&e.Hosts, strings.ToLower(tok))
			}
		}
	}
	var run []byte
	flush := func(end, stride int) { // the run ends at d[end], each character stride bytes
		if len(run) >= 6 {
			scan(string(run), end-len(run)*stride, stride)
		}
		run = run[:0]
	}
	i := 0
	for ; i < len(d) && !full(); i++ {
		if b := d[i]; b >= 0x20 && b < 0x7f && len(run) < 4096 {
			run = append(run, b)
			continue
		}
		flush(i, 1)
	}
	flush(i, 1)
	if e.Kind == "pe" { // wide strings
		i = 0
		for ; i+1 < len(d) && !full(); i += 2 {
			if b := d[i]; d[i+1] == 0 && b >= 0x20 && b < 0x7f && len(run) < 4096 {
				run = append(run, b)
				continue
			}
			flush(i, 2)
		}
		flush(i, 2)
	}
	if e.Kind == "script" { // its IPs: with a port, a URL's host or dialled, and the bare ones BareSplit keeps
		rec, _ := BareSplit(e.Bare, e.BareMore)
		for _, ip := range slices.Concat(e.Dial, rec) {
			add(&e.IPs, ip)
		}
	}
	slices.Sort(e.IPs)
	slices.Sort(e.Hosts)
	slices.Sort(e.URLs)
	slices.Sort(e.Wallets)
}

func hostChar(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '.' || b == '-' || b == ':'
}

func urlChar(b byte) bool {
	return b > 0x20 && b < 0x7f && !strings.ContainsRune("\"<>\\^`{|}", rune(b))
}

// urlAt is the URL whose "://" is at j: a known scheme right before it, at least three characters after.
func urlAt(s string, j int) (string, bool) {
	k := j
	for k > 0 && j-k < 5 && (s[k-1]|0x20) >= 'a' && (s[k-1]|0x20) <= 'z' {
		k--
	}
	if k > 0 && (hostChar(s[k-1]) && s[k-1] != '.' && s[k-1] != '-' && s[k-1] != ':' || s[k-1] == '_') {
		return "", false // inside a longer word
	}
	switch strings.ToLower(s[k:j]) {
	case "http", "https", "ws", "wss", "tcp", "udp":
	default:
		return "", false
	}
	end := j + 3
	for end < len(s) && end-j-3 < 200 && urlChar(s[end]) {
		end++
	}
	if end-j-3 < 3 {
		return "", false
	}
	return strings.TrimRight(s[k:end], ".,;'\")]"), true
}

// ipToken is a dotted IPv4 address with an optional port, not loopback, unspecified, multicast or broadcast.
func ipToken(tok string) (string, bool) {
	h, port, hasPort := strings.Cut(tok, ":")
	if hasPort && (port == "" || len(port) > 5 || strings.Trim(port, "0123456789") != "") {
		return "", false
	}
	if strings.Count(h, ".") != 3 || strings.Trim(h, "0123456789.") != "" {
		return "", false
	}
	a, err := netip.ParseAddr(h)
	if err != nil || !a.Is4() || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return "", false
	}
	return tok, true
}

// hostToken is a DNS name (with an optional port) under a known top-level name.
func hostToken(tok string) bool {
	h, port, hasPort := strings.Cut(tok, ":")
	if hasPort && (port == "" || len(port) > 5 || strings.Trim(port, "0123456789") != "") {
		return false
	}
	labels := strings.Split(strings.ToLower(h), ".")
	if len(labels) < 2 || len(h) > 253 {
		return false
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' || strings.Trim(l, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			return false
		}
	}
	return tlds[labels[len(labels)-1]]
}

// dotNetRoots are the namespaces .NET names its types under. System.Net, System.IO, Microsoft.NET
// and ASP.NET in a program or a script are names of code, not hosts under .net or .io.
var dotNetRoots = []string{"System.", "Microsoft.", "ASP.", "Windows."}

// dotNetName says whether tok, as written (case kept), starts with a .NET namespace root.
func dotNetName(tok string) bool {
	return slices.ContainsFunc(dotNetRoots, func(r string) bool { return strings.HasPrefix(tok, r) })
}

// inPath says whether the token at s[i:j] has a backslash next to it: a part of a Windows path
// (C:\Windows\Microsoft.NET\Framework), not a host. A UNC host (\\host\share), whose two or more
// backslashes start a word, is a host.
func inPath(s string, i, j int) bool {
	if i > 0 && s[i-1] == '\\' {
		k := i
		for k > 0 && s[k-1] == '\\' {
			k--
		}
		unc := i-k >= 2 && (k == 0 || !hostChar(s[k-1]) && s[k-1] != '_')
		return !unc
	}
	return j < len(s) && s[j] == '\\'
}

// wordStart is where the shell word holding s[i] starts: after a space, a quote, a bracket or a
// command separator, at most 256 bytes back.
func wordStart(s string, i int) int {
	k := i
	for k > 0 && i-k < 256 && !strings.ContainsRune(" \t\"'()<>;|&`,=", rune(s[k-1])) {
		k--
	}
	return k
}

// dialWords are programs and PowerShell cmdlets whose arguments name a host they connect to.
var dialWords = map[string]bool{"curl": true, "wget": true, "nc": true, "ncat": true, "netcat": true, "ssh": true, "telnet": true,
	"invoke-webrequest": true, "iwr": true, "invoke-restmethod": true, "irm": true}

// dialBefore says whether the address at s[i], in the word that starts at s[w], is one its command
// connects to: a dial word or WebClient comes before it in its command (since the last ; | & or `,
// at most 256 bytes back), or the word before it is -h, --host or -host (or -h= and the like).
func dialBefore(s string, w, i int) bool {
	seg := s[max(0, w-256):w]
	if j := strings.LastIndexAny(seg, ";|&`"); j >= 0 {
		seg = seg[j+1:]
	}
	words := strings.Fields(seg)
	host := func(x string) bool {
		x = strings.TrimRight(strings.ToLower(x), "=")
		return x == "-h" || x == "--host" || x == "-host"
	}
	if len(words) > 0 && host(words[len(words)-1]) {
		return true
	}
	for _, x := range words {
		x = strings.ToLower(strings.Trim(x, `"'()[]{}$=`))
		if strings.Contains(x, "webclient") {
			return true
		}
		x = strings.TrimSuffix(x[strings.LastIndexAny(x, `/\`)+1:], ".exe")
		if dialWords[x] {
			return true
		}
	}
	return false
}

// dialHints are the strings dialBefore needs before an address: the dial words, WebClient, and -h
// (also in --host and -host).
var dialHints = func() []string {
	h := []string{"webclient", "-h"}
	for w := range dialWords {
		h = append(h, w)
	}
	return h
}()

// dialHint says whether a run of text holds one of dialHints, case aside: only then can one of its
// bare addresses be dialled, so a list of addresses with no command in it uses no dialBefore checks.
func dialHint(s string) bool {
	l := strings.ToLower(s)
	return slices.ContainsFunc(dialHints, func(h string) bool { return strings.Contains(l, h) })
}

// Endpoints are the address:port pairs the program would dial straight away: literal IPv4
// addresses (with the URL scheme's port, or 443), as a name first needs DNS.
func (e *Exe) Endpoints() []string {
	var out []string
	add := func(hp string) {
		if !slices.Contains(out, hp) && len(out) < keepMax {
			out = append(out, hp)
		}
	}
	for _, u := range e.URLs {
		scheme, rest, _ := strings.Cut(u, "://")
		host := rest
		if i := strings.IndexAny(host, "/?#"); i >= 0 {
			host = host[:i]
		}
		h, port, ok := strings.Cut(host, ":")
		if _, err := netip.ParseAddr(h); err != nil {
			continue
		}
		if !ok || port == "" {
			port = map[string]string{"http": "80", "ws": "80"}[strings.ToLower(scheme)]
			if port == "" {
				port = "443"
			}
		}
		add(h + ":" + port)
	}
	for _, ip := range e.IPs {
		if !strings.Contains(ip, ":") {
			ip += ":443"
		}
		add(ip)
	}
	return out
}
