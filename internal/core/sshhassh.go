package core

import (
	"regexp"
	"strconv"
	"strings"
)

// sshClaimRE is the OpenSSH version a client's identification line claims.
var sshClaimRE = regexp.MustCompile(`^SSH-2\.0-OpenSSH_(?:for_Windows_)?(\d{1,4})\.(\d{1,4})`)

// versionMismatch reports a client that claims OpenSSH 8.5 or later but offers what no OpenSSH
// since 8.5 offers by default: no sntrup761 or mlkem768 key exchange, or a CBC or arcfour cipher.
// algs is the HASSH string (kex;ciphers;MACs;compression). ext-info-c is no test: OpenSSH and most
// libraries send it.
func versionMismatch(client, algs string) bool {
	m := sshClaimRE.FindStringSubmatch(client)
	if m == nil {
		return false
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	f := strings.Split(algs, ";")
	if major < 8 || major == 8 && minor < 5 || len(f) < 2 {
		return false
	}
	pq := false
	for _, k := range strings.Split(f[0], ",") {
		pq = pq || strings.HasPrefix(k, "sntrup761") || strings.HasPrefix(k, "mlkem768")
	}
	if !pq {
		return true
	}
	for _, c := range strings.Split(f[1], ",") {
		if strings.HasSuffix(c, "-cbc") || strings.Contains(c, "-cbc@") || strings.HasPrefix(c, "arcfour") {
			return true
		}
	}
	return false
}

// sshClientFields adds what the client's KEXINIT shows to an SSH event: hassh, and
// version_mismatch when it is true.
func sshClientFields(ev map[string]any, st sshPeekState) {
	if st.HASSH != "" {
		ev["hassh"] = st.HASSH
	}
	if versionMismatch(st.Client, st.Algs) {
		ev["version_mismatch"] = true
	}
}

// sshLibClient is the identification line of an SSH library, scanner or common client: every
// program built on it has its HASSH, so the HASSH names the library, not a tool.
var sshLibClient = regexp.MustCompile(`(?i)^SSH-2\.0-(Go\b|paramiko|libssh|JSCH|AsyncSSH|Twisted|Conch|ssh2js|russh|thrussh|SSHJ|SSH\.NET|Renci|phpseclib|net-ssh|Ruby|Erlang|dropbear|WinSCP|ZGrab|Nmap|Granados)`)

// sshGenericHASSH are the HASSH values of SSH libraries' default client algorithms. Every program
// built on the library has one, whatever identification line it sends, so it is never an IOC.
var sshGenericHASSH = map[string]bool{
	"98ddc5604ef6a1006a2b49a58759fbe6": true, // Go x/crypto: the IOC-25 SSH-2.0-Go sprayer
	"16443846184eafde36765c9bab2f4397": true, // Go x/crypto v0.40.0 client defaults
	"c80a4c0a662b6fb9aeafb8dd7dff7ee8": true, // Go x/crypto v0.62.0 (go.mod) client defaults; TestSSHGenericHASSH checks it
}

// hasshRare reports whether a client's HASSH is an IOC: a tool's own, not a library's default
// (sshGenericHASSH, or any HASSH under a library's line, sshLibClient) nor that of a mainstream
// OpenSSH or PuTTY build that offers what that build offers. A mainstream version string with
// another client's algorithms (version_mismatch) is a tool that lies about what it is, so its
// HASSH is one.
// shortcut: apart from sshGenericHASSH, decided from the identification line, not from how many
// networks share the HASSH; a library client with non-default algorithms and a custom or spoofed
// line is recorded.
func hasshRare(client, hash string, mismatch bool) bool {
	switch {
	case hash == "" || sshGenericHASSH[hash] || sshLibClient.MatchString(client):
		return false
	case sshMainstream.MatchString(client):
		return mismatch
	}
	return true
}
