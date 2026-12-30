package core

import (
	"cmp"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"labrea/internal/shell"
)

// Limits on what plantKeys reads of an authorized_keys write.
const (
	authKeysScanMax = 64 << 10 // bytes of the file read
	authKeysMax     = 16       // keys read of one file
	keyCommentMax   = 256      // bytes of a key's comment kept
	keyTypeMax      = 64       // bytes of a key's type kept
)

// sshFPForm is the form of an SSH key's SHA-256 fingerprint (ssh.FingerprintSHA256).
var sshFPForm = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)

// sshKeyExt is the ssh.Permissions extension that carries a planted key's fingerprint from the
// public key callback to the logon.
const sshKeyExt = "labrea-planted-key"

// RSA modulus sizes sshd takes for a user key (OpenSSH's SSH_RSA_MINIMUM_MODULUS_SIZE and
// SSH_RSA_MAXIMUM_MODULUS_SIZE). A larger key would make each signature check cost much CPU.
const (
	rsaKeyMinBits = 1024
	rsaKeyMaxBits = 16384
)

// persistWrites records the persistence techniques a run's writes on a Linux host show (persistTech),
// then pins the SSH keys written to an account's authorized_keys (plantKeys) and drops the pins of
// the keys the run took out of one (unplantKeys). A removed file, a folder and a started program are
// not writes.
func (s *Server) persistWrites(a *Adversary, host string, files map[string]shell.Change) {
	var ids, keys []string
	touched := false // the run wrote an authorized_keys file or removed a path (maybe one above it)
	for _, p := range slices.Sorted(maps.Keys(files)) {
		c := files[p]
		if c.Gone {
			touched = touched || !strings.HasPrefix(p, "/proc/")
			continue
		}
		if c.Dir || c.Run != nil {
			continue
		}
		ids = mergeIDs(ids, persistTechniques(p))
		if authKeysFile.MatchString(p) {
			touched = true
			if c.Data != "" {
				keys = append(keys, p)
			}
		}
	}
	s.attackShown(a, "core", "persist.write", "shell", ids)
	for _, p := range keys {
		s.plantKeys(a, host, p, files[p].Data)
	}
	if touched {
		s.unplantKeys(a, host, files)
	}
}

// authKeys calls fn for each key of an authorized_keys text: at most authKeysMax keys in its first
// authKeysScanMax bytes. A line that is not a key is skipped.
func authKeys(data string, fn func(pub ssh.PublicKey, comment string)) {
	in := []byte(data[:min(len(data), authKeysScanMax)])
	for range authKeysMax {
		pub, comment, _, rest, err := ssh.ParseAuthorizedKey(in)
		if err != nil {
			return
		}
		in = rest
		fn(pub, comment)
	}
}

// sshdTakes reports whether sshd takes pub as a user key: an RSA key (also the key inside a
// certificate) must have a modulus of rsaKeyMinBits to rsaKeyMaxBits. Other key types pass.
func sshdTakes(pub ssh.PublicKey) bool {
	if c, ok := pub.(*ssh.Certificate); ok {
		pub = c.Key
	}
	ck, ok := pub.(ssh.CryptoPublicKey)
	if !ok {
		return true
	}
	if k, ok := ck.CryptoPublicKey().(*rsa.PublicKey); ok {
		n := k.N.BitLen()
		return n >= rsaKeyMinBits && n <= rsaKeyMaxBits
	}
	return true
}

// plantKeys pins the keys that a write of authorized_keys file p on host holds to a's root, for
// the account that sshd reads the file for: a world account whose home holds it, with a login
// shell (PlantKey). A key is logged (key_planted) and its fingerprint and comment go to the feed on
// a's root's first write of it to the account within pinTTL; pinned says whether a's root holds its
// pin. A key the world's own copy of the file holds is the world's and is left out, and so is a key
// sshd does not take (sshdTakes). At most authKeysMax keys in the first authKeysScanMax bytes are
// read; a line that is not a key is skipped.
// shortcut: key options (from=, command=, restrict) are not read, so a key logs on from any address
// to a shell; read them if a bot relies on them.
func (s *Server) plantKeys(a *Adversary, host, p, data string) {
	base := s.linuxBase(host)
	if base == nil {
		return
	}
	user, login := "", false // the first account whose home holds p, one with a login shell first
	for _, u := range base.Users {
		if u.Home == "" || u.Home == "/" || p != u.Home+"/.ssh/authorized_keys" && p != u.Home+"/.ssh/authorized_keys2" {
			continue
		}
		sh := !strings.HasSuffix(u.Shell, "/nologin") && !strings.HasSuffix(u.Shell, "/false") && !strings.HasSuffix(u.Shell, "/sync")
		if user == "" || sh && !login {
			user, login = u.Name, sh
		}
	}
	world := map[string]bool{}
	authKeys(s.issueIn(a, base.Files[p]), func(pub ssh.PublicKey, _ string) { world[string(pub.Marshal())] = true })
	adv := s.T.Root(a).ID
	authKeys(data, func(pub ssh.PublicKey, comment string) {
		if world[string(pub.Marshal())] || !sshdTakes(pub) {
			return
		}
		fp, typ, cm := ssh.FingerprintSHA256(pub), clean(pub.Type(), keyTypeMax), clean(comment, keyCommentMax)
		pinned, fresh := s.T.PlantKey(a, fp, typ, cm, user, host, login)
		if !fresh {
			return
		}
		ev := map[string]any{"adversary": adv, "host": strings.ToLower(host), "path": p, "key": fp, "key_type": typ, "pinned": pinned}
		if user != "" {
			ev["user"] = user
		}
		if cm != "" {
			ev["key_comment"] = cm
		}
		s.Tel.Log("key_planted", ev)
		s.T.See("ssh_key", fp, "ssh", adv, "", "payload", typ)
		if cm != "" && !holdsIssued(s.T, a, cm) {
			s.T.See("ssh_key_comment", cm, "ssh", adv, "", "payload", fp)
		}
	})
}

// unplantKeys drops the pins a's root holds for an account on host of the keys that the run's
// changes (files) took out of the account's authorized_keys files: a write that no longer holds the
// key, or a removal of the file or of a folder above it. The keys still in either file stay pinned:
// the file as the run left it, else as a's overlay holds it. When a file's text is not kept (a large
// upload, a copy of a program), the account keeps all its pins.
func (s *Server) unplantKeys(a *Adversary, host string, files map[string]shell.Change) {
	base := s.linuxBase(host)
	if base == nil {
		return
	}
	var held []map[string]shell.Change // a's overlay of host, read when an account needs it
	for _, u := range base.Users {
		if u.Home == "" || u.Home == "/" {
			continue
		}
		paths := [2]string{u.Home + "/.ssh/authorized_keys", u.Home + "/.ssh/authorized_keys2"}
		_, t1 := runState(files, paths[0])
		_, t2 := runState(files, paths[1])
		if !t1 && !t2 {
			continue
		}
		if held == nil { // the overlay's host key differs between callers
			hs := []string{base.Hostname, host, strings.ToLower(host)}
			slices.Sort(hs)
			for _, h := range slices.Compact(hs) {
				held = append(held, s.ov(a).Files(h))
			}
		}
		keep, known := map[string]bool{}, true
		add := func(c shell.Change) {
			switch {
			case c.Gone || c.Dir:
			case c.Data == "" && (c.Size > 0 || c.Tool != ""):
				known = false
			default:
				authKeys(c.Data, func(pub ssh.PublicKey, _ string) { keep[ssh.FingerprintSHA256(pub)] = true })
			}
		}
		for _, p := range paths {
			if c, ok := runState(files, p); ok {
				add(c)
				continue
			}
			for _, ov := range held { // the file as a left it before this run; none: the world's, which a planted nothing in
				if c, ok := ov[p]; ok {
					add(c)
				}
			}
		}
		if known {
			s.T.UnpinKeys(a, u.Name, host, keep)
		}
	}
}

// runState is what a run's changes made of file p: the change at p, or a removal when a folder above
// p is marked removed (a folder made again is marked a folder, and a write in it comes after the
// removal). ok is false when the run did not touch p.
func runState(files map[string]shell.Change, p string) (shell.Change, bool) {
	for d := path.Dir(p); d != "/" && d != "."; d = path.Dir(d) {
		if files[d].Gone {
			return shell.Change{Gone: true}, true
		}
	}
	c, ok := files[p]
	return c, ok
}

// keyFiles gives a, which logged on to host with a key that planter planted, the planter's changes
// to host's files at the paths a has not changed: the authorized_keys that holds the key, and the
// rest of the host as the planter left it. It is a copy made at the logon: a's later changes are its
// own, and a later change the planter makes to a file a got is not shown to a. The copy counts
// against a's overlay quota: the authorized_keys files go first, then the rest by path, and a file
// whose text does not fit keeps only its size and SHA-256, as a large upload does.
func (s *Server) keyFiles(a, planter *Adversary, host string) {
	if planter == nil {
		return
	}
	if base := s.linuxBase(host); base != nil {
		host = base.Hostname
	}
	theirs, mine := s.ov(planter).Files(host), s.ov(a).Files(host)
	for p := range mine {
		delete(theirs, p)
	}
	if len(theirs) == 0 {
		return
	}
	paths := slices.SortedFunc(maps.Keys(theirs), func(x, y string) int {
		kx, ky := authKeysFile.MatchString(x), authKeysFile.MatchString(y)
		if kx != ky {
			if kx {
				return -1
			}
			return 1
		}
		return cmp.Compare(x, y)
	})
	left := s.ov(a).QuotaLeft()
	for _, p := range paths {
		c := theirs[p]
		switch {
		case len(c.Data)+len(p) <= left:
			left -= len(c.Data) + len(p)
		case len(p) <= left:
			if c.Data != "" {
				if c.Size == 0 {
					c.Size = int64(len(c.Data))
				}
				if c.SHA256 == "" {
					sum := sha256.Sum256([]byte(c.Data))
					c.SHA256 = hex.EncodeToString(sum[:])
				}
				c.Data = ""
				theirs[p] = c
			}
			left -= len(p)
		default:
			delete(theirs, p)
		}
	}
	if len(theirs) > 0 {
		s.ov(a).PutFiles(host, theirs)
	}
}

// linuxBase is the world's Linux host named host (in any case), or the generated one; nil if none.
// A world host is shared: read it, never change it.
func (s *Server) linuxBase(host string) *shell.Host {
	for _, h := range s.P.world.Hosts {
		if strings.EqualFold(h.Hostname, host) {
			return h
		}
	}
	return s.P.world.MazeLinux(host)
}
