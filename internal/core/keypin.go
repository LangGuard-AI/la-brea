package core

import (
	"maps"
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

// persistWrites records the persistence techniques a run's writes on a Linux host show (persistTech),
// then pins the SSH keys written to an account's authorized_keys (plantKeys). A removed file, a
// folder and a started program are not writes.
func (s *Server) persistWrites(a *Adversary, host string, files map[string]shell.Change) {
	var ids, keys []string
	for _, p := range slices.Sorted(maps.Keys(files)) {
		c := files[p]
		if c.Gone || c.Dir || c.Run != nil {
			continue
		}
		ids = mergeIDs(ids, persistTechniques(p))
		if c.Data != "" && authKeysFile.MatchString(p) {
			keys = append(keys, p)
		}
	}
	s.attackShown(a, "core", "persist.write", "shell", ids)
	for _, p := range keys {
		s.plantKeys(a, host, p, files[p].Data)
	}
}

// plantKeys pins the keys that a write of authorized_keys file p on host holds to a's root, for
// the account that sshd reads the file for: a world account whose home holds it, with a login
// shell (PlantKey). A key is logged (key_planted) and its fingerprint and comment go to the feed on
// a's root's first write of it to the account within pinTTL; pinned says whether a's root holds its
// pin. A key the world's own copy of the file holds is the world's and is left out. At most
// authKeysMax keys in the first authKeysScanMax bytes are read; a line that is not a key is skipped.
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
	in := []byte(s.issueIn(a, base.Files[p]))
	for range authKeysMax {
		pub, _, _, rest, err := ssh.ParseAuthorizedKey(in)
		if err != nil {
			break
		}
		world[string(pub.Marshal())] = true
		in = rest
	}
	in = []byte(data[:min(len(data), authKeysScanMax)])
	adv := s.T.Root(a).ID
	for range authKeysMax {
		pub, comment, _, rest, err := ssh.ParseAuthorizedKey(in)
		if err != nil {
			return
		}
		in = rest
		if world[string(pub.Marshal())] {
			continue
		}
		fp, typ, cm := ssh.FingerprintSHA256(pub), clean(pub.Type(), keyTypeMax), clean(comment, keyCommentMax)
		pinned, fresh := s.T.PlantKey(a, fp, typ, cm, user, host, login)
		if !fresh {
			continue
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
	}
}

// keyFiles gives a, which logged on to host with a key that planter planted, the planter's changes
// to host's files at the paths a has not changed: the authorized_keys that holds the key, and the
// rest of the host as the planter left it. It is a copy made at the logon: a's later changes are its
// own, and a later change the planter makes to a file a got is not shown to a.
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
