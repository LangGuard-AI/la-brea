package shell

import "testing"

// TestPf2HostKeyListingMakesNoKey: ls, stat, find and du of /etc/ssh, and fs.stat, show the RSA host
// key files' sizes without making the key (a prime search of up to a second in a sandbox worker).
func TestPf2HostKeyListingMakesNoKey(t *testing.T) {
	h := &Host{World: "pf2-list", Hostname: "pf2-nokey", Addr: "10.1.0.9"}
	if err := h.Fill(); err != nil {
		t.Fatal(err)
	}
	h.User, h.Cwd = "root", "/root"
	const p = "/etc/ssh/ssh_host_rsa_key"
	for _, cmd := range []string{"ls -la /etc/ssh", "ls -l " + p + " " + p + ".pub", "stat " + p + " " + p + ".pub", "stat -c %s " + p,
		"find /etc/ssh -size +1k", "find /etc/ssh -type f -size -3k -name 'ssh_host_rsa*'", "du -a /etc/ssh", "du -b " + p} {
		Run(h.Clone(), cmd, "")
	}
	if _, size, _, _, ok := h.Stat(p); !ok || size < 2500 {
		t.Errorf("fs.stat: size %d, ok %v", size, ok)
	}
	if HostKeyRSACached(h.World, h.Hostname) {
		t.Fatal("listing /etc/ssh made the RSA host key")
	}
}

// TestPf2HostKeyFileChanged: a removed or rewritten RSA host key file stays so in the session's next
// run, with the size of what it holds.
func TestPf2HostKeyFileChanged(t *testing.T) {
	h := rootHost(t)
	for _, p := range []string{"/etc/ssh/ssh_host_rsa_key.pub", "/etc/ssh/ssh_host_rsa_key"} {
		for cmd, want := range map[string]string{"rm " + p: "1\n", "echo x > " + p: "0\n2\nx\n"} {
			run := h.Clone()
			Run(run, cmd, "")
			later := h.Clone()
			later.Apply(run.Changes)
			if o := Run(later, "test -e "+p+"; echo $?; stat -c %s "+p+" 2>/dev/null; cat "+p+" 2>/dev/null", ""); o.Stdout != want {
				t.Errorf("after %q, the next run sees %q, want %q", cmd, o.Stdout, want)
			}
		}
	}
}
