package shell_test

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"labrea/internal/salt"
	"labrea/internal/world"
)

// The persona db host's history ends where its admin's logins do: the reboot it shows is the boot,
// cut the login before it, as many sessions follow it as logins since, and bash wrote the file last
// at the newest logout.
func TestHistoryFollowsLogins(t *testing.T) {
	defer salt.Set(nil)
	reboot := regexp.MustCompile(`^sudo (reboot|shutdown -r|systemctl reboot)\b`)
	for i := range 6 {
		seed := "hist-seed-" + string(rune('a'+i)) + "-0123456789"
		salt.Set([]byte(seed))
		w, err := world.Load("../../personas/brindlewood/world.yaml")
		if err != nil {
			t.Fatal(err)
		}
		h, checked := w.Host(w.DB.Host), 0
		for _, u := range h.Users {
			p := u.Home + "/.bash_history"
			if u.UID < 1000 || h.Files[p] == "" {
				continue
			}
			sess, boot := h.Sessions(u.Name, time.Now()), h.BootTime()
			if len(sess) == 0 {
				t.Fatalf("seed %q: %s never logged in", seed, u.Name)
			}
			since := 0
			for since < len(sess) && !sess[since][0].Before(boot) {
				since++
			}
			after, total, open, rebooted := 0, 0, false, false
			for _, l := range strings.Split(strings.TrimSpace(h.Files[p]), "\n") {
				switch {
				case reboot.MatchString(l):
					after, total, open, rebooted = 0, total+1, false, true
				case l == "exit" || l == "logout":
					after, total, open = after+1, total+1, false
				default:
					open = true
				}
			}
			if open {
				after, total = after+1, total+1 // the newest session, closed without a word
			}
			checked++
			if rebooted && after != since || !rebooted && since < total { // no reboot: every session it keeps is since the boot
				t.Errorf("seed %q: %d of %d history sessions after its reboot (%v), %d logins since boot", seed, after, total, rebooted, since)
			}
			if since < len(sess) && (sess[since][1].After(boot) || boot.Sub(sess[since][1]) > 2*time.Minute) {
				t.Errorf("seed %q: the login before boot %v ends at %v, not cut by it", seed, boot, sess[since][1])
			}
			if got := h.Mtime(p); !got.Equal(sess[0][1]) {
				t.Errorf("seed %q: .bash_history at %v, newest logout %v", seed, got, sess[0][1])
			}
		}
		if checked == 0 {
			t.Fatalf("seed %q: no admin with a history on %s", seed, h.Hostname)
		}
	}
}

// What the admin's programs left in their home dates from one of their logins, after useradd made
// /home; what the crumbs leave is from after /home too, and from no earlier than a date it gives.
func TestHandMadeTimes(t *testing.T) {
	defer salt.Set(nil)
	date, dated := regexp.MustCompile(`\b20\d\d-\d\d-\d\d\b| \d\d\.\d\d\.\d\d\b|\b\d\d/\d\d/20\d\d\b`), 0
	skel := map[string]bool{".": true, "..": true, ".bashrc": true, ".profile": true, ".bash_logout": true}
	for i := range 6 {
		seed := "hand-seed-" + string(rune('a'+i))
		salt.Set([]byte(seed))
		w, err := world.Load("../../personas/brindlewood/world.yaml")
		if err != nil {
			t.Fatal(err)
		}
		h := w.Host(w.DB.Host).Clone()
		files := map[string]string{}
		for a := range 4 { // the crumbs of a few intruders
			f, meta := w.MazeLinuxCrumbs(fmt.Sprint("adv", a), h)
			maps.Copy(files, f)
			maps.Copy(h.Files, f)
			maps.Copy(h.Meta, meta)
		}
		born := h.Mtime("/home")
		for _, u := range h.Users {
			if u.UID < 1000 || h.Files[u.Home+"/.bash_history"] == "" {
				continue
			}
			sess := h.Sessions(u.Name, time.Now())
			names, _ := h.ReadDir(u.Home)
			for _, n := range names {
				m := h.Mtime(u.Home + "/" + n)
				if skel[n] || !strings.HasPrefix(n, ".") {
					continue
				}
				if !slices.ContainsFunc(sess, func(s [2]time.Time) bool { return !m.Before(s[0]) && !m.After(s[1]) }) || m.Before(born) {
					t.Errorf("seed %q: ~%s/%s at %v, in none of their logins or before /home (%v)", seed, u.Name, n, m, born)
				}
			}
		}
		for p := range h.Authored { // the world's files and the crumbs, and the folders they made
			if _, ok := h.Mtimes[p]; !ok && h.Mtime(p).Before(born) {
				t.Errorf("seed %q: %s at %v, before /home (%v)", seed, p, h.Mtime(p), born)
			}
		}
		for p, d := range files {
			m := h.Mtime(p)
			for _, s := range date.FindAllString(d, -1) {
				at, err := time.Parse(time.DateOnly, s)
				if err != nil {
					at, err = time.Parse("02/01/2006", s)
				}
				if err != nil {
					at, err = time.Parse(" 02.01.06", s)
				}
				if dated++; err != nil || at.Before(time.Now()) && m.Before(at) {
					t.Errorf("seed %q: %s at %v, before the %s it gives", seed, p, m, s)
				}
			}
		}
	}
	if dated == 0 {
		t.Error("no crumb gave a date")
	}
}
