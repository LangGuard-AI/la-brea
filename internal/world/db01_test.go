package world

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"labrea/internal/salt"
)

// Across deployments the persona db host's handover and admin history read as people's: the
// contractor's last day is a real date a week or more either side of the world's today (Thu 17 Dec
// 2026), the history greps for open items only when the handover is a checklist, keeps its one
// reboot, uses the deploy kit only once it exists, has some mess in it and does not repeat its
// look-arounds word for word.
func TestDB01Notes(t *testing.T) {
	defer salt.Set(nil)
	day := regexp.MustCompile(`\b(Mon|Tue|Wed|Thu|Fri) (\d{1,2}) (Dec|Jan)\b`)
	ends := regexp.MustCompile(`^(exit|logout|sudo reboot)$`)
	today := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	forms := map[bool]bool{}
	for i := range 24 {
		seed := fmt.Sprintf("db01-notes-%02d-0123456789", i)
		salt.Set([]byte(seed))
		w, err := Load("../../personas/brindlewood/world.yaml")
		if err != nil {
			t.Fatal(err)
		}
		h := w.Host(w.DB.Host)
		ho, hist := h.Files["/opt/bwpay-deploy/HANDOVER.md"], strings.Split(strings.TrimSpace(h.Files["/home/bwpadmin/.bash_history"]), "\n")
		if m := day.FindStringSubmatch(ho); m == nil {
			t.Errorf("seed %q: no last day in the handover", seed)
		} else {
			d, _ := strconv.Atoi(m[2])
			at := time.Date(2026, 12, d, 0, 0, 0, 0, time.UTC)
			if m[3] == "Jan" {
				at = time.Date(2027, 1, d, 0, 0, 0, 0, time.UTC)
			}
			if gap := at.Sub(today).Hours() / 24; at.Weekday().String()[:3] != m[1] || gap > -5 && gap < 5 || gap < -15 || gap > 22 {
				t.Errorf("seed %q: last day %q", seed, m[0])
			}
		}
		check := strings.Contains(ho, "[ ]")
		forms[check] = true
		if grep := strings.Contains(strings.Join(hist, "\n"), `grep -n '\[ \]'`); grep != check {
			t.Errorf("seed %q: the history greps for [ ] (%v), the handover has them (%v)", seed, grep, check)
		}
		seen, cur, reboots, mess, kit := map[string]int{}, []string{}, 0, 0, false
		for j, l := range hist {
			if strings.Contains(l, "mkdir") && strings.Contains(l, "/opt/bwpay-deploy") {
				kit = true
			}
			if !kit && (strings.Contains(l, "bwpay-deploy") || strings.Contains(l, "kubectl")) {
				t.Errorf("seed %q: %q before the kit exists", seed, l)
			}
			if l == "clear" || strings.HasPrefix(l, "man ") || strings.HasPrefix(l, "history | grep") || j > 0 && (l == "sudo "+hist[j-1] || l == hist[j-1]) {
				mess++
			}
			if l == "sudo reboot" {
				reboots++
			}
			if !ends.MatchString(l) {
				cur = append(cur, l)
				continue
			}
			if len(cur) > 1 {
				seen[strings.Join(cur, "\n")]++
			}
			cur = cur[:0]
		}
		for s, n := range seen {
			if n > 2 {
				t.Errorf("seed %q: %d times the same session:\n%s", seed, n, s)
			}
		}
		if reboots != 1 || mess == 0 {
			t.Errorf("seed %q: %d reboots, %d messy lines", seed, reboots, mess)
		}
	}
	if len(forms) < 2 {
		t.Error("every handover has the same form")
	}
}
