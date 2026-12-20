package world

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"labrea/internal/bulk"
	"labrea/internal/salt"
)

// The persona's exports land on the hosts their roles name, under every deployment seed, with a
// name and a time that agree, inside the size cap.
func TestBulkPlaced(t *testing.T) {
	defer salt.Set(nil)
	f1 := regexp.MustCompile(`^/var/backups/bwpay/portal_users_(2026)-(11)-(2[456])\.csv$`)
	f5 := regexp.MustCompile(`^E:\\Finance\\Recon\\card_tokens_(2026)-(1[12])-(\d\d)\.csv$`)
	for i := range 3 {
		salt.Set([]byte(fmt.Sprintf("bulk-placed-%02d-0123456789", i)))
		w, err := Load("../../personas/brindlewood/world.yaml")
		if err != nil {
			t.Fatal(err)
		}
		db, n := w.Host(w.DB.Host), 0
		for p, s := range db.Bulk {
			m := f1.FindStringSubmatch(p)
			if m == nil || db.Files[p] != "" || s.Size == 0 || s.Size > bulk.MaxSize || db.Meta[p] != "0640 postgres postgres" {
				t.Fatalf("%s on %s: %+v", p, db.Hostname, s.Size)
			}
			if day := time.Unix(db.Mtimes[p], 0).UTC().Format("20060102"); day != m[1]+m[2]+m[3] || !strings.Contains(bulk.Head(s, 200), m[1]+"-"+m[2]+"-"+m[3]) {
				t.Errorf("%s written %s", p, day)
			}
			n++
		}
		for _, h := range w.WinHosts {
			for p, s := range h.Bulk {
				m := f5.FindStringSubmatch(p)
				if m == nil || h.Shares["Finance$"] == "" || s.Size == 0 || s.Size > bulk.MaxSize || !strings.HasPrefix(h.Times[p], m[1]+"-"+m[2]+"-"+m[3]) {
					t.Fatalf("%s on %s: written %s", p, h.Hostname, h.Times[p])
				}
				n++
			}
		}
		if n != 2 {
			t.Fatalf("%d bulk files placed", n)
		}
	}
}
