package world

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"labrea/internal/bulk"
)

// BulkFile is a generated export (internal/bulk) placed on a host by its role, so a themed rename
// of the host takes the file along.
type BulkFile struct {
	bulk.Spec `yaml:",inline"`
	Host      string `yaml:"host"` // "db": the database host; "share:<name>": the Windows host with that share
	Path      string `yaml:"path"` // absolute on Linux; under the share's folder on Windows
	Meta      string `yaml:"meta"` // Linux: "mode owner group"
	Time      string `yaml:"time"` // when it was written, "2006-01-02 15:04"
}

// placeBulk checks each generated file, measures it and puts it on its host.
func (w *World) placeBulk() error {
	names := map[string]bool{}
	for _, f := range w.Bulk {
		s := f.Spec
		s.Seed, s.World = w.Seed, w.ID
		if names[s.Name] {
			return fmt.Errorf("bulk %s: two files of that name", s.Name)
		}
		names[s.Name] = true
		if b, _ := json.Marshal(s); strings.Contains(string(b), "${issued:") {
			return fmt.Errorf("bulk %s: the same for every session, so no issued secret in it", s.Name)
		}
		if err := bulk.Load(&s); err != nil {
			return err
		}
		t, err := time.Parse("2006-01-02 15:04", f.Time)
		if err != nil {
			return fmt.Errorf("bulk %s: time: %w", s.Name, err)
		}
		share, onShare := strings.CutPrefix(f.Host, "share:")
		switch {
		case f.Host == "db" && strings.HasPrefix(f.Path, "/"):
			err = w.Host(w.DB.Host).AddBulk(f.Path, s, f.Meta, t)
		case onShare && !strings.HasPrefix(f.Path, `\`):
			err = fmt.Errorf("bulk %s: no windows host shares %q", s.Name, share)
			for _, h := range w.WinHosts {
				for name, dir := range h.Shares {
					if strings.EqualFold(name, share) {
						err = h.AddBulk(dir+`\`+f.Path, s, f.Time)
					}
				}
			}
		default:
			err = fmt.Errorf("bulk %s: host db with an absolute path, or share:<name> with one under it", s.Name)
		}
		if err != nil {
			return err
		}
	}
	return nil
}
