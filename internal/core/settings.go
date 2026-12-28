package core

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

// The status page's settings: flags the operator changes there. They are saved in settings.json
// beside -seed-file and take effect at the next start, over the command line's (labrea.conf, compose.yaml's command:). A
// start that does not finish with the settings saved since the last one drops them at the start
// after, so a bad value cannot keep the service, and the page, down. Listener addresses, TLS files,
// host paths and outbound URLs are not settings: they open ports, write files, or would send the
// tokens of secrets.env to another host.

// settingGroups are the flags the page changes, by section.
var settingGroups = []struct {
	group string
	names []string
}{
	{"Tarpit", []string{"floor", "worlds-max", "enable-plugins", "ssh-host"}},
	{"Company", []string{"phone", "domain-tld", "dns-zone"}},
	{"Threat intelligence feed", []string{"feed-tlp", "feed-ignore", "operator-nets"}},
	{"Webhook and model", []string{"webhook-events", "webhook-format", "model", "model-api", "model-body", "model-key-header"}},
	{"Lures", []string{"lures"}},
}

// fixedFlags are shown on the page, and changed only on the command line.
var fixedFlags = []string{"listen", "tls-cert", "tls-key", "ssh-listen", "rdp-listen", "winrm-listen", "smb-listen",
	"kerberos-listen", "ldap-listen", "gc-listen", "dns-listen", "dns-dc-addr", "k8s-api-listen", "kubelet-listen",
	"plugin-listen", "plugin-tls", "admin-listen", "public-ip", "persona", "plugins", "seed-file", "ssh-key",
	"telemetry", "telemetry-spool", "crash-dir", "asn-db"}

var settingChoices = map[string][]string{
	"feed-tlp":       {"white", "green", "amber", "amber+strict", "red"},
	"webhook-format": {"json", "text", "pagerduty", "teams"},
	"model-api":      {"", "chat", "messages"},
}

const settingMax = 2048

var (
	nameList = regexp.MustCompile(`^[a-z0-9_-]+(,[a-z0-9_-]+)*$`) // plug-in and event names
	labels   = regexp.MustCompile(`^[a-z0-9-]+(\.[a-z0-9-]+)*$`)
)

func isSetting(name string) bool {
	for _, g := range settingGroups {
		if slices.Contains(g.names, name) {
			return true
		}
	}
	return false
}

type settingsFile struct {
	Applied map[string]string `json:"applied,omitempty"` // in effect since the last start that finished
	Next    map[string]string `json:"next"`              // saved since, for the next start; null: none
	Trying  bool              `json:"trying,omitempty"`  // a start with Next is under way
	Failed  time.Time         `json:"failed,omitzero"`   // when a start with Next did not finish
	Dropped map[string]string `json:"dropped,omitempty"` // the Next it dropped
}

// Settings are one deployment's saved settings.
type Settings struct {
	mu   sync.Mutex
	path string            // "": no -seed-file, so nothing is saved
	conf map[string]string // each flag's command-line value
	f    settingsFile
}

// LoadSettings reads settings.json in dir (dir "": none) and sets flags from it. A service start
// (service) uses the settings saved since the last start, marked as tried until Started; a start that
// finds them still marked drops them, as the start with them never finished. Any other run (the
// offline modes) uses those in effect and writes nothing.
func LoadSettings(flags *flag.FlagSet, dir string, service bool) (*Settings, error) {
	s := &Settings{conf: map[string]string{}}
	flags.VisitAll(func(f *flag.Flag) { s.conf[f.Name] = f.Value.String() })
	if dir == "" {
		return s, nil
	}
	s.path = filepath.Join(dir, "settings.json")
	b, err := os.ReadFile(s.path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		if err := json.Unmarshal(b, &s.f); err != nil {
			return nil, fmt.Errorf("%s: %w (move it aside to start with the command line's flags alone)", s.path, err)
		}
	}
	use := s.f.Applied
	if service && (s.f.Trying || s.f.Next != nil) {
		if s.f.Trying {
			log.Printf("the settings saved on the status page stopped the last start (see its log): starting with those in effect before them (%s)", s.path)
			s.f.Failed, s.f.Dropped, s.f.Next, s.f.Trying = time.Now().UTC(), s.f.Next, nil, false
		} else {
			s.f.Trying, use = true, s.f.Next
		}
		if err := s.save(); err != nil {
			return nil, err
		}
	}
	var set []string
	for _, n := range slices.Sorted(maps.Keys(use)) {
		if !isSetting(n) {
			return nil, fmt.Errorf("%s: -%s is not a setting", s.path, n)
		}
		if err := flags.Set(n, use[n]); err != nil {
			return nil, fmt.Errorf("%s: -%s: %w", s.path, n, err)
		}
		set = append(set, fmt.Sprintf("-%s=%q", n, use[n]))
	}
	if len(set) > 0 {
		log.Printf("status page settings, over the command line's: %s", strings.Join(set, " "))
	}
	return s, nil
}

// Started records that this start finished: the settings it tried are now the ones in effect.
func (s *Settings) Started() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.f.Trying {
		return nil
	}
	s.f.Applied, s.f.Next, s.f.Trying = s.f.Next, nil, false
	return s.save()
}

func (s *Settings) save() error {
	b, err := json.MarshalIndent(s.f, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(s.path+".new", append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(s.path+".new", s.path)
}

// Save keeps m, the settings that differ from the command line's, for the next start. lures says whether
// -lures may be set ($LABREA_LURE_KEY and -seed-file).
func (s *Settings) Save(m map[string]string, lures bool) error {
	if s.path == "" {
		return errors.New("start La Brea with -seed-file to save settings")
	}
	for _, n := range slices.Sorted(maps.Keys(m)) {
		if v := m[n]; v == s.conf[n] {
			delete(m, n)
		} else if err := checkSetting(n, v, lures); err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f.Next = m; maps.Equal(m, s.f.Applied) {
		s.f.Next = nil // back to what runs now
	}
	s.f.Failed, s.f.Dropped = time.Time{}, nil
	return s.save()
}

// checkSetting vets one value as the page sends it. What it lets through and still stops a start
// is dropped at the start after (LoadSettings).
func checkSetting(n, v string, lures bool) error {
	if !isSetting(n) {
		return fmt.Errorf("-%s is not a setting: change it on the command line (labrea.conf, compose.yaml's command:)", n)
	}
	if len(v) > settingMax || strings.ContainsFunc(v, unicode.IsControl) {
		return fmt.Errorf("-%s: at most %d characters, on one line", n, settingMax)
	}
	var err error
	if c := settingChoices[n]; c != nil && !slices.Contains(c, v) && !(n == "feed-tlp" && v == "clear") {
		err = fmt.Errorf("not one of %q", c)
	}
	switch n {
	case "floor":
		var f FloorFlag
		err = f.Set(v)
	case "worlds-max":
		if i, e := strconv.Atoi(v); e != nil || i < 0 {
			err = errors.New("give a whole number, 0 or more")
		}
	case "feed-ignore":
		_, _, err = hostList(strings.Split(v, ","))
	case "operator-nets":
		_, err = OperatorNets(v, nil)
	case "lures":
		if !lures {
			err = errors.New("lures need $LABREA_LURE_KEY (secrets.env, compose.yaml's environment:) and -seed-file")
		}
		for _, l := range strings.Split(v, ",") {
			if v != "" && !LureName.MatchString(l) {
				err = fmt.Errorf("%q: use lowercase letters, digits and -", l)
			}
		}
	case "model-body":
		var o map[string]any
		if v != "" && json.Unmarshal([]byte(v), &o) != nil {
			err = errors.New(`give a JSON object, such as {"temperature":0}`)
		}
	case "enable-plugins", "webhook-events":
		if v != "" && !nameList.MatchString(v) {
			err = errors.New("give comma-separated names")
		}
	case "domain-tld", "dns-zone":
		if v != "" && !labels.MatchString(strings.TrimPrefix(v, ".")) {
			err = errors.New("give lowercase DNS labels, such as co.uk")
		}
	}
	if err != nil {
		return fmt.Errorf("-%s: %w", n, err)
	}
	return nil
}

// settingView is one setting as the page shows it.
type settingView struct {
	Name    string   `json:"name"`
	Usage   string   `json:"usage"`
	Conf    string   `json:"conf"`           // the command line's
	Now     string   `json:"now"`            // in effect
	Next    *string  `json:"next,omitempty"` // for the next start, when changes wait for one
	Choices []string `json:"choices,omitempty"`
}

// View is the settings for the status page: each group's settings, and the flags set only on the
// command line, with their values.
func (s *Settings) View(flags *flag.FlagSet) map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	usage := func(n string) string {
		if f := flags.Lookup(n); f != nil {
			return f.Usage
		}
		return ""
	}
	type group struct {
		Group    string        `json:"group"`
		Settings []settingView `json:"settings"`
	}
	var groups []group
	for _, g := range settingGroups {
		gr := group{Group: g.group}
		for _, n := range g.names {
			v := settingView{Name: n, Usage: usage(n), Conf: s.conf[n], Now: s.conf[n], Choices: settingChoices[n]}
			if a, ok := s.f.Applied[n]; ok {
				v.Now = a
			}
			if s.f.Next != nil {
				nx := s.conf[n]
				if x, ok := s.f.Next[n]; ok {
					nx = x
				}
				v.Next = &nx
			}
			gr.Settings = append(gr.Settings, v)
		}
		groups = append(groups, gr)
	}
	var fixed []map[string]string
	for _, n := range fixedFlags {
		if v := s.conf[n]; v != "" {
			fixed = append(fixed, map[string]string{"name": n, "value": v, "usage": usage(n)})
		}
	}
	out := map[string]any{"path": s.path, "groups": groups, "fixed": fixed, "pending": s.f.Next != nil}
	if !s.f.Failed.IsZero() {
		out["failed"], out["dropped"] = s.f.Failed, s.f.Dropped
	}
	return out
}
