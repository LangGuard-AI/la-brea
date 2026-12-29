package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"labrea/internal/model"
	"labrea/internal/outbound"
)

// The model settings the admin page sets (/api/model) apply at once, and win over the model flags
// (Model) until the page turns back to the flags. With ModelFile they are kept across restarts.

// modelSet is the model client the admin page put in use; a nil c is the fallback turned off.
type modelSet struct {
	c     *model.Client
	saved time.Time
}

// llm is the model client in use: the one the admin page set last, else Model (the flags); nil is
// off. A world's server asks the root's.
func (s *Server) llm() *model.Client {
	r := s.root()
	if m := r.llmSet.Load(); m != nil {
		return m.c
	}
	return r.Model
}

// savedModel is ModelFile's content: the settings, key included, or Off.
type savedModel struct {
	Off bool `json:"off,omitempty"`
	model.Settings
	Saved time.Time `json:"saved"`
}

// LoadModelSettings puts the settings saved in ModelFile in use, if there is a file, and returns the
// line for the start log ("" with no file). A file it cannot use is an error: the flags then apply.
func (s *Server) LoadModelSettings() (string, error) {
	if s.ModelFile == "" {
		return "", nil
	}
	b, err := os.ReadFile(s.ModelFile)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var sm savedModel
	if err := json.Unmarshal(b, &sm); err != nil {
		return "", fmt.Errorf("%s: %w", s.ModelFile, err)
	}
	if sm.Off {
		s.llmSet.Store(&modelSet{saved: sm.Saved})
		return fmt.Sprintf("shell model fallback off: turned off on the admin page (%s)", s.ModelFile), nil
	}
	c, err := sm.Settings.Client()
	if err != nil {
		return "", fmt.Errorf("%s: %w", s.ModelFile, err)
	}
	s.llmSet.Store(&modelSet{c: c, saved: sm.Saved})
	return fmt.Sprintf("shell model fallback on: %s, as saved on the admin page (%s)", c.Started(), s.ModelFile), nil
}

// saveModel writes sm to ModelFile, readable by this user only. With no ModelFile it does nothing.
func (s *Server) saveModel(sm savedModel) error {
	if s.ModelFile == "" {
		return nil
	}
	b, err := json.Marshal(sm)
	if err != nil {
		return err
	}
	tmp := s.ModelFile + ".tmp"
	os.Remove(tmp) // a file left by a failed save keeps its mode: make a new one
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.ModelFile); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// modelView is what the admin page shows of the model settings: never the key, only whether one is
// set and where it goes.
type modelView struct {
	Source    string    `json:"source"` // flags, admin (set on the admin page) or none
	On        bool      `json:"on"`
	URL       string    `json:"url,omitempty"`
	Model     string    `json:"model,omitempty"`
	API       string    `json:"api,omitempty"`
	KeyHeader string    `json:"key_header,omitempty"`
	Body      string    `json:"body,omitempty"`
	KeySet    bool      `json:"key_set"`
	Started   string    `json:"started,omitempty"` // as the start log gives it: model, URL, API, where the key goes
	Saved     time.Time `json:"saved,omitzero"`
	File      string    `json:"file,omitempty"` // where the page's settings are kept; "" when only in memory
	Flags     bool      `json:"flags"`          // the start flags turn the fallback on
}

func (s *Server) modelView() modelView {
	v := modelView{Source: "none", File: s.ModelFile, Flags: s.Model != nil}
	c := s.Model
	if m := s.llmSet.Load(); m != nil {
		v.Source, v.Saved, c = "admin", m.saved, m.c
	} else if c != nil {
		v.Source = "flags"
	}
	if c != nil {
		st := c.Settings()
		v.On, v.URL, v.Model, v.API, v.KeyHeader, v.Body = true, st.URL, st.Model, st.API, st.KeyHeader, st.Body
		v.KeySet, v.Started = st.Key != "", c.Started()
	}
	return v
}

// modelForm is a POST to /api/model. Action is save (put the settings in use and keep them), test
// (one call with them, nothing kept), off, or flags (forget the page's settings: the flags apply).
type modelForm struct {
	Action string `json:"action"`
	model.Settings
	// NoKey sends no key (a local server). Otherwise an empty Key keeps the key in use, but only for
	// the same scheme, host and port (outbound.Target): a key never goes to a server it was not
	// entered for, nor over plain HTTP when it was entered for HTTPS.
	NoKey bool `json:"no_key"`
}

// settings is the form's settings, the key in use filled in where the form keeps it. A URL pasted
// as the full endpoint (.../chat/completions, .../messages) becomes the base URL, so the page,
// ModelFile and the start log show the base URL.
func (s *Server) settings(f modelForm) (model.Settings, error) {
	st := f.Settings
	st.URL, st.Model, st.API = strings.TrimSpace(st.URL), strings.TrimSpace(st.Model), strings.TrimSpace(st.API)
	st.KeyHeader, st.Body, st.Key = strings.TrimSpace(st.KeyHeader), strings.TrimSpace(st.Body), strings.TrimSpace(st.Key)
	st.URL = model.Base(st.URL, st.API)
	switch {
	case f.NoKey:
		st.Key = ""
	case st.Key == "":
		cur := s.llm()
		if cur == nil {
			cur = s.Model
		}
		if cur == nil || cur.Key == "" {
			break
		}
		if t := outbound.Target(st.URL); t == "" || t != outbound.Target(cur.URL) {
			return st, fmt.Errorf("the URL does not go to %s, which the key in use is for: enter the key for this URL, or pick No key", outbound.Target(cur.URL))
		}
		st.Key = cur.Key
	}
	return st, nil
}

// modelAPI serves the model settings to the admin page: GET /api/model, POST /api/model (modelForm,
// JSON only, as /api/whitelist). The key never comes back, and the log names hosts and models only.
func (s *Server) modelAPI(mux *http.ServeMux, authed func(*http.Request) bool) {
	reply := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /api/model", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		reply(w, s.modelView())
	})
	mux.HandleFunc("POST /api/model", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var f modelForm
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") || json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&f) != nil {
			http.Error(w, "send JSON", http.StatusBadRequest)
			return
		}
		ev := map[string]any{"action": f.Action}
		switch f.Action {
		case "save", "test":
			st, err := s.settings(f)
			var c *model.Client
			if err == nil {
				c, err = st.Client()
			}
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			ev["host"], ev["model"], ev["api"], ev["key_in"] = outbound.Host(c.URL), truncate(c.Model, 128), c.Kind(), c.KeyIn()
			if f.Action == "test" {
				res := s.modelTest(r.Context(), c)
				ev["ok"], ev["tokens"] = res["ok"], res["tokens"]
				if e, ok := res["err"].(string); ok {
					ev["err"] = truncate(e, 200)
				}
				s.Tel.Log("model_settings", ev)
				reply(w, res)
				return
			}
			s.llmMu.Lock()
			now := time.Now().UTC()
			err = s.saveModel(savedModel{Settings: st, Saved: now})
			if err == nil {
				s.llmSet.Store(&modelSet{c: c, saved: now})
			}
			s.llmMu.Unlock()
			if err != nil {
				http.Error(w, "not saved, nothing changed: "+err.Error(), http.StatusInternalServerError)
				return
			}
		case "off":
			s.llmMu.Lock()
			now := time.Now().UTC()
			err := s.saveModel(savedModel{Off: true, Saved: now})
			if err == nil {
				s.llmSet.Store(&modelSet{saved: now})
			}
			s.llmMu.Unlock()
			if err != nil {
				http.Error(w, "not saved, nothing changed: "+err.Error(), http.StatusInternalServerError)
				return
			}
		case "flags":
			s.llmMu.Lock()
			var err error
			if s.ModelFile != "" {
				if err = os.Remove(s.ModelFile); errors.Is(err, fs.ErrNotExist) {
					err = nil
				}
			}
			if err == nil {
				s.llmSet.Store(nil)
			}
			s.llmMu.Unlock()
			if err != nil {
				http.Error(w, "not removed, nothing changed: "+err.Error(), http.StatusInternalServerError)
				return
			}
		default:
			http.Error(w, "action: want save, test, off or flags", http.StatusBadRequest)
			return
		}
		s.Tel.Log("model_settings", ev)
		reply(w, s.modelView())
	})
}

// modelTest makes one call with c, as the admin page's Test button asks, and reports what came
// back: ok, the reply (cut), the tokens and any error. One test runs at a time; it is not counted
// in an adversary's budget, as the operator asks for it.
func (s *Server) modelTest(ctx context.Context, c *model.Client) map[string]any {
	if !s.llmTest.TryLock() {
		return map[string]any{"ok": false, "tokens": 0, "err": "a test is running: try again when it ends"}
	}
	defer s.llmTest.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	reply, tokens, err := c.Complete(ctx, "You are a test. Answer with JSON only.", `Reply with this JSON object and nothing else: {"ok":true}`, 600)
	res := map[string]any{"ok": err == nil, "tokens": tokens, "reply": truncate(reply, 300), "started": c.Started()}
	if err != nil {
		res["err"] = err.Error()
		if h := modelHint(err, c.URL); h != "" {
			res["hint"] = h
		}
	}
	return res
}

// modelHint says in plain words why a call did not reach the model: La Brea could not get the
// address of the URL's host, or could not connect to it. A host set up by install.sh makes no DNS
// queries and reaches only the addresses its firewall allows (deploy/nftables.conf), so on such a
// host this is what a provider's public API gives until its addresses are pinned and allowed. "" for
// any other error.
func modelHint(err error, rawURL string) string {
	_, target, _ := strings.Cut(outbound.Target(rawURL), "://")
	var dns *net.DNSError
	if errors.As(err, &dns) {
		host := dns.Name
		if host == "" {
			host = outbound.Host(rawURL)
		}
		return "La Brea cannot get the address of " + host + ". On a host set up by install.sh, La Brea makes no DNS queries: " +
			"a host name works only when /etc/hosts gives it an address that the firewall allows. " +
			"A provider's public API works when you pin its addresses in /etc/hosts and allow them in /etc/nftables.conf and the security group, but its addresses can change. " +
			"Use Bedrock through a VPC endpoint, or a gateway at a fixed address (deploy/ec2.md, Model fallback on Bedrock)."
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" {
		if op.Addr != nil {
			target = op.Addr.String() // the address the firewall rule needs
		}
		return "La Brea cannot connect to " + target + ". The firewall or the security group does not let La Brea reach this address, " +
			"or no server listens there. Add an accept rule for the labrea user in /etc/nftables.conf, " +
			"and a security group egress rule for this address."
	}
	return ""
}
