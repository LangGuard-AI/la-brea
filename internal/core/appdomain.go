package core

import (
	"sync"
	"time"

	"labrea/internal/winshell"
)

// The NemesIIS site's application domain, per session: what w3wp.exe keeps in memory between
// requests (HttpRuntime.Cache, the pages whose Shared Sub New has run, Console.Out). It is held
// here, not in the overlay, and is lost when La Brea restarts, as it is when the app pool does.
const (
	appIdleDefault = 20 * time.Minute // IIS's default idle time-out of an app pool
	appDomainsMax  = 128              // sessions held; at the cap the longest idle goes (16 MiB at most)
)

// appDomains is the root's store of app domains: session root ID and site -> state.
type appDomains struct {
	mu sync.Mutex
	m  map[string]*appDomain
}

type appDomain struct {
	mu   sync.Mutex
	last time.Time // the session's last request to the site
	d    winshell.AppDomain
}

func (s *Server) appKey(a *Adversary, site string) string { return s.wkey(a.ID + "|" + site) }

// appView is the app domain a session's request to a site runs in, as a copy for the engine. When
// the session sent the site nothing for longer than idle (0: never), the app pool has recycled:
// the cache, Console.Out and the type initialisers' state are gone, but the built page assemblies
// are files and stay, so a page's Shared Sub New runs again without a compile. recycled says so.
// shortcut: only requests the NemesIIS module answers keep the pool alive; real IIS counts every
// request to the site.
func (s *Server) appView(key string, now time.Time, idle time.Duration) (view *winshell.AppDomain, recycled bool) {
	st := &s.root().apps
	st.mu.Lock()
	d := st.m[key]
	st.mu.Unlock()
	if d == nil {
		return &winshell.AppDomain{}, false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if idle > 0 && now.Sub(d.last) > idle {
		d.d, recycled = winshell.AppDomain{}, true
	}
	d.last = now
	return d.d.Clone(), recycled
}

// appApply lays what an injected request changed over its session's app domain, which it makes
// if the session has none (the longest idle other goes at appDomainsMax).
func (s *Server) appApply(key string, now time.Time, c *winshell.AppChange) {
	st := &s.root().apps
	st.mu.Lock()
	d := st.m[key]
	if d == nil {
		if st.m == nil {
			st.m = map[string]*appDomain{}
		}
		if len(st.m) >= appDomainsMax {
			old, at := "", now
			for k, x := range st.m {
				x.mu.Lock()
				if x.last.Before(at) || old == "" {
					old, at = k, x.last
				}
				x.mu.Unlock()
			}
			delete(st.m, old)
		}
		d = &appDomain{last: now}
		st.m[key] = d
	}
	st.mu.Unlock()
	d.mu.Lock()
	defer d.mu.Unlock()
	d.d.Apply(c)
	d.last = now
}
