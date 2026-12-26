package core

import (
	"strings"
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
	mu       sync.Mutex
	last     time.Time     // the session's last request to the site
	idle     time.Duration // the pool's idle time-out, from the module's last request (0: never)
	recycled bool          // the pool recycled on a request the module did not answer: the next one it answers says so
	d        winshell.AppDomain
}

// age recycles the pool when the session sent the site nothing for longer than its idle time-out:
// the cache, Console.Out and the type initialisers' state are gone, but the built page assemblies
// are files and stay, so a page's Shared Sub New runs again without a compile. now is then the
// session's last request.
func (d *appDomain) age(now time.Time) {
	if d.idle > 0 && now.Sub(d.last) > d.idle {
		d.d, d.recycled = winshell.AppDomain{}, true
	}
	if now.After(d.last) {
		d.last = now
	}
}

func (s *Server) appKey(a *Adversary, site string) string { return s.wkey(a.ID + "|" + site) }

// appView is the app domain a session's request to a site runs in, as a copy for the engine, with
// idle the module's idle time-out. recycled says the pool recycled (age) since the module last
// answered the session.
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
	d.idle = idle
	d.age(now)
	recycled, d.recycled = d.recycled, false
	return d.d.Clone(), recycled
}

// appTouch counts a request to the world's site that the NemesIIS module does not answer: IIS
// counts every request to the site, so it keeps the session's app pool alive, or finds it
// recycled. It changes nothing for a session with no app domain.
func (s *Server) appTouch(a *Adversary, now time.Time) {
	st := &s.root().apps
	st.mu.Lock()
	n := len(st.m)
	st.mu.Unlock()
	if n == 0 || a == nil {
		return
	}
	key := s.appKey(s.T.Root(a), strings.ToLower(s.P.world.Web.Host))
	st.mu.Lock()
	d := st.m[key]
	st.mu.Unlock()
	if d == nil {
		return
	}
	d.mu.Lock()
	d.age(now)
	d.mu.Unlock()
}

// appApply lays what an injected request changed over its session's app domain, which it makes
// if the session has none (the longest idle other goes at appDomainsMax).
func (s *Server) appApply(key string, now time.Time, idle time.Duration, c *winshell.AppChange) {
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
		d = &appDomain{last: now, idle: idle}
		st.m[key] = d
	}
	st.mu.Unlock()
	d.mu.Lock()
	defer d.mu.Unlock()
	d.d.Apply(c)
	if now.After(d.last) {
		d.last = now
	}
}
