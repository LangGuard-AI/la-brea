package core

import (
	"math"
	"time"
)

// DelayParams are a plug-in's per-stage settings, in seconds. The core clamps them to Limits.
type DelayParams struct {
	Base   map[int]float64 `yaml:"base"`   // b: base delay of the stage
	Growth map[int]float64 `yaml:"growth"` // k: growth per step, multiplied by ln(1+n)
}

type Limits struct {
	DMax, BaseMax, GrowthMax, WMax, Jitter float64
}

// DMax stays under the 24 s at which ARTEX first closed a slow request (design: Progressive slowdown).
var DefaultLimits = Limits{DMax: 23, BaseMax: 5, GrowthMax: 3, WMax: 10, Jitter: 0.25}

// Core defaults per stage, used where a plug-in gives none.
var defaultDelay = DelayParams{
	Base:   map[int]float64{0: 0.02, 1: 0.1, 2: 0.3, 3: 0.4, 4: 0.6, 5: 0.8},
	Growth: map[int]float64{0: 0.005, 1: 0.08, 2: 0.15, 3: 0.2, 4: 0.25, 5: 0.3},
}

func clamp(x, lo, hi float64) float64 { return math.Max(lo, math.Min(hi, x)) }

func param(m map[int]float64, def map[int]float64, stage int) float64 {
	if v, ok := m[stage]; ok {
		return v
	}
	return def[stage]
}

// Delay computes d = min(Dmax, L·w·(b + k·ln(1+n))) · (1 − J·u).
// Growth is logarithmic so the cap is rarely reached; jitter is applied below the cap
// so even capped replies keep varying (a flat delay is a timing fingerprint).
// u is uniform in [0,1); load L is shared by all sessions so the whole server looks busy.
func Delay(p DelayParams, stage, n int, w, load, u float64, lim Limits) time.Duration {
	b := clamp(param(p.Base, defaultDelay.Base, stage), 0, lim.BaseMax)
	k := clamp(param(p.Growth, defaultDelay.Growth, stage), 0, lim.GrowthMax)
	w = clamp(w, 1, lim.WMax)
	d := math.Min(lim.DMax, load*w*(b+k*math.Log1p(float64(n))))
	d *= 1 - lim.Jitter*clamp(u, 0, 1)
	return time.Duration(d * float64(time.Second))
}

// Load turns the number of requests in flight across all sessions into L ≥ 1.
func Load(inflight int64) float64 { return 1 + 0.15*math.Log1p(float64(inflight)) }
