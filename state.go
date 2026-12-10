package main

import "time"

// Hard route failures block immediately; recovery requires route stability and a fresh probe.
type gate struct {
	since, lastSuccess time.Time
	failures int
	generation uint64
	index uint32
	allowed bool
}
func (g *gate) observe(now time.Time, index uint32) {
	if index != g.index || (!g.lastSuccess.IsZero() && now.Sub(g.lastSuccess) < 0) {
		g.generation++
		g.index = index
		g.since = now
		g.lastSuccess = time.Time{}
		g.failures = 0
		g.allowed = false
	}
}
func (g *gate) result(gen uint64, ok bool, now time.Time) {
	if gen != g.generation || g.index == 0 { return }
	if ok { g.lastSuccess = now; g.failures = 0 } else { g.failures++ }
}
func (g *gate) status(now time.Time, active bool) (bool, string) {
	switch {
	case g.index == 0:
		g.allowed = false
		return false, "ROUTE DOWN"
	case now.Sub(g.since) < 500*time.Millisecond:
		g.allowed = false
		return false, "RECOVERY CHECK"
	case active && (g.lastSuccess.IsZero() || now.Sub(g.lastSuccess) > 5*time.Second || g.failures >= 2):
		g.allowed = false
		return false, "PROBE UNHEALTHY"
	default:
		g.allowed = true
		if active && g.failures == 1 { return true, "PROBE DEGRADED" }
		return true, "VPN HEALTHY"
	}
}
