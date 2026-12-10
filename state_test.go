package main

import ("testing"; "time")
func TestGate(t *testing.T) {
	now := time.Unix(1000, 0)
	var g gate
	expect := func(at time.Time, active, want bool, label string) {
		t.Helper()
		if got, s := g.status(at, active); got != want || s != label { t.Fatalf("got %v %s want %v %s", got, s, want, label) }
	}
	expect(now, true, false, "ROUTE DOWN")
	g.observe(now, 7)
	gen := g.generation
	expect(now, true, false, "RECOVERY CHECK")
	expect(now.Add(time.Second), true, false, "PROBE UNHEALTHY")
	g.result(gen, true, now.Add(time.Second))
	expect(now.Add(time.Second), true, true, "VPN HEALTHY")
	g.result(gen, false, now.Add(2*time.Second))
	expect(now.Add(2*time.Second), true, true, "PROBE DEGRADED")
	g.result(gen, false, now.Add(3*time.Second))
	expect(now.Add(3*time.Second), true, false, "PROBE UNHEALTHY")
	g.result(gen, true, now.Add(4*time.Second))
	expect(now.Add(4*time.Second), true, true, "VPN HEALTHY")
	expect(now.Add(10*time.Second), true, false, "PROBE UNHEALTHY")
	g.observe(now.Add(11*time.Second), 0)
	expect(now.Add(11*time.Second), true, false, "ROUTE DOWN")
	g.observe(now.Add(12*time.Second), 7)
	g.result(gen, true, now.Add(12*time.Second))
	expect(now.Add(13*time.Second), true, false, "PROBE UNHEALTHY")
	g.result(g.generation, true, now.Add(13*time.Second))
	expect(now.Add(13*time.Second), true, true, "VPN HEALTHY")
}
func TestImmediateRouteLoss(t *testing.T) {
	now := time.Now()
	var g gate
	g.observe(now, 9)
	if ok, _ := g.status(now.Add(time.Second), false); !ok { t.Fatal("expected healthy") }
	g.observe(now.Add(time.Second), 0)
	if ok, _ := g.status(now.Add(time.Second), false); ok { t.Fatal("route loss did not block immediately") }
}
