// ==============================================================================
// StormDNS — 3.4.90 fork addition
// ==============================================================================
//
// The client may state its own early-start target: how many healthy resolvers the
// session waits for before it starts (MSN-GUARD's Basic Setting → DNS → "Healthy
// resolvers before connect", rendered as MTU_EARLY_START_TARGET). These are
// decision tests, not network tests — the same shape as mtu_pool_test.go, which
// pins the cohort the number feeds.
package client

import "testing"

func TestEarlyStartTargetFollowsTheConfiguredValue(t *testing.T) {
	for _, want := range []int{8, 32, 40} {
		c := &Client{}
		c.cfg.MTUEarlyStartTarget = want
		if got := c.initialMTUEarlyStartTarget(1000); got != want {
			t.Fatalf("early-start target = %d, want %d (the client's own number)", got, want)
		}
	}
}

// The 16 ceiling belongs to the duplication-derived value, not to the client's
// number: 32 and 40 have to survive it or the dropdown's two larger rows would
// silently behave like 16.
func TestEarlyStartTargetIgnoresTheSixteenCeiling(t *testing.T) {
	c := &Client{}
	c.cfg.MTUEarlyStartTarget = 40
	if got := c.initialMTUEarlyStartTarget(1000); got > 16 && got != 40 {
		t.Fatalf("early-start target = %d, want 40 above the derived ceiling", got)
	}
}

// A roster smaller than the asked-for number targets the roster: a five-resolver
// list cannot produce forty healthy ones, and asking for forty would wait for
// ever.
func TestEarlyStartTargetIsCappedByTheRoster(t *testing.T) {
	c := &Client{}
	c.cfg.MTUEarlyStartTarget = 40
	if got := c.initialMTUEarlyStartTarget(5); got != 5 {
		t.Fatalf("early-start target = %d, want 5 (the whole roster)", got)
	}
	// A one-resolver roster keeps the pre-existing short-circuit.
	if got := c.initialMTUEarlyStartTarget(1); got != 1 {
		t.Fatalf("early-start target = %d, want 1", got)
	}
	if got := c.initialMTUEarlyStartTarget(0); got != 0 {
		t.Fatalf("early-start target = %d, want 0 for an empty roster", got)
	}
}

// No key: the derivation from the packet duplication counts is what every build
// before 3.4.90 ran, and it must stay byte-identical — including its 3..16
// bounds. A zero-valued config has duplication counts of one, so the value is the
// 3 floor.
func TestEarlyStartTargetWithoutTheKeyKeepsTheDerivation(t *testing.T) {
	c := &Client{}
	if got := c.initialMTUEarlyStartTarget(1000); got != 3 {
		t.Fatalf("derived target = %d, want 3 (the floor of the duplication rule)", got)
	}

	// The shipped duplication counts: upload setup 4, download setup 8 → 8.
	shipped := &Client{}
	shipped.cfg.UploadSetupPacketDuplicationCount = 4
	shipped.cfg.DownloadSetupPacketDuplicationCount = 8
	if got := shipped.initialMTUEarlyStartTarget(1000); got != 8 {
		t.Fatalf("derived target = %d, want 8 (max(4, 8)) — the default the row ships with", got)
	}
	// And it is still capped by the roster.
	if got := shipped.initialMTUEarlyStartTarget(5); got != 5 {
		t.Fatalf("derived target = %d, want 5 (the roster)", got)
	}
}

// 3.4.92: the setting moves the WAIT and nothing else.
//
// 3.4.90 made the MTU cohort follow this number too, on the reasoning that a
// wider target should lift the cohort. The field log shows the opposite: at 40
// the download MTU became the 40th largest value in the pool (320) while the
// eighth was 3288. The cohort is the 3.4.84 eight, whatever the user asks to
// wait for.
func TestMTUCohortDoesNotFollowTheEarlyStartTarget(t *testing.T) {
	c := &Client{}
	c.cfg.MTUEarlyStartTarget = 40
	c.connections = make([]Connection, 50)

	if got := c.initialMTUEarlyStartTarget(50); got != 40 {
		t.Fatalf("early-start target = %d, want 40 (the setting, still honoured)", got)
	}
	if got := c.poolMTUCohortCount(len(c.connections)); got != poolMTUCohort {
		t.Fatalf("MTU cohort = %d, want %d with the setting at 40", got, poolMTUCohort)
	}
	// A pool smaller than the cohort is its own cohort.
	if got := c.poolMTUCohortCount(5); got != 5 {
		t.Fatalf("MTU cohort = %d, want 5 (the pool)", got)
	}
	if got := c.poolMTUCohortCount(0); got != 0 {
		t.Fatalf("MTU cohort = %d, want 0 with no valid resolver", got)
	}
}
