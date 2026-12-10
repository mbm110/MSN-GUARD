package client

import (
	"testing"

	"stormdns-go/internal/config"
)

// loggedDownloadMTUs is the download side of the 40-resolver pool from the
// field log behind 3.4.92, in the order the prompt states it: the eight largest
// values by name, then the tail down to the 320 the session actually announced.
//
// Only the eight largest decide the cohort rule, so the tail is filled with the
// log's own minimum (320) rather than with numbers invented here; nothing above
// 3288 is claimed that the log did not show.
func loggedDownloadMTUs() []int {
	values := []int{3540, 3540, 3367, 3367, 3367, 3310, 3310, 3288}
	for len(values) < 40 {
		values = append(values, 320)
	}
	return values
}

func buildCohortClient(t *testing.T, earlyStartTarget int) *Client {
	t.Helper()
	keys := make([]string, 0, 40)
	for i := 0; i < 40; i++ {
		keys = append(keys, "r"+string(rune('a'+i%26))+string(rune('a'+i/26)))
	}
	c := buildTestClientWithResolvers(config.ClientConfig{MTUEarlyStartTarget: earlyStartTarget}, keys...)
	download := loggedDownloadMTUs()
	for idx := range c.connections {
		c.connections[idx].IsValid = true
		c.connections[idx].UploadMTUBytes = 125
		c.connections[idx].UploadMTUChars = 150
		c.connections[idx].DownloadMTUBytes = download[idx]
	}
	c.balancer.RefreshValidConnections()
	return c
}

// TestDownloadMTUUsesTheCohortNotTheEarlyStartTarget is 3.4.92.
//
// The field log showed a session that waited 2m44s for 40 healthy resolvers —
// the wait honoured the setting — and then announced download MTU 320. The 40th
// largest download MTU is 320, so the session had chosen its download size
// against the WAIT target: the more resolvers the user asked to wait for, the
// smaller the MTU became. Two numbers had been merged into one; the 3.4.84 rule
// says the download size is the highest value at least EIGHT resolvers carry,
// and that eight does not move when the user asks to wait for forty.
func TestDownloadMTUUsesTheCohortNotTheEarlyStartTarget(t *testing.T) {
	c := buildCohortClient(t, 40)

	// The wait itself still honours the setting.
	if got := c.initialMTUEarlyStartTarget(len(c.connections)); got != 40 {
		t.Fatalf("early-start target = %d, want 40 (the setting)", got)
	}

	valid, _, _, _ := summarizeValidMTUConnections(c.connections)
	_, _, downloadMTU, _ := c.finalizeValidResolvers(valid)

	if downloadMTU != 3288 {
		t.Fatalf("download MTU = %d, want 3288 (the 8th largest the log shows), not the 40th", downloadMTU)
	}
}

// TestDownloadMTUIsTheSameForEveryEarlyStartTarget: the number the user waits
// for cannot move the download MTU. At the shipped default the wait and the
// cohort are both 8, so 3.4.91's behaviour survives untouched; at 32 and 40 the
// MTU no longer collapses to the tail of the pool.
func TestDownloadMTUIsTheSameForEveryEarlyStartTarget(t *testing.T) {
	for _, target := range []int{8, 0, 40} {
		c := buildCohortClient(t, target)
		if c.initialMTUEarlyStartTarget(len(c.connections)) == 0 {
			t.Fatalf("target %d: expected a non-zero early-start target", target)
		}
		valid, _, _, _ := summarizeValidMTUConnections(c.connections)
		_, _, downloadMTU, _ := c.finalizeValidResolvers(valid)
		if downloadMTU != 3288 {
			t.Fatalf("target %d: download MTU = %d, want 3288 — the cohort is 8 whatever the wait is", target, downloadMTU)
		}
	}
}

// TestDownloadMTUCohortShrinksWithASmallPool keeps the guard the old target
// carried: a pool smaller than the cohort is its own cohort, so the value is the
// smallest of what is actually there instead of zero.
func TestDownloadMTUCohortShrinksWithASmallPool(t *testing.T) {
	c := buildTestClientWithResolvers(config.ClientConfig{MTUEarlyStartTarget: 40}, "a", "b", "c")
	for idx := range c.connections {
		c.connections[idx].IsValid = true
		c.connections[idx].UploadMTUBytes = 100 + idx
		c.connections[idx].DownloadMTUBytes = 500 + idx
	}
	c.balancer.RefreshValidConnections()

	valid, _, _, _ := summarizeValidMTUConnections(c.connections)
	_, _, downloadMTU, _ := c.finalizeValidResolvers(valid)
	if downloadMTU != 500 {
		t.Fatalf("download MTU = %d, want 500 (the smallest of the three that exist)", downloadMTU)
	}
}
