package client

import (
	"testing"
	"time"

	"stormdns-go/internal/config"
)

// TestFinalizeValidResolversKeepsAllValidResolversActive pins two things that
// survived 3.4.84 and one that did not.
//
// Survived: every valid resolver stays active (nothing is dropped for being
// smaller than another), and the balancer agrees.
//
// Changed on purpose (3.4.84, work 1): the pair finalizeValidResolvers returns is
// no longer the pool's MINIMUM in both directions. Upload is the largest the pool
// can do — a fragment is only offered to a resolver that measured it can carry it
// (resolverCanCarryPayload), so a big size is never forced onto a small path.
// Download stays the size the whole cohort can carry, because the server
// fragments every response at the one download MTU the client announces at
// session init and cannot know which resolver carries the next query: with three
// resolvers the cohort is all three, so that is still the smallest of them.
func TestFinalizeValidResolversKeepsAllValidResolversActive(t *testing.T) {
	c := buildTestClientWithResolvers(config.ClientConfig{}, "fast", "wide", "slow")
	for idx := range c.connections {
		c.connections[idx].IsValid = true
		c.connections[idx].UploadMTUBytes = 100 + idx
		c.connections[idx].UploadMTUChars = 120 + idx
		c.connections[idx].DownloadMTUBytes = 180 + idx
	}
	c.balancer.RefreshValidConnections()

	valid, _, _, _ := summarizeValidMTUConnections(c.connections)
	selected, uploadMTU, downloadMTU, _ := c.finalizeValidResolvers(valid)

	if len(selected) != 3 {
		t.Fatalf("expected all valid resolvers to remain active, got %d", len(selected))
	}
	if uploadMTU != 102 {
		t.Fatalf("expected the largest upload MTU the pool can do (102), got %d", uploadMTU)
	}
	if downloadMTU != 180 {
		t.Fatalf("expected the download MTU all three resolvers can carry (180), got %d", downloadMTU)
	}
	if c.balancer.ValidCount() != 3 {
		t.Fatalf("expected all resolvers active in balancer, got %d", c.balancer.ValidCount())
	}
}

func TestSummarizeValidMTUConnectionsRejectsZeroMTUConnections(t *testing.T) {
	connections := []Connection{
		{Key: "missing-mtu", IsValid: true},
		{Key: "valid", IsValid: true, UploadMTUBytes: 100, UploadMTUChars: 120, DownloadMTUBytes: 180},
	}

	valid, minUpload, minDownload, minUploadChars := summarizeValidMTUConnections(connections)

	if len(valid) != 1 || valid[0].Key != "valid" {
		t.Fatalf("expected only positive-MTU connections to be valid, got %+v", valid)
	}
	if minUpload != 100 || minDownload != 180 || minUploadChars != 120 {
		t.Fatalf("unexpected MTU minima: up=%d down=%d chars=%d", minUpload, minDownload, minUploadChars)
	}
}

func TestResolverRuntimeStateLogSuppressesDuplicateSnapshotsUntilHeartbeat(t *testing.T) {
	c := buildTestClientWithResolvers(config.ClientConfig{}, "active", "standby")
	now := time.Date(2026, 5, 7, 15, 0, 0, 0, time.UTC)

	line := "WD_RESOLVERS active=active standby=- valid=active,standby"
	if !c.shouldEmitResolverRuntimeState(line, now) {
		t.Fatal("expected first resolver state snapshot to be emitted")
	}
	if c.shouldEmitResolverRuntimeState(line, now.Add(time.Second)) {
		t.Fatal("expected duplicate resolver state snapshot to be suppressed")
	}
	if !c.shouldEmitResolverRuntimeState(line, now.Add(resolverRuntimeStateHeartbeatInterval)) {
		t.Fatal("expected duplicate resolver state snapshot to be emitted on heartbeat")
	}
	if !c.shouldEmitResolverRuntimeState(line+",new", now.Add(resolverRuntimeStateHeartbeatInterval+time.Second)) {
		t.Fatal("expected changed resolver state snapshot to be emitted immediately")
	}
}
