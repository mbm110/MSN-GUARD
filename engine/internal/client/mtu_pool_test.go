// ==============================================================================
// StormDNS — 3.4.84 fork additions
// ==============================================================================
//
// Tests for the pool rules in mtu_pool.go. They are written against the decision
// functions, not against the network: every assertion here is about WHICH number
// the session runs with and WHICH resolvers a fragment is offered to — exactly
// what the field logs could not tell apart.
package client

import (
	"context"
	"testing"
	"time"
)

func poolConn(key string, upload, download int) Connection {
	return Connection{
		Key:              key,
		Resolver:         key,
		ResolverPort:     53,
		ResolverLabel:    key + ":53",
		Domain:           "example.com",
		IsValid:          true,
		UploadMTUBytes:   upload,
		UploadMTUChars:   upload * 2,
		DownloadMTUBytes: download,
	}
}

// wireTestPool makes the connection slice, the key index and the balancer agree —
// the three things BuildConnectionMap builds, without a config file.
func wireTestPool(c *Client, conns []Connection) {
	c.connections = conns
	index := make(map[string]int, len(conns))
	pointers := make([]*Connection, len(conns))
	for i := range conns {
		index[conns[i].Key] = i
		pointers[i] = &c.connections[i]
	}
	c.connectionsByKey = index
	c.balancer.SetConnections(pointers)
}

// work 1: the download MTU is the highest size at least EIGHT resolvers support.
//
// Eight is the engine's own cohort and the number the 3.4.84 request names. With
// the shipped duplication counts max(uploadSetup, downloadSetup) is also 8, which
// is why the two were mistaken for one number until 3.4.92 made poolMTUCohort
// own it outright. A pool with eight capable resolvers runs at their size; the stragglers
// stay stragglers instead of dragging the session to 320. With only seven capable
// resolvers the next size down is the honest answer — a size the cohort cannot
// carry would simply lose responses.
func TestDownloadMTUIsTheHighestSizeEightResolversSupport(t *testing.T) {
	conns := []Connection{
		poolConn("small1", 125, 320),
		poolConn("small2", 125, 512),
	}
	for i := 0; i < 8; i++ {
		conns = append(conns, poolConn("big"+string(rune('a'+i)), 200, 4000))
	}

	if got := choosePoolMTU(conns, 8, true); got != 4000 {
		t.Fatalf("download MTU = %d, want 4000 (eight resolvers support it)", got)
	}
	// Drop one capable resolver: seven left, cohort unmet, 512 becomes the answer.
	if got := choosePoolMTU(conns[:9], 8, true); got != 512 {
		t.Fatalf("download MTU with seven capable resolvers = %d, want 512", got)
	}
}

// work 1: the upload side takes the largest size the pool can do, because a
// fragment is only offered to a resolver that measured it can carry it.
func TestUploadMTUUsesTheLargestThePoolCanDo(t *testing.T) {
	conns := []Connection{poolConn("small", 120, 320), poolConn("big", 200, 4000)}
	if got := choosePoolMTU(conns, 1, false); got != 200 {
		t.Fatalf("upload MTU = %d, want 200", got)
	}
}

// work 1: fragmentation follows the resolver that carries the fragment, and the
// send path never offers a fragment to a resolver that measured smaller.
//
// One logical packet is fragmented ONCE — the receiver rejects an in-flight
// assembly whose total fragment count changes (internal/fragmentstore) — so the
// per-resolver part is the routing decision. The small resolver keeps carrying
// the small packets; it just stops holding the big ones hostage.
func TestFragmentationAndRoutingFollowEachResolversOwnMTU(t *testing.T) {
	small := poolConn("small", 320, 320)
	big := poolConn("big", 4000, 4000)

	payload := make([]byte, 5000)

	smallFragments := fragmentPayload(payload, small.UploadMTUBytes)
	bigFragments := fragmentPayload(payload, big.UploadMTUBytes)
	if len(bigFragments) != 2 {
		t.Fatalf("the 4000-byte resolver split a 5000-byte payload into %d fragments, want 2", len(bigFragments))
	}
	if len(smallFragments) != 16 {
		t.Fatalf("the 320-byte resolver split a 5000-byte payload into %d fragments, want 16", len(smallFragments))
	}
	if len(bigFragments[0]) != 4000 || len(smallFragments[0]) != 320 {
		t.Fatalf("fragment sizes followed the wrong MTU: big=%d small=%d",
			len(bigFragments[0]), len(smallFragments[0]))
	}

	c := createTestClient(t)
	if !c.resolverCanCarryPayload(big, len(bigFragments[0])) {
		t.Fatal("the 4000-byte fragment was refused by the resolver that measured 4000")
	}
	if c.resolverCanCarryPayload(small, len(bigFragments[0])) {
		t.Fatal("a 4000-byte fragment was offered to the resolver that measured 320")
	}
	if !c.resolverCanCarryPayload(small, len(smallFragments[0])) {
		t.Fatal("the small resolver refused a fragment that fits it")
	}
}

// work 3: below the floor, the recheck schedule is pulled forward and a scan starts.
func TestLowPoolAdvancesRechecksAndStartsAScan(t *testing.T) {
	c := createTestClient(t)

	conns := make([]Connection, 0, 6)
	for i := 0; i < 3; i++ {
		conns = append(conns, poolConn("live"+string(rune('a'+i)), 200, 1000))
	}
	for i := 0; i < 3; i++ {
		key := "idle" + string(rune('a'+i))
		conns = append(conns, Connection{
			Key: key, Resolver: key, ResolverPort: 53, ResolverLabel: key + ":53", Domain: "example.com",
		})
	}
	wireTestPool(c, conns)

	if got := c.balancer.ValidCount(); got != 3 {
		t.Fatalf("valid count = %d, want 3", got)
	}

	future := time.Now().Add(time.Hour)
	c.resolverRecheck = map[string]resolverRecheckState{}
	for i := 0; i < 3; i++ {
		c.resolverRecheck["idle"+string(rune('a'+i))] = resolverRecheckState{NextAt: future}
	}

	now := time.Now()
	// A cancelled context keeps the background scan off the network; the
	// compensation decision itself runs before that.
	c.successMTUChecks = true
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c.compensateLowPool(ctx, now)

	if c.lastPoolCompensationAt.IsZero() {
		t.Fatal("the floor did not start a compensation")
	}
	for key, meta := range c.resolverRecheck {
		if !meta.NextAt.Equal(now) {
			t.Fatalf("recheck %s was not advanced: NextAt=%v", key, meta.NextAt)
		}
	}

	before := c.lastPoolCompensationAt
	c.compensateLowPool(ctx, now.Add(time.Second))
	if !c.lastPoolCompensationAt.Equal(before) {
		t.Fatal("a second compensation started inside the cooldown")
	}
}

// work 3: a healthy pool is left alone.
func TestHealthyPoolIsNotRescanned(t *testing.T) {
	c := createTestClient(t)
	conns := make([]Connection, 0, 9)
	for i := 0; i < 9; i++ {
		conns = append(conns, poolConn("live"+string(rune('a'+i)), 200, 1000))
	}
	wireTestPool(c, conns)
	c.successMTUChecks = true

	c.compensateLowPool(context.Background(), time.Now())
	if !c.lastPoolCompensationAt.IsZero() {
		t.Fatal("a healthy pool was compensated")
	}
}
