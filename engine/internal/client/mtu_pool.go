// ==============================================================================
// StormDNS — 3.4.84 fork additions
// ==============================================================================
//
// This file is new in MSN-GUARD's engine fork (see ../../VENDORED.md). It holds
// the three pool rules the 3.4.84 request names:
//
//	work 1 — the session's MTU is no longer the MINIMUM of the pool. It is the
//	         highest value that a full early-start cohort of resolvers supports,
//	         and every resolver is judged by its own measurement everywhere else
//	         (fragmentation, background activation, health rechecks).
//	work 3 — the active pool has a floor (the engine's own early-start target,
//	         max(uploadSetup, downloadSetup) = 8). Below it, the recheck schedule
//	         is advanced to now and a fresh scan starts, so the pool recovers
//	         instead of staying thin until the 30 s recheck happens to come round.
//	work 4 — after a cached boot the WHOLE roster is scanned in the background,
//	         not just the resolvers the cache knew about.
//
// Nothing here changes the wire protocol. The session-init pair is still one
// pair — the server fragments every download at the download MTU the client
// announces once (internal/udpserver/session.go, NewStreamServer) — but that
// pair is now derived from the pool's capability instead of being dragged to the
// floor by its weakest member.
package client

import (
	"context"
	"sort"
	"sync"
	"time"
)

// poolActiveFloor is the fewest active resolvers the session may run with.
//
// It is the engine's own early-start target, not a new number:
// initialMTUEarlyStartTarget raises max(uploadSetup, downloadSetup) to at least
// 3 and at most 16, and with the shipped duplication counts (upload setup 4,
// download setup 8) that is exactly 8. The floor therefore says "keep what a
// fresh scan would have needed to start at all".
const poolActiveFloor = 8

// poolCompensationCooldown is how long to wait after one compensation before
// starting another. Without it a genuinely thin network would start a scan on
// every health tick (the loop runs at most every 5 s), and the scans would
// compete with each other for the same resolvers.
const poolCompensationCooldown = 45 * time.Second

// poolMTUCohort is how many resolvers the session's download MTU must be safe
// on: the cohort of the 3.4.84 rule, and nothing else.
//
// 3.4.92: this is deliberately NOT the early-start target. The two answer
// different questions — "how many healthy resolvers do we wait for before we
// connect" (MTU_EARLY_START_TARGET, the user's 8/32/40) and "how many resolvers
// can carry a download of this size" (this) — and while they were the same number
// the setting worked against itself: at 40 the download MTU fell to the 40th
// largest value in the pool, which the field log shows as 320 on a pool whose
// eighth largest is 3288. Raising the wait made the MTU worse, not better.
const poolMTUCohort = 8

// poolMTUCohortCount is poolMTUCohort capped at what the pool actually holds, so
// a small pool still produces a usable value instead of zero.
func (c *Client) poolMTUCohortCount(valid int) int {
	if valid < 1 {
		return 0
	}
	if valid < poolMTUCohort {
		return valid
	}
	return poolMTUCohort
}

// choosePoolMTU returns the highest MTU that at least `need` of the valid
// connections support in the requested direction.
//
// Why a cohort and not the maximum: a single resolver with a huge MTU would
// advertise a size the rest of the pool cannot carry, and the server would then
// fragment every download at that size and lose it on every smaller path. Why
// not the minimum (the pre-3.4.84 rule): one 320-byte resolver then pins the
// whole session to 320 — the field-log lock. The cohort rule keeps one weak
// resolver from deciding for everybody while never advertising a size fewer than
// `need` resolvers can carry.
//
// Values come straight from the per-resolver probes; nothing is clamped or
// guessed here. A connection that measured 0 in the direction is skipped, which
// matches `valid` in summarizeValidMTUConnections.
func choosePoolMTU(conns []Connection, need int, download bool) int {
	values := make([]int, 0, len(conns))
	for _, conn := range conns {
		if !conn.IsValid {
			continue
		}
		value := conn.UploadMTUBytes
		if download {
			value = conn.DownloadMTUBytes
		}
		if value <= 0 {
			continue
		}
		values = append(values, value)
	}
	if len(values) == 0 {
		return 0
	}
	sort.Sort(sort.Reverse(sort.IntSlice(values)))
	if need < 1 {
		need = 1
	}
	if need > len(values) {
		need = len(values)
	}
	return values[need-1]
}

// resolverCanCarryPayload reports whether a resolver's own measured upload MTU
// can carry a payload of payloadLen bytes.
//
// This is what "each resolver uses its own MTU" means on the wire. A logical
// packet is fragmented ONCE — the receiver rejects an in-flight assembly whose
// total fragment count changes (internal/fragmentstore), so re-fragmenting the
// same packet per resolver would corrupt the session, not optimise it. The
// honest equivalent is: fragment at the size the pool agreed on, and never hand
// a fragment to a resolver that measured smaller. The small resolver keeps
// carrying the small packets (control, ACKs, pings); the big ones no longer wait
// for it.
func (c *Client) resolverCanCarryPayload(conn Connection, payloadLen int) bool {
	if payloadLen <= 0 {
		return true
	}
	if conn.UploadMTUBytes > 0 && payloadLen > conn.UploadMTUBytes {
		return false
	}
	return true
}

// scanRosterInBackground probes the roster without blocking the session.
//
// includeValid decides whether resolvers that are already valid are re-probed
// (the verify sweep, which is what LOG_BASED_MTU_VERIFY now asks for) or left
// alone (the discover sweep, which only looks for resolvers the cache never
// covered).
//
// Each probe works on a COPY of its connection and the result is merged back
// afterwards (the same copy-then-merge contract startMTUProbeScan uses), so a
// resolver that is carrying traffic right now is never marked invalid while its
// own probe is in flight.
func (c *Client) scanRosterInBackground(ctx context.Context, includeValid bool) {
	if c == nil || len(c.connections) == 0 {
		return
	}
	if !c.poolScanRunning.CompareAndSwap(false, true) {
		return
	}
	defer c.poolScanRunning.Store(false)

	uploadCaps := c.precomputeUploadCaps()
	workerCount := min(max(1, c.cfg.MTUTestParallelism), len(c.connections))
	counters := &mtuScanCounters{}
	c.logMTUStart(workerCount)
	c.logMTUProgress(counters, len(c.connections))

	added := 0
	c.runMTUProbeWorkers(ctx, uploadCaps, workerCount, counters, includeValid, func(conn Connection) {
		if !c.shouldActivateBackgroundMTUConnection(conn) {
			return
		}
		c.activateBackgroundMTUConnection(conn)
		added++
	}, nil)

	if added > 0 {
		c.logResolverRuntimeState()
	}
}

// advanceResolverRechecks makes every inactive resolver due right now.
//
// The recheck loop already walks the inactive list on a schedule
// (RECHECK_INACTIVE_INTERVAL_SECONDS). When the pool is thin that schedule is
// the bottleneck, so compensation pulls it forward instead of inventing a second
// recheck path: the same candidates, the same probes, one deadline moved.
func (c *Client) advanceResolverRechecks(now time.Time) {
	if c == nil {
		return
	}
	c.resolverHealthMu.Lock()
	defer c.resolverHealthMu.Unlock()
	for key, meta := range c.resolverRecheck {
		if meta.InFlight {
			continue
		}
		conn, ok := c.GetConnectionByKey(key)
		if !ok || conn.IsValid {
			continue
		}
		meta.NextAt = now
		c.resolverRecheck[key] = meta
	}
}

// compensateLowPool is work 3: while the active pool is below poolActiveFloor,
// advance the rechecks and start a fresh roster scan.
//
// It never stops the tunnel: nothing here cancels a session, resets an MTU or
// touches a stream. The recheck probes and the scan are the same operations the
// engine already runs on its own timers — this only decides WHEN.
func (c *Client) compensateLowPool(ctx context.Context, now time.Time) {
	if c == nil || c.balancer == nil || !c.successMTUChecks {
		return
	}
	if c.balancer.ValidCount() >= poolActiveFloor {
		return
	}
	if !c.lastPoolCompensationAt.IsZero() && now.Sub(c.lastPoolCompensationAt) < poolCompensationCooldown {
		return
	}
	c.lastPoolCompensationAt = now

	if c.log != nil {
		c.log.Warnf(
			"<yellow>⚠️ Active pool %d is below the floor %d: advancing rechecks and rescanning the roster</yellow>",
			c.balancer.ValidCount(),
			poolActiveFloor,
		)
	}
	// 1) recheck first: it is one probe per resolver and can bring an existing
	//    resolver back in milliseconds.
	c.advanceResolverRechecks(now)
	// 2) then a scan of the whole roster, which is what finds NEW resolvers.
	go c.scanRosterInBackground(ctx, true)
}

// runMTUProbeWorkers is runAllMTUProbeWorkers without the index bookkeeping, so
// a background scan can report each success as it happens instead of collecting
// a result channel first.
func (c *Client) runMTUProbeWorkers(
	ctx context.Context,
	uploadCaps map[string]int,
	workerCount int,
	counters *mtuScanCounters,
	includeValid bool,
	onValid func(Connection),
	onRejected func(Connection),
) {
	total := len(c.connections)
	if total == 0 {
		return
	}
	if workerCount <= 1 {
		for idx := range c.connections {
			if ctx.Err() != nil {
				return
			}
			if !includeValid && c.connections[idx].IsValid {
				continue
			}
			probed := c.probeOneInBackground(ctx, idx, total, uploadCaps, counters)
			if probed.IsValid {
				if onValid != nil {
					onValid(probed)
				}
			} else if onRejected != nil && ctx.Err() == nil {
				onRejected(probed)
			}
		}
		return
	}

	jobs := make(chan int, total)
	var wg sync.WaitGroup
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if ctx.Err() != nil {
					return
				}
				if !includeValid && c.connections[idx].IsValid {
					continue
				}
				probed := c.probeOneInBackground(ctx, idx, total, uploadCaps, counters)
				if probed.IsValid {
					if onValid != nil {
						onValid(probed)
					}
				} else if onRejected != nil && ctx.Err() == nil {
					onRejected(probed)
				}
			}
		}()
	}
	for idx := range c.connections {
		select {
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			return
		case jobs <- idx:
		}
	}
	close(jobs)
	wg.Wait()
}

// probeOneInBackground probes one roster slot without disturbing a resolver that
// is serving traffic.
//
// The probe runs on a COPY, so the live entry stays valid for the whole probe
// (the same reason startMTUProbeScan copies). The copy is merged back only when
// it succeeded or when the live entry was not valid anyway: a single failed
// background probe must never evict a resolver that is currently carrying
// packets — that decision belongs to the recheck path, which retries.
func (c *Client) probeOneInBackground(
	ctx context.Context,
	idx int,
	total int,
	uploadCaps map[string]int,
	counters *mtuScanCounters,
) Connection {
	current := c.connections[idx]
	probed := current
	c.prepareConnectionMTUScanState(&probed)
	c.runConnectionMTUTest(ctx, &probed, idx+1, total, uploadCaps[probed.Domain], counters)
	if probed.IsValid || !current.IsValid {
		c.mergeInitialMTUScanResult(mtuScanResult{index: idx, conn: probed})
		return probed
	}
	return current
}
