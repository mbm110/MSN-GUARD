package client

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

const resolverRuntimeStateHeartbeatInterval = 30 * time.Second

// finalizeValidResolvers selects what the session runs with.
//
// 3.4.84 (work 1): the pair it returns is no longer the MINIMUM of the pool. That
// minimum is what pinned every session to the weakest resolver's numbers — the
// field logs show 125/320 on every connect while the pool held resolvers far
// above it. choosePoolMTU returns the highest value a full early-start cohort
// supports, so one bad resolver can no longer decide for everybody, and a size
// that too few resolvers could carry is never advertised.
func (c *Client) finalizeValidResolvers(validConns []Connection) ([]Connection, int, int, int) {
	if c == nil {
		return nil, 0, 0, 0
	}

	c.balancer.RefreshValidConnections()
	valid, _, _, _ := summarizeValidMTUConnections(c.connections)
	// 3.4.92: the cohort, not the early-start target. How long the session waits
	// for healthy resolvers is the user's setting and has no business deciding
	// how large a download the pool may announce — reading it here made 40 worse
	// than 8 (field log: 320 on a pool whose eighth largest is 3288).
	need := c.poolMTUCohortCount(len(valid))
	// Upload: the LARGEST the pool can do. Fragments are routed per resolver
	// (resolverCanCarryPayload, at the point a fragment is handed to a resolver),
	// so a size only the big resolvers can carry is never forced onto a small one
	// — the small one simply does not get that packet.
	uploadMTU := choosePoolMTU(valid, 1, false)
	// Download: one value for the whole session, because the server fragments
	// every response at the download MTU the client announces at session init
	// (internal/udpserver/session.go, NewStreamServer). It must therefore be a
	// size a full cohort can carry, or the responses are lost on the small paths.
	downloadMTU := choosePoolMTU(valid, need, true)
	uploadChars := 0
	if uploadMTU > 0 {
		uploadChars = c.encodedCharsForPayload(uploadMTU)
	}
	c.logResolverRuntimeState()
	return validConns, uploadMTU, downloadMTU, uploadChars
}

func (c *Client) logResolverRuntimeState() {
	if c == nil || c.log == nil {
		return
	}
	active, standby, valid := c.resolverRuntimeSnapshot()
	line := c.resolverRuntimeStateLogLine(active, standby, valid)
	if !c.shouldEmitResolverRuntimeState(line, c.now()) {
		return
	}
	c.log.Machinef("%s", line)
}

func (c *Client) resolverRuntimeStateLogLine(active []string, standby []string, valid []string) string {
	return fmt.Sprintf(
		"WD_RESOLVERS active=%s standby=%s valid=%s",
		formatResolverRuntimeList(active),
		formatResolverRuntimeList(standby),
		formatResolverRuntimeList(valid),
	)
}

func (c *Client) shouldEmitResolverRuntimeState(line string, now time.Time) bool {
	if c == nil || line == "" {
		return false
	}
	c.resolverRuntimeLogMu.Lock()
	defer c.resolverRuntimeLogMu.Unlock()

	isHeartbeatDue := c.lastResolverRuntimeLogAt.IsZero() ||
		now.Sub(c.lastResolverRuntimeLogAt) >= resolverRuntimeStateHeartbeatInterval
	if line == c.lastResolverRuntimeLog && !isHeartbeatDue {
		return false
	}

	c.lastResolverRuntimeLog = line
	c.lastResolverRuntimeLogAt = now
	return true
}

func (c *Client) resolverRuntimeSnapshot() (active []string, standby []string, valid []string) {
	if c == nil {
		return nil, nil, nil
	}
	active = make([]string, 0, len(c.connections))
	valid = make([]string, 0, len(c.connections))

	for _, conn := range c.connections {
		if conn.Key == "" || conn.ResolverLabel == "" {
			continue
		}
		if conn.UploadMTUBytes > 0 && conn.DownloadMTUBytes > 0 {
			valid = append(valid, conn.ResolverLabel)
		}
		if conn.IsValid {
			active = append(active, conn.ResolverLabel)
		}
	}

	slices.Sort(active)
	slices.Sort(valid)
	return active, nil, valid
}

func formatResolverRuntimeList(values []string) string {
	if len(values) == 0 {
		return "-"
	}
	return strings.Join(values, ",")
}
