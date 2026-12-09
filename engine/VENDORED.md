# The StormDNS engine, vendored and forked

MSN-GUARD's DNS transport is the StormDNS client — a fork of
masterking32/MasterDnsVPN, both MIT. This directory is that client's source,
taken at the pinned commit below, with MSN-GUARD's own changes on top.

- Upstream: https://github.com/iampedii/StormDNS
- Pinned commit: **74385bc9854d4f4aab9cb7d78dc8c90de75860bd** ("stormdns tuning: auto tune ranges")
- Licence: MIT (see `LICENSE` in this directory)
- Built by: `.github/workflows/masterdns-binary.yml` → `libstormdns.so` for
  arm64-v8a and armeabi-v7a, then committed to `app/src/main/jniLibs/`.

Until 3.4.83 the workflow cloned this commit and deployed the stock client with
**no source modification**. From 3.4.84 that is no longer true: the MTU logic is
forked, because the behaviour the field logs showed (a session pinned to a
320-byte download MTU, and only the 128 cached resolvers ever tested) is in this
source and could not be fixed from the app side.

WhiteDNS still runs the untouched engine. The two clients are therefore no longer
the same binary, and a change here does not travel to WhiteDNS unless it is
carried over deliberately.

## What changed, and why

All of it is client-side. **Nothing on the wire changed**: the session-init frame,
the packet layout, the fragment framing, the compression negotiation and the MTU
probe exchange are byte-for-byte what the stock client sends, so the engine still
speaks to the user's own server, a public WhiteDNS server, or any other
MasterDnsVPN-speaking server.

### 1. Per-resolver MTU instead of one synced minimum

Before: `finalizeValidResolvers` returned the **minimum** upload/download MTU over
the whole valid pool, and `applySyncedMTUState` stored it in
`syncedUploadMTU`/`syncedDownloadMTU`. Those two numbers were then used for
everything: packet fragmentation (`fragmentPayload`), the background activation
gate, and the health rechecks. One resolver that measured 320 pinned the entire
session to 320 — the "320 lock" in the field logs (125/320 on every connect).

After:

- `mtu_pool.go` (new) — `choosePoolMTU` picks the session's numbers from the
  pool's capability rather than its weakest member. **Download** = the highest
  value that at least eight valid resolvers support (eight is the engine's own
  early-start cohort, `initialMTUEarlyStartTarget` = max(uploadSetup,
  downloadSetup) = max(4, 8)); **upload** = the largest the pool can do.
- `async_runtime.go` — when a fragment is handed to a resolver, it is only sent if
  that resolver's own measured upload MTU can carry it (`resolverCanCarryPayload`).
  A small resolver keeps carrying the small packets and stops holding the big ones
  hostage.
- `mtu.go` — `shouldActivateBackgroundMTUConnection` judges each resolver on its own
  measurement (both directions > 0), not against the session value.
- `resolver_health.go` — the recheck probes a resolver at **its own** MTU, and
  `applyRecheckedResolverMTU` puts it back with its own numbers instead of
  stamping the session pair onto it.

Why the download side is a single number and not truly per-resolver: the server
fragments every response at the download MTU the client announces once at session
init (`internal/udpserver/session.go`, `applyMTUFromSessionInit` →
`NewStreamServer`), and it cannot know which resolver will carry the next query.
Making it per-resolver would need a server change, which would break every
existing server — out of scope by explicit instruction. The cohort rule is the
client-side answer: the session runs at a size eight resolvers can carry, so a
minority of small resolvers can no longer decide for everybody.

### 2. A pool floor with compensation

`mtu_pool.go` — `compensateLowPool` runs from the resolver-health loop. While the
active pool is below `poolActiveFloor` (8), it moves every inactive resolver's
recheck deadline to *now* and starts a fresh roster scan, with a 45 s cooldown so
a genuinely thin network does not pile scans on top of each other. It never stops
the tunnel: no stream, session or MTU state is touched.

### 3. The full roster in the background

Before: `BootstrapFromLogs` **replaced** the resolver list with the cached entries,
so the other ~7,500 resolvers were not in the client at all and the field log's
`total=128` was a complete scan of a truncated list.

After:

- `client.go` — `BootstrapFromLogs` keeps the caller's full roster and only
  pre-fills MTUs for the cached entries.
- `mtu.go` — `applyPreknownMTUsFromLog` starts from the cache; if the cache cannot
  produce a full cohort it scans the whole roster immediately instead of opening a
  thin session; otherwise it starts a **background scan of the whole roster** while
  the session already carries traffic. `LOG_BASED_MTU_VERIFY` now decides only
  whether that sweep re-probes the cached resolvers too (verify) or just the ones
  the cache never covered (discover).
- `mtu_pool.go` — `scanRosterInBackground` probes each connection on a **copy** and
  merges the result afterwards, so a resolver that is carrying traffic is never
  marked invalid mid-probe. A failed background probe never evicts a resolver that
  is currently valid; that decision belongs to the recheck path.

## Files touched

| File | Change |
|---|---|
| `internal/client/mtu_pool.go` | new — cohort MTU, routing guard, pool floor, background scan |
| `internal/client/mtu_pool_test.go` | new — tests for the three rules |
| `internal/client/client.go` | full roster kept in `BootstrapFromLogs`; cached boot always starts from the cache; two new fields |
| `internal/client/resolver_runtime_state.go` | `finalizeValidResolvers` returns the cohort values |
| `internal/client/mtu.go` | per-resolver activation gate; cache shortfall → full scan; background scan kick-off |
| `internal/client/resolver_health.go` | per-resolver recheck MTU; own MTU restored on reactivation; pool floor hooked into the health loop |
| `internal/client/async_runtime.go` | fragment routed only to a resolver that can carry it |

Everything else is upstream at the pinned commit, unmodified.
