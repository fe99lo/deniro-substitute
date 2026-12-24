# Architecture

## 1. Why a second leg exists

Deniro's serving leg is Render (Next.js app) with data on Supabase Postgres.
That is one administrative off-switch. The Substitute leg is a second,
independently operable serving path the admin can throw at any moment —
with a different failure model: it needs no managed runtime, no paid
instance, and no shared secret with Render. It runs on any Linux machine
admin already controls.

Non-goals (deliberate): replacing Supabase Postgres, moving auth, touching
payments. Accounts, credentials, and money stay exactly where they are.

## 2. The legs

| | Render leg | Substitute leg |
| --- | --- | --- |
| Runtime | Next.js on Render | sub-gateway + N storage nodes |
| Reads | app + DB | mesh ciphertext shards + gateway cache + stale-if-error |
| Writes | app + DB | durably spooled (JSONL, fsync), replayed on recovery |
| Auth | Deniro auth stack | untouched — fail-closed passthrough |
| Cost | Render plan | electricity on hardware admin already owns |

## 3. Data plane: how an object is served

```
photo.webp (48 KiB)
  └─ CDC slice (gear rolling hash, 4 KiB avg, 1–16 KiB range)  [C++]
       └─ k data slices + m=3 Cauchy-RS parity rows over GF(256) [C++]
            └─ seal each slice: XChaCha20-Poly1305(object envelope key) [Rust]
                 └─ spread: rendezvous(object_id/index) -> node per shard
                      └─ node stores shards/<2hex>/<blake3(ciphertext)>

GET /m/product:42
  └─ gateway reads manifest (hashes, lens, node placement, envelope key)
       └─ fetch shards (any k of k+m; per-shard rendezvous fallback)
            └─ open envelopes (Poly1305 tags verify authenticity)
                 └─ if data slices missing: RS-reconstruct from parity [C++]
                      └─ concat + trim -> BLAKE3 == manifest.plain_b3
                           └─ 200, ETag=plain_b3, immutable caching
```

Properties worth stating precisely:

- **Byte-exact.** Slicing never transforms pixels; reassembly is verified
  by hash before serving. Display quality equals the origin file.
- **Tamper-evident end to end.** Nodes verify hash on write AND read; the
  gateway verifies Poly1305 tags and the final object hash. Corruption is
  reported (409/422), never silently served.
- **Crypto-shreddable.** The envelope key exists only in the gateway's
  manifest store. Tombstoning the manifest shreds the object everywhere,
  including on contributor devices that never came back online.
- **Small slices by design.** 4 KiB average shards make per-object storage
  granular, dedup-friendly (v2), and cheap to place on constrained devices.
- **Known limitation (stated, not hidden).** Gear-hash CDC is
  content-defined: on high-entropy media (JPEG/WebP/AVIF) it cuts at the
  configured target (verified: 64 KiB random → 11–15 slices, 1.7–9.8 KiB).
  On adversarial *periodic* inputs the rolling hash can cycle without
  hitting the mask, and slices cluster at the hard max (16 KiB) — slices
  stay valid and reassembly stays exact, only dedup granularity degrades.
  Correctness never depends on cut quality.

## 4. Placement: rendezvous hashing

No coordinator. Every participant computes
`weight = BLAKE3(key || node)` and agrees on the top nodes. Adding/removing
a node moves ~1/(N+1) of the keyspace. Small fleets cycle shards onto the
available nodes so a single-node demo is fully functional; larger fleets
get distinct nodes per shard (k+m distinct placements).

## 5. Control plane: signed commands + audit chains

- Admin keys are Ed25519 (`subctl keygen`). Public keys are whitelisted on
  nodes/gateway via `admin_pubkeys.txt`. The gateway ALSO has its own key
  (`sub-gateway pubkey` prints it) for issuing derived commands to nodes.
- Every command is an envelope `{cmd, ts_ms, nonce}` signed over canonical
  JSON; receivers check whitelist → signature (strict) → ±5 min skew →
  nonce replay LRU.
- Every executed command appends to a hash-chained audit log
  (`this_b3 = BLAKE3(prev_b3 | seq | ts | actor | payload_b3)`); `/audit`
  exposes it; `subctl verify-audit` re-verifies locally; the Actions
  monitor compares audit heads across nodes (divergence = alarm).
- Commands: `Ping, FlagNode, RetireNode, DrainNode, DeleteShards,
  PinShards, SwitchLeg, SpoolReplay, Ingest`.

## 6. The GitHub Actions control plane

Public repo ⇒ scheduled workflow minutes are free. The monitor:

1. reads `fleet/nodes.json` (the registry — admins edit, PR review applies),
2. pings each node's `/health`, records `fleet/state.json`,
3. opens a `fleet-degraded` issue when nodes are down; closes it on
   recovery.

This is deliberately OUT-OF-BAND: it watches from GitHub's infrastructure,
not from inside the mesh, so it stays honest when the mesh is half-dead.

## 7. Contributors (user devices)

A laptop can donate capacity with `sub-node contributor --gateway ...`:
outbound-only polling of `/internal/contributor/poll` receives signed
commands (delete/ping), so NAT devices execute admin orders without any
inbound port. v1 contributors hold extra ciphertext replicas (reads relay
through reachable nodes); read-from-contributor relays are the v2 roadmap.

## 8. Capacity model (see docs/SCALE.md for the math)

Hot catalog (top ~20% of product media) on the mesh; long tail stays on
origin. k=12 data + m=3 parity → 25% storage overhead; 3 TiB hot set needs
~3.75 TiB spread across nodes — 500 devices × 8 GiB ≈ 4 TiB. Gateway is
stateless-scale-out; nodes are commodity.

## 9. Failure semantics

| Failure | Behavior |
| --- | --- |
| origin down, origin mode | 502; cache hits still served (stale-if-error) |
| origin down, active mode | reads: mesh + cache; writes: spooled; auth/money: fail-closed 503 |
| node down | rendezvous fallback to other nodes; RS survives ≤ m lost slices |
| shard corrupt | hash mismatch on read → 409 → gateway tries another node; monitor flags |
| gateway down | direct node reads still work (`/shard/:hash`); re-deploy gateway |
| audit divergence | monitor warns; `subctl verify-audit` localizes the break |
