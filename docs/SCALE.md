# Scale: the honest math

## What "serve a million users" decomposes into

A million users do not mean a million unique gigabytes. The read pattern of
an e-commerce catalog is steeply skewed: a small hot set of products/media
absorbs most reads. The Substitute mesh is sized for the **hot set**; the
long tail stays on origin (Render/Supabase/CDN), and the gateway only
redirects hot objects into the mesh.

## Storage math (defaults: k data slices as produced by CDC, m=3 parity)

Assume the hot set is the top 20% of product media:

| Hot set media | Sliced+parity (×(1+3/k̄)) | Nodes needed @ 8 GiB usable |
| --- | --- | --- |
| 30 GiB | ~35 GiB (k̄≈24 slices) | 5 |
| 300 GiB | ~340 GiB | 44 |
| 1 TiB | ~1.13 TiB | 145 |
| 3 TiB | ~3.4 TiB | 430 |

(Dedup across re-uploads — v2 — typically removes 10–30% for media that
gets re-exported; not counted above.)

Key point: a fleet of **a few hundred contributor devices** — phones-in-use
excluded, laptops with 8 GiB caps — carries a 3 TiB hot set. No datacenter.

## Read path math

- Shards are 1–16 KiB, content-addressed, immutable ⇒ perfect CDN/HTTP
  cache keys (`ETag: BLAKE3`, `immutable`). An edge/CDN in front of the
  gateway collapses fan-out; the origin never sees hot traffic.
- Gateway LRU (default 50k entries ≈ 200–400 MB) absorbs the top-of-hot-set
  fully; stale-if-error keeps serving during origin brownouts.
- Reassembly cost: fetching k≈24 shards of 4 KiB ≈ 96 KiB transfer; the C++
  RS reconstruct for ≤3 lost slices is micro-seconds at these sizes.
- Node fan-in: 1M users browsing at a sustained 2k reads/sec of catalog
  objects ≈ 100–200 MB/s aggregate — comfortably inside what 100+ nodes
  with 8 GiB each and ordinary home upload links (≥20 Mbps up) provide for
  the hot set (reads spread by rendezvous; each node serves ~1/N of keys).

## What is genuinely unproven at v0.1 (stated plainly)

- No production traffic has run through the mesh yet; the numbers above are
  design math, not load-test results.
- Contributors behind NAT cannot yet serve reads directly (control channel
  is pull-based; read relaying is the v2 roadmap item).
- The gateway is single-process, single-host today: stateless horizontally,
  but admission across regions needs real work (routing, consistency of
  the manifest store).
- Manifest store is filesystem-backed: correct for one gateway host; the
  Postgres-backed mirror (Supabase read-only role) is the planned HA path.

## Load-testing plan (so the next iteration is honest, not aspirational)

1. `cargo run -p sub-slice -- selftest` + engine bench on target hardware
   (CDC throughput, RS encode/reconstruct per 1 MiB).
2. Synthetic fleet: 50 in-process nodes (CI hosts or one beefy box), ingest
   a 50k-object synthetic catalog, drive 10k rps through the gateway with
   `vegeta`/`wrk`, record p50/p95/p99 by object temperature.
3. Chaos: kill 10% of nodes mid-run; assert ≤ m-parity loss recovery and
   zero failed reads for objects with ≥k survivors.
