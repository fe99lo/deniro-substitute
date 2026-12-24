# deniro-substitute

**The Substitute leg** — a self-hostable node-mesh that keeps Deniro serving
when the Render leg is off. Built from four languages doing what each does
best: **Rust** (node + gateway services), **C++** (the slicing/parity
engine), **Python** (`subctl` admin control plane), **Linux** (systemd,
hardened units), and **GitHub Actions** (a free, out-of-band fleet monitor
on a public repo).

```mermaid
flowchart LR
    B[Buyers + Shops] --> GW
    subgraph Substitute leg
        GW[sub-gateway<br/>Rust · leg switch] --> MESH
        MESH[storage nodes<br/>Rust service · ciphertext shards] 
        CTL[subctl<br/>Python · signed commands]
        MON[GitHub Actions monitor<br/>free · out-of-band]
    end
    GW -- "origin / shadow / active" --> R[Render leg<br/>Deniro Next.js]
    MESH -- heartbeats + audit heads --> MON
    CTL -- Ed25519 envelopes --> GW
    CTL -- Ed25519 envelopes --> MESH
    R -- shadow warming --> MESH
```

## What it guarantees

| Guarantee | How |
| --- | --- |
| **Passwords and login details are never touched** | Nodes store ciphertext media shards only. Auth/payments paths are never cached, never spooled, never ingested. There is no credential store anywhere in this repo. |
| **Every Deniro function keeps working** | The gateway is a transparent proxy in `origin` mode — nothing changes for buyers. `active` mode serves reads from the mesh + cache and durably spools writes for replay. |
| **Admin can switch legs at any time** | `subctl switch --leg substitute` — one signed command, hot, reversible. |
| **Users can delete their data — provably** | Objects are sealed with a per-object XChaCha20-Poly1305 envelope key that lives only in the manifest store. Deleting the manifest (tombstone) makes every surviving ciphertext copy mathematically undecryptable: a crypto-shred. |
| **Malpractice is visible and controllable** | Every admin action is an Ed25519-signed envelope; every node executes into a hash-chained audit log; the Actions monitor diffs audit heads across nodes and opens an issue when the fleet degrades. |
| **Fast, at zero server cost** | CDC slicing (4 KiB average, "minikilobyte" shards), Cauchy Reed-Solomon parity (survive any 3 lost slices), immutable ETags (`BLAKE3`), LRU edge cache, stale-if-error. No transcoding — display quality is byte-identical to the origin file. |

## The three modes (the leg switch)

| Mode | Leg | Reads | Writes | Mesh |
| --- | --- | --- | --- | --- |
| `origin` | render | proxied (cached where configured) | proxied | idle |
| `shadow` | render-shadow | proxied | proxied | **passively warming** (media found in JSON responses is ingested) |
| `active` | **substitute** | mesh + cache first, stale-if-error | durably spooled (except fail-closed paths) | serving |

Fail-closed paths (never spooled): `/api/auth*`, `/api/payments*`,
`/api/orders*`, `/api/pesa*`, `/api/payrail`, `/api/chats*`, `/api/admin*`,
`/api/partner*`, `/api/hooks`, and more — secrets and money fail fast with a
clear error rather than sitting in a queue.

## Quickstart (2 minutes)

```bash
# 1. build + test everything (C++ engine is compiled into the Rust crates)
cargo test --workspace

# 2. run one node and the gateway locally
cargo run -p sub-node -- serve --port 7331 --data-dir ./n1 --node-id node-a --cap-mb 512
cargo run -p sub-gateway -- serve --port 8080 --mode shadow \
  --origin-url https://deniro.onrender.com --nodes node-a=http://127.0.0.1:7331

# 3. make yourself admin (keygen prints your public key)
pip install ./python
subctl keygen --out ./admin.seed
#    ... paste the public key into ./admin_pubkeys.txt next to the binaries

# 4. warm the mesh, check the fleet, switch the leg
subctl ping --nodes http://127.0.0.1:7331 --probe
subctl switch --key ./admin.seed --gateway http://127.0.0.1:8080 --leg substitute
curl -s http://127.0.0.1:8080/api/health | jq .leg   # -> "substitute"

# 5. go home
subctl switch --key ./admin.seed --gateway http://127.0.0.1:8080 --leg render
```

## Connecting to Deniro

Deniro (`fe99lo/deniro`) keeps its app on Render and its Postgres on
Supabase — **both untouched by this project**. Two integration points,
both opt-in:

1. **Media ingest** — the Deniro backend (or the shadow mode, automatically)
   feeds product/shop media into the mesh:

   ```js
   // in a Deniro route handler after an image upload:
   const env = signEnvelope(process.env.SUBSTITUTE_SEED, "Ingest", {
     url: `${APP_ORIGIN}${mediaPath}`,
     object_id: `product:${id}`,
     owner_id: String(shopOwnerId),
     media_type: "image/webp",
   });
   await fetch(`${process.env.SUBSTITUTE_GATEWAY}/admin/cmd`, {
     method: "POST",
     headers: { "content-type": "application/json" },
     body: JSON.stringify(env),
   });
   ```

2. **User deletion rights** — when a shop owner deletes their data, Deniro
   forwards one signed command; the gateway shreds every shard copy and
   drops the envelope key:

   ```js
   const env = signEnvelope(SEED, "DeleteShards", {
     hashes: [], object_id: `product:${id}`, reason: "owner requested deletion",
   });
   // ... same POST as above
   ```

## Operations

- **One-click leg switch**: this repo's Actions tab has
  **switch-leg** (workflow_dispatch): pick `leg`, the gateway URL and a
  reason — it probes the fleet first, signs the SwitchLeg command with the
  `SUB_ADMIN_SEED` repo secret, and verifies the gateway's new leg.
- **Deploy on any Linux box**: `sudo ./deploy/install.sh` (hardened systemd
  units, least privilege, ciphertext-only data dir). No database, no
  container registry, no monthly bill.
- **Fleet monitor**: `fleet/nodes.json` is the node registry; the
  `fleet-heartbeat` workflow pings every node every 15 minutes (free on a
  public repo), commits `fleet/state.json`, and opens/closes a
  `fleet-degraded` issue automatically. While only loopback/demo nodes are
  registered it idles (see `python/substitute_ctl/gate.py`).
- **Disaster drill**: RUNBOOK.md walks shadow → probe → active → rollback,
  including spool replay.

## Layout

```
cpp/slicec.{h,cpp}        C++ engine: gear-hash CDC + Cauchy RS over GF(256)
cpp/tests                 standalone C++ test harness
crates/sub-common         protocol: envelopes, audit chain, rendezvous hashing
crates/sub-slice          Rust FFI to slicec + envelope crypto + manifests
crates/sub-node           storage node (axum): shards, signed admin, audit
crates/sub-gateway        edge gateway: proxy/cache, mesh media, spool, leg switch
python/substitute_ctl     subctl CLI (signs envelopes, drives fleet)
python/tests              pytest + cross-language ed25519 fixture tests
tests/fixtures            python-generated signature fixture (verified by Rust)
deploy/                   install.sh + hardened systemd units
fleet/                    node registry + monitor state
.github/workflows         ci / fleet-heartbeat / release
```

## Honest status (v0.1)

Done and tested: engine + parity loss recovery, node store, signed command
plane, audit chains, gateway proxy/cache/stale-if-error, shadow warming,
mesh reassembly, leg switch, write spool, fail-closed paths, crypto-shred,
cross-language signing, CI, monitor workflow, release packaging, systemd
deployment.

Next (tracked in docs/SCALE.md): NAT-friendly contributor read relays,
Postgres-backed manifest mirror, multi-region gateway admission, chunk-level
dedup across re-uploads.

AGPL-3.0-or-later licensed. Built for Deniro by Felix Onkangi (fe99lo).
