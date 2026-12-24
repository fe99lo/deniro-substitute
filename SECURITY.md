# Security model

## Prime directive

**The Substitute leg never stores, caches, spools, or transmits user
passwords or login material.** There is no credential store in this
codebase. Login/auth flows are fail-closed on the active leg (503, not
queued), and are never cached in any mode.

## Threat model

| Threat | Defense |
| --- | --- |
| Node disk seized / device stolen | Nodes hold only XChaCha20-Poly1305 ciphertext. Envelope keys never leave the gateway manifest store. |
| Node serves tampered shards | BLAKE3 verified on write and read; gateway re-verifies Poly1305 + object hash; 409/422 instead of silent corruption. |
| Rogue "admin" sends commands | Ed25519 strict verification against a pubkey whitelist; ±5 min timestamp window; nonce replay LRU; every execution lands in a hash-chained audit log. |
| Shared-key collision (the 2026-11-21 `ADMIN_KEY`/partner-key incident in Deniro) | No shared admin secret exists anywhere in Substitute. Admin power = holding a private key whose public half is whitelisted. Keys can't collide into admin authority by accident. |
| Gateway compromised | Blast radius: manifest store + cache. Envelope keys live there, so gateway hosts must be admin-hardened (systemd units ship with strict sandboxing). Node shards still require the keys. |
| Spool abuse during outage | Spool is capped to sane body sizes (8 MiB), never accepts auth/payment/order paths, and is replayed only by a signed `SpoolReplay`. |
| Monitor tampering | The Actions monitor is read-only against nodes; it holds no keys. Its only write power is `fleet/state.json` + issues, both auditable in git history. |
| Replay of admin commands | per-receiver nonce LRU (10k) + timestamp skew. |

## Crypto choices

- **BLAKE3** — content addressing, ETags, audit chain, nonce derivation.
- **Ed25519 (ed25519-dalek / PyNaCl, RFC 8032 deterministic)** — command
  envelopes; cross-language compatibility proven by a committed fixture
  (Python signs, Rust verifies and reproduces, and vice versa).
- **XChaCha20-Poly1305** — per-object envelope encryption of every slice
  (data and parity). Deterministic per-(object,index) nonces derived via
  BLAKE3 are unique under a fresh per-object key; the key is generated once
  at ingest with OS randomness and never reused across objects.

## Deletion rights (the engineering answer to "users can delete their data")

1. Owner (via Deniro backend or subctl) signs `DeleteShards {object_id}`.
2. Gateway resolves the manifest, sends signed deletes to every node that
   holds a copy, **tombstones the manifest — the envelope key is destroyed**.
3. Every surviving ciphertext copy (including offline contributor devices)
   is now undecryptable by anyone, forever. The tombstone itself is
   evidence the deletion happened.

This is stronger than "rm the file": it deletes from devices you don't
control.

## Key hygiene for operators

- `subctl keygen` writes seeds with mode 0600. Back seeds up offline (e.g.,
  printed or in a password manager); they are the admin identity.
- Rotate by adding the new pubkey to `admin_pubkeys.txt`, then removing the
  old line after the cutover. Rotation is a one-line git-style change.
- Never reuse an admin seed for anything else — including other Deniro
  tooling — precisely to avoid the key-collision class of incident that
  motivated this design.
- `gateway.key` (auto-generated) authorizes the gateway to command nodes;
  it lives in the gateway data dir. Treat that directory as root-protected.

## What we deliberately do NOT do in v1

- No TLS termination inside the components — terminate at your edge (Caddy,
  nginx, Cloudflare). Loopback/LAN deployments are the default.
- No mTLS between gateway and nodes yet (bearer token + signed commands
  today; mTLS on the roadmap).
- No rate limiting at the gateway yet — put it at the edge for now.
