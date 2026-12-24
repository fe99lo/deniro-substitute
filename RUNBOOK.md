# Runbook — operating the Substitute leg

All admin commands assume: `pip install ./python` and an admin seed from
`subctl keygen`, with its public key whitelisted on the gateway
(`admin_pubkeys.txt` in the gateway data dir or as configured).

## Daily / weekly

```bash
# fleet status (ping + audit-head divergence probe)
subctl ping --fleet fleet/nodes.json --probe

# gateway + mesh status
subctl status --gateway https://gw.example.com

# verify one node's audit chain locally
subctl verify-audit --node http://node-a.example.com:7331
```

The scheduled `fleet-heartbeat` workflow does 1–3 automatically every 15
minutes and opens a `fleet-degraded` issue if anything is down.

## Ingest product media

```bash
subctl ingest --key admin.seed --gateway https://gw.example.com \
  --url https://deniro.onrender.com/uploads/products/abc.webp \
  --object-id product:1234 --owner shop:77
# ingest is idempotent per object_id; the gateway pins shards on nodes
```

Shadow mode does this automatically for media it sees in cached JSON
responses (bounded at 8 per response, dedup by URL hash).

## The failover drill (practice this BEFORE you need it)

1. **Warm** — keep the gateway in `shadow` for a day of normal traffic:
   ```bash
   subctl switch --key admin.seed --gateway https://gw --leg render   # origin mode
   # (shadow mode is set at gateway boot via SUB_MODE=shadow, or pre-set in the env file)
   ```
2. **Probe** — all green?
   ```bash
   subctl ping --fleet fleet/nodes.json --probe
   # exit 0 = all nodes up, audit heads aligned
   # exit 1 = a node is down; exit 3 = audit-head divergence -> do NOT cut over
   ```
3. **Cut over** (Render off / on fire):
   ```bash
   subctl switch --key admin.seed --gateway https://gw --leg substitute
   curl -s https://gw.example.com/api/health | jq '.leg, .nodes'   # "substitute", up>=2
   ```
   Or with zero local tooling — **one click in the GitHub UI**: this repo →
   Actions → **switch-leg** → Run workflow (leg = substitute, gateway
   URL, reason). It runs the same probe as an interlock, signs with the
   `SUB_ADMIN_SEED` secret, and fails closed if anything is off.
   Buyers now read catalog + media from the mesh. Writes return 503 with
   `spooled: true` and a spool id. Auth/payments/orders fail closed.
4. **Recovery** — when Render is healthy again:
   ```bash
   subctl switch --key admin.seed --gateway https://gw --leg render
   subctl spool-replay --key admin.seed --gateway https://gw
   subctl status --gateway https://gw   # spool_len should hit 0
   ```

## Handling a flagged node

```bash
# suspicion: corrupt shards, refusing deletes, weird health
subctl flag --key admin.seed --gateway https://gw \
  --node node-b --reason "serving corrupt shards (409 on 3 reads)"

# get its storage back / retire it
subctl switch doesn't touch nodes; retire = drain + manual rebuild:
#   on the node host: systemctl stop substitute-node
#   data dir is ciphertext-only: safe to archive or wipe
#   fleet/nodes.json: remove the node via PR (monitor stops pinging it)
```

## User deletion requests

```bash
subctl delete-object --key admin.seed --gateway https://gw \
  --object-id product:1234 --reason "owner requested deletion"
# -> manifest tombstoned, envelope key dropped, deletes sent to all holders
```

Deniro backend integration forwards the same signed command; the tombstone
is the auditable proof of deletion.

## Node registration (fleet membership)

1. Deploy on the new host: `sudo ./deploy/install.sh`.
2. Copy the gateway pubkey (logged at gateway boot) and your admin pubkey
   into `/etc/substitute/admin_pubkeys.txt` there.
3. Add the node to `fleet/nodes.json` via PR; the monitor picks it up.
4. Restart the gateway with the node in `SUB_NODES` (rendezvous places new
   shards; existing placements are recorded in manifests and still resolve).

## Backups that matter

- **Manifest store** (`/var/lib/substitute/gateway/manifests/`) — contains
  envelope keys; back it up ENCRYPTED (e.g. `age`/`gpg`) to admin storage.
  Without it, mesh ciphertext is unreadable; with it, everything restores.
- Node data dirs are expendable — RS parity + re-ingest rebuild them.
- Gateway `gateway.key` — back up with the manifests.

## Rollback story (worst case)

Everything here is reversible: `subctl switch --leg render` returns all
traffic to Render instantly. The mesh never holds the only copy until you
drop the origin yourself. Keep Render billed until the drill has passed in
production.
