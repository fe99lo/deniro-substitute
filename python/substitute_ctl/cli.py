"""subctl — the admin control plane CLI.

Everything here is signed and audited: keygen, ping/probe the fleet,
flag bad nodes, switch the serving leg, ingest media, crypto-shred user
data, replay spooled writes, verify node audit chains.

  subctl keygen --out ./admin.seed
  subctl ping --fleet fleet/nodes.json --probe
  subctl switch --key ./admin.seed --gateway http://gw:8080 --leg substitute
  subctl ingest --key ./admin.seed --gateway http://gw:8080 \
      --url https://deniro.onrender.com/uploads/x.webp --object-id product:42
  subctl delete-object --key ./admin.seed --gateway http://gw:8080 \
      --object-id product:42 --reason "owner requested deletion"
"""

import argparse
import json
import sys

from . import commands, fleet


def _root_from_fleet(fleet_path: str) -> str:
    import os

    return os.path.dirname(os.path.dirname(os.path.abspath(fleet_path)))


def cmd_keygen(a):
    pub = commands.keygen(a.out)
    print(f"seed written to {a.out} (mode 0600)")
    print(f"public key (add to admin_pubkeys.txt on nodes/gateway):")
    print(pub)


def cmd_ping(a):
    root = _root_from_fleet(a.fleet)
    fl = fleet.load_fleet(root)
    urls = fleet.node_urls(fl)
    if a.nodes:
        urls = [u.rstrip("/") for u in a.nodes.split(",")]
    results = []
    for url in urls:
        entry = {"url": url}
        try:
            h = commands.http_get(f"{url}/health")
            entry.update(ok=True, node=h.get("node"), rail=h.get("rail"),
                         shards=h.get("shards"), audit_head=h.get("audit_head"))
        except Exception as e:
            entry.update(ok=False, error=str(e))
        results.append(entry)
    down = [r for r in results if not r["ok"]]
    for r in results:
        mark = "UP  " if r["ok"] else "DOWN"
        extra = f" shards={r.get('shards')}" if r["ok"] else f" ({r.get('error')})"
        print(f"[{mark}] {r['url']}{extra}")
    if a.probe:
        # integrity probe: verify the audit head exists on up nodes
        heads = {r.get("audit_head") for r in results if r["ok"]}
        divergent = len(heads) > 1
        print(f"audit heads distinct: {divergent} ({len(heads)} unique)")
        if divergent:
            print("WARNING: node audit chains diverged — investigate immediately")
    state = {"results": results, "down": len(down), "total": len(results)}
    if a.commit:
        path = fleet.write_state(root, state)
        print(f"state written: {path}")
    if down:
        sys.exit(1)
    if a.probe and divergent:
        # reachable fleet with disagreeing audit chains: fail the pre-flight
        # interlock (exit 3) so failover automation refuses to cut over
        sys.exit(3)
    sys.exit(0)


def cmd_switch(a):
    seed = commands.load_seed(a.key)
    leg = a.leg if a.leg in ("render", "substitute") else None
    if leg is None:
        print("--leg must be 'render' or 'substitute'", file=sys.stderr)
        sys.exit(2)
    env = commands.sign_envelope(seed, "SwitchLeg", {"leg": leg})
    out = commands.post_cmd(a.gateway, env)
    print(json.dumps(out, indent=2))


def cmd_ingest(a):
    seed = commands.load_seed(a.key)
    env = commands.sign_envelope(
        seed,
        "Ingest",
        {
            "url": a.url,
            "object_id": a.object_id,
            "owner_id": a.owner or "",
            "media_type": a.media_type or "",
        },
    )
    out = commands.post_cmd(a.gateway, env, timeout=120)
    print(json.dumps(out, indent=2))


def cmd_delete_object(a):
    seed = commands.load_seed(a.key)
    env = commands.sign_envelope(
        seed,
        "DeleteShards",
        {
            "hashes": [],
            "object_id": a.object_id,
            "reason": a.reason or "owner requested deletion",
        },
    )
    out = commands.post_cmd(a.gateway, env)
    print(json.dumps(out, indent=2))


def cmd_flag(a):
    seed = commands.load_seed(a.key)
    env = commands.sign_envelope(
        seed, "FlagNode", {"node": a.node, "reason": a.reason}
    )
    out = commands.post_cmd(a.gateway, env)
    print(json.dumps(out, indent=2))


def cmd_spool_replay(a):
    seed = commands.load_seed(a.key)
    env = commands.sign_envelope(seed, "SpoolReplay", None)
    out = commands.post_cmd(a.gateway, env)
    print(json.dumps(out, indent=2))


def cmd_status(a):
    h = commands.http_get(f"{a.gateway.rstrip('/')}/api/health")
    print(json.dumps(h, indent=2))
    try:
        f = commands.http_get(f"{a.gateway.rstrip('/')}/internal/fleet/status")
        print(json.dumps(f, indent=2))
    except Exception as e:
        print(f"(fleet status unavailable: {e})")


def cmd_verify_audit(a):
    """Fetch a node's audit chain and verify hash linkage locally."""
    import binascii

    try:
        import nacl.signing  # noqa: F401  (documented dependency)
    except ImportError:
        pass
    data = commands.http_get(f"{a.node.rstrip('/')}/audit")
    entries = data.get("entries", [])
    entries = list(reversed(entries))  # API returns newest first
    prev = "b3:genesis"
    ok = True
    import blake3

    for e in entries:
        body = f"{e['seq']}|{e['ts_ms']}|{e['actor']}|{e['payload_b3']}|{e['prev_b3']}"
        want = blake3.blake3(body.encode()).hexdigest()
        if e["prev_b3"] != prev or e["this_b3"] != want:
            print(f"BROKEN at seq={e['seq']}")
            ok = False
            break
        prev = e["this_b3"]
    print(f"chain verified: {ok} ({len(entries)} entries, head={data.get('head')})")
    sys.exit(0 if ok else 1)


def main(argv=None):
    p = argparse.ArgumentParser(prog="subctl", description="Deniro Substitute admin CLI")
    sub = p.add_subparsers(dest="cmd", required=True)

    kg = sub.add_parser("keygen", help="generate an admin Ed25519 seed")
    kg.add_argument("--out", default="./admin.seed")
    kg.set_defaults(fn=cmd_keygen)

    pg = sub.add_parser("ping", help="ping every node (optionally commit state)")
    pg.add_argument("--fleet", default="fleet/nodes.json")
    pg.add_argument("--nodes", default=None, help="comma separated node urls (overrides fleet)")
    pg.add_argument("--probe", action="store_true", help="compare audit heads for divergence")
    pg.add_argument("--commit", action="store_true", help="write fleet/state.json")
    pg.set_defaults(fn=cmd_ping)

    sw = sub.add_parser("switch", help="switch the serving leg")
    sw.add_argument("--key", required=True)
    sw.add_argument("--gateway", required=True)
    sw.add_argument("--leg", required=True, choices=["render", "substitute"])
    sw.set_defaults(fn=cmd_switch)

    ing = sub.add_parser("ingest", help="fetch+slice+seal+spread a media URL")
    ing.add_argument("--key", required=True)
    ing.add_argument("--gateway", required=True)
    ing.add_argument("--url", required=True)
    ing.add_argument("--object-id", required=True)
    ing.add_argument("--owner", default="")
    ing.add_argument("--media-type", default="")
    ing.set_defaults(fn=cmd_ingest)

    dl = sub.add_parser("delete-object", help="crypto-shred an object from the mesh")
    dl.add_argument("--key", required=True)
    dl.add_argument("--gateway", required=True)
    dl.add_argument("--object-id", required=True)
    dl.add_argument("--reason", default="owner requested deletion")
    dl.set_defaults(fn=cmd_delete_object)

    fl = sub.add_parser("flag", help="flag a node for malpractice")
    fl.add_argument("--key", required=True)
    fl.add_argument("--gateway", required=True)
    fl.add_argument("--node", required=True)
    fl.add_argument("--reason", required=True)
    fl.set_defaults(fn=cmd_flag)

    sp = sub.add_parser("spool-replay", help="replay spooled writes to the origin")
    sp.add_argument("--key", required=True)
    sp.add_argument("--gateway", required=True)
    sp.set_defaults(fn=cmd_spool_replay)

    st = sub.add_parser("status", help="gateway + fleet status")
    st.add_argument("--gateway", required=True)
    st.set_defaults(fn=cmd_status)

    va = sub.add_parser("verify-audit", help="verify a node's audit chain locally")
    va.add_argument("--node", required=True)
    va.set_defaults(fn=cmd_verify_audit)

    args = p.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
