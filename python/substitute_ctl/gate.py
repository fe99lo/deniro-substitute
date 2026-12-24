"""Monitor gate for the fleet-heartbeat workflow.

Prints "yes" when fleet/nodes.json registers at least one publicly
routable node, "no" when only loopback/private (demo) nodes exist.
The workflow idles on "no" so a fresh checkout does not look like an
outage.
"""

import ipaddress
import json
import sys
from urllib.parse import urlparse


def node_hosts(fleet_path: str) -> list:
    with open(fleet_path, "r", encoding="utf-8") as f:
        d = json.load(f)
    return [urlparse(n.get("url", "")).hostname or "" for n in d.get("nodes", [])]


def _routable(host: str) -> bool:
    if not host or host.lower() == "localhost":
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return True  # DNS name: assume routable, Actions will report if not
    return not (
        ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_unspecified
    )


def has_routable(hosts: list) -> bool:
    return any(_routable(h) for h in hosts)


def main() -> None:
    fleet_path = sys.argv[1] if len(sys.argv) > 1 else "fleet/nodes.json"
    print("yes" if has_routable(node_hosts(fleet_path)) else "no")


if __name__ == "__main__":
    main()
