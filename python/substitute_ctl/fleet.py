"""Fleet state helpers: node registry + monitor state (fleet/*.json)."""

import json
import os
import time


def load_fleet(repo_root: str) -> dict:
    path = os.path.join(repo_root, "fleet", "nodes.json")
    if not os.path.exists(path):
        path = os.path.join(repo_root, "fleet", "nodes.example.json")
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def node_urls(fleet: dict) -> list[str]:
    return [n["url"].rstrip("/") for n in fleet.get("nodes", [])]


def gateway_urls(fleet: dict) -> list[str]:
    return [g["url"].rstrip("/") for g in fleet.get("gateways", [])]


def write_state(repo_root: str, state: dict) -> str:
    path = os.path.join(repo_root, "fleet", "state.json")
    state = dict(state)
    state["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with open(path, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2, sort_keys=True)
        f.write("\n")
    return path
