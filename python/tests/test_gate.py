"""Tests for the monitor gate (publicly routable node detection)."""

import json

from substitute_ctl import gate


def _write(tmp_path, nodes):
    p = tmp_path / "nodes.json"
    p.write_text(json.dumps({"nodes": nodes}), encoding="utf-8")
    return str(p)


def test_loopback_only_is_not_routable(tmp_path):
    p = _write(tmp_path, [{"id": "demo", "url": "http://127.0.0.1:7331"}])
    assert gate.has_routable(gate.node_hosts(p)) is False


def test_localhost_and_private_ranges(tmp_path):
    p = _write(tmp_path, [
        {"id": "a", "url": "http://localhost:7331"},
        {"id": "b", "url": "http://192.168.1.10:7331"},
        {"id": "c", "url": "http://10.0.0.5:7331"},
    ])
    assert gate.has_routable(gate.node_hosts(p)) is False


def test_public_ip_and_dns_names(tmp_path):
    p = _write(tmp_path, [
        {"id": "a", "url": "http://node-a.example.com:7331"},
        {"id": "b", "url": "http://102.89.44.10:7331"},
    ])
    assert gate.has_routable(gate.node_hosts(p)) is True


def test_empty_registry(tmp_path):
    p = _write(tmp_path, [])
    assert gate.has_routable(gate.node_hosts(p)) is False
