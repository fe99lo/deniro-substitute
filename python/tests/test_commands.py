"""Unit tests for envelope signing, verification, and spool semantics."""

import json
import secrets
import time

import nacl.signing
import pytest

from substitute_ctl import commands


def test_keygen_writes_0600_and_valid_pubkey(tmp_path):
    out = tmp_path / "admin.seed"
    pub = commands.keygen(str(out))
    assert len(pub) == 64
    seed = commands.load_seed(str(out))
    sk = nacl.signing.SigningKey(seed)
    assert bytes(sk.verify_key).hex() == pub
    import os
    assert oct(os.stat(out).st_mode & 0o777) == "0o600"


def test_envelope_roundtrip_and_reject():
    seed = secrets.token_bytes(32)
    env = commands.sign_envelope(seed, "SwitchLeg", {"leg": "substitute"})
    assert commands.verify_envelope(env) == "SwitchLeg"

    # tamper with the args -> signature must fail
    bad = dict(env)
    bad["cmd"] = {"op": "SwitchLeg", "args": {"leg": "render"}}
    with pytest.raises(commands.SubctlError):
        commands.verify_envelope(bad)

    # tamper with the pubkey -> signature must fail
    bad2 = dict(env)
    bad2["pubkey_hex"] = "00" * 32
    with pytest.raises(commands.SubctlError):
        commands.verify_envelope(bad2)


def test_stale_envelope_rejected():
    seed = secrets.token_bytes(32)
    env = commands.sign_envelope(seed, "Ping", None)
    env["ts_ms"] = int(time.time() * 1000) - 10 * 60 * 1000
    with pytest.raises(commands.SubctlError):
        commands.verify_envelope(env)


def test_payload_shape_matches_rust():
    """Rust's SigPayload serializes as {"cmd":...,"ts_ms":...,"nonce":...}
    with compact separators; our payload must be byte-compatible."""
    seed = secrets.token_bytes(32)
    env = commands.sign_envelope(seed, "Ping", None)
    payload = json.dumps(
        {"cmd": env["cmd"], "ts_ms": env["ts_ms"], "nonce": env["nonce"]},
        separators=(",", ":"),
    ).encode()
    vk = nacl.signing.VerifyKey(bytes.fromhex(env["pubkey_hex"]))
    vk.verify(payload, bytes.fromhex(env["sig_hex"]))  # raises if mismatch
