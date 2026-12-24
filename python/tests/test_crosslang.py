"""Cross-language Ed25519 proof: the committed fixture was produced by
Python (PyNaCl); the Rust test suite in crates/sub-common verifies the same
fixture with ed25519-dalek. Deterministic RFC 8032 signatures make the two
implementations byte-compatible."""

import json
import os

import nacl.signing
import pytest

from substitute_ctl import commands

FIXTURE = os.path.join(
    os.path.dirname(__file__), "..", "..", "tests", "fixtures", "cross_lang_sig.json"
)


@pytest.mark.skipif(not os.path.exists(FIXTURE), reason="fixture missing")
def test_fixture_signature_verifies():
    with open(FIXTURE, "r", encoding="utf-8") as f:
        fx = json.load(f)
    vk = nacl.signing.VerifyKey(commands.from_b64(fx["pubkey_b64"]))
    vk.verify(
        commands.from_b64(fx["payload_b64"]),
        commands.from_b64(fx["sig_b64"]),
    )


@pytest.mark.skipif(not os.path.exists(FIXTURE), reason="fixture missing")
def test_python_reproduces_fixture_from_seed():
    """RFC 8032 Ed25519 is deterministic: signing the same payload with the
    same seed MUST reproduce the fixture signature exactly — proving the
    Python and Rust signers are interchangeable."""
    with open(FIXTURE, "r", encoding="utf-8") as f:
        fx = json.load(f)
    seed = commands.from_b64(fx["seed_b64"])
    sk = nacl.signing.SigningKey(seed)
    assert bytes(sk.verify_key) == commands.from_b64(fx["pubkey_b64"])
    sig = sk.sign(commands.from_b64(fx["payload_b64"])).signature
    assert sig == commands.from_b64(fx["sig_b64"])
