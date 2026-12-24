"""Command envelope signing and HTTP transport.

The envelope format matches crates/sub-common/src/cmd.rs byte-for-byte:
    {"cmd": {"op": "...", "args": {...}},
     "ts_ms": <int>, "nonce": "<hex128>",
     "pubkey_hex": "<hex64>", "sig_hex": "<hex128>"}

Signature covers the canonical JSON of {"cmd": ..., "ts_ms": ..., "nonce": ...}
— struct field order in Rust gives a deterministic byte string, and
serde_json emits struct fields in declaration order, which the helper below
mirrors (cmd, ts_ms, nonce).
"""

import base64
import binascii
import json
import os
import secrets
import time

import nacl.signing

DEFAULT_SKEW_MS = 5 * 60 * 1000


class SubctlError(RuntimeError):
    pass


def load_seed(seed_path: str) -> bytes:
    """Load a 32-byte Ed25519 seed from a hex file."""
    with open(seed_path, "r", encoding="utf-8") as f:
        hexs = f.read().strip()
    try:
        seed = binascii.unhexlify(hexs)
    except binascii.Error as e:
        raise SubctlError(f"{seed_path}: not hex: {e}") from e
    if len(seed) != 32:
        raise SubctlError(f"{seed_path}: seed must be 32 bytes")
    return seed


def keygen(out_path: str) -> str:
    """Generate a seed file (0600) and return its public key hex."""
    seed = secrets.token_bytes(32)
    sk = nacl.signing.SigningKey(seed)
    pub = bytes(sk.verify_key).hex()
    fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(seed.hex())
    os.chmod(out_path, 0o600)
    return pub


def sign_envelope(seed: bytes, op: str, args: dict | None = None) -> dict:
    """Build a signed command envelope (same wire format as Rust)."""
    sk = nacl.signing.SigningKey(seed)
    cmd = {"op": op}
    if args is not None:
        cmd["args"] = args
    ts_ms = int(time.time() * 1000)
    nonce = secrets.token_hex(16)
    # Field order matters: serde serializes SigPayload as {cmd, ts_ms, nonce}.
    payload = json.dumps(
        {"cmd": cmd, "ts_ms": ts_ms, "nonce": nonce},
        separators=(",", ":"),
    ).encode("utf-8")
    sig = sk.sign(payload).signature
    return {
        "cmd": cmd,
        "ts_ms": ts_ms,
        "nonce": nonce,
        "pubkey_hex": bytes(sk.verify_key).hex(),
        "sig_hex": sig.hex(),
    }


def verify_envelope(envelope: dict) -> str:
    """Verify an envelope (offline check used by tests and audits).

    Returns the op name on success, raises SubctlError otherwise.
    """
    try:
        vk = nacl.signing.VerifyKey(
            binascii.unhexlify(envelope["pubkey_hex"])
        )
        cmd = envelope["cmd"]
        payload = json.dumps(
            {"cmd": cmd, "ts_ms": envelope["ts_ms"], "nonce": envelope["nonce"]},
            separators=(",", ":"),
        ).encode("utf-8")
        vk.verify(payload, binascii.unhexlify(envelope["sig_hex"]))
        now = int(time.time() * 1000)
        drift = abs(now - envelope["ts_ms"])
        if drift > DEFAULT_SKEW_MS:
            raise SubctlError(f"timestamp drift {drift} ms exceeds skew")
        return cmd["op"]
    except KeyError as e:
        raise SubctlError(f"envelope missing field {e}") from e
    except nacl.exceptions.BadSignatureError as e:
        raise SubctlError("signature invalid") from e


def post_cmd(url: str, envelope: dict, timeout: int = 30) -> dict:
    import requests

    resp = requests.post(
        f"{url.rstrip('/')}/admin/cmd",
        json=envelope,
        timeout=timeout,
    )
    if resp.status_code >= 400:
        raise SubctlError(f"{url} -> {resp.status_code}: {resp.text[:300]}")
    return resp.json()


def http_get(url: str, timeout: int = 10) -> dict:
    import requests

    resp = requests.get(url, timeout=timeout)
    if resp.status_code >= 400:
        raise SubctlError(f"{url} -> {resp.status_code}")
    return resp.json()


def to_b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def from_b64(s: str) -> bytes:
    return base64.b64decode(s)
