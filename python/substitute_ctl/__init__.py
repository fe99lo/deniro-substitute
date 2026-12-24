"""substitute_ctl — admin control plane for the Deniro Substitute leg.

subctl signs Ed25519 command envelopes exactly like the Rust gateway
expects (canonical payload = JSON of {cmd, ts_ms, nonce}) and drives
nodes/gateways over plain HTTP. Cross-language signature compatibility is
proven by the committed fixture in tests/fixtures/cross_lang_sig.json.
"""

__version__ = "0.1.0"
