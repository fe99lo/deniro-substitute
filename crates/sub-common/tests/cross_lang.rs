//! Cross-language Ed25519 verification: the committed fixture
//! (tests/fixtures/cross_lang_sig.json) was produced by Python/PyNaCl.
//! This test proves ed25519-dalek verifies Python signatures byte-for-byte,
//! and that Rust signing from the same seed reproduces them (RFC 8032
//! deterministic signatures).

use base64::Engine;
use ed25519_dalek::Signer;

#[derive(serde::Deserialize)]
struct Fixture {
    seed_b64: String,
    pubkey_b64: String,
    payload_b64: String,
    sig_b64: String,
}

fn fixture() -> Fixture {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/fixtures/cross_lang_sig.json"
    );
    let raw = std::fs::read_to_string(path)
        .expect("cross_lang_sig.json fixture missing");
    serde_json::from_str(&raw).expect("fixture json")
}

fn b64(s: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .expect("b64")
}

#[test]
fn python_signature_verifies_with_dalek() {
    let fx = fixture();
    let pk: [u8; 32] = b64(&fx.pubkey_b64).try_into().unwrap();
    let sig: [u8; 64] = b64(&fx.sig_b64).try_into().unwrap();
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk).unwrap();
    let sig = ed25519_dalek::Signature::from_bytes(&sig);
    vk.verify_strict(&b64(&fx.payload_b64), &sig)
        .expect("python-made signature must verify in rust");
}

#[test]
fn rust_reproduces_python_signature() {
    let fx = fixture();
    let seed: [u8; 32] = b64(&fx.seed_b64).try_into().unwrap();
    let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
    let expected_pk: [u8; 32] = b64(&fx.pubkey_b64).try_into().unwrap();
    assert_eq!(sk.verifying_key().to_bytes(), expected_pk);
    let sig = sk.sign(&b64(&fx.payload_b64));
    let expected_sig: [u8; 64] = b64(&fx.sig_b64).try_into().unwrap();
    assert_eq!(
        sig.to_bytes(),
        expected_sig,
        "deterministic ed25519: rust must reproduce the python signature"
    );
}
