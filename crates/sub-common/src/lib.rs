//! sub-common — shared protocol types for the Deniro Substitute leg.
//!
//! Everything the node mesh, the gateway, and `subctl` agree on lives here:
//! content addressing (BLAKE3), signed admin commands (Ed25519), the
//! tamper-evident audit chain, and rendezvous (highest-random-weight) shard
//! placement.

pub mod cmd;
pub mod mesh;

use blake3::Hasher;

/// BLAKE3 digest of `bytes`.
pub fn b3(bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(bytes).as_bytes()
}

/// BLAKE3 of `bytes`, lowercase hex.
pub fn b3hex(bytes: &[u8]) -> String {
    hex::encode(b3(bytes))
}

/// Incremental BLAKE3 hasher (for large objects).
pub fn hasher_init() -> Hasher {
    Hasher::new()
}

/// Milliseconds since the Unix epoch.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Fresh 128-bit nonce, hex encoded.
pub fn new_nonce() -> String {
    use rand::RngCore;
    let mut b = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

/// A registered node in the fleet.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct NodeSpec {
    pub id: String,
    pub url: String,
    /// "always-on" (admin operated host) or "contributor" (user device).
    #[serde(default = "default_tier")]
    pub tier: String,
}

fn default_tier() -> String {
    "always-on".to_string()
}

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b3_is_deterministic() {
        assert_eq!(b3hex(b"deniro"), b3hex(b"deniro"));
        assert_ne!(b3hex(b"deniro"), b3hex(b"Deniro"));
        assert_eq!(b3hex(b"").len(), 64);
    }

    #[test]
    fn nonce_unique() {
        assert_ne!(new_nonce(), new_nonce());
    }
}
