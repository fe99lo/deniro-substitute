//! Signed admin commands and the tamper-evident audit chain.
//!
//! After the 2026-11-21 incident where a partner key collided with the
//! shared `ADMIN_KEY` secret, Substitute does NOT use shared secrets for
//! administrative power. Every admin action is an Ed25519-signed envelope;
//! nodes keep a whitelist of accepted public keys and append every executed
//! command to a hash-chained audit log that the fleet monitor verifies.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Default acceptance window for command timestamps.
pub const DEFAULT_SKEW: Duration = Duration::from_secs(5 * 60);

/// A command an admin (or the gateway, on behalf of an admin) can issue.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "op", content = "args")]
pub enum Command {
    /// Liveness check; node replies with status.
    Ping,
    /// Mark a node as suspected of malpractice (serving corrupt shards,
    /// refusing deletes, exceeding authority). Recorded in audit.
    FlagNode { node: String, reason: String },
    /// Permanently retire a node from the fleet (audit + drain flag).
    RetireNode { node: String },
    /// Stop accepting new shards and prepare to hand storage back.
    DrainNode { node: String },
    /// Crypto-shred execution: delete the given ciphertext shards locally.
    DeleteShards {
        hashes: Vec<String>,
        #[serde(default)]
        object_id: Option<String>,
        #[serde(default)]
        reason: Option<String>,
    },
    /// Pin shards so the node's capacity guard never evicts them.
    PinShards { hashes: Vec<String> },
    /// Gateway only: switch the serving leg.
    /// leg = "render" (proxy to origin) | "substitute" (mesh active).
    SwitchLeg { leg: String },
    /// Gateway only: replay spooled writes toward the origin.
    SpoolReplay,
    /// Gateway only: fetch a media URL, slice+seal+spread it into the mesh.
    Ingest {
        url: String,
        object_id: String,
        #[serde(default)]
        owner_id: String,
        #[serde(default)]
        media_type: String,
    },
}

impl Command {
    pub fn op_name(&self) -> &'static str {
        match self {
            Command::Ping => "Ping",
            Command::FlagNode { .. } => "FlagNode",
            Command::RetireNode { .. } => "RetireNode",
            Command::DrainNode { .. } => "DrainNode",
            Command::DeleteShards { .. } => "DeleteShards",
            Command::PinShards { .. } => "PinShards",
            Command::SwitchLeg { .. } => "SwitchLeg",
            Command::SpoolReplay => "SpoolReplay",
            Command::Ingest { .. } => "Ingest",
        }
    }
}

/// Ed25519-signed command envelope. The signature covers the canonical
/// JSON of `cmd`, `ts_ms` and `nonce` — never the pubkey or signature
/// itself, so verification is unambiguous.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Envelope {
    pub cmd: Command,
    pub ts_ms: u64,
    pub nonce: String,
    #[serde(rename = "pubkey_hex")]
    pub pubkey_hex: String,
    #[serde(rename = "sig_hex")]
    pub sig_hex: String,
}

#[derive(Serialize)]
struct SigPayload<'a> {
    cmd: &'a Command,
    ts_ms: u64,
    nonce: &'a str,
}

impl Envelope {
    /// Sign a command with the given key.
    pub fn sign(sk: &SigningKey, cmd: Command) -> Self {
        let ts_ms = crate::now_ms();
        let nonce = crate::new_nonce();
        let payload = SigPayload {
            cmd: &cmd,
            ts_ms,
            nonce: &nonce,
        };
        let bytes = serde_json::to_vec(&payload).expect("serialize is infallible");
        let sig = sk.sign(&bytes);
        Envelope {
            cmd,
            ts_ms,
            nonce,
            pubkey_hex: hex::encode(sk.verifying_key().to_bytes()),
            sig_hex: hex::encode(sig.to_bytes()),
        }
    }

    fn payload_bytes(&self) -> Result<Vec<u8>, String> {
        serde_json::to_vec(&SigPayload {
            cmd: &self.cmd,
            ts_ms: self.ts_ms,
            nonce: &self.nonce,
        })
        .map_err(|e| e.to_string())
    }

    /// Verify signature + freshness. Returns the command on success.
    pub fn verify(&self, now_ms: u64, skew: Duration) -> Result<Command, String> {
        let pk_bytes: [u8; 32] = hex::decode(&self.pubkey_hex)
            .map_err(|_| "pubkey not hex".to_string())?
            .try_into()
            .map_err(|_| "pubkey must be 32 bytes".to_string())?;
        let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| "bad pubkey".to_string())?;
        let sig_bytes: [u8; 64] = hex::decode(&self.sig_hex)
            .map_err(|_| "sig not hex".to_string())?
            .try_into()
            .map_err(|_| "sig must be 64 bytes".to_string())?;
        let sig = Signature::from_bytes(&sig_bytes);
        let payload = self.payload_bytes()?;
        vk.verify_strict(&payload, &sig)
            .map_err(|_| "signature invalid".to_string())?;

        let now = if now_ms == 0 { crate::now_ms() } else { now_ms };
        let drift = if now >= self.ts_ms {
            now - self.ts_ms
        } else {
            self.ts_ms - now
        };
        if drift > skew.as_millis() as u64 {
            return Err(format!("timestamp drift {} ms exceeds skew", drift));
        }
        Ok(self.cmd.clone())
    }
}

/// One link of the audit chain: `this_b3 = BLAKE3(prev_b3 || body)` where
/// `body` is the canonical JSON of everything except `this_b3`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub ts_ms: u64,
    pub actor: String,
    pub op: String,
    pub payload_b3: String,
    pub prev_b3: String,
    pub this_b3: String,
}

/// Genesis hash for a fresh chain.
pub const GENESIS: &str = "b3:genesis";

impl AuditEntry {
    pub fn append(prev_b3: &str, seq: u64, actor: &str, cmd: &Command, ts_ms: u64) -> Self {
        let payload_b3 = crate::b3hex(
            &serde_json::to_vec(cmd).expect("serialize is infallible"),
        );
        let body = format!("{}|{}|{}|{}|{}", seq, ts_ms, actor, payload_b3, prev_b3);
        AuditEntry {
            seq,
            ts_ms,
            actor: actor.to_string(),
            op: cmd.op_name().to_string(),
            payload_b3,
            prev_b3: prev_b3.to_string(),
            this_b3: crate::b3hex(body.as_bytes()),
        }
    }
}

/// Whitelist check: is `pubkey_hex` in the accepted admin set?
pub fn pubkey_accepted(pubkey_hex: &str, whitelist: &[String]) -> bool {
    whitelist.iter().any(|p| p.eq_ignore_ascii_case(pubkey_hex))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::RngCore;

    fn test_key() -> SigningKey {
        let mut seed = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        SigningKey::from_bytes(&seed)
    }

    #[test]
    fn envelope_roundtrip() {
        let sk = test_key();
        let env = Envelope::sign(&sk, Command::Ping);
        let json = serde_json::to_string(&env).unwrap();
        let parsed: Envelope = serde_json::from_str(&json).unwrap();
        let cmd = parsed.verify(0, DEFAULT_SKEW).unwrap();
        assert_eq!(cmd, Command::Ping);
    }

    #[test]
    fn tampered_command_rejected() {
        let sk = test_key();
        let mut env = Envelope::sign(&sk, Command::Ping);
        env.cmd = Command::DeleteShards {
            hashes: vec!["deadbeef".into()],
            object_id: None,
            reason: None,
        };
        assert!(env.verify(0, DEFAULT_SKEW).is_err());
    }

    #[test]
    fn stale_timestamp_rejected() {
        let sk = test_key();
        let mut env = Envelope::sign(&sk, Command::Ping);
        env.ts_ms = crate::now_ms() - 10 * 60 * 1000;
        assert!(env.verify(0, DEFAULT_SKEW).is_err());
    }

    #[test]
    fn whitelist_is_case_insensitive() {
        assert!(pubkey_accepted("AB12", &["ab12".to_string()]));
        assert!(!pubkey_accepted("XY", &[]));
    }

    #[test]
    fn audit_chain_links() {
        let e1 = AuditEntry::append(GENESIS, 1, "test", &Command::Ping, 111);
        let e2 = AuditEntry::append(&e1.this_b3, 2, "test", &Command::SpoolReplay, 222);
        assert_eq!(e2.prev_b3, e1.this_b3);
        assert_ne!(e1.this_b3, e2.this_b3);
        // recompute to confirm determinism
        let e1b = AuditEntry::append(GENESIS, 1, "test", &Command::Ping, 111);
        assert_eq!(e1b.this_b3, e1.this_b3);
    }
}
