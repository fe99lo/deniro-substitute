//! Durable write spool.
//!
//! In `active` leg mode, dynamic writes have no origin to receive them.
//! Safe writes are appended to `spool.jsonl` (fsync'd) and the caller gets
//! a 503 with `spooled: true` plus a spool id. When Render returns, admin
//! issues `SpoolReplay` and each entry is replayed in order; entries that
//! get a 2xx are removed, failures stay for the next attempt.
//!
//! Auth/payments/orders paths are NEVER spooled (fail closed).

use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpoolEntry {
    pub id: u64,
    pub ts_ms: u64,
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub content_type: Option<String>,
    pub body_b64: String,
}

pub struct Spool {
    path: PathBuf,
}

impl Spool {
    pub fn open(path: &std::path::Path) -> std::io::Result<Spool> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        Ok(Spool {
            path: path.to_path_buf(),
        })
    }

    fn read_all(&self) -> Vec<SpoolEntry> {
        match std::fs::read(&self.path) {
            Ok(bytes) => String::from_utf8_lossy(&bytes)
                .lines()
                .filter_map(|l| serde_json::from_str(l).ok())
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    fn write_all(&self, entries: &[SpoolEntry]) -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&self.path)?;
        for e in entries {
            writeln!(f, "{}", serde_json::to_string(e)?)?;
        }
        f.sync_all()
    }

    pub fn len(&self) -> usize {
        self.read_all().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Append one entry durably. Returns the assigned id.
    pub fn push(&self, method: &str, path: &str, content_type: Option<String>, body: &[u8]) -> std::io::Result<u64> {
        let mut entries = self.read_all();
        let next = entries.iter().map(|e| e.id).max().unwrap_or(0) + 1;
        entries.push(SpoolEntry {
            id: next,
            ts_ms: sub_common::now_ms(),
            method: method.to_string(),
            path: path.to_string(),
            content_type,
            body_b64: base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                body,
            ),
        });
        self.write_all(&entries)?;
        Ok(next)
    }

    /// All entries in order (for replay).
    pub fn entries(&self) -> Vec<SpoolEntry> {
        self.read_all()
    }

    /// Remove the given ids (after successful replay).
    pub fn retain_without(&self, ids: &[u64]) -> std::io::Result<()> {
        let entries: Vec<SpoolEntry> = self
            .read_all()
            .into_iter()
            .filter(|e| !ids.contains(&e.id))
            .collect();
        self.write_all(&entries)
    }
}

/// Replay the spool against the origin. Returns how many entries applied.
pub async fn replay(st: &crate::GatewayState) -> Result<usize, String> {
    let entries = st.spool.entries();
    if entries.is_empty() {
        return Ok(0);
    }
    let mut done = Vec::new();
    for e in &entries {
        let mut req = st
            .http
            .request(
                reqwest::Method::from_bytes(e.method.as_bytes())
                    .map_err(|_| "bad method in spool".to_string())?,
                format!("{}{}", st.origin, e.path),
            )
            .timeout(std::time::Duration::from_secs(20));
        if let Some(ct) = &e.content_type {
            req = req.header("content-type", ct);
        }
        let body = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &e.body_b64)
            .map_err(|_| "bad b64 in spool".to_string())?;
        req = req.body(body);
        match req.send().await {
            Ok(resp) if resp.status().is_success() => done.push(e.id),
            Ok(resp) => {
                tracing::warn!(id = e.id, status = %resp.status(), "spool entry not applied, kept");
                break; // preserve order: stop at first failure
            }
            Err(_) => break,
        }
    }
    if !done.is_empty() {
        st.spool
            .retain_without(&done)
            .map_err(|e| e.to_string())?;
    }
    Ok(done.len())
}
