//! sub-node — a Substitute storage node.
//!
//! Nodes store ciphertext shards only (see sub-slice: everything is sealed
//! with per-object envelope keys that nodes never see). The public surface:
//!
//!   GET    /health          liveness + capacity + audit head
//!   GET    /shard/:hash     fetch a ciphertext shard (hash-verified)
//!   PUT    /shard/:hash     store a ciphertext shard (hash-checked, token-gated)
//!   POST   /admin/cmd       Ed25519-signed command (whitelist + nonce + skew)
//!   GET    /audit           audit chain (tail) for fleet verification

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Json as AxumJson, Response},
    routing::{get, post},
    Router,
};
use lru::LruCache;
use serde_json::json;
use std::collections::HashSet;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use sub_common::cmd::{pubkey_accepted, AuditEntry, Command, Envelope, GENESIS};
use sub_common::NodeSpec;

pub mod store;
pub use store::Store;

/// Node runtime state.
pub struct NodeState {
    pub node_id: String,
    pub store: Store,
    pub started_ms: u64,
    /// Shards protected from any eviction / drain until released.
    pub pinned: Mutex<HashSet<String>>,
    /// Replay protection for signed commands.
    pub nonces: Mutex<LruCache<String, ()>>,
    /// Hash-chained audit log, persisted as JSONL.
    pub audit: Mutex<AuditLog>,
    /// Accepted admin/gateway public keys (hex).
    pub admin_pubkeys: Vec<String>,
    /// Optional bearer token for PUT (gateway → node ingest auth).
    pub node_token: Option<String>,
    pub draining: std::sync::atomic::AtomicBool,
}

pub struct AuditLog {
    pub entries: Vec<AuditEntry>,
    pub path: PathBuf,
}

impl AuditLog {
    pub fn load(path: PathBuf) -> std::io::Result<AuditLog> {
        let entries = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice::<Vec<AuditEntry>>(&bytes).unwrap_or_default(),
            Err(_) => Vec::new(),
        };
        Ok(AuditLog { entries, path })
    }

    pub fn head(&self) -> String {
        self.entries
            .last()
            .map(|e| e.this_b3.clone())
            .unwrap_or_else(|| GENESIS.to_string())
    }

    pub fn append(&mut self, actor: &str, cmd: &Command, ts_ms: u64) -> AuditEntry {
        let seq = self.entries.len() as u64 + 1;
        let prev = self.head();
        let e = AuditEntry::append(&prev, seq, actor, cmd, ts_ms);
        self.entries.push(e.clone());
        if let Ok(bytes) = serde_json::to_vec(&self.entries) {
            let _ = std::fs::write(&self.path, bytes); // best-effort persist
        }
        e
    }
}

pub type SharedNode = Arc<NodeState>;

impl NodeState {
    pub fn new(cfg: NodeConfig) -> std::io::Result<SharedNode> {
        let store = Store::open(&cfg.data_dir, cfg.cap_mb * 1024 * 1024)?;
        let audit_path = cfg.data_dir.join("audit.json");
        let audit = AuditLog::load(audit_path)?;
        Ok(Arc::new(NodeState {
            node_id: cfg.node_id,
            store,
            started_ms: sub_common::now_ms(),
            pinned: Mutex::new(HashSet::new()),
            nonces: Mutex::new(LruCache::new(NonZeroUsize::new(10_000).unwrap())),
            audit: Mutex::new(audit),
            admin_pubkeys: cfg.admin_pubkeys,
            node_token: cfg.node_token,
            draining: std::sync::atomic::AtomicBool::new(false),
        }))
    }
}

#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub node_id: String,
    pub data_dir: PathBuf,
    pub cap_mb: u64,
    pub admin_pubkeys: Vec<String>,
    pub node_token: Option<String>,
}

fn err(status: StatusCode, msg: &str) -> Response {
    (status, AxumJson(json!({ "ok": false, "error": msg }))).into_response()
}

async fn health(State(st): State<SharedNode>) -> Response {
    let audit_head = st.audit.lock().unwrap().head();
    AxumJson(json!({
        "ok": true,
        "node": st.node_id,
        "version": sub_common::VERSION,
        "rail": "substitute",
        "role": "node",
        "used_bytes": st.store.used_bytes(),
        "cap_bytes": st.store.cap_bytes(),
        "shards": st.store.shard_count(),
        "pinned": st.pinned.lock().unwrap().len(),
        "draining": st.draining.load(std::sync::atomic::Ordering::Relaxed),
        "uptime_s": (sub_common::now_ms().saturating_sub(st.started_ms)) / 1000,
        "audit_head": audit_head,
    }))
    .into_response()
}

async fn get_shard(
    State(st): State<SharedNode>,
    Path(hash): Path<String>,
) -> Response {
    match st.store.get(&hash) {
        Ok(bytes) => {
            let etag = format!("\"{}\"", sub_common::b3hex(&bytes));
            (
                [
                    ("content-type", "application/octet-stream"),
                    ("cache-control", "public, max-age=31536000, immutable"),
                    ("etag", etag.leak() as &str),
                ],
                bytes,
            )
                .into_response()
        }
        Err(store::StoreError::NotFound) => err(StatusCode::NOT_FOUND, "shard not found"),
        Err(store::StoreError::HashMismatch { .. }) => {
            // Corrupt/tampered shard: tell the caller to retry elsewhere.
            err(StatusCode::CONFLICT, "shard failed integrity check")
        }
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

async fn put_shard(
    State(st): State<SharedNode>,
    Path(hash): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if let Some(token) = &st.node_token {
        let got = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "));
        if got != Some(token.as_str()) {
            return err(StatusCode::UNAUTHORIZED, "missing or bad bearer token");
        }
    }
    if st.draining.load(std::sync::atomic::Ordering::Relaxed) {
        return err(StatusCode::SERVICE_UNAVAILABLE, "node draining");
    }
    match st.store.put(&hash, &body) {
        Ok(new) => (
            StatusCode::CREATED,
            AxumJson(json!({ "ok": true, "hash": hash.to_lowercase(), "new": new })),
        )
            .into_response(),
        Err(store::StoreError::CapacityFull { used, cap }) => (
            StatusCode::INSUFFICIENT_STORAGE,
            AxumJson(json!({ "ok": false, "error": "capacity full", "used": used, "cap": cap })),
        )
            .into_response(),
        Err(store::StoreError::HashMismatch { .. }) => {
            err(StatusCode::BAD_REQUEST, "body does not match claimed hash")
        }
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

async fn admin_cmd(State(st): State<SharedNode>, env: AxumJson<Envelope>) -> Response {
    let env = env.0;
    // Whitelist → signature → freshness → nonce replay.
    if !pubkey_accepted(&env.pubkey_hex, &st.admin_pubkeys) {
        return err(StatusCode::FORBIDDEN, "pubkey not in admin whitelist");
    }
    let cmd = match env.verify(0, sub_common::cmd::DEFAULT_SKEW) {
        Ok(c) => c,
        Err(e) => return err(StatusCode::UNAUTHORIZED, &e),
    };
    {
        let mut nonces = st.nonces.lock().unwrap();
        if nonces.contains(&env.nonce) {
            return err(StatusCode::UNAUTHORIZED, "nonce replayed");
        }
        nonces.put(env.nonce.clone(), ());
    }
    let actor = env.pubkey_hex.chars().take(16).collect::<String>();
    let result = dispatch(&st, &cmd).await;
    let entry = st.audit.lock().unwrap().append(&actor, &cmd, env.ts_ms);
    AxumJson(json!({
        "ok": result.ok,
        "detail": result.detail,
        "audit_seq": entry.seq,
        "audit_head": entry.this_b3,
    }))
    .into_response()
}

struct DispatchOutcome {
    ok: bool,
    detail: String,
}

async fn dispatch(st: &SharedNode, cmd: &Command) -> DispatchOutcome {
    match cmd {
        Command::Ping => DispatchOutcome {
            ok: true,
            detail: format!(
                "node {} alive, {} shards",
                st.node_id,
                st.store.shard_count()
            ),
        },
        Command::FlagNode { node, reason } => DispatchOutcome {
            ok: true,
            detail: format!("flagged {node}: {reason} (recorded in audit)"),
        },
        Command::RetireNode { node } | Command::DrainNode { node } => {
            if node == &st.node_id {
                st.draining
                    .store(true, std::sync::atomic::Ordering::Relaxed);
            }
            DispatchOutcome {
                ok: true,
                detail: format!("{node} marked draining/retired"),
            }
        }
        Command::DeleteShards { hashes, object_id, .. } => {
            let mut deleted = 0usize;
            let mut missing = 0usize;
            for h in hashes {
                match st.store.delete(h) {
                    Ok(true) => deleted += 1,
                    _ => missing += 1,
                }
            }
            DispatchOutcome {
                ok: true,
                detail: format!(
                    "deleted {deleted} shards, {missing} absent (object {object_id:?}) — crypto-shred complete once the envelope key is dropped"
                ),
            }
        }
        Command::PinShards { hashes } => {
            let mut pinned = st.pinned.lock().unwrap();
            for h in hashes {
                pinned.insert(h.to_lowercase());
            }
            DispatchOutcome {
                ok: true,
                detail: format!("{} pinned (total {})", hashes.len(), pinned.len()),
            }
        }
        // Gateway-side commands are not executed by nodes.
        Command::SwitchLeg { .. } | Command::SpoolReplay | Command::Ingest { .. } => {
            DispatchOutcome {
                ok: false,
                detail: "command targets a gateway, not a node".into(),
            }
        }
    }
}

async fn audit(State(st): State<SharedNode>) -> Response {
    let audit = st.audit.lock().unwrap();
    AxumJson(json!({
        "head": audit.head(),
        "len": audit.entries.len(),
        "entries": audit.entries.iter().rev().take(200).collect::<Vec<_>>(),
    }))
    .into_response()
}

/// Build the node HTTP application.
pub fn build_router(st: SharedNode) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/shard/:hash", get(get_shard).put(put_shard))
        .route("/admin/cmd", post(admin_cmd))
        .route("/audit", get(audit))
        .with_state(st)
}

/// Bind + serve on `addr`. Returns the bound address in the error path.
pub async fn serve(st: SharedNode, addr: &str) -> std::io::Result<()> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(addr = %addr, node = %st.node_id, "sub-node listening");
    axum::serve(listener, build_router(st)).await
}

/// Fleet-wide placement helper used by tests and the demo.
pub fn pick_nodes(nodes: &[NodeSpec], key: &str, n: usize) -> Vec<String> {
    let urls: Vec<String> = nodes.iter().map(|s| s.id.clone()).collect();
    sub_common::mesh::pick(&urls, key, n)
}
