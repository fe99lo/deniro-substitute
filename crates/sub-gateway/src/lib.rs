//! sub-gateway — the Substitute leg's edge gateway.
//!
//! One process, three modes (the admin leg switch):
//!
//!   origin     : pure reverse proxy to the Render leg with cache-aside.
//!   shadow     : same traffic, but passively snapshots media into the
//!                mesh (cache warming) — the "rehearsal" mode.
//!   active     : THE SUBSTITUTE LEG. Public reads served from the mesh +
//!                local cache; origin only consulted on cache miss with
//!                stale-if-error fallback; writes are spooled durably for
//!                replay when Render returns. Auth/payment paths are never
//!                cached and never spooled — they fail closed.

pub mod manifest;
pub mod media;
pub mod proxy;
pub mod spool;

use axum::{
    extract::{Path, Request, State},
    http::StatusCode,
    response::{IntoResponse, Json as AxumJson, Response},
    routing::{any, get, post},
    Router,
};
use ed25519_dalek::SigningKey;
use lru::LruCache;
use serde_json::json;
use std::collections::{HashMap, VecDeque};
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use sub_common::cmd::{pubkey_accepted, Command, Envelope};
use sub_common::NodeSpec;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Origin,
    Shadow,
    Active,
}

impl Mode {
    pub fn parse(s: &str) -> Mode {
        match s.to_lowercase().as_str() {
            "active" | "substitute" => Mode::Active,
            "shadow" => Mode::Shadow,
            _ => Mode::Origin,
        }
    }
    pub fn leg(&self) -> &'static str {
        match self {
            Mode::Origin => "render",
            Mode::Shadow => "render-shadow",
            Mode::Active => "substitute",
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Mode::Origin => "origin",
            Mode::Shadow => "shadow",
            Mode::Active => "active",
        }
    }
}

#[derive(Debug, Clone)]
pub struct GatewayConfig {
    pub mode: Mode,
    pub origin_url: String,
    pub nodes: Vec<NodeSpec>,
    pub data_dir: PathBuf,
    pub admin_pubkeys: Vec<String>,
    /// Shared bearer token for node PUTs (same value nodes run with).
    pub node_token: Option<String>,
    /// Routes cached in-memory: (METHOD, path prefix).
    pub cache_routes: Vec<(String, String)>,
    /// Routes never spooled in active mode (fail closed instantly).
    pub no_spool_prefixes: Vec<String>,
    pub cache_capacity: usize,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        GatewayConfig {
            mode: Mode::Origin,
            origin_url: "http://127.0.0.1:3000".into(),
            nodes: Vec::new(),
            data_dir: PathBuf::from("./sub-gateway-data"),
            admin_pubkeys: Vec::new(),
            node_token: None,
            cache_routes: DEFAULT_CACHE_ROUTES
                .iter()
                .map(|(m, p)| (m.to_string(), p.to_string()))
                .collect(),
            no_spool_prefixes: DEFAULT_NO_SPOOL
                .iter()
                .map(|s| s.to_string())
                .collect(),
            cache_capacity: 50_000,
        }
    }
}

/// Default Deniro public-catalog read paths worth caching (recon 2026-12:
/// src/app/api/*). Auth, payments, orders, chats are never cached.
pub static DEFAULT_CACHE_ROUTES: &[(&str, &str)] = &[
    ("GET", "/api/products"),
    ("GET", "/api/market"),
    ("GET", "/api/site-config"),
    ("GET", "/api/announcements"),
    ("GET", "/api/faq"),
    ("GET", "/api/policies"),
    ("GET", "/api/privacy"),
    ("GET", "/api/brand"),
    ("GET", "/api/store"),
    ("GET", "/api/boost"),
    ("GET", "/api/tax"),
];

/// Secrets and money never wait in a spool. If origin is down and one of
/// these is hit in active mode, we fail closed with a clear message.
/// NOTE: prefixes end in "/" (or are exact paths) so that, e.g., "/api/pro"
/// cannot swallow "/api/products".
pub static DEFAULT_NO_SPOOL: &[&str] = &[
    "/api/auth",
    "/api/auth/",
    "/api/me",
    "/api/login",
    "/api/logout",
    "/api/payments",
    "/api/payments/",
    "/api/pesa-buy",
    "/api/pesa-sign-claim",
    "/api/pesa-balance",
    "/api/pesarail",
    "/api/payrail",
    "/api/orders",
    "/api/orders/",
    "/api/receiving",
    "/api/credits",
    "/api/chats",
    "/api/chats/",
    "/api/admin",
    "/api/admin/",
    "/api/partner",
    "/api/partner/",
    "/api/pro/",
    "/api/hooks",
    "/api/track",
    "/api/telemetry",
    "/api/crash",
];

pub struct GatewayState {
    pub mode: RwLock<Mode>,
    pub origin: String,
    pub http: reqwest::Client,
    pub nodes: Vec<NodeSpec>,
    pub manifests: manifest::ManifestStore,
    pub spool: spool::Spool,
    pub cache: Mutex<LruCache<String, proxy::CachedResponse>>,
    pub cache_routes: Vec<(String, String)>,
    pub no_spool_prefixes: Vec<String>,
    /// Gateway's own signing key (issues commands to nodes; nodes must
    /// whitelist this pubkey alongside human admin keys).
    pub sk: SigningKey,
    pub admin_pubkeys: Vec<String>,
    pub nonces: Mutex<LruCache<String, ()>>,
    /// Contributor command queues (node_id -> pending envelopes).
    pub contrib_queue: Mutex<HashMap<String, VecDeque<Envelope>>>,
    pub contrib_acks: Mutex<VecDeque<serde_json::Value>>,
    pub node_token: Option<String>,
    pub data_dir: PathBuf,
}

pub type SharedGw = Arc<GatewayState>;

impl GatewayState {
    pub fn new(cfg: GatewayConfig) -> std::io::Result<SharedGw> {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        let sk = load_or_create_key(&cfg.data_dir)?;
        Ok(Arc::new(GatewayState {
            mode: RwLock::new(cfg.mode),
            origin: cfg.origin_url.trim_end_matches('/').to_string(),
            http,
            nodes: cfg.nodes,
            manifests: manifest::ManifestStore::open(&cfg.data_dir.join("manifests"))?,
            spool: spool::Spool::open(&cfg.data_dir.join("spool.jsonl"))?,
            cache: Mutex::new(LruCache::new(
                NonZeroUsize::new(cfg.cache_capacity.max(1)).unwrap(),
            )),
            cache_routes: cfg.cache_routes,
            no_spool_prefixes: cfg.no_spool_prefixes,
            sk,
            admin_pubkeys: cfg.admin_pubkeys,
            nonces: Mutex::new(LruCache::new(NonZeroUsize::new(10_000).unwrap())),
            contrib_queue: Mutex::new(HashMap::new()),
            contrib_acks: Mutex::new(VecDeque::new()),
            node_token: cfg.node_token,
            data_dir: cfg.data_dir,
        }))
    }

    pub fn mode(&self) -> Mode {
        *self.mode.read().unwrap()
    }

    pub fn set_mode(&self, m: Mode) {
        *self.mode.write().unwrap() = m;
        let _ = std::fs::write(
            self.data_dir.join("mode"),
            format!("{}\n", m.as_str()),
        ); // survives restarts
    }

    /// Node URL by id.
    pub fn node_url(&self, id: &str) -> Option<String> {
        self.nodes.iter().find(|n| n.id == id).map(|n| n.url.clone())
    }

    /// Sign a command with the gateway key and enqueue it for a node
    /// (contributor path) — nodes behind NAT receive work by polling.
    pub fn enqueue_for_node(&self, node_id: &str, cmd: Command) {
        let env = Envelope::sign(&self.sk, cmd);
        self.contrib_queue
            .lock()
            .unwrap()
            .entry(node_id.to_string())
            .or_default()
            .push_back(env);
    }
}

fn load_or_create_key(data_dir: &std::path::Path) -> std::io::Result<SigningKey> {
    std::fs::create_dir_all(data_dir)?;
    let path = data_dir.join("gateway.key");
    if path.exists() {
        let hexs = std::fs::read_to_string(&path)?;
        let seed: [u8; 32] = hex::decode(hexs.trim())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?
            .try_into()
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "key len"))?;
        Ok(SigningKey::from_bytes(&seed))
    } else {
        use rand::RngCore;
        let mut seed = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        std::fs::write(&path, hex::encode(seed))?;
        Ok(SigningKey::from_bytes(&seed))
    }
}

fn err(status: StatusCode, msg: &str) -> Response {
    (status, AxumJson(json!({ "ok": false, "error": msg }))).into_response()
}

async fn health(State(st): State<SharedGw>) -> Response {
    // Probe origin (only meaningful in origin/shadow; still useful info).
    let origin_probe = if st.mode() == Mode::Active {
        json!({ "checked": false, "reason": "active leg serves from mesh" })
    } else {
        match st
            .http
            .get(format!("{}/api/health", st.origin))
            .timeout(std::time::Duration::from_secs(3))
            .send()
            .await
        {
            Ok(r) => {
                let ok = r.status().is_success();
                let body: serde_json::Value = r.json().await.unwrap_or_default();
                json!({ "checked": true, "ok": ok, "rail": body.get("rail").cloned().unwrap_or(json!("unknown")) })
            }
            Err(_) => json!({ "checked": true, "ok": false }),
        }
    };
    // Sample mesh health.
    let mut up = 0usize;
    let mut total = 0usize;
    for n in &st.nodes {
        total += 1;
        match st
            .http
            .get(format!("{}/health", n.url))
            .timeout(std::time::Duration::from_secs(2))
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => up += 1,
            _ => {}
        }
    }
    AxumJson(json!({
        "ok": true,
        "version": sub_common::VERSION,
        "rail": "substitute",
        "leg": st.mode().leg(),
        "mode": st.mode().as_str(),
        "gateway_pubkey": hex::encode(st.sk.verifying_key().to_bytes()),
        "origin": origin_probe,
        "nodes": { "up": up, "total": total },
        "objects": st.manifests.count(),
        "spool_len": st.spool.len(),
    }))
    .into_response()
}

/// Public media read: reassemble an object from the mesh.
async fn get_media(
    State(st): State<SharedGw>,
    Path(object_id): Path<String>,
    headers: axum::http::HeaderMap,
) -> Response {
    let manifest = match st.manifests.get(&object_id) {
        Some(m) => m,
        None => return err(StatusCode::NOT_FOUND, "object not found in mesh"),
    };
    if let Some(inm) = headers.get("if-none-match") {
        let etag = format!("\"{}\"", manifest.plain_b3);
        if inm.to_str().map(|s| s.contains(&manifest.plain_b3)).unwrap_or(false) {
            return (
                StatusCode::NOT_MODIFIED,
                [("etag", etag.leak() as &str)],
            )
                .into_response();
        }
    }
    match media::reassemble_object(&st, &manifest).await {
        Ok((bytes, media_type)) => {
            let etag = format!("\"{}\"", manifest.plain_b3);
            (
                [
                    ("content-type", media_type.leak() as &str),
                    ("cache-control", "public, max-age=31536000, immutable"),
                    ("etag", etag.leak() as &str),
                ],
                bytes,
            )
                .into_response()
        }
        Err(e) => err(StatusCode::UNPROCESSABLE_ENTITY, &e),
    }
}

async fn admin_cmd(State(st): State<SharedGw>, env: AxumJson<Envelope>) -> Response {
    let env = env.0;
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
    let detail = dispatch_gateway(&st, cmd).await;
    AxumJson(json!({ "ok": true, "detail": detail })).into_response()
}

async fn dispatch_gateway(st: &SharedGw, cmd: Command) -> String {
    match cmd {
        Command::SwitchLeg { leg } => {
            let m = Mode::parse(&leg);
            st.set_mode(m);
            format!("leg switched -> {} ({})", m.leg(), m.as_str())
        }
        Command::SpoolReplay => match spool::replay(st).await {
            Ok(replayed) => format!("spool replay: {replayed} entries applied"),
            Err(e) => format!("spool replay error: {e}"),
        },
        Command::DeleteShards { hashes, object_id, reason } => {
            // User-data-rights path: resolve the manifest, delete every
            // shard copy on every node that holds one, tombstone the
            // manifest. The caller (Deniro backend or subctl) proved
            // authorization by signing; the envelope key is dropped from
            // the manifest — with it, ciphertext is mathematically dead.
            if let Some(id) = &object_id {
                match st.manifests.get(id) {
                    Some(m) => {
                        let mut all_hashes: Vec<String> =
                            m.slices.iter().map(|s| s.hash.clone()).collect();
                        all_hashes.extend(hashes);
                        let mut targets: Vec<String> =
                            m.slices.iter().map(|s| s.node.clone()).collect();
                        targets.sort();
                        targets.dedup();
                        let mut nodes_reached = 0usize;
                        for t in &targets {
                            if let Some(url) = st.node_url(t) {
                                let env = Envelope::sign(
                                    &st.sk,
                                    Command::DeleteShards {
                                        hashes: all_hashes.clone(),
                                        object_id: Some(id.clone()),
                                        reason: reason.clone(),
                                    },
                                );
                                if st
                                    .http
                                    .post(format!("{url}/admin/cmd"))
                                    .json(&env)
                                    .timeout(std::time::Duration::from_secs(5))
                                    .send()
                                    .await
                                    .is_ok()
                                {
                                    nodes_reached += 1;
                                }
                            }
                        }
                        st.manifests.tombstone(id);
                        format!(
                            "object {id}: manifest tombstoned, envelope key dropped (crypto-shred), delete cmds sent to {nodes_reached} node(s)"
                        )
                    }
                    None => format!("object {id} not found — nothing to delete"),
                }
            } else {
                format!("delete requires object_id at the gateway")
            }
        }
        Command::FlagNode { node, reason } => {
            tracing::warn!(%node, %reason, "node flagged by admin");
            st.enqueue_for_node(&node, Command::Ping); // wake contributor
            format!("node {node} flagged: {reason} (queued ping + logged)")
        }
        Command::RetireNode { node } | Command::DrainNode { node } => {
            let node_id = node.clone();
            let env = Envelope::sign(&st.sk, Command::DrainNode { node: node_id.clone() });
            let mut sent = false;
            if let Some(url) = st.node_url(&node_id) {
                sent = st
                    .http
                    .post(format!("{url}/admin/cmd"))
                    .json(&env)
                    .send()
                    .await
                    .is_ok();
            }
            st.enqueue_for_node(&node_id, Command::DrainNode { node: node_id.clone() });
            format!(
                "{node_id} drain/retire: direct={} queued=true",
                sent
            )
        }
        Command::PinShards { hashes } => {
            let mut n = 0;
            for node in &st.nodes {
                let env = Envelope::sign(&st.sk, Command::PinShards { hashes: hashes.clone() });
                if st
                    .http
                    .post(format!("{}/admin/cmd", node.url))
                    .json(&env)
                    .send()
                    .await
                    .is_ok()
                {
                    n += 1;
                }
            }
            format!("pin sent to {n} nodes ({} hashes)", hashes.len())
        }
        Command::Ping => "gateway alive".to_string(),
        Command::Ingest { url, object_id, owner_id, media_type } => {
            let req = crate::media::IngestRequest {
                url,
                object_id,
                owner_id,
                media_type,
            };
            match crate::media::ingest_object(st, &req).await {
                Ok(v) => v.to_string(),
                Err(e) => format!("ingest failed: {e}"),
            }
        }
    }
}

async fn fleet_status(State(st): State<SharedGw>) -> Response {
    let mut out = Vec::new();
    for n in &st.nodes {
        let r = st
            .http
            .get(format!("{}/health", n.url))
            .timeout(std::time::Duration::from_secs(2))
            .send()
            .await;
        let entry = match r {
            Ok(resp) if resp.status().is_success() => {
                let v: serde_json::Value = resp.json().await.unwrap_or_default();
                json!({ "id": n.id, "url": n.url, "tier": n.tier, "up": true, "health": v })
            }
            Ok(resp) => json!({ "id": n.id, "url": n.url, "tier": n.tier, "up": false, "status": resp.status().as_u16() }),
            Err(e) => json!({ "id": n.id, "url": n.url, "tier": n.tier, "up": false, "error": e.to_string() }),
        };
        out.push(entry);
    }
    AxumJson(json!({
        "leg": st.mode().leg(),
        "mode": st.mode().as_str(),
        "nodes": out,
        "objects": st.manifests.count(),
    }))
    .into_response()
}

/// Contributors (NAT'd user devices) pull their command queue here.
async fn contrib_poll(
    State(st): State<SharedGw>,
    AxumJson(body): AxumJson<serde_json::Value>,
) -> Response {
    let node_id = body.get("node_id").and_then(|v| v.as_str()).unwrap_or("");
    let token = body.get("token").and_then(|v| v.as_str());
    if node_id.is_empty() {
        return err(StatusCode::BAD_REQUEST, "node_id required");
    }
    if let Some(expected) = &st.node_token {
        if token != Some(expected.as_str()) {
            return err(StatusCode::UNAUTHORIZED, "bad token");
        }
    }
    let mut q = st.contrib_queue.lock().unwrap();
    let pending = q.entry(node_id.to_string()).or_default();
    let cmds: Vec<Envelope> = pending.drain(..).collect();
    AxumJson(json!({ "ok": true, "commands": cmds })).into_response()
}

async fn contrib_ack(
    State(st): State<SharedGw>,
    AxumJson(body): AxumJson<serde_json::Value>,
) -> Response {
    let node_id = body.get("node_id").and_then(|v| v.as_str()).unwrap_or("");
    tracing::info!(%node_id, result = %body.get("result").and_then(|v| v.as_str()).unwrap_or(""), "contributor ack");
    st.contrib_acks.lock().unwrap().push_back(body);
    AxumJson(json!({ "ok": true })).into_response()
}

/// Build the gateway HTTP application.
pub fn build_router(st: SharedGw) -> Router {
    Router::new()
        .route("/api/health", get(health))
        .route("/m/:object_id", get(get_media))
        .route("/admin/cmd", post(admin_cmd))
        .route("/internal/fleet/status", get(fleet_status))
        .route("/internal/contributor/poll", post(contrib_poll))
        .route("/internal/contributor/ack", post(contrib_ack))
        .route("/api/*path", any(proxy::proxy_handler))
        .with_state(st)
}

pub async fn serve(st: SharedGw, addr: &str) -> std::io::Result<()> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(addr = %addr, mode = %st.mode().as_str(), "sub-gateway listening");
    axum::serve(listener, build_router(st)).await
}
