//! The proxy — where the leg switch actually happens.
//!
//! origin  : GET/HEAD cached per configured routes; everything proxied.
//! shadow  : identical serving behavior + background media ingest (warm).
//! active  : cache-first serving, origin as miss/fallback with
//!           stale-if-error; writes spooled (except fail-closed paths).

use axum::{
    body::Body,
    extract::{Request, State},
    response::{IntoResponse, Response},
};
use serde_json::json;
use crate::{media, Mode, SharedGw};

/// A cached HTTP response (status + headers + buffered body).
#[derive(Debug, Clone)]
pub struct CachedResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub ts_ms: u64,
}

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "transfer-encoding",
    "te",
    "trailer",
    "proxy-authorization",
    "proxy-authenticate",
    "upgrade",
];

fn copy_req_headers(h: &axum::http::HeaderMap) -> reqwest::header::HeaderMap {
    let mut out = reqwest::header::HeaderMap::new();
    for (k, v) in h {
        if HOP_BY_HOP.contains(&k.as_str()) || k == axum::http::header::HOST {
            continue;
        }
        if let (Ok(name), Ok(val)) = (
            reqwest::header::HeaderName::from_bytes(k.as_str().as_bytes()),
            reqwest::header::HeaderValue::from_bytes(v.as_bytes()),
        ) {
            out.insert(name, val);
        }
    }
    out
}

fn cacheable_route(st: &SharedGw, method: &str, path: &str) -> bool {
    st.cache_routes
        .iter()
        .any(|(m, p)| m == method && path.starts_with(p.as_str()))
}

fn no_spool_route(st: &SharedGw, path: &str) -> bool {
    st.no_spool_prefixes.iter().any(|p| path.starts_with(p.as_str()))
}

pub async fn proxy_handler(State(st): State<SharedGw>, req: Request<Body>) -> Response {
    proxy_request(req, st).await
}

pub async fn proxy_request(req: Request<Body>, st: SharedGw) -> Response {
    let (parts, body) = req.into_parts();
    let method = parts.method.as_str().to_uppercase();
    let path = parts
        .uri
        .path_and_query()
        .map(|pq| pq.to_string())
        .unwrap_or_else(|| parts.uri.path().to_string());
    let path_only = parts.uri.path().to_string();
    let mode = st.mode();

    // ── reads ────────────────────────────────────────────────────────────
    if method == "GET" || method == "HEAD" {
        let cache_key = format!("{method} {path}");
        let cached = st.cache.lock().unwrap().get(&cache_key).cloned();
        if mode == Mode::Active {
            if let Some(hit) = cached {
                return cache_response(hit, false);
            }
        }

        match send_to_origin(&st, &method, &path, &parts, Body::empty()).await {
            Ok(resp) => {
                let resp = shadow_ingest_after(st.clone(), &path_only, resp).await;
                let (status, headers, body_bytes) = split_response(resp).await;
                let mut cache_it = false;
                if status.is_success() && cacheable_route(&st, &method, &path_only) {
                    if let Ok(bytes) = &body_bytes {
                        if bytes.len() <= 2 * 1024 * 1024 {
                            cache_it = true;
                        }
                    }
                }
                if cache_it {
                    if let Ok(bytes) = &body_bytes {
                        let entry = CachedResponse {
                            status: status.as_u16(),
                            headers: headers.clone(),
                            body: bytes.clone(),
                            ts_ms: sub_common::now_ms(),
                        };
                        st.cache.lock().unwrap().put(cache_key.clone(), entry);
                    }
                }
                return build_response(status, headers, body_bytes);
            }
            Err(_) => {
                // Origin unreachable.
                if let Some(hit) = cached {
                    return cache_response(hit, true);
                }
                if mode == Mode::Active {
                    return (
                        axum::http::StatusCode::SERVICE_UNAVAILABLE,
                        [("x-substitute-leg", "substitute")],
                        axum::Json(json!({
                            "ok": false,
                            "leg": "substitute",
                            "error": "cache miss and origin unreachable",
                            "hint": "catalog objects already ingested remain available at /m/:object_id",
                        })),
                    )
                        .into_response();
                }
                return origin_down_response(&st);
            }
        }
    }

    // ── writes ───────────────────────────────────────────────────────────
    if mode == Mode::Active {
        if no_spool_route(&st, &path_only) {
            return (
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                axum::Json(json!({
                    "ok": false,
                    "leg": "substitute",
                    "error": "this endpoint is fail-closed on the substitute leg (never cached, never spooled)",
                    "class": "auth-or-money",
                })),
            )
                .into_response();
        }
        let body_bytes = axum::body::to_bytes(body, 8 * 1024 * 1024).await;
        let (ct, raw) = match body_bytes {
            Ok(b) => (
                parts
                    .headers
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string()),
                b.to_vec(),
            ),
            Err(_) => (None, Vec::new()),
        };
        match st.spool.push(&method, &path, ct, &raw) {
            Ok(id) => {
                tracing::info!(%path, id, "write spooled during active leg");
                (
                    axum::http::StatusCode::SERVICE_UNAVAILABLE,
                    axum::Json(json!({
                        "ok": false,
                        "leg": "substitute",
                        "spooled": true,
                        "spool_id": id,
                        "error": "origin leg down; your write is durably spooled and will replay when it returns",
                    })),
                )
                    .into_response()
            }
            Err(_) => origin_down_response(&st),
        }
    } else {
        match send_to_origin(&st, &method, &path, &parts, body).await {
            Ok(resp) => {
                let (status, headers, body_bytes) = split_response(resp).await;
                build_response(status, headers, body_bytes)
            }
            Err(_) => origin_down_response(&st),
        }
    }
}

fn origin_down_response(st: &SharedGw) -> Response {
    (
        axum::http::StatusCode::BAD_GATEWAY,
        axum::Json(json!({
            "ok": false,
            "leg": st.mode().leg(),
            "error": "origin unreachable",
        })),
    )
        .into_response()
}

async fn send_to_origin(
    st: &SharedGw,
    method: &str,
    path: &str,
    parts: &axum::http::request::Parts,
    body: Body,
) -> Result<reqwest::Response, reqwest::Error> {
    let m = reqwest::Method::from_bytes(method.as_bytes()).expect("axum methods are valid");
    let url = format!("{}{}", st.origin, path);
    let mut req = st.http.request(m, url).headers(copy_req_headers(&parts.headers));
    if matches!(
        method,
        "POST" | "PUT" | "PATCH" | "DELETE"
    ) {
        let bytes = axum::body::to_bytes(body, 8 * 1024 * 1024)
            .await
            .unwrap_or_default();
        req = req.body(bytes);
    }
    req.send().await
}

fn split_response(
    resp: reqwest::Response,
) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = (axum::http::StatusCode, Vec<(String, String)>, Result<Vec<u8>, ()>)> + Send>,
> {
    Box::pin(async move {
        let status = axum::http::StatusCode::from_u16(resp.status().as_u16())
            .unwrap_or(axum::http::StatusCode::INTERNAL_SERVER_ERROR);
        let mut headers = Vec::new();
        for (k, v) in resp.headers() {
            if HOP_BY_HOP.contains(&k.as_str()) {
                continue;
            }
            if let Ok(val) = v.to_str() {
                headers.push((k.as_str().to_string(), val.to_string()));
            }
        }
        let body = match resp.bytes().await {
            Ok(b) => Ok(b.to_vec()),
            Err(_) => Err(()),
        };
        (status, headers, body)
    })
}

fn build_response(
    status: axum::http::StatusCode,
    headers: Vec<(String, String)>,
    body: Result<Vec<u8>, ()>,
) -> Response {
    let mut rb = axum::response::Response::builder().status(status);
    for (k, v) in headers {
        rb = rb.header(k.as_str(), v.as_str());
    }
    match body {
        Ok(bytes) => rb.body(Body::from(bytes)).unwrap_or_else(|_| {
            (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "body build").into_response()
        }),
        Err(()) => rb
            .body(Body::from("origin returned unbufferable stream"))
            .unwrap_or_else(|_| {
                (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "body build").into_response()
            }),
    }
}

fn cache_response(hit: proxy_cached::CachedResponse, stale: bool) -> Response {
    let status = axum::http::StatusCode::from_u16(hit.status)
        .unwrap_or(axum::http::StatusCode::INTERNAL_SERVER_ERROR);
    let mut rb = axum::response::Response::builder().status(status);
    for (k, v) in hit.headers {
        rb = rb.header(k.as_str(), v.as_str());
    }
    rb = rb.header("x-cache", if stale { "STALE" } else { "HIT" });
    rb.body(Body::from(hit.body))
        .unwrap_or_else(|_| (status, "cache rebuild").into_response())
}

// Alias module to satisfy the type path used above without a circular
// import: CachedResponse is defined in this same file's crate::proxy.
mod proxy_cached {
    pub use crate::proxy::CachedResponse;
}

/// Shadow mode: after a successful JSON response, look for media URLs and
/// ingest them into the mesh in the background (bounded, dedup'd).
async fn shadow_ingest_after(st: SharedGw, path: &str, resp: reqwest::Response) -> reqwest::Response {
    if st.mode() != Mode::Shadow {
        return resp;
    }
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    if !ct.contains("json") {
        return resp;
    }
    // Buffer once; rebuild the response so the caller still streams it.
    let status = resp.status();
    let bytes = match resp.bytes().await {
        Ok(b) => b.to_vec(),
        Err(_) => {
            return reqwest::Response::from(
                http::Response::builder()
                    .status(502)
                    .body(Vec::new())
                    .unwrap(),
            )
        }
    };
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let found = extract_media_urls(&text);
    let mut count = 0usize;
    for url in found.into_iter().take(8) {
        let object_id = media_object_id(&url);
        if st.manifests.exists(&object_id) {
            continue;
        }
        let req = crate::media::IngestRequest {
            url: if url.starts_with("http") {
                url.clone()
            } else {
                format!("{}{}", st.origin, url)
            },
            object_id,
            owner_id: "shadow".into(),
            media_type: String::new(),
        };
        let st2 = st.clone();
        tokio::spawn(async move {
            if let Err(e) = crate::media::ingest_object(&st2, &req).await {
                tracing::debug!(url = %req.url, "shadow ingest failed: {e}");
            }
        });
        count += 1;
    }
    if count > 0 {
        tracing::info!(%path, count, "shadow ingest queued");
    }
    // The proxy buffers shadow-mode JSON internally; fine at catalog sizes
    // (<= 8MB guarded upstream). Status is preserved.
    shadow_rebuild(bytes, ct, status)
}

fn shadow_rebuild(bytes: Vec<u8>, ct: String, status: reqwest::StatusCode) -> reqwest::Response {
    reqwest::Response::from(
        http::Response::builder()
            .status(status)
            .header("content-type", ct)
            .body(bytes)
            .unwrap(),
    )
}

/// Stable object id from a media URL (dedup + rendezvous key).
pub fn media_object_id(url: &str) -> String {
    let id = sub_common::b3hex(url.as_bytes());
    format!("media-{}", &id[..24])
}

/// Extract media URLs from a JSON document (heuristic, v1).
pub fn extract_media_urls(text: &str) -> Vec<String> {
    use regex::Regex;
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r#"(?:https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+|/uploads/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+)\.(?:jpg|jpeg|png|webp|avif|gif)"#)
            .unwrap()
    });
    let mut out = Vec::new();
    for m in re.find_iter(text) {
        let u = m.as_str().to_string();
        if !out.contains(&u) {
            out.push(u);
        }
    }
    out
}
