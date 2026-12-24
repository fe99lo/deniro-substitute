//! Gateway integration test — the whole Substitute story in one flow:
//!
//! 1. shadow mode proxies /api/products from a mock origin (and warms the
//!    mesh with media found in the JSON)
//! 2. GET /m/:object_id reassembles the media byte-exact from ciphertext
//!    shards spread over real (in-process) nodes
//! 3. admin switches the leg to substitute; health reports it
//! 4. a write in active mode is durably spooled; auth path fails closed

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::get;
use ed25519_dalek::SigningKey;
use rand::RngCore;
use sub_gateway::{GatewayConfig, GatewayState, Mode};
use sub_node::{NodeConfig, NodeState};
use tower::ServiceExt;

fn key() -> SigningKey {
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    SigningKey::from_bytes(&seed)
}

fn tmpdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "sub-gw-it-{tag}-{}-{}",
        std::process::id(),
        rand::rngs::OsRng.next_u32()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A realistic product image: high-entropy bytes so CDC slicing behaves.
fn media_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut v);
    v
}

async fn mock_origin(media: Vec<u8>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let img_bytes = std::sync::Arc::new(media);
    let base_for_json = base.clone();
    let app = axum::Router::new()
        .route(
            "/api/products",
            get(move || {
                let base = base_for_json.clone();
                async move {
                    axum::Json(serde_json::json!({
                        "products": [
                            {
                                "id": 1,
                                "name": "Deniro Hoodie",
                                "image": format!("{base}/img/test.png")
                            }
                        ]
                    }))
                }
            }),
        )
        .route(
            "/img/test.png",
            get(move || {
                let bytes = img_bytes.clone();
                async move {
                    (
                        [(axum::http::header::CONTENT_TYPE, "image/png")],
                        bytes.as_ref().clone(),
                    )
                }
            }),
        );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    base
}

#[tokio::test]
async fn full_leg_story() {
    let media = media_bytes(48 * 1024);
    let media_hash = sub_common::b3hex(&media);
    let origin = mock_origin(media.clone()).await;

    // ── one always-on node ───────────────────────────────────────────────
    let node_dir = tmpdir("node");
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let admin = key();
    let gw_key = key();
    let node_cfg = NodeConfig {
        node_id: "node-a".into(),
        data_dir: node_dir,
        cap_mb: 64,
        admin_pubkeys: vec![
            hex::encode(admin.verifying_key().to_bytes()),
            hex::encode(gw_key.verifying_key().to_bytes()), // gateway key
        ],
        node_token: Some("tok".into()),
    };
    let node = NodeState::new(node_cfg).unwrap();
    let node_app = sub_node::build_router(node.clone());

    // wrap node router into an HTTP service reachable by reqwest: spawn it
    let node_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let node_addr = node_listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(node_listener, node_app).await.unwrap() });

    // ── gateway in shadow mode against the mock origin ───────────────────
    let gw_dir = tmpdir("gw");
    // Persist a known gateway key so we can sign admin commands.
    std::fs::write(
        gw_dir.join("gateway.key"),
        hex::encode(gw_key.to_bytes()),
    )
    .unwrap();
    let cfg = GatewayConfig {
        mode: Mode::Shadow,
        origin_url: origin.clone(),
        nodes: vec![sub_common::NodeSpec {
            id: "node-a".into(),
            url: format!("http://{node_addr}"),
            tier: "always-on".into(),
        }],
        data_dir: gw_dir.clone(),
        admin_pubkeys: vec![hex::encode(admin.verifying_key().to_bytes())],
        node_token: Some("tok".into()),
        ..Default::default()
    };
    let gw = GatewayState::new(cfg).unwrap();
    let gw_app = sub_gateway::build_router(gw.clone());

    fn r(method: axum::http::Method, uri: &str, body: Option<Vec<u8>>) -> Request<Body> {
        let has_body = body.is_some();
        let b = body.map(Body::from).unwrap_or_else(Body::empty);
        let mut rb = Request::builder().method(method).uri(uri);
        if has_body {
            rb = rb.header("content-type", "application/json");
        }
        rb.body(b).unwrap()
    }

    // 1) proxy /api/products through the gateway (shadow)
    let resp = gw_app
        .clone()
        .oneshot(r(axum::http::Method::GET, "/api/products", None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    assert!(String::from_utf8_lossy(&body).contains("Deniro Hoodie"));

    // 2) shadow mode should have queued ingest of the image URL; wait for it
    let mut ingested = false;
    for _ in 0..60 {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        if gw.manifests.count() > 0 {
            ingested = true;
            break;
        }
    }
    assert!(ingested, "shadow ingest never landed");

    // 3) reassemble the media through the mesh — byte-exact
    let object_id =
        sub_gateway::proxy::media_object_id(&format!("{origin}/img/test.png"));
    let resp = gw_app
        .clone()
        .oneshot(r(axum::http::Method::GET, &format!("/m/{object_id}"), None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let got = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&got[..], &media[..], "mesh reassembly must be byte-exact");
    assert_eq!(sub_common::b3hex(&got), media_hash);

    // 4) switch the leg to substitute (signed admin command)
    let env = sub_common::cmd::Envelope::sign(
        &admin,
        sub_common::cmd::Command::SwitchLeg {
            leg: "substitute".into(),
        },
    );
    let resp = gw_app
        .clone()
        .oneshot(r(
            axum::http::Method::POST,
            "/admin/cmd",
            Some(serde_json::to_vec(&env).unwrap()),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(gw.mode(), Mode::Active);

    // health reports the substitute leg
    let resp = gw_app
        .clone()
        .oneshot(r(axum::http::Method::GET, "/api/health", None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let v: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    assert_eq!(v["leg"], "substitute");
    assert_eq!(v["rail"], "substitute");

    // 5) a normal write in active mode -> spooled durably
    let resp = gw_app
        .clone()
        .oneshot(r(
            axum::http::Method::POST,
            "/api/products",
            Some(br#"{"name":"New Product"}"#.to_vec()),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let v: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    assert_eq!(v["spooled"], serde_json::Value::Bool(true));
    assert_eq!(gw.spool.len(), 1);

    // 6) auth path fails CLOSED (never spooled)
    let resp = gw_app
        .clone()
        .oneshot(r(
            axum::http::Method::POST,
            "/api/auth/login",
            Some(br#"{"user":"x"}"#.to_vec()),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let v: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    assert!(v.get("spooled").is_none());
    assert_eq!(gw.spool.len(), 1, "auth must never be spooled");

    // 7) user deletion right: signed DeleteShards crypto-shreds the object
    let manifest = gw.manifests.get(&object_id).unwrap();
    assert!(!manifest.envelope_key_b64.is_empty());
    let env = sub_common::cmd::Envelope::sign(
        &admin,
        sub_common::cmd::Command::DeleteShards {
            hashes: vec![],
            object_id: Some(object_id.clone()),
            reason: Some("owner requested deletion".into()),
        },
    );
    let resp = gw_app
        .clone()
        .oneshot(r(
            axum::http::Method::POST,
            "/admin/cmd",
            Some(serde_json::to_vec(&env).unwrap()),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        gw.manifests.get(&object_id).is_none(),
        "manifest must be tombstoned"
    );
    // the shard is gone from the node too
    let h = &manifest.slices[0].hash;
    let resp = node
        .store
        .get(h)
        .map(|_| true)
        .unwrap_or(false);
    assert!(!resp, "shard must be deleted from the node");
}
