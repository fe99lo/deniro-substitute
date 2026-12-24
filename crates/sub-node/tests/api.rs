//! Node HTTP API integration tests — in-process router, real store, real
//! signatures.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use ed25519_dalek::SigningKey;
use rand::RngCore;
use sub_node::{NodeConfig, NodeState};
use tower::ServiceExt;

fn test_node() -> (std::path::PathBuf, axum::Router) {
    let dir = std::env::temp_dir().join(format!(
        "sub-node-api-{}-{}",
        std::process::id(),
        rand::rngs::OsRng.next_u32()
    ));
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let sk = SigningKey::from_bytes(&seed);
    let cfg = NodeConfig {
        node_id: "test-node".into(),
        data_dir: dir.clone(),
        cap_mb: 64,
        admin_pubkeys: vec![hex::encode(sk.verifying_key().to_bytes())],
        node_token: Some("tok-123".into()),
    };
    let st = NodeState::new(cfg).unwrap();
    (dir, sub_node::build_router(st))
}

fn req(method: axum::http::Method, uri: &str, body: Option<Vec<u8>>) -> Request<Body> {
    let has_body = body.is_some();
    let b = body.map(Body::from).unwrap_or_else(Body::empty);
    let mut rb = Request::builder().method(method).uri(uri);
    if has_body {
        rb = rb.header("content-type", "application/json");
    }
    rb.body(b).unwrap()
}

#[tokio::test]
async fn health_and_shard_roundtrip() {
    let (_dir, app) = test_node();

    // health
    let resp = app.clone().oneshot(req(axum::http::Method::GET, "/health", None)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let v: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(v["ok"], serde_json::Value::Bool(true));
    assert_eq!(v["rail"], "substitute");

    // put without token -> 401
    let payload = b"deniro test shard".to_vec();
    let h = sub_common::b3hex(&payload);
    let resp = app
        .clone()
        .oneshot(req(axum::http::Method::PUT, &format!("/shard/{h}"), Some(payload.clone())))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // put with token -> 201
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(axum::http::Method::PUT)
                .uri(format!("/shard/{h}"))
                .header("authorization", "Bearer tok-123")
                .body(Body::from(payload.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    // get -> bytes
    let resp = app
        .clone()
        .oneshot(req(axum::http::Method::GET, &format!("/shard/{h}"), None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let got = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&got[..], &payload[..]);

    // wrong hash -> 400
    let bad = sub_common::b3hex(b"different");
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(axum::http::Method::PUT)
                .uri(format!("/shard/{bad}"))
                .header("authorization", "Bearer tok-123")
                .body(Body::from(payload.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn admin_requires_signature_and_works() {
    let (dir, app) = test_node();
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let outsider = SigningKey::from_bytes(&seed);

    // 1) key not on whitelist -> 403
    let env = sub_common::cmd::Envelope::sign(&outsider, sub_common::cmd::Command::Ping);
    let resp = app
        .clone()
        .oneshot(req(
            axum::http::Method::POST,
            "/admin/cmd",
            Some(serde_json::to_vec(&env).unwrap()),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 2) node with a KNOWN whitelisted key: full signed lifecycle
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let sk = SigningKey::from_bytes(&seed);
    let dir2 = dir.parent().unwrap().join(format!("known-{}", rand::rngs::OsRng.next_u32()));
    let cfg = NodeConfig {
        node_id: "test-node-2".into(),
        data_dir: dir2,
        cap_mb: 64,
        admin_pubkeys: vec![hex::encode(sk.verifying_key().to_bytes())],
        node_token: None,
    };
    let st = NodeState::new(cfg).unwrap();
    let app2 = sub_node::build_router(st);

    // no token configured: public PUT
    let payload = b"to-be-shredded".to_vec();
    let h = sub_common::b3hex(&payload);
    let resp = app2
        .clone()
        .oneshot(req(axum::http::Method::PUT, &format!("/shard/{h}"), Some(payload)))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    // signed DeleteShards (user deletion right)
    let env = sub_common::cmd::Envelope::sign(
        &sk,
        sub_common::cmd::Command::DeleteShards {
            hashes: vec![h.clone()],
            object_id: Some("test-object".into()),
            reason: Some("user deletion right".into()),
        },
    );
    let resp = app2
        .clone()
        .oneshot(req(
            axum::http::Method::POST,
            "/admin/cmd",
            Some(serde_json::to_vec(&env).unwrap()),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let v: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    assert_eq!(v["ok"], serde_json::Value::Bool(true));

    // shard gone
    let resp = app2
        .clone()
        .oneshot(req(axum::http::Method::GET, &format!("/shard/{h}"), None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // nonce replay rejected
    let resp = app2
        .oneshot(req(
            axum::http::Method::POST,
            "/admin/cmd",
            Some(serde_json::to_vec(&env).unwrap()),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}
