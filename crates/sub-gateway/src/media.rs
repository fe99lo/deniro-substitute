//! Media ingest + reassembly — the mesh's data plane.
//!
//! Ingest (gateway, admin-signed `Ingest` command): fetch bytes -> CDC
//! slice (C++ engine) -> Cauchy parity -> seal every slice with the
//! object's envelope key -> spread ciphertext shards across nodes
//! (rendezvous placement) -> write manifest + pin shards on nodes.
//!
//! Reassembly: fetch manifest -> pull shards (any k of k+m survive) ->
//! open each envelope -> RS-rebuild lost data slices -> concat -> verify
//! BLAKE3 == manifest.plain_b3 -> serve byte-exact. Slicing is exact, so
//! display quality is identical to the origin file — no transcoding.

use serde::Deserialize;
use serde_json::json;
use sub_common::cmd::Envelope;
use sub_slice::{ObjectManifest, ShardRef};

#[derive(Deserialize, Debug, Clone)]
pub struct IngestRequest {
    pub url: String,
    pub object_id: String,
    #[serde(default)]
    pub owner_id: String,
    #[serde(default)]
    pub media_type: String,
}

impl IngestRequest {
    pub fn into_command(self) -> sub_common::cmd::Command {
        sub_common::cmd::Command::Ingest {
            url: self.url,
            object_id: self.object_id,
            owner_id: self.owner_id,
            media_type: self.media_type,
        }
    }
}

/// Fetch + slice + seal + spread one object. Idempotent on object_id.
pub async fn ingest_object(
    st: &crate::GatewayState,
    req: &IngestRequest,
) -> Result<serde_json::Value, String> {
    if st.manifests.exists(&req.object_id) {
        return Ok(json!({
            "ok": true,
            "skipped": true,
            "detail": "object already in mesh",
            "object_id": req.object_id,
        }));
    }
    if st.nodes.is_empty() {
        return Err("no nodes registered in the fleet".into());
    }

    // 1) fetch source bytes
    let resp = st
        .http
        .get(&req.url)
        .timeout(std::time::Duration::from_secs(30))
        .send()
        .await
        .map_err(|e| format!("fetch failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("fetch status {}", resp.status()));
    }
    let media_type = if req.media_type.is_empty() {
        resp.headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.split(';').next().unwrap_or("application/octet-stream").to_string())
            .unwrap_or_else(|| "application/octet-stream".into())
    } else {
        req.media_type.clone()
    };
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("read failed: {e}"))?
        .to_vec();
    if bytes.is_empty() {
        return Err("empty object".into());
    }

    // 2) slice + parity (C++ engine)
    let cfg = sub_slice::SliceConfig::default();
    let sh = sub_slice::shard(&bytes, &cfg)?;
    let k = sh.data.len();
    let m = sh.parity.len();

    // 3) per-object envelope key; seal every slice (data AND parity)
    let key = sub_slice::new_envelope_key();
    let key_b64 = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        key,
    );

    let mut shard_refs: Vec<ShardRef> = Vec::with_capacity(k + m);
    let mut sealed: Vec<(usize, String, Vec<u8>)> = Vec::with_capacity(k + m);
    for (i, slice) in sh.data.iter().enumerate() {
        let ct = sub_slice::env::seal(&key, &req.object_id, i, slice);
        let hash = sub_common::b3hex(&ct);
        shard_refs.push(ShardRef {
            index: i,
            hash: hash.clone(),
            len: slice.len(),
            node: String::new(),
        });
        sealed.push((i, hash, ct));
    }
    for (i, pslice) in sh.parity.iter().enumerate() {
        let index = k + i;
        let ct = sub_slice::env::seal(&key, &req.object_id, index, pslice);
        let hash = sub_common::b3hex(&ct);
        shard_refs.push(ShardRef {
            index,
            hash: hash.clone(),
            len: pslice.len(),
            node: String::new(),
        });
        sealed.push((index, hash, ct));
    }

    // 4) spread: rendezvous placement, one node per shard index
    let ids: Vec<String> = st.nodes.iter().map(|n| n.id.clone()).collect();
    for (index, hash, ct) in &sealed {
        let chosen = sub_common::mesh::pick(
            &ids,
            &format!("{}/{}", req.object_id, index),
            1,
        );
        let node_id = chosen
            .first()
            .cloned()
            .ok_or("placement returned no node")?;
        let node = st
            .nodes
            .iter()
            .find(|n| n.id == node_id)
            .ok_or("chosen node missing from fleet")?;
        let mut put = st
            .http
            .put(format!("{}/shard/{}", node.url, hash))
            .timeout(std::time::Duration::from_secs(15));
        if let Some(tok) = &st.node_token {
            put = put.header("authorization", format!("Bearer {tok}"));
        }
        let resp = put.body(ct.clone()).send().await.map_err(|e| {
            format!("node {node_id} put failed: {e}")
        })?;
        if !resp.status().is_success() {
            return Err(format!(
                "node {node_id} refused shard {index} (status {})",
                resp.status()
            ));
        }
        if let Some(sr) = shard_refs.iter_mut().find(|s| s.index == *index) {
            sr.node = node_id.clone();
        }
    }

    // 5) manifest (envelope key lives HERE, never on a node)
    let manifest = ObjectManifest {
        object_id: req.object_id.clone(),
        owner_id: req.owner_id.clone(),
        media_type,
        size: bytes.len(),
        k,
        m,
        slice_len: sh.slice_len,
        slices: shard_refs,
        plain_b3: sub_common::b3hex(&bytes),
        envelope_key_b64: key_b64,
        created_at_ms: sub_common::now_ms(),
    };
    st.manifests
        .put(&manifest)
        .map_err(|e| format!("manifest write failed: {e}"))?;

    // 6) pin shards on every touched node so capacity guards never evict
    let hashes: Vec<String> = manifest.slices.iter().map(|s| s.hash.clone()).collect();
    for node in &st.nodes {
        let env = Envelope::sign(
            &st.sk,
            sub_common::cmd::Command::PinShards { hashes: hashes.clone() },
        );
        let _ = st
            .http
            .post(format!("{}/admin/cmd", node.url))
            .json(&env)
            .timeout(std::time::Duration::from_secs(5))
            .send()
            .await;
    }

    Ok(json!({
        "ok": true,
        "object_id": req.object_id,
        "size": bytes.len(),
        "k": k,
        "m": m,
        "slice_len": sh.slice_len,
        "plain_b3": manifest.plain_b3,
        "media_type": manifest.media_type,
    }))
}

/// Pull one ciphertext shard, trying the manifest node first, then the
/// rest of the fleet in rendezvous order. Verifies BLAKE3 of ciphertext.
async fn fetch_shard(
    st: &crate::GatewayState,
    ids: &[String],
    hash: &str,
    prefer: &str,
) -> Option<Vec<u8>> {
    let mut order = sub_common::mesh::pick(ids, hash, ids.len());
    if let Some(pos) = order.iter().position(|x| x == prefer) {
        order.swap(0, pos);
    }
    for node_id in &order {
        let node = match st.nodes.iter().find(|n| n.id == *node_id) {
            Some(n) => n,
            None => continue,
        };
        if let Ok(resp) = st
            .http
            .get(format!("{}/shard/{}", node.url, hash))
            .timeout(std::time::Duration::from_secs(8))
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(bytes) = resp.bytes().await {
                    let bytes = bytes.to_vec();
                    if sub_common::b3hex(&bytes) == hash.to_lowercase() {
                        return Some(bytes);
                    }
                    tracing::warn!(%node_id, %hash, "node served corrupt shard — integrity check");
                }
            }
        }
    }
    None
}

/// Reassemble one object byte-exact.
pub async fn reassemble_object(
    st: &crate::GatewayState,
    manifest: &ObjectManifest,
) -> Result<(Vec<u8>, String), String> {
    let key_b = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        &manifest.envelope_key_b64,
    )
    .map_err(|_| "bad envelope key b64".to_string())?;
    let key: [u8; 32] = key_b
        .try_into()
        .map_err(|_| "bad envelope key len".to_string())?;

    let k = manifest.k as usize;
    let m = manifest.m as usize;
    let ids: Vec<String> = st.nodes.iter().map(|n| n.id.clone()).collect();

    // Fetch ciphertext shards (sequential per-shard, fleet-wide fallback).
    let mut present: Vec<Option<Vec<u8>>> = Vec::with_capacity(k + m);
    for sr in &manifest.slices {
        match fetch_shard(st, &ids, &sr.hash, &sr.node).await {
            Some(ct) => present.push(Some(ct)),
            None => {
                tracing::warn!(object = %manifest.object_id, index = sr.index, "shard unavailable");
                present.push(None);
            }
        }
    }

    // Decrypt every present slice (data and parity).
    let mut plain: Vec<Option<Vec<u8>>> = Vec::with_capacity(k + m);
    let mut data_ok = 0usize;
    for (i, p) in present.iter().enumerate() {
        match p {
            Some(ct) => match sub_slice::env::open(&key, &manifest.object_id, i, ct) {
                Ok(pt) => {
                    if i < k {
                        data_ok += 1;
                    }
                    plain.push(Some(pt));
                }
                Err(_) => plain.push(None),
            },
            None => plain.push(None),
        }
    }
    if data_ok < k {
        let surviving = plain.iter().filter(|x| x.is_some()).count();
        if surviving < k {
            return Err(format!(
                "only {surviving}/{k} slices available (k+m={}), object unrecoverable from this fleet",
                k + m
            ));
        }
    }
    let lens = manifest.slices[..k].iter().map(|s| s.len).collect::<Vec<_>>();
    let padded: Vec<Vec<u8>> = if data_ok < k {
        sub_slice::reconstruct(&plain, &lens, manifest.slice_len)?
    } else {
        plain
            .into_iter()
            .map(|o| o.expect("present by count check"))
            .collect()
    };
    let obj = sub_slice::reassemble(&padded[..k], &lens);
    if sub_common::b3hex(&obj) != manifest.plain_b3 {
        return Err("reassembled object failed final integrity check".into());
    }
    Ok((obj, manifest.media_type.clone()))
}
