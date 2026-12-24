//! sub-slice — safe Rust wrapper over the C++ Slice Engine.
//!
//! Pipeline: `shard()` turns an object into CDC slices + Cauchy parity;
//! every slice is sealed with a per-object XChaCha20-Poly1305 envelope key
//! (`env::seal`) before it ever leaves the gateway, so nodes store only
//! ciphertext — a node compromise leaks nothing, and deleting the envelope
//! key (held outside the mesh) crypto-shreds the object even if ciphertext
//! copies survive on devices.

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use serde::{Deserialize, Serialize};
use std::os::raw::{c_char, c_int};

// ── C ABI of the Slice Engine (cpp/slicec.cpp) ────────────────────────────
extern "C" {
    fn sl_plan_buffer(
        input: *const u8,
        len: usize,
        target: usize,
        min: usize,
        max: usize,
        out_offsets: *mut usize,
        out_lens: *mut usize,
        max_slices: usize,
        out_n: *mut usize,
    ) -> c_int;
    fn sl_parity_encode(
        data: *const *const u8,
        k: usize,
        m: usize,
        slice_len: usize,
        out_parity: *mut u8,
    ) -> c_int;
    fn sl_parity_reconstruct(
        slices: *mut *mut u8,
        lost: *const c_int,
        k: usize,
        m: usize,
        slice_len: usize,
    ) -> c_int;
    fn sl_selftest() -> c_int;
    fn sl_version() -> *const c_char;
}

/// Assert the C++ engine passes its GF/chunk self-check. Call once at boot.
pub fn engine_ready() -> Result<(), String> {
    let rc = unsafe { sl_selftest() };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!("slicec self-test failed with code {rc}"))
    }
}

pub fn engine_version() -> String {
    unsafe {
        let p = sl_version();
        if p.is_null() {
            return "unknown".into();
        }
        // sl_version points at a static string — borrow, never own.
        std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SliceConfig {
    /// Desired average slice size in bytes. 4096 gives "minikilobyte"
    /// shards as specified by the Substitute design.
    pub target: usize,
    pub min: usize,
    pub max: usize,
    /// Number of parity slices (survive this many lost slices).
    pub parity: usize,
}

impl Default for SliceConfig {
    fn default() -> Self {
        SliceConfig {
            target: 4096,
            min: 1024,
            max: 16384,
            parity: 3,
        }
    }
}

/// CDC boundaries of `data`: (offset, len) pairs.
pub fn plan(data: &[u8], cfg: &SliceConfig) -> Result<Vec<(usize, usize)>, String> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    // Upper bound: one slice per `min` bytes, plus the tail.
    let cap = data.len() / cfg.min.max(1) + 2;
    let mut offsets = vec![0usize; cap];
    let mut lens = vec![0usize; cap];
    let mut n = 0usize;
    let rc = unsafe {
        sl_plan_buffer(
            data.as_ptr(),
            data.len(),
            cfg.target,
            cfg.min,
            cfg.max,
            offsets.as_mut_ptr(),
            lens.as_mut_ptr(),
            cap,
            &mut n,
        )
    };
    if rc != 0 {
        return Err(format!("sl_plan_buffer rc={rc}"));
    }
    Ok(offsets[..n]
        .iter()
        .zip(lens[..n].iter())
        .map(|(o, l)| (*o, *l))
        .collect())
}

/// Result of sharding one object: unpadded data slices + parity rows of
/// uniform width `slice_len`.
#[derive(Debug, Clone)]
pub struct Sharded {
    pub data: Vec<Vec<u8>>,
    pub parity: Vec<Vec<u8>>,
    /// Width used for parity math (max slice len; data slices shorter than
    /// this were zero-padded for the encode, their real lens stay in
    /// `data_lens`).
    pub slice_len: usize,
    pub data_lens: Vec<usize>,
}

/// Slice + parity encode one object.
pub fn shard(data: &[u8], cfg: &SliceConfig) -> Result<Sharded, String> {
    let bounds = plan(data, cfg)?;
    if bounds.is_empty() {
        return Ok(Sharded {
            data: Vec::new(),
            parity: Vec::new(),
            slice_len: 0,
            data_lens: Vec::new(),
        });
    }
    let slice_len = bounds.iter().map(|(_, l)| *l).max().unwrap_or(1);
    let mut padded: Vec<Vec<u8>> = bounds
        .iter()
        .map(|(o, l)| {
            let mut v = data[*o..*o + *l].to_vec();
            v.resize(slice_len, 0);
            v
        })
        .collect();
    let k = padded.len();
    let m = cfg.parity;
    let mut parity = vec![0u8; m * slice_len];
    let ptrs: Vec<*const u8> = padded.iter().map(|v| v.as_ptr()).collect();
    let rc = unsafe { sl_parity_encode(ptrs.as_ptr(), k, m, slice_len, parity.as_mut_ptr()) };
    if rc != 0 {
        return Err(format!("sl_parity_encode rc={rc}"));
    }
    let data_lens: Vec<usize> = bounds.iter().map(|(_, l)| *l).collect();
    // Trim padding off the returned data slices; parity stays full-width.
    for (v, l) in padded.iter_mut().zip(data_lens.iter()) {
        v.truncate(*l);
    }
    Ok(Sharded {
        data: padded,
        parity: parity
            .chunks(slice_len)
            .map(|c| c.to_vec())
            .collect(),
        slice_len,
        data_lens,
    })
}

/// Rebuild lost slices. Input is the full k+m slice set (`None` = lost).
/// Data slices may be unpadded; they are re-padded for the math.
/// Returns the full padded slice set (data then parity), ready for
/// `reassemble` (which trims by the manifest lens).
pub fn reconstruct(
    present: &[Option<Vec<u8>>],
    lens: &[usize],
    slice_len: usize,
) -> Result<Vec<Vec<u8>>, String> {
    let k = lens.len();
    let m = present.len() - k;
    if m == 0 || k == 0 {
        return Err("bad schema".into());
    }
    let mut bufs: Vec<Vec<u8>> = Vec::with_capacity(k + m);
    let mut lost: Vec<c_int> = Vec::with_capacity(k + m);
    for (i, s) in present.iter().enumerate() {
        match s {
            Some(v) => {
                let mut b = v.clone();
                b.resize(slice_len, 0);
                bufs.push(b);
                lost.push(0);
            }
            None => {
                bufs.push(vec![0xEE; slice_len]);
                // Missing DATA slices are unknowns the solver must find;
                // missing PARITY slices are marked lost so the engine
                // ignores them as equations and rebuilds them after.
                lost.push(1);
            }
        }
    }
    // count lost data; need surviving parity >= lost data
    let lost_data = lost[..k].iter().filter(|&&x| x == 1).count();
    let surviving_parity = lost[k..].iter().filter(|&&x| x == 0).count();
    if lost_data > surviving_parity {
        return Err(format!(
            "unrecoverable: {lost_data} data slices lost but only {surviving_parity} parity rows survive"
        ));
    }
    let mut ptrs: Vec<*mut u8> = bufs.iter_mut().map(|v| v.as_mut_ptr()).collect();
    let rc = unsafe { sl_parity_reconstruct(ptrs.as_mut_ptr(), lost.as_ptr(), k, m, slice_len) };
    if rc != 0 {
        return Err(format!("sl_parity_reconstruct rc={rc}"));
    }
    Ok(bufs)
}

/// Concatenate padded slices back into the object, trimming each data
/// slice to its manifest length.
pub fn reassemble(padded: &[Vec<u8>], lens: &[usize]) -> Vec<u8> {
    let mut out = Vec::with_capacity(lens.iter().sum());
    for (v, l) in padded.iter().zip(lens) {
        let take = (*l).min(v.len());
        out.extend_from_slice(&v[..take]);
    }
    out
}

// ── Per-object envelope encryption ────────────────────────────────────────

pub mod env {
    use super::*;

    /// Deterministic per-(object, index) nonce derived with BLAKE3 — unique
    /// under the per-object key, and stable so any node can verify.
    fn nonce24(object_id: &str, index: usize) -> XNonce {
        let mut h = blake3::Hasher::new();
        h.update(object_id.as_bytes());
        h.update(b"/");
        h.update(index.to_string().as_bytes());
        let d = h.finalize();
        *XNonce::from_slice(&d.as_bytes()[0..24])
    }

    /// Seal one slice: ciphertext = XChaCha20-Poly1305(key, nonce, slice).
    pub fn seal(key: &[u8; 32], object_id: &str, index: usize, plaintext: &[u8]) -> Vec<u8> {
        let cipher = XChaCha20Poly1305::new_from_slice(key).expect("key len checked");
        let nonce = nonce24(object_id, index);
        cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: object_id.as_bytes(),
                },
            )
            .expect("XChaCha20 encryption cannot fail with valid input")
    }

    /// Open one sealed slice. Errors on tampering (Poly1305 tag mismatch).
    pub fn open(key: &[u8; 32], object_id: &str, index: usize, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
        let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| "bad key".to_string())?;
        let nonce = nonce24(object_id, index);
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: object_id.as_bytes(),
                },
            )
            .map_err(|_| "decryption failed — wrong key or tampered ciphertext".to_string())
    }
}

/// Generate a fresh random envelope key.
pub fn new_envelope_key() -> [u8; 32] {
    use rand::RngCore;
    let mut k = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut k);
    k
}

// ── Manifest ──────────────────────────────────────────────────────────────

/// Where one ciphertext shard lives.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShardRef {
    pub index: usize,
    /// BLAKE3 of the CIPHERTEXT (what the node stores and verifies).
    pub hash: String,
    /// Plaintext slice length (parity rows use slice_len).
    #[serde(default)]
    pub len: usize,
    /// Node id chosen at ingest time; readers fall back to rendezvous.
    #[serde(default)]
    pub node: String,
}

/// Object manifest. The envelope key lives HERE (gateway/admin storage),
/// never on nodes — deleting it is the crypto-shred.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObjectManifest {
    pub object_id: String,
    pub owner_id: String,
    pub media_type: String,
    pub size: usize,
    pub k: usize,
    pub m: usize,
    pub slice_len: usize,
    pub slices: Vec<ShardRef>,
    pub plain_b3: String,
    pub envelope_key_b64: String,
    pub created_at_ms: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_self_test_passes() {
        engine_ready().unwrap();
        assert!(engine_version().starts_with("slicec"));
    }

    #[test]
    fn shard_reassemble_roundtrip() {
        let data: Vec<u8> = (0..50_000u32).map(|i| (i * 31 % 251) as u8).collect();
        let cfg = SliceConfig::default();
        let sh = shard(&data, &cfg).unwrap();
        assert!(!sh.parity.is_empty());
        let rebuilt = reassemble(&sh.data, &sh.data_lens);
        assert_eq!(rebuilt, data);
    }

    #[test]
    fn reconstruct_after_loss() {
        let data: Vec<u8> = (0..80_000u32).map(|i| (i as u8) ^ (i >> 8) as u8).collect();
        let cfg = SliceConfig {
            target: 4096,
            min: 1024,
            max: 16384,
            parity: 2,
        };
        let sh = shard(&data, &cfg).unwrap();
        let k = sh.data.len();
        let mut present: Vec<Option<Vec<u8>>> = sh.data.iter().cloned().map(Some).collect();
        present.push(Some(sh.parity[0].clone()));
        present.push(Some(sh.parity[1].clone()));
        // lose data slice 2 and parity row 1
        present[2] = None;
        present[k + 1] = None;
        let rebuilt = reconstruct(&present, &sh.data_lens, sh.slice_len).unwrap();
        let obj = reassemble(&rebuilt[..k], &sh.data_lens);
        assert_eq!(obj, data);
    }

    #[test]
    fn unrecoverable_detected() {
        let data = vec![7u8; 10_000];
        let cfg = SliceConfig {
            target: 2048,
            min: 512,
            max: 4096,
            parity: 1,
        };
        let sh = shard(&data, &cfg).unwrap();
        let k = sh.data.len();
        let mut present: Vec<Option<Vec<u8>>> = sh.data.iter().cloned().map(Some).collect();
        present.push(None); // its only parity row lost
        present[0] = None; // plus a data slice
        assert!(reconstruct(&present, &sh.data_lens, sh.slice_len).is_err());
    }

    #[test]
    fn envelope_seal_open_roundtrip() {
        let key = new_envelope_key();
        let ct = env::seal(&key, "object:1", 3, b"hello deniro");
        assert_ne!(ct, b"hello deniro");
        let pt = env::open(&key, "object:1", 3, &ct).unwrap();
        assert_eq!(pt, b"hello deniro");
        // wrong index / wrong object / tampered bytes must all fail
        assert!(env::open(&key, "object:1", 4, &ct).is_err());
        assert!(env::open(&key, "object:2", 3, &ct).is_err());
        let mut tampered = ct.clone();
        tampered[0] ^= 1;
        assert!(env::open(&key, "object:1", 3, &tampered).is_err());
    }

    #[test]
    fn manifest_json_roundtrip() {
        let m = ObjectManifest {
            object_id: "product:9".into(),
            owner_id: "shop:2".into(),
            media_type: "image/webp".into(),
            size: 123,
            k: 4,
            m: 2,
            slice_len: 4096,
            slices: vec![ShardRef {
                index: 0,
                hash: "abc".into(),
                len: 4096,
                node: "node-a".into(),
            }],
            plain_b3: "def".into(),
            envelope_key_b64: "AAA=".into(),
            created_at_ms: 1,
        };
        let s = serde_json::to_string(&m).unwrap();
        let back: ObjectManifest = serde_json::from_str(&s).unwrap();
        assert_eq!(back.object_id, "product:9");
    }
}
