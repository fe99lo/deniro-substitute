//! Object manifest store.
//!
//! Manifests map `object_id -> {shard hashes, node placement, envelope
//! key}`. The envelope key lives ONLY here (and in admin backups), never
//! on nodes. Tombstoning an manifest drops the key: every surviving
//! ciphertext copy becomes mathematically undecryptable — the crypto-shred
//! that implements the user's right to deletion.

use serde_json::json;
use std::fs;
use std::path::PathBuf;
use sub_slice::ObjectManifest;

pub struct ManifestStore {
    dir: PathBuf,
}

impl ManifestStore {
    pub fn open(dir: &std::path::Path) -> std::io::Result<ManifestStore> {
        fs::create_dir_all(dir)?;
        let tomb = dir.join("tombstones");
        fs::create_dir_all(tomb)?;
        Ok(ManifestStore {
            dir: dir.to_path_buf(),
        })
    }

    fn path_for(&self, object_id: &str) -> PathBuf {
        let safe: String = object_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        self.dir.join(format!("{safe}.json"))
    }

    pub fn get(&self, object_id: &str) -> Option<ObjectManifest> {
        let bytes = fs::read(self.path_for(object_id)).ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    pub fn put(&self, m: &ObjectManifest) -> std::io::Result<()> {
        let path = self.path_for(&m.object_id);
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, serde_json::to_vec_pretty(m)?)?;
        fs::rename(&tmp, &path)
    }

    pub fn exists(&self, object_id: &str) -> bool {
        self.path_for(object_id).exists()
    }

    pub fn count(&self) -> usize {
        fs::read_dir(&self.dir)
            .map(|rd| {
                rd.flatten()
                    .filter(|e| {
                        e.path()
                            .extension()
                            .map(|x| x == "json")
                            .unwrap_or(false)
                    })
                    .count()
            })
            .unwrap_or(0)
    }

    /// Crypto-shred: tombstone the manifest (drops the envelope key).
    pub fn tombstone(&self, object_id: &str) -> bool {
        let path = self.path_for(object_id);
        if !path.exists() {
            return false;
        }
        let ts = sub_common::now_ms();
        let dest = self
            .dir
            .join("tombstones")
            .join(format!("{ts}_{}", path.file_name().unwrap_or_default().to_string_lossy()));
        fs::rename(&path, &dest).is_ok()
    }

    pub fn tombstones(&self) -> Vec<serde_json::Value> {
        fs::read_dir(self.dir.join("tombstones"))
            .map(|rd| {
                rd.flatten()
                    .filter_map(|e| {
                        let name = e.file_name().to_string_lossy().into_owned();
                        Some(json!({ "tombstone": name }))
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
}
