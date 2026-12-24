//! Content-addressed shard store.
//!
//! Layout: `<root>/shards/<2-hex>/<blake3hex>` — ciphertext only. Writes
//! are atomic (tmp file + rename), reads re-verify the BLAKE3 hash so a
//! bit-rotted or tampered shard is detected at read time, never silently
//! served.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub struct Store {
    root: PathBuf,
    cap_bytes: u64,
}

#[derive(Debug)]
pub enum StoreError {
    NotFound,
    HashMismatch { expected: String, got: String },
    CapacityFull { used: u64, cap: u64 },
    Io(std::io::Error),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::NotFound => write!(f, "shard not found"),
            StoreError::HashMismatch { expected, got } => {
                write!(f, "hash mismatch: expected {expected}, got {got}")
            }
            StoreError::CapacityFull { used, cap } => write!(f, "capacity full: {used}/{cap}"),
            StoreError::Io(e) => write!(f, "io: {e}"),
        }
    }
}

impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> Self {
        StoreError::Io(e)
    }
}

impl Store {
    /// Open (or create) a store. Scans existing shards to compute usage.
    pub fn open(root: &Path, cap_bytes: u64) -> std::io::Result<Store> {
        let shards = root.join("shards");
        fs::create_dir_all(&shards)?;
        fs::create_dir_all(root.join("tmp"))?;
        Ok(Store {
            root: root.to_path_buf(),
            cap_bytes,
        })
    }

    fn shard_path(&self, hash_hex: &str) -> PathBuf {
        let prefix: String = hash_hex.chars().take(2).collect();
        self.root.join("shards").join(prefix).join(hash_hex)
    }

    /// Used bytes (walks the shards dir — cheap for realistic shard counts,
    /// called at startup and by /health).
    pub fn used_bytes(&self) -> u64 {
        let mut total = 0u64;
        let shards = self.root.join("shards");
        if let Ok(rd) = fs::read_dir(&shards) {
            for pfx in rd.flatten() {
                if let Ok(rd2) = fs::read_dir(pfx.path()) {
                    for f in rd2.flatten() {
                        if let Ok(md) = f.metadata() {
                            total += md.len();
                        }
                    }
                }
            }
        }
        total
    }

    pub fn shard_count(&self) -> u64 {
        let mut total = 0u64;
        let shards = self.root.join("shards");
        if let Ok(rd) = fs::read_dir(&shards) {
            for pfx in rd.flatten() {
                if let Ok(rd2) = fs::read_dir(pfx.path()) {
                    total += rd2.count() as u64;
                }
            }
        }
        total
    }

    pub fn cap_bytes(&self) -> u64 {
        self.cap_bytes
    }

    /// Store bytes under `hash_hex` after verifying content matches the
    /// claimed hash. Returns true if newly written, false if it existed.
    pub fn put(&self, hash_hex: &str, bytes: &[u8]) -> Result<bool, StoreError> {
        if hash_hex.len() != 64 || !hash_hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(StoreError::HashMismatch {
                expected: "64-hex blake3".into(),
                got: hash_hex.to_string(),
            });
        }
        let got = sub_common::b3hex(bytes);
        if got != hash_hex.to_lowercase() {
            return Err(StoreError::HashMismatch {
                expected: hash_hex.to_string(),
                got,
            });
        }
        let path = self.shard_path(&hash_hex.to_lowercase());
        if path.exists() {
            return Ok(false); // content-addressed: identical bytes, done
        }
        let used = self.used_bytes();
        if used + bytes.len() as u64 > self.cap_bytes {
            return Err(StoreError::CapacityFull {
                used,
                cap: self.cap_bytes,
            });
        }
        let parent = path.parent().expect("shard path has parent");
        fs::create_dir_all(parent)?;
        let tmp = self.root.join("tmp").join(format!(
            "{}.{}",
            hash_hex,
            std::process::id()
        ));
        {
            let mut f = fs::File::create(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, &path)?;
        Ok(true)
    }

    /// Read a shard, verifying its hash on the way out.
    pub fn get(&self, hash_hex: &str) -> Result<Vec<u8>, StoreError> {
        let path = self.shard_path(&hash_hex.to_lowercase());
        let bytes = fs::read(&path).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => StoreError::NotFound,
            _ => StoreError::Io(e),
        })?;
        let got = sub_common::b3hex(&bytes);
        if got != hash_hex.to_lowercase() {
            return Err(StoreError::HashMismatch {
                expected: hash_hex.to_string(),
                got,
            });
        }
        Ok(bytes)
    }

    /// Delete a shard (crypto-shred execution). Returns true if it existed.
    pub fn delete(&self, hash_hex: &str) -> Result<bool, StoreError> {
        let path = self.shard_path(&hash_hex.to_lowercase());
        match fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(StoreError::Io(e)),
        }
    }

    pub fn has(&self, hash_hex: &str) -> bool {
        self.shard_path(&hash_hex.to_lowercase()).exists()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir() -> PathBuf {
        use std::sync::atomic::{AtomicU32, Ordering};
        static N: AtomicU32 = AtomicU32::new(0);
        let d = std::env::temp_dir().join(format!(
            "sub-node-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn put_get_delete_roundtrip() {
        let dir = tmpdir();
        let store = Store::open(&dir, 1 << 20).unwrap();
        let bytes = b"deniro shard payload".to_vec();
        let h = sub_common::b3hex(&bytes);
        assert!(store.put(&h, &bytes).unwrap());
        assert!(!store.put(&h, &bytes).unwrap()); // idempotent
        assert_eq!(store.get(&h).unwrap(), bytes);
        assert_eq!(store.shard_count(), 1);
        assert!(store.delete(&h).unwrap());
        assert!(!store.delete(&h).unwrap());
        assert!(matches!(store.get(&h), Err(StoreError::NotFound)));
    }

    #[test]
    fn hash_mismatch_rejected_on_put() {
        let dir = tmpdir();
        let store = Store::open(&dir, 1 << 20).unwrap();
        let real = sub_common::b3hex(b"real");
        let fake = sub_common::b3hex(b"fake");
        assert!(matches!(
            store.put(&real, b"fake"),
            Err(StoreError::HashMismatch { .. })
        ));
        assert!(matches!(
            store.put(&fake, b"other"),
            Err(StoreError::HashMismatch { .. })
        ));
    }

    #[test]
    fn corrupted_read_detected() {
        let dir = tmpdir();
        let store = Store::open(&dir, 1 << 20).unwrap();
        let bytes = b"payload to corrupt".to_vec();
        let h = sub_common::b3hex(&bytes);
        store.put(&h, &bytes).unwrap();
        // corrupt the file on disk
        let path = dir.join("shards").join(&h[0..2]).join(&h);
        fs::write(&path, b"CORRUPTED").unwrap();
        assert!(matches!(store.get(&h), Err(StoreError::HashMismatch { .. })));
    }

    #[test]
    fn capacity_enforced() {
        let dir = tmpdir();
        let store = Store::open(&dir, 16).unwrap();
        let a = vec![1u8; 32];
        let ha = sub_common::b3hex(&a);
        assert!(matches!(
            store.put(&ha, &a),
            Err(StoreError::CapacityFull { .. })
        ));
    }
}
