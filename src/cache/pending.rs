//! Write-ahead fences for deletes that may still commit upstream. Unlike a
//! poison marker, these must survive ordinary fills, purges and restarts.
use super::{key::CacheKey, perms::open_std_file_secure};
use std::{
    collections::{HashMap, HashSet},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::Mutex,
};

const PREFIX: &str = ".pending-delete-";

pub struct PendingDeletes {
    root: PathBuf,
    // Overlapping requests must each finish before a key becomes cacheable.
    counts: Mutex<HashMap<String, usize>>,
}

pub(crate) fn object_dir(root: &Path, hash: &str) -> PathBuf {
    root.join("objects").join(&hash[..2]).join(&hash[2..4])
}

pub(crate) struct Batch {
    path: PathBuf,
    hashes: Vec<String>,
}

impl PendingDeletes {
    pub(crate) async fn load(root: &Path) -> io::Result<Self> {
        let pending = Self {
            root: root.to_owned(),
            counts: Mutex::default(),
        };
        let mut files = tokio::fs::read_dir(root).await?;
        while let Some(file) = files.next_entry().await? {
            if file.file_name().to_string_lossy().starts_with(PREFIX) {
                let hashes: Vec<String> =
                    serde_json::from_slice(&tokio::fs::read(file.path()).await?)?;
                pending.add(&hashes);
            }
        }
        let keys = pending.counts.lock().unwrap().len();
        if keys > 0 {
            tracing::warn!(
                keys,
                "cache bypass active for unresolved DeleteObjects keys"
            );
        }
        Ok(pending)
    }

    fn add(&self, hashes: &[String]) {
        let mut counts = self.counts.lock().unwrap();
        for h in hashes {
            *counts.entry(h.clone()).or_default() += 1;
        }
    }

    pub(crate) fn contains(&self, key: &CacheKey) -> bool {
        self.counts.lock().unwrap().contains_key(key.hash_hex())
    }

    pub(crate) async fn begin(&self, keys: &[CacheKey]) -> io::Result<Batch> {
        let hashes: Vec<_> = keys.iter().map(|k| k.hash_hex().to_owned()).collect();
        let data = serde_json::to_vec(&hashes)?;
        let root = self.root.clone();
        let path = tokio::task::spawn_blocking(move || -> io::Result<_> {
            let name = format!(
                "{PREFIX}{}-{}",
                chrono::Utc::now().timestamp_micros(),
                crate::request_id::generate()
            );
            let tmp = root.join("tmp").join(&name);
            let path = root.join(name);
            let mut file = open_std_file_secure(&tmp, |o| {
                o.create_new(true).write(true);
            })?;
            file.write_all(&data)?;
            file.sync_all()?;
            // Atomically publish without overwriting a previous run's fence.
            std::fs::hard_link(&tmp, &path)?;
            std::fs::remove_file(tmp)?;
            std::fs::File::open(root)?.sync_all()?;
            Ok(path)
        })
        .await??;
        self.add(&hashes);
        Ok(Batch { path, hashes })
    }

    // Called only after a definitive response and a successful purge of
    // every key. An unresolved batch stays fenced until offline reconciliation.
    pub(crate) async fn finish(&self, batch: Batch) -> io::Result<()> {
        // Order all object unlinks before the durable marker removal. Sync
        // even on a purge miss: an earlier attempt may have unlinked the
        // files without syncing. Never-used keys need no directory created.
        let root = self.root.clone();
        let hashes = tokio::task::spawn_blocking(move || -> io::Result<_> {
            let mut synced = HashSet::new();
            for hash in &batch.hashes {
                if synced.insert(&hash[..4]) {
                    match std::fs::File::open(object_dir(&root, hash)) {
                        Ok(dir) => dir.sync_all()?,
                        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                        Err(e) => return Err(e),
                    }
                }
            }
            std::fs::remove_file(batch.path)?;
            std::fs::File::open(root)?.sync_all()?;
            Ok(batch.hashes)
        })
        .await??;
        let mut counts = self.counts.lock().unwrap();
        for hash in hashes {
            let count = counts.get_mut(&hash).expect("registered batch");
            *count -= 1;
            if *count == 0 {
                counts.remove(&hash);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn failed_object_directory_sync_keeps_batch_across_restart() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir(root.join("tmp")).unwrap();
        let key = CacheKey::new("b", "k");
        let pending = PendingDeletes::load(root).await.unwrap();
        let batch = pending.begin(std::slice::from_ref(&key)).await.unwrap();
        // Force an error opening the parent of the purged files.
        std::fs::write(root.join("objects"), b"not a directory").unwrap();
        assert!(pending.finish(batch).await.is_err());
        assert!(pending.contains(&key));
        assert!(PendingDeletes::load(root).await.unwrap().contains(&key));
    }
}
