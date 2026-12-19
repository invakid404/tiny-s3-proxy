//! Write-ahead fences for deletes that may still commit upstream. Unlike a
//! poison marker, these must survive ordinary fills, purges and restarts.
use super::{key::CacheKey, perms::open_std_file_secure};
use std::{
    collections::HashMap,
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
        tokio::fs::remove_file(batch.path).await?;
        let mut counts = self.counts.lock().unwrap();
        for hash in batch.hashes {
            let count = counts.get_mut(&hash).expect("registered batch");
            *count -= 1;
            if *count == 0 {
                counts.remove(&hash);
            }
        }
        Ok(())
    }
}
