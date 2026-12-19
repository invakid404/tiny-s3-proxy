use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use super::layout::collect_hash_dirs_best_effort;
use super::scan::{CACHE_HASH_DIR_SCAN_CONCURRENCY, bounded_parallel_scan};
use crate::cache::entry::CacheEntry;
use crate::cache::key::CacheKey;
use crate::cache::metadata::CacheMeta;
use crate::cache::perms::{
    create_dir_all_secure, create_dir_secure, open_std_file_secure, tighten_file_mode,
    write_file_secure,
};
use crate::cache::policy::CachePolicy;
use crate::cache::{CacheStats, CacheStatsSnapshot, CacheStore, FillGuard, FillId};
use crate::error::ProxyError;

/// Results from scanning a single hash directory during startup.
struct DirScanStats {
    total_bytes: u64,
    entry_count: u64,
    max_fill_id: FillId,
    saw_cache_files: bool,
    /// Set when any metadata file was corrupt, meaning `max_fill_id` may
    /// not reflect the true maximum.
    fill_id_incomplete: bool,
    /// Bytes from orphan bodies that the cleanup attempt could not remove
    /// (already counted into `total_bytes`; tracked separately for
    /// observability).
    unreclaimed_bytes: u64,
    /// Count of orphan bodies whose removal failed AND whose size could not
    /// be measured (no pre-stat baseline and post-stat also failed). Their
    /// bytes are NOT counted into `total_bytes` because they're unknown;
    /// the count itself surfaces the gap to operators.
    orphan_body_size_unknown_count: u64,
}

/// Aggregated results from the full startup scan.
struct StartupScanResult {
    stats: CacheStats,
    max_fill_id: FillId,
    saw_cache_files: bool,
    fill_id_incomplete: bool,
    hash_dirs: usize,
    layout_incomplete: bool,
    unreclaimed_bytes: u64,
    /// Aggregate of `DirScanStats::orphan_body_size_unknown_count` across
    /// all per-shard results (saturating add).
    orphan_body_size_unknown_count: u64,
}

/// Map a startup-scan `ProxyError` to one of the finite `reason` label values
/// used by `s3proxy_cache_scan_failed_total{phase="startup"}`. The label set
/// is intentionally finite to keep cardinality bounded — full error strings
/// would explode the label space and bypass the careful error-context fields
/// already emitted via tracing.
fn classify_startup_scan_error(err: &ProxyError) -> &'static str {
    let ProxyError::Cache { operation, .. } = err else {
        return "other";
    };
    if operation.contains("startup scan task panicked") {
        "join"
    } else {
        "other"
    }
}

/// Compute how many on-disk bytes a failed orphan-body removal left behind.
/// Used by the startup scan's orphan-cleanup branch when `remove_file` returns
/// a non-NotFound error: a follow-up stat is the primary signal, the pre-stat
/// `pre_size` is a fallback, and if neither is available the size is reported
/// unknown (`Err`) so the caller can bump the unknown-count and the
/// `s3proxy_cache_scan_incomplete_total{phase="startup"}` observability
/// counter rather than silently treating it as zero. Without the unknown
/// signal a triple-failure (remove + post-stat + no pre-stat) would let
/// eviction reconciliation run with an under-reported budget until a later
/// scan happened to succeed.
async fn measure_unreclaimed_orphan_bytes(
    file_path: &std::path::Path,
    pre_size: Option<u64>,
    remove_err: &std::io::Error,
) -> Result<u64, std::io::Error> {
    match tokio::fs::metadata(file_path).await {
        Ok(m) => Ok(m.len()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(stat_err) => match pre_size {
            Some(pre) => {
                tracing::warn!(
                    path = %file_path.display(),
                    remove_error = %remove_err,
                    stat_error = %stat_err,
                    stat_error_kind = ?stat_err.kind(),
                    pre_size = pre,
                    "orphan body remove and post-stat both failed during startup; using pre-stat fallback",
                );
                Ok(pre)
            }
            None => {
                tracing::warn!(
                    path = %file_path.display(),
                    remove_error = %remove_err,
                    remove_error_kind = ?remove_err.kind(),
                    stat_error = %stat_err,
                    stat_error_kind = ?stat_err.kind(),
                    "orphan body remove failed and no pre-stat baseline is available; size unknown",
                );
                Err(stat_err)
            }
        },
    }
}

/// Check if a path exists, distinguishing NotFound from real I/O errors.
/// Create the two-level shard parent dirs (`objects/{d1}` and
/// `objects/{d1}/{d2}`) for a cache body or marker path, each via its
/// own `create_dir_secure` call so the warn-and-leave contract applies
/// independently at every level. `final_path` is expected to be a file
/// path inside `<cache_dir>/objects/{d1}/{d2}/`; if the path is
/// shallower (no grandparent) the helper falls back to a single
/// `create_dir_all_secure` so it still creates whatever parent exists.
async fn ensure_shard_dirs_secure(final_path: &std::path::Path) -> std::io::Result<()> {
    let Some(d2) = final_path.parent() else {
        return Ok(());
    };
    if let Some(d1) = d2.parent() {
        create_dir_secure(d1).await?;
        create_dir_secure(d2).await
    } else {
        create_dir_all_secure(d2).await
    }
}

async fn check_exists(path: &std::path::Path, operation: &str) -> Result<bool, ProxyError> {
    match tokio::fs::try_exists(path).await {
        Ok(exists) => Ok(exists),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(ProxyError::Cache {
            source: Box::new(e),
            operation: operation.into(),
        }),
    }
}

/// Per-key fill tracking: refcount + generation counter + commit lock.
/// Both counter fields are atomic so they can be read/written through shared
/// `Arc`. The commit lock serializes same-key file operations during
/// `commit_fill` without blocking unrelated keys.
struct FillEntry {
    refcount: std::sync::atomic::AtomicUsize,
    generation: std::sync::atomic::AtomicU64,
    /// Per-key mutex serializing the critical section of `commit_fill`
    /// (old-entry removal, rename, stats update). Only same-key operations
    /// need serialization — different keys write to different file paths.
    commit_lock: tokio::sync::Mutex<()>,
}

/// RAII guard holding an exclusive advisory lock on `<cache_dir>/.lock`.
///
/// Acquired in `DiskCache::new` and held for the lifetime of the
/// `DiskCache`. `Drop` calls `fs2::FileExt::unlock` best-effort. The lock
/// file is intentionally not removed on drop — removing it would race with
/// the next-start process between unlink and re-open.
struct CacheDirLock {
    file: std::fs::File,
}

impl CacheDirLock {
    /// Open `<cache_dir>/.lock` and acquire an exclusive advisory lock via
    /// `try_lock_exclusive` so a second owner fails fast with a clear error
    /// rather than blocking. The caller must ensure `cache_dir` already
    /// exists.
    fn acquire(cache_dir: &std::path::Path) -> Result<Self, ProxyError> {
        let lock_path = cache_dir.join(".lock");
        let file = open_std_file_secure(&lock_path, |o| {
            o.read(true).write(true).create(true).truncate(false);
        })
        .map_err(|e| ProxyError::Cache {
            source: Box::new(e),
            operation: format!("open cache_dir lock file {}", lock_path.display()),
        })?;
        // Call through the fs2 trait explicitly: std stabilized `File::try_lock`
        // (not `try_lock_exclusive`) and `File::unlock` in Rust 1.89 with
        // different signatures (`try_lock` returns `Result<(), TryLockError>`).
        // Going through the trait keeps the call site unambiguous and makes a
        // future swap to std obvious.
        //
        // `fs2::lock_contended_error()` is the portable discriminator for the
        // contention case: on POSIX it carries `EWOULDBLOCK` (kind
        // `WouldBlock`), on Windows it carries `ERROR_LOCK_VIOLATION`. Anything
        // else (e.g. `ENOLCK`, `EBADF`) is a real syscall failure that should
        // not be presented to the operator as "already in use".
        let contended_kind = fs2::lock_contended_error().kind();
        match fs2::FileExt::try_lock_exclusive(&file) {
            Ok(()) => Ok(CacheDirLock { file }),
            Err(e) if e.kind() == contended_kind => Err(ProxyError::Cache {
                source: format!(
                    "cache directory {} is already in use by another process \
                     (could not acquire exclusive lock on {}); CACHE_DIR must \
                     not be shared across processes — confirm no other \
                     tiny-s3-proxy instance is running against this path and retry",
                    cache_dir.display(),
                    lock_path.display(),
                )
                .into(),
                operation: "acquire cache_dir exclusive lock".into(),
            }),
            Err(e) => Err(ProxyError::Cache {
                source: Box::new(e),
                operation: format!(
                    "acquire cache_dir exclusive lock on {}",
                    lock_path.display(),
                ),
            }),
        }
    }
}

impl Drop for CacheDirLock {
    fn drop(&mut self) {
        // Call through the fs2 trait explicitly: `std::fs::File` gained an
        // inherent `File::unlock` in Rust 1.89 (alongside `lock`, `lock_shared`,
        // `try_lock`, `try_lock_shared`). The std and fs2 signatures happen to
        // match today, but going through the trait keeps acquire and release
        // symmetric and makes a future swap to std obvious.
        if let Err(e) = fs2::FileExt::unlock(&self.file) {
            tracing::warn!(
                error = %e,
                "failed to release cache_dir advisory lock on drop",
            );
        }
    }
}

/// Disk-backed implementation of `CacheStore`.
///
/// Stores cached objects on the filesystem using a two-level directory hash
/// scheme for even distribution. Writes are atomic (write to tmp, fsync, rename).
pub struct DiskCache {
    pending: super::pending::PendingDeletes,
    cache_dir: PathBuf,
    /// Exclusive advisory lock on `<cache_dir>/.lock` enforcing single-owner
    /// access. `Arc` so detached cache-touching tasks (e.g. the
    /// `note_hit_inner` background rewrite of `.meta.json`) can clone the
    /// handle and keep the OS-level lock alive past `DiskCache::drop`. The
    /// lock releases only when the last `Arc` is dropped, which guarantees
    /// no foreign owner can claim `cache_dir` while one of our writers is
    /// still in flight.
    _lock: Arc<CacheDirLock>,
    stats: Arc<CacheStats>,
    /// Per-key fill tracking: refcount + generation counter + commit lock.
    /// purge() takes a read lock to bump the generation atomically without
    /// blocking behind any per-key commit_lock. begin_fill takes a write
    /// lock to create/increment entries atomically, so purge cannot slip
    /// between registration and counter creation.
    active_fills: tokio::sync::RwLock<HashMap<CacheKey, Arc<FillEntry>>>,
    /// Per-key metadata-write lock. Both commit_fill (when renaming the
    /// final .meta.json) and the background access-time updater acquire
    /// this lock so their read-check-rename sequences cannot interleave.
    /// Entries are created on demand and never removed (the overhead is
    /// one Arc<Mutex> per unique key that has ever been written or hit).
    meta_locks: std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// In-memory poison fence consulted alongside the durable `.poisoned`
    /// marker. `poison()` inserts here before writing the marker so a marker
    /// write failure still fails closed for the lifetime of this process.
    poisoned_hashes: std::sync::Mutex<HashSet<String>>,
    next_fill_id: std::sync::atomic::AtomicU64,
    fill_id_persist_lock: tokio::sync::Mutex<()>,
    #[cfg(test)]
    commit_rename_fail_after_body_for_test: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    poison_marker_write_fail_for_test: std::sync::atomic::AtomicBool,
}

impl DiskCache {
    /// Create a new DiskCache, initializing directory structure and loading
    /// stats from any existing cached files on disk.
    pub async fn new(
        cache_dir: PathBuf,
        _max_bytes: u64,
        _policy: CachePolicy,
    ) -> Result<Self, ProxyError> {
        // Ensure the cache root dir exists so we can place the lock file
        // inside it before any other state touches the directory. New
        // directories created by the proxy are 0o700; pre-existing
        // directories with looser modes are left alone with a warning so
        // operator-set permissions remain authoritative.
        create_dir_all_secure(&cache_dir)
            .await
            .map_err(|e| ProxyError::Cache {
                source: Box::new(e),
                operation: "create cache root dir".into(),
            })?;

        // Acquire the single-owner lock before any other initialization.
        // `lock` is a stack temporary; if any later step in `new` returns
        // Err, drop releases the OS-level lock automatically. On the
        // success path it is wrapped in an `Arc` and moved into `Self` so
        // detached cache-touching tasks can clone it and extend the
        // lock's lifetime past `DiskCache::drop`.
        let lock = CacheDirLock::acquire(&cache_dir)?;

        // Create directory structure
        create_dir_secure(&cache_dir.join("objects"))
            .await
            .map_err(|e| ProxyError::Cache {
                source: Box::new(e),
                operation: "create objects dir".into(),
            })?;
        create_dir_secure(&cache_dir.join("tmp"))
            .await
            .map_err(|e| ProxyError::Cache {
                source: Box::new(e),
                operation: "create tmp dir".into(),
            })?;

        // Best-effort sweep of stale temp files left by prior crashed runs
        // (issue #43). Runs after the single-owner lock is held and the tmp
        // directory exists; never aborts startup on I/O error.
        super::tmp_sweep::sweep_tmp_dir(&cache_dir.join("tmp")).await;

        // Load startup stats and derive the next fill_id to allocate.
        let scan = Self::scan_existing_stats(&cache_dir).await?;
        let next_fill_id = Self::load_next_fill_id(&cache_dir, &scan).await?;

        Ok(Self {
            pending: super::pending::PendingDeletes::load(&cache_dir)
                .await
                .map_err(|e| ProxyError::Cache {
                    operation: "load pending deletes".into(),
                    source: e.into(),
                })?,
            cache_dir,
            _lock: Arc::new(lock),
            stats: Arc::new(scan.stats),
            active_fills: tokio::sync::RwLock::new(HashMap::new()),
            meta_locks: std::sync::Mutex::new(HashMap::new()),
            poisoned_hashes: std::sync::Mutex::new(HashSet::new()),
            next_fill_id: std::sync::atomic::AtomicU64::new(next_fill_id),
            fill_id_persist_lock: tokio::sync::Mutex::new(()),
            #[cfg(test)]
            commit_rename_fail_after_body_for_test: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            poison_marker_write_fail_for_test: std::sync::atomic::AtomicBool::new(false),
        })
    }

    #[cfg(test)]
    fn arm_commit_rename_fail_after_body_for_test(&self) {
        self.commit_rename_fail_after_body_for_test
            .store(true, Ordering::Relaxed);
    }

    #[cfg(test)]
    fn arm_poison_marker_write_fail_for_test(&self) {
        self.poison_marker_write_fail_for_test
            .store(true, Ordering::Relaxed);
    }

    fn fill_id_counter_path_for(cache_dir: &std::path::Path) -> PathBuf {
        cache_dir.join(".fill_id_counter")
    }

    fn fill_id_counter_path(&self) -> PathBuf {
        Self::fill_id_counter_path_for(&self.cache_dir)
    }

    async fn read_persisted_fill_id_counter(
        counter_path: &std::path::Path,
    ) -> Result<Option<u64>, ProxyError> {
        let bytes = match tokio::fs::read(counter_path).await {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(ProxyError::Cache {
                    source: Box::new(e),
                    operation: "read fill_id counter".into(),
                });
            }
        };

        let text = String::from_utf8(bytes).map_err(|e| ProxyError::Cache {
            source: Box::new(e),
            operation: "parse fill_id counter".into(),
        })?;
        let counter = text.trim().parse::<u64>().map_err(|e| ProxyError::Cache {
            source: Box::new(e),
            operation: "parse fill_id counter".into(),
        })?;
        if counter == 0 {
            return Err(ProxyError::Cache {
                source: "fill_id counter must be >= 1".into(),
                operation: "parse fill_id counter".into(),
            });
        }
        Ok(Some(counter))
    }

    async fn load_next_fill_id(
        cache_dir: &std::path::Path,
        scan: &StartupScanResult,
    ) -> Result<u64, ProxyError> {
        let scan_next_fill_id = scan.max_fill_id.as_u64().saturating_add(1).max(1);
        let counter_path = Self::fill_id_counter_path_for(cache_dir);
        match Self::read_persisted_fill_id_counter(&counter_path).await? {
            Some(counter_file_value) => Ok(counter_file_value.max(scan_next_fill_id)),
            None if scan.fill_id_incomplete => {
                // Counter file missing and the startup scan was incomplete,
                // so scan_max_fill_id may be too low. Refuse to start rather
                // than risk allocating colliding fill_ids.
                Err(ProxyError::Cache {
                    source: "fill_id counter file missing and startup scan was incomplete; \
                             cannot safely determine next fill_id"
                        .into(),
                    operation: "load_next_fill_id".into(),
                })
            }
            None if scan.saw_cache_files => {
                tracing::warn!(
                    path = %counter_path.display(),
                    scan_max_fill_id = scan.max_fill_id.as_u64(),
                    "fill_id counter file missing on non-empty cache; falling back to startup scan"
                );
                Ok(scan_next_fill_id)
            }
            None => Ok(1),
        }
    }

    async fn persist_fill_id_counter(&self, next_fill_id: u64) -> Result<(), ProxyError> {
        static COUNTER_FILE_TMP_ID: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(0);

        let tmp_dir = self.cache_dir.join("tmp");
        let id = COUNTER_FILE_TMP_ID.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let tmp_path = tmp_dir.join(format!("{pid}-{id}.fill_id_counter.tmp"));
        let counter_path = self.fill_id_counter_path();
        let bytes = next_fill_id.to_string().into_bytes();

        if let Err(e) = write_file_secure(&tmp_path, &bytes).await {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(ProxyError::Cache {
                source: Box::new(e),
                operation: "write fill_id counter temp file".into(),
            });
        }

        let file = match tokio::fs::File::open(&tmp_path).await {
            Ok(file) => file,
            Err(e) => {
                let _ = tokio::fs::remove_file(&tmp_path).await;
                return Err(ProxyError::Cache {
                    source: Box::new(e),
                    operation: "open fill_id counter temp file".into(),
                });
            }
        };
        if let Err(e) = file.sync_all().await {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(ProxyError::Cache {
                source: Box::new(e),
                operation: "fsync fill_id counter temp file".into(),
            });
        }

        if let Err(e) = tokio::fs::rename(&tmp_path, &counter_path).await {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(ProxyError::Cache {
                source: Box::new(e),
                operation: "rename fill_id counter".into(),
            });
        }

        let parent_dir = counter_path.parent().ok_or_else(|| ProxyError::Cache {
            source: "fill_id counter path missing parent directory".into(),
            operation: "locate fill_id counter parent dir".into(),
        })?;
        let dir = tokio::fs::File::open(parent_dir)
            .await
            .map_err(|e| ProxyError::Cache {
                source: Box::new(e),
                operation: "open fill_id counter parent dir".into(),
            })?;
        dir.sync_all().await.map_err(|e| ProxyError::Cache {
            source: Box::new(e),
            operation: "fsync fill_id counter parent dir".into(),
        })?;

        Ok(())
    }

    /// Persist `.fill_id_counter` separately from the cache entry metadata so
    /// startup never relies solely on a best-effort full scan to avoid fill_id
    /// reuse. Each fill reserves an ID in memory, fsyncs the updated
    /// next-allocatable counter temp file, renames it into place, fsyncs the
    /// parent directory, and only then publishes the entry. Crashes or later
    /// publish failures may leak gaps, which is acceptable, but ID reuse is not
    /// because `fill_id` is the CAS fence for cache invalidation.
    ///
    /// Single-owner access to `cache_dir` is enforced at startup by the
    /// exclusive advisory lock on `<cache_dir>/.lock` (see `CacheDirLock`),
    /// so this code can rely on no concurrent writer racing it on
    /// `.fill_id_counter` from another process.
    async fn reserve_fill_id(&self) -> Result<FillId, ProxyError> {
        let _guard = self.fill_id_persist_lock.lock().await;
        let fill_id = self
            .next_fill_id
            .try_update(Ordering::AcqRel, Ordering::Relaxed, |current| {
                current.checked_add(1)
            })
            .map_err(|_| ProxyError::Cache {
                source: "fill_id counter overflow".into(),
                operation: "reserve fill_id".into(),
            })?;
        let next_fill_id = fill_id.saturating_add(1);
        self.persist_fill_id_counter(next_fill_id).await?;
        Ok(FillId::from(fill_id))
    }

    /// Scan the objects directory to compute initial stats at startup. The
    /// dedicated `.fill_id_counter` file is the primary source of the next
    /// allocatable `fill_id`; the metadata scan only contributes a fallback
    /// `max_fill_id` safety net for older caches and consistency checks.
    ///
    /// Wraps the inner scan with timing, observability metrics, and a
    /// single end-of-scan summary log. Emits:
    ///   - `s3proxy_cache_scan_duration_seconds{phase="startup"}` on success
    ///   - `s3proxy_cache_scan_failed_total{phase="startup",reason=...}` on Err
    ///   - `s3proxy_cache_scan_incomplete_total{phase="startup"}` when the
    ///     layout walk or the per-shard scan flagged any incompleteness, or
    ///     when any orphan body's size could not be measured
    async fn scan_existing_stats(
        cache_dir: &std::path::Path,
    ) -> Result<StartupScanResult, ProxyError> {
        let start = std::time::Instant::now();
        let result = Self::scan_existing_stats_inner(cache_dir).await;
        let duration = start.elapsed().as_secs_f64();

        match &result {
            Ok(scan) => {
                metrics::histogram!(
                    "s3proxy_cache_scan_duration_seconds",
                    "phase" => "startup",
                )
                .record(duration);
                if scan.layout_incomplete
                    || scan.fill_id_incomplete
                    || scan.orphan_body_size_unknown_count > 0
                {
                    metrics::counter!(
                        "s3proxy_cache_scan_incomplete_total",
                        "phase" => "startup",
                    )
                    .increment(1);
                }
                tracing::info!(
                    duration_seconds = duration,
                    hash_dirs = scan.hash_dirs,
                    entry_count = scan.stats.entry_count.load(Ordering::Relaxed),
                    total_bytes = scan.stats.total_bytes.load(Ordering::Relaxed),
                    max_fill_id = scan.max_fill_id.as_u64(),
                    saw_cache_files = scan.saw_cache_files,
                    layout_incomplete = scan.layout_incomplete,
                    fill_id_incomplete = scan.fill_id_incomplete,
                    unreclaimed_bytes = scan.unreclaimed_bytes,
                    orphan_body_size_unknown_count = scan.orphan_body_size_unknown_count,
                    "cache startup scan complete",
                );
            }
            Err(e) => {
                metrics::counter!(
                    "s3proxy_cache_scan_failed_total",
                    "phase" => "startup",
                    "reason" => classify_startup_scan_error(e),
                )
                .increment(1);
            }
        }

        result
    }

    /// Inner implementation of the startup scan. The public wrapper above
    /// adds timing, metrics, and the summary log so this function can stay
    /// focused on the actual scan work.
    ///
    /// Hash directories (`objects/XX/YY/`) are processed in parallel using a
    /// streaming `JoinSet` pump that caps in-flight shard scans at
    /// `CACHE_HASH_DIR_SCAN_CONCURRENCY` to avoid overwhelming the filesystem
    /// (and the runtime task queue) on large caches.
    async fn scan_existing_stats_inner(
        cache_dir: &std::path::Path,
    ) -> Result<StartupScanResult, ProxyError> {
        let objects_dir = cache_dir.join("objects");
        let stats = CacheStats::default();

        // Phase 1: Collect all hash directory paths (objects/XX/YY/).
        let collection = collect_hash_dirs_best_effort(&objects_dir).await;
        let layout_incomplete = collection.incomplete;
        let hash_dirs = collection.dirs;
        let hash_dir_count = hash_dirs.len();
        if hash_dirs.is_empty() {
            return Ok(StartupScanResult {
                stats,
                max_fill_id: FillId::ZERO,
                saw_cache_files: false,
                fill_id_incomplete: layout_incomplete,
                hash_dirs: 0,
                layout_incomplete,
                unreclaimed_bytes: 0,
                orphan_body_size_unknown_count: 0,
            });
        }

        // Phase 2: Process each hash directory in parallel with a bounded
        // streaming JoinSet pump (at most CACHE_HASH_DIR_SCAN_CONCURRENCY
        // tasks alive at once).
        let dir_results = bounded_parallel_scan(
            hash_dirs,
            CACHE_HASH_DIR_SCAN_CONCURRENCY,
            Self::scan_hash_dir,
            |e| ProxyError::Cache {
                source: Box::new(e),
                operation: "startup scan task panicked".into(),
            },
        )
        .await?;

        // Phase 3: Aggregate results from all tasks.
        let mut agg = StartupScanResult {
            stats,
            max_fill_id: FillId::ZERO,
            saw_cache_files: false,
            fill_id_incomplete: layout_incomplete,
            hash_dirs: hash_dir_count,
            layout_incomplete,
            unreclaimed_bytes: 0,
            orphan_body_size_unknown_count: 0,
        };

        for dir in dir_results {
            agg.stats
                .total_bytes
                .fetch_add(dir.total_bytes, Ordering::Relaxed);
            agg.stats
                .entry_count
                .fetch_add(dir.entry_count, Ordering::Relaxed);
            agg.max_fill_id = agg.max_fill_id.max(dir.max_fill_id);
            agg.saw_cache_files = agg.saw_cache_files || dir.saw_cache_files;
            agg.fill_id_incomplete = agg.fill_id_incomplete || dir.fill_id_incomplete;
            agg.unreclaimed_bytes = agg.unreclaimed_bytes.saturating_add(dir.unreclaimed_bytes);
            agg.orphan_body_size_unknown_count = agg
                .orphan_body_size_unknown_count
                .saturating_add(dir.orphan_body_size_unknown_count);
        }

        Ok(agg)
    }

    /// Process a single hash directory during startup scan.
    async fn scan_hash_dir(d2_path: PathBuf) -> Result<DirScanStats, ProxyError> {
        let mut result = DirScanStats {
            total_bytes: 0,
            entry_count: 0,
            max_fill_id: FillId::ZERO,
            saw_cache_files: false,
            fill_id_incomplete: false,
            unreclaimed_bytes: 0,
            orphan_body_size_unknown_count: 0,
        };

        let mut file_entries = match tokio::fs::read_dir(&d2_path).await {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(result);
            }
            Err(e) => {
                tracing::warn!(
                    path = %d2_path.display(),
                    error = %e,
                    "failed to open cache leaf directory during startup, skipping"
                );
                result.fill_id_incomplete = true;
                return Ok(result);
            }
        };

        loop {
            let file_entry = match file_entries.next_entry().await {
                Ok(Some(entry)) => entry,
                Ok(None) => break,
                Err(e) => {
                    tracing::warn!(
                        path = %d2_path.display(),
                        error = %e,
                        "failed to iterate cache leaf directory during startup, skipping rest"
                    );
                    result.fill_id_incomplete = true;
                    break;
                }
            };
            let file_path = file_entry.path();
            let file_name = match file_path.file_name().and_then(|n| n.to_str()) {
                Some(n) => n.to_string(),
                None => {
                    // Non-UTF-8 filenames cannot be writer-produced cache
                    // files (writer only emits UTF-8 hex+ASCII), so this is
                    // external corruption / junk. Returning Err here would
                    // abort startup; the authoritative eviction scan will
                    // surface the same file on its first pass.
                    tracing::warn!(
                        path = %file_path.display(),
                        "non-UTF-8 filename in cache shard during startup scan, skipping"
                    );
                    continue;
                }
            };
            result.saw_cache_files = true;

            if file_name.ends_with(".body") {
                let hash = file_name.trim_end_matches(".body");
                let meta_path = file_path
                    .parent()
                    .unwrap()
                    .join(format!("{hash}.meta.json"));
                match tokio::fs::try_exists(&meta_path).await {
                    Ok(true) => {
                        match tokio::fs::metadata(&file_path).await {
                            Ok(m) => {
                                result.total_bytes += m.len();
                                result.entry_count += 1;
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                            Err(e) => {
                                // Byte count will be slightly off; self-corrects
                                // on next eviction reconciliation.
                                tracing::warn!(
                                    path = %file_path.display(),
                                    error = %e,
                                    "failed to stat body during startup scan, skipping"
                                );
                            }
                        }
                        match tokio::fs::metadata(&meta_path).await {
                            Ok(m) => {
                                result.total_bytes += m.len();
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                            Err(e) => {
                                tracing::warn!(
                                    path = %meta_path.display(),
                                    error = %e,
                                    "failed to stat metadata during startup scan, skipping"
                                );
                            }
                        }
                        match tokio::fs::read(&meta_path).await {
                            Ok(meta_bytes) => {
                                match serde_json::from_slice::<CacheMeta>(&meta_bytes) {
                                    Ok(meta) => {
                                        result.max_fill_id = result.max_fill_id.max(meta.fill_id);
                                    }
                                    Err(e) => {
                                        // Corrupt JSON — not a transient I/O error.
                                        // Skip for fill_id purposes; the entry
                                        // bytes are already counted above.
                                        result.fill_id_incomplete = true;
                                        tracing::warn!(
                                            path = %meta_path.display(),
                                            error = %e,
                                            "corrupt metadata during startup scan, skipping fill_id"
                                        );
                                    }
                                }
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                            Err(e) => {
                                // Can't read this file's fill_id; mark
                                // incomplete so the fallback is refused when
                                // .fill_id_counter is missing.
                                result.fill_id_incomplete = true;
                                tracing::warn!(
                                    path = %meta_path.display(),
                                    error = %e,
                                    "failed to read metadata during startup scan, skipping fill_id"
                                );
                            }
                        }
                    }
                    Ok(false) => {
                        // Orphan body without metadata — try to clean up.
                        // Capture the pre-remove size up front: if remove
                        // fails *and* the post-remove stat also fails, a
                        // bare `unwrap_or(0)` would silently undercount the
                        // bytes still on disk. `entry_count` stays unchanged
                        // either way — an orphan body is not a valid entry.
                        let pre_size: Option<u64> = match tokio::fs::metadata(&file_path).await {
                            Ok(m) => Some(m.len()),
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(0),
                            Err(_) => None,
                        };
                        match tokio::fs::remove_file(&file_path).await {
                            Ok(()) => {}
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                            Err(remove_err) => {
                                match measure_unreclaimed_orphan_bytes(
                                    &file_path,
                                    pre_size,
                                    &remove_err,
                                )
                                .await
                                {
                                    Ok(counted) => {
                                        result.total_bytes += counted;
                                        result.unreclaimed_bytes += counted;
                                        tracing::warn!(
                                            path = %file_path.display(),
                                            error = %remove_err,
                                            counted,
                                            "failed to remove orphan body during startup, counting bytes"
                                        );
                                    }
                                    Err(stat_err) => {
                                        result.orphan_body_size_unknown_count += 1;
                                        tracing::warn!(
                                            path = %file_path.display(),
                                            remove_error = %remove_err,
                                            stat_error = %stat_err,
                                            stat_error_kind = ?stat_err.kind(),
                                            "orphan body size unknown during startup; continuing without counting bytes"
                                        );
                                    }
                                }
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        tracing::warn!(
                            path = %meta_path.display(),
                            error = %e,
                            "failed to probe metadata during startup scan, skipping"
                        );
                        result.fill_id_incomplete = true;
                    }
                }
            } else if file_name.ends_with(".meta.json") {
                let hash = file_name.trim_end_matches(".meta.json");
                let body_path = file_path.parent().unwrap().join(format!("{hash}.body"));
                match tokio::fs::metadata(&body_path).await {
                    Ok(_) => continue,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        result.fill_id_incomplete = true;
                        tracing::warn!(
                            path = %body_path.display(),
                            error = %e,
                            "failed to probe body for metadata during startup scan, skipping"
                        );
                        continue;
                    }
                }

                match tokio::fs::read(&file_path).await {
                    Ok(meta_bytes) => {
                        result.total_bytes += meta_bytes.len() as u64;
                        match serde_json::from_slice::<CacheMeta>(&meta_bytes) {
                            Ok(meta) => {
                                result.max_fill_id = result.max_fill_id.max(meta.fill_id);
                            }
                            Err(e) => {
                                result.fill_id_incomplete = true;
                                tracing::warn!(
                                    path = %file_path.display(),
                                    error = %e,
                                    "corrupt metadata-only leftover during startup scan, skipping fill_id"
                                );
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        result.fill_id_incomplete = true;
                        if let Ok(meta) = tokio::fs::metadata(&file_path).await {
                            result.total_bytes += meta.len();
                        }
                        tracing::warn!(
                            path = %file_path.display(),
                            error = %e,
                            "failed to read metadata-only leftover during startup scan, counting bytes conservatively"
                        );
                    }
                }
            }
        }

        Ok(result)
    }

    /// Build paths for the body and metadata files for a given key.
    /// Computes the hash once and derives both paths.
    fn paths_for_key(&self, key: &CacheKey) -> (PathBuf, PathBuf) {
        let hash = key.hash_hex();
        let dir = self
            .cache_dir
            .join("objects")
            .join(&hash[..2])
            .join(&hash[2..4]);
        let body = dir.join(format!("{hash}.body"));
        let meta = dir.join(format!("{hash}.meta.json"));
        (body, meta)
    }

    /// Path for the durable poison marker for a key. A `.poisoned` file next
    /// to the entry signals that a purge failed and the entry must not be served.
    /// This survives process restarts, unlike an in-memory set.
    fn poison_path_for_key(&self, key: &CacheKey) -> PathBuf {
        let hash = key.hash_hex();
        let dir = self
            .cache_dir
            .join("objects")
            .join(&hash[..2])
            .join(&hash[2..4]);
        dir.join(format!("{hash}.poisoned"))
    }

    /// Get or create the per-key metadata-write lock.
    fn meta_lock_for(&self, key: &CacheKey) -> Arc<tokio::sync::Mutex<()>> {
        self.meta_lock_for_hash(key.hash_hex())
    }

    /// Get or create the per-key metadata-write lock by hash hex string.
    /// Used by both key-based operations and the eviction loop (which only
    /// has the raw hash from the filesystem path).
    pub(crate) fn meta_lock_for_hash(&self, hash: &str) -> Arc<tokio::sync::Mutex<()>> {
        self.meta_locks
            .lock()
            .unwrap()
            .entry(hash.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    /// Remove `meta_locks` entries whose cache files no longer exist on disk.
    /// Called periodically by the eviction loop to prevent unbounded growth.
    pub async fn sweep_stale_meta_locks(&self) {
        // Snapshot current hashes and their lock Arcs.
        let entries: Vec<(String, Arc<tokio::sync::Mutex<()>>)> = {
            let locks = self.meta_locks.lock().unwrap();
            locks
                .iter()
                .map(|(hash, lock)| (hash.clone(), Arc::clone(lock)))
                .collect()
        };
        let mut stale = Vec::new();
        for (hash, lock) in &entries {
            // Skip if another task currently holds or is waiting on this lock.
            // The snapshot clone adds 1 ref, plus the map entry is 1 — anything
            // above 2 means a writer is active.
            if Arc::strong_count(lock) > 2 {
                continue;
            }
            if hash.len() < 5 {
                // Malformed hash — mark for removal from the lock map.
                stale.push(hash.clone());
                continue;
            }
            let (d1, d2) = (&hash[..2], &hash[2..4]);
            let meta_path = self
                .cache_dir
                .join("objects")
                .join(d1)
                .join(d2)
                .join(format!("{hash}.meta.json"));
            if !tokio::fs::try_exists(&meta_path).await.unwrap_or(true) {
                stale.push(hash.clone());
            }
        }
        drop(entries);
        if !stale.is_empty() {
            let mut locks = self.meta_locks.lock().unwrap();
            for key in &stale {
                // Re-check: only remove if no one else grabbed a reference
                // between the scan and this removal.
                if matches!(locks.get(key), Some(lock) if Arc::strong_count(lock) == 1) {
                    locks.remove(key);
                }
            }
        }
    }

    /// Get a reference to the stats.
    pub fn stats_ref(&self) -> &Arc<CacheStats> {
        &self.stats
    }

    fn is_poisoned_in_memory(&self, key: &CacheKey) -> bool {
        self.poisoned_hashes
            .lock()
            .unwrap()
            .contains(key.hash_hex())
    }

    fn mark_poisoned_in_memory(&self, key: &CacheKey) {
        self.poisoned_hashes
            .lock()
            .unwrap()
            .insert(key.hash_hex().to_string());
    }

    fn clear_poisoned_in_memory(&self, key: &CacheKey) {
        self.poisoned_hashes.lock().unwrap().remove(key.hash_hex());
    }

    async fn cleanup_orphaned_body_after_metadata_miss(
        &self,
        body_path: &std::path::Path,
        remove_operation: Option<&str>,
    ) -> Result<(), ProxyError> {
        let body_meta = tokio::fs::metadata(body_path).await.ok();
        let body_size = body_meta.as_ref().map(|m| m.len()).unwrap_or(0);
        let body_existed = body_meta.is_some();
        let body_removed = match tokio::fs::remove_file(body_path).await {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Err(e) => {
                if let Some(operation) = remove_operation {
                    return Err(ProxyError::Cache {
                        source: Box::new(e),
                        operation: operation.into(),
                    });
                }
                false
            }
        };
        if body_removed && body_existed {
            let _ = self.stats.entry_count.try_update(
                Ordering::Relaxed,
                Ordering::Relaxed,
                |current| Some(current.saturating_sub(1)),
            );
            if body_size > 0 {
                let _ = self.stats.total_bytes.try_update(
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                    |current| Some(current.saturating_sub(body_size)),
                );
            }
        }
        Ok(())
    }

    async fn write_poison_marker(&self, key: &CacheKey) -> Result<(), ProxyError> {
        let path = self.poison_path_for_key(key);
        ensure_shard_dirs_secure(&path)
            .await
            .map_err(|e| ProxyError::Cache {
                source: Box::new(e),
                operation: "create poison marker dir".into(),
            })?;

        #[cfg(test)]
        if self
            .poison_marker_write_fail_for_test
            .swap(false, Ordering::Relaxed)
        {
            return Err(ProxyError::Cache {
                source: "injected poison marker failure".into(),
                operation: "write poison marker".into(),
            });
        }

        // Poison markers are write-once empty files keyed by content hash.
        // `write_file_secure`'s `create_new` semantics is appropriate — if a
        // marker already exists the entry is already poisoned, which is the
        // intended end-state. Treat `AlreadyExists` as success.
        match write_file_secure(&path, b"").await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(e) => Err(ProxyError::Cache {
                source: Box::new(e),
                operation: "write poison marker".into(),
            }),
        }
    }

    async fn restore_publish_backup(
        final_path: &std::path::Path,
        backup_path: &std::path::Path,
        description: &str,
    ) {
        match tokio::fs::rename(backup_path, final_path).await {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                tracing::error!(
                    path = %final_path.display(),
                    backup = %backup_path.display(),
                    error = %e,
                    "failed to restore cached {} after publish failure",
                    description
                );
            }
        }
    }

    /// Decrement the active fill refcount for a key. When the count reaches
    /// zero, remove the entry so future purges don't needlessly bump generations.
    async fn finish_fill(&self, key: &CacheKey) {
        let mut fills = self.active_fills.write().await;
        if let Some(entry) = fills.get(key) {
            let prev = entry.refcount.fetch_sub(1, Ordering::Relaxed);
            if prev <= 1 {
                fills.remove(key);
            }
        }
    }

    async fn rewrite_last_accessed(
        stats: Arc<CacheStats>,
        meta_lock: Arc<tokio::sync::Mutex<()>>,
        meta_path: PathBuf,
        tmp_dir: PathBuf,
        hash: String,
        expected_fill_id: FillId,
        now: chrono::DateTime<chrono::Utc>,
    ) {
        static ACCESS_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

        let _guard = meta_lock.lock().await;

        let (mut current_meta, current_len) =
            if let Ok(current_bytes) = tokio::fs::read(&meta_path).await {
                if let Ok(current_meta) = serde_json::from_slice::<CacheMeta>(&current_bytes) {
                    if current_meta.fill_id != expected_fill_id {
                        return;
                    }
                    (current_meta, current_bytes.len() as u64)
                } else {
                    return;
                }
            } else {
                return;
            };
        if current_meta.last_accessed_at >= now {
            return;
        }
        current_meta.last_accessed_at = now;
        if let Ok(bytes) = serde_json::to_vec(&current_meta) {
            let counter = ACCESS_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let tmp_path = tmp_dir.join(format!(
                "{}-{}-{}.meta.tmp",
                std::process::id(),
                hash,
                counter,
            ));
            if write_file_secure(&tmp_path, &bytes).await.is_ok() {
                if tokio::fs::rename(&tmp_path, &meta_path).await.is_ok() {
                    let new_len = bytes.len() as u64;
                    match new_len.cmp(&current_len) {
                        std::cmp::Ordering::Greater => {
                            stats
                                .total_bytes
                                .fetch_add(new_len - current_len, Ordering::Relaxed);
                        }
                        std::cmp::Ordering::Less => {
                            let delta = current_len - new_len;
                            let _ = stats.total_bytes.try_update(
                                Ordering::Relaxed,
                                Ordering::Relaxed,
                                |current| Some(current.saturating_sub(delta)),
                            );
                        }
                        std::cmp::Ordering::Equal => {}
                    }
                } else {
                    // Rename failed — clean up the temp file.
                    let _ = tokio::fs::remove_file(&tmp_path).await;
                }
            } else {
                // Write failed — clean up the temp file.
                let _ = tokio::fs::remove_file(&tmp_path).await;
            }
        }
    }

    /// Inner implementation of commit_fill. Separated so the public method
    /// can guarantee `finish_fill` runs on every exit path.
    async fn commit_fill_inner(
        &self,
        guard: &FillGuard,
        temp_body_path: PathBuf,
        meta: CacheMeta,
    ) -> Result<(), ProxyError> {
        // Early check: read generation counter via RwLock (no fill_state needed).
        // Early generation check via read lock (no fill_state needed).
        {
            let fills = self.active_fills.read().await;
            let current_gen = fills
                .get(&guard.key)
                .map(|e| e.generation.load(Ordering::Acquire))
                .unwrap_or(0);
            if current_gen != guard.generation {
                tracing::info!(
                    key = %guard.key.object_key,
                    "cache fill rejected (early check): key invalidated during fill"
                );
                let _ = tokio::fs::remove_file(&temp_body_path).await;
                return Ok(());
            }
        }

        static COMMIT_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = COMMIT_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();

        // The body file has already been written and fsynced by the caller.
        let body_size = tokio::fs::metadata(&temp_body_path)
            .await
            .map(|m| m.len())
            .unwrap_or(0);

        let mut meta = meta;
        let temp_meta = guard.temp_dir.join(format!("{pid}-{id}.meta.json"));

        // Create parent directories for final location. Both shard levels
        // (`objects/{d1}` and `objects/{d1}/{d2}`) must independently go
        // through `create_dir_secure` so each gets the warn-and-leave
        // policy for an existing loose dir — `create_dir_all_secure`
        // would only warn on the deepest missing level.
        let (final_body, final_meta) = self.paths_for_key(&guard.key);
        if let Err(e) = ensure_shard_dirs_secure(&final_body).await {
            let _ = tokio::fs::remove_file(&temp_body_path).await;
            let _ = tokio::fs::remove_file(&temp_meta).await;
            return Err(ProxyError::Cache {
                source: Box::new(e),
                operation: "create object dir".into(),
            });
        }

        // Pre-publish generation check via read lock (doesn't block purge).
        {
            let fills = self.active_fills.read().await;
            let cur_gen = fills
                .get(&guard.key)
                .map(|e| e.generation.load(Ordering::Acquire))
                .unwrap_or(0);
            if cur_gen != guard.generation {
                tracing::info!(key = %guard.key.object_key, "cache fill rejected (pre-publish)");
                let _ = tokio::fs::remove_file(&temp_body_path).await;
                let _ = tokio::fs::remove_file(&temp_meta).await;
                return Ok(());
            }
        }

        // Acquire per-key commit lock. The FillEntry Arc is cloned so the
        // lock outlives the brief active_fills read lock. Different keys
        // proceed concurrently; only same-key operations serialize.
        let fill_entry = {
            let fills = self.active_fills.read().await;
            fills.get(&guard.key).cloned()
        };
        let fill_entry = match fill_entry {
            Some(e) => e,
            None => {
                // Shouldn't happen (refcount > 0 keeps the entry alive),
                // but treat as invalidated defensively.
                tracing::warn!(key = %guard.key.object_key, "cache fill rejected: fill entry missing");
                let _ = tokio::fs::remove_file(&temp_body_path).await;
                let _ = tokio::fs::remove_file(&temp_meta).await;
                return Ok(());
            }
        };
        {
            let _commit_lock = fill_entry.commit_lock.lock().await;
            // Hold the per-key metadata lock for the full replace window so a
            // background access-time updater cannot rewrite stale metadata
            // after the new body is published but before the new metadata is
            // installed.
            let meta_lock = self.meta_lock_for(&guard.key);
            let _meta_guard = meta_lock.lock().await;

            // Re-check generation BEFORE touching live files — purge() bumps
            // it under the same commit_lock, so a stale fill must not delete
            // the currently published snapshot.
            {
                let fills = self.active_fills.read().await;
                let cur_gen = fills
                    .get(&guard.key)
                    .map(|e| e.generation.load(Ordering::Acquire))
                    .unwrap_or(0);
                if cur_gen != guard.generation {
                    tracing::info!(key = %guard.key.object_key, "cache fill rejected (late check)");
                    let _ = tokio::fs::remove_file(&temp_body_path).await;
                    return Ok(());
                }
            }

            if let Ok(current_bytes) = tokio::fs::read(&final_meta).await
                && let Ok(current_meta) = serde_json::from_slice::<CacheMeta>(&current_bytes)
            {
                meta.preserve_same_etag_head_state_from(&current_meta);
            }

            meta.fill_id = match self.reserve_fill_id().await {
                Ok(fill_id) => fill_id,
                Err(e) => {
                    let _ = tokio::fs::remove_file(&temp_body_path).await;
                    let _ = tokio::fs::remove_file(&temp_meta).await;
                    return Err(e);
                }
            };
            meta.metadata_version = 0;

            // Write metadata to temp file after reconciling against the latest
            // published same-ETag entry under the publish lock.
            let meta_bytes = match serde_json::to_vec(&meta) {
                Ok(b) => b,
                Err(e) => {
                    let _ = tokio::fs::remove_file(&temp_body_path).await;
                    return Err(ProxyError::Cache {
                        source: Box::new(e),
                        operation: "serialize metadata".into(),
                    });
                }
            };
            if let Err(e) = write_file_secure(&temp_meta, &meta_bytes).await {
                let _ = tokio::fs::remove_file(&temp_body_path).await;
                let _ = tokio::fs::remove_file(&temp_meta).await;
                return Err(ProxyError::Cache {
                    source: Box::new(e),
                    operation: "write temp metadata".into(),
                });
            }

            // fsync metadata after the commit-time reconciliation so the
            // published file matches the merged snapshot exactly.
            let meta_file = match tokio::fs::File::open(&temp_meta).await {
                Ok(f) => f,
                Err(e) => {
                    let _ = tokio::fs::remove_file(&temp_body_path).await;
                    let _ = tokio::fs::remove_file(&temp_meta).await;
                    return Err(ProxyError::Cache {
                        source: Box::new(e),
                        operation: "open temp meta for fsync".into(),
                    });
                }
            };
            if let Err(e) = meta_file.sync_all().await {
                let _ = tokio::fs::remove_file(&temp_body_path).await;
                let _ = tokio::fs::remove_file(&temp_meta).await;
                return Err(ProxyError::Cache {
                    source: Box::new(e),
                    operation: "fsync temp metadata".into(),
                });
            }

            // Snapshot any previously published files so a transient publish
            // failure cannot destroy a healthy entry.
            let old_body = tokio::fs::metadata(&final_body).await.ok();
            let old_meta = tokio::fs::metadata(&final_meta).await.ok();
            let old_body_exists = old_body.is_some();
            let old_meta_exists = old_meta.is_some();
            let old_body_size = old_body.as_ref().map(|m| m.len()).unwrap_or(0);
            let old_meta_size = old_meta.as_ref().map(|m| m.len()).unwrap_or(0);
            let backup_body = guard.temp_dir.join(format!("{pid}-{id}.prev.body"));
            let backup_meta = guard.temp_dir.join(format!("{pid}-{id}.prev.meta.json"));

            if old_body_exists && let Err(e) = tokio::fs::rename(&final_body, &backup_body).await {
                let _ = tokio::fs::remove_file(&temp_body_path).await;
                let _ = tokio::fs::remove_file(&temp_meta).await;
                return Err(ProxyError::Cache {
                    source: Box::new(e),
                    operation: "backup existing body".into(),
                });
            }
            // Backups inherit the source file's mode across `rename`. Tighten
            // to 0o600 so a backup created from a body file that pre-dates
            // this hardening still ends up at the secure default while it
            // sits in the tmp dir. Best-effort: backup is transient state
            // and we cannot meaningfully roll back a publish for a chmod
            // failure on it.
            if old_body_exists && let Err(e) = tighten_file_mode(&backup_body).await {
                tracing::warn!(
                    path = %backup_body.display(),
                    error = %e,
                    "failed to tighten backup body permissions after rename",
                );
            }
            if old_meta_exists && let Err(e) = tokio::fs::rename(&final_meta, &backup_meta).await {
                if old_body_exists {
                    Self::restore_publish_backup(&final_body, &backup_body, "body").await;
                }
                let _ = tokio::fs::remove_file(&temp_body_path).await;
                let _ = tokio::fs::remove_file(&temp_meta).await;
                return Err(ProxyError::Cache {
                    source: Box::new(e),
                    operation: "backup existing metadata".into(),
                });
            }
            if old_meta_exists && let Err(e) = tighten_file_mode(&backup_meta).await {
                tracing::warn!(
                    path = %backup_meta.display(),
                    error = %e,
                    "failed to tighten backup metadata permissions after rename",
                );
            }

            if let Err(e) = tokio::fs::rename(&temp_body_path, &final_body).await {
                if old_body_exists {
                    Self::restore_publish_backup(&final_body, &backup_body, "body").await;
                }
                if old_meta_exists {
                    Self::restore_publish_backup(&final_meta, &backup_meta, "metadata").await;
                }
                let _ = tokio::fs::remove_file(&temp_body_path).await;
                let _ = tokio::fs::remove_file(&temp_meta).await;
                return Err(ProxyError::Cache {
                    source: Box::new(e),
                    operation: "rename body".into(),
                });
            }

            #[cfg(test)]
            if self
                .commit_rename_fail_after_body_for_test
                .swap(false, Ordering::Relaxed)
            {
                if old_body_exists {
                    Self::restore_publish_backup(&final_body, &backup_body, "body").await;
                } else {
                    let _ = tokio::fs::remove_file(&final_body).await;
                }
                if old_meta_exists {
                    Self::restore_publish_backup(&final_meta, &backup_meta, "metadata").await;
                }
                let _ = tokio::fs::remove_file(&temp_meta).await;
                return Err(ProxyError::Cache {
                    source: "injected rename metadata failure".into(),
                    operation: "rename metadata".into(),
                });
            }

            if let Err(e) = tokio::fs::rename(&temp_meta, &final_meta).await {
                if old_body_exists {
                    Self::restore_publish_backup(&final_body, &backup_body, "body").await;
                } else {
                    let _ = tokio::fs::remove_file(&final_body).await;
                }
                if old_meta_exists {
                    Self::restore_publish_backup(&final_meta, &backup_meta, "metadata").await;
                }
                let _ = tokio::fs::remove_file(&temp_meta).await;
                return Err(ProxyError::Cache {
                    source: Box::new(e),
                    operation: "rename metadata".into(),
                });
            }

            if old_body_exists {
                let _ = tokio::fs::remove_file(&backup_body).await;
            }
            if old_meta_exists {
                let _ = tokio::fs::remove_file(&backup_meta).await;
            }

            // Adjust stats after successful publish.
            if old_body_size > 0 || old_meta_size > 0 {
                let _ =
                    self.stats
                        .entry_count
                        .try_update(Ordering::Relaxed, Ordering::Relaxed, |c| {
                            Some(c.saturating_sub(1))
                        });
                let _ =
                    self.stats
                        .total_bytes
                        .try_update(Ordering::Relaxed, Ordering::Relaxed, |c| {
                            Some(c.saturating_sub(old_body_size + old_meta_size))
                        });
            }

            // Best-effort: add the new entry's size. The periodic eviction scan
            // reconciles any drift from concurrent operations.
            let new_size = body_size + meta_bytes.len() as u64;
            self.stats.entry_count.fetch_add(1, Ordering::Relaxed);
            self.stats
                .total_bytes
                .fetch_add(new_size, Ordering::Relaxed);
            self.stats.fill_count.fetch_add(1, Ordering::Relaxed);

            // Clear any stale poison marker while the publish locks are still
            // held so a newer poison() call cannot race and have its marker
            // erased by this fill.
            self.clear_poisoned_in_memory(&guard.key);
            let _ = tokio::fs::remove_file(&self.poison_path_for_key(&guard.key)).await;
        }

        Ok(())
    }

    /// Core purge implementation. When `expected_fill_id` is `Some`, the purge
    /// is conditional: it only proceeds if the current entry's fill_id matches.
    /// Returns `Ok(true)` if the entry was purged, `Ok(false)` if the fill_id
    /// did not match (only possible when `expected_fill_id` is `Some`).
    async fn purge_inner(
        &self,
        key: &CacheKey,
        expected_fill_id: Option<FillId>,
    ) -> Result<bool, ProxyError> {
        // Look up the per-key fill entry. If an active fill exists, acquire
        // its commit_lock so we serialize against commit_fill's publish step.
        // For unconditional purge, bump the generation inside the critical
        // section immediately. For conditional purge, defer the bump until
        // after the fill_id check passes.
        let fill_entry = {
            let fills = self.active_fills.read().await;
            fills.get(key).cloned()
        };
        let _commit_lock = match fill_entry {
            Some(ref entry) => {
                let guard = entry.commit_lock.lock().await;
                if expected_fill_id.is_none() {
                    entry.generation.fetch_add(1, Ordering::Release);
                }
                Some(guard)
            }
            // No active fill — nothing to synchronize with.
            None => None,
        };

        let (body_path, meta_path) = self.paths_for_key(key);
        let meta_lock = self.meta_lock_for(key);
        let _meta_guard = meta_lock.lock().await;

        // For conditional purge, check the fill_id before proceeding.
        if let Some(expected) = expected_fill_id {
            let current_bytes = match tokio::fs::read(&meta_path).await {
                Ok(bytes) => bytes,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    self.cleanup_orphaned_body_after_metadata_miss(
                        &body_path,
                        Some("remove orphaned body for conditional purge"),
                    )
                    .await?;
                    self.clear_poisoned_in_memory(key);
                    let _ = tokio::fs::remove_file(&self.poison_path_for_key(key)).await;
                    return Ok(false);
                }
                Err(e) => {
                    return Err(ProxyError::Cache {
                        source: Box::new(e),
                        operation: "read metadata for conditional purge".into(),
                    });
                }
            };
            let current_meta =
                serde_json::from_slice::<CacheMeta>(&current_bytes).map_err(|e| {
                    ProxyError::Cache {
                        source: Box::new(e),
                        operation: "parse metadata for conditional purge".into(),
                    }
                })?;
            if current_meta.fill_id != expected {
                return Ok(false);
            }
            // fill_id matched — now bump the generation to fence in-flight fills.
            if let Some(ref entry) = fill_entry {
                entry.generation.fetch_add(1, Ordering::Release);
            }
        }

        // Use async filesystem checks instead of blocking .exists()
        let check_suffix = if expected_fill_id.is_some() {
            "conditional purge"
        } else {
            "purge"
        };
        let body_exists =
            check_exists(&body_path, &format!("check body for {}", check_suffix)).await?;
        // When expected_fill_id is set, we already read and validated metadata above, so meta_exists is known true and can skip check_exists.
        let meta_exists = if expected_fill_id.is_some() {
            true
        } else {
            check_exists(&meta_path, &format!("check meta for {}", check_suffix)).await?
        };

        if !body_exists && !meta_exists {
            self.clear_poisoned_in_memory(key);
            let _ = tokio::fs::remove_file(&self.poison_path_for_key(key)).await;
            return Ok(false);
        }

        let body_size = tokio::fs::metadata(&body_path)
            .await
            .map(|m| m.len())
            .unwrap_or(0);
        let meta_size = tokio::fs::metadata(&meta_path)
            .await
            .map(|m| m.len())
            .unwrap_or(0);

        let mut removed = false;
        if body_exists {
            tokio::fs::remove_file(&body_path)
                .await
                .map_err(|e| ProxyError::Cache {
                    source: Box::new(e),
                    operation: "remove body".into(),
                })?;
            removed = true;
        }
        if meta_exists {
            tokio::fs::remove_file(&meta_path)
                .await
                .map_err(|e| ProxyError::Cache {
                    source: Box::new(e),
                    operation: "remove metadata".into(),
                })?;
            removed = true;
        }

        if removed {
            let _ = self.stats.entry_count.try_update(
                Ordering::Relaxed,
                Ordering::Relaxed,
                |current| Some(current.saturating_sub(1)),
            );
            let total_removed = body_size + meta_size;
            let _ = self.stats.total_bytes.try_update(
                Ordering::Relaxed,
                Ordering::Relaxed,
                |current| Some(current.saturating_sub(total_removed)),
            );
        }

        self.clear_poisoned_in_memory(key);
        let _ = tokio::fs::remove_file(&self.poison_path_for_key(key)).await;

        Ok(removed)
    }
}

impl CacheStore for DiskCache {
    fn pending_deletes(&self) -> Option<&super::pending::PendingDeletes> {
        Some(&self.pending)
    }
    async fn lookup(&self, key: &CacheKey) -> Result<Option<CacheEntry>, ProxyError> {
        self.lookup_inner(key, true, true).await
    }

    async fn peek(&self, key: &CacheKey) -> Result<Option<CacheEntry>, ProxyError> {
        self.lookup_inner(key, false, false).await
    }

    async fn peek_body(&self, key: &CacheKey) -> Result<Option<CacheEntry>, ProxyError> {
        self.lookup_inner(key, false, true).await
    }

    async fn note_hit(&self, key: &CacheKey, meta: &CacheMeta) -> Result<(), ProxyError> {
        self.note_hit_inner(key, meta);
        Ok(())
    }

    async fn note_miss(&self) -> Result<(), ProxyError> {
        self.note_miss_inner();
        Ok(())
    }

    async fn begin_fill(&self, key: &CacheKey) -> Result<FillGuard, ProxyError> {
        // Register active fill AND capture generation in a single write lock.
        // This is atomic w.r.t. purge() which takes a read lock to bump the
        // generation — purge cannot slip between registration and capture.
        let generation = {
            let mut fills = self.active_fills.write().await;
            // Check inside registration: a subsequent purge must see this
            // generation or the fill must observe the outstanding fence.
            if self.pending.contains(key) {
                return Err(ProxyError::Cache {
                    operation: "begin fill".into(),
                    source: "delete unresolved".into(),
                });
            }
            let entry = fills.entry(key.clone()).or_insert_with(|| {
                Arc::new(FillEntry {
                    refcount: std::sync::atomic::AtomicUsize::new(0),
                    generation: std::sync::atomic::AtomicU64::new(0),
                    commit_lock: tokio::sync::Mutex::new(()),
                })
            });
            entry.refcount.fetch_add(1, Ordering::Relaxed);
            entry.generation.load(Ordering::Acquire)
        };
        let temp_dir = self.cache_dir.join("tmp");
        Ok(FillGuard {
            key: key.clone(),
            temp_dir,
            generation,
        })
    }

    async fn abort_fill(&self, guard: FillGuard) {
        self.finish_fill(&guard.key).await;
    }

    async fn commit_fill(
        &self,
        guard: FillGuard,
        temp_body_path: PathBuf,
        meta: CacheMeta,
    ) -> Result<(), ProxyError> {
        // Delegate to an inner function so we can guarantee finish_fill runs
        // on every exit path (success, rejection, or error).
        // Delegate to the inherent method; guarantee finish_fill runs on
        // every exit path (success, rejection, or error).
        let result = self.commit_fill_inner(&guard, temp_body_path, meta).await;
        self.finish_fill(&guard.key).await;
        result
    }

    async fn purge(&self, key: &CacheKey) -> Result<bool, ProxyError> {
        self.purge_inner(key, None).await
    }

    async fn purge_if_unchanged(
        &self,
        key: &CacheKey,
        expected_fill_id: FillId,
    ) -> Result<bool, ProxyError> {
        self.purge_inner(key, Some(expected_fill_id)).await
    }

    async fn poison(&self, key: &CacheKey) -> Result<(), ProxyError> {
        // Acquire the same locks that commit_fill() holds so an in-flight fill
        // cannot publish after the poison marker is written. Bumping the
        // generation ensures the fill's late generation check will reject it.
        let fill_entry = {
            let fills = self.active_fills.read().await;
            fills.get(key).cloned()
        };
        let _commit_lock = match fill_entry {
            Some(ref entry) => {
                let guard = entry.commit_lock.lock().await;
                Some(guard)
            }
            None => None,
        };
        if let Some(ref entry) = fill_entry {
            entry.generation.fetch_add(1, Ordering::Release);
        }

        let meta_lock = self.meta_lock_for(key);
        let _guard = meta_lock.lock().await;

        self.mark_poisoned_in_memory(key);
        self.write_poison_marker(key).await
    }

    async fn poison_if_unchanged(
        &self,
        key: &CacheKey,
        expected_fill_id: FillId,
    ) -> Result<bool, ProxyError> {
        let fill_entry = {
            let fills = self.active_fills.read().await;
            fills.get(key).cloned()
        };
        let _commit_lock = match fill_entry {
            Some(ref entry) => {
                let guard = entry.commit_lock.lock().await;
                Some(guard)
            }
            None => None,
        };

        let (_, meta_path) = self.paths_for_key(key);
        let meta_lock = self.meta_lock_for(key);
        let _guard = meta_lock.lock().await;

        let current_bytes = match tokio::fs::read(&meta_path).await {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => {
                return Err(ProxyError::Cache {
                    source: Box::new(e),
                    operation: "read metadata for poison".into(),
                });
            }
        };
        let current_meta =
            serde_json::from_slice::<CacheMeta>(&current_bytes).map_err(|e| ProxyError::Cache {
                source: Box::new(e),
                operation: "parse metadata for poison".into(),
            })?;
        if current_meta.fill_id != expected_fill_id {
            return Ok(false);
        }
        if let Some(ref entry) = fill_entry {
            entry.generation.fetch_add(1, Ordering::Release);
        }

        self.mark_poisoned_in_memory(key);
        self.write_poison_marker(key).await?;

        Ok(true)
    }

    async fn update_metadata_if_unchanged(
        &self,
        key: &CacheKey,
        expected_fill_id: FillId,
        meta: CacheMeta,
    ) -> Result<bool, ProxyError> {
        static UPDATE_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

        let (body_path, meta_path) = self.paths_for_key(key);
        let meta_lock = self.meta_lock_for(key);
        let _guard = meta_lock.lock().await;

        if !check_exists(&body_path, "check body for metadata update").await?
            || !check_exists(&meta_path, "check meta for metadata update").await?
        {
            return Ok(false);
        }

        let current_bytes = match tokio::fs::read(&meta_path).await {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => {
                return Err(ProxyError::Cache {
                    source: Box::new(e),
                    operation: "read metadata for update".into(),
                });
            }
        };
        let current_meta =
            serde_json::from_slice::<CacheMeta>(&current_bytes).map_err(|e| ProxyError::Cache {
                source: Box::new(e),
                operation: "parse metadata for update".into(),
            })?;

        if current_meta.fill_id != expected_fill_id
            || current_meta.metadata_version != meta.metadata_version
        {
            return Ok(false);
        }

        let mut updated_meta = meta;
        updated_meta.cache_written_at = current_meta.cache_written_at;
        updated_meta.fill_id = current_meta.fill_id;
        updated_meta.last_accessed_at = current_meta.last_accessed_at;
        updated_meta.hit_count = current_meta.hit_count;
        updated_meta.source_status = current_meta.source_status;
        updated_meta.metadata_version = current_meta.metadata_version.saturating_add(1);

        let tmp_dir = self.cache_dir.join("tmp");
        let counter = UPDATE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = tmp_dir.join(format!(
            "{}-{}-{}.meta.tmp",
            std::process::id(),
            key.hash_hex(),
            counter,
        ));
        let meta_bytes = serde_json::to_vec(&updated_meta).map_err(|e| ProxyError::Cache {
            source: Box::new(e),
            operation: "serialize metadata update".into(),
        })?;

        // Intentionally skip fsync for metadata-only updates (HEAD enrichment,
        // access-time rewrites). The performance cost of fsync per refresh is
        // not justified — the data can be re-learned from the backend on the
        // next miss after an unclean shutdown. commit_fill_inner uses fsync
        // for body data which is more expensive to re-fetch.
        if let Err(e) = write_file_secure(&tmp_path, &meta_bytes).await {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(ProxyError::Cache {
                source: Box::new(e),
                operation: "write metadata update".into(),
            });
        }
        if let Err(e) = tokio::fs::rename(&tmp_path, &meta_path).await {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(ProxyError::Cache {
                source: Box::new(e),
                operation: "rename metadata update".into(),
            });
        }

        let old_len = current_bytes.len() as u64;
        let new_len = meta_bytes.len() as u64;
        match new_len.cmp(&old_len) {
            std::cmp::Ordering::Greater => {
                self.stats
                    .total_bytes
                    .fetch_add(new_len - old_len, Ordering::Relaxed);
            }
            std::cmp::Ordering::Less => {
                let delta = old_len - new_len;
                let _ = self.stats.total_bytes.try_update(
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                    |current| Some(current.saturating_sub(delta)),
                );
            }
            std::cmp::Ordering::Equal => {}
        }

        Ok(true)
    }

    async fn stats(&self) -> CacheStatsSnapshot {
        self.stats.snapshot()
    }
}

impl DiskCache {
    fn note_miss_inner(&self) {
        self.stats.miss_count.fetch_add(1, Ordering::Relaxed);
    }

    fn note_hit_inner(&self, key: &CacheKey, meta: &CacheMeta) {
        self.stats.hit_count.fetch_add(1, Ordering::Relaxed);

        let now = chrono::Utc::now();
        if now.signed_duration_since(meta.last_accessed_at) > chrono::Duration::hours(1) {
            let expected_fill_id = meta.fill_id;
            let meta_path_owned = self.paths_for_key(key).1;
            let tmp_dir = self.cache_dir.join("tmp");
            let hash = key.hash_hex().to_string();
            let meta_lock = self.meta_lock_for(key);
            let stats = Arc::clone(&self.stats);
            // Clone the cache_dir advisory lock into the spawn so the
            // OS-level lock outlives `DiskCache::drop`. Without this, the
            // spawn captures only detached pieces — `DiskCache` (and its
            // `_lock`) could drop while we are still renaming the meta
            // file, letting another process claim `cache_dir` mid-rewrite.
            // Released when the last `Arc` clone falls out of scope.
            let cache_dir_lock = Arc::clone(&self._lock);
            tokio::spawn(async move {
                Self::rewrite_last_accessed(
                    stats,
                    meta_lock,
                    meta_path_owned,
                    tmp_dir,
                    hash,
                    expected_fill_id,
                    now,
                )
                .await;
                // Load-bearing: this final use forces `cache_dir_lock` to be captured by
                // the `tokio::spawn` future and held until `Self::rewrite_last_accessed`
                // completes, keeping the OS advisory lock alive past `DiskCache::drop`.
                // Do not remove unless the spawned task otherwise owns the lock Arc.
                drop(cache_dir_lock);
            });
        }
    }

    async fn lookup_inner(
        &self,
        key: &CacheKey,
        track_access: bool,
        pin_body: bool,
    ) -> Result<Option<CacheEntry>, ProxyError> {
        let poison_path = self.poison_path_for_key(key);
        // Check both the durable poison marker and the in-memory poison fence.
        // The in-memory fence is inserted before we attempt the marker write so
        // a marker-write failure still fails closed for the lifetime of this
        // process instead of serving stale data until restart.
        if self.pending.contains(key)
            || self.is_poisoned_in_memory(key)
            || check_exists(&poison_path, "check poison marker").await?
        {
            if track_access {
                self.stats.miss_count.fetch_add(1, Ordering::Relaxed);
            }
            return Ok(None);
        }

        let (body_path, meta_path) = self.paths_for_key(key);
        let meta_lock = self.meta_lock_for(key);
        let meta_guard = meta_lock.lock().await;

        // Re-check the poison marker after acquiring meta_lock.
        if self.pending.contains(key)
            || self.is_poisoned_in_memory(key)
            || check_exists(&poison_path, "recheck poison marker").await?
        {
            drop(meta_guard);
            if track_access {
                self.stats.miss_count.fetch_add(1, Ordering::Relaxed);
            }
            return Ok(None);
        }

        let meta_bytes = match tokio::fs::read(&meta_path).await {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Metadata gone — clean up any orphaned body file and stats.
                self.cleanup_orphaned_body_after_metadata_miss(&body_path, None)
                    .await?;
                drop(meta_guard);
                if track_access {
                    self.stats.miss_count.fetch_add(1, Ordering::Relaxed);
                }
                return Ok(None);
            }
            Err(e) => {
                drop(meta_guard);
                if track_access {
                    self.stats.miss_count.fetch_add(1, Ordering::Relaxed);
                }
                return Err(ProxyError::Cache {
                    source: Box::new(e),
                    operation: "read metadata".into(),
                });
            }
        };

        let meta: CacheMeta = match serde_json::from_slice(&meta_bytes) {
            Ok(m) => m,
            Err(e) => {
                tracing::warn!(key = %key.object_key, error = %e, "corrupt cache metadata, cleaning up");
                let body_size = tokio::fs::metadata(&body_path)
                    .await
                    .map(|m| m.len())
                    .unwrap_or(0);
                let meta_size = meta_bytes.len() as u64;
                let _ = tokio::fs::remove_file(&meta_path).await;
                let _ = tokio::fs::remove_file(&body_path).await;
                drop(meta_guard);
                let _ =
                    self.stats
                        .entry_count
                        .try_update(Ordering::Relaxed, Ordering::Relaxed, |c| {
                            Some(c.saturating_sub(1))
                        });
                let _ =
                    self.stats
                        .total_bytes
                        .try_update(Ordering::Relaxed, Ordering::Relaxed, |c| {
                            Some(c.saturating_sub(meta_size + body_size))
                        });
                if track_access {
                    self.stats.miss_count.fetch_add(1, Ordering::Relaxed);
                }
                return Ok(None);
            }
        };

        if meta.bucket != key.bucket || meta.key != key.object_key {
            tracing::warn!(
                expected_bucket = %key.bucket,
                expected_key = %key.object_key,
                actual_bucket = %meta.bucket,
                actual_key = %meta.key,
                "cache hash collision detected — treating as miss"
            );
            drop(meta_guard);
            if track_access {
                self.stats.miss_count.fetch_add(1, Ordering::Relaxed);
            }
            return Ok(None);
        }

        let body_file = if pin_body {
            // Open the body file when the caller needs a stable inode snapshot
            // for streaming. Metadata-only probes can skip the file descriptor.
            match tokio::fs::File::open(&body_path).await {
                Ok(file) => Some(file),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let _ = tokio::fs::remove_file(&meta_path).await;
                    drop(meta_guard);
                    if track_access {
                        self.stats.miss_count.fetch_add(1, Ordering::Relaxed);
                    }
                    let meta_size = meta_bytes.len() as u64;
                    let body_size = meta.content_length.max(0) as u64;
                    let _ = self.stats.entry_count.try_update(
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                        |c| Some(c.saturating_sub(1)),
                    );
                    let _ = self.stats.total_bytes.try_update(
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                        |c| Some(c.saturating_sub(meta_size + body_size)),
                    );
                    return Ok(None);
                }
                Err(e) => {
                    drop(meta_guard);
                    if track_access {
                        self.stats.miss_count.fetch_add(1, Ordering::Relaxed);
                    }
                    return Err(ProxyError::Cache {
                        source: Box::new(e),
                        operation: "open body".into(),
                    });
                }
            }
        } else {
            // Peek: verify the body exists without opening it so the
            // caller gets metadata without file-descriptor overhead.
            match tokio::fs::try_exists(&body_path).await {
                Ok(true) => None,
                Ok(false) => {
                    let _ = tokio::fs::remove_file(&meta_path).await;
                    drop(meta_guard);
                    let meta_size = meta_bytes.len() as u64;
                    let body_size = meta.content_length.max(0) as u64;
                    let _ = self.stats.entry_count.try_update(
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                        |c| Some(c.saturating_sub(1)),
                    );
                    let _ = self.stats.total_bytes.try_update(
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                        |c| Some(c.saturating_sub(meta_size + body_size)),
                    );
                    return Ok(None);
                }
                Err(e) => {
                    drop(meta_guard);
                    return Err(ProxyError::Cache {
                        source: Box::new(e),
                        operation: "check body exists".into(),
                    });
                }
            }
        };

        drop(meta_guard);

        if track_access {
            self.note_hit_inner(key, &meta);
        }

        Ok(Some(CacheEntry {
            meta: Arc::new(meta),
            body_path,
            body_file,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn test_policy() -> CachePolicy {
        CachePolicy::new(
            vec![
                "script_bundle/".to_string(),
                "bun_bundle/".to_string(),
                "tar/".to_string(),
            ],
            512 * 1024 * 1024,
        )
    }

    fn test_key() -> CacheKey {
        CacheKey::new("test-bucket", "script_bundle/app.js")
    }

    fn test_meta(body_len: usize) -> CacheMeta {
        let now = Utc::now();
        CacheMeta {
            bucket: "test-bucket".into(),
            key: "script_bundle/app.js".into(),
            etag: Some("\"abc123\"".into()),
            last_modified: Some(now),
            content_type: Some("application/javascript".into()),
            content_length: body_len as i64,
            cache_written_at: now,
            fill_id: FillId::ZERO, // stamped by commit_fill
            metadata_version: 0,
            last_accessed_at: now,
            hit_count: 0,
            source_status: 200,
            metadata: std::collections::HashMap::new(),
            extra_headers: std::collections::HashMap::new(),
            head_extra_headers: std::collections::HashMap::new(),
            head_checksum_headers: std::collections::HashMap::new(),
            checksum_mode_checked: false,
            head_metadata_checked: false,
            head_checksum_checked: false,
        }
    }

    /// Helper: write body data to a temp file in the cache's tmp dir and return its path.
    async fn write_temp_body(cache_dir: &std::path::Path, data: &[u8]) -> PathBuf {
        use std::sync::atomic::AtomicU64;
        static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

        let tmp_dir = cache_dir.join("tmp");
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let temp_path = tmp_dir.join(format!("{pid}-{id}.body"));
        let mut f = tokio::fs::File::create(&temp_path).await.unwrap();
        f.write_all(data).await.unwrap();
        f.sync_all().await.unwrap();
        temp_path
    }

    async fn read_fill_id_counter(cache_dir: &std::path::Path) -> u64 {
        let bytes = tokio::fs::read(DiskCache::fill_id_counter_path_for(cache_dir))
            .await
            .unwrap();
        String::from_utf8(bytes).unwrap().trim().parse().unwrap()
    }

    async fn write_fill_id_counter(cache_dir: &std::path::Path, value: &str) {
        tokio::fs::write(DiskCache::fill_id_counter_path_for(cache_dir), value)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn unresolved_delete_survives_overlap_purge_and_restart() {
        let tmp = tempfile::tempdir().unwrap();
        let open = || DiskCache::new(tmp.path().to_owned(), 1_000_000, test_policy());
        let cache = open().await.unwrap();
        let key = test_key();
        let guard = cache.begin_fill(&key).await.unwrap();
        cache
            .commit_fill(
                guard,
                write_temp_body(tmp.path(), b"old").await,
                test_meta(3),
            )
            .await
            .unwrap();
        let keys = std::slice::from_ref(&key);
        let _lost = cache.pending.begin(keys).await.unwrap();
        assert!(cache.peek_body(&key).await.unwrap().is_none());
        drop(cache);
        let cache = open().await.unwrap();
        assert!(cache.lookup(&key).await.unwrap().is_none());
        let later = cache.pending.begin(keys).await.unwrap();
        cache.purge(&key).await.unwrap();
        cache.pending.finish(later).await.unwrap();
        assert!(cache.begin_fill(&key).await.is_err());
        drop(cache);
        assert!(open().await.unwrap().begin_fill(&key).await.is_err());
    }

    #[tokio::test]
    async fn test_lookup_empty_cache_returns_none() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache = DiskCache::new(tmp.path().to_path_buf(), 1_000_000, test_policy())
            .await
            .unwrap();

        let result = cache.lookup(&test_key()).await.unwrap();
        assert!(result.is_none());

        let stats = cache.stats().await;
        assert_eq!(stats.miss_count, 1);
        assert_eq!(stats.hit_count, 0);
    }

    #[tokio::test]
    async fn test_commit_fill_then_lookup() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache = DiskCache::new(tmp.path().to_path_buf(), 1_000_000, test_policy())
            .await
            .unwrap();

        let key = test_key();
        let body = b"console.log('hello');".to_vec();
        let meta = test_meta(body.len());

        // Write body to temp file, then commit
        let temp_path = write_temp_body(tmp.path(), &body).await;
        let guard = cache.begin_fill(&key).await.unwrap();
        cache
            .commit_fill(guard, temp_path, meta.clone())
            .await
            .unwrap();

        // Lookup
        let entry = cache.lookup(&key).await.unwrap().expect("should hit");
        // Verify body by reading from body_path
        let read_body = tokio::fs::read(&entry.body_path).await.unwrap();
        assert_eq!(read_body, body);
        assert_eq!(entry.meta.bucket, "test-bucket");
        assert_eq!(entry.meta.key, "script_bundle/app.js");
        assert_eq!(entry.meta.etag, Some("\"abc123\"".into()));
        assert_eq!(
            entry.meta.content_type,
            Some("application/javascript".into())
        );
        assert_eq!(entry.meta.content_length, body.len() as i64);
        assert_eq!(entry.meta.source_status, 200);
        // hit_count is no longer incremented on-disk per hit, stays at 0 in meta
        assert_eq!(entry.meta.hit_count, 0);
    }

    #[tokio::test]
    async fn test_commit_fill_failure_restores_previous_snapshot() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache = DiskCache::new(tmp.path().to_path_buf(), 1_000_000, test_policy())
            .await
            .unwrap();

        let key = test_key();
        let old_body = b"old body".to_vec();
        let mut old_meta = test_meta(old_body.len());
        old_meta.etag = Some("\"old-etag\"".into());
        let old_temp_path = write_temp_body(tmp.path(), &old_body).await;
        let old_guard = cache.begin_fill(&key).await.unwrap();
        cache
            .commit_fill(old_guard, old_temp_path, old_meta)
            .await
            .unwrap();

        cache.arm_commit_rename_fail_after_body_for_test();

        let new_body = b"new body".to_vec();
        let mut new_meta = test_meta(new_body.len());
        new_meta.etag = Some("\"new-etag\"".into());
        let new_temp_path = write_temp_body(tmp.path(), &new_body).await;
        let new_guard = cache.begin_fill(&key).await.unwrap();
        let err = cache
            .commit_fill(new_guard, new_temp_path, new_meta)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("rename metadata"));

        let entry = cache.lookup(&key).await.unwrap().unwrap();
        assert_eq!(entry.meta.etag.as_deref(), Some("\"old-etag\""));
        let restored_body = tokio::fs::read(&entry.body_path).await.unwrap();
        assert_eq!(restored_body, old_body);
        let stats = cache.stats().await;
        assert_eq!(stats.entry_count, 1);
    }

    #[tokio::test]
    async fn test_purge_removes_entry() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache = DiskCache::new(tmp.path().to_path_buf(), 1_000_000, test_policy())
            .await
            .unwrap();

        let key = test_key();
        let body = b"data".to_vec();
        let meta = test_meta(body.len());

        // Fill
        let temp_path = write_temp_body(tmp.path(), &body).await;
        let guard = cache.begin_fill(&key).await.unwrap();
        cache.commit_fill(guard, temp_path, meta).await.unwrap();

        // Verify exists
        assert!(cache.lookup(&key).await.unwrap().is_some());

        // Purge
        let removed = cache.purge(&key).await.unwrap();
        assert!(removed);

        // Verify gone
        assert!(cache.lookup(&key).await.unwrap().is_none());

        // Purge again should return false
        let removed_again = cache.purge(&key).await.unwrap();
        assert!(!removed_again);
    }

    #[tokio::test]
    async fn test_commit_fill_creates_correct_filesystem_structure() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache = DiskCache::new(tmp.path().to_path_buf(), 1_000_000, test_policy())
            .await
            .unwrap();

        let key = test_key();
        let body = b"test data".to_vec();
        let meta = test_meta(body.len());

        let temp_path = write_temp_body(tmp.path(), &body).await;
        let guard = cache.begin_fill(&key).await.unwrap();
        cache.commit_fill(guard, temp_path, meta).await.unwrap();

        // Verify filesystem layout
        let hash = key.hash_hex();
        let (d1, d2) = key.dir_prefix();

        let body_path = tmp
            .path()
            .join("objects")
            .join(d1)
            .join(d2)
            .join(format!("{}.body", hash));
        let meta_path = tmp
            .path()
            .join("objects")
            .join(d1)
            .join(d2)
            .join(format!("{}.meta.json", hash));

        assert!(
            body_path.exists(),
            "body file should exist at expected path"
        );
        assert!(
            meta_path.exists(),
            "meta file should exist at expected path"
        );

        // Verify d1 and d2 are the correct hex prefixes
        assert_eq!(d1.len(), 2);
        assert_eq!(d2.len(), 2);
        assert!(d1.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(d2.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[tokio::test]
    async fn test_stats_updated_correctly() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache = DiskCache::new(tmp.path().to_path_buf(), 1_000_000, test_policy())
            .await
            .unwrap();

        // Initial stats
        let s = cache.stats().await;
        assert_eq!(s.entry_count, 0);
        assert_eq!(s.total_bytes, 0);
        assert_eq!(s.hit_count, 0);
        assert_eq!(s.miss_count, 0);
        assert_eq!(s.fill_count, 0);

        // Miss
        let key = test_key();
        let _ = cache.lookup(&key).await.unwrap();
        let s = cache.stats().await;
        assert_eq!(s.miss_count, 1);

        // Fill
        let body = b"test body content".to_vec();
        let meta = test_meta(body.len());
        let temp_path = write_temp_body(tmp.path(), &body).await;
        let guard = cache.begin_fill(&key).await.unwrap();
        cache.commit_fill(guard, temp_path, meta).await.unwrap();

        let s = cache.stats().await;
        assert_eq!(s.entry_count, 1);
        assert_eq!(s.fill_count, 1);
        assert!(s.total_bytes > 0);

        // Hit
        let _ = cache.lookup(&key).await.unwrap();
        let s = cache.stats().await;
        assert_eq!(s.hit_count, 1);

        // Purge
        cache.purge(&key).await.unwrap();
        let s = cache.stats().await;
        assert_eq!(s.entry_count, 0);
        assert_eq!(s.total_bytes, 0);
    }

    #[tokio::test]
    async fn test_lookup_metadata_miss_cleans_up_zero_byte_orphan_entry_count() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache = DiskCache::new(tmp.path().to_path_buf(), 1_000_000, test_policy())
            .await
            .unwrap();

        let key = test_key();
        let body = Vec::new();
        let meta = test_meta(body.len());
        let temp_path = write_temp_body(tmp.path(), &body).await;
        let guard = cache.begin_fill(&key).await.unwrap();
        cache.commit_fill(guard, temp_path, meta).await.unwrap();
        assert_eq!(cache.stats().await.entry_count, 1);

        let (_, meta_path) = cache.paths_for_key(&key);
        tokio::fs::remove_file(&meta_path).await.unwrap();

        assert!(cache.lookup(&key).await.unwrap().is_none());
        assert_eq!(cache.stats().await.entry_count, 0);
    }

    #[tokio::test]
    async fn test_concurrent_fills_different_keys() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache = Arc::new(
            DiskCache::new(tmp.path().to_path_buf(), 1_000_000, test_policy())
                .await
                .unwrap(),
        );

        let key1 = CacheKey::new("bucket", "script_bundle/a.js");
        let key2 = CacheKey::new("bucket", "script_bundle/b.js");

        let cache1 = cache.clone();
        let cache2 = cache.clone();
        let tmp_path = tmp.path().to_path_buf();

        let h1 = tokio::spawn({
            let tmp_path = tmp_path.clone();
            async move {
                let body = b"content a".to_vec();
                let meta = CacheMeta {
                    bucket: "bucket".into(),
                    key: "script_bundle/a.js".into(),
                    etag: None,
                    last_modified: None,
                    content_type: None,
                    content_length: body.len() as i64,
                    cache_written_at: Utc::now(),
                    fill_id: FillId::ZERO,
                    metadata_version: 0,
                    last_accessed_at: Utc::now(),
                    hit_count: 0,
                    source_status: 200,
                    metadata: std::collections::HashMap::new(),
                    extra_headers: std::collections::HashMap::new(),
                    head_extra_headers: std::collections::HashMap::new(),
                    head_checksum_headers: std::collections::HashMap::new(),
                    checksum_mode_checked: false,
                    head_metadata_checked: false,
                    head_checksum_checked: false,
                };
                let temp_path = write_temp_body(&tmp_path, &body).await;
                let guard = cache1.begin_fill(&key1).await.unwrap();
                cache1.commit_fill(guard, temp_path, meta).await.unwrap();
            }
        });

        let h2 = tokio::spawn(async move {
            let body = b"content b".to_vec();
            let meta = CacheMeta {
                bucket: "bucket".into(),
                key: "script_bundle/b.js".into(),
                etag: None,
                last_modified: None,
                content_type: None,
                content_length: body.len() as i64,
                cache_written_at: Utc::now(),
                fill_id: FillId::ZERO,
                metadata_version: 0,
                last_accessed_at: Utc::now(),
                hit_count: 0,
                source_status: 200,
                metadata: std::collections::HashMap::new(),
                extra_headers: std::collections::HashMap::new(),
                head_extra_headers: std::collections::HashMap::new(),
                head_checksum_headers: std::collections::HashMap::new(),
                checksum_mode_checked: false,
                head_metadata_checked: false,
                head_checksum_checked: false,
            };
            let temp_path = write_temp_body(&tmp_path, &body).await;
            let guard = cache2.begin_fill(&key2).await.unwrap();
            cache2.commit_fill(guard, temp_path, meta).await.unwrap();
        });

        h1.await.unwrap();
        h2.await.unwrap();

        let key1 = CacheKey::new("bucket", "script_bundle/a.js");
        let key2 = CacheKey::new("bucket", "script_bundle/b.js");

        let entry1 = cache.lookup(&key1).await.unwrap().expect("a should exist");
        let entry2 = cache.lookup(&key2).await.unwrap().expect("b should exist");
        let body1 = tokio::fs::read(&entry1.body_path).await.unwrap();
        let body2 = tokio::fs::read(&entry2.body_path).await.unwrap();
        assert_eq!(body1, b"content a");
        assert_eq!(body2, b"content b");

        let s = cache.stats().await;
        assert_eq!(s.entry_count, 2);
        assert_eq!(s.fill_count, 2);
    }

    #[tokio::test]
    async fn test_fill_with_large_body() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache = DiskCache::new(tmp.path().to_path_buf(), 100_000_000, test_policy())
            .await
            .unwrap();

        let key = test_key();
        // 1MB body
        let body = vec![42u8; 1_024 * 1_024];
        let meta = test_meta(body.len());

        let temp_path = write_temp_body(tmp.path(), &body).await;
        let guard = cache.begin_fill(&key).await.unwrap();
        cache.commit_fill(guard, temp_path, meta).await.unwrap();

        let entry = cache.lookup(&key).await.unwrap().expect("should hit");
        let read_body = tokio::fs::read(&entry.body_path).await.unwrap();
        assert_eq!(read_body.len(), 1_024 * 1_024);
        assert_eq!(read_body, body);
    }

    #[tokio::test]
    async fn test_new_loads_existing_stats() {
        let tmp = tempfile::TempDir::new().unwrap();

        // First instance: fill some data
        {
            let cache = DiskCache::new(tmp.path().to_path_buf(), 1_000_000, test_policy())
                .await
                .unwrap();
            let key = test_key();
            let body = b"existing data".to_vec();
            let meta = test_meta(body.len());
            let temp_path = write_temp_body(tmp.path(), &body).await;
            let guard = cache.begin_fill(&key).await.unwrap();
            cache.commit_fill(guard, temp_path, meta).await.unwrap();
        }

        // Second instance: should load stats from disk
        let cache = DiskCache::new(tmp.path().to_path_buf(), 1_000_000, test_policy())
            .await
            .unwrap();
        let s = cache.stats().await;
        assert_eq!(s.entry_count, 1);
        assert!(s.total_bytes > 0);
    }

    #[tokio::test]
    async fn test_update_metadata_if_unchanged_updates_total_bytes() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache = DiskCache::new(tmp.path().to_path_buf(), 1_000_000, test_policy())
            .await
            .unwrap();

        let key = test_key();
        let body = b"existing data".to_vec();
        let meta = test_meta(body.len());
        let temp_path = write_temp_body(tmp.path(), &body).await;
        let guard = cache.begin_fill(&key).await.unwrap();
        cache.commit_fill(guard, temp_path, meta).await.unwrap();

        let (_, meta_path) = cache.paths_for_key(&key);
        let before_size = tokio::fs::metadata(&meta_path).await.unwrap().len();
        let before_stats = cache.stats().await;

        let entry_meta = cache.lookup(&key).await.unwrap().unwrap().meta;
        let mut updated_meta = (*entry_meta).clone();
        updated_meta.extra_headers.insert(
            "x-amz-checksum-sha256".to_string(),
            "a-very-long-checksum-value-to-grow-the-metadata-file".to_string(),
        );
        let expected_fill_id = updated_meta.fill_id;

        assert!(
            cache
                .update_metadata_if_unchanged(&key, expected_fill_id, updated_meta)
                .await
                .unwrap()
        );

        let after_size = tokio::fs::metadata(&meta_path).await.unwrap().len();
        let after_stats = cache.stats().await;
        assert_eq!(
            after_stats.total_bytes,
            before_stats.total_bytes + after_size - before_size
        );
    }

    #[tokio::test]
    async fn test_update_metadata_if_unchanged_preserves_newer_refresh_fields() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache = DiskCache::new(tmp.path().to_path_buf(), 1_000_000, test_policy())
            .await
            .unwrap();

        let key = test_key();
        let body = b"existing data".to_vec();
        let meta = test_meta(body.len());
        let temp_path = write_temp_body(tmp.path(), &body).await;
        let guard = cache.begin_fill(&key).await.unwrap();
        cache.commit_fill(guard, temp_path, meta).await.unwrap();

        let (_, meta_path) = cache.paths_for_key(&key);
        let mut current_meta: CacheMeta =
            serde_json::from_slice(&tokio::fs::read(&meta_path).await.unwrap()).unwrap();
        current_meta.checksum_mode_checked = true;
        current_meta.head_metadata_checked = true;
        current_meta.head_checksum_checked = true;
        current_meta.extra_headers.insert(
            "x-amz-checksum-sha256".to_string(),
            "current-sum".to_string(),
        );
        current_meta.head_extra_headers.insert(
            "x-amz-archive-status".to_string(),
            "ARCHIVE_ACCESS".to_string(),
        );
        current_meta
            .head_checksum_headers
            .insert("x-amz-checksum-sha256".to_string(), "head-sum".to_string());
        current_meta.metadata_version = 1;
        tokio::fs::write(&meta_path, serde_json::to_vec(&current_meta).unwrap())
            .await
            .unwrap();

        let mut stale_incoming = test_meta(body.len());
        stale_incoming.cache_written_at = current_meta.cache_written_at;
        stale_incoming.fill_id = current_meta.fill_id;
        stale_incoming
            .metadata
            .insert("fresh".to_string(), "meta".to_string());
        stale_incoming.head_metadata_checked = true;

        assert!(
            !cache
                .update_metadata_if_unchanged(&key, current_meta.fill_id, stale_incoming,)
                .await
                .unwrap()
        );

        let updated: CacheMeta =
            serde_json::from_slice(&tokio::fs::read(&meta_path).await.unwrap()).unwrap();
        assert!(updated.checksum_mode_checked);
        assert!(updated.head_metadata_checked);
        assert!(updated.head_checksum_checked);
        assert_eq!(
            updated.extra_headers.get("x-amz-checksum-sha256").unwrap(),
            "current-sum"
        );
        assert_eq!(
            updated
                .head_extra_headers
                .get("x-amz-archive-status")
                .unwrap(),
            "ARCHIVE_ACCESS"
        );
        assert_eq!(
            updated
                .head_checksum_headers
                .get("x-amz-checksum-sha256")
                .unwrap(),
            "head-sum"
        );
        assert!(!updated.metadata.contains_key("fresh"));
        assert_eq!(updated.metadata_version, 1);
    }

    #[tokio::test]
    async fn test_lookup_access_time_update_preserves_refreshed_metadata() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache = DiskCache::new(tmp.path().to_path_buf(), 1_000_000, test_policy())
            .await
            .unwrap();

        let key = test_key();
        let body = b"existing data".to_vec();
        let mut meta = test_meta(body.len());
        meta.last_accessed_at = chrono::Utc::now() - chrono::Duration::hours(2);
        let temp_path = write_temp_body(tmp.path(), &body).await;
        let guard = cache.begin_fill(&key).await.unwrap();
        cache.commit_fill(guard, temp_path, meta).await.unwrap();

        let looked_up = cache.lookup(&key).await.unwrap().unwrap();
        assert!(looked_up.meta.last_accessed_at < chrono::Utc::now() - chrono::Duration::hours(1));

        let (_, meta_path) = cache.paths_for_key(&key);
        let tmp_dir = cache.cache_dir.join("tmp");
        let hash = key.hash_hex().to_string();
        let expected_fill_id = looked_up.meta.fill_id;
        let meta_lock = cache.meta_lock_for(&key);
        let meta_guard = meta_lock.lock().await;
        let update = tokio::spawn(DiskCache::rewrite_last_accessed(
            Arc::clone(cache.stats_ref()),
            Arc::clone(&meta_lock),
            meta_path.clone(),
            tmp_dir,
            hash,
            expected_fill_id,
            chrono::Utc::now(),
        ));

        let mut current_meta: CacheMeta =
            serde_json::from_slice(&tokio::fs::read(&meta_path).await.unwrap()).unwrap();
        current_meta.checksum_mode_checked = true;
        current_meta.head_metadata_checked = true;
        current_meta
            .extra_headers
            .insert("x-amz-checksum-sha256".to_string(), "preserved".to_string());
        current_meta.head_extra_headers.insert(
            "x-amz-archive-status".to_string(),
            "ARCHIVE_ACCESS".to_string(),
        );
        tokio::fs::write(&meta_path, serde_json::to_vec(&current_meta).unwrap())
            .await
            .unwrap();

        drop(meta_guard);
        update.await.unwrap();

        let refreshed: CacheMeta =
            serde_json::from_slice(&tokio::fs::read(&meta_path).await.unwrap()).unwrap();
        assert!(refreshed.last_accessed_at > looked_up.meta.last_accessed_at);
        assert!(refreshed.checksum_mode_checked);
        assert!(refreshed.head_metadata_checked);
        assert_eq!(
            refreshed
                .extra_headers
                .get("x-amz-checksum-sha256")
                .unwrap(),
            "preserved"
        );
        assert_eq!(
            refreshed
                .head_extra_headers
                .get("x-amz-archive-status")
                .unwrap(),
            "ARCHIVE_ACCESS"
        );
    }

    #[tokio::test]
    async fn test_rewrite_last_accessed_updates_total_bytes() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache = DiskCache::new(tmp.path().to_path_buf(), 1_000_000, test_policy())
            .await
            .unwrap();

        let key = test_key();
        let body = b"existing data".to_vec();
        let mut meta = test_meta(body.len());
        meta.last_accessed_at = chrono::DateTime::parse_from_rfc3339("2024-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let temp_path = write_temp_body(tmp.path(), &body).await;
        let guard = cache.begin_fill(&key).await.unwrap();
        cache.commit_fill(guard, temp_path, meta).await.unwrap();

        let (_, meta_path) = cache.paths_for_key(&key);
        let before_size = tokio::fs::metadata(&meta_path).await.unwrap().len();
        let before_stats = cache.stats().await;
        let current_meta: CacheMeta =
            serde_json::from_slice(&tokio::fs::read(&meta_path).await.unwrap()).unwrap();
        let meta_lock = cache.meta_lock_for(&key);

        DiskCache::rewrite_last_accessed(
            Arc::clone(cache.stats_ref()),
            meta_lock,
            meta_path.clone(),
            cache.cache_dir.join("tmp"),
            key.hash_hex().to_string(),
            current_meta.fill_id,
            chrono::DateTime::parse_from_rfc3339("2024-01-01T00:00:00.123456789Z")
                .unwrap()
                .with_timezone(&Utc),
        )
        .await;

        let after_size = tokio::fs::metadata(&meta_path).await.unwrap().len();
        let after_stats = cache.stats().await;
        let expected_total_bytes = match after_size.cmp(&before_size) {
            std::cmp::Ordering::Greater => before_stats.total_bytes + (after_size - before_size),
            std::cmp::Ordering::Less => before_stats
                .total_bytes
                .saturating_sub(before_size - after_size),
            std::cmp::Ordering::Equal => before_stats.total_bytes,
        };
        assert_eq!(after_stats.total_bytes, expected_total_bytes);
    }

    /// Verify that DiskCache::new reloads the persisted next fill_id and keeps
    /// allocating strictly newer generations across restarts.
    #[tokio::test]
    async fn test_fill_id_survives_restart() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache_dir = tmp.path().to_path_buf();
        let key = test_key();
        let cache1 = DiskCache::new(cache_dir.clone(), 1_000_000, test_policy())
            .await
            .unwrap();
        let body = b"restart data".to_vec();
        let meta = test_meta(body.len());
        let temp_path = write_temp_body(tmp.path(), &body).await;
        let guard = cache1.begin_fill(&key).await.unwrap();
        cache1.commit_fill(guard, temp_path, meta).await.unwrap();
        let old_fill_id = cache1.lookup(&key).await.unwrap().unwrap().meta.fill_id;
        assert_eq!(
            read_fill_id_counter(tmp.path()).await,
            old_fill_id.as_u64() + 1
        );
        drop(cache1);

        let cache2 = DiskCache::new(cache_dir.clone(), 1_000_000, test_policy())
            .await
            .unwrap();
        let body2 = b"new restart data".to_vec();
        let meta2 = test_meta(body2.len());
        let temp_path2 = write_temp_body(tmp.path(), &body2).await;
        let guard2 = cache2.begin_fill(&key).await.unwrap();
        cache2.commit_fill(guard2, temp_path2, meta2).await.unwrap();
        let new_fill_id = cache2.lookup(&key).await.unwrap().unwrap().meta.fill_id;

        assert!(
            new_fill_id > old_fill_id,
            "fill_id did not survive restart: old={old_fill_id}, new={new_fill_id}"
        );
        assert_eq!(
            read_fill_id_counter(tmp.path()).await,
            new_fill_id.as_u64() + 1
        );

        assert!(!cache2.purge_if_unchanged(&key, old_fill_id).await.unwrap());
    }

    #[tokio::test]
    async fn test_fill_id_missing_counter_on_non_empty_cache_falls_back_to_scan() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache_dir = tmp.path().to_path_buf();
        let key = test_key();

        let cache1 = DiskCache::new(cache_dir.clone(), 1_000_000, test_policy())
            .await
            .unwrap();
        let body = b"scan fallback old".to_vec();
        let meta = test_meta(body.len());
        let temp_path = write_temp_body(tmp.path(), &body).await;
        let guard = cache1.begin_fill(&key).await.unwrap();
        cache1.commit_fill(guard, temp_path, meta).await.unwrap();
        let old_fill_id = cache1.lookup(&key).await.unwrap().unwrap().meta.fill_id;

        tokio::fs::remove_file(DiskCache::fill_id_counter_path_for(tmp.path()))
            .await
            .unwrap();
        drop(cache1);

        let cache2 = DiskCache::new(cache_dir, 1_000_000, test_policy())
            .await
            .unwrap();
        let body2 = b"scan fallback new".to_vec();
        let meta2 = test_meta(body2.len());
        let temp_path2 = write_temp_body(tmp.path(), &body2).await;
        let guard2 = cache2.begin_fill(&key).await.unwrap();
        cache2.commit_fill(guard2, temp_path2, meta2).await.unwrap();

        let new_fill_id = cache2.lookup(&key).await.unwrap().unwrap().meta.fill_id;
        assert!(new_fill_id > old_fill_id);
        assert_eq!(
            read_fill_id_counter(tmp.path()).await,
            new_fill_id.as_u64() + 1
        );
    }

    #[tokio::test]
    async fn test_fill_id_corrupt_counter_is_startup_error() {
        let tmp = tempfile::TempDir::new().unwrap();
        write_fill_id_counter(tmp.path(), "not-a-u64").await;

        let err = DiskCache::new(tmp.path().to_path_buf(), 1_000_000, test_policy())
            .await
            .err()
            .unwrap();
        assert!(err.to_string().contains("parse fill_id counter"));
    }

    #[tokio::test]
    async fn test_fill_id_counter_wins_over_lower_scan_result() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache_dir = tmp.path().to_path_buf();
        let key = test_key();
        let cache1 = DiskCache::new(cache_dir.clone(), 1_000_000, test_policy())
            .await
            .unwrap();
        let (body_path, meta_path) = cache1.paths_for_key(&key);
        if let Some(parent) = body_path.parent() {
            tokio::fs::create_dir_all(parent).await.unwrap();
        }

        let legacy_body = b"legacy data".to_vec();
        let mut legacy_meta = test_meta(legacy_body.len());
        legacy_meta.fill_id = FillId::from(7);
        tokio::fs::write(&body_path, &legacy_body).await.unwrap();
        tokio::fs::write(&meta_path, serde_json::to_vec(&legacy_meta).unwrap())
            .await
            .unwrap();
        write_fill_id_counter(tmp.path(), "100").await;
        drop(cache1);

        let cache2 = DiskCache::new(cache_dir, 1_000_000, test_policy())
            .await
            .unwrap();
        let new_body = b"new data".to_vec();
        let new_meta = test_meta(new_body.len());
        let temp_path = write_temp_body(tmp.path(), &new_body).await;
        let guard = cache2.begin_fill(&key).await.unwrap();
        cache2
            .commit_fill(guard, temp_path, new_meta)
            .await
            .unwrap();

        let fill_id = cache2.lookup(&key).await.unwrap().unwrap().meta.fill_id;
        assert_eq!(fill_id, FillId::from(100));
        assert_eq!(read_fill_id_counter(tmp.path()).await, 101);
    }

    #[tokio::test]
    async fn test_fill_id_incomplete_scan_without_counter_is_startup_error() {
        let tmp = tempfile::TempDir::new().unwrap();
        let scan = StartupScanResult {
            stats: CacheStats::default(),
            max_fill_id: FillId::ZERO,
            saw_cache_files: false,
            fill_id_incomplete: true,
            hash_dirs: 0,
            layout_incomplete: false,
            unreclaimed_bytes: 0,
            orphan_body_size_unknown_count: 0,
        };

        let err = DiskCache::load_next_fill_id(tmp.path(), &scan)
            .await
            .err()
            .unwrap();
        assert!(err.to_string().contains("startup scan was incomplete"));
    }

    #[tokio::test]
    async fn test_scan_existing_stats_counts_metadata_only_leftovers() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache_dir = tmp.path().to_path_buf();
        let key = test_key();
        let hash = key.hash_hex();
        let dir = cache_dir.join("objects").join(&hash[..2]).join(&hash[2..4]);
        tokio::fs::create_dir_all(&dir).await.unwrap();

        let mut meta = test_meta(123);
        meta.fill_id = FillId::from(41);
        let meta_bytes = serde_json::to_vec(&meta).unwrap();
        let meta_path = dir.join(format!("{hash}.meta.json"));
        tokio::fs::write(&meta_path, &meta_bytes).await.unwrap();

        let scan = DiskCache::scan_existing_stats(&cache_dir).await.unwrap();
        assert_eq!(
            scan.stats.total_bytes.load(Ordering::Relaxed),
            meta_bytes.len() as u64
        );
        assert_eq!(scan.stats.entry_count.load(Ordering::Relaxed), 0);
        assert_eq!(scan.max_fill_id, FillId::from(41));
        assert!(scan.saw_cache_files);

        let next_fill_id = DiskCache::load_next_fill_id(&cache_dir, &scan)
            .await
            .unwrap();
        assert_eq!(next_fill_id, 42);
    }

    #[tokio::test]
    async fn test_purge_if_unchanged_removes_entry_and_updates_stats() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache = DiskCache::new(tmp.path().to_path_buf(), 1_000_000, test_policy())
            .await
            .unwrap();

        let key = test_key();
        let body = b"existing data".to_vec();
        let meta = test_meta(body.len());
        let temp_path = write_temp_body(tmp.path(), &body).await;
        let guard = cache.begin_fill(&key).await.unwrap();
        cache.commit_fill(guard, temp_path, meta).await.unwrap();

        let entry = cache.lookup(&key).await.unwrap().unwrap();
        let expected_fill_id = entry.meta.fill_id;

        assert!(
            cache
                .purge_if_unchanged(&key, expected_fill_id)
                .await
                .unwrap()
        );
        assert!(cache.lookup(&key).await.unwrap().is_none());

        let s = cache.stats().await;
        assert_eq!(s.entry_count, 0);
        assert_eq!(s.total_bytes, 0);
    }

    #[tokio::test]
    async fn test_purge_if_unchanged_mismatch_does_not_reject_active_fill() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache = DiskCache::new(tmp.path().to_path_buf(), 1_000_000, test_policy())
            .await
            .unwrap();

        let key = test_key();
        let original_body = b"old data".to_vec();
        let original_meta = test_meta(original_body.len());
        let original_temp_path = write_temp_body(tmp.path(), &original_body).await;
        let original_guard = cache.begin_fill(&key).await.unwrap();
        cache
            .commit_fill(original_guard, original_temp_path, original_meta)
            .await
            .unwrap();

        let fill_guard = cache.begin_fill(&key).await.unwrap();
        let new_body = b"new data".to_vec();
        let new_temp_path = write_temp_body(tmp.path(), &new_body).await;
        let new_meta = test_meta(new_body.len());

        let wrong_fill_id = FillId::from(u64::MAX);
        assert!(!cache.purge_if_unchanged(&key, wrong_fill_id).await.unwrap());

        cache
            .commit_fill(fill_guard, new_temp_path, new_meta)
            .await
            .unwrap();

        let entry = cache.lookup(&key).await.unwrap().unwrap();
        let body = tokio::fs::read(&entry.body_path).await.unwrap();
        assert_eq!(body, new_body);
    }

    #[tokio::test]
    async fn test_purge_if_unchanged_metadata_miss_cleans_up_orphan_body_and_poison() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache = DiskCache::new(tmp.path().to_path_buf(), 1_000_000, test_policy())
            .await
            .unwrap();

        let key = test_key();
        let body = b"orphan data".to_vec();
        let meta = test_meta(body.len());
        let temp_path = write_temp_body(tmp.path(), &body).await;
        let guard = cache.begin_fill(&key).await.unwrap();
        cache.commit_fill(guard, temp_path, meta).await.unwrap();

        let entry = cache.lookup(&key).await.unwrap().unwrap();
        let expected_fill_id = entry.meta.fill_id;
        cache.poison(&key).await.unwrap();
        let total_bytes_before = cache.stats().await.total_bytes;

        let (body_path, meta_path) = cache.paths_for_key(&key);
        let poison_path = cache.poison_path_for_key(&key);
        assert!(tokio::fs::try_exists(&body_path).await.unwrap());
        assert!(tokio::fs::try_exists(&poison_path).await.unwrap());

        tokio::fs::remove_file(&meta_path).await.unwrap();

        assert!(
            !cache
                .purge_if_unchanged(&key, expected_fill_id)
                .await
                .unwrap()
        );
        assert!(!tokio::fs::try_exists(&body_path).await.unwrap());
        assert!(!tokio::fs::try_exists(&poison_path).await.unwrap());
        assert!(!cache.is_poisoned_in_memory(&key));

        let s = cache.stats().await;
        assert_eq!(s.entry_count, 0);
        assert_eq!(
            s.total_bytes,
            total_bytes_before.saturating_sub(body.len() as u64)
        );
    }

    #[tokio::test]
    async fn test_poison_if_unchanged_rejects_older_active_fill() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache = DiskCache::new(tmp.path().to_path_buf(), 1_000_000, test_policy())
            .await
            .unwrap();

        let key = test_key();
        let existing_body = b"existing data".to_vec();
        let existing_meta = test_meta(existing_body.len());
        let existing_temp_path = write_temp_body(tmp.path(), &existing_body).await;
        let existing_guard = cache.begin_fill(&key).await.unwrap();
        cache
            .commit_fill(existing_guard, existing_temp_path, existing_meta)
            .await
            .unwrap();
        let expected_fill_id = cache.lookup(&key).await.unwrap().unwrap().meta.fill_id;

        let stale_guard = cache.begin_fill(&key).await.unwrap();

        assert!(
            cache
                .poison_if_unchanged(&key, expected_fill_id)
                .await
                .unwrap()
        );
        let poison_path = cache.poison_path_for_key(&key);
        assert!(tokio::fs::try_exists(&poison_path).await.unwrap());

        let replacement_body = b"replacement data".to_vec();
        let replacement_meta = test_meta(replacement_body.len());
        let replacement_temp_path = write_temp_body(tmp.path(), &replacement_body).await;
        cache
            .commit_fill(stale_guard, replacement_temp_path, replacement_meta)
            .await
            .unwrap();

        let (body_path, _) = cache.paths_for_key(&key);
        let cached_body = tokio::fs::read(&body_path).await.unwrap();
        assert_eq!(cached_body, existing_body);
        assert!(tokio::fs::try_exists(&poison_path).await.unwrap());
        assert!(cache.lookup(&key).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn test_lookup_updates_last_accessed_at_when_stale() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache = DiskCache::new(tmp.path().to_path_buf(), 1_000_000, test_policy())
            .await
            .unwrap();

        let key = test_key();
        let body = b"console.log('hello');".to_vec();
        let mut meta = test_meta(body.len());
        // Set last_accessed_at to 2 hours ago to trigger the update
        meta.last_accessed_at = Utc::now() - chrono::Duration::hours(2);

        let temp_path = write_temp_body(tmp.path(), &body).await;
        let guard = cache.begin_fill(&key).await.unwrap();
        cache.commit_fill(guard, temp_path, meta).await.unwrap();

        // Lookup should trigger access time update
        let entry = cache.lookup(&key).await.unwrap().expect("should hit");
        assert!(entry.meta.last_accessed_at < Utc::now() - chrono::Duration::minutes(90));

        // Wait for the background task to complete
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // Re-read metadata from disk to verify it was updated
        let (_, meta_path) = cache.paths_for_key(&key);
        let meta_bytes = tokio::fs::read(&meta_path).await.unwrap();
        let updated_meta: CacheMeta = serde_json::from_slice(&meta_bytes).unwrap();
        // The updated last_accessed_at should be recent (within last few seconds)
        let age = Utc::now().signed_duration_since(updated_meta.last_accessed_at);
        assert!(
            age < chrono::Duration::seconds(5),
            "last_accessed_at should have been updated to now, age: {:?}",
            age
        );
    }

    #[tokio::test]
    async fn test_poison_blocks_lookup() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache = DiskCache::new(tmp.path().to_path_buf(), 1_000_000, test_policy())
            .await
            .unwrap();

        let key = test_key();
        let body = b"cached data".to_vec();
        let meta = test_meta(body.len());

        // Fill the cache entry
        let temp_path = write_temp_body(tmp.path(), &body).await;
        let guard = cache.begin_fill(&key).await.unwrap();
        cache.commit_fill(guard, temp_path, meta).await.unwrap();

        // Verify lookup returns Some before poisoning
        assert!(cache.lookup(&key).await.unwrap().is_some());

        // Poison the key
        cache.poison(&key).await.unwrap();

        // Lookup should now return None (cache miss)
        assert!(cache.lookup(&key).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn test_poison_marker_write_failure_still_blocks_lookup() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache = DiskCache::new(tmp.path().to_path_buf(), 1_000_000, test_policy())
            .await
            .unwrap();

        let key = test_key();
        let body = b"cached data".to_vec();
        let meta = test_meta(body.len());
        let temp_path = write_temp_body(tmp.path(), &body).await;
        let guard = cache.begin_fill(&key).await.unwrap();
        cache.commit_fill(guard, temp_path, meta).await.unwrap();

        let (body_path, meta_path) = cache.paths_for_key(&key);
        cache.arm_poison_marker_write_fail_for_test();

        let err = cache.poison(&key).await.unwrap_err();
        assert!(err.to_string().contains("write poison marker"));
        assert!(tokio::fs::try_exists(&body_path).await.unwrap());
        assert!(tokio::fs::try_exists(&meta_path).await.unwrap());
        assert!(
            !tokio::fs::try_exists(&cache.poison_path_for_key(&key))
                .await
                .unwrap()
        );
        assert!(cache.lookup(&key).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn test_poison_cleared_on_successful_purge() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache = DiskCache::new(tmp.path().to_path_buf(), 1_000_000, test_policy())
            .await
            .unwrap();

        let key = test_key();
        let body = b"cached data".to_vec();
        let meta = test_meta(body.len());

        // Fill → poison → purge
        let temp_path = write_temp_body(tmp.path(), &body).await;
        let guard = cache.begin_fill(&key).await.unwrap();
        cache.commit_fill(guard, temp_path, meta).await.unwrap();
        cache.poison(&key).await.unwrap();
        cache.purge(&key).await.unwrap();

        // Refill with new data
        let new_body = b"fresh data".to_vec();
        let new_meta = test_meta(new_body.len());
        let temp_path = write_temp_body(tmp.path(), &new_body).await;
        let guard = cache.begin_fill(&key).await.unwrap();
        cache.commit_fill(guard, temp_path, new_meta).await.unwrap();

        // Lookup should return the new entry (poison was cleared by purge)
        let entry = cache
            .lookup(&key)
            .await
            .unwrap()
            .expect("should hit after purge cleared poison");
        let read_body = tokio::fs::read(&entry.body_path).await.unwrap();
        assert_eq!(read_body, b"fresh data");
    }

    #[tokio::test]
    async fn test_poison_cleared_on_new_fill() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache = DiskCache::new(tmp.path().to_path_buf(), 1_000_000, test_policy())
            .await
            .unwrap();

        let key = test_key();
        let body = b"old data".to_vec();
        let meta = test_meta(body.len());

        // Fill → poison
        let temp_path = write_temp_body(tmp.path(), &body).await;
        let guard = cache.begin_fill(&key).await.unwrap();
        cache.commit_fill(guard, temp_path, meta).await.unwrap();
        cache.poison(&key).await.unwrap();

        // Verify poisoned
        assert!(cache.lookup(&key).await.unwrap().is_none());

        // begin_fill + commit_fill with new data should clear the poison marker
        let new_body = b"new data after poison".to_vec();
        let new_meta = test_meta(new_body.len());
        let temp_path = write_temp_body(tmp.path(), &new_body).await;
        let guard = cache.begin_fill(&key).await.unwrap();
        cache.commit_fill(guard, temp_path, new_meta).await.unwrap();

        // Lookup should return the new entry
        let entry = cache
            .lookup(&key)
            .await
            .unwrap()
            .expect("should hit after fill cleared poison");
        let read_body = tokio::fs::read(&entry.body_path).await.unwrap();
        assert_eq!(read_body, b"new data after poison");
    }

    #[tokio::test]
    async fn test_lookup_without_poison_marker_works() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache = DiskCache::new(tmp.path().to_path_buf(), 1_000_000, test_policy())
            .await
            .unwrap();

        let key = test_key();
        let body = b"normal data".to_vec();
        let meta = test_meta(body.len());

        // Fill without any poisoning
        let temp_path = write_temp_body(tmp.path(), &body).await;
        let guard = cache.begin_fill(&key).await.unwrap();
        cache.commit_fill(guard, temp_path, meta).await.unwrap();

        // Lookup should return Some (no poison marker)
        let entry = cache
            .lookup(&key)
            .await
            .unwrap()
            .expect("should hit with no poison marker");
        let read_body = tokio::fs::read(&entry.body_path).await.unwrap();
        assert_eq!(read_body, b"normal data");
    }

    #[tokio::test]
    async fn test_commit_fill_rejected_after_purge() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache = DiskCache::new(tmp.path().to_path_buf(), 1_000_000, test_policy())
            .await
            .unwrap();

        let key = test_key();
        let body = b"stale content".to_vec();
        let meta = test_meta(body.len());

        let temp_path = write_temp_body(tmp.path(), &body).await;

        // 1. Begin fill — captures generation BEFORE download starts
        let guard = cache.begin_fill(&key).await.unwrap();
        assert_eq!(guard.generation, 0);

        // 2. Simulate concurrent purge (PUT/DELETE on the same key)
        let _ = cache.purge(&key).await;

        // 3. Commit fill — should detect generation mismatch and reject
        cache
            .commit_fill(guard, temp_path.clone(), meta)
            .await
            .unwrap();

        // The entry should NOT be in the cache
        let entry = cache.lookup(&key).await.unwrap();
        assert!(
            entry.is_none(),
            "stale fill should have been rejected after purge"
        );
    }

    #[tokio::test]
    async fn test_commit_fill_waits_for_meta_lock_before_publishing() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache = DiskCache::new(tmp.path().to_path_buf(), 1_000_000, test_policy())
            .await
            .unwrap();

        let key = test_key();
        let old_body = b"old body".to_vec();
        let mut old_meta = test_meta(old_body.len());
        old_meta.etag = Some("\"old-etag\"".into());

        let old_temp = write_temp_body(tmp.path(), &old_body).await;
        let old_guard = cache.begin_fill(&key).await.unwrap();
        cache
            .commit_fill(old_guard, old_temp, old_meta)
            .await
            .unwrap();

        let new_body = b"new body".to_vec();
        let mut new_meta = test_meta(new_body.len());
        new_meta.etag = Some("\"new-etag\"".into());
        let new_temp = write_temp_body(tmp.path(), &new_body).await;
        let new_guard = cache.begin_fill(&key).await.unwrap();

        let (final_body, final_meta) = cache.paths_for_key(&key);
        let meta_lock = cache.meta_lock_for(&key);
        let meta_guard = meta_lock.lock().await;

        let commit = cache.commit_fill(new_guard, new_temp, new_meta);
        tokio::pin!(commit);

        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), &mut commit)
                .await
                .is_err()
        );

        let body_during_block = tokio::fs::read(&final_body).await.unwrap();
        assert_eq!(body_during_block, old_body);
        let meta_during_block: CacheMeta =
            serde_json::from_slice(&tokio::fs::read(&final_meta).await.unwrap()).unwrap();
        assert_eq!(meta_during_block.etag.as_deref(), Some("\"old-etag\""));

        drop(meta_guard);

        commit.await.unwrap();

        let body_after_publish = tokio::fs::read(&final_body).await.unwrap();
        assert_eq!(body_after_publish, new_body);
        let meta_after_publish: CacheMeta =
            serde_json::from_slice(&tokio::fs::read(&final_meta).await.unwrap()).unwrap();
        assert_eq!(meta_after_publish.etag.as_deref(), Some("\"new-etag\""));
    }

    #[tokio::test]
    async fn test_lookup_pins_body_snapshot_across_fill_replacement() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache = DiskCache::new(tmp.path().to_path_buf(), 1_000_000, test_policy())
            .await
            .unwrap();

        let key = test_key();
        let old_body = b"old body".to_vec();
        let mut old_meta = test_meta(old_body.len());
        old_meta.etag = Some("\"old-etag\"".into());
        let old_temp = write_temp_body(tmp.path(), &old_body).await;
        let old_guard = cache.begin_fill(&key).await.unwrap();
        cache
            .commit_fill(old_guard, old_temp, old_meta)
            .await
            .unwrap();

        let looked_up = cache.lookup(&key).await.unwrap().unwrap();
        assert_eq!(looked_up.meta.etag.as_deref(), Some("\"old-etag\""));

        let new_body = b"new body".to_vec();
        let mut new_meta = test_meta(new_body.len());
        new_meta.etag = Some("\"new-etag\"".into());
        let new_temp = write_temp_body(tmp.path(), &new_body).await;
        let new_guard = cache.begin_fill(&key).await.unwrap();
        cache
            .commit_fill(new_guard, new_temp, new_meta)
            .await
            .unwrap();

        let mut pinned_file = looked_up.body_file.unwrap();
        let mut pinned_bytes = Vec::new();
        pinned_file.read_to_end(&mut pinned_bytes).await.unwrap();
        assert_eq!(pinned_bytes, old_body);

        let latest = cache.lookup(&key).await.unwrap().unwrap();
        let latest_body = tokio::fs::read(&latest.body_path).await.unwrap();
        assert_eq!(latest_body, new_body);
        assert_eq!(latest.meta.etag.as_deref(), Some("\"new-etag\""));
    }

    /// The startup scan path is fatal-on-Err (`DiskCache::new` propagates any
    /// error out and aborts the process), so a non-UTF-8 filename inside a
    /// hash shard must not cause it to bail. The eviction path's stricter
    /// abort semantics belong to that loop, which can retry. This test pins
    /// the "warn-and-continue" contract so future refactors don't accidentally
    /// mirror the eviction abort here.
    ///
    /// Linux-only for the same reason as the eviction sibling: APFS/HFS+
    /// reject non-UTF-8 filenames at the filesystem layer.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_startup_scan_does_not_abort_on_non_utf8_filename() {
        use std::os::unix::ffi::OsStringExt;

        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path().join("objects").join("aa").join("bb");
        tokio::fs::create_dir_all(&dir).await.unwrap();

        let bad_name = std::ffi::OsString::from_vec(vec![0xff, 0xfe, 0xfd]);
        let bad_path = dir.join(&bad_name);
        std::fs::write(&bad_path, b"junk").unwrap();

        let stats = DiskCache::scan_hash_dir(dir.clone())
            .await
            .expect("startup scan must not abort on a non-UTF-8 filename");

        assert_eq!(
            stats.entry_count, 0,
            "non-UTF-8 junk file must not be counted as a cache entry"
        );
        assert_eq!(
            stats.total_bytes, 0,
            "non-UTF-8 junk file bytes must not be added to startup totals"
        );
        assert!(
            !stats.fill_id_incomplete,
            "non-UTF-8 junk does not invalidate the fill_id scan"
        );
        assert!(
            bad_path.exists(),
            "startup scan must not delete or quarantine the offending file"
        );
        // Pin the observability contract: the fix is warn-and-continue, not
        // silent-skip. A future revert to `None => continue` would still pass
        // the assertions above, so verify the warn message and structured
        // path field both made it into the captured logs.
        assert!(
            logs_contain("non-UTF-8 filename in cache shard during startup scan, skipping"),
            "expected warn message text in captured logs"
        );
        assert!(
            logs_contain(&bad_path.display().to_string()),
            "expected offending path to be carried in the warn event"
        );
    }

    /// RAII guard that captures a path's permissions on construction and
    /// restores them on drop. Defined locally because the eviction module's
    /// equivalent is private to that module's test scope.
    #[cfg(unix)]
    struct ChmodOnDrop {
        path: std::path::PathBuf,
        original: std::fs::Permissions,
    }

    #[cfg(unix)]
    impl ChmodOnDrop {
        fn new(path: &std::path::Path) -> Self {
            let original = std::fs::metadata(path).unwrap().permissions();
            Self {
                path: path.to_path_buf(),
                original,
            }
        }
    }

    #[cfg(unix)]
    impl Drop for ChmodOnDrop {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.path, self.original.clone());
        }
    }

    /// Common-case coverage: when the post-remove stat succeeds, that
    /// measurement wins regardless of any caller-supplied `pre_size`.
    #[tokio::test]
    async fn test_measure_unreclaimed_uses_post_stat_when_available() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("orphan.body");
        tokio::fs::write(&path, vec![0u8; 1500]).await.unwrap();

        let remove_err =
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, "synthetic test error");
        let counted = measure_unreclaimed_orphan_bytes(&path, Some(99_999), &remove_err)
            .await
            .expect("post-stat success should yield Ok");
        assert_eq!(
            counted, 1500,
            "post-stat measurement should win over pre_size when it succeeds"
        );
    }

    /// Common-case coverage: when the post-remove stat returns NotFound (the
    /// file vanished between remove and stat), count zero — the bytes are
    /// genuinely off disk regardless of `pre_size`.
    #[tokio::test]
    async fn test_measure_unreclaimed_returns_zero_on_post_stat_not_found() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("never-existed");

        let remove_err =
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, "synthetic test error");
        let counted = measure_unreclaimed_orphan_bytes(&path, Some(99_999), &remove_err)
            .await
            .expect("post-stat NotFound should yield Ok(0)");
        assert_eq!(
            counted, 0,
            "post-stat NotFound means the bytes are genuinely gone"
        );
    }

    /// Locks in the regression behind PR #30: when both `remove_file` AND
    /// the follow-up `metadata` fail with non-NotFound errors (here forced
    /// via parent dir mode 0o000: no read, no exec, no write — path
    /// traversal fails) and a `pre_size` baseline IS available,
    /// `measure_unreclaimed_orphan_bytes` must fall back to `pre_size`
    /// rather than silently returning 0.
    ///
    /// Under the old `metadata(&file_path).await.map(|m| m.len()).unwrap_or(0)`
    /// shape the call would have produced 0 for the still-on-disk orphan,
    /// causing the startup scan's `total_bytes` to be under-reported until a
    /// later eviction pass re-stat'd successfully.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_measure_unreclaimed_falls_back_to_pre_size_when_stat_fails() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path().join("locked");
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let path = dir.join("orphan.body");
        tokio::fs::write(&path, vec![0u8; 1500]).await.unwrap();

        // Block traversal so the post-remove stat fails with EACCES.
        let _restore = ChmodOnDrop::new(&dir);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).unwrap();

        let remove_err =
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, "synthetic test error");
        // Pre-stat baseline captured before chmod made traversal impossible.
        let counted = measure_unreclaimed_orphan_bytes(&path, Some(1500), &remove_err)
            .await
            .expect("Some(pre_size) must yield Ok fallback when stat fails");

        assert_eq!(
            counted, 1500,
            "stat failure must fall back to pre_size, not silently zero"
        );
    }

    /// Locks in the residual silent-zero hole that PR #30's helper still
    /// had: when `pre_size` is `None` (pre-stat also failed) AND post-stat
    /// fails with non-NotFound, the helper must return `Err(stat_err)` so
    /// the caller can record an unknown-size orphan and bump the
    /// observability counter — NOT `Ok(0)`, which would silently undercount
    /// disk usage.
    ///
    /// Forced via parent dir mode 0o000 (no read/exec/write — path
    /// traversal of any child fails). Under the old `pre_size.unwrap_or(0)`
    /// shape this call returned `0` and the bug-revert sanity check below
    /// confirms that direction.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_measure_unreclaimed_errors_when_pre_and_post_stat_unknown() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path().join("locked");
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let path = dir.join("orphan.body");
        tokio::fs::write(&path, vec![0u8; 1500]).await.unwrap();

        let _restore = ChmodOnDrop::new(&dir);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).unwrap();

        let remove_err =
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, "synthetic test error");
        let result = measure_unreclaimed_orphan_bytes(&path, None, &remove_err).await;

        let stat_err = result.expect_err(
            "stat failure with no pre_size baseline must surface as Err so the caller \
             can bump orphan_body_size_unknown_count instead of silently treating the \
             still-on-disk bytes as zero",
        );
        assert_eq!(
            stat_err.kind(),
            std::io::ErrorKind::PermissionDenied,
            "the original post-stat ErrorKind must be preserved through the Err",
        );
    }

    /// Integration-level companion: parent dir at 0o500 keeps `read_dir`,
    /// pre-stat, and post-stat all working while making `remove_file` fail
    /// with EACCES. Pins the contract that an orphan body whose removal
    /// fails still contributes to `total_bytes` (here via the post-stat
    /// branch, which equals the pre-stat baseline). Does not on its own
    /// distinguish bug from fix — that's what the helper-level test above
    /// is for — but it locks the end-to-end accounting.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_startup_scan_counts_orphan_when_removal_fails() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path().join("objects").join("aa").join("bb");
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let body_path = dir.join("hh.body");
        tokio::fs::write(&body_path, vec![0u8; 1500]).await.unwrap();

        let _restore = ChmodOnDrop::new(&dir);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();

        let stats = DiskCache::scan_hash_dir(dir.clone())
            .await
            .expect("startup scan must not abort when an orphan body cannot be removed");

        assert_eq!(
            stats.entry_count, 0,
            "an orphan body is not a valid cache entry"
        );
        assert_eq!(
            stats.total_bytes, 1500,
            "still-on-disk orphan bytes must be counted toward startup totals"
        );
        assert!(
            body_path.exists(),
            "orphan body should still be on disk after failed removal"
        );
    }

    /// Wires the full triple-failure path through the public startup-scan
    /// entry point and asserts the observability surface: the orphan whose
    /// size cannot be measured does NOT abort startup, contributes zero
    /// bytes (since its size is unknown — not silently zeroed), bumps
    /// `orphan_body_size_unknown_count`, and trips
    /// `s3proxy_cache_scan_incomplete_total{phase="startup"}`.
    ///
    /// Setup:
    ///   - `objects/aa/bb/hh.body` is a self-symlink. `tokio::fs::metadata`
    ///     follows symlinks and therefore fails with ELOOP, so both the
    ///     pre-stat and the post-stat return `Err` and `pre_size = None`.
    ///   - `objects/aa/bb/` is chmod 0o500, leaving traversal (`x`) and
    ///     enumeration (`r`) intact while making `remove_file` fail with
    ///     EACCES (no `w`).
    ///
    /// Use `symlink_metadata` (NOT `exists()` / `metadata()`) for any
    /// existence check on the symlink itself — `exists()` follows the
    /// symlink and inherits the same ELOOP that drives the test.
    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn test_startup_scan_marks_unknown_orphan_size_and_bumps_incomplete_metric() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::TempDir::new().unwrap();
        let cache_dir = tmp.path().to_path_buf();
        let dir = cache_dir.join("objects").join("aa").join("bb");
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let body_path = dir.join("hh.body");
        std::os::unix::fs::symlink(&body_path, &body_path).unwrap();

        // 0o500: read_dir + traversal still work, but remove_file (unlink)
        // fails with EACCES because the parent dir has no write bit.
        let _restore = ChmodOnDrop::new(&dir);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();

        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let _guard = metrics::set_default_local_recorder(&recorder);

        let scan = DiskCache::scan_existing_stats(&cache_dir)
            .await
            .expect("startup scan must not abort when an orphan body's size is unknown");

        assert_eq!(
            scan.stats.entry_count.load(Ordering::Relaxed),
            0,
            "an orphan body with no metadata is not a valid cache entry",
        );
        assert_eq!(
            scan.stats.total_bytes.load(Ordering::Relaxed),
            0,
            "unknown-size orphans must NOT contribute bytes — that's the whole \
             point of the unknown branch",
        );
        assert!(
            !scan.fill_id_incomplete,
            "an unknown-size orphan body has no metadata and contributes no \
             fill_id, so fill_id_incomplete must remain false",
        );
        assert_eq!(
            scan.orphan_body_size_unknown_count, 1,
            "the triple-failure orphan must bump orphan_body_size_unknown_count",
        );

        let rendered = handle.render();
        assert!(
            rendered.contains("s3proxy_cache_scan_incomplete_total{phase=\"startup\"} 1"),
            "expected scan_incomplete_total to be bumped exactly once for the \
             unknown-size orphan, got:\n{rendered}",
        );

        // The symlink must still be on disk: the test relies on
        // remove_file having failed. Use symlink_metadata so we don't follow
        // the loop ourselves.
        std::fs::symlink_metadata(&body_path)
            .expect("self-symlink must still be on disk after failed removal");
    }

    /// A successful startup scan must record the duration histogram with
    /// `phase="startup"`. Uses the metrics-exporter-prometheus local
    /// recorder so the assertions can read back the rendered output
    /// without touching the global recorder.
    #[tokio::test(flavor = "current_thread")]
    async fn test_startup_scan_emits_duration_metric() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache_dir = tmp.path().to_path_buf();
        tokio::fs::create_dir_all(cache_dir.join("objects"))
            .await
            .unwrap();

        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let _guard = metrics::set_default_local_recorder(&recorder);

        let scan = DiskCache::scan_existing_stats(&cache_dir).await.unwrap();
        assert_eq!(scan.hash_dirs, 0);
        assert!(!scan.layout_incomplete);

        let rendered = handle.render();
        assert!(
            rendered.contains("s3proxy_cache_scan_duration_seconds"),
            "expected scan duration metric to be present, got:\n{rendered}",
        );
        assert!(
            rendered.contains("phase=\"startup\""),
            "expected phase=\"startup\" label on the duration metric, got:\n{rendered}",
        );
    }

    #[tokio::test]
    async fn test_disk_cache_rejects_second_owner() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache_dir = tmp.path().to_path_buf();

        // First owner holds the lock for the duration of this test.
        let _first = DiskCache::new(cache_dir.clone(), 1_000_000, test_policy())
            .await
            .expect("first DiskCache::new should succeed");

        let err = DiskCache::new(cache_dir.clone(), 1_000_000, test_policy())
            .await
            .err()
            .expect("second DiskCache::new must fail while first owner holds the lock");

        assert!(
            matches!(err, ProxyError::Cache { .. }),
            "expected ProxyError::Cache, got: {err:?}",
        );

        let msg = err.to_string();
        let path_str = cache_dir.display().to_string();
        assert!(
            msg.contains("CACHE_DIR"),
            "error message should name the CACHE_DIR env var, got: {msg}",
        );
        assert!(
            msg.contains("already in use"),
            "error message should mention the ownership conflict, got: {msg}",
        );
        assert!(
            msg.contains(&path_str),
            "error message should include the cache path {path_str}, got: {msg}",
        );
    }

    #[tokio::test]
    async fn test_disk_cache_lock_released_on_drop() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache_dir = tmp.path().to_path_buf();

        {
            let first = DiskCache::new(cache_dir.clone(), 1_000_000, test_policy())
                .await
                .expect("first DiskCache::new should succeed");
            drop(first);
        }

        // After the first owner is dropped, the lock must be released and a
        // second owner must be able to claim the same directory.
        let _second = DiskCache::new(cache_dir, 1_000_000, test_policy())
            .await
            .expect("second DiskCache::new should succeed after first is dropped");
    }

    #[tokio::test]
    async fn test_disk_cache_lock_released_when_construction_fails_after_acquire() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache_dir = tmp.path().to_path_buf();

        // Force `load_next_fill_id` to fail by planting an unparseable
        // `.fill_id_counter` file. Construction will fail AFTER the lock
        // has been acquired, exercising the drop-on-Err path.
        tokio::fs::create_dir_all(&cache_dir).await.unwrap();
        tokio::fs::write(cache_dir.join(".fill_id_counter"), b"not-a-number")
            .await
            .unwrap();

        let err = DiskCache::new(cache_dir.clone(), 1_000_000, test_policy())
            .await
            .err()
            .expect("first DiskCache::new should fail on the corrupt counter");
        assert!(
            matches!(err, ProxyError::Cache { .. }),
            "expected ProxyError::Cache from corrupt counter, got: {err:?}",
        );

        // Fix the counter so the second open's `load_next_fill_id` succeeds;
        // the lock must already have been released by the first failure's
        // unwinding for this to work.
        tokio::fs::write(cache_dir.join(".fill_id_counter"), b"1")
            .await
            .unwrap();

        let _second = DiskCache::new(cache_dir, 1_000_000, test_policy())
            .await
            .expect("second DiskCache::new should succeed once lock has been released on failure");
    }

    /// Regression test for the bug CodeRabbit flagged on PR #53:
    /// `note_hit_inner` spawns a detached task that rewrites a `.meta.json`
    /// under `cache_dir`. Without holding an `Arc<CacheDirLock>`, dropping
    /// the `DiskCache` while that task is in flight would release the
    /// single-owner lock and let a foreign process claim the directory
    /// mid-rewrite.
    ///
    /// We arrange the race deterministically:
    ///   1. Fill a cache entry, then back-date its on-disk `last_accessed_at`
    ///      so `note_hit_inner` takes the rewrite path.
    ///   2. Acquire the per-key `meta_lock` from the test task so the
    ///      spawned `rewrite_last_accessed` parks immediately on its first
    ///      `meta_lock.lock().await`.
    ///   3. Call `note_hit_inner` directly to spawn the task (its async
    ///      block captures the `Arc<CacheDirLock>` at spawn time).
    ///   4. Drop the `DiskCache`. The lock must STILL be held — by the
    ///      `Arc` clone living inside the parked spawn's future state.
    ///   5. Assert a second `DiskCache::new` on the same dir fails with the
    ///      contention error.
    ///   6. Release `meta_lock` so the spawn finishes, drop its `Arc`, and
    ///      assert that a subsequent `DiskCache::new` then succeeds.
    #[tokio::test]
    async fn test_note_hit_spawn_keeps_lock_alive_past_drop() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache_dir = tmp.path().to_path_buf();
        let cache = DiskCache::new(cache_dir.clone(), 1_000_000, test_policy())
            .await
            .expect("first DiskCache::new");

        let key = test_key();
        let body = b"keep-lock-alive".to_vec();
        let temp_path = write_temp_body(&cache_dir, &body).await;
        let guard = cache.begin_fill(&key).await.unwrap();
        cache
            .commit_fill(guard, temp_path, test_meta(body.len()))
            .await
            .unwrap();

        // Back-date the persisted `last_accessed_at` so the rewrite path is
        // chosen in `note_hit_inner` AND `rewrite_last_accessed` doesn't
        // short-circuit on `current_meta.last_accessed_at >= now`.
        let meta_path = cache.paths_for_key(&key).1;
        let bytes = tokio::fs::read(&meta_path).await.unwrap();
        let mut stamped: CacheMeta = serde_json::from_slice(&bytes).unwrap();
        stamped.last_accessed_at -= chrono::Duration::hours(2);
        let new_bytes = serde_json::to_vec(&stamped).unwrap();
        tokio::fs::write(&meta_path, &new_bytes).await.unwrap();

        // Hold the per-key meta_lock so the spawn parks before it touches
        // anything on disk.
        let meta_lock = cache.meta_lock_for(&key);
        let meta_guard = meta_lock.lock().await;

        // Spawn the rewrite. Its captured Arc<CacheDirLock> now owns a
        // reference that outlives the `cache` variable.
        cache.note_hit_inner(&key, &stamped);

        // Let the runtime poll the spawn so it actually parks on meta_lock
        // (and the Arc capture takes effect before we drop the cache).
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }

        drop(cache);

        // The spawn still holds an Arc<CacheDirLock>, so the OS-level lock
        // must still be held. A second open MUST fail with the contention
        // error.
        let blocked = DiskCache::new(cache_dir.clone(), 1_000_000, test_policy()).await;
        let blocked_err = blocked
            .err()
            .expect("second open must fail while spawn holds the cache_dir lock");
        let msg = blocked_err.to_string();
        assert!(
            msg.contains("already in use"),
            "expected contention error while spawn is in flight, got: {msg}",
        );

        // Releasing the meta_lock lets the spawn finish, drop its Arc, and
        // free the OS-level lock.
        drop(meta_guard);

        // Poll until the lock is observable as released. Bounded retry so
        // a regression hangs the test instead of waiting forever.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            match DiskCache::new(cache_dir.clone(), 1_000_000, test_policy()).await {
                Ok(_second) => break,
                Err(_) if std::time::Instant::now() < deadline => {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
                Err(e) => panic!("lock never released after meta_lock drop; last error: {e}",),
            }
        }
    }

    /// Pins the directory-permissions contract from issue #66: a fresh
    /// `DiskCache::new` must leave the cache root, `objects/`, and `tmp/`
    /// all at `0o700` regardless of the process umask.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_disk_cache_new_creates_cache_dirs_with_0700() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::TempDir::new().unwrap();
        let cache_dir = tmp.path().join("cache");

        let _cache = DiskCache::new(cache_dir.clone(), 1_000_000, test_policy())
            .await
            .unwrap();

        let mode_of =
            |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode_of(&cache_dir), 0o700, "cache root must be 0700");
        assert_eq!(
            mode_of(&cache_dir.join("objects")),
            0o700,
            "objects dir must be 0700"
        );
        assert_eq!(
            mode_of(&cache_dir.join("tmp")),
            0o700,
            "tmp dir must be 0700"
        );
    }

    /// Pins the warn-and-leave contract: if the operator pre-creates
    /// `CACHE_DIR` at a looser mode, the proxy must not silently tighten
    /// it. The directory mode stays exactly as the operator set it, and a
    /// warning is emitted so the divergence is observable.
    #[cfg(unix)]
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_disk_cache_new_with_existing_loose_root_warns_and_leaves() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::TempDir::new().unwrap();
        let cache_dir = tmp.path().join("cache");
        std::fs::create_dir(&cache_dir).unwrap();
        std::fs::set_permissions(&cache_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        let _cache = DiskCache::new(cache_dir.clone(), 1_000_000, test_policy())
            .await
            .unwrap();

        let mode = std::fs::metadata(&cache_dir).unwrap().permissions().mode() & 0o7777;
        assert_eq!(
            mode, 0o755,
            "pre-existing cache root mode must be preserved, not chmod'd"
        );
        assert!(
            logs_contain("cache directory pre-exists with group/other access"),
            "expected warn about pre-existing loose cache dir"
        );
    }

    /// Mirrors the production fill path: `handlers::get` opens the temp
    /// body file via `open_file_secure` so the renamed `{hash}.body` ends
    /// up at 0o600. Tests must use the same helper to faithfully exercise
    /// the published-file permissions contract.
    #[cfg(unix)]
    async fn write_temp_body_secure(cache_dir: &std::path::Path, data: &[u8]) -> PathBuf {
        use std::sync::atomic::AtomicU64;
        use tokio::io::AsyncWriteExt;
        static SECURE_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

        let tmp_dir = cache_dir.join("tmp");
        let id = SECURE_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let temp_path = tmp_dir.join(format!("{pid}-{id}.secure.body"));
        let mut f = crate::cache::perms::open_file_secure(&temp_path, |o| {
            o.write(true).create_new(true);
        })
        .await
        .unwrap();
        f.write_all(data).await.unwrap();
        f.sync_all().await.unwrap();
        temp_path
    }

    #[cfg(unix)]
    fn assert_mode(path: &std::path::Path, expected: u32, label: &str) {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(
            mode, expected,
            "{label}: expected {expected:#o}, got {mode:#o}"
        );
    }

    /// Pin the per-writer contract for `{hash}.body`: temp body is created
    /// via `open_file_secure` (mirroring `handlers::get`'s production
    /// path), `commit_fill` renames it into place, and the final file
    /// inherits the 0o600 mode from the rename source.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_fill_body_published_with_0o600_mode() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache = DiskCache::new(tmp.path().to_path_buf(), 1_000_000, test_policy())
            .await
            .unwrap();

        let key = test_key();
        let body = b"payload".to_vec();
        let temp_path = write_temp_body_secure(tmp.path(), &body).await;
        let guard = cache.begin_fill(&key).await.unwrap();
        cache
            .commit_fill(guard, temp_path, test_meta(body.len()))
            .await
            .unwrap();

        let (final_body, _final_meta) = cache.paths_for_key(&key);
        assert_mode(&final_body, 0o600, "published {hash}.body");
    }

    /// Pin the per-writer contract for `{hash}.meta.json`. The temp meta
    /// file is created internally by `commit_fill_inner` via
    /// `write_file_secure`; the renamed final file must be 0o600.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_fill_meta_published_with_0o600_mode() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache = DiskCache::new(tmp.path().to_path_buf(), 1_000_000, test_policy())
            .await
            .unwrap();

        let key = test_key();
        let body = b"payload".to_vec();
        let temp_path = write_temp_body_secure(tmp.path(), &body).await;
        let guard = cache.begin_fill(&key).await.unwrap();
        cache
            .commit_fill(guard, temp_path, test_meta(body.len()))
            .await
            .unwrap();

        let (_final_body, final_meta) = cache.paths_for_key(&key);
        assert_mode(&final_meta, 0o600, "published {hash}.meta.json");
    }

    /// `.fill_id_counter` is published by `persist_fill_id_counter` via
    /// the secure write helper. After at least one `commit_fill`, the
    /// counter file at the cache root must be 0o600.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_fill_id_counter_published_with_0o600_mode() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache = DiskCache::new(tmp.path().to_path_buf(), 1_000_000, test_policy())
            .await
            .unwrap();

        let key = test_key();
        let body = b"payload".to_vec();
        let temp_path = write_temp_body_secure(tmp.path(), &body).await;
        let guard = cache.begin_fill(&key).await.unwrap();
        cache
            .commit_fill(guard, temp_path, test_meta(body.len()))
            .await
            .unwrap();

        let counter_path = DiskCache::fill_id_counter_path_for(tmp.path());
        assert_mode(&counter_path, 0o600, ".fill_id_counter");
    }

    /// Two-level shard dirs `objects/{d1}` and `objects/{d1}/{d2}` are
    /// created via two independent `create_dir_secure` calls (in
    /// `ensure_shard_dirs_secure`), so the warn-and-leave contract for
    /// pre-existing loose dirs applies independently at each level.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_shard_dirs_created_with_0o700_mode() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache = DiskCache::new(tmp.path().to_path_buf(), 1_000_000, test_policy())
            .await
            .unwrap();

        let key = test_key();
        let body = b"payload".to_vec();
        let temp_path = write_temp_body_secure(tmp.path(), &body).await;
        let guard = cache.begin_fill(&key).await.unwrap();
        cache
            .commit_fill(guard, temp_path, test_meta(body.len()))
            .await
            .unwrap();

        let (final_body, _) = cache.paths_for_key(&key);
        let d2 = final_body.parent().unwrap();
        let d1 = d2.parent().unwrap();
        assert_mode(d1, 0o700, "objects/{d1}");
        assert_mode(d2, 0o700, "objects/{d1}/{d2}");
    }

    /// `poison()` writes an empty `.poisoned` marker. The marker carries
    /// no payload but must still inherit the same 0o600 default — it
    /// lives in the cache shard tree, and the warn-and-leave contract for
    /// pre-existing loose state only applies to directories.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_poison_marker_written_with_0o600_mode() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache = DiskCache::new(tmp.path().to_path_buf(), 1_000_000, test_policy())
            .await
            .unwrap();

        let key = test_key();
        cache.poison(&key).await.unwrap();

        let marker = cache.poison_path_for_key(&key);
        assert_mode(&marker, 0o600, "{hash}.poisoned marker");
    }

    /// When `commit_fill` fails the metadata-rename step (here forced via
    /// the `commit_rename_fail_after_body_for_test` hook), the prior
    /// snapshot must be restored AND its mode tightened to 0o600 — even
    /// if the previously published body had a looser mode (e.g. survived
    /// from a proxy version before this hardening). Pins the post-rename
    /// `tighten_file_mode` contract on backup body / backup meta.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_backup_body_tightened_after_restore() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::TempDir::new().unwrap();
        let cache = DiskCache::new(tmp.path().to_path_buf(), 1_000_000, test_policy())
            .await
            .unwrap();

        // First commit — establishes a published body+meta we can rescue.
        let key = test_key();
        let body_v1 = b"first".to_vec();
        let temp_v1 = write_temp_body_secure(tmp.path(), &body_v1).await;
        let guard_v1 = cache.begin_fill(&key).await.unwrap();
        cache
            .commit_fill(guard_v1, temp_v1, test_meta(body_v1.len()))
            .await
            .unwrap();

        // Force the v1 published files to a loose mode to simulate state
        // left by a proxy version before this hardening.
        let (final_body, final_meta) = cache.paths_for_key(&key);
        std::fs::set_permissions(&final_body, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::set_permissions(&final_meta, std::fs::Permissions::from_mode(0o644)).unwrap();

        // Arm the injection so the second commit fails AFTER the body
        // rename — driving the restore path that renames the backup back
        // to final_body.
        cache.arm_commit_rename_fail_after_body_for_test();

        let body_v2 = b"second".to_vec();
        let temp_v2 = write_temp_body_secure(tmp.path(), &body_v2).await;
        let guard_v2 = cache.begin_fill(&key).await.unwrap();
        let result = cache
            .commit_fill(guard_v2, temp_v2, test_meta(body_v2.len()))
            .await;
        assert!(result.is_err(), "injection should make commit fail");

        // Restoration ran: the published files exist again and carry the
        // tightened 0o600 mode (because tighten_file_mode was applied to
        // each backup at rename time).
        assert_mode(&final_body, 0o600, "restored {hash}.body");
        assert_mode(&final_meta, 0o600, "restored {hash}.meta.json");

        // Body bytes are the v1 snapshot, not the failed v2 payload.
        let body_bytes = std::fs::read(&final_body).unwrap();
        assert_eq!(body_bytes, body_v1);
    }

    /// Pin the per-writer contract for `<cache_dir>/.lock`: created via
    /// `open_std_file_secure` in `CacheDirLock::acquire` and must end up
    /// at 0o600 on Unix regardless of umask. The lock file is freshly
    /// created on a brand-new cache dir, so the explicit mode applies.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_disk_cache_new_creates_lock_file_with_0o600_mode() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cache_dir = tmp.path().join("cache");

        let _cache = DiskCache::new(cache_dir.clone(), 1_000_000, test_policy())
            .await
            .unwrap();

        assert_mode(&cache_dir.join(".lock"), 0o600, "<cache_dir>/.lock");
    }

    /// Pin the per-writer contract for the metadata-rewrite path. Driving
    /// `update_metadata_if_unchanged` writes a `meta.tmp` under tmp/ via
    /// `write_file_secure` and renames it onto the live `{hash}.meta.json`.
    /// The final file must end up at 0o600 even if a pre-hardening proxy
    /// had originally published the metadata at a looser mode.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_metadata_rewrite_publishes_final_with_0o600_mode() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::TempDir::new().unwrap();
        let cache = DiskCache::new(tmp.path().to_path_buf(), 1_000_000, test_policy())
            .await
            .unwrap();

        // Seed an entry the rewrite path can target.
        let key = test_key();
        let body = b"payload".to_vec();
        let temp_path = write_temp_body_secure(tmp.path(), &body).await;
        let guard = cache.begin_fill(&key).await.unwrap();
        cache
            .commit_fill(guard, temp_path, test_meta(body.len()))
            .await
            .unwrap();

        let (_, meta_path) = cache.paths_for_key(&key);
        // Simulate a meta.json that was published by an older proxy at
        // 0o644 so the rewrite path is the thing that has to tighten it.
        std::fs::set_permissions(&meta_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let current = cache.lookup(&key).await.unwrap().unwrap().meta;
        let mut updated = (*current).clone();
        updated
            .extra_headers
            .insert("x-amz-checksum-sha256".into(), "abc-rewrite-target".into());
        let expected_fill_id = updated.fill_id;
        assert!(
            cache
                .update_metadata_if_unchanged(&key, expected_fill_id, updated)
                .await
                .unwrap()
        );

        assert_mode(&meta_path, 0o600, "rewritten {hash}.meta.json");
    }
}
