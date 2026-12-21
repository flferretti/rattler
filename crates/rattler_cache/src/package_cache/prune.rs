use std::{
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use super::{
    PackageCache, PackageCacheError, PackageCacheLayerError, cache_key::CacheNamespace, cache_lock,
    cleanup_orphaned_temp_dirs_in_layer, dir_size_bytes, is_orphaned_temp_dir,
};

/// Minimum interval between updating a cache entry's last-used timestamp on
/// cache hits, avoiding redundant write syscalls during repeated lookups.
const LAST_USED_TOUCH_INTERVAL: Duration = Duration::from_secs(3600);

/// Default grace period for orphaned temp extraction directories during pruning.
const DEFAULT_TEMP_DIR_MIN_AGE: Duration = Duration::from_secs(3600);

/// Options controlling [`PackageCache::prune`].
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct PruneOptions {
    /// Remove cached packages that have not been used for at least this duration.
    pub older_than: Option<Duration>,

    /// Evict least-recently-used packages until the total size of remaining
    /// cached packages across writable layers is at most this many bytes.
    pub max_size: Option<u64>,

    /// Also remove orphaned temporary extraction directories (`pkgs/.<pkg>*`).
    pub cleanup_temp_dirs: bool,

    /// Minimum age an orphaned temporary extraction directory must have before
    /// it is removed when `cleanup_temp_dirs` is `true`.
    pub temp_dir_min_age: Duration,

    /// If `true`, calculate what would be removed without deleting anything.
    pub dry_run: bool,
}

impl Default for PruneOptions {
    fn default() -> Self {
        Self {
            older_than: None,
            max_size: None,
            cleanup_temp_dirs: true,
            temp_dir_min_age: DEFAULT_TEMP_DIR_MIN_AGE,
            dry_run: false,
        }
    }
}

impl PruneOptions {
    /// Creates default pruning options (`cleanup_temp_dirs = true`, `dry_run = false`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the maximum inactivity duration before a cached package is pruned.
    pub fn with_older_than(mut self, duration: Duration) -> Self {
        self.older_than = Some(duration);
        self
    }

    /// Sets the maximum total size in bytes to keep in writable cache layers.
    pub fn with_max_size(mut self, max_bytes: u64) -> Self {
        self.max_size = Some(max_bytes);
        self
    }

    /// Controls whether orphaned temporary extraction directories are also removed.
    pub fn with_cleanup_temp_dirs(mut self, enabled: bool) -> Self {
        self.cleanup_temp_dirs = enabled;
        self
    }

    /// Sets the minimum age required before removing orphaned temporary directories.
    pub fn with_temp_dir_min_age(mut self, min_age: Duration) -> Self {
        self.temp_dir_min_age = min_age;
        self
    }

    /// Enables or disables dry-run mode.
    pub fn with_dry_run(mut self, dry_run: bool) -> Self {
        self.dry_run = dry_run;
        self
    }
}

/// Summary of a [`PackageCache::prune`] operation.
#[derive(Debug, Default, Clone, Eq, PartialEq)]
pub struct PruneReport {
    /// Number of cached package entries removed (or that would be removed in dry-run).
    pub removed_packages: usize,
    /// Number of orphaned temporary extraction directories removed.
    pub removed_temp_dirs: usize,
    /// Total bytes freed (or that would be freed in dry-run).
    pub bytes_freed: u64,
    /// Number of cached package entries remaining after pruning.
    pub remaining_packages: usize,
    /// Total bytes remaining in cached packages after pruning.
    pub remaining_bytes: u64,
}

/// Best-effort update of the metadata sidecar's modification time on a cache
/// hit, throttled to [`LAST_USED_TOUCH_INTERVAL`] so hot hits stay read-only.
///
/// Failures (e.g. on read-only layers or filesystems) are silently ignored.
pub(super) fn touch_last_used(lock_file_path: &Path) {
    let now = SystemTime::now();
    if let Ok(meta) = std::fs::metadata(lock_file_path)
        && let Ok(modified) = meta.modified()
        && now
            .duration_since(modified)
            .is_ok_and(|age| age < LAST_USED_TOUCH_INTERVAL)
    {
        return;
    }

    if let Ok(file) = std::fs::OpenOptions::new().write(true).open(lock_file_path) {
        let _ = file.set_modified(now);
    }
}

#[derive(Debug)]
struct CachedPackageEntry {
    dir_path: PathBuf,
    lock_path: PathBuf,
    last_used: SystemTime,
    size_bytes: u64,
}

fn entry_last_used(dir_path: &Path, lock_path: &Path) -> SystemTime {
    std::fs::metadata(lock_path)
        .and_then(|meta| meta.modified())
        .or_else(|_| std::fs::metadata(dir_path).and_then(|meta| meta.modified()))
        .unwrap_or(SystemTime::UNIX_EPOCH)
}

fn collect_entries_in_layer(layer_path: &Path) -> std::io::Result<Vec<CachedPackageEntry>> {
    let mut scan_dirs = vec![(layer_path.to_path_buf(), true)];

    match fs_err::read_dir(layer_path) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry?;
                let file_type = entry.file_type()?;
                if file_type.is_dir() && !file_type.is_symlink() {
                    let file_name = entry.file_name();
                    if let Some(name) = file_name.to_str()
                        && CacheNamespace::is_wheel_directory(name)
                    {
                        scan_dirs.push((entry.path(), false));
                    }
                }
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err),
    }

    let mut result = Vec::new();
    for (scan_dir, skip_wheel_dirs) in scan_dirs {
        let entries = match fs_err::read_dir(&scan_dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };

        for entry in entries {
            let entry = entry?;
            let file_type = entry.file_type()?;
            if !file_type.is_dir() || file_type.is_symlink() {
                continue;
            }
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            if is_orphaned_temp_dir(name) {
                continue;
            }
            if skip_wheel_dirs && CacheNamespace::is_wheel_directory(name) {
                continue;
            }

            let dir_path = entry.path();
            let lock_path = cache_lock::metadata_path(&dir_path);
            let last_used = entry_last_used(&dir_path, &lock_path);
            let lock_size = std::fs::metadata(&lock_path).map_or(0, |meta| meta.len());
            let size_bytes = dir_size_bytes(&dir_path).saturating_add(lock_size);

            result.push(CachedPackageEntry {
                dir_path,
                lock_path,
                last_used,
                size_bytes,
            });
        }
    }

    Ok(result)
}

fn prune_layers_blocking(
    writable_paths: &[PathBuf],
    options: &PruneOptions,
    now: SystemTime,
) -> std::io::Result<PruneReport> {
    let mut report = PruneReport::default();

    // Sweep orphaned temporary extraction directories first.
    if options.cleanup_temp_dirs {
        for layer_path in writable_paths {
            let temp_report = cleanup_orphaned_temp_dirs_in_layer(
                layer_path,
                now,
                options.temp_dir_min_age,
                options.dry_run,
            )?;
            report.removed_temp_dirs += temp_report.removed_dirs;
            report.bytes_freed = report.bytes_freed.saturating_add(temp_report.bytes_freed);
        }
    }

    // Collect all cached package entries across writable layers.
    let mut all_entries = Vec::new();
    for layer_path in writable_paths {
        all_entries.extend(collect_entries_in_layer(layer_path)?);
    }

    // Phase 1: Age-based eviction (`older_than`).
    let mut to_remove = Vec::new();
    let mut remaining = Vec::new();
    for entry in all_entries {
        let expired = options.older_than.is_some_and(|max_age| {
            now.duration_since(entry.last_used)
                .is_ok_and(|age| age >= max_age)
        });
        if expired {
            to_remove.push(entry);
        } else {
            remaining.push(entry);
        }
    }

    // Phase 2: LRU size-budget eviction (`max_size`).
    let mut remaining_bytes: u64 = remaining
        .iter()
        .map(|entry| entry.size_bytes)
        .fold(0u64, u64::saturating_add);

    if let Some(max_size) = options.max_size
        && remaining_bytes > max_size
    {
        // Sort oldest first so we evict least-recently-used entries first.
        remaining.sort_by(|a, b| {
            a.last_used
                .cmp(&b.last_used)
                .then_with(|| a.dir_path.cmp(&b.dir_path))
        });

        let mut kept = Vec::with_capacity(remaining.len());
        for entry in remaining {
            if remaining_bytes > max_size {
                remaining_bytes = remaining_bytes.saturating_sub(entry.size_bytes);
                to_remove.push(entry);
            } else {
                kept.push(entry);
            }
        }
        remaining = kept;
    }

    // Execute deletions (unless dry-run).
    for entry in to_remove {
        if !options.dry_run {
            if let Err(err) = fs_err::remove_dir_all(&entry.dir_path) {
                tracing::warn!(
                    "failed to remove cached package '{}': {err}",
                    entry.dir_path.display()
                );
                // Entry stays on disk; count it toward remaining.
                remaining_bytes = remaining_bytes.saturating_add(entry.size_bytes);
                remaining.push(entry);
                continue;
            }
            if entry.lock_path.exists()
                && let Err(err) = fs_err::remove_file(&entry.lock_path)
            {
                tracing::warn!(
                    "failed to remove cache metadata '{}': {err}",
                    entry.lock_path.display()
                );
            }
        }
        report.removed_packages += 1;
        report.bytes_freed = report.bytes_freed.saturating_add(entry.size_bytes);
    }

    report.remaining_packages = remaining.len();
    report.remaining_bytes = remaining_bytes;
    Ok(report)
}

impl PackageCache {
    /// Prunes cached packages across all writable cache layers according to
    /// `options`.
    ///
    /// This uses last-used timestamps recorded on each package's `.lock`
    /// metadata sidecar (updated automatically on cache hits, falling back to
    /// directory modification time for legacy entries), so it works reliably
    /// on filesystems that use copy-on-write reflinks (APFS, Btrfs, `ReFS`)
    /// where inode hardlink counts cannot distinguish in-use packages.
    ///
    /// Acquires [`CacheGlobalLock`](super::CacheGlobalLock) to serialize
    /// pruning against concurrent package installations.
    pub async fn prune(&self, options: PruneOptions) -> Result<PruneReport, PackageCacheError> {
        let writable_paths: Vec<PathBuf> = {
            let (_, writable_layers) = self.split_layers();
            if writable_layers.is_empty() {
                return Ok(PruneReport::default());
            }
            writable_layers
                .into_iter()
                .map(|layer| layer.path.clone())
                .collect()
        };

        let _global_lock = self.acquire_global_lock().await?;
        let now = SystemTime::now();
        let dry_run = options.dry_run;

        let report = tokio::task::spawn_blocking(move || {
            prune_layers_blocking(&writable_paths, &options, now)
        })
        .await;

        let report = match report {
            Ok(Ok(report)) => report,
            Ok(Err(err)) => return Err(PackageCacheLayerError::OtherError(Box::new(err)).into()),
            Err(err) => match err.try_into_panic() {
                Ok(panic) => std::panic::resume_unwind(panic),
                Err(_) => return Err(PackageCacheError::Cancelled),
            },
        };

        // Clear in-memory entry revisions on writable layers if anything was removed
        // so subsequent lookups re-check disk state.
        if !dry_run && report.removed_packages > 0 {
            let (_, writable_layers) = self.split_layers();
            for layer in writable_layers {
                layer.packages.clear();
            }
        }

        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::{Duration, SystemTime};

    use tempfile::tempdir;

    use super::*;

    fn create_fake_pkg(root: &Path, name: &str, payload_bytes: usize, age: Duration) -> PathBuf {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("payload.bin"), vec![0u8; payload_bytes]).unwrap();

        let lock_path = cache_lock::metadata_path(&dir);
        std::fs::write(&lock_path, [0u8; 8]).unwrap();

        let target_time = SystemTime::now() - age;
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&lock_path)
            .unwrap();
        file.set_modified(target_time).unwrap();
        dir
    }

    #[tokio::test]
    async fn test_prune_older_than() {
        let dir = tempdir().unwrap();
        let cache = PackageCache::new(dir.path());

        let old_pkg = create_fake_pkg(dir.path(), "old-1.0-0", 2048, Duration::from_secs(7200));
        let fresh_pkg = create_fake_pkg(dir.path(), "fresh-1.0-0", 1024, Duration::from_secs(60));

        // Dry run keeps everything.
        let dry = cache
            .prune(
                PruneOptions::new()
                    .with_older_than(Duration::from_secs(3600))
                    .with_dry_run(true),
            )
            .await
            .unwrap();
        assert_eq!(dry.removed_packages, 1);
        assert_eq!(dry.remaining_packages, 1);
        assert!(old_pkg.exists());
        assert!(fresh_pkg.exists());

        // Real run removes only old_pkg and its lock file.
        let report = cache
            .prune(PruneOptions::new().with_older_than(Duration::from_secs(3600)))
            .await
            .unwrap();
        assert_eq!(report.removed_packages, 1);
        assert_eq!(report.remaining_packages, 1);
        assert!(!old_pkg.exists());
        assert!(!cache_lock::metadata_path(&old_pkg).exists());
        assert!(fresh_pkg.exists());
    }

    #[tokio::test]
    async fn test_prune_max_size_evicts_lru_first() {
        let dir = tempdir().unwrap();
        let cache = PackageCache::new(dir.path());

        let oldest = create_fake_pkg(dir.path(), "a-1.0-0", 1000, Duration::from_secs(3000));
        let middle = create_fake_pkg(dir.path(), "b-1.0-0", 1000, Duration::from_secs(2000));
        let newest = create_fake_pkg(dir.path(), "c-1.0-0", 1000, Duration::from_secs(100));

        // Budget allows ~1 package (1000 bytes + 8 byte lock = 1008 bytes).
        let report = cache
            .prune(PruneOptions::new().with_max_size(1200))
            .await
            .unwrap();

        assert_eq!(report.removed_packages, 2);
        assert_eq!(report.remaining_packages, 1);
        assert!(report.remaining_bytes <= 1200);
        assert!(!oldest.exists());
        assert!(!middle.exists());
        assert!(newest.exists());
    }

    #[tokio::test]
    async fn test_cache_hit_touches_last_used_preventing_eviction() {
        let package_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-data/clobber/clobber-python-0.1.0-cpython.conda");

        let dir = tempdir().unwrap();
        let cache = PackageCache::new(dir.path());

        let meta = cache
            .get_or_fetch_from_path(&package_path, None, None)
            .await
            .unwrap();
        let lock_path = cache_lock::metadata_path(meta.path());

        // Backdate the lock file to 48 hours ago.
        let old_time = SystemTime::now() - Duration::from_secs(48 * 3600);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&lock_path)
            .unwrap()
            .set_modified(old_time)
            .unwrap();

        // A fresh cache hit (using a new PackageCache instance to simulate a new process)
        // should refresh the last-used timestamp on the lock file.
        let cache2 = PackageCache::new(dir.path());
        cache2
            .get_or_fetch_from_path(&package_path, None, None)
            .await
            .unwrap();

        let refreshed_mtime = std::fs::metadata(&lock_path).unwrap().modified().unwrap();
        assert!(
            refreshed_mtime > old_time + Duration::from_secs(3600),
            "expected cache hit to refresh lock mtime"
        );

        // Pruning entries older than 24h should now keep this package.
        let report = cache2
            .prune(PruneOptions::new().with_older_than(Duration::from_secs(24 * 3600)))
            .await
            .unwrap();
        assert_eq!(report.removed_packages, 0);
        assert_eq!(report.remaining_packages, 1);
    }

    #[tokio::test]
    async fn test_prune_also_sweeps_orphaned_temp_dirs() {
        let dir = tempdir().unwrap();
        let cache = PackageCache::new(dir.path());

        let fresh = create_fake_pkg(dir.path(), "fresh-1.0-0", 1000, Duration::from_secs(60));
        let temp = dir.path().join(".interrupted-1.0-0AbCdEf");
        std::fs::create_dir_all(&temp).unwrap();
        std::fs::write(temp.join("junk.bin"), vec![0u8; 500]).unwrap();

        let report = cache
            .prune(
                PruneOptions::new()
                    .with_older_than(Duration::from_secs(3600))
                    .with_temp_dir_min_age(Duration::ZERO),
            )
            .await
            .unwrap();

        assert_eq!(report.removed_packages, 0);
        assert_eq!(report.removed_temp_dirs, 1);
        assert_eq!(report.bytes_freed, 500);
        assert!(!temp.exists());
        assert!(fresh.exists());
    }
}
