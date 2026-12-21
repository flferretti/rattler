mod index;

#[cfg(test)]
pub(crate) use index::set_cached_index_modified;

use std::{
    collections::HashSet,
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime},
};

use rattler_conda_types::Subdir;

use super::{
    add_trailing_slash, decode_verified_shard_async, is_missing_sharded_repodata_status,
    parse_records,
};
use crate::{
    GatewayError, Reporter,
    fetch::{CacheAction, CacheFreshness, FetchRepoDataError},
    gateway::{
        error::SubdirNotFoundError,
        subdir::{FetchedPackage, SubdirClient},
    },
    reporter::{DownloadProgressGuard, ResponseReporterExt},
    sparse::{FormatBucketSet, PackageFormatSelection},
};
use fs_err::tokio as tokio_fs;
use futures::future::OptionFuture;
use http::{HeaderValue, header::CACHE_CONTROL};
use rattler_conda_types::{
    Channel, ChannelRelations, DetectorRegistrationMetadata, PackageName, RepodataRevisions,
    ShardedRepodata,
};
use rattler_networking::LazyClient;
use simple_spawn_blocking::tokio::run_blocking_task;
use url::Url;

pub(crate) const REPODATA_SHARDS_FILENAME: &str = "repodata_shards.msgpack.zst";
pub(crate) const SHARDS_CACHE_SUFFIX: &str = ".shards-cache-v1";

/// The directory inside the cache that holds decompressed shards, named
/// `<sha256>.msgpack` after the hash of the compressed shard. The directory is
/// shared by all channels, so a shard is only written after its compressed
/// bytes were verified against that hash; files in it are trusted without
/// verifying them again.
pub(crate) const SHARDS_CACHE_DIR: &str = "shards-v1";

/// Default grace period before an unreferenced shard file may be deleted,
/// avoiding races with concurrent shard downloads.
const DEFAULT_MIN_SHARD_AGE: Duration = Duration::from_secs(300);

/// Options controlling sharded repodata cache garbage collection via
/// [`prune_unused_shards`].
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ShardPruneOptions {
    /// Optional maximum age for cached shard index files (`*.shards-cache-v1`).
    ///
    /// When set, index files whose modification time is at least this old are
    /// removed first so that shards referenced exclusively by them become
    /// eligible for garbage collection in the same pass.
    pub index_older_than: Option<Duration>,

    /// Minimum age an unreferenced shard file in `shards-v1/` must have before
    /// it can be deleted. Defaults to 5 minutes to avoid racing with
    /// concurrent shard downloads.
    pub min_shard_age: Duration,

    /// If `true`, calculate what would be removed without deleting anything.
    pub dry_run: bool,
}

impl Default for ShardPruneOptions {
    fn default() -> Self {
        Self {
            index_older_than: None,
            min_shard_age: DEFAULT_MIN_SHARD_AGE,
            dry_run: false,
        }
    }
}

impl ShardPruneOptions {
    /// Creates default shard garbage-collection options (`min_shard_age = 5m`,
    /// `dry_run = false`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the maximum age for cached shard index files (`*.shards-cache-v1`).
    pub fn with_index_older_than(mut self, duration: Duration) -> Self {
        self.index_older_than = Some(duration);
        self
    }

    /// Sets the minimum age an unreferenced shard file must have before it is
    /// removed.
    pub fn with_min_shard_age(mut self, duration: Duration) -> Self {
        self.min_shard_age = duration;
        self
    }

    /// Enables or disables dry-run mode.
    pub fn with_dry_run(mut self, dry_run: bool) -> Self {
        self.dry_run = dry_run;
        self
    }
}

/// Summary of a sharded repodata cache garbage-collection pass.
#[derive(Debug, Default, Clone, Eq, PartialEq)]
pub struct ShardPruneReport {
    /// Number of stale `*.shards-cache-v1` index files removed (or matched in dry-run).
    pub removed_indexes: usize,
    /// Number of unreferenced `*.msgpack` shard files removed from `shards-v1/`.
    pub removed_shards: usize,
    /// Total bytes freed across removed indexes and shards (or that would be freed in dry-run).
    pub bytes_freed: u64,
    /// Number of shard files retained in `shards-v1/`.
    pub retained_shards: usize,
    /// Total bytes remaining in `shards-v1/`.
    pub remaining_bytes: u64,
}

/// Garbage-collects unreferenced shard files in `<cache_dir>/shards-v1/` by
/// inspecting all active `*.shards-cache-v1` index files in `cache_dir`.
///
/// Any shard file whose SHA-256 filename stem is no longer referenced by any
/// retained shard index and whose modification time is at least
/// [`ShardPruneOptions::min_shard_age`] old is deleted (unless `dry_run` is
/// set).
pub async fn prune_unused_shards(
    cache_dir: &Path,
    options: ShardPruneOptions,
) -> std::io::Result<ShardPruneReport> {
    let mut report = ShardPruneReport::default();
    let now = SystemTime::now();

    let mut dir_entries = match tokio_fs::read_dir(cache_dir).await {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(report),
        Err(err) => return Err(err),
    };

    let mut referenced_hashes: HashSet<rattler_digest::Sha256Hash> = HashSet::new();

    while let Some(entry) = dir_entries.next_entry().await? {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if !name.ends_with(SHARDS_CACHE_SUFFIX) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = tokio_fs::metadata(&path).await else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }

        let index_expired = options.index_older_than.is_some_and(|max_age| {
            meta.modified()
                .ok()
                .and_then(|modified| now.duration_since(modified).ok())
                .is_some_and(|age| age >= max_age)
        });

        if index_expired {
            let size = meta.len();
            if !options.dry_run
                && let Err(err) = tokio_fs::remove_file(&path).await
            {
                tracing::warn!(
                    "failed to remove expired shard index '{}': {err}",
                    path.display()
                );
                continue;
            }
            report.removed_indexes += 1;
            report.bytes_freed = report.bytes_freed.saturating_add(size);
            continue;
        }

        match index::read_cached_shard_hashes(&path).await {
            Ok(hashes) => {
                referenced_hashes.extend(hashes);
            }
            Err(err) => {
                tracing::warn!(
                    "skipping unreadable shard index '{}' during shard GC: {err}",
                    path.display()
                );
            }
        }
    }

    let shards_dir = cache_dir.join(SHARDS_CACHE_DIR);
    let mut shard_entries = match tokio_fs::read_dir(&shards_dir).await {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(report),
        Err(err) => return Err(err),
    };

    while let Some(entry) = shard_entries.next_entry().await? {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        let Some(stem) = name.strip_suffix(".msgpack") else {
            continue;
        };
        let path = entry.path();
        let Ok(meta) = tokio_fs::metadata(&path).await else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let size = meta.len();

        let is_referenced = rattler_digest::parse_digest_from_hex::<rattler_digest::Sha256>(stem)
            .is_some_and(|hash| referenced_hashes.contains(&hash));

        if is_referenced {
            report.retained_shards += 1;
            report.remaining_bytes = report.remaining_bytes.saturating_add(size);
            continue;
        }

        let old_enough = options.min_shard_age.is_zero()
            || meta
                .modified()
                .ok()
                .and_then(|modified| now.duration_since(modified).ok())
                .is_some_and(|age| age >= options.min_shard_age);

        if !old_enough {
            report.retained_shards += 1;
            report.remaining_bytes = report.remaining_bytes.saturating_add(size);
            continue;
        }

        if !options.dry_run
            && let Err(err) = tokio_fs::remove_file(&path).await
        {
            tracing::warn!(
                "failed to remove unreferenced shard '{}': {err}",
                path.display()
            );
            report.retained_shards += 1;
            report.remaining_bytes = report.remaining_bytes.saturating_add(size);
            continue;
        }

        report.removed_shards += 1;
        report.bytes_freed = report.bytes_freed.saturating_add(size);
    }

    Ok(report)
}

/// How a [`ShardedSubdir`] may use its on-disk shard cache.
#[derive(Debug, Clone, Copy)]
pub struct ShardCachePolicy {
    /// How fetching shards should interact with the cache.
    pub action: CacheAction,

    /// Controls how long the cached shard index is considered fresh.
    pub freshness: CacheFreshness,

    /// See [`crate::SourceConfig::missing_shards_are_empty`].
    pub missing_shards_are_empty: bool,
}

impl ShardCachePolicy {
    /// Whether shards may only be read from the cache, never downloaded.
    fn is_cache_only(self) -> bool {
        matches!(
            self.action,
            CacheAction::UseCacheOnly | CacheAction::ForceCacheOnly
        )
    }
}

pub struct ShardedSubdir {
    channel: Channel,
    client: LazyClient,
    shards_base_url: Url,
    package_base_url: Url,
    sharded_repodata: ShardedRepodata,
    concurrent_requests_semaphore: Option<Arc<tokio::sync::Semaphore>>,
    io_concurrency_semaphore: Option<Arc<tokio::sync::Semaphore>>,
    cache_dir: PathBuf,
    cache_policy: ShardCachePolicy,
}

impl ShardedSubdir {
    #[allow(clippy::too_many_arguments)]
    pub async fn new(
        channel: Channel,
        subdir: String,
        client: LazyClient,
        cache_dir: PathBuf,
        cache_policy: ShardCachePolicy,
        concurrent_requests_semaphore: Option<Arc<tokio::sync::Semaphore>>,
        io_concurrency_semaphore: Option<Arc<tokio::sync::Semaphore>>,
        reporter: Option<&dyn Reporter>,
    ) -> Result<Self, GatewayError> {
        // Construct the base url for the shards (e.g. `<channel>/<subdir>`).
        let index_base_url = channel
            .base_url
            .url()
            .join(&format!("{subdir}/"))
            .expect("invalid subdir url");

        // Fetch the shard index
        let sharded_repodata = index::fetch_index(
            client.clone(),
            &index_base_url,
            &cache_dir,
            cache_policy.action,
            cache_policy.freshness,
            concurrent_requests_semaphore.clone(),
            reporter,
        )
        .await
        .map_err(|e| match e {
            GatewayError::ReqwestError(e)
                if e.status().is_some_and(is_missing_sharded_repodata_status) =>
            {
                GatewayError::SubdirNotFoundError(Box::new(SubdirNotFoundError {
                    channel: channel.clone(),
                    subdir: subdir.clone(),
                    source: e.into(),
                }))
            }
            e => e,
        })?;

        // Convert the URLs
        let shards_base_url = Url::options()
            .base_url(Some(&index_base_url))
            .parse(&sharded_repodata.info.shards_base_url)
            .map_err(|_e| {
                GatewayError::Generic(format!(
                    "shard index contains invalid `shards_base_url`: {}",
                    sharded_repodata.info.shards_base_url
                ))
            })?;
        let package_base_url = Url::options()
            .base_url(Some(&index_base_url))
            .parse(&sharded_repodata.info.base_url)
            .map_err(|_e| {
                GatewayError::Generic(format!(
                    "shard index contains invalid `base_url`: {}",
                    sharded_repodata.info.base_url
                ))
            })?;

        // Determine the cache directory and make sure it exists.
        let cache_dir = cache_dir.join(SHARDS_CACHE_DIR);
        tokio_fs::create_dir_all(&cache_dir)
            .await
            .map_err(FetchRepoDataError::IoError)?;

        Ok(Self {
            channel,
            client,
            shards_base_url: add_trailing_slash(&shards_base_url).into_owned(),
            package_base_url: add_trailing_slash(&package_base_url).into_owned(),
            sharded_repodata,
            cache_dir,
            cache_policy,
            concurrent_requests_semaphore,
            io_concurrency_semaphore,
        })
    }

    /// Clears the on-disk cache for the sharded repodata index of the given
    /// channel and platform.
    ///
    /// This acquires an exclusive lock on the cache file before removing it
    /// to prevent race conditions with concurrent readers/writers.
    ///
    /// If the cache file doesn't exist, this is a no-op since there's nothing
    /// to clear.
    pub fn clear_cache(
        cache_dir: &Path,
        channel: &Channel,
        platform: Subdir,
    ) -> Result<(), std::io::Error> {
        let index_base_url = channel
            .base_url
            .url()
            .join(&format!("{}/", platform.as_str()))
            .expect("invalid subdir url");
        let canonical_shards_url = index_base_url
            .join(REPODATA_SHARDS_FILENAME)
            .expect("invalid shard base url");
        let cache_path = cache_dir.join(format!(
            "{}{}",
            crate::utils::url_to_cache_filename(&canonical_shards_url),
            SHARDS_CACHE_SUFFIX
        ));

        if cache_path.exists() {
            // Acquire an exclusive lock before removing the file.
            // This uses flock() on Unix (same as async_fd_lock used in normal flow).
            // On Unix, the file can be deleted while locked and will be removed
            // when the last handle is closed.
            let mut lock = fslock::LockFile::open(&cache_path).map_err(std::io::Error::other)?;
            lock.lock().map_err(std::io::Error::other)?;

            // Now remove the file while holding the lock
            fs_err::remove_file(&cache_path)?;
            tracing::debug!("deleted shard index cache: {:?}", cache_path);
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl SubdirClient for ShardedSubdir {
    async fn fetch_package_records(
        &self,
        name: &PackageName,
        _buckets: FormatBucketSet,
        reporter: Option<&dyn Reporter>,
    ) -> Result<FetchedPackage, GatewayError> {
        // Find the shard that contains the package
        let Some(shard) = self.sharded_repodata.shards.get(name.as_normalized()) else {
            return Ok(FetchedPackage::empty());
        };

        // Check if we already have the shard in the cache.
        let shard_cache_path = self
            .cache_dir
            .join(format!("{}.msgpack", hex::encode(shard)));

        // Read the cached shard.
        // Acquire the IO semaphore permit before opening the file to avoid
        // exhausting the OS file-descriptor limit when many shards are fetched
        // concurrently (e.g. when querying for `*`).
        if self.cache_policy.action != CacheAction::NoCache {
            let _io_permit = OptionFuture::from(
                self.io_concurrency_semaphore
                    .as_deref()
                    .map(tokio::sync::Semaphore::acquire),
            )
            .await;
            match tokio_fs::read(&shard_cache_path).await {
                Ok(cached_bytes) => {
                    // Decode the cached shard
                    return parse_records(
                        cached_bytes,
                        name.clone(),
                        self.channel.base_url.clone(),
                        self.package_base_url.clone(),
                    )
                    .await;
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    // The file is missing from the cache, we need to download
                    // it.
                }
                Err(err) => return Err(FetchRepoDataError::IoError(err).into()),
            }
        }

        if self.cache_policy.is_cache_only() {
            // The cache holds the packages earlier queries walked, so a shard
            // that was never fetched means this query found nothing about the
            // package, not that the subdir is broken. Callers opt in to that
            // reading; see `SourceConfig::missing_shards_are_empty`. A missing
            // shard *index* is a different matter and stays an error either
            // way: without it nothing is known about the subdir at all.
            if self.cache_policy.missing_shards_are_empty {
                return Ok(FetchedPackage::empty());
            }
            return Err(GatewayError::ShardNotCached(name.as_source().to_string()));
        }

        // Download the shard
        let shard_url = self
            .shards_base_url
            .join(&format!("{}.msgpack.zst", hex::encode(shard)))
            .expect("invalid shard url");

        let shard_request = self
            .client
            .client()
            .get(shard_url.clone())
            .header(CACHE_CONTROL, HeaderValue::from_static("no-store"))
            .build()
            .expect("failed to build shard request");

        let shard_bytes = {
            let _request_permit = OptionFuture::from(
                self.concurrent_requests_semaphore
                    .as_deref()
                    .map(tokio::sync::Semaphore::acquire),
            )
            .await;
            let download = DownloadProgressGuard::start(
                reporter.and_then(Reporter::download_reporter),
                &shard_url,
            );
            let shard_response = self
                .client
                .client()
                .execute(shard_request)
                .await
                .and_then(|r| r.error_for_status().map_err(Into::into))
                .map_err(FetchRepoDataError::from)?;

            let bytes = shard_response
                .bytes_with_progress(download.reporter())
                .await
                .map_err(FetchRepoDataError::from)?;

            download.finish(&shard_url);

            bytes
        };

        let shard_bytes = decode_verified_shard_async(shard_bytes, *shard, shard_url).await?;

        // Create a future to write the cached bytes to disk
        let write_to_cache_fut = write_shard_to_cache(shard_cache_path, shard_bytes.clone());

        // Create a future to parse the records from the shard
        let parse_records_fut = parse_records(
            shard_bytes,
            name.clone(),
            self.channel.base_url.clone(),
            self.package_base_url.clone(),
        );

        // Await both futures concurrently.
        let (_, records) = tokio::try_join!(write_to_cache_fut, parse_records_fut)?;

        Ok(records)
    }

    fn package_names(&self, _selection: PackageFormatSelection) -> Vec<String> {
        self.sharded_repodata.shards.keys().cloned().collect()
    }

    fn repodata_revisions(&self) -> &RepodataRevisions {
        &self.sharded_repodata.info.repodata_revisions
    }

    fn channel_relations(&self) -> Option<&ChannelRelations> {
        self.sharded_repodata.info.channel_relations.as_ref()
    }

    fn virtual_package_detectors(&self) -> Option<&DetectorRegistrationMetadata> {
        self.sharded_repodata
            .info
            .virtual_package_detectors
            .as_ref()
    }
}

/// Atomically writes the shard bytes to the cache.
async fn write_shard_to_cache(
    shard_cache_path: PathBuf,
    shard_bytes: Vec<u8>,
) -> Result<(), GatewayError> {
    run_blocking_task(move || {
        let shard_cache_parent_path = shard_cache_path
            .parent()
            .expect("file path must have a parent");
        let mut temp_file = rattler_conda_types::utils::shared_tempfile_builder()
            .tempfile_in(
                shard_cache_path
                    .parent()
                    .expect("file path must have a parent"),
            )
            .map_err(|e| {
                GatewayError::IoError(
                    format!(
                        "failed to create temporary file to write shard in {}",
                        shard_cache_parent_path.display()
                    ),
                    e,
                )
            })?;
        temp_file.write_all(&shard_bytes).map_err(|e| {
            GatewayError::IoError(
                format!(
                    "failed to write shard to temporary file in {}",
                    shard_cache_parent_path.display()
                ),
                e,
            )
        })?;
        match temp_file.persist(&shard_cache_path) {
            Ok(_) => Ok(()),
            Err(e) => {
                if shard_cache_path.is_file() {
                    // The file already exists, we can ignore the error.
                    Ok(())
                } else {
                    Err(GatewayError::IoError(
                        format!("failed to persist shard to {}", shard_cache_path.display()),
                        e.error,
                    ))
                }
            }
        }
    })
    .await
}
