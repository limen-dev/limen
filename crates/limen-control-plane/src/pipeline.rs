//! The control plane end of the audit pipeline (ADR-0009): its spool, the
//! sinks that drain it, and where session recordings are stored.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context as _;
use limen_audit::ship::{ConsumerConfig, ShipError, run_consumer};
use limen_audit::spool::{Spool, SpoolConfig};
use limen_verify::store::GetError;
use tokio::io::AsyncWriteExt;
use tokio::sync::watch;

use crate::config::Config;
use crate::sinks::{DatadogSink, OcsfSink, S3Sink, SignerSlot};

pub const JSONL: &str = "jsonl";
/// The bucket with the trail. The name predates the other stores and stays:
/// the spool keeps its position under it.
pub const S3: &str = "s3";
pub const DATADOG: &str = "datadog";
/// The OCSF projection for SIEMs (ADR-0049).
pub const OCSF: &str = "ocsf";
/// Fills the `sessions` table the web console reads.
pub const CONSOLE: &str = "console";

/// Largest recording the console will load into memory to play.
pub const MAX_PLAYBACK_BYTES: usize = 64 * 1024 * 1024;

/// A recording is over [`MAX_PLAYBACK_BYTES`]: it is not read into memory.
/// A typed error, so a caller can tell this from a storage failure.
#[derive(Debug, thiserror::Error)]
#[error("recording is too large to play in the browser ({0} bytes)")]
pub struct TooLarge(pub u64);

/// Where recordings are stored.
#[derive(Debug, Clone)]
pub enum RecordingStore {
    /// A local directory (development, tests).
    Local(PathBuf),
    S3(S3Sink),
}

impl RecordingStore {
    /// Store a finished recording. Returns its URI.
    pub async fn put(&self, session_id: &str, file: &std::path::Path) -> anyhow::Result<String> {
        match self {
            RecordingStore::Local(dir) => {
                let day = time::OffsetDateTime::now_utc().date();
                let dest_dir = dir.join(format!("dt={day}"));
                tokio::fs::create_dir_all(&dest_dir).await?;
                let dest = dest_dir.join(format!(
                    "{session_id}-{}.cast",
                    uuid::Uuid::now_v7().simple()
                ));
                tokio::fs::copy(file, &dest).await?;
                Ok(format!("file://{}", dest.display()))
            }
            RecordingStore::S3(sink) => sink.put_recording(session_id, file).await,
        }
    }

    /// Read a stored recording by the URI `put` returned. Refuses anything
    /// outside this store.
    pub async fn get(&self, uri: &str) -> anyhow::Result<Vec<u8>> {
        match self {
            RecordingStore::Local(dir) => {
                let path = uri
                    .strip_prefix("file://")
                    .ok_or_else(|| anyhow::anyhow!("not a local recording: {uri}"))?;
                let root = tokio::fs::canonicalize(dir).await?;
                let path = tokio::fs::canonicalize(path).await?;
                anyhow::ensure!(path.starts_with(&root), "recording is outside the store");
                let len = tokio::fs::metadata(&path).await?.len();
                if usize::try_from(len).map_or(true, |n| n > MAX_PLAYBACK_BYTES) {
                    return Err(TooLarge(len).into());
                }
                Ok(tokio::fs::read(path).await?)
            }
            RecordingStore::S3(sink) => {
                let key = uri
                    .strip_prefix(&format!("{}/", sink.store.root()))
                    .filter(|k| k.contains("recordings/"))
                    .ok_or_else(|| anyhow::anyhow!("recording is outside the store"))?;
                sink.store
                    .get(key, MAX_PLAYBACK_BYTES)
                    .await
                    .map_err(|e| match e {
                        GetError::TooLarge(n) => TooLarge(n).into(),
                        GetError::Failed(e) => anyhow::Error::msg(e),
                    })
            }
        }
    }
}

/// What a drain left behind: records not yet shipped, per consumer (every
/// consumer is listed, zero included).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrainReport {
    pub pending: BTreeMap<String, u64>,
}

impl DrainReport {
    /// Every sink has everything.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.pending.values().all(|n| *n == 0)
    }
}

async fn all_done(tasks: &mut [tokio::task::JoinHandle<()>]) {
    futures::future::join_all(tasks.iter_mut()).await;
}

/// How long consumers get to notice the deadline and stop.
const DEADLINE_GRACE: Duration = Duration::from_millis(500);

/// How one audit sink is doing: what the console's integrations page shows. Updated by the
/// wrapper in [`Pipeline::spawn_consumer`], so the shipping loop itself is unchanged.
#[derive(Debug, Default)]
pub struct SinkStatus {
    /// Unix seconds of the last batch the sink accepted; 0 until one has.
    last_ok_unix: std::sync::atomic::AtomicI64,
    /// Batches the sink refused or failed, since this process started.
    errors: std::sync::atomic::AtomicU64,
}

impl SinkStatus {
    fn record(&self, outcome: &Result<(), ShipError>) {
        use std::sync::atomic::Ordering::Relaxed;
        match outcome {
            Ok(()) => self
                .last_ok_unix
                .store(time::OffsetDateTime::now_utc().unix_timestamp(), Relaxed),
            Err(_) => {
                self.errors.fetch_add(1, Relaxed);
            }
        }
    }
}

/// A sink's state at one moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SinkSnapshot {
    /// Events in the spool this sink has not been given yet.
    pub pending: u64,
    /// When it last accepted a batch, if it has since this process started.
    pub last_ok_unix: Option<i64>,
    /// Failed batches since this process started.
    pub errors: u64,
}

#[derive(Debug, Clone)]
pub struct Pipeline {
    pub spool: Spool,
    pub recordings: RecordingStore,
    s3: Option<S3Sink>,
    datadog: Option<DatadogSink>,
    ocsf: Option<Arc<OcsfSink>>,
    config: Arc<Config>,
    names: Arc<[String]>,
    /// Consumers stop shipping once empty when this flips.
    stop: Arc<watch::Sender<bool>>,
    /// Consumers give up immediately when this flips.
    deadline: Arc<watch::Sender<bool>>,
    tasks: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    /// While set, this replica writes nothing to S3: it cannot confirm that it
    /// still owns its id (and so its manifest chain).
    fenced: Arc<std::sync::atomic::AtomicBool>,
    /// One entry per consumer in `names`.
    status: Arc<BTreeMap<String, Arc<SinkStatus>>>,
}

/// Whether the OCSF consumer is the one holding spool segments back (no other
/// consumer is as far behind or further) while the spool holds more than `max_lag`
/// bytes. Then, and only then, a failing OCSF send skips its batch: a
/// projection must not be able to fill the spool and make audit fail closed
/// (ADR-0049).
fn ocsf_may_skip(spool: &Spool, names: &[String], max_lag: u64) -> bool {
    let mine = spool.pending(OCSF);
    // Only the sinks that hold a record durably matter for who is slowest, but
    // the console store is read the same way: any consumer at least as far
    // behind as OCSF means skipping would not free the spool.
    spool.used_bytes() > max_lag
        && names
            .iter()
            .filter(|n| n.as_str() != OCSF)
            // Strictly: a tie would mean skipping frees nothing, since the other
            // sink holds the same segments.
            .all(|n| spool.pending(n) < mine)
}

/// Why S3 shipping is paused while the replica is fenced.
fn check_fence(fenced: &std::sync::atomic::AtomicBool) -> Result<(), ShipError> {
    if fenced.load(std::sync::atomic::Ordering::SeqCst) {
        return Err(ShipError::Retry(
            "S3 shipping is paused: this replica can't confirm it still owns its id".into(),
        ));
    }
    Ok(())
}

/// The spool consumers a replica with this configuration runs.
#[must_use]
pub fn consumer_names(config: &Config) -> Vec<&'static str> {
    let mut consumers = vec![CONSOLE];
    if config.audit_file.is_some() {
        consumers.push(JSONL);
    }
    if config.audit_store().is_some() {
        consumers.push(S3);
    }
    if config.datadog_logs_url.is_some() && config.datadog_api_key.is_some() {
        consumers.push(DATADOG);
    }
    if config.audit_ocsf_store().is_some() {
        consumers.push(OCSF);
    }
    consumers
}

/// The OCSF sink, if a bucket is configured (ADR-0049). Kept out of
/// [`Pipeline::open`] so that function's future stays small.
async fn open_ocsf(config: &Config) -> anyhow::Result<Option<Arc<OcsfSink>>> {
    let Some(spec) = config.audit_ocsf_store() else {
        return Ok(None);
    };
    let endpoint = config
        .audit_ocsf_s3_endpoint
        .as_deref()
        .or(config.audit_s3_endpoint.as_deref());
    let store = Box::pin(crate::store::open(
        config,
        &spec,
        endpoint,
        config.audit_ocsf_s3_kms_key.clone(),
    ))
    .await?;
    Ok(Some(Arc::new(OcsfSink {
        store,
        prefix: config.audit_ocsf_s3_prefix.clone(),
        writer: config.id.clone(),
    })))
}

impl Pipeline {
    pub async fn open(
        config: &Arc<Config>,
        signer: SignerSlot,
        internal_ca: Vec<u8>,
    ) -> anyhow::Result<Self> {
        let consumers = consumer_names(config);
        let s3 = match config.audit_store() {
            Some(spec) => {
                let store = Box::pin(crate::store::open(
                    config,
                    &spec,
                    config.audit_s3_endpoint.as_deref(),
                    config.audit_s3_kms_key.clone(),
                ))
                .await?;
                Some(
                    S3Sink::with_store(
                        store,
                        config.audit_s3_prefix.clone(),
                        config.id.clone(),
                        signer,
                    )
                    .with_internal_ca(internal_ca),
                )
            }
            None => None,
        };
        let datadog = match (&config.datadog_logs_url, &config.datadog_api_key) {
            (Some(url), Some(key)) => {
                let http = reqwest::Client::builder()
                    .timeout(Duration::from_secs(30))
                    .redirect(reqwest::redirect::Policy::none())
                    .build()?;
                Some(DatadogSink {
                    http,
                    url: url.clone(),
                    api_key: key.clone(),
                    hostname: config.id.clone(),
                    environment: config.environment.clone(),
                })
            }
            (Some(_), None) => anyhow::bail!("--datadog-logs-url needs DD_API_KEY"),
            _ => None,
        };
        let ocsf = Box::pin(open_ocsf(config)).await?;
        // The console store and the OCSF projection are not an audit trail: the
        // OCSF sink may skip a batch (ADR-0049), so something durable must hold it.
        if !consumers.iter().any(|c| matches!(*c, JSONL | S3 | DATADOG)) {
            anyhow::bail!(
                "no audit sink is configured: set --audit-file, a bucket (S3, Cloud Storage, or Blob Storage), or Datadog"
            );
        }
        let mut spool_config = SpoolConfig::new(&config.audit_spool_dir, &consumers);
        spool_config.max_bytes = config.audit_spool_max_bytes;
        let spool = Spool::open(spool_config).with_context(|| {
            format!(
                "opening the audit spool in {}",
                config.audit_spool_dir.display()
            )
        })?;
        spool.start();
        let recordings = match &s3 {
            Some(sink) => RecordingStore::S3(sink.clone()),
            None => RecordingStore::Local(config.recordings_dir.clone()),
        };
        Ok(Self {
            spool,
            recordings,
            s3,
            datadog,
            ocsf,
            config: Arc::clone(config),
            names: consumers.iter().map(|c| (*c).to_owned()).collect(),
            stop: Arc::new(watch::channel(false).0),
            deadline: Arc::new(watch::channel(false).0),
            tasks: Arc::default(),
            fenced: Arc::default(),
            status: Arc::new(
                consumers
                    .iter()
                    .map(|c| ((*c).to_owned(), Arc::default()))
                    .collect(),
            ),
        })
    }

    fn spawn_consumer<F, Fut>(&self, config: ConsumerConfig, send: F)
    where
        F: Fn(Vec<(u64, Vec<u8>)>) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<(), ShipError>> + Send + 'static,
    {
        let status = self.status.get(&config.name).cloned();
        let send = move |batch| {
            let shipping = send(batch);
            let status = status.clone();
            async move {
                let outcome = shipping.await;
                if let Some(status) = &status {
                    status.record(&outcome);
                }
                outcome
            }
        };
        let task = tokio::spawn(run_consumer(
            self.spool.clone(),
            config,
            send,
            self.stop.subscribe(),
            self.deadline.subscribe(),
        ));
        self.tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(task);
    }

    /// The S3 audit sink, if one is configured.
    #[must_use]
    pub fn s3_sink(&self) -> Option<&S3Sink> {
        self.s3.as_ref()
    }

    /// Pause (or resume) shipping to S3. Set when this replica can no longer
    /// confirm that it owns its id: another process may be about to write the
    /// same manifest chain.
    pub fn set_fenced(&self, fenced: bool) {
        self.fenced
            .store(fenced, std::sync::atomic::Ordering::SeqCst);
    }

    /// Whether S3 shipping is paused.
    #[must_use]
    pub fn is_fenced(&self) -> bool {
        self.fenced.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The consumers this replica runs and how each is doing, in a stable order.
    #[must_use]
    pub fn sink_snapshots(&self) -> Vec<(String, SinkSnapshot)> {
        use std::sync::atomic::Ordering::Relaxed;
        self.names
            .iter()
            .map(|name| {
                let status = self.status.get(name);
                let last_ok = status.map_or(0, |s| s.last_ok_unix.load(Relaxed));
                (
                    name.clone(),
                    SinkSnapshot {
                        pending: self.spool.pending(name),
                        last_ok_unix: (last_ok > 0).then_some(last_ok),
                        errors: status.map_or(0, |s| s.errors.load(Relaxed)),
                    },
                )
            })
            .collect()
    }

    /// Start every configured sink. They run until [`Pipeline::drain`].
    pub fn start_sinks(&self, db: &crate::db::Db) {
        let db = db.clone();
        self.spawn_consumer(
            ConsumerConfig {
                name: CONSOLE.into(),
                batch_max: 500,
                batch_max_bytes: usize::MAX,
                linger: Duration::from_millis(200),
            },
            move |batch| project(db.clone(), batch),
        );
        if let Some(path) = self.config.audit_file.clone() {
            let consumer = ConsumerConfig {
                name: JSONL.into(),
                batch_max: 500,
                batch_max_bytes: usize::MAX,
                linger: Duration::ZERO,
            };
            self.spawn_consumer(consumer, move |batch| write_jsonl(path.clone(), batch));
        }
        if let Some(sink) = self.s3.clone() {
            let consumer = ConsumerConfig {
                name: S3.into(),
                batch_max: 10_000,
                batch_max_bytes: usize::MAX,
                linger: self.config.audit_s3_flush,
            };
            let fenced = Arc::clone(&self.fenced);
            self.spawn_consumer(consumer, move |batch| {
                let (sink, fenced) = (sink.clone(), Arc::clone(&fenced));
                async move {
                    // Events stay in the spool while fenced: nothing is lost,
                    // and the S3 chain is not written by two processes.
                    check_fence(&fenced)?;
                    sink.ship(batch).await
                }
            });
        }
        if let Some(sink) = self.datadog.clone() {
            let consumer = ConsumerConfig {
                name: DATADOG.into(),
                batch_max: 1000,
                batch_max_bytes: usize::MAX,
                linger: Duration::from_secs(1),
            };
            self.spawn_consumer(consumer, move |batch| {
                let sink = sink.clone();
                async move { sink.ship(batch).await }
            });
        }
        if let Some(sink) = self.ocsf.clone() {
            let consumer = ConsumerConfig {
                name: OCSF.into(),
                batch_max: 1000,
                batch_max_bytes: usize::MAX,
                linger: self.config.audit_ocsf_s3_flush,
            };
            let spool = self.spool.clone();
            let names = Arc::clone(&self.names);
            let max_lag = self.config.audit_ocsf_max_lag_bytes;
            self.spawn_consumer(consumer, move |batch| {
                let (sink, spool, names) = (sink.clone(), spool.clone(), Arc::clone(&names));
                async move {
                    let count = batch.len() as u64;
                    match sink.ship(batch).await {
                        Err(ShipError::Retry(why)) if ocsf_may_skip(&spool, &names, max_lag) => {
                            metrics::counter!("limen_audit_ocsf_skipped_total").increment(count);
                            tracing::error!(%why, skipped = count, "the OCSF sink is failing and holding the audit spool back; skipping this batch (it is still in the audit trail)");
                            Ok(())
                        }
                        other => other,
                    }
                }
            });
        }
    }

    /// Ship what is spooled to every sink, then stop them. Gives up on any
    /// sink still behind, abandoning its in-flight send, so the call takes
    /// at most `deadline` in all (a short grace for consumers to notice is
    /// taken from the end of it).
    pub async fn drain(&self, deadline: Duration) -> DrainReport {
        let _ = self.stop.send(true);
        let mut tasks = std::mem::take(
            &mut *self
                .tasks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        let grace = DEADLINE_GRACE.min(deadline / 10);
        if tokio::time::timeout(deadline.saturating_sub(grace), all_done(&mut tasks))
            .await
            .is_err()
        {
            tracing::warn!("audit drain deadline reached; giving up on the remaining records");
            let _ = self.deadline.send(true);
            // Handles that finished must not be polled again.
            tasks.retain(|t| !t.is_finished());
            if tokio::time::timeout(grace, all_done(&mut tasks))
                .await
                .is_err()
            {
                for t in &tasks {
                    t.abort();
                }
            }
        }
        let pending = self
            .names
            .iter()
            .map(|n| (n.clone(), self.spool.pending(n)))
            .collect();
        DrainReport { pending }
    }
}

/// Project session events into the database for the console. A batch that
/// can't be read is skipped (it's still in every other sink); a database
/// error is retried.
///
/// An event the database refuses for its content (SQLSTATE class 22, data
/// exception) would be refused on every retry, and the console consumer would
/// hold the spool until it filled and audit failed closed. So when a batch
/// fails that way, its events are projected one at a time and the ones refused
/// for their content are skipped: the console misses them, the audit trail
/// does not.
async fn project(db: crate::db::Db, batch: Vec<(u64, Vec<u8>)>) -> Result<(), ShipError> {
    let events: Vec<(u64, limen_audit::Event)> = batch
        .iter()
        .filter_map(|(seq, line)| {
            serde_json::from_slice(line)
                .map_err(|e| tracing::warn!(seq, error = %e, "skipping an unreadable audit event"))
                .ok()
                .map(|e| (*seq, e))
        })
        .collect();
    let retry = |e: sqlx::Error| ShipError::Retry(format!("projecting sessions: {e}"));
    let all: Vec<limen_audit::Event> = events.iter().map(|(_, e)| e.clone()).collect();
    match crate::console::store::project_events(&db, &all).await {
        Ok(()) => return Ok(()),
        Err(e) if !is_data_exception(&e) => return Err(retry(e)),
        Err(e) => {
            tracing::warn!(error = %e, "a batch of audit events was refused for its content; projecting them one at a time");
        }
    }
    for (seq, event) in &events {
        match crate::console::store::project_events(&db, std::slice::from_ref(event)).await {
            Ok(()) => {}
            Err(e) if is_data_exception(&e) => {
                metrics::counter!("limen_console_projection_skipped_total").increment(1);
                tracing::error!(seq, event_id = %event.event_id, error = %e, "the console can't store this audit event; skipping it (it is still in the audit trail)");
            }
            Err(e) => return Err(retry(e)),
        }
    }
    Ok(())
}

/// Whether the database refused a statement for the data it was given, which
/// no retry can change.
fn is_data_exception(e: &sqlx::Error) -> bool {
    matches!(e, sqlx::Error::Database(d) if d.code().is_some_and(|c| c.starts_with("22")))
}

async fn write_jsonl(path: PathBuf, batch: Vec<(u64, Vec<u8>)>) -> Result<(), ShipError> {
    let fail = |e: std::io::Error| ShipError::Retry(format!("{}: {e}", path.display()));
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await.map_err(fail)?;
    }
    let mut file = tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .await
        .map_err(fail)?;
    let mut buf = Vec::new();
    for (_, line) in batch {
        buf.extend_from_slice(&line);
        buf.push(b'\n');
    }
    file.write_all(&buf).await.map_err(fail)?;
    // tokio's `write_all` returns once the last chunk is handed to a blocking
    // task; `sync_data` waits for that write but drops its error (ENOSPC,
    // EIO). `flush` is what reports it, so the spool offset isn't committed
    // for a batch that never reached the file.
    file.flush().await.map_err(fail)?;
    file.sync_data().await.map_err(fail)
}

#[cfg(test)]
mod fence_tests {
    use std::sync::atomic::AtomicBool;

    use super::check_fence;

    #[test]
    fn a_fenced_replica_ships_nothing_to_s3_and_resumes_when_unfenced() {
        let fenced = AtomicBool::new(false);
        assert!(check_fence(&fenced).is_ok());
        fenced.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(check_fence(&fenced).is_err(), "retry, never drop");
        fenced.store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(check_fence(&fenced).is_ok());
    }
}

#[cfg(test)]
mod status_tests {
    use super::*;

    #[test]
    fn a_sink_status_counts_failures_and_remembers_the_last_success() {
        let status = SinkStatus::default();
        assert_eq!(
            status
                .last_ok_unix
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
        status.record(&Err(ShipError::Retry("down".into())));
        status.record(&Err(ShipError::Retry("down".into())));
        assert_eq!(status.errors.load(std::sync::atomic::Ordering::Relaxed), 2);
        assert_eq!(
            status
                .last_ok_unix
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
        status.record(&Ok(()));
        assert!(
            status
                .last_ok_unix
                .load(std::sync::atomic::Ordering::Relaxed)
                > 0
        );
        // A success does not clear the count: it is failures since the process started.
        assert_eq!(status.errors.load(std::sync::atomic::Ordering::Relaxed), 2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn spool_with(dir: &std::path::Path, names: &[&str], records: usize) -> Spool {
        let mut c = SpoolConfig::new(dir, names);
        c.fsync_interval = Duration::from_millis(2);
        c.segment_bytes = 256;
        let spool = Spool::open(c).expect("open");
        spool.start();
        for i in 0..records {
            spool.append(&[b'x'; 100]).await.expect("append");
            let _ = i;
        }
        spool
    }

    fn names(all: &[&str]) -> Vec<String> {
        all.iter().map(|n| (*n).to_owned()).collect()
    }

    #[tokio::test]
    async fn ocsf_skips_only_when_it_is_the_slowest_and_the_spool_is_over_the_bound() {
        let dir = tempfile::tempdir().expect("dir");
        let all = [CONSOLE, S3, OCSF];
        let spool = spool_with(dir.path(), &all, 20).await;
        let names = names(&all);
        // Everyone is equally behind: skipping would free nothing (S3 holds the
        // same segments), so it must not skip.
        assert!(spool.used_bytes() > 1000);
        assert!(!ocsf_may_skip(&spool, &names, 1000));
        // The others catch up a little; OCSF alone is furthest behind.
        spool.commit(CONSOLE, 20).expect("commit");
        spool.commit(S3, 10).expect("commit");
        assert!(ocsf_may_skip(&spool, &names, 500));
        // Under the bound, never skip.
        assert!(!ocsf_may_skip(&spool, &names, u64::MAX));
        // S3 is as far behind as OCSF again: a tie is not "slowest".
        let dir2 = tempfile::tempdir().expect("dir");
        let spool2 = spool_with(dir2.path(), &all, 20).await;
        spool2.commit(CONSOLE, 20).expect("commit");
        spool2.commit(S3, 5).expect("commit");
        spool2.commit(OCSF, 5).expect("commit");
        assert!(!ocsf_may_skip(&spool2, &names, 1));
        // S3 is further behind than OCSF: OCSF is not what holds the spool.
        spool2.commit(OCSF, 15).expect("commit");
        assert!(!ocsf_may_skip(&spool2, &names, 1));
    }

    /// The local audit file gets one line per event, in order, and a later
    /// batch is appended rather than replacing the earlier one.
    #[tokio::test]
    async fn the_audit_file_appends_one_line_per_event() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("audit/events.jsonl");
        write_jsonl(
            path.clone(),
            vec![(0, b"{\"a\":1}".to_vec()), (1, b"{\"b\":2}".to_vec())],
        )
        .await
        .expect("first batch");
        write_jsonl(path.clone(), vec![(2, b"{\"c\":3}".to_vec())])
            .await
            .expect("second batch");
        let text = std::fs::read_to_string(&path).expect("read");
        assert_eq!(text, "{\"a\":1}\n{\"b\":2}\n{\"c\":3}\n");
    }

    /// A batch the disk refuses (ENOSPC) must be an error, so the consumer
    /// retries and the spool offset is not committed for events that never
    /// reached the file. tokio hands the write to a blocking task, and
    /// `sync_data` alone would drop its error.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_full_disk_is_an_error_so_the_batch_is_not_committed() {
        let full = PathBuf::from("/dev/full");
        let result = write_jsonl(full, vec![(0, b"{\"a\":1}".to_vec())]).await;
        match result {
            // The write's own ENOSPC, not a later error from `sync_data`
            // (which fails on `/dev/full` for another reason).
            Err(ShipError::Retry(why)) => {
                assert!(why.starts_with("/dev/full: "), "{why}");
                assert!(why.ends_with("(os error 28)"), "ENOSPC, saw {why}");
            }
            Ok(()) => panic!("a write to a full disk reported success"),
        }
    }
}
