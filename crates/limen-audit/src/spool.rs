//! A durable, local, append-only log of audit events (ADR-0009).
//!
//! Records are numbered from 0 and stored in segment files named after the
//! number of their first record. Each record is
//!
//! ```text
//! u32 length (big-endian) | u32 CRC-32 of the payload | payload
//! ```
//!
//! `append` returns only once the record is on disk: appends are written
//! immediately and fsynced in groups (an append starts a sync at once, and
//! appends that arrive during it share the next; `fsync_interval` is a
//! backstop), so many concurrent appends share one fsync. Each consumer (a shipper to the
//! control plane, S3, or Datadog) has a durable offset. A segment is deleted
//! once every consumer has moved past it.
//!
//! On open, a torn write at the end of the last segment (a crash mid-append)
//! is truncated. Earlier corruption is an error: we never skip records silently.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{Notify, watch};

const HEADER: u64 = 8;
/// A segment remembers where every `MARK_EVERY`th record starts, so a read
/// seeks near its first record instead of scanning the segment from the start.
const MARK_EVERY: u64 = 64;
const READ_BUFFER: usize = 64 * 1024;
/// How long the flusher sleeps when nobody wakes it. Every append does, so this
/// only bounds how long a mistake there could go unnoticed.
const FLUSH_BACKSTOP: Duration = Duration::from_secs(1);
/// A single event is small; refuse anything absurd.
pub const MAX_RECORD: usize = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct SpoolConfig {
    pub dir: PathBuf,
    /// Roll to a new segment after this many bytes.
    pub segment_bytes: u64,
    /// Refuse appends once the spool holds this many bytes (ADR-0009: fail
    /// closed, or degrade, at the emitter).
    pub max_bytes: u64,
    /// How soon to try again when a group could not be synced.
    pub fsync_interval: Duration,
    /// Consumers that must read every record before it can be deleted.
    pub consumers: Vec<String>,
    /// Refuse to open when the filesystem can't take the advisory lock
    /// (some NFS). Off by default: a replica, proxy, or worker warns and runs
    /// unlocked; a tool that relies on the lock as a guard turns it on.
    pub require_lock: bool,
}

impl SpoolConfig {
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>, consumers: &[&str]) -> Self {
        Self {
            dir: dir.into(),
            segment_bytes: 16 * 1024 * 1024,
            max_bytes: 1024 * 1024 * 1024,
            fsync_interval: Duration::from_millis(10),
            consumers: consumers.iter().map(|c| (*c).to_owned()).collect(),
            require_lock: false,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SpoolError {
    #[error("spool I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("spool is full ({used} of {max} bytes)")]
    Full { used: u64, max: u64 },
    #[error("record of {0} bytes exceeds the limit")]
    TooLarge(usize),
    #[error("empty records are not allowed")]
    Empty,
    #[error("spool corrupt in {segment}: {reason}")]
    Corrupt { segment: String, reason: String },
    #[error("unknown consumer {0:?}")]
    UnknownConsumer(String),
    #[error("spool closed")]
    Closed,
    /// An fsync failed. The kernel may have dropped the pages it could not
    /// write and report success on the next try, so nothing after this can
    /// be called durable. Restart: opening re-reads what is really on disk.
    #[error("spool unusable after a failed fsync ({0}); restart to recover from disk")]
    Broken(String),
    #[error("another process has the spool at {0} open")]
    Locked(String),
}

#[derive(Debug)]
struct Segment {
    first: u64,
    /// Number of records in it.
    count: u64,
    bytes: u64,
    path: PathBuf,
    /// Byte offset of record `first + i * MARK_EVERY`, for each `i`.
    marks: Vec<u64>,
}

/// Where each [`MARK_EVERY`]th of `records`, laid out one after another from
/// the start of a segment, begins.
fn marks_of(records: &[Vec<u8>]) -> Vec<u64> {
    let mut marks = Vec::new();
    let mut pos = 0;
    for (i, r) in records.iter().enumerate() {
        if (i as u64).is_multiple_of(MARK_EVERY) {
            marks.push(pos);
        }
        pos += HEADER + r.len() as u64;
    }
    marks
}

#[derive(Debug)]
struct State {
    segments: Vec<Segment>,
    active: File,
    /// Next record number to assign.
    next: u64,
    /// Records written but maybe not yet fsynced: `written` up to `next`.
    dirty: bool,
    offsets: BTreeMap<String, u64>,
}

#[derive(Debug, Clone)]
pub struct Spool {
    config: Arc<SpoolConfig>,
    state: Arc<Mutex<State>>,
    /// Held while a consumer's offset is made durable. Taken before `state`,
    /// never while holding it.
    committing: Arc<Mutex<()>>,
    /// Holds the advisory lock on `<dir>/lock` for as long as any clone lives.
    /// (The background flusher's copy has none, so it never outlives the callers' hold.)
    #[allow(dead_code)] // held for its Drop
    dir_lock: Option<Arc<File>>,
    /// Everything below this record number is durable.
    synced: watch::Sender<u64>,
    /// Woken on every durable append, for consumers tailing the spool.
    pub(crate) appended: Arc<Notify>,
    /// Woken by an append, so the flusher syncs at once instead of at the
    /// next tick.
    dirty: Arc<Notify>,
    /// Set once an fsync fails, and never cleared (see [`SpoolError::Broken`]).
    broken: watch::Sender<Option<String>>,
    /// Test hook: make the next fsyncs fail.
    #[cfg(test)]
    fail_sync: Arc<std::sync::atomic::AtomicBool>,
}

fn segment_name(first: u64) -> String {
    format!("{first:020}.log")
}

fn corrupt(path: &Path, reason: impl Into<String>) -> SpoolError {
    SpoolError::Corrupt {
        segment: path.display().to_string(),
        reason: reason.into(),
    }
}

/// Read records from `file` starting at its current position. Returns the
/// payloads and the byte offset just past the last complete, valid record.
fn scan(
    file: &mut File,
    path: &Path,
    limit: Option<u64>,
) -> Result<(Vec<Vec<u8>>, u64, bool), SpoolError> {
    let mut records = Vec::new();
    let mut pos = file.stream_position()?;
    let len = file.metadata()?.len();
    let mut torn = false;
    // Two small reads a record otherwise.
    let mut file = BufReader::with_capacity(READ_BUFFER, file);
    while pos < len && limit.is_none_or(|l| (records.len() as u64) < l) {
        if len - pos < HEADER {
            torn = true;
            break;
        }
        // At least a header's worth of bytes is on disk, so a failed read is
        // an I/O error, not a torn write: calling it torn would truncate
        // records that were synced and acknowledged.
        let mut header = [0u8; 8];
        file.read_exact(&mut header)?;
        let size = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
        let crc = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
        if size == 0 || size > MAX_RECORD {
            // A writer never produces either, and a crash leaves a prefix of
            // a valid record, so this is not a torn write. The exception is
            // a zero-filled tail, which some filesystems leave after a crash
            // (and which would otherwise parse as an empty record).
            let mut rest = Vec::new();
            file.read_to_end(&mut rest)?;
            if header.iter().chain(&rest).all(|b| *b == 0) {
                torn = true;
                break;
            }
            return Err(corrupt(path, "invalid record length"));
        }
        if len - pos - HEADER < size as u64 {
            torn = true;
            break;
        }
        let mut payload = vec![0u8; size];
        file.read_exact(&mut payload)?;
        if crc32fast::hash(&payload) != crc {
            // A complete record with more bytes after it is not a torn write
            // (a crash leaves the damage at the very end). Treating it as one
            // would silently discard the valid records that follow.
            if pos + HEADER + (size as u64) < len {
                // Unless only zeros follow: a crash can persist a record's
                // first page and leave the pages after it zero-filled, which
                // damages the record and pads the file past it.
                let mut rest = Vec::new();
                file.read_to_end(&mut rest)?;
                if rest.iter().all(|b| *b == 0) {
                    torn = true;
                    break;
                }
                return Err(corrupt(
                    path,
                    "checksum mismatch before the end of the segment",
                ));
            }
            torn = true;
            break;
        }
        pos += HEADER + size as u64;
        records.push(payload);
    }
    // The caller decides whether a bad tail is a crash artifact or corruption.
    Ok((records, pos, torn))
}

/// Whether the filesystem can't do advisory locks at all (as opposed to
/// someone else holding the lock). NFS without a lock manager gives `ENOLCK`.
fn lock_unsupported(e: &std::io::Error) -> bool {
    const ENOLCK: i32 = if cfg!(target_os = "linux") { 37 } else { 77 };
    e.kind() == std::io::ErrorKind::Unsupported || e.raw_os_error() == Some(ENOLCK)
}

/// What to do with the result of taking the spool's lock.
fn lock_outcome(
    taken: Result<(), std::fs::TryLockError>,
    config: &SpoolConfig,
) -> Result<(), SpoolError> {
    match taken {
        Ok(()) => Ok(()),
        Err(std::fs::TryLockError::WouldBlock) => {
            Err(SpoolError::Locked(config.dir.display().to_string()))
        }
        Err(std::fs::TryLockError::Error(e)) if lock_unsupported(&e) && !config.require_lock => {
            tracing::warn!(
                dir = %config.dir.display(),
                error = %e,
                "SPOOL NOT LOCKED: this filesystem does not support advisory locks; \
                 make sure no other process (such as limen-spool-adopt) opens this spool"
            );
            Ok(())
        }
        Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

impl Spool {
    /// Open (or create) the spool, recovering from a crash mid-append.
    pub fn open(config: SpoolConfig) -> Result<Self, SpoolError> {
        let seg_dir = config.dir.join("segments");
        let off_dir = config.dir.join("offsets");
        std::fs::create_dir_all(&seg_dir)?;
        std::fs::create_dir_all(&off_dir)?;

        // One process per spool: a second opener (say an operator adopting a
        // volume a replica still uses) would truncate and race the writer.
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(config.dir.join("lock"))?;
        lock_outcome(lock.try_lock(), &config)?;

        let mut firsts: Vec<u64> = std::fs::read_dir(&seg_dir)?
            .filter_map(Result::ok)
            .filter_map(|e| e.file_name().to_str()?.strip_suffix(".log")?.parse().ok())
            .collect();
        firsts.sort_unstable();

        let mut segments = Vec::new();
        for (i, first) in firsts.iter().enumerate() {
            let path = seg_dir.join(segment_name(*first));
            let mut file = File::open(&path)?;
            let (records, valid_end, torn) = scan(&mut file, &path, None)?;
            let is_last = i + 1 == firsts.len();
            if torn {
                if !is_last {
                    return Err(corrupt(&path, "invalid record before the last segment"));
                }
                // A crash mid-append: drop the partial record. (A CRC failure
                // in the last segment is treated the same way; it can't be
                // told apart from a torn write, so it's logged loudly.)
                let dropped = file.metadata()?.len() - valid_end;
                tracing::warn!(segment = %path.display(), valid_end, dropped_bytes = dropped, "truncating a torn record at the end of the spool");
                OpenOptions::new()
                    .write(true)
                    .open(&path)?
                    .set_len(valid_end)?;
            }
            if let Some(prev) = segments.last()
                && Self::end(prev) != *first
            {
                return Err(corrupt(&path, "gap between segments"));
            }
            segments.push(Segment {
                first: *first,
                count: records.len() as u64,
                bytes: valid_end,
                path,
                marks: marks_of(&records),
            });
        }

        let next = segments.last().map_or(0, Self::end);
        if segments
            .last()
            .is_none_or(|s| s.bytes >= config.segment_bytes)
        {
            let path = seg_dir.join(segment_name(next));
            File::create(&path)?.sync_all()?;
            sync_dir(&seg_dir)?;
            segments.push(Segment {
                first: next,
                count: 0,
                bytes: 0,
                path,
                marks: Vec::new(),
            });
        }
        let active_path = &segments
            .last()
            .ok_or_else(|| corrupt(&seg_dir, "no segments"))?
            .path;
        let active = OpenOptions::new().append(true).open(active_path)?;

        let mut offsets = BTreeMap::new();
        let oldest = segments.first().map_or(0, |s| s.first);
        for consumer in &config.consumers {
            let path = off_dir.join(consumer);
            let offset = match std::fs::read_to_string(&path) {
                Ok(s) => s.trim().parse().map_err(|_| corrupt(&path, "bad offset"))?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => oldest,
                Err(e) => return Err(e.into()),
            };
            // A consumer added later starts at the oldest retained record.
            offsets.insert(consumer.clone(), offset.clamp(oldest, next));
        }

        let (synced, _) = watch::channel(next);
        let spool = Self {
            config: Arc::new(config),
            state: Arc::new(Mutex::new(State {
                segments,
                active,
                next,
                dirty: false,
                offsets,
            })),
            committing: Arc::default(),
            dir_lock: Some(Arc::new(lock)),
            synced,
            appended: Arc::new(Notify::new()),
            dirty: Arc::new(Notify::new()),
            broken: watch::channel(None).0,
            #[cfg(test)]
            fail_sync: Arc::default(),
        };
        Ok(spool)
    }

    fn end(s: &Segment) -> u64 {
        s.first + s.count
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Start the group-commit flusher. Call once, inside a tokio runtime.
    pub fn start(&self) {
        let mut spool = self.clone();
        spool.dir_lock = None;
        tokio::spawn(async move {
            // An append wakes the flusher, which syncs right away; appends
            // that land during that sync form the next group. So a lone
            // append waits for one fsync, not for a timer, and a burst still
            // shares fsyncs.
            let mut wait = FLUSH_BACKSTOP;
            loop {
                tokio::select! {
                    () = spool.dirty.notified() => {}
                    () = tokio::time::sleep(wait) => {}
                }
                wait = FLUSH_BACKSTOP;
                match spool.flush().await {
                    Ok(()) => {}
                    // `mark_broken` has logged it once; only a restart clears
                    // it, so retrying every tick would only repeat the log.
                    Err(SpoolError::Broken(_)) => break,
                    Err(e) => {
                        tracing::error!(error = %e, "spool fsync failed");
                        wait = spool.config.fsync_interval;
                    }
                }
            }
        });
    }

    /// Whether an fsync has failed. Only a restart clears it, so a health
    /// check should report it.
    #[must_use]
    pub fn is_broken(&self) -> bool {
        self.broken.borrow().is_some()
    }

    /// The error to return once an fsync has failed, if one has.
    fn check_broken(&self) -> Result<(), SpoolError> {
        match &*self.broken.borrow() {
            Some(why) => Err(SpoolError::Broken(why.clone())),
            None => Ok(()),
        }
    }

    /// Record a failed fsync and wake every append waiting on one.
    fn mark_broken(&self, e: &std::io::Error) -> SpoolError {
        tracing::error!(error = %e, "spool write or fsync failed; refusing appends until restart");
        let why = e.to_string();
        self.broken.send_replace(Some(why.clone()));
        SpoolError::Broken(why)
    }

    /// `sync_data` on `file`, or the test hook's failure.
    #[cfg_attr(not(test), allow(clippy::unused_self))] // `self` is only for the test hook
    fn sync(&self, file: &File) -> std::io::Result<()> {
        #[cfg(test)]
        if self.fail_sync.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(std::io::Error::other("injected fsync failure"));
        }
        file.sync_data()
    }

    /// fsync whatever has been written, and publish the new durable point.
    pub async fn flush(&self) -> Result<(), SpoolError> {
        self.check_broken()?;
        let (file, upto) = {
            let mut st = self.lock();
            if !st.dirty {
                return Ok(());
            }
            let file = st.active.try_clone()?;
            st.dirty = false;
            (file, st.next)
        };
        let this = self.clone();
        let synced = tokio::task::spawn_blocking(move || this.sync(&file))
            .await
            .map_err(|e| SpoolError::Io(std::io::Error::other(e)))?;
        if let Err(e) = synced {
            return Err(self.mark_broken(&e));
        }
        self.synced.send_if_modified(|v| {
            let changed = upto > *v;
            *v = (*v).max(upto);
            changed
        });
        self.appended.notify_waiters();
        Ok(())
    }

    /// Append a record and wait until it's durable. Returns its number.
    pub async fn append(&self, payload: &[u8]) -> Result<u64, SpoolError> {
        if payload.is_empty() {
            return Err(SpoolError::Empty);
        }
        if payload.len() > MAX_RECORD {
            return Err(SpoolError::TooLarge(payload.len()));
        }
        self.check_broken()?;
        let index = {
            let mut st = self.lock();
            let mut used: u64 = st.segments.iter().map(|s| s.bytes).sum();
            let need = HEADER + payload.len() as u64;
            // Commits never delete the active segment, so a spool whose
            // segments are larger than its limit could fill with records
            // every consumer has shipped and refuse appends for good. When
            // everything is shipped, close that segment and delete it.
            if used + need > self.config.max_bytes
                && st.segments.last().is_some_and(|s| s.bytes > 0)
                && st.offsets.values().all(|o| *o >= st.next)
            {
                self.roll(&mut st).map_err(|e| match e {
                    SpoolError::Io(io) => self.mark_broken(&io),
                    other => other,
                })?;
                let next = st.next;
                Self::delete_shipped(&mut st, next);
                used = st.segments.iter().map(|s| s.bytes).sum();
            }
            if used + need > self.config.max_bytes {
                return Err(SpoolError::Full {
                    used,
                    max: self.config.max_bytes,
                });
            }
            let mut buf = Vec::with_capacity(payload.len() + 8);
            buf.extend_from_slice(
                &u32::try_from(payload.len())
                    .unwrap_or(u32::MAX)
                    .to_be_bytes(),
            );
            buf.extend_from_slice(&crc32fast::hash(payload).to_be_bytes());
            buf.extend_from_slice(payload);
            // A failed write (a full disk can leave part of the record behind)
            // breaks the spool: later appends would land after the partial
            // bytes and make the segment unreadable mid-file. A restart
            // truncates the torn tail, as after a crash.
            if let Err(e) = st.active.write_all(&buf) {
                return Err(self.mark_broken(&e));
            }
            let index = st.next;
            st.next += 1;
            st.dirty = true;
            let seg = st.segments.last_mut().ok_or(SpoolError::Closed)?;
            if seg.count.is_multiple_of(MARK_EVERY) {
                seg.marks.push(seg.bytes);
            }
            seg.count += 1;
            seg.bytes += buf.len() as u64;
            if seg.bytes >= self.config.segment_bytes {
                self.roll(&mut st).map_err(|e| match e {
                    SpoolError::Io(io) => self.mark_broken(&io),
                    other => other,
                })?;
            }
            index
        };
        self.dirty.notify_one();
        let mut synced = self.synced.subscribe();
        let mut broken = self.broken.subscribe();
        // Durable wins over broken: a record the last good fsync covered
        // stays acknowledged.
        tokio::select! {
            biased;
            r = async { synced.wait_for(|s| *s > index).await.map(|_| ()) } => {
                r.map_err(|_| SpoolError::Closed)?;
            }
            r = async { broken.wait_for(Option::is_some).await.map(|_| ()) } => {
                r.map_err(|_| SpoolError::Closed)?;
                return Err(self.check_broken().expect_err("set before it fired"));
            }
        }
        Ok(index)
    }

    /// Close the active segment (fsynced) and start a new one.
    fn roll(&self, st: &mut State) -> Result<(), SpoolError> {
        self.sync(&st.active)?;
        let next = st.next;
        let path = self.config.dir.join("segments").join(segment_name(next));
        let file = OpenOptions::new()
            .create_new(true)
            .append(true)
            .open(&path)?;
        file.sync_all()?;
        sync_dir(&self.config.dir.join("segments"))?;
        st.active = file;
        st.segments.push(Segment {
            first: next,
            count: 0,
            bytes: 0,
            path,
            marks: Vec::new(),
        });
        // Everything in the old segment is durable now.
        self.synced.send_if_modified(|v| {
            let changed = next > *v;
            *v = (*v).max(next);
            changed
        });
        Ok(())
    }

    /// Up to `max` durable records for `consumer`, starting at its offset.
    pub fn read(&self, consumer: &str, max: usize) -> Result<Vec<(u64, Vec<u8>)>, SpoolError> {
        let start = *self
            .lock()
            .offsets
            .get(consumer)
            .ok_or_else(|| SpoolError::UnknownConsumer(consumer.to_owned()))?;
        self.read_from(start, max)
    }

    /// Up to `max` durable records starting at record `start` (or at the
    /// oldest retained record, if `start` was already deleted).
    ///
    /// Reads only the records it returns (from the nearest mark before
    /// `start`), and without holding the lock appends need: reading a whole
    /// segment under it for every batch slowed every append behind it.
    pub fn read_from(&self, start: u64, max: usize) -> Result<Vec<(u64, Vec<u8>)>, SpoolError> {
        // A segment can be deleted between planning and reading, once every
        // consumer has passed it; planning again then skips it.
        let mut attempts = 0;
        loop {
            match self.read_planned(start, max) {
                Err(SpoolError::Io(e))
                    if e.kind() == std::io::ErrorKind::NotFound && attempts < 3 =>
                {
                    attempts += 1;
                }
                other => return other,
            }
        }
    }

    fn read_planned(&self, start: u64, max: usize) -> Result<Vec<(u64, Vec<u8>)>, SpoolError> {
        struct Part {
            path: PathBuf,
            /// Record number at `pos`.
            index: u64,
            pos: u64,
            /// Records to read past before the first one wanted.
            skip: u64,
            want: u64,
        }
        let synced = *self.synced.borrow();
        let plan = {
            let st = self.lock();
            let mut left = max as u64;
            let mut plan = Vec::new();
            for seg in &st.segments {
                let end = Self::end(seg).min(synced);
                let from = start.max(seg.first);
                if left == 0 || from >= end {
                    continue;
                }
                let mark = (from - seg.first) / MARK_EVERY;
                let pos = *usize::try_from(mark)
                    .ok()
                    .and_then(|m| seg.marks.get(m))
                    .ok_or_else(|| corrupt(&seg.path, "no mark for a record it holds"))?;
                let index = seg.first + mark * MARK_EVERY;
                let want = (end - from).min(left);
                left -= want;
                plan.push(Part {
                    path: seg.path.clone(),
                    index,
                    pos,
                    skip: from - index,
                    want,
                });
            }
            plan
        };
        let mut out = Vec::new();
        for part in plan {
            let mut file = File::open(&part.path)?;
            file.seek(std::io::SeekFrom::Start(part.pos))?;
            let need = part.skip + part.want;
            let (records, _, _) = scan(&mut file, &part.path, Some(need))?;
            // Everything below `synced` was fsynced, so a segment that now
            // holds fewer records was damaged after the fact. Returning what
            // is left would leave a gap that a consumer commits past.
            if records.len() as u64 != need {
                return Err(corrupt(
                    &part.path,
                    "segment holds fewer records than were written to it",
                ));
            }
            #[allow(clippy::cast_possible_truncation)] // at most `max` records
            let skip = part.skip as usize;
            for (i, payload) in records.into_iter().enumerate().skip(skip) {
                out.push((part.index + i as u64, payload));
            }
        }
        Ok(out)
    }

    /// Record that `consumer` has durably handled every record below `upto`,
    /// then delete segments no consumer needs.
    ///
    /// The offset is synced without holding the lock appends need: an fsync
    /// under it stalled every append, and with it every audited action.
    pub fn commit(&self, consumer: &str, upto: u64) -> Result<(), SpoolError> {
        let _one_at_a_time = self
            .committing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let upto = {
            let st = self.lock();
            let current = *st
                .offsets
                .get(consumer)
                .ok_or_else(|| SpoolError::UnknownConsumer(consumer.to_owned()))?;
            if upto <= current {
                return Ok(());
            }
            upto.min(st.next)
        };
        let path = self.config.dir.join("offsets").join(consumer);
        let tmp = path.with_extension("tmp");
        let mut f = File::create(&tmp)?;
        f.write_all(upto.to_string().as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, &path)?;
        let mut st = self.lock();
        st.offsets.insert(consumer.to_owned(), upto);

        let min = st.offsets.values().copied().min().unwrap_or(upto);
        Self::delete_shipped(&mut st, min);
        Ok(())
    }

    /// Delete the closed segments that hold only records below `min`.
    fn delete_shipped(st: &mut State, min: u64) {
        // The offset is durable now, so a segment that can't be deleted is
        // not a failed commit (the caller would ship the batch again). It
        // stays listed, so `used_bytes` still counts it and the next commit
        // tries again.
        while st.segments.len() > 1 && Self::end(&st.segments[0]) <= min {
            match std::fs::remove_file(&st.segments[0].path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        segment = %st.segments[0].path.display(),
                        "could not delete a shipped spool segment; will retry"
                    );
                    break;
                }
            }
            st.segments.remove(0);
        }
    }

    /// The first record some consumer has not yet handled: everything from
    /// here on is unshipped somewhere.
    #[must_use]
    pub fn min_offset(&self) -> u64 {
        let st = self.lock();
        st.offsets.values().copied().min().unwrap_or(st.next)
    }

    /// [`commit`](Self::commit) `upto` for every consumer (those already
    /// past it stay where they are).
    pub fn commit_all(&self, upto: u64) -> Result<(), SpoolError> {
        for consumer in &self.config.consumers {
            self.commit(consumer, upto)?;
        }
        Ok(())
    }

    /// Wait until there may be new durable records, or `timeout` passes.
    pub async fn wait_for_data(&self, timeout: Duration) {
        let _ = tokio::time::timeout(timeout, self.appended.notified()).await;
    }

    /// Records waiting for `consumer`.
    #[must_use]
    pub fn pending(&self, consumer: &str) -> u64 {
        let st = self.lock();
        st.offsets
            .get(consumer)
            .map_or(0, |o| st.next.saturating_sub(*o))
    }

    /// Bytes on disk.
    #[must_use]
    pub fn used_bytes(&self) -> u64 {
        self.lock().segments.iter().map(|s| s.bytes).sum()
    }

    #[must_use]
    pub fn config(&self) -> &SpoolConfig {
        &self.config
    }
}

fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A write that fails (a full disk can leave a partial record) must break
    /// the spool, not return an error and let the next record land after the
    /// damage.
    #[tokio::test]
    async fn a_failed_write_breaks_the_spool() {
        let dir = tempfile::tempdir().expect("dir");
        let spool = Spool::open(config(dir.path())).expect("open");
        spool.start();
        spool.append(b"before").await.expect("append");
        let segment = std::fs::read_dir(dir.path().join("segments"))
            .expect("ls")
            .next()
            .expect("a segment")
            .expect("entry")
            .path();
        // A read-only handle: every write to it fails.
        spool.lock().active = File::open(&segment).expect("open read-only");
        assert!(spool.append(b"lost").await.is_err());
        assert!(
            spool.check_broken().is_err(),
            "the failed write itself broke the spool"
        );
        assert!(
            matches!(spool.append(b"after").await, Err(SpoolError::Broken(_))),
            "later appends are refused until a restart"
        );
        drop(spool);
        let reopened = Spool::open(config(dir.path())).expect("reopen");
        assert_eq!(reopened.read("a", 10).expect("read").len(), 1);
    }

    fn config(dir: &Path) -> SpoolConfig {
        let mut c = SpoolConfig::new(dir, &["a", "b"]);
        c.segment_bytes = 256;
        c.fsync_interval = Duration::from_millis(2);
        c
    }

    /// Consumers commit at the same time as events arrive, and the offsets on
    /// disk are the ones they committed: nothing is skipped or sent again.
    #[tokio::test(flavor = "multi_thread")]
    async fn commits_and_appends_at_once_keep_every_offset() {
        let dir = tempfile::tempdir().expect("dir");
        let spool = Spool::open(config(dir.path())).expect("open");
        spool.start();
        for _ in 0..100 {
            spool.append(b"early").await.expect("append");
        }
        let commits: Vec<_> = ["a", "b", "a"]
            .into_iter()
            .zip([100u64, 60, 90])
            .map(|(consumer, last)| {
                let spool = spool.clone();
                std::thread::spawn(move || {
                    for upto in 1..=last {
                        spool.commit(consumer, upto).expect("commit");
                    }
                })
            })
            .collect();
        for _ in 0..100 {
            spool.append(b"late").await.expect("append");
        }
        for c in commits {
            c.join().expect("commits");
        }
        let left = |spool: &Spool| {
            ["a", "b"].map(|c| {
                let records = spool.read(c, 1000).expect("read");
                (records[0].0, records.len())
            })
        };
        assert_eq!(left(&spool), [(100, 100), (60, 140)]);
        drop(spool);
        let reopened = Spool::open(config(dir.path())).expect("reopen");
        assert_eq!(left(&reopened), [(100, 100), (60, 140)]);
    }

    /// Reads seek to a mark near their first record; whatever the start and
    /// size, they return the same records a scan from the start would, before
    /// and after a restart rebuilds the marks.
    #[tokio::test]
    async fn reads_from_any_record_match_what_was_written() {
        let dir = tempfile::tempdir().expect("dir");
        let mut c = config(dir.path());
        c.segment_bytes = 8 * 1024;
        let payload = |i: u64| format!("event-{i}-{}", "x".repeat((i % 37) as usize)).into_bytes();
        let total = 1000;
        let check = |spool: &Spool| {
            for start in [0, 1, 63, 64, 65, 127, 128, 500, 998, 999, 1000] {
                for max in [1, 7, 64, 200, 5000] {
                    let got = spool.read_from(start, max).expect("read");
                    let want: Vec<(u64, Vec<u8>)> =
                        (start..total).take(max).map(|i| (i, payload(i))).collect();
                    assert_eq!(got, want, "start {start}, max {max}");
                }
            }
        };
        {
            let spool = Spool::open(c.clone()).expect("open");
            spool.start();
            for i in 0..total {
                spool.append(&payload(i)).await.expect("append");
            }
            let segments = std::fs::read_dir(dir.path().join("segments"))
                .expect("ls")
                .count();
            assert!(segments > 2, "the records span several segments");
            check(&spool);
        }
        let spool = Spool::open(c).expect("reopen");
        check(&spool);
    }

    #[tokio::test]
    async fn append_read_commit_and_segment_cleanup() {
        let dir = tempfile::tempdir().expect("dir");
        let spool = Spool::open(config(dir.path())).expect("open");
        spool.start();
        for i in 0..50 {
            assert_eq!(
                spool
                    .append(format!("event-{i}").as_bytes())
                    .await
                    .expect("append"),
                i
            );
        }
        let segments_before = std::fs::read_dir(dir.path().join("segments"))
            .expect("ls")
            .count();
        assert!(segments_before > 3, "small segments roll");

        let batch = spool.read("a", 10).expect("read");
        assert_eq!(batch.len(), 10);
        assert_eq!(batch[0], (0, b"event-0".to_vec()));
        spool.commit("a", 50).expect("commit a");
        // b hasn't read anything, so nothing can be deleted yet.
        assert_eq!(
            std::fs::read_dir(dir.path().join("segments"))
                .expect("ls")
                .count(),
            segments_before
        );
        assert_eq!(spool.pending("b"), 50);
        spool.commit("b", 50).expect("commit b");
        assert!(
            std::fs::read_dir(dir.path().join("segments"))
                .expect("ls")
                .count()
                < segments_before
        );
        assert_eq!(spool.read("a", 10).expect("read"), vec![]);
    }

    #[tokio::test]
    async fn survives_restart_and_truncates_a_torn_tail() {
        let dir = tempfile::tempdir().expect("dir");
        {
            let spool = Spool::open(config(dir.path())).expect("open");
            spool.start();
            for i in 0..5u8 {
                spool.append(&[i; 10]).await.expect("append");
            }
            spool.commit("a", 2).expect("commit");
        }
        // Simulate a crash mid-append: half a record at the end.
        let last = std::fs::read_dir(dir.path().join("segments"))
            .expect("ls")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .max()
            .expect("segment");
        let mut f = OpenOptions::new().append(true).open(&last).expect("open");
        f.write_all(&[0, 0, 0, 50, 1, 2, 3]).expect("torn write");

        let spool = Spool::open(config(dir.path())).expect("reopen");
        spool.start();
        let a = spool.read("a", 100).expect("read a");
        assert_eq!(
            a.iter().map(|(i, _)| *i).collect::<Vec<_>>(),
            [2, 3, 4],
            "offsets survive a restart"
        );
        assert_eq!(spool.read("b", 100).expect("read b").len(), 5);
        assert_eq!(
            spool.append(b"after").await.expect("append"),
            5,
            "numbering continues after the torn tail"
        );
    }

    /// A limit below the segment size: the active segment fills the spool
    /// before it rolls, and once every consumer has shipped it, appends go
    /// on instead of failing for good (also after a restart).
    #[tokio::test]
    async fn a_shipped_active_segment_does_not_keep_the_spool_full() {
        let dir = tempfile::tempdir().expect("dir");
        let mut c = config(dir.path());
        c.segment_bytes = 16 * 1024 * 1024;
        c.max_bytes = 200;
        let spool = Spool::open(c.clone()).expect("open");
        spool.start();
        let mut written = 0;
        while spool.append(&[1; 40]).await.is_ok() {
            written += 1;
        }
        assert_eq!(written, 4);
        assert!(matches!(
            spool.append(&[1; 40]).await,
            Err(SpoolError::Full { .. })
        ));
        // Only one consumer has shipped: still full.
        spool.commit("a", written).expect("commit a");
        assert!(matches!(
            spool.append(&[1; 40]).await,
            Err(SpoolError::Full { .. })
        ));
        spool.commit("b", written).expect("commit b");
        assert_eq!(spool.append(&[2; 40]).await.expect("append"), written);
        assert_eq!(
            spool.read("a", 10).expect("read"),
            vec![(written, vec![2; 40])]
        );

        // Full again, everything shipped, then a restart.
        while spool.append(&[3; 40]).await.is_ok() {}
        let next = spool.min_offset() + spool.pending("a");
        spool.commit_all(next).expect("commit");
        drop(spool);
        let spool = Spool::open(c).expect("reopen");
        spool.start();
        assert_eq!(spool.append(&[4; 40]).await.expect("append"), next);
        assert_eq!(
            spool.read("b", 10).expect("read"),
            vec![(next, vec![4; 40])]
        );
    }

    #[tokio::test]
    async fn refuses_when_full_and_corruption_mid_spool_is_an_error() {
        let dir = tempfile::tempdir().expect("dir");
        let mut c = config(dir.path());
        c.max_bytes = 100;
        let spool = Spool::open(c.clone()).expect("open");
        spool.start();
        spool.append(&[1; 40]).await.expect("fits");
        assert!(matches!(
            spool.append(&[2; 60]).await,
            Err(SpoolError::Full { .. })
        ));
        drop(spool);

        // Flip a byte in a non-final segment.
        let dir2 = tempfile::tempdir().expect("dir");
        {
            let spool = Spool::open(config(dir2.path())).expect("open");
            spool.start();
            for _ in 0..30 {
                spool.append(&[7; 20]).await.expect("append");
            }
        }
        let mut segs: Vec<_> = std::fs::read_dir(dir2.path().join("segments"))
            .expect("ls")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .collect();
        segs.sort();
        let mut bytes = std::fs::read(&segs[0]).expect("read");
        bytes[12] ^= 0xff;
        std::fs::write(&segs[0], bytes).expect("write");
        assert!(matches!(
            Spool::open(config(dir2.path())),
            Err(SpoolError::Corrupt { .. })
        ));
    }

    #[tokio::test]
    async fn a_failed_fsync_fails_waiting_and_later_appends_instead_of_hanging() {
        let dir = tempfile::tempdir().expect("dir");
        let spool = Spool::open(config(dir.path())).expect("open");
        spool.start();
        assert_eq!(spool.append(b"durable").await.expect("append"), 0);

        spool
            .fail_sync
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let waiting = tokio::time::timeout(Duration::from_secs(5), spool.append(b"lost"))
            .await
            .expect("an append must not wait forever on a failed fsync");
        assert!(matches!(waiting, Err(SpoolError::Broken(_))), "{waiting:?}");

        // Later success of the hook must not bring it back: the kernel may
        // have dropped the pages and report a clean fsync.
        spool
            .fail_sync
            .store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(matches!(
            spool.append(b"after").await,
            Err(SpoolError::Broken(_))
        ));
        assert!(matches!(spool.flush().await, Err(SpoolError::Broken(_))));
        assert!(spool.is_broken());
        // What was acknowledged before the failure is still readable.
        assert_eq!(spool.read("a", 10).expect("read")[0].1, b"durable".to_vec());
        drop(spool);

        // A restart re-reads the disk and works again.
        let spool = Spool::open(config(dir.path())).expect("reopen");
        spool.start();
        let next = spool.append(b"new").await.expect("append after restart");
        assert!(next >= 1);
    }

    #[tokio::test]
    async fn a_closed_segment_damaged_after_open_fails_the_read_instead_of_skipping() {
        let dir = tempfile::tempdir().expect("dir");
        let spool = Spool::open(config(dir.path())).expect("open");
        spool.start();
        for _ in 0..30 {
            spool.append(&[7; 20]).await.expect("append");
        }
        let mut segs: Vec<_> = std::fs::read_dir(dir.path().join("segments"))
            .expect("ls")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .collect();
        segs.sort();
        assert!(segs.len() > 2, "small segments roll");
        // Cut the last record off the first (closed, fsynced) segment.
        let bytes = std::fs::read(&segs[0]).expect("read");
        std::fs::write(&segs[0], &bytes[..bytes.len() - 5]).expect("write");
        assert!(
            matches!(spool.read("a", 100), Err(SpoolError::Corrupt { .. })),
            "a read must not return a batch with a gap a consumer would commit past"
        );
    }

    #[tokio::test]
    async fn a_bad_checksum_before_the_tail_is_corruption_not_a_torn_write() {
        let dir = tempfile::tempdir().expect("dir");
        {
            let spool = Spool::open(config(dir.path())).expect("open");
            spool.start();
            for i in 0..5u8 {
                spool.append(&[i; 10]).await.expect("append");
            }
        }
        // One segment holds all five records. Flip a payload byte in the
        // second; the three valid records after it must not be dropped.
        let segs: Vec<_> = std::fs::read_dir(dir.path().join("segments"))
            .expect("ls")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .collect();
        assert_eq!(segs.len(), 1, "all records share a segment");
        let mut bytes = std::fs::read(&segs[0]).expect("read");
        let header = usize::try_from(HEADER).expect("small");
        bytes[(header + 10) + header + 3] ^= 0xff;
        std::fs::write(&segs[0], &bytes).expect("write");
        assert!(matches!(
            Spool::open(config(dir.path())),
            Err(SpoolError::Corrupt { .. })
        ));
        assert_eq!(
            std::fs::read(&segs[0]).expect("read").len(),
            bytes.len(),
            "nothing was truncated"
        );
    }

    #[tokio::test]
    async fn a_zero_filled_tail_is_dropped_but_a_bad_length_mid_file_is_corruption() {
        // Some filesystems extend a file with zeros across a crash.
        let dir = tempfile::tempdir().expect("dir");
        {
            let spool = Spool::open(config(dir.path())).expect("open");
            spool.start();
            for i in 0..3u8 {
                spool.append(&[i; 10]).await.expect("append");
            }
            assert!(matches!(spool.append(b"").await, Err(SpoolError::Empty)));
        }
        let seg = std::fs::read_dir(dir.path().join("segments"))
            .expect("ls")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .max()
            .expect("segment");
        let mut f = OpenOptions::new().append(true).open(&seg).expect("open");
        f.write_all(&[0u8; 64]).expect("zero tail");
        drop(f);
        let spool = Spool::open(config(dir.path())).expect("zero tail is a torn write");
        spool.start();
        assert_eq!(spool.read("a", 100).expect("read").len(), 3);
        assert_eq!(spool.append(b"after").await.expect("append"), 3);
        drop(spool);

        // A record whose end was zero-filled, with zeros after it, is a crash
        // artifact too: the records before it survive.
        let mut bytes = std::fs::read(&seg).expect("read");
        let valid = bytes.len();
        bytes.extend_from_slice(&10u32.to_be_bytes());
        bytes.extend_from_slice(&crc32fast::hash(&[9u8; 10]).to_be_bytes());
        bytes.extend_from_slice(&[9, 9, 9]);
        bytes.extend_from_slice(&[0u8; 4096]);
        std::fs::write(&seg, &bytes).expect("write");
        let spool = Spool::open(config(dir.path())).expect("a zero-filled record is torn");
        assert_eq!(spool.read("a", 100).expect("read").len(), 4);
        assert_eq!(
            std::fs::metadata(&seg).expect("stat").len(),
            valid as u64,
            "truncated back to the last valid record"
        );
        drop(spool);

        // An absurd length with real data after it is damage, not a crash.
        let mut bytes = std::fs::read(&seg).expect("read");
        bytes[0] = 0xff;
        std::fs::write(&seg, bytes).expect("write");
        assert!(matches!(
            Spool::open(config(dir.path())),
            Err(SpoolError::Corrupt { .. })
        ));
    }

    #[test]
    fn unsupported_locks_warn_unless_the_lock_is_required() {
        let dir = tempfile::tempdir().expect("dir");
        let unsupported = || {
            Err(std::fs::TryLockError::Error(std::io::Error::from(
                std::io::ErrorKind::Unsupported,
            )))
        };
        let mut c = config(dir.path());
        lock_outcome(unsupported(), &c).expect("a replica runs unlocked");
        c.require_lock = true;
        assert!(matches!(
            lock_outcome(unsupported(), &c),
            Err(SpoolError::Io(_))
        ));
        // Someone else holding it is refused either way.
        c.require_lock = false;
        assert!(matches!(
            lock_outcome(Err(std::fs::TryLockError::WouldBlock), &c),
            Err(SpoolError::Locked(_))
        ));
        // Other I/O errors are not mistaken for "unsupported".
        assert!(matches!(
            lock_outcome(
                Err(std::fs::TryLockError::Error(std::io::Error::from(
                    std::io::ErrorKind::PermissionDenied
                ))),
                &c
            ),
            Err(SpoolError::Io(_))
        ));
    }

    #[tokio::test]
    async fn a_second_opener_is_refused_until_the_first_is_gone() {
        let dir = tempfile::tempdir().expect("dir");
        let first = Spool::open(config(dir.path())).expect("open");
        first.start();
        assert!(matches!(
            Spool::open(config(dir.path())),
            Err(SpoolError::Locked(_))
        ));
        let clone = first.clone();
        drop(first);
        assert!(
            Spool::open(config(dir.path())).is_err(),
            "a clone still holds it"
        );
        drop(clone);
        Spool::open(config(dir.path())).expect("free again");
    }

    #[tokio::test]
    async fn a_lone_append_does_not_wait_for_the_timer() {
        let dir = tempfile::tempdir().expect("dir");
        let mut c = config(dir.path());
        c.fsync_interval = Duration::from_secs(30);
        let spool = Spool::open(c).expect("open");
        spool.start();
        // The first tick of the backstop fires at once; skip past it.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let started = std::time::Instant::now();
        spool.append(b"one").await.expect("append");
        spool.append(b"two").await.expect("append");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "appends waited for the timer: {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn concurrent_appends_share_fsyncs_and_all_land() {
        let dir = tempfile::tempdir().expect("dir");
        let mut c = config(dir.path());
        c.segment_bytes = 1024 * 1024;
        let spool = Spool::open(c).expect("open");
        spool.start();
        let tasks: Vec<_> = (0..200)
            .map(|i| {
                let spool = spool.clone();
                tokio::spawn(async move { spool.append(format!("{i}").as_bytes()).await })
            })
            .collect();
        let mut indexes: Vec<u64> = Vec::new();
        for t in tasks {
            indexes.push(t.await.expect("join").expect("append"));
        }
        indexes.sort_unstable();
        assert_eq!(indexes, (0..200).collect::<Vec<_>>());
        assert_eq!(spool.read("a", 1000).expect("read").len(), 200);
    }

    #[tokio::test]
    async fn min_offset_read_from_and_commit_all_cover_every_consumer() {
        let dir = tempfile::tempdir().expect("dir");
        let spool = Spool::open(config(dir.path())).expect("open");
        spool.start();
        assert_eq!(spool.min_offset(), 0);
        for i in 0..30 {
            spool
                .append(format!("event-{i}").as_bytes())
                .await
                .expect("append");
        }
        // "a" shipped 20, "b" only 5: anything "b" hasn't passed is unshipped.
        spool.commit("a", 20).expect("commit a");
        spool.commit("b", 5).expect("commit b");
        assert_eq!(spool.min_offset(), 5);
        let batch = spool.read_from(spool.min_offset(), 10).expect("read");
        assert_eq!(batch.len(), 10);
        assert_eq!(batch[0], (5, b"event-5".to_vec()));
        assert_eq!(batch[9].0, 14);

        // Moving everyone to 15 leaves "a" (already further) where it was.
        spool.commit_all(15).expect("commit all");
        assert_eq!(spool.min_offset(), 15);
        assert_eq!(spool.pending("a"), 10);
        assert_eq!(spool.pending("b"), 15);
        assert_eq!(spool.read_from(15, 100).expect("read").len(), 15);
        spool.commit_all(30).expect("commit all");
        assert_eq!(
            spool.read_from(spool.min_offset(), 100).expect("read"),
            vec![]
        );

        // Offsets are durable.
        drop(spool);
        let spool = Spool::open(config(dir.path())).expect("reopen");
        assert_eq!(spool.min_offset(), 30);
    }

    /// A read that fails with a whole header on disk is an I/O error, not a
    /// torn write: as torn, `open` would truncate synced records.
    #[test]
    fn a_failed_read_is_an_error_not_a_torn_tail() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("segment.log");
        std::fs::write(&path, [0u8; 64]).expect("write");
        // Every read of a write-only handle fails; its length is still known.
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open write-only");
        let scanned = scan(&mut file, &path, None);
        assert!(matches!(scanned, Err(SpoolError::Io(_))), "{scanned:?}");
    }

    /// Once broken, the flusher stops instead of failing (and logging) every
    /// tick until a restart.
    #[tokio::test]
    async fn the_flusher_stops_once_the_spool_is_broken() {
        let dir = tempfile::tempdir().expect("dir");
        let spool = Spool::open(config(dir.path())).expect("open");
        let alone = Arc::strong_count(&spool.config);
        spool.start();
        assert_eq!(
            Arc::strong_count(&spool.config),
            alone + 1,
            "the flusher holds a clone"
        );
        spool
            .fail_sync
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(spool.append(b"lost").await.is_err());
        let stopped = tokio::time::timeout(Duration::from_secs(5), async {
            while Arc::strong_count(&spool.config) > alone {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(
            stopped.is_ok(),
            "the flusher kept running on a broken spool"
        );
    }

    /// A shipped segment that can't be deleted doesn't fail the commit (the
    /// offset already moved) and still counts toward the spool's size.
    #[tokio::test]
    async fn a_segment_that_cannot_be_deleted_stays_counted() {
        let dir = tempfile::tempdir().expect("dir");
        let spool = Spool::open(config(dir.path())).expect("open");
        spool.start();
        for _ in 0..30 {
            spool.append(&[7; 20]).await.expect("append");
        }
        let (first, first_end, segments) = {
            let st = spool.lock();
            (
                st.segments[0].path.clone(),
                Spool::end(&st.segments[0]),
                st.segments.len(),
            )
        };
        assert!(segments > 2, "the test needs several segments");
        // A non-empty directory in its place: `remove_file` fails, even as root.
        let stuck = dir.path().join("stuck");
        std::fs::create_dir(&stuck).expect("mkdir");
        std::fs::write(stuck.join("x"), b"x").expect("write");
        spool.lock().segments[0].path.clone_from(&stuck);
        let before = spool.used_bytes();

        spool
            .commit_all(first_end)
            .expect("the offset moved, so the commit succeeded");
        assert_eq!(
            spool.used_bytes(),
            before,
            "the undeleted segment still counts"
        );
        assert_eq!(spool.min_offset(), first_end);
        assert!(first.exists());

        // Once it can be deleted, the next commit cleans it up.
        std::fs::remove_dir_all(&stuck).expect("rm");
        std::fs::write(&stuck, b"").expect("a plain file again");
        let second_end = Spool::end(&spool.lock().segments[1]);
        spool.commit_all(second_end).expect("commit");
        assert_eq!(spool.lock().segments.len(), segments - 2);
        assert!(!stuck.exists());
    }

    /// A consumer's offset never moves past the records that exist. If a
    /// commit beyond the end were kept, the records appended next would get
    /// numbers below the offset and never be shipped: audit lost without an
    /// error.
    #[tokio::test]
    async fn a_commit_past_the_end_does_not_skip_later_records() {
        let dir = tempfile::tempdir().expect("dir");
        let spool = Spool::open(config(dir.path())).expect("open");
        spool.start();
        for i in 0..3 {
            spool
                .append(format!("event-{i}").as_bytes())
                .await
                .expect("append");
        }
        spool.commit("a", 1_000).expect("commit past the end");
        assert_eq!(spool.pending("a"), 0);
        let offset_file = dir.path().join("offsets").join("a");
        assert_eq!(
            std::fs::read_to_string(&offset_file)
                .expect("offset")
                .trim(),
            "3",
            "the stored offset is clamped to the end"
        );
        assert_eq!(spool.append(b"after").await.expect("append"), 3);
        assert_eq!(spool.pending("a"), 1);
        assert_eq!(
            spool.read("a", 10).expect("read"),
            vec![(3, b"after".to_vec())],
            "the record written after the commit is still delivered"
        );

        // A stale commit does not move a consumer back (or rewrite its file).
        spool.commit("a", 1).expect("stale commit");
        assert_eq!(spool.pending("a"), 1);
        assert_eq!(
            std::fs::read_to_string(&offset_file)
                .expect("offset")
                .trim(),
            "3"
        );
    }

    /// An offset file that claims more than the spool holds (records dropped
    /// as a torn tail, or a volume restored from an older copy) is clamped on
    /// open, so new records are still read.
    #[tokio::test]
    async fn an_offset_on_disk_past_the_end_is_clamped_on_open() {
        let dir = tempfile::tempdir().expect("dir");
        {
            let spool = Spool::open(config(dir.path())).expect("open");
            spool.start();
            spool.append(b"event-0").await.expect("append");
        }
        std::fs::write(dir.path().join("offsets").join("a"), "999").expect("write offset");
        let spool = Spool::open(config(dir.path())).expect("reopen");
        spool.start();
        assert_eq!(spool.pending("a"), 0);
        assert_eq!(spool.append(b"event-1").await.expect("append"), 1);
        assert_eq!(
            spool.read("a", 10).expect("read"),
            vec![(1, b"event-1".to_vec())]
        );
        // The other consumer, with no offset file, starts at the oldest record.
        assert_eq!(spool.read("b", 10).expect("read").len(), 2);
    }

    /// An offset file that is not a number fails the open: guessing (start
    /// over, or skip to the end) would either flood or silently drop records.
    #[tokio::test]
    async fn an_unreadable_offset_file_fails_the_open() {
        let dir = tempfile::tempdir().expect("dir");
        {
            let spool = Spool::open(config(dir.path())).expect("open");
            spool.start();
            spool.append(b"event-0").await.expect("append");
        }
        for bad in ["", "abc", "-1", "1.5", "18446744073709551616"] {
            std::fs::write(dir.path().join("offsets").join("b"), bad).expect("write offset");
            assert!(
                matches!(
                    Spool::open(config(dir.path())),
                    Err(SpoolError::Corrupt { ref reason, .. }) if reason == "bad offset"
                ),
                "offset file {bad:?} must fail the open"
            );
        }
    }

    /// A consumer the spool was not opened with can neither read nor commit,
    /// and a commit for it leaves no offset file behind.
    #[tokio::test]
    async fn an_unknown_consumer_is_refused() {
        let dir = tempfile::tempdir().expect("dir");
        let spool = Spool::open(config(dir.path())).expect("open");
        spool.start();
        spool.append(b"event-0").await.expect("append");
        assert!(matches!(
            spool.read("c", 10),
            Err(SpoolError::UnknownConsumer(ref c)) if c == "c"
        ));
        assert!(matches!(
            spool.commit("c", 1),
            Err(SpoolError::UnknownConsumer(ref c)) if c == "c"
        ));
        assert!(!dir.path().join("offsets").join("c").exists());
        assert_eq!(spool.pending("c"), 0);
        assert_eq!(spool.min_offset(), 0, "known consumers are unaffected");
    }
}
