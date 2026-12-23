//! Session recordings in asciicast v3 (<https://docs.asciinema.org/manual/asciicast/v3/>).
//!
//! One JSON header line, then one `[interval, code, data]` line per event,
//! where `interval` is seconds since the previous event. We record output
//! (`o`), terminal resizes (`r`), and the exit status (`x`). Input (`i`)
//! is not recorded: keystrokes include passwords typed at prompts.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::json;

#[derive(Debug)]
pub struct Recorder {
    path: PathBuf,
    file: std::io::BufWriter<std::fs::File>,
    start: Instant,
    /// Milliseconds since `start` that the intervals written so far add up to.
    written_ms: u128,
    /// Bytes of an incomplete UTF-8 sequence carried over to the next chunk.
    pending: Vec<u8>,
    bytes: u64,
    /// Bytes written to the file, and the most it may hold.
    size: u64,
    limit: u64,
}

/// Whether `e` says the recording reached its size limit (and not that it
/// couldn't be written).
#[must_use]
pub fn is_full(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::FileTooLarge
}

/// The name an incomplete recording waits for its upload under.
pub(crate) const INCOMPLETE: &str = ".incomplete";

/// Make an uploadable recording out of what a session that never finished
/// left behind (`<session>.cast.part`): a last line cut short is dropped, and
/// a marker says why it ends there. Returns whether there was anything to keep.
pub(crate) fn salvage(part: &Path) -> std::io::Result<bool> {
    use std::io::{BufRead, Seek, SeekFrom};
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(part)?;
    let mut reader = std::io::BufReader::new(&file);
    let (mut whole, mut line) = (0u64, Vec::new());
    loop {
        line.clear();
        let n = reader.read_until(b'\n', &mut line)?;
        if n == 0 || line.last() != Some(&b'\n') {
            break;
        }
        whole += n as u64;
    }
    if whole == 0 {
        // Not even the header: nothing was shown to the user either.
        std::fs::remove_file(part)?;
        return Ok(false);
    }
    file.set_len(whole)?;
    file.seek(SeekFrom::Start(whole))?;
    let marker = json!([0.0, "m", "incomplete: the recording was cut off here"]);
    // Best effort: on a full disk the marker may not fit, and the upload says
    // so anyway.
    if writeln!(file, "{marker}").is_err() {
        file.set_len(whole)?;
    }
    file.sync_all()?;
    // `<session>.cast.part` → `<session>.incomplete.cast`
    let session = part
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_suffix(".cast.part"))
        .ok_or_else(|| std::io::Error::other("not an unfinished recording"))?;
    std::fs::rename(
        part,
        part.with_file_name(format!("{session}{INCOMPLETE}.cast")),
    )?;
    Ok(true)
}

impl Recorder {
    /// Start a recording that may grow to about `limit` bytes.
    pub fn create(
        path: &Path,
        cols: u32,
        rows: u32,
        title: &str,
        limit: u64,
    ) -> std::io::Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        // Written as `.part`; `finish` renames it, so the uploader only ever
        // sees complete recordings.
        if path.exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "recording exists",
            ));
        }
        let mut file = std::io::BufWriter::new(options.open(path.with_extension("cast.part"))?);
        let header = json!({
            "version": 3,
            "term": { "cols": cols, "rows": rows },
            "timestamp": time::OffsetDateTime::now_utc().unix_timestamp(),
            "title": title,
        });
        writeln!(file, "{header}")?;
        // To the disk's file system now, so a full disk refuses the session
        // here and not after it has run.
        file.flush()?;
        Ok(Self {
            path: path.to_owned(),
            file,
            start: Instant::now(),
            written_ms: 0,
            pending: Vec::new(),
            bytes: 0,
            size: 0,
            limit,
        })
    }

    /// Write one event through to the file: a write that fails is known before
    /// the caller passes the output on, and a killed worker leaves the
    /// recording up to its last event.
    fn event(&mut self, code: &str, data: &str) -> std::io::Result<()> {
        let interval = self.interval(self.start.elapsed());
        let line = json!([interval, code, data]).to_string();
        // How the session ended is always written.
        let size = self.size + line.len() as u64 + 1;
        if size > self.limit && code != "x" {
            return Err(std::io::Error::new(
                std::io::ErrorKind::FileTooLarge,
                "the recording reached its size limit",
            ));
        }
        self.size = size;
        writeln!(self.file, "{line}")?;
        self.file.flush()
    }

    /// Seconds since the previous event, at millisecond precision as the
    /// asciinema CLI writes. Rounded against the total since the start, not
    /// per interval: rounding each on its own let the errors add up, so a
    /// burst of sub-millisecond output (each written as 0) drifted the whole
    /// timeline early.
    #[allow(clippy::cast_precision_loss)] // a session's milliseconds fit in f64
    fn interval(&mut self, elapsed: Duration) -> f64 {
        let total_ms = (elapsed.as_micros() + 500) / 1000;
        let ms = total_ms.saturating_sub(self.written_ms);
        self.written_ms = self.written_ms.max(total_ms);
        ms as f64 / 1000.0
    }

    /// Terminal output. Splits are handled: an incomplete UTF-8 sequence at
    /// the end of `data` waits for the next call.
    pub fn output(&mut self, data: &[u8]) -> std::io::Result<()> {
        self.bytes += data.len() as u64;
        self.pending.extend_from_slice(data);
        // An incomplete sequence at the end waits for more bytes. Anything
        // else, including invalid bytes, is written (lossily) now.
        let valid_up_to = match std::str::from_utf8(&self.pending) {
            Err(e) if e.error_len().is_none() => e.valid_up_to(),
            _ => self.pending.len(),
        };
        if valid_up_to == 0 {
            return Ok(());
        }
        let chunk: Vec<u8> = self.pending.drain(..valid_up_to).collect();
        let text = String::from_utf8_lossy(&chunk).into_owned();
        self.event("o", &text)
    }

    pub fn resize(&mut self, cols: u32, rows: u32) -> std::io::Result<()> {
        self.event("r", &format!("{cols}x{rows}"))
    }

    pub fn exit(&mut self, status: u32) -> std::io::Result<()> {
        self.event("x", &status.to_string())
    }

    /// Flush and return the path, output byte count, and SHA-256 of the file.
    /// If that fails (a full disk), what the file holds is kept as an
    /// incomplete recording.
    pub fn finish(mut self) -> std::io::Result<(PathBuf, u64, String)> {
        match self.close() {
            Ok(digest) => Ok((self.path, self.bytes, digest)),
            Err(e) => {
                let part = self.path.with_extension("cast.part");
                // Without its buffer, which would be written on drop.
                drop(self.file.into_parts());
                if let Err(e) = salvage(&part) {
                    tracing::warn!(recording = %part.display(), error = %e, "couldn't keep an unfinished recording; it is tried again at the next start");
                }
                Err(e)
            }
        }
    }

    fn close(&mut self) -> std::io::Result<String> {
        if !self.pending.is_empty() {
            let rest = String::from_utf8_lossy(&std::mem::take(&mut self.pending)).into_owned();
            match self.event("o", &rest) {
                Err(e) if is_full(&e) => {}
                r => r?,
            }
        }
        self.file.flush()?;
        self.file.get_ref().sync_all()?;
        std::fs::rename(self.path.with_extension("cast.part"), &self.path)?;
        sha256_file(&self.path)
    }
}

pub(crate) fn sha256_file(path: &Path) -> std::io::Result<String> {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    let mut file = std::fs::File::open(path)?;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = std::io::Read::read(&mut file, &mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .fold(String::with_capacity(64), |mut s, b| {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
            s
        }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intervals_add_up_to_the_elapsed_time() {
        let dir = std::env::temp_dir().join(format!("limen-rec-{}", uuid::Uuid::now_v7()));
        let path = dir.join("s.cast");
        let mut rec = Recorder::create(&path, 80, 24, "test", u64::MAX).expect("create");
        // 10,000 events 0.4 ms apart: 4 s in all. Rounded one by one, each
        // came out as 0 and the recording lost the 4 s.
        let mut sum = 0.0;
        for i in 1..=10_000u64 {
            sum += rec.interval(Duration::from_micros(i * 400));
        }
        assert!((sum - 4.0).abs() < 1e-6, "{sum}");
        // Each interval is still whole milliseconds.
        let next = rec.interval(Duration::from_micros(4_001_600));
        assert!((next - 0.002).abs() < 1e-9, "{next}");
        drop(rec);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn dir() -> PathBuf {
        std::env::temp_dir().join(format!("limen-rec-{}", uuid::Uuid::now_v7()))
    }

    #[test]
    fn a_recording_stops_at_its_limit_and_still_finishes() {
        let dir = dir();
        let path = dir.join("s.cast");
        let mut rec = Recorder::create(&path, 80, 24, "test", 1000).expect("create");
        let mut written = 0;
        let e = loop {
            match rec.output(&[b'a'; 100]) {
                Ok(()) => written += 1,
                Err(e) => break e,
            }
        };
        assert!(is_full(&e), "{e}");
        assert!((7..10).contains(&written), "{written}");
        rec.exit(0).expect("the exit still fits");
        let (path, _, _) = rec.finish().expect("finish");
        let text = std::fs::read_to_string(path).expect("read");
        assert!(text.ends_with(",\"x\",\"0\"]\n"), "{text}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_unfinished_recording_is_kept_up_to_its_last_whole_line() {
        let dir = dir();
        let path = dir.join("s.cast");
        let mut rec = Recorder::create(&path, 80, 24, "test", u64::MAX).expect("create");
        rec.output(b"kept").expect("o");
        std::mem::forget(rec); // killed
        let part = path.with_extension("cast.part");
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&part)
            .expect("open");
        write!(file, "[0.1,\"o\",\"cut o").expect("a torn line");
        assert!(salvage(&part).expect("salvage"));
        assert!(!part.exists());
        let text = std::fs::read_to_string(dir.join("s.incomplete.cast")).expect("read");
        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).expect("every line is whole"))
            .collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[1][2], "kept");
        assert_eq!(lines[2][1], "m");

        // One that never got its header holds nothing.
        std::fs::write(&part, "{\"vers").expect("write");
        assert!(!salvage(&part).expect("salvage"));
        assert_eq!(std::fs::read_dir(&dir).expect("dir").count(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_event_is_in_the_file_before_the_call_returns() {
        let dir = std::env::temp_dir().join(format!("limen-rec-{}", uuid::Uuid::now_v7()));
        let path = dir.join("s.cast");
        let part = path.with_extension("cast.part");
        let read = || std::fs::read_to_string(&part).expect("read");
        let mut rec = Recorder::create(&path, 80, 24, "test", u64::MAX).expect("create");
        assert_eq!(read().lines().count(), 1, "the header");
        rec.output(b"hello").expect("o");
        assert!(read().contains("hello"));
        drop(rec);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn writes_v3_and_reassembles_split_utf8() {
        let dir = std::env::temp_dir().join(format!("limen-rec-{}", uuid::Uuid::now_v7()));
        let path = dir.join("s.cast");
        let mut rec = Recorder::create(&path, 80, 24, "test", u64::MAX).expect("create");
        let euro = "€".as_bytes(); // 3 bytes
        rec.output(b"hello ").expect("o");
        rec.output(&euro[..2]).expect("partial"); // incomplete: nothing written yet
        rec.output(&euro[2..]).expect("rest");
        rec.resize(100, 30).expect("r");
        rec.exit(0).expect("x");
        let (path, bytes, digest) = rec.finish().expect("finish");
        assert_eq!(bytes, 9);
        assert_eq!(digest.len(), 64);
        let text = std::fs::read_to_string(&path).expect("read");
        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).expect("json"))
            .collect();
        assert_eq!(lines[0]["version"], 3);
        assert_eq!(lines[0]["term"]["cols"], 80);
        let events: Vec<(String, String)> = lines[1..]
            .iter()
            .map(|e| {
                (
                    e[1].as_str().unwrap_or_default().to_owned(),
                    e[2].as_str().unwrap_or_default().to_owned(),
                )
            })
            .collect();
        assert_eq!(
            events,
            [
                ("o".into(), "hello ".into()),
                ("o".into(), "€".into()),
                ("r".into(), "100x30".into()),
                ("x".into(), "0".into())
            ]
        );
        assert!(
            Recorder::create(&path, 80, 24, "again", u64::MAX).is_err(),
            "never overwrites a recording"
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
