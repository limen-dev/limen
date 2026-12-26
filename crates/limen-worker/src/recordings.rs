//! Uploading finished session recordings to the control plane (ADR-0009).
//! A recording is deleted from the worker only after the control plane has
//! stored it. Through outages, recordings wait on disk and are retried.

use std::path::{Path, PathBuf};
use std::time::Duration;

use limen_proto::v1::RecordingChunk;
use limen_proto::v1::audit_ingest_client::AuditIngestClient;
use limen_tunnel::connect::TracedChannel;
use tokio::io::AsyncReadExt;
use tokio::sync::watch;

use crate::Worker;
use crate::recording::{INCOMPLETE, salvage, sha256_file};

const CHUNK: usize = 256 * 1024;
const SCAN_EVERY: Duration = Duration::from_secs(5);

/// Keep the recordings of sessions that were open when this worker last
/// stopped without finishing them (killed, or out of memory): they are
/// uploaded as incomplete. Called before the worker takes any session.
pub(crate) fn recover(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut kept = 0u32;
    for path in entries.filter_map(Result::ok).map(|e| e.path()) {
        if !path.to_string_lossy().ends_with(".cast.part") {
            continue;
        }
        match salvage(&path) {
            Ok(true) => kept += 1,
            Ok(false) => {}
            Err(e) => {
                tracing::warn!(recording = %path.display(), error = %e, "couldn't recover an unfinished recording");
            }
        }
    }
    if kept > 0 {
        tracing::warn!(
            recordings = kept,
            "recovered recordings of sessions that were cut off when this worker last stopped"
        );
    }
}

/// Upload finished recordings every few seconds. When `shutdown` flips, one
/// last pass (sessions are over by then), then return.
pub(crate) async fn upload_loop(worker: Worker, mut shutdown: watch::Receiver<bool>) {
    loop {
        let last = tokio::select! {
            () = tokio::time::sleep(SCAN_EVERY) => false,
            _ = shutdown.wait_for(|stop| *stop) => true,
        };
        upload_finished(&worker).await;
        if last {
            let left = finished(&worker.recordings_dir()).len();
            if left > 0 {
                tracing::warn!(
                    recordings = left,
                    "recordings not uploaded; they go on the next start"
                );
            }
            return;
        }
    }
}

async fn upload_finished(worker: &Worker) {
    // One connection for the whole pass, dialled only if there is something to send.
    let mut channel = None;
    for path in finished(&worker.recordings_dir()) {
        match upload(worker, &mut channel, &path).await {
            Ok(uri) => {
                tracing::info!(recording = %path.display(), %uri, "recording uploaded");
                if let Err(e) = tokio::fs::remove_file(&path).await {
                    tracing::warn!(error = %e, "couldn't delete an uploaded recording");
                }
            }
            Err(e) if refused(&e) => {
                // This recording was refused (too large, a bad checksum, an
                // unreadable file); the next one may well go through. It
                // stays on disk and is retried on the next pass.
                tracing::warn!(recording = %path.display(), error = %e, "recording refused; will retry");
            }
            Err(e) => {
                tracing::warn!(recording = %path.display(), error = %e, "recording upload failed; will retry");
                break;
            }
        }
    }
    metrics::gauge!("limen_recordings_pending").set(f64::from(
        u32::try_from(finished(&worker.recordings_dir()).len()).unwrap_or(u32::MAX),
    ));
}

/// Complete recordings (`.cast`; in-progress ones are `.cast.part`).
fn finished(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "cast"))
        .collect();
    out.sort();
    out
}

/// Whether an upload failed for this recording alone, so the pass goes on
/// to the next one, rather than because the control plane is unreachable or
/// overloaded (then the rest would fail too, and the pass stops).
fn refused(e: &anyhow::Error) -> bool {
    match e.downcast_ref::<tonic::Status>() {
        Some(status) => matches!(
            status.code(),
            tonic::Code::InvalidArgument
                | tonic::Code::DataLoss
                | tonic::Code::FailedPrecondition
                | tonic::Code::OutOfRange
        ),
        None => e.downcast_ref::<std::io::Error>().is_some(),
    }
}

async fn upload(
    worker: &Worker,
    channel: &mut Option<TracedChannel>,
    path: &Path,
) -> anyhow::Result<String> {
    let name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    let (session_id, incomplete) = match name.strip_suffix(INCOMPLETE) {
        Some(id) => (id.to_owned(), true),
        None => (name.to_owned(), false),
    };
    let hashed = path.to_owned();
    // Up to 2 GiB to read: not on a thread that serves sessions.
    let sha = tokio::task::spawn_blocking(move || sha256_file(&hashed)).await??;
    let file = tokio::fs::File::open(path).await?;
    let channel = match channel {
        Some(channel) => channel.clone(),
        None => channel.insert(worker.control_plane_bulk()?).clone(),
    };
    let response = AuditIngestClient::new(channel)
        .upload_recording(chunks(file, session_id, sha, incomplete))
        .await?;
    Ok(response.into_inner().uri)
}

/// The file as upload chunks, read as they are sent: a recording can be up
/// to the control plane's limit (2 GiB), too much to hold in memory. The last
/// chunk carries the SHA-256. A read error ends the stream without it, so the
/// control plane refuses the upload rather than store a short recording.
fn chunks(
    file: tokio::fs::File,
    session_id: String,
    sha: String,
    incomplete: bool,
) -> impl futures::Stream<Item = RecordingChunk> + Send + 'static {
    futures::stream::unfold(Some(file), move |file| {
        let (session_id, sha) = (session_id.clone(), sha.clone());
        async move {
            let mut file = file?;
            let mut buf = vec![0u8; CHUNK];
            match file.read(&mut buf).await {
                Ok(0) => Some((
                    RecordingChunk {
                        session_id,
                        data: Vec::new().into(),
                        sha256: sha,
                        incomplete,
                    },
                    None,
                )),
                Ok(n) => {
                    buf.truncate(n);
                    Some((
                        RecordingChunk {
                            session_id,
                            data: buf.into(),
                            sha256: String::new(),
                            incomplete: false,
                        },
                        Some(file),
                    ))
                }
                Err(e) => {
                    tracing::warn!(error = %e, "couldn't read a recording while uploading it");
                    None
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use futures::StreamExt as _;

    use super::*;

    #[test]
    fn one_bad_recording_does_not_hold_back_the_rest() {
        for (status, per_file) in [
            (tonic::Status::invalid_argument("recording too large"), true),
            (
                tonic::Status::data_loss("recording checksum mismatch"),
                true,
            ),
            (
                tonic::Status::unavailable("recording store unavailable"),
                false,
            ),
            (tonic::Status::permission_denied("only workers"), false),
            (tonic::Status::internal("recording staging"), false),
        ] {
            assert_eq!(refused(&status.clone().into()), per_file, "{status}");
        }
        let io = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert!(refused(&io.into()));
        assert!(!refused(&anyhow::anyhow!("no control plane")));
    }

    async fn upload_of(content: &[u8]) -> Vec<RecordingChunk> {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("s.cast");
        std::fs::write(&path, content).expect("write");
        let file = tokio::fs::File::open(&path).await.expect("open");
        chunks(file, "s".into(), "abc".into(), false)
            .collect()
            .await
    }

    #[tokio::test]
    async fn chunks_cover_the_file_and_end_with_the_hash() {
        let content: Vec<u8> = (0..2 * CHUNK + 5)
            .map(|i| u8::try_from(i % 251).expect("a byte"))
            .collect();
        let sent = upload_of(&content).await;
        let (last, data) = sent.split_last().expect("chunks");
        assert_eq!((last.data.len(), last.sha256.as_str()), (0, "abc"));
        assert!(
            data.iter()
                .all(|c| c.sha256.is_empty() && c.session_id == "s")
        );
        assert!(data.iter().all(|c| c.data.len() <= CHUNK));
        assert_eq!(
            data.iter().flat_map(|c| c.data.clone()).collect::<Vec<_>>(),
            content
        );
        // An empty recording is the hash alone.
        let empty = upload_of(b"").await;
        assert_eq!(empty.len(), 1);
        assert_eq!(empty[0].sha256, "abc");
    }
}
