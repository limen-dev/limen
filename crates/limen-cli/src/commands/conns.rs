//! Detached connections: `limen <type> connect <resource> --detach`, `limen conns ls|stop`.
//!
//! `--detach` re-runs the same command as a background process (its own process
//! group, output to a log file), waits until it has printed its address, shows
//! that, and returns. Each detached connection has a small state file under
//! `$LIMEN_HOME/conns/`. A connection ends when its certificate expires, on
//! `limen logout`, on `limen conns stop`, or when it idles out like a foreground one.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, bail};
use serde::{Deserialize, Serialize};

use crate::profile::{self, Profile};
use crate::{api, ui};

/// Set in the environment of a detached process; its value is the connection id.
pub const ENV_ID: &str = "LIMEN_DETACHED_ID";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Conn {
    pub id: String,
    pub pid: u32,
    pub proxy: String,
    /// The command line, without the program name and `--detach`.
    pub command: Vec<String>,
    pub log: PathBuf,
    pub started_unix: i64,
    pub expires_at_unix: i64,
}

fn dir() -> anyhow::Result<PathBuf> {
    Ok(profile::home()?.join("conns"))
}

fn state_path(id: &str) -> anyhow::Result<PathBuf> {
    anyhow::ensure!(
        valid_id(id),
        "`{id}` is not a connection id; see `limen conns ls`"
    );
    Ok(dir()?.join(format!("{id}.json")))
}

#[cfg(unix)]
fn signal(pid: u32, sig: &str) -> bool {
    std::process::Command::new("kill")
        .args([sig, &pid.to_string()])
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Whether the recorded process is still our detached connection. A bare
/// liveness check isn't enough: after a reboot or a crash the pid may belong to
/// something else, which `stop` must never signal. The process must have been
/// started when we started ours, and its command line must be a `limen` binary
/// followed by exactly the arguments we recorded.
#[cfg(unix)]
fn alive(conn: &Conn) -> bool {
    if !signal(conn.pid, "-0") {
        return false;
    }
    let Ok(ps) = std::process::Command::new("ps")
        .args(["-ww", "-o", "etime=", "-o", "command=", "-p"])
        .arg(conn.pid.to_string())
        .output()
    else {
        return false;
    };
    let line = String::from_utf8_lossy(&ps.stdout);
    // The elapsed time has no spaces; the rest of the line is the command.
    let Some((etime, command)) = line.trim().split_once(char::is_whitespace) else {
        return false;
    };
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    is_our_process(command.trim(), etime, conn, now)
}

/// `[[dd-]hh:]mm:ss`, as `ps -o etime` prints it on macOS and Linux.
fn parse_etime(text: &str) -> Option<i64> {
    let (days, rest) = match text.split_once('-') {
        Some((d, r)) => (d.parse::<i64>().ok()?, r),
        None => (0, text),
    };
    let mut secs = 0i64;
    let mut parts = 0;
    for part in rest.split(':') {
        secs = secs
            .checked_mul(60)?
            .checked_add(part.parse::<i64>().ok()?)?;
        parts += 1;
    }
    (parts <= 3).then(|| days * 86_400 + secs)
}

/// Whether a process with this command line and elapsed time is the one
/// `conn` recorded. `conn.started_unix` is taken after the process printed its
/// address (up to 20 s after the spawn), so the start may precede it by that much.
fn is_our_process(command: &str, etime: &str, conn: &Conn, now: i64) -> bool {
    let Some(elapsed) = parse_etime(etime) else {
        return false;
    };
    let started = now - elapsed;
    if started < conn.started_unix - 60 || started > conn.started_unix + 5 {
        return false;
    }
    let args = conn.command.join(" ");
    let Some(program) = command.strip_suffix(args.as_str()) else {
        return false;
    };
    let program = program.trim_end();
    // The program may contain spaces ("/Users/Jane Doe/..."), so test the basename.
    program
        .rsplit('/')
        .next()
        .is_some_and(|name| name.starts_with("limen"))
}

/// Ids are the six hex digits we generate; anything else could escape the directory.
fn valid_id(id: &str) -> bool {
    id.len() == 6 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Looks (50 ms apart) that must find no new output before a background command
/// counts as listening.
#[cfg(unix)]
const QUIET: u32 = 8;

/// Whether `args` contain a flag that is `--detach` or `-d`.
fn is_detach_flag(a: &std::ffi::OsStr) -> bool {
    a == "--detach" || a == "-d"
}

/// The arguments to start the background copy with: ours without `--detach`.
fn child_args(args: impl IntoIterator<Item = std::ffi::OsString>) -> Vec<std::ffi::OsString> {
    args.into_iter().filter(|a| !is_detach_flag(a)).collect()
}

/// The command's own output minus "Press Ctrl-C to stop.", which means nothing once it runs in the background.
fn without_ctrl_c(text: &str) -> String {
    text.lines()
        .filter_map(|line| {
            let line = line.replace("Press Ctrl-C to stop.", "");
            let line = line.trim_end();
            (!line.trim().is_empty()).then(|| format!("{line}\n"))
        })
        .collect()
}

/// Start the current command in the background and print where it listens.
#[cfg(unix)]
pub async fn detach(proxy: Option<&str>) -> anyhow::Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::os::unix::process::CommandExt as _;

    let proxy = api::resolve_server(proxy)?;
    let profile = Profile::load(&proxy)?
        .filter(|p| !p.is_expired())
        .context("not logged in; run `limen login`")?;
    let id = format!("{:06x}", rand::random::<u32>() & 0x00ff_ffff);
    let dir = dir()?;
    std::fs::create_dir_all(&dir)?;
    let log_path = dir.join(format!("{id}.log"));
    let log = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&log_path)?;
    let args = child_args(std::env::args_os().skip(1));
    let mut child = std::process::Command::new(std::env::current_exe()?)
        .args(&args)
        .env(ENV_ID, &id)
        .stdin(std::process::Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        .process_group(0)
        .spawn()
        .context("starting the background process")?;
    // Ready once the command has printed its address and gone quiet.
    let mut last = 0;
    let mut stable = 0;
    for _ in 0..400 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if child.try_wait()?.is_some() {
            let out = std::fs::read_to_string(&log_path).unwrap_or_default();
            let _ = std::fs::remove_file(&log_path);
            bail!("the background process exited:\n{}", out.trim_end());
        }
        let len = std::fs::metadata(&log_path).map_or(0, |m| m.len());
        stable = if len > 0 && len == last {
            stable + 1
        } else {
            0
        };
        last = len;
        if stable >= QUIET {
            break;
        }
    }
    if stable < QUIET {
        let _ = signal(child.id(), "-TERM");
        let _ = std::fs::remove_file(&log_path);
        bail!("the background process did not report an address in time");
    }
    let conn = Conn {
        id: id.clone(),
        pid: child.id(),
        proxy,
        command: args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect(),
        log: log_path.clone(),
        started_unix: time::OffsetDateTime::now_utc().unix_timestamp(),
        expires_at_unix: profile.meta.expires_at_unix,
    };
    write_state(&conn)?;
    print!(
        "{}",
        without_ctrl_c(&std::fs::read_to_string(&log_path).unwrap_or_default())
    );
    ui::success(&format!("Running in the background as {}.", ui::bold(&id)));
    ui::hint(&format!(
        "`limen conns ls` lists connections, `limen conns stop {id}` ends this one. It also ends when your login expires or on `limen logout`."
    ));
    Ok(())
}

#[cfg(not(unix))]
pub async fn detach(_proxy: Option<&str>) -> anyhow::Result<()> {
    bail!("--detach is supported on macOS and Linux only")
}

fn write_state(conn: &Conn) -> anyhow::Result<()> {
    use std::io::Write as _;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut f = opts.open(state_path(&conn.id)?)?;
    f.write_all(serde_json::to_string_pretty(conn)?.as_bytes())?;
    Ok(())
}

/// Inside the detached process: end when the certificate expires.
pub async fn watch_expiry(id: String, proxy: Option<String>) {
    let Ok(proxy) = api::resolve_server(proxy.as_deref()) else {
        return;
    };
    let Ok(Some(profile)) = Profile::load(&proxy) else {
        return;
    };
    let left = profile.expires_at() - time::OffsetDateTime::now_utc();
    let secs = u64::try_from(left.whole_seconds()).unwrap_or(0);
    tokio::time::sleep(Duration::from_secs(secs)).await;
    eprintln!("limen: login expired; closing this connection.");
    forget(&id);
    std::process::exit(0);
}

/// Remove a detached connection's state and log (the process is gone or going).
pub fn forget(id: &str) {
    if !valid_id(id) {
        return;
    }
    if let Ok(d) = dir() {
        let _ = std::fs::remove_file(d.join(format!("{id}.json")));
        let _ = std::fs::remove_file(d.join(format!("{id}.log")));
    }
}

/// Live detached connections, dropping the state of any whose process is gone.
pub fn list(only_proxy: Option<&str>) -> anyhow::Result<Vec<Conn>> {
    let dir = dir()?;
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().is_none_or(|e| e != "json") {
            continue;
        }
        let Some(conn) = read_state(&path) else {
            continue;
        };
        #[cfg(unix)]
        if !alive(&conn) {
            forget(&conn.id);
            continue;
        }
        if only_proxy.is_none_or(|p| p == conn.proxy) {
            out.push(conn);
        }
    }
    out.sort_by_key(|c| c.started_unix);
    Ok(out)
}

fn read_state(path: &Path) -> Option<Conn> {
    serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
}

/// End one connection. Returns whether it existed.
pub fn stop(id: &str) -> anyhow::Result<bool> {
    let Some(conn) = read_state(&state_path(id)?) else {
        return Ok(false);
    };
    #[cfg(unix)]
    if alive(&conn) {
        signal(conn.pid, "-TERM");
    }
    forget(id);
    Ok(true)
}

/// End every detached connection of a proxy (used by `limen logout`). Returns how many.
pub fn stop_all(proxy: &str) -> usize {
    list(Some(proxy)).map_or(0, |conns| {
        conns
            .iter()
            .filter(|c| stop(&c.id).unwrap_or(false))
            .count()
    })
}

pub fn ls(proxy: Option<&str>, json: bool) -> anyhow::Result<()> {
    let proxy = api::resolve_server(proxy).ok();
    let conns = list(proxy.as_deref())?;
    if json {
        println!("{}", serde_json::to_string_pretty(&conns)?);
        return Ok(());
    }
    if conns.is_empty() {
        ui::info("No detached connections.");
        ui::hint("Start one with `limen <type> connect <resource> --detach`.");
        return Ok(());
    }
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let rows: Vec<[String; 4]> = conns
        .iter()
        .map(|c| {
            let line = std::fs::read_to_string(&c.log)
                .ok()
                .and_then(|s| s.lines().next().map(str::to_owned))
                .unwrap_or_default();
            [
                ui::bold(&c.id),
                c.command.join(" "),
                ui::dim(&line),
                format!("{}m", ((c.expires_at_unix - now) / 60).max(0)),
            ]
        })
        .collect();
    ui::print_table(["id", "command", "output", "login left"], &rows);
    ui::hint("`limen conns stop <id>` ends one; `limen conns stop --all` ends them all.");
    Ok(())
}

pub fn stop_command(proxy: Option<&str>, ids: &[String], all: bool) -> anyhow::Result<()> {
    let targets: Vec<String> = if all {
        let proxy = api::resolve_server(proxy).ok();
        list(proxy.as_deref())?.into_iter().map(|c| c.id).collect()
    } else {
        ids.to_vec()
    };
    if targets.is_empty() {
        if all {
            // Nothing to end is what `--all` asked for, not a usage error.
            ui::info("No detached connections.");
            return Ok(());
        }
        bail!("name a connection id (see `limen conns ls`) or pass --all");
    }
    for id in &targets {
        if stop(id)? {
            ui::success(&format!("Stopped {id}."));
        } else {
            bail!("no detached connection `{id}`; see `limen conns ls`");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn(command: &[&str], started_unix: i64) -> Conn {
        Conn {
            id: "abc123".into(),
            pid: 1,
            proxy: "p".into(),
            command: command.iter().map(|s| (*s).to_owned()).collect(),
            log: PathBuf::new(),
            started_unix,
            expires_at_unix: 0,
        }
    }

    #[test]
    fn only_the_recorded_process_is_ours() {
        let c = conn(&["db", "connect", "orders"], 1_000_000);
        let now = 1_000_900;
        // Started 900 s ago, as recorded (we noted it up to a few seconds later).
        assert!(is_our_process(
            "/home/a/.local/bin/limen db connect orders",
            "15:00",
            &c,
            now
        ));
        assert!(is_our_process(
            "/Users/Jane Doe/bin/limen db connect orders",
            "15:00",
            &c,
            now
        ));
        // A reused pid: some other program whose command line mentions limen.
        assert!(!is_our_process("vim limen-notes.txt", "15:00", &c, now));
        assert!(!is_our_process(
            "/bin/sh -c limen db connect orders; rm",
            "15:00",
            &c,
            now
        ));
        // Same words, but the process is much older or younger than the record.
        assert!(!is_our_process(
            "/home/a/bin/limen db connect orders",
            "2-03:04:05",
            &c,
            now
        ));
        assert!(!is_our_process(
            "/home/a/bin/limen db connect orders",
            "00:05",
            &c,
            now
        ));
        assert!(!is_our_process(
            "/home/a/bin/limen db connect orders",
            "garbage",
            &c,
            now
        ));
    }

    #[test]
    fn etime_formats() {
        assert_eq!(parse_etime("05:07"), Some(307));
        assert_eq!(parse_etime("1:05:07"), Some(3907));
        assert_eq!(parse_etime("2-01:05:07"), Some(2 * 86_400 + 3907));
        assert_eq!(parse_etime("x"), None);
    }

    #[test]
    fn drops_the_ctrl_c_hint() {
        let out = "Listening.\nNo password is needed. Press Ctrl-C to stop.\nPress Ctrl-C to stop.\nEach one is audited. Press Ctrl-C to stop.\n";
        assert_eq!(
            without_ctrl_c(out),
            "Listening.\nNo password is needed.\nEach one is audited.\n"
        );
    }

    #[test]
    fn ids_cannot_escape_the_directory() {
        assert!(valid_id("0a1b2c"));
        assert!(!valid_id("../x"));
        assert!(!valid_id("0a1b2c/.."));
        assert!(!valid_id(""));
        assert!(state_path("../../etc/passwd").is_err());
    }

    #[test]
    fn strips_only_the_detach_flag() {
        let args = [
            "redis", "connect", "-d", "cache", "--detach", "--listen", "x",
        ]
        .map(std::ffi::OsString::from);
        let kept: Vec<_> = child_args(args)
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(kept, ["redis", "connect", "cache", "--listen", "x"]);
    }
}
