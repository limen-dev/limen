//! `limen conns stop` with no detached connections, run as the real binary
//! against an empty home.

use std::process::{Command, Output};

fn conns_stop(args: &[&str]) -> Output {
    let home = tempfile::tempdir().expect("temp home");
    Command::new(env!("CARGO_BIN_EXE_limen"))
        .args(["conns", "stop"])
        .args(args)
        .env("HOME", home.path())
        .env("LIMEN_HOME", home.path().join(".limen"))
        .env("XDG_CONFIG_HOME", home.path())
        .env("XDG_DATA_HOME", home.path())
        .env("LIMEN_NO_ANIMATION", "1")
        .env_remove("LIMEN_SERVER")
        .output()
        .expect("run limen conns stop")
}

#[test]
fn stop_all_with_nothing_running_succeeds() {
    let out = conns_stop(&["--all"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        !stderr.contains("or pass --all"),
        "--all was passed: {stderr}"
    );
}

#[test]
fn stop_with_neither_ids_nor_all_is_a_usage_error() {
    let out = conns_stop(&[]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("or pass --all"));
}
