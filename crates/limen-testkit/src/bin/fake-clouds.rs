//! Google Cloud and Azure stand-in for a local stack (ADR-0057): the one the
//! tests use, filled from a JSON file. Development only: it hands out tokens
//! to anyone who asks the way a cloud's metadata server would.
//!
//! `FAKE_CLOUDS_WORLD`: the file, a `fake_clouds::World` as JSON.
//! `FAKE_CLOUDS_LISTEN`: the address to listen on (default `0.0.0.0:8140`).
//! `FAKE_CLOUDS_URL`: how callers reach it, for the links it hands out
//! (default `http://fake-clouds:8140`).

use std::sync::{Arc, Mutex};

use limen_testkit::fake_clouds::{World, router};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let path = std::env::var("FAKE_CLOUDS_WORLD")
        .map_err(|_| std::io::Error::other("FAKE_CLOUDS_WORLD names the world file"))?;
    let world: World = serde_json::from_slice(&std::fs::read(&path)?)
        .map_err(|e| std::io::Error::other(format!("{path}: {e}")))?;
    let addr = std::env::var("FAKE_CLOUDS_LISTEN").unwrap_or_else(|_| "0.0.0.0:8140".into());
    let base =
        std::env::var("FAKE_CLOUDS_URL").unwrap_or_else(|_| "http://fake-clouds:8140".into());
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    eprintln!("Google Cloud and Azure stand-in listening on {addr}");
    axum::serve(listener, router(Arc::new(Mutex::new(world)), base)).await
}
