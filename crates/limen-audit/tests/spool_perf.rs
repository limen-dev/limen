//! What the audit spool costs its writers while a consumer drains it.
//! `cargo test --release -p limen-audit --test spool_perf -- --ignored --nocapture`

#![allow(clippy::print_stdout, clippy::cast_precision_loss)]

use std::time::{Duration, Instant};

use limen_audit::spool::{Spool, SpoolConfig};

const WRITERS: usize = 64;
const EACH: usize = 1_000;

#[ignore = "a measurement, run by hand in release mode"]
#[tokio::test(flavor = "multi_thread")]
async fn append_while_draining() {
    let dir = tempfile::tempdir().expect("dir");
    let spool = Spool::open(SpoolConfig::new(dir.path(), &["out"])).expect("open");
    spool.start();
    let started = Instant::now();
    let writers: Vec<_> = (0..WRITERS)
        .map(|_| {
            let spool = spool.clone();
            tokio::spawn(async move {
                let record = [b'x'; 600];
                let mut took = Vec::with_capacity(EACH);
                for _ in 0..EACH {
                    let at = Instant::now();
                    spool.append(&record).await.expect("append");
                    took.push(at.elapsed());
                }
                took
            })
        })
        .collect();
    let drain = {
        let spool = spool.clone();
        tokio::spawn(async move {
            let (mut done, mut reading) = (0u64, Duration::ZERO);
            while done < (WRITERS * EACH) as u64 {
                let at = Instant::now();
                let batch = spool.read("out", 500).expect("read");
                reading += at.elapsed();
                match batch.last() {
                    Some((last, _)) => {
                        done = last + 1;
                        spool.commit("out", done).expect("commit");
                    }
                    None => spool.wait_for_data(Duration::from_millis(50)).await,
                }
            }
            reading
        })
    };
    let mut took = Vec::new();
    for w in writers {
        took.extend(w.await.expect("writer"));
    }
    let appended = started.elapsed();
    let reading = drain.await.expect("drain");
    took.sort_unstable();
    let at = |q: usize| took[(took.len() - 1) * q / 100];
    println!(
        "{} records, {WRITERS} writers: {:.0} appends/s, p50 {:?}, p99 {:?}, max {:?}; drained in {:?}, {reading:?} of it reading",
        took.len(),
        took.len() as f64 / appended.as_secs_f64(),
        at(50),
        at(99),
        at(100),
        started.elapsed(),
    );
}
