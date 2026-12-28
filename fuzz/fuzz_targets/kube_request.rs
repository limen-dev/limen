#![no_main]
//! Kubernetes: classifying an API request (what the audit trail says it was), on any text.
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

use limen_kube::RequestInfo;
use limen_kube::info::{percent_decode, query_pairs};

#[derive(Arbitrary, Debug)]
struct Input<'a> {
    method: u8,
    /// Joined to the path, so the parser gets past the prefix.
    prefix: u8,
    path: &'a str,
    query: &'a str,
}

const METHODS: [&str; 7] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
const PREFIXES: [&str; 4] = ["", "/api/v1/", "/apis/apps/v1/", "/api/v1/namespaces/dev/"];

fuzz_target!(|input: Input| {
    let method = METHODS[usize::from(input.method) % METHODS.len()];
    let path = format!(
        "{}{}",
        PREFIXES[usize::from(input.prefix) % PREFIXES.len()],
        input.path
    );
    let _ = query_pairs(input.query);
    let info = RequestInfo::parse(method, &path, input.query);

    // The API server routes on the decoded path, so percent-encoding every byte of it must not
    // change what the request is recorded as, nor whether it counts as an exec.
    let encoded: String = path
        .split('/')
        .map(|segment| {
            let bytes = percent_decode(segment).into_bytes();
            bytes
                .iter()
                .map(|b| format!("%{b:02X}"))
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("/");
    let mut same = RequestInfo::parse(method, &encoded, input.query);
    assert_eq!(info.stream_subresource(), same.stream_subresource());
    same.path.clone_from(&info.path);
    assert_eq!(info, same, "encoding the path changed the classification");
});
