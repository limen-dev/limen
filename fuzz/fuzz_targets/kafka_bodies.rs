#![no_main]
//! Kafka: request bodies at every supported version, cutting a request down to the allowed topics,
//! and the broker responses the worker rewrites, on any bytes.
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

use limen_worker::kafka::proto::{
    CoordinatorResponse, MetadataResponse, OffsetFetchResponse, Parsed, TopicArray, append_refused,
    parse_api_versions_v0, parse_request, refusal_response, rewrite_metadata_request,
};
use limen_worker::kafka::wire::api;

#[derive(Arbitrary, Debug)]
struct Input<'a> {
    api: u8,
    version: u8,
    keep: u64,
    body: &'a [u8],
}

fn topics(parsed: &Parsed) -> Option<&TopicArray> {
    match parsed {
        Parsed::Produce { topics, .. }
        | Parsed::Fetch { topics }
        | Parsed::ListOffsets { topics }
        | Parsed::OffsetCommit { topics, .. }
        | Parsed::CreateTopics { topics }
        | Parsed::DeleteTopics { topics } => Some(topics),
        Parsed::OffsetFetch { topics, .. } => topics.as_ref(),
        _ => None,
    }
}

fuzz_target!(|input: Input| {
    let (key, lo, hi) = api::SUPPORTED[usize::from(input.api) % api::SUPPORTED.len()];
    let span = u16::try_from(hi - lo).expect("min <= max") + 1;
    let version = lo + i16::try_from(u16::from(input.version) % span).expect("small");
    let body = input.body;

    if let Ok(parsed) = parse_request(key, version, body) {
        let _ = refusal_response(key, version, &parsed, 29);
        if let Some(array) = topics(&parsed) {
            let keep: Vec<bool> = (0..array.spans.len())
                .map(|i| input.keep >> (i % 64) & 1 == 1)
                .collect();
            // The broker acts on the bytes that are forwarded, so reading them again must give
            // the allowed topics and no other.
            let cut = array.cut(body, &keep);
            let again = parse_request(key, version, &cut).expect("a cut request parses");
            let got: Vec<&str> = topics(&again)
                .expect("still has topics")
                .spans
                .iter()
                .map(|s| s.name.as_str())
                .collect();
            let want: Vec<&str> = array
                .spans
                .iter()
                .zip(&keep)
                .filter_map(|(s, k)| k.then_some(s.name.as_str()))
                .collect();
            assert_eq!(got, want);
            assert_eq!(array.cut(body, &vec![true; keep.len()]), body);

            let refused: Vec<_> = array.spans.iter().collect();
            let _ = append_refused(key, version, body, &refused, 29);
        }
    }
    let allowed = ["orders".to_owned()];
    if let Ok(new) = rewrite_metadata_request(version, body, Some(&allowed), false) {
        assert_eq!(
            parse_request(api::METADATA, version, &new),
            Ok(Parsed::Metadata {
                names: Some(allowed.to_vec())
            })
        );
    }

    // What a broker answers: what is read must be what is written back.
    if let Ok(r) = MetadataResponse::decode(version, body) {
        assert_eq!(MetadataResponse::decode(version, &r.encode(version)), Ok(r));
    }
    if let Ok(r) = CoordinatorResponse::decode(version, body) {
        assert_eq!(
            CoordinatorResponse::decode(version, &r.encode(version)),
            Ok(r)
        );
    }
    if let Ok(r) = OffsetFetchResponse::decode(version, body) {
        assert_eq!(
            OffsetFetchResponse::decode(version, &r.encode(version)),
            Ok(r)
        );
    }
    let _ = parse_api_versions_v0(body);
});
