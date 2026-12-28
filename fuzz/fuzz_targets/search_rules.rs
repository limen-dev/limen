#![no_main]
//! OpenSearch and Elasticsearch: classifying a request, reading the index names out of its body,
//! and judging them against grants, on any request.
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

use limen_policy::SearchGrant;
use limen_worker::search::rules::{classify, covers, decide, decode_body, inspect_body, precheck};

#[derive(Arbitrary, Debug)]
struct Input<'a> {
    method: u8,
    api: u8,
    index: &'a str,
    query: Option<&'a str>,
    gzip: bool,
    body: &'a [u8],
}

const METHODS: [&str; 5] = ["GET", "HEAD", "POST", "PUT", "DELETE"];
/// `{}` is the fuzzed index. The last is the whole path from the input.
const PATHS: [&str; 14] = [
    "/{}/_search",
    "/_search",
    "/{}/_bulk",
    "/_bulk",
    "/{}/_msearch",
    "/_msearch",
    "/_msearch/template",
    "/{}/_search/template",
    "/_mget",
    "/{}/_mget",
    "/_reindex",
    "/_aliases",
    "/_cat/indices/{}",
    "{}",
];

fn grant(indices: &[&str]) -> SearchGrant {
    SearchGrant {
        roles: vec!["r".into()],
        // Empty: the default classes.
        classes: Vec::new(),
        indices: indices.iter().map(|s| (*s).to_owned()).collect(),
    }
}

fuzz_target!(|input: Input| {
    let method = METHODS[usize::from(input.method) % METHODS.len()];
    let path = PATHS[usize::from(input.api) % PATHS.len()].replace("{}", input.index);
    let encoding = input.gzip.then_some("gzip");
    let decoded = decode_body(input.body, encoding, 1 << 20);
    if let Ok(body) = &decoded {
        assert!(input.gzip || body == input.body);
        assert!(body.len() <= 1 << 20 || !input.gzip);
    }
    let Ok(shape) = classify(method, &path, input.query) else {
        return;
    };
    let Ok(facts) = inspect_body(&shape, decoded.as_deref().unwrap_or(input.body)) else {
        return;
    };
    let named = &facts.named;

    // Deny by default.
    assert!(decide(&[], &shape, named).is_err());

    let restricted = [grant(&["logs-*", "app"])];
    if decide(&restricted, &shape, named).is_ok() {
        assert!(!named.all, "a restricted grant allowed every index");
        for name in &named.names {
            assert!(
                covers("logs-*", name) || covers("app", name),
                "{name:?} is outside the grant"
            );
        }
        // The check before the body is read must not refuse what the full one allows.
        assert!(precheck(&restricted, &shape).is_ok());
    }
    // `*` never opens hidden indices.
    if decide(&[grant(&["*"])], &shape, named).is_ok() {
        assert!(!named.names.iter().any(|n| n.starts_with('.')));
    }
});
