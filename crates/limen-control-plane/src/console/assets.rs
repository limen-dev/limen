//! Static files, embedded in the binary. The console serves nothing from
//! disk and loads nothing from other origins.

use axum::extract::{Path, Query};
use axum::http::header::{
    ACCEPT_ENCODING, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE, ETAG, IF_NONE_MATCH, VARY,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

const FILES: &[(&str, &str, &[u8])] = &[
    (
        "console.css",
        "text/css; charset=utf-8",
        include_bytes!("../../assets/console.css"),
    ),
    (
        "console.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../../assets/console.js"),
    ),
    (
        "player-init.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../../assets/player-init.js"),
    ),
    (
        "logo-mark.svg",
        "image/svg+xml",
        include_bytes!("../../assets/logo-mark.svg"),
    ),
    (
        "logo-mark-dark.svg",
        "image/svg+xml",
        include_bytes!("../../assets/logo-mark-dark.svg"),
    ),
    (
        "icons.svg",
        "image/svg+xml",
        include_bytes!("../../assets/icons.svg"),
    ),
    (
        "inter-latin-wght-normal.woff2",
        "font/woff2",
        include_bytes!("../../assets/vendor/fonts/inter-latin-wght-normal.woff2"),
    ),
    (
        "jetbrains-mono-latin-wght-normal.woff2",
        "font/woff2",
        include_bytes!("../../assets/vendor/fonts/jetbrains-mono-latin-wght-normal.woff2"),
    ),
    (
        "review-init.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../../assets/review-init.js"),
    ),
    (
        "watch-init.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../../assets/watch-init.js"),
    ),
    (
        "asciinema-player.min.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../../assets/vendor/asciinema-player.min.js"),
    ),
    (
        "asciinema-player.css",
        "text/css; charset=utf-8",
        include_bytes!("../../assets/vendor/asciinema-player.css"),
    ),
];

/// A fingerprint of every embedded file. Pages reference assets as
/// `…?v=<this>`, so a release that changes any file changes every URL and no
/// browser pairs new HTML with an old stylesheet.
pub fn version() -> &'static str {
    static VERSION: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    VERSION.get_or_init(|| {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        for (name, _, body) in FILES {
            hasher.update(name.as_bytes());
            hasher.update(body);
        }
        hasher
            .finalize()
            .iter()
            .take(6)
            .fold(String::new(), |mut s, b| {
                use std::fmt::Write as _;
                let _ = write!(s, "{b:02x}");
                s
            })
    })
}

#[derive(serde::Deserialize)]
pub struct Versioned {
    v: Option<String>,
}

/// The files compressed, in the order of [`FILES`]; `None` for one that
/// doesn't get smaller (the fonts already are). Made once, on first use.
///
/// Only these files are ever compressed. A page holds a form token next to text
/// a request can choose, and the length of the two compressed together would
/// give the token away (BREACH).
fn compressed() -> &'static [Option<Vec<u8>>] {
    static COMPRESSED: std::sync::OnceLock<Vec<Option<Vec<u8>>>> = std::sync::OnceLock::new();
    COMPRESSED.get_or_init(|| {
        FILES
            .iter()
            .map(|(_, _, body)| {
                use std::io::Write as _;
                let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
                gz.write_all(body).ok()?;
                gz.finish().ok().filter(|z| z.len() < body.len() * 9 / 10)
            })
            .collect()
    })
}

/// Whether the browser takes gzip (a coding listed with `q=0` is refused).
fn takes_gzip(headers: &HeaderMap) -> bool {
    headers
        .get_all(ACCEPT_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|coding| {
            let (name, params) = coding.split_once(';').unwrap_or((coding, ""));
            let refused = params
                .trim()
                .strip_prefix("q=")
                .is_some_and(|q| q.trim().parse::<f32>().is_ok_and(|q| q <= 0.0));
            name.trim().eq_ignore_ascii_case("gzip") && !refused
        })
}

pub async fn serve(
    Path(name): Path<String>,
    Query(q): Query<Versioned>,
    headers: HeaderMap,
) -> Response {
    let Some(i) = FILES.iter().position(|(n, _, _)| *n == name) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let (_, content_type, body) = FILES[i];
    let gzip = compressed()[i].as_deref().filter(|_| takes_gzip(&headers));
    // One tag per form of the file, as the two are different bytes.
    let etag = format!(
        "\"{}{}\"",
        version(),
        if gzip.is_some() { "-gz" } else { "" }
    );
    let unchanged = headers
        .get(IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|held| held.split(',').any(|t| t.trim() == etag));
    let mut response = if unchanged {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        ([(CONTENT_TYPE, content_type)], gzip.unwrap_or(body)).into_response()
    };
    let h = response.headers_mut();
    if gzip.is_some() && !unchanged {
        h.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    }
    h.insert(VARY, HeaderValue::from_static("accept-encoding"));
    if let Ok(etag) = HeaderValue::from_str(&etag) {
        h.insert(ETAG, etag);
    }
    // A URL carrying the current fingerprint never changes meaning. Anything
    // else (fonts named from CSS) is rechecked hourly.
    h.insert(
        CACHE_CONTROL,
        HeaderValue::from_static(if q.v.as_deref() == Some(version()) {
            "public, max-age=31536000, immutable"
        } else {
            "public, max-age=3600"
        }),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn get(name: &str, headers: &[(axum::http::HeaderName, &str)]) -> (Response, Vec<u8>) {
        let mut map = HeaderMap::new();
        for (k, v) in headers {
            map.insert(k, HeaderValue::from_str(v).expect("header"));
        }
        let mut response = serve(Path(name.into()), Query(Versioned { v: None }), map).await;
        let body = std::mem::take(response.body_mut());
        let body = axum::body::to_bytes(body, usize::MAX).await.expect("body");
        (response, body.to_vec())
    }

    #[tokio::test]
    async fn a_file_is_compressed_for_browsers_that_take_it_and_is_the_same_file() {
        let (plain, body) = get("console.css", &[]).await;
        assert!(plain.headers().get(CONTENT_ENCODING).is_none());
        assert_eq!(body, CSS.as_bytes());
        let (gzip, small) = get("console.css", &[(ACCEPT_ENCODING, "br, gzip;q=0.8")]).await;
        assert_eq!(gzip.headers()[CONTENT_ENCODING], "gzip");
        assert_eq!(gzip.headers()[VARY], "accept-encoding");
        assert!(small.len() * 3 < body.len(), "{} bytes", small.len());
        let mut unpacked = Vec::new();
        std::io::Read::read_to_end(
            &mut flate2::read::GzDecoder::new(small.as_slice()),
            &mut unpacked,
        )
        .expect("gzip");
        assert_eq!(unpacked, body);
        for refuses in ["identity", "gzip;q=0", "gzip; q=0.0, br", "x-gzipped"] {
            let (r, _) = get("console.css", &[(ACCEPT_ENCODING, refuses)]).await;
            assert!(r.headers().get(CONTENT_ENCODING).is_none(), "{refuses}");
        }
        // A font is compressed already.
        let font = "inter-latin-wght-normal.woff2";
        let (r, _) = get(font, &[(ACCEPT_ENCODING, "gzip")]).await;
        assert!(r.headers().get(CONTENT_ENCODING).is_none());
    }

    #[tokio::test]
    async fn a_file_the_browser_has_is_not_sent_again() {
        let (first, _) = get("console.js", &[(ACCEPT_ENCODING, "gzip")]).await;
        let tag = first.headers()[ETAG].to_str().expect("tag").to_owned();
        let held = format!("\"older\", {tag}");
        let (again, body) = get(
            "console.js",
            &[(ACCEPT_ENCODING, "gzip"), (IF_NONE_MATCH, &held)],
        )
        .await;
        assert_eq!(again.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(body.len(), 0);
        assert_eq!(again.headers()[ETAG], first.headers()[ETAG]);
        assert!(again.headers().contains_key(CACHE_CONTROL));
        // The uncompressed form is another representation.
        let (plain, body) = get("console.js", &[(IF_NONE_MATCH, &tag)]).await;
        assert_eq!(plain.status(), StatusCode::OK);
        assert_eq!(body, include_bytes!("../../assets/console.js"));
    }

    const CSS: &str = include_str!("../../assets/console.css");
    const WATCH: &str = include_str!("../../templates/watch.html");

    /// The text of the last `prefers-reduced-motion` block, which must be the global one.
    fn global_reduced_motion_block() -> &'static str {
        let at = CSS
            .rfind("@media (prefers-reduced-motion: reduce) {\n")
            .expect("console.css has a reduced-motion block");
        &CSS[at..]
    }

    #[test]
    fn reduced_motion_ends_every_animation_and_transition() {
        let block = global_reduced_motion_block();
        for needle in [
            "animation-duration: .01ms !important",
            "animation-iteration-count: 1 !important",
            "transition-duration: .01ms !important",
            "scroll-behavior: auto !important",
            "@view-transition { navigation: none; }",
            "::before",
            "::after",
        ] {
            assert!(
                block.contains(needle),
                "the reduced-motion block lost `{needle}`"
            );
        }
        // The vendored player is excluded, with its own pseudo-elements' parents.
        assert!(block.contains(":not(.ap-player, .ap-player *)"));
    }

    #[test]
    fn the_sidebar_scroll_cue_is_defined_for_both_themes() {
        // One shadow colour per theme block (light, dark, and dark by system preference).
        assert_eq!(CSS.matches("--nav-shadow:").count(), 3);
        // The cue exists for the sidebar and for the phone strip.
        assert!(CSS.matches("no-repeat local").count() >= 4);
    }

    #[test]
    fn view_transitions_come_before_the_reduced_motion_override() {
        let on = CSS
            .find("@view-transition { navigation: auto; }")
            .expect("page changes cross-fade");
        let off = CSS
            .rfind("@view-transition { navigation: none; }")
            .expect("reduced motion turns them off");
        assert!(on < off, "the override must come later in the cascade");
        // The sidebar stays put while the content fades.
        assert!(CSS.contains("view-transition-name: sidebar"));
        assert!(CSS.contains("view-transition-name: content"));
        assert!(CSS.contains("@keyframes settle-in"));
        // A fade would put text at partial opacity, which the contrast audit measures.
        assert!(!CSS.contains("@keyframes settle-in { from { opacity"));
    }

    #[test]
    fn the_watch_state_is_announced() {
        assert!(WATCH.contains("id=\"watch-state\" role=\"status\""));
    }
}
