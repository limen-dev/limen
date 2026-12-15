//! How identities are encoded in certificates.
//!
//! Limen certificates carry identity as URI subject alternative names, so a
//! certificate can be verified offline without a lookup:
//!
//! - `limen://user/<username>`: the human user (user CA only)
//! - `limen://role/<role>`: one per role granted at login
//! - `limen://login/<uuid>`: the login session that produced the cert
//! - `limen://component/<kind>/<id>`: a control plane, proxy, or worker (internal CA only)
//! - `limen://label/<key>/<value>`: a component label, set at enrollment (internal CA only)
//! - `limen://actor/bot`: the user certificate belongs to a bot (ADR-0019)
//! - `limen://ci/<key>/<value>`: a fact about the CI run behind a bot login
//!
//! Path segments are percent-encoded, so `admin@example.com` survives intact.

use std::fmt;

use serde::{Deserialize, Serialize};

pub const SCHEME: &str = "limen";

/// Bots log in as `bot:<name>`. The prefix is reserved: a person whose IdP
/// username starts with it is refused at login, so it can be trusted wherever
/// only the name is at hand.
pub const BOT_PREFIX: &str = "bot:";

#[must_use]
pub fn bot_username(name: &str) -> String {
    format!("{BOT_PREFIX}{name}")
}

/// Whether `username` is in the bot namespace. Case insensitive, like
/// [`is_selftest`]: the database compares user names with `lower()`, so a
/// person signing in as `BOT:deploy` would otherwise share `bot:deploy`'s
/// locks, approvals and records.
#[must_use]
pub fn is_bot(username: &str) -> bool {
    username
        .get(..BOT_PREFIX.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(BOT_PREFIX))
}

/// The scheduled self-test's principal is `selftest:<probe>` (ADR-0053). No
/// issuer will vouch for the prefix: the user CA, the certificate verifier,
/// OIDC login and SCIM refuse it, so the name can never carry real access.
pub const SELFTEST_PREFIX: &str = "selftest:";

/// Whether `username` is in the self-test's reserved namespace. Case
/// insensitive, because the database compares user names that way.
#[must_use]
pub fn is_selftest(username: &str) -> bool {
    username
        .get(..SELFTEST_PREFIX.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(SELFTEST_PREFIX))
}

/// Names no person may sign in with: `bot:` (machine identities) and
/// `selftest:` (the self-test). Every sign-in path refuses them with this one
/// predicate.
#[must_use]
pub fn is_reserved(username: &str) -> bool {
    is_bot(username) || is_selftest(username)
}

/// Whether two usernames are one person. The database compares them with
/// `lower()` (locks, approvals), which folds more than ASCII, so this folds
/// Unicode case too. Use it where a match takes access away (a lock, a deny,
/// separation of duties): there, matching too little fails open.
///
/// `lower()` maps one character at a time, but `str::to_lowercase` looks at
/// context: a word-final `Σ` becomes `ς`, so `ΣΑΣ` and `σασ` differ there
/// while the database calls them one name. Both folds are tried, and either
/// one matching is a match, because matching more fails closed.
#[must_use]
pub fn same_username(a: &str, b: &str) -> bool {
    if a.eq_ignore_ascii_case(b) {
        return true;
    }
    if a.is_ascii() && b.is_ascii() {
        return false;
    }
    let per_char = |s: &str| s.chars().flat_map(char::to_lowercase).collect::<String>();
    a.to_lowercase() == b.to_lowercase() || per_char(a) == per_char(b)
}

/// `user` or `bot`: the `actor_type` audit events carry, so people and
/// automation can be told apart (and filtered) everywhere.
#[must_use]
pub fn actor_type(username: &str) -> &'static str {
    if is_bot(username) { "bot" } else { "user" }
}

/// Built-in role that grants administrative APIs. The colon is reserved for
/// built-in roles, and user-defined role names can't contain it.
pub const ADMIN_ROLE: &str = "limen:admin";

/// Built-in role for people who look at the record without changing
/// anything (ADR-0026): search audit events, read them, and play recordings.
/// It cannot lock, kill, revoke, approve, or apply policy.
pub const AUDITOR_ROLE: &str = "limen:auditor";

/// Whether `role` is built in, rather than defined in policy.
#[must_use]
pub fn is_builtin_role(role: &str) -> bool {
    role == ADMIN_ROLE || role == AUDITOR_ROLE
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComponentKind {
    ControlPlane,
    Proxy,
    Worker,
}

impl ComponentKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            ComponentKind::ControlPlane => "control_plane",
            ComponentKind::Proxy => "proxy",
            ComponentKind::Worker => "worker",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "control_plane" => Some(ComponentKind::ControlPlane),
            "proxy" => Some(ComponentKind::Proxy),
            "worker" => Some(ComponentKind::Worker),
            _ => None,
        }
    }
}

impl fmt::Display for ComponentKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One identity-bearing SAN URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityUri {
    User(String),
    Role(String),
    Login(String),
    Component {
        kind: ComponentKind,
        id: String,
    },
    Label {
        key: String,
        value: String,
    },
    /// Marks a certificate as a bot's: the holder is automation, not a person.
    Bot,
    /// One fact about the CI run behind a bot login, such as `repository`.
    Ci {
        key: String,
        value: String,
    },
}

impl IdentityUri {
    #[must_use]
    pub fn to_uri(&self) -> String {
        match self {
            IdentityUri::User(u) => format!("{SCHEME}://user/{}", encode(u)),
            IdentityUri::Role(r) => format!("{SCHEME}://role/{}", encode(r)),
            IdentityUri::Login(l) => format!("{SCHEME}://login/{}", encode(l)),
            IdentityUri::Component { kind, id } => {
                format!("{SCHEME}://component/{kind}/{}", encode(id))
            }
            IdentityUri::Label { key, value } => {
                format!("{SCHEME}://label/{}/{}", encode(key), encode(value))
            }
            IdentityUri::Bot => format!("{SCHEME}://actor/bot"),
            IdentityUri::Ci { key, value } => {
                format!("{SCHEME}://ci/{}/{}", encode(key), encode(value))
            }
        }
    }

    /// Parse a SAN URI. Anything that isn't a well-formed Limen URI returns `None`.
    #[must_use]
    pub fn parse(uri: &str) -> Option<Self> {
        let rest = uri.strip_prefix("limen://")?;
        let mut parts = rest.split('/');
        let kind = parts.next()?;
        let first = decode(parts.next()?)?;
        match (kind, parts.next(), parts.next()) {
            ("user", None, _) => Some(IdentityUri::User(first)),
            ("role", None, _) => Some(IdentityUri::Role(first)),
            ("login", None, _) => Some(IdentityUri::Login(first)),
            ("component", Some(id), None) => Some(IdentityUri::Component {
                kind: ComponentKind::parse(&first)?,
                id: decode(id)?,
            }),
            ("label", Some(value), None) => Some(IdentityUri::Label {
                key: first,
                value: decode(value)?,
            }),
            ("actor", None, _) if first == "bot" => Some(IdentityUri::Bot),
            ("ci", Some(value), None) => Some(IdentityUri::Ci {
                key: first,
                value: decode(value)?,
            }),
            _ => None,
        }
    }
}

fn encode(s: &str) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'@' | b':') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn decode(s: &str) -> Option<String> {
    if s.is_empty() {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            // `from_str_radix` also takes a leading `+`; an escape is two hex digits.
            if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    #[test]
    fn same_username_folds_case_beyond_ascii() {
        assert!(super::same_username("Alice@X.com", "alice@x.com"));
        assert!(super::same_username("JÖRG@x.de", "jörg@x.de"));
        assert!(super::same_username("ΣΩ@x.gr", "σω@x.gr"));
        assert!(!super::same_username("jörg@x.de", "jorg@x.de"));
        assert!(!super::same_username("alice@x.com", "alice@x.co"));
    }

    #[test]
    fn same_username_matches_the_database_on_a_final_sigma() {
        // Postgres: lower('ΣΑΣ') = 'σασ'. Rust's context-aware fold gives 'σας'.
        assert!(super::same_username("ΣΑΣ@x.gr", "σασ@x.gr"));
        assert!(super::same_username("σασ@x.gr", "ΣΑΣ@x.gr"));
        assert!(super::same_username("ΣΑΣ@x.gr", "σας@x.gr"));
        assert!(!super::same_username("σασ@x.gr", "σαλ@x.gr"));
    }

    use super::*;

    #[test]
    fn no_person_may_sign_in_under_a_reserved_name() {
        assert!(is_reserved("bot:x") && is_reserved("SelfTest:x"));
        assert!(!is_reserved("alice@example.com"));
    }

    #[test]
    fn the_bot_namespace_is_reserved_in_any_case() {
        for name in ["bot:deploy", "BOT:deploy", "Bot:x", "bOt:"] {
            assert!(is_bot(name) && is_reserved(name), "{name}");
        }
        for name in ["bot", "bo", "xbot:a", "", "robot:a", "é"] {
            assert!(!is_bot(name), "{name}");
        }
    }

    #[test]
    fn the_self_test_namespace_is_reserved_in_any_case() {
        for name in ["selftest:probe", "SELFTEST:x", "SelfTest:"] {
            assert!(is_selftest(name), "{name}");
        }
        for name in [
            "selftest",
            "selftes",
            "xselftest:a",
            "",
            "bot:selftest:a",
            "é",
        ] {
            assert!(!is_selftest(name), "{name}");
        }
    }

    /// Audit events mark automation by `actor_type`. A bot name in any case is
    /// a bot (the database folds case), and nothing else is.
    #[test]
    fn audit_actor_type_follows_the_bot_namespace_in_any_case() {
        for name in ["bot:deploy", "BOT:deploy", "Bot:x", &bot_username("ci")] {
            assert_eq!(actor_type(name), "bot", "{name}");
        }
        for name in [
            "alice@example.com",
            "",
            "bot",
            "robot:a",
            "xbot:a",
            "selftest:probe",
        ] {
            assert_eq!(actor_type(name), "user", "{name}");
        }
    }

    /// Only the exact built-in names are built in. A near miss is an ordinary
    /// (and here undefined) role, so it can't slip past the policy's
    /// unknown-role check and never stands in for `limen:admin`.
    #[test]
    fn only_the_exact_built_in_role_names_are_built_in() {
        assert!(is_builtin_role(ADMIN_ROLE) && is_builtin_role(AUDITOR_ROLE));
        for role in [
            "LIMEN:ADMIN",
            "Limen:Admin",
            "limen:Auditor",
            "limen:admin ",
            " limen:admin",
            "limen:admin\0",
            "limen:",
            "limen",
            "admin",
            "auditor",
            "limen:root",
            "limen:admin:extra",
            "",
        ] {
            assert!(!is_builtin_role(role), "{role:?}");
        }
    }

    #[test]
    fn round_trips_all_variants() {
        let cases = [
            IdentityUri::User("admin@example.com".into()),
            IdentityUri::User("developer smith/evil".into()),
            IdentityUri::Role("limen:admin".into()),
            IdentityUri::Login("0192f1d2-0000-7000-8000-000000000000".into()),
            IdentityUri::Component {
                kind: ComponentKind::Worker,
                id: "w-1".into(),
            },
            IdentityUri::Label {
                key: "pool".into(),
                value: "payments vpc/1".into(),
            },
            IdentityUri::Bot,
            IdentityUri::Ci {
                key: "repository".into(),
                value: "acme/infra".into(),
            },
            IdentityUri::User(bot_username("deploy-staging")),
        ];
        for case in cases {
            let uri = case.to_uri();
            assert_eq!(IdentityUri::parse(&uri), Some(case), "{uri}");
        }
    }

    #[test]
    fn slash_in_value_cannot_forge_another_kind() {
        let uri = IdentityUri::User("x/role/limen:admin".into()).to_uri();
        assert_eq!(uri, "limen://user/x%2Frole%2Flimen:admin");
        assert!(matches!(
            IdentityUri::parse(&uri),
            Some(IdentityUri::User(_))
        ));
    }

    #[test]
    fn rejects_garbage() {
        for bad in [
            "https://user/a",
            "limen://user/",
            "limen://user/a/b",
            "limen://component/nope/x",
            "limen://x/y",
            "limen://actor/human",
            "limen://actor/bot/extra",
            "limen://ci/onlykey",
            "limen://user/%zz",
            "limen://user/a%+f",
        ] {
            assert_eq!(IdentityUri::parse(bad), None, "{bad}");
        }
    }

    /// Escapes must be complete and decode to UTF-8; every segment must be
    /// non-empty; and the scheme, kinds and component kinds are matched
    /// exactly. A lenient parser here would let a certificate the issuer
    /// never produced carry an identity.
    #[test]
    fn rejects_truncated_escapes_bad_utf8_empty_segments_and_case_variants() {
        for bad in [
            // Truncated or incomplete escapes.
            "limen://user/a%",
            "limen://user/a%4",
            "limen://role/%",
            "limen://component/proxy/p%2",
            "limen://label/pool/v%",
            "limen://ci/repository/acme%2",
            // Decodes to bytes that are not UTF-8.
            "limen://user/%FF",
            "limen://user/%C3",
            "limen://user/%C3%28",
            "limen://login/%80",
            "limen://component/worker/%FE",
            "limen://label/%FFkey/v",
            "limen://ci/repository/%E2%82",
            // Empty segments.
            "limen://component/proxy/",
            "limen://component//p-1",
            "limen://label/pool/",
            "limen://label//v",
            "limen://ci//acme",
            "limen://ci/repository/",
            "limen://actor/",
            // Extra segments.
            "limen://role/a/b",
            "limen://login/a/b",
            "limen://component/proxy/p-1/x",
            "limen://label/k/v/x",
            "limen://ci/k/v/x",
            // Case and kind variants.
            "LIMEN://user/a",
            "Limen://user/a",
            "limen://User/a",
            "limen://ROLE/a",
            "limen://component/Proxy/p-1",
            "limen://component/control-plane/cp-1",
            "limen://actor/Bot",
            "limen:/user/a",
            "limen:user/a",
            "",
        ] {
            assert_eq!(IdentityUri::parse(bad), None, "{bad:?}");
        }
    }

    /// Escapes may use either case, and a decoded `/` stays inside its segment.
    #[test]
    fn escapes_decode_in_either_case_and_stay_in_their_segment() {
        assert_eq!(
            IdentityUri::parse("limen://user/a%2fb%2Fc"),
            Some(IdentityUri::User("a/b/c".into()))
        );
        assert_eq!(
            IdentityUri::parse("limen://user/j%C3%B6rg"),
            Some(IdentityUri::User("jörg".into()))
        );
        assert_eq!(
            IdentityUri::parse("limen://component/proxy/p%2F1"),
            Some(IdentityUri::Component {
                kind: ComponentKind::Proxy,
                id: "p/1".into(),
            })
        );
    }
}
