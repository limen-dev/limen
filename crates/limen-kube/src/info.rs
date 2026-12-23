//! Classifying a Kubernetes API request the way the API server does
//! (`k8s.io/apiserver/pkg/endpoints/request.RequestInfoFactory`), so audit
//! events carry the same verb, resource, namespace, and name as the cluster's
//! own audit log.

/// What an API request is for.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RequestInfo {
    /// `get`, `list`, `watch`, `create`, `update`, `patch`, `delete`,
    /// `deletecollection`; for non-resource URLs the lowercase HTTP method.
    pub verb: String,
    /// False for `/healthz`, `/version`, discovery documents, and the like.
    pub resource_request: bool,
    pub api_group: String,
    pub api_version: String,
    pub namespace: String,
    pub resource: String,
    pub subresource: String,
    pub name: String,
    /// The request path as the API server sees it (no query string).
    pub path: String,
}

/// `%XX` decoded (invalid escapes are left as they are), as Go's
/// `url.PathUnescape` does for a path segment.
#[must_use]
pub fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let Some(hex) = s.get(i + 1..i + 3)
            && hex.bytes().all(|b| b.is_ascii_hexdigit())
            && let Ok(b) = u8::from_str_radix(hex, 16)
        {
            out.push(b);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Whether the query turns the boolean parameter `name` on, the way the API
/// server reads it (`runtime.Convert_Slice_string_To_bool`, used to decode
/// `ListOptions`): the first occurrence wins, keys and values are
/// percent-decoded, and only `0` and `false` (any case) are off. Anything
/// else, `no` and a bare `?watch` included, is on.
fn query_flag(query: &str, name: &str) -> bool {
    query_value(query, name).is_some_and(|v| v != "0" && !v.eq_ignore_ascii_case("false"))
}

/// The first value of the query parameter `name`, as the API server reads it
/// (see [`query_pairs`]).
fn query_value(query: &str, name: &str) -> Option<String> {
    query_pairs(query)
        .into_iter()
        .find_map(|(key, value)| (key == name).then_some(value))
}

/// The query string parsed as the API server parses it (`Request.URL.Query()`,
/// which is Go's `url.ParseQuery` with its error dropped): pairs split on `&`,
/// `+` is a space, and a pair that has a `;`, or a bad `%` escape in its key
/// or value, is left out rather than kept as text. Keeping such a pair would
/// let `?command=echo;&command=rm` be audited as a command the server never
/// ran.
#[must_use]
pub fn query_pairs(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|pair| !pair.is_empty() && !pair.contains(';'))
        .filter_map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            Some((form_unescape(key)?, form_unescape(value)?))
        })
        .collect()
}

/// Go's `url.QueryUnescape`: `+` is a space and `%` must start two hex
/// digits; anything else is an error (`None`).
fn form_unescape(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hex = s.get(i + 1..i + 3)?;
                if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return None;
                }
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// The name a list or watch is narrowed to by `fieldSelector`, as the API
/// server records it: `fields.Selector.RequiresExactMatch("metadata.name")`
/// on the parsed selector, kept only when it is a valid path segment name
/// (`path.IsValidPathSegmentName`). Terms are sorted before the first match
/// is taken, as `fields.ParseSelector` does. A selector that does not parse,
/// or one with escapes (`\`), gives no name rather than a guess.
fn field_selector_name(selector: &str) -> Option<String> {
    if selector.contains('\\') {
        return None;
    }
    let mut terms: Vec<&str> = selector.split(',').filter(|t| !t.is_empty()).collect();
    terms.sort_unstable();
    let mut name = None;
    for term in terms {
        // The first operator in the term splits it; `!=` before `==` before `=`.
        let (field, op, value) = term.char_indices().find_map(|(i, _)| {
            ["!=", "==", "="].into_iter().find_map(|op| {
                term[i..]
                    .starts_with(op)
                    .then(|| (&term[..i], op, &term[i + op.len()..]))
            })
        })?;
        if name.is_none() && field == "metadata.name" && op != "!=" {
            name = Some(value);
        }
    }
    let name = name?;
    let valid = !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('%');
    valid.then(|| name.to_owned())
}

/// The long-lived stream subresources of pods.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamSubresource {
    Exec,
    Attach,
    PortForward,
}

impl RequestInfo {
    /// Classify `method path?query`. `query` may be empty and is not decoded
    /// beyond what is needed (`watch=`).
    #[must_use]
    pub fn parse(method: &str, path: &str, query: &str) -> Self {
        let mut info = Self {
            path: path.to_owned(),
            verb: method.to_ascii_lowercase(),
            ..Self::default()
        };
        // The API server routes on the decoded path, so classify what it will see.
        let decoded: Vec<String> = path
            .split('/')
            .filter(|p| !p.is_empty())
            .map(percent_decode)
            .collect();
        let parts: Vec<&str> = decoded.iter().map(String::as_str).collect();
        let rest: &[&str] = match parts.as_slice() {
            ["api", version, rest @ ..] => {
                (*version).clone_into(&mut info.api_version);
                rest
            }
            ["apis", group, version, rest @ ..] => {
                (*group).clone_into(&mut info.api_group);
                (*version).clone_into(&mut info.api_version);
                rest
            }
            _ => return info,
        };
        if rest.is_empty() {
            return info; // `/api/v1` and `/apis/apps/v1` are discovery.
        }
        info.resource_request = true;
        let verb = match method {
            "POST" => "create",
            "GET" | "HEAD" => "get",
            "PUT" => "update",
            "PATCH" => "patch",
            "DELETE" => "delete",
            other => {
                info.resource_request = false;
                info.verb = other.to_ascii_lowercase();
                return info;
            }
        };
        verb.clone_into(&mut info.verb);

        let mut rest = rest;
        if let ["watch", tail @ ..] = rest {
            info.verb = "watch".into();
            rest = tail;
        }
        // `namespaces/<ns>/<resource>...` scopes the request; `namespaces/<name>`
        // (and its `finalize` and `status`) is the Namespace resource itself.
        // Either way the API server records `<ns>` as the namespace, so a
        // namespace's own deletion is found by a search for that namespace.
        if let ["namespaces", ns, tail @ ..] = rest {
            (*ns).clone_into(&mut info.namespace);
            if let [first, ..] = tail
                && !matches!(*first, "finalize" | "status")
            {
                rest = tail;
            }
        }
        if let [resource, tail @ ..] = rest {
            (*resource).clone_into(&mut info.resource);
            if let [name, sub @ ..] = tail {
                (*name).clone_into(&mut info.name);
                info.subresource = sub.join("/");
            }
        }
        // Only a request with no name becomes a list or a watch; a named get
        // stays a get whatever its query says.
        if info.verb == "get" && info.name.is_empty() {
            info.verb = if query_flag(query, "watch") {
                "watch"
            } else {
                "list"
            }
            .into();
            // `kubectl get pod web --watch` lists with a `metadata.name`
            // field selector; the API server records `web` as the name.
            if let Some(name) =
                query_value(query, "fieldSelector").and_then(|s| field_selector_name(&s))
            {
                info.name = name;
            }
        } else if info.verb == "delete" && info.name.is_empty() {
            info.verb = "deletecollection".into();
        }
        info
    }

    /// `exec`, `attach`, or `port-forward` on a pod: the requests that upgrade
    /// to a stream.
    #[must_use]
    pub fn stream_subresource(&self) -> Option<StreamSubresource> {
        if self.resource != "pods" || !self.api_group.is_empty() {
            return None;
        }
        match self.subresource.as_str() {
            "exec" => Some(StreamSubresource::Exec),
            "attach" => Some(StreamSubresource::Attach),
            "portforward" => Some(StreamSubresource::PortForward),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    /// `u8::from_str_radix` takes a leading `+`; an escape is two hex digits,
    /// as in Go's `url.PathUnescape`, which refuses `%+f`.
    #[test]
    fn a_signed_escape_is_not_decoded() {
        assert_eq!(percent_decode("a%+fb"), "a%+fb");
        assert_eq!(percent_decode("a%2Fb"), "a/b");
    }

    /// Pairs Go's `url.ParseQuery` drops (a `;`, a bad escape) are dropped
    /// here too, so the next pair is the one the API server acts on.
    #[test]
    fn query_pairs_the_api_server_drops_are_dropped() {
        let pairs = |q: &str| query_pairs(q);
        assert_eq!(
            pairs("command=echo;&command=rm&a=b+c&%63md=x"),
            [
                ("command".to_owned(), "rm".to_owned()),
                ("a".to_owned(), "b c".to_owned()),
                ("cmd".to_owned(), "x".to_owned()),
            ]
        );
        assert_eq!(
            pairs("a=%zz&b=%4&c=100%&d=%+f&e=ok"),
            [("e".to_owned(), "ok".to_owned())]
        );
        assert_eq!(
            pairs("&&flag&=v"),
            [
                ("flag".to_owned(), String::new()),
                (String::new(), "v".to_owned())
            ]
        );
    }

    #[test]
    fn a_dropped_pair_does_not_name_or_flag_the_request() {
        let i = parse(
            "GET",
            "/api/v1/namespaces/dev/pods?fieldSelector=metadata.name%3Dx;&fieldSelector=metadata.name%3Dsecret",
        );
        assert_eq!((i.verb.as_str(), i.name.as_str()), ("list", "secret"));
        let i = parse("GET", "/api/v1/pods?watch=%zz&watch=false");
        assert_eq!(i.verb, "list");
        let i = parse("GET", "/api/v1/pods?watch=1;&watch=0");
        assert_eq!(i.verb, "list");
    }

    use super::*;

    fn parse(method: &str, uri: &str) -> RequestInfo {
        let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
        RequestInfo::parse(method, path, query)
    }

    #[test]
    fn core_resources() {
        let i = parse("GET", "/api/v1/namespaces/dev/pods");
        assert_eq!(
            (i.verb.as_str(), i.namespace.as_str(), i.resource.as_str()),
            ("list", "dev", "pods")
        );
        let i = parse("GET", "/api/v1/namespaces/dev/pods/web-1/log");
        assert_eq!(
            (i.verb.as_str(), i.name.as_str(), i.subresource.as_str()),
            ("get", "web-1", "log")
        );
        let i = parse("GET", "/api/v1/pods?watch=true");
        assert_eq!((i.verb.as_str(), i.namespace.as_str()), ("watch", ""));
        let i = parse("GET", "/api/v1/watch/namespaces/dev/pods");
        assert_eq!(i.verb, "watch");
        assert_eq!(i.namespace, "dev");
        let i = parse("DELETE", "/api/v1/namespaces/dev/pods");
        assert_eq!(i.verb, "deletecollection");
        let i = parse("POST", "/api/v1/namespaces/dev/pods/web-1/exec");
        assert_eq!(i.verb, "create");
        assert_eq!(i.stream_subresource(), Some(StreamSubresource::Exec));
    }

    #[test]
    fn namespaces_are_resources_too() {
        let i = parse("GET", "/api/v1/namespaces/dev");
        assert_eq!(
            (i.namespace.as_str(), i.resource.as_str(), i.name.as_str()),
            ("dev", "namespaces", "dev")
        );
        let i = parse("DELETE", "/api/v1/namespaces/prod");
        assert_eq!(
            (i.verb.as_str(), i.namespace.as_str(), i.name.as_str()),
            ("delete", "prod", "prod")
        );
        let i = parse("PUT", "/api/v1/namespaces/dev/status");
        assert_eq!(
            (
                i.namespace.as_str(),
                i.resource.as_str(),
                i.subresource.as_str()
            ),
            ("dev", "namespaces", "status")
        );
        let i = parse("PUT", "/api/v1/namespaces/dev/finalize");
        assert_eq!(
            (i.namespace.as_str(), i.subresource.as_str()),
            ("dev", "finalize")
        );
        let i = parse("GET", "/api/v1/namespaces");
        assert_eq!(
            (i.resource.as_str(), i.verb.as_str()),
            ("namespaces", "list")
        );
    }

    #[test]
    fn grouped_resources() {
        let i = parse("PATCH", "/apis/apps/v1/namespaces/dev/deployments/web");
        assert_eq!(
            (
                i.api_group.as_str(),
                i.api_version.as_str(),
                i.resource.as_str(),
                i.verb.as_str()
            ),
            ("apps", "v1", "deployments", "patch")
        );
        assert_eq!(i.stream_subresource(), None);
    }

    #[test]
    fn non_resource_urls() {
        for path in [
            "/healthz",
            "/version",
            "/openapi/v3",
            "/api",
            "/api/v1",
            "/apis/apps/v1",
        ] {
            let i = parse("GET", path);
            assert!(!i.resource_request, "{path}");
            assert_eq!(i.verb, "get");
        }
    }

    #[test]
    fn only_pods_in_the_core_group_stream() {
        let i = parse("GET", "/apis/example.com/v1/namespaces/a/pods/b/exec");
        assert_eq!(i.stream_subresource(), None);
        let i = parse("GET", "/api/v1/namespaces/a/pods/b/portforward");
        assert_eq!(i.stream_subresource(), Some(StreamSubresource::PortForward));
    }

    #[test]
    fn classification_reads_what_the_api_server_reads() {
        // An encoded name is the same name.
        let i = parse("GET", "/api/v1/namespaces/dev/%73ecrets/db");
        assert_eq!((i.resource.as_str(), i.name.as_str()), ("secrets", "db"));
        let i = parse("GET", "/%61pi/v1/namespaces/dev/pods/web/%65xec");
        assert_eq!(i.stream_subresource(), Some(StreamSubresource::Exec));
        // Only `0` and `false` (any case) are off; keys and values may be
        // encoded.
        for q in [
            "watch=true",
            "watch=True",
            "watch=TRUE",
            "watch=t",
            "watch=T",
            "watch=1",
            "watch",
            "watch=",
            "watch=f",
            "watch=no",
            "watch=yes",
            "%77atch=%74rue",
        ] {
            let i = parse("GET", &format!("/api/v1/pods?{q}"));
            assert_eq!(i.verb, "watch", "{q}");
        }
        for q in [
            "watch=false",
            "watch=FALSE",
            "watch=fAlSe",
            "watch=0",
            "%77atch=%30",
            "wat=true",
            "limit=5",
        ] {
            let i = parse("GET", &format!("/api/v1/pods?{q}"));
            assert_eq!(i.verb, "list", "{q}");
        }
        // The first occurrence wins, as it does in the API server.
        assert_eq!(
            parse("GET", "/api/v1/pods?watch=false&watch=true").verb,
            "list"
        );
        assert_eq!(
            parse("GET", "/api/v1/pods?watch=true&watch=false").verb,
            "watch"
        );
        // A named get is a get, as in the cluster's audit log.
        assert_eq!(
            parse("GET", "/api/v1/namespaces/dev/pods/web?watch=true").verb,
            "get"
        );
    }

    /// The API server takes the name of a list or watch from an exact
    /// `metadata.name` field selector (`RequestInfoFactory.NewRequestInfo`).
    #[test]
    fn a_name_field_selector_names_a_list_or_watch() {
        let i = parse(
            "GET",
            "/api/v1/namespaces/dev/pods?fieldSelector=metadata.name%3Dweb&watch=true",
        );
        assert_eq!((i.verb.as_str(), i.name.as_str()), ("watch", "web"));
        let i = parse(
            "GET",
            "/api/v1/namespaces/dev/pods?fieldSelector=status.phase%3DRunning,metadata.name%3D%3Dweb",
        );
        assert_eq!((i.verb.as_str(), i.name.as_str()), ("list", "web"));
        let i = parse("GET", "/api/v1/pods?fieldSelector=metadata.name=web");
        assert_eq!(i.name, "web");
        // Multibyte text is split on characters, never mid-character.
        let i = parse(
            "GET",
            "/api/v1/pods?fieldSelector=%C3%A9t%C3%A9%3D%3Dx,metadata.name%3D%C3%A9",
        );
        assert_eq!(i.name, "\u{e9}");
        // Not an exact match, not the name field, not a valid name, or no
        // selector that parses: no name.
        for query in [
            "fieldSelector=metadata.name%21%3Dweb",
            "fieldSelector=status.phase%3DRunning",
            "fieldSelector=metadata.name%3D",
            "fieldSelector=metadata.name%3D..",
            "fieldSelector=metadata.name%3Da%252Fb",
            "fieldSelector=metadata.name%3Da%5C%2Cb",
            "fieldSelector=metadata.name%3Dweb,bogus",
            "metadata.name=web",
        ] {
            let i = parse("GET", &format!("/api/v1/namespaces/dev/pods?{query}"));
            assert_eq!((i.verb.as_str(), i.name.as_str()), ("list", ""), "{query}");
        }
        // A named get and a delete keep their own meaning.
        let i = parse(
            "GET",
            "/api/v1/namespaces/dev/pods/api?fieldSelector=metadata.name%3Dweb",
        );
        assert_eq!((i.verb.as_str(), i.name.as_str()), ("get", "api"));
        let i = parse(
            "DELETE",
            "/api/v1/namespaces/dev/pods?fieldSelector=metadata.name%3Dweb",
        );
        assert_eq!((i.verb.as_str(), i.name.as_str()), ("deletecollection", ""));
    }

    #[test]
    fn percent_decoding_leaves_bad_escapes_alone() {
        assert_eq!(percent_decode("a%20b%2Fc"), "a b/c");
        assert_eq!(percent_decode("100%"), "100%");
        assert_eq!(percent_decode("%zz%4"), "%zz%4");
    }
}
