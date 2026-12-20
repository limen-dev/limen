//! Which cloud identity a worker uses for each role (ADR-0057). On AWS one
//! worker identity asks for any `limen_*` user. On Google Cloud and Azure the
//! token is the identity, so each role needs one of its own.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::discovery::{Provider, valid_service_account, valid_uuid};

/// `service_account` on Google Cloud; `client_id` and `object_id` of a
/// user-assigned managed identity on Azure.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CloudIdentity {
    /// The worker's own identity must be allowed to impersonate it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_account: Option<String>,
    /// What the worker asks a token for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// What the server knows the identity by (its principal id).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_id: Option<String>,
}

impl CloudIdentity {
    /// Whether it names exactly what `cloud` needs, in a form that is safe in
    /// a request path and in SQL.
    pub fn check(&self, cloud: Provider) -> Result<(), String> {
        let ids = (&self.service_account, &self.client_id, &self.object_id);
        match (cloud, ids) {
            (Provider::Gcp, (Some(sa), None, None)) if valid_service_account(sa) => Ok(()),
            (Provider::Azure, (None, Some(client), Some(object)))
                if valid_uuid(client) && valid_uuid(object) =>
            {
                Ok(())
            }
            (Provider::Aws, _) => Err("identities are for gcp and azure".into()),
            (Provider::Gcp, _) => Err(
                "a gcp identity is service_account: <name>@<project>.iam.gserviceaccount.com"
                    .into(),
            ),
            (Provider::Azure, _) => Err(
                "an azure identity is the client_id and object_id of a managed identity, in lower case"
                    .into(),
            ),
        }
    }
}

/// The user the database knows the identity by. On Azure the identity is
/// registered under the role's own name.
#[must_use]
pub fn database_user(mysql: bool, role: &str, identity: &CloudIdentity) -> String {
    match &identity.service_account {
        Some(sa) if mysql => sa.split('@').next().unwrap_or(sa).to_owned(),
        Some(sa) => sa
            .strip_suffix(".gserviceaccount.com")
            .unwrap_or(sa)
            .to_owned(),
        None => role.to_owned(),
    }
}

/// Check a database's identities. Two roles on one identity would be one
/// user, with the rights of both. `limen-` marks the service accounts role
/// bootstrap may touch, as `limen_` does for roles.
pub(crate) fn check_database_identities(
    cloud: Provider,
    mysql: bool,
    identities: &BTreeMap<String, CloudIdentity>,
) -> Result<(), String> {
    let (mut ids, mut users) = (BTreeSet::new(), BTreeSet::new());
    for (role, id) in identities {
        if !crate::valid_db_role(role) {
            return Err(format!("identities: {role:?} is not a limen_* role"));
        }
        id.check(cloud)
            .map_err(|e| format!("identities: {role}: {e}"))?;
        if let Some(sa) = &id.service_account
            && !sa.starts_with("limen-")
        {
            return Err(format!(
                "identities: {role}: the service account's name must start with limen-"
            ));
        }
        let user = database_user(mysql, role, id);
        // PostgreSQL cuts a longer name, and then it is another user's.
        if user.len() > 63 {
            return Err(format!("identities: {role}: {user} is over 63 characters"));
        }
        if !ids.insert(id.service_account.as_ref().or(id.client_id.as_ref())) || !users.insert(user)
        {
            return Err(format!(
                "identities: {role} has the same identity or database user as another role"
            ));
        }
    }
    Ok(())
}

/// Check the identities of a cache's or broker's users. Those names are the
/// admin's own, so only the identities are checked.
pub(crate) fn check_user_identities(
    cloud: Provider,
    identities: &BTreeMap<String, CloudIdentity>,
) -> Result<(), String> {
    let mut ids = BTreeSet::new();
    for (user, id) in identities {
        id.check(cloud)
            .map_err(|e| format!("identities: {user}: {e}"))?;
        if !ids.insert(id.service_account.as_ref().or(id.client_id.as_ref())) {
            return Err(format!(
                "identities: {user} has the same identity as another user"
            ));
        }
    }
    Ok(())
}

/// Check the cloud settings of a cache or broker. `iam` says whether the
/// resource logs in with an identity at all.
pub(crate) fn check_server(
    cloud: Provider,
    iam: bool,
    tls: bool,
    identities: &BTreeMap<String, CloudIdentity>,
) -> Result<(), String> {
    if cloud == Provider::Aws || !iam {
        return if identities.is_empty() {
            Ok(())
        } else {
            Err("identities need cloud: gcp or azure, and identity sign-in".into())
        };
    }
    if !tls {
        return Err("a cloud token is only sent over verified TLS: tls must be on".into());
    }
    if identities.is_empty() {
        return Err("identities must map each user to its cloud identity".into());
    }
    check_user_identities(cloud, identities)
}

/// Check a broker's cloud settings. An Event Hubs token is made for the
/// namespace in the address, so it must be one.
pub(crate) fn check_broker(t: &crate::model::BrokerTarget, kafka: bool) -> Result<(), String> {
    let iam = t.cloud != Provider::Aws && t.sasl.is_none();
    if t.cloud != Provider::Aws && (!kafka || t.aws) {
        return Err("cloud applies to Kafka resources, and not together with aws: true".into());
    }
    check_server(t.cloud, iam, t.tls, &t.identities)?;
    if t.cloud == Provider::Azure && iam && event_hubs_audience(&t.endpoint).is_none() {
        return Err("an azure endpoint must be <namespace>.servicebus.windows.net:9093".into());
    }
    Ok(())
}

/// What a token for an Event Hubs namespace is asked for:
/// `https://<namespace>.servicebus.windows.net`.
#[must_use]
pub fn event_hubs_audience(endpoint: &str) -> Option<String> {
    let host = endpoint.rsplit_once(':')?.0;
    let name = host.strip_suffix(".servicebus.windows.net")?;
    let ok = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    ok.then(|| format!("https://{host}"))
}

/// Check a database target's cloud settings.
pub(crate) fn check_database(
    t: &crate::model::DbTarget,
    mysql: bool,
    redshift: bool,
) -> Result<(), String> {
    if t.cloud == Provider::Aws {
        if !t.identities.is_empty() || t.admin_identity.is_some() {
            return Err("identities and admin_identity need cloud: gcp or azure".into());
        }
        return Ok(());
    }
    if redshift {
        return Err("Redshift is on AWS only".into());
    }
    if !t.iam_auth {
        return if t.identities.is_empty() {
            Ok(())
        } else {
            Err("identities need iam_auth: true".into())
        };
    }
    if t.insecure_dev {
        return Err(
            "a cloud token is only sent over verified TLS: insecure_dev must be off".into(),
        );
    }
    check_database_identities(t.cloud, mysql, &t.identities)?;
    if t.identities.is_empty() {
        return Err("identities must map each limen_* role to its cloud identity".into());
    }
    if let Some(r) = t
        .bootstrap
        .iter()
        .find(|r| !t.identities.contains_key(&r.role))
    {
        return Err(format!("bootstrap role {} has no identity", r.role));
    }
    if let Some(admin) = &t.admin_identity {
        admin
            .check(t.cloud)
            .map_err(|e| format!("admin_identity: {e}"))?;
        if t.identities.values().any(|i| i == admin) {
            return Err("admin_identity must not be a role's identity".into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::model::DbTarget;

    const A: &str = "0a1b2c3d-0000-1111-2222-333344445555";
    const B: &str = "0a1b2c3d-0000-1111-2222-333344445556";

    fn check(extra: &serde_json::Value, mysql: bool) -> Result<(), String> {
        let mut v = json!({ "endpoint": "db:5432" });
        for (k, x) in extra.as_object().expect("object") {
            v[k] = x.clone();
        }
        check_database(
            &serde_json::from_value::<DbTarget>(v).expect("target"),
            mysql,
            false,
        )
    }

    #[test]
    fn each_role_needs_an_identity_of_its_own() {
        let sa = |n: &str, p: &str| json!({ "service_account": format!("{n}@{p}.iam.gserviceaccount.com") });
        let gcp = |ids: serde_json::Value| json!({ "cloud": "gcp", "identities": ids });
        check(
            &gcp(json!({ "limen_ro": sa("limen-ro", "acme-prod") })),
            false,
        )
        .expect("valid");
        for bad in [
            json!({}),
            json!({ "postgres": sa("limen-ro", "acme-prod") }),
            json!({ "limen_ro": sa("app-server", "acme-prod") }),
            json!({ "limen_ro": { "client_id": A, "object_id": B } }),
            json!({ "limen_ro": { "service_account": "limen-ro@x/../y" } }),
            json!({ "limen_ro": sa("limen-ro", "acme-prod"), "limen_rw": sa("limen-ro", "acme-prod") }),
        ] {
            assert!(check(&gcp(bad.clone()), false).is_err(), "{bad}");
        }
        // MySQL drops the project, so these two would be one user there.
        let two = json!({ "limen_ro": sa("limen-ro", "acme-prod"), "limen_rw": sa("limen-ro", "acme-ops") });
        check(&gcp(two.clone()), false).expect("two users on PostgreSQL");
        assert!(check(&gcp(two), true).is_err());
    }

    #[test]
    fn azure_identities_and_their_settings() {
        let ok = json!({ "cloud": "azure", "identities": { "limen_ro": { "client_id": A, "object_id": B } } });
        check(&ok, false).expect("valid");
        for (k, v) in [
            ("insecure_dev", json!(true)),
            ("iam_auth", json!(false)),
            ("cloud", json!("aws")),
            ("cloud", json!("gcp")),
            ("admin_identity", json!({ "client_id": A, "object_id": B })),
            ("bootstrap", json!([{ "role": "limen_rw", "grants": [] }])),
        ] {
            let mut bad = ok.clone();
            bad[k] = v;
            assert!(check(&bad, false).is_err(), "{k}");
        }
    }

    #[test]
    fn the_database_user_follows_the_cloud() {
        let sa = CloudIdentity {
            service_account: Some("limen-ro@acme-prod.iam.gserviceaccount.com".into()),
            ..CloudIdentity::default()
        };
        assert_eq!(
            database_user(false, "limen_ro", &sa),
            "limen-ro@acme-prod.iam"
        );
        assert_eq!(database_user(true, "limen_ro", &sa), "limen-ro");
        assert_eq!(
            database_user(true, "limen_ro", &CloudIdentity::default()),
            "limen_ro"
        );
    }

    /// Components from before this reject fields they don't know.
    #[test]
    fn an_aws_target_is_written_as_before() {
        let t: DbTarget = serde_json::from_value(json!({ "endpoint": "db:5432" })).expect("target");
        let v = serde_json::to_value(&t).expect("json");
        for k in ["cloud", "identities", "admin_identity"] {
            assert!(v.get(k).is_none(), "{k}");
        }
    }

    #[test]
    fn caches_and_brokers_need_tls_and_an_identity_for_each_user() {
        let user = json!({ "client_id": A, "object_id": B });
        let redis = |tls: bool, ids: serde_json::Value| {
            let t: crate::RedisTarget = serde_json::from_value(
                json!({ "endpoint": "c:10000", "cloud": "azure", "tls": tls, "identities": ids }),
            )
            .expect("target");
            check_server(t.cloud, t.iam_auth, t.tls, &t.identities)
        };
        redis(true, json!({ "read": user })).expect("valid");
        assert!(redis(false, json!({ "read": user })).is_err(), "plain text");
        assert!(redis(true, json!({})).is_err(), "nobody mapped");
        assert!(
            redis(true, json!({ "read": user, "write": user })).is_err(),
            "shared"
        );

        let broker = |v: serde_json::Value, kafka: bool| {
            check_broker(&serde_json::from_value(v).expect("target"), kafka)
        };
        let hub = |endpoint: &str| json!({ "endpoint": endpoint, "cloud": "azure", "identities": { "app": user } });
        let good = hub("acme.servicebus.windows.net:9093");
        broker(good.clone(), true).expect("valid");
        assert!(broker(good, false).is_err(), "RabbitMQ has no such sign-in");
        // The token would be made for a name someone else chose.
        assert!(broker(hub("acme.example.com:9093"), true).is_err());
        assert!(broker(hub("a.b/c.servicebus.windows.net:9093"), true).is_err());
    }
}
