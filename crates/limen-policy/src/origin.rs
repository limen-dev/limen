//! Which cloud, and which service in it, a resource is in. Only for people to
//! read and filter by: nothing decides access from it.

use crate::discovery::{LABEL_SOURCE, Provider, Source};
use crate::model::{MongoFlavor, ResourceDoc, ResourceSpec};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Origin {
    pub provider: Provider,
    /// Empty when only the provider is known.
    pub service: &'static str,
}

impl Provider {
    pub const ALL: [Provider; 3] = [Provider::Aws, Provider::Gcp, Provider::Azure];

    /// The name people know it by.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Provider::Aws => "AWS",
            Provider::Gcp => "Google Cloud",
            Provider::Azure => "Azure",
        }
    }
}

impl From<Source> for Origin {
    fn from(source: Source) -> Self {
        let service = match source {
            Source::Ec2 => "EC2",
            Source::Rds => "RDS",
            Source::Redshift => "Redshift",
            Source::Elasticache => "ElastiCache",
            Source::Eks => "EKS",
            Source::Gce => "Compute Engine",
            Source::Gke => "GKE",
            Source::CloudSql => "Cloud SQL",
            Source::Alloydb => "AlloyDB",
            Source::Memorystore => "Memorystore",
            Source::ManagedKafka => "Managed Kafka",
            Source::AzureVm => "Virtual Machines",
            Source::Aks => "AKS",
            Source::AzureDatabase => "Database",
            Source::AzureRedis => "Redis",
            Source::EventHubs => "Event Hubs",
        };
        Origin {
            provider: source.provider(),
            service,
        }
    }
}

impl Origin {
    /// The console's icon for it: one style for every cloud, the kind of
    /// service in a frame that CSS colours by cloud, or the cloud's logo when
    /// the service isn't known. Not the clouds' own service icons: Google and
    /// Microsoft license theirs for diagrams and documentation only, and one
    /// set reads the same across clouds.
    #[must_use]
    pub fn icon(&self) -> &'static str {
        match self.service {
            "EC2" | "Compute Engine" | "Virtual Machines" => "g-vm",
            "EKS" | "GKE" | "AKS" => "g-k8s",
            "RDS" | "Redshift" | "DocumentDB" | "Cloud SQL" | "AlloyDB" | "Database" => "g-db",
            "ElastiCache" | "Memorystore" | "Redis" => "g-cache",
            "MSK" | "Amazon MQ" | "Managed Kafka" | "Event Hubs" => "g-stream",
            "OpenSearch Service" | "OpenSearch Serverless" => "g-search",
            _ => match self.provider {
                Provider::Aws => "c-aws",
                Provider::Gcp => "c-gcp",
                Provider::Azure => "c-azure",
            },
        }
    }
}

impl std::fmt::Display for Origin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.provider.label())?;
        if !self.service.is_empty() {
            write!(f, " · {}", self.service)?;
        }
        Ok(())
    }
}

impl Origin {
    /// From, in this order: what discovery recorded (or an admin wrote as the
    /// `limen.io/source` label), the cloud's own domain in the address, and
    /// the cloud settings. `None` rather than a guess: a hand-written cluster
    /// says nothing about where it runs.
    #[must_use]
    pub fn of(resource: &ResourceDoc) -> Option<Origin> {
        resource
            .metadata
            .labels
            .get(LABEL_SOURCE)
            .and_then(Source::parse)
            .map(Origin::from)
            .or_else(|| host(&resource.spec).and_then(of_host))
            .or_else(|| declared(&resource.spec))
    }
}

fn host(spec: &ResourceSpec) -> Option<&str> {
    let database = spec
        .postgres
        .as_ref()
        .or(spec.mysql.as_ref())
        .or(spec.redshift.as_ref());
    let search = spec.opensearch.as_ref().or(spec.elasticsearch.as_ref());
    let broker = spec.rabbitmq.as_ref().or(spec.kafka.as_ref());
    let address = None
        .or(spec.ssh.as_ref().map(|t| &t.address))
        .or(database.map(|t| &t.endpoint))
        .or(spec.redis.as_ref().map(|t| &t.endpoint))
        .or(spec.mongodb.as_ref().map(|t| &t.endpoint))
        .or(search.map(|t| &t.endpoint))
        .or(broker.map(|t| &t.endpoint))
        .or(spec.web.as_ref().map(|t| &t.address))
        .or(spec.tcp.as_ref().map(|t| &t.address))?;
    Some(address.rsplit_once(':').map_or(address, |(host, _)| host))
}

/// The service a cloud's own host name belongs to.
fn of_host(host: &str) -> Option<Origin> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let is_under = |domain: &str| {
        host.strip_suffix(domain)
            .is_some_and(|rest| rest.len() > 1 && rest.ends_with('.'))
    };
    for (domain, provider, service) in [
        ("sql.goog", Provider::Gcp, "Cloud SQL"),
        ("alloydb.goog", Provider::Gcp, "AlloyDB"),
        ("database.azure.com", Provider::Azure, "Database"),
        ("redis.azure.net", Provider::Azure, "Redis"),
        ("redis.cache.windows.net", Provider::Azure, "Redis"),
        ("servicebus.windows.net", Provider::Azure, "Event Hubs"),
        ("internal.cloudapp.net", Provider::Azure, "Virtual Machines"),
        ("compute.internal", Provider::Aws, "EC2"),
        ("ec2.internal", Provider::Aws, "EC2"),
    ] {
        if is_under(domain) {
            return Some(Origin { provider, service });
        }
    }
    if is_under("cloud.goog") && host.split('.').any(|part| part == "managedkafka") {
        return Some(Source::ManagedKafka.into());
    }
    // <name>.<zone>.c.<project>.internal, or without the zone.
    let mut parts = host.rsplit('.');
    if parts.next() == Some("internal") && parts.nth(1) == Some("c") {
        return Some(Source::Gce.into());
    }
    let name = host
        .strip_suffix(".amazonaws.com")
        .or_else(|| host.strip_suffix(".amazonaws.com.cn"))?;
    // The service is the last part, or the one before the region: never
    // earlier, where a customer picks the words.
    let service = name.rsplit('.').take(2).find_map(|part| {
        Some(match part {
            "rds" => "RDS",
            "redshift" | "redshift-serverless" => "Redshift",
            "cache" => "ElastiCache",
            "docdb" => "DocumentDB",
            "es" => "OpenSearch Service",
            "aoss" => "OpenSearch Serverless",
            "kafka" | "kafka-serverless" => "MSK",
            "mq" => "Amazon MQ",
            "compute" | "compute-1" => "EC2",
            _ => return None,
        })
    });
    Some(Origin {
        provider: Provider::Aws,
        service: service.unwrap_or_default(),
    })
}

/// From the settings, for an address that doesn't tell (a private name, an IP).
fn declared(spec: &ResourceSpec) -> Option<Origin> {
    let at = |provider, service| Some(Origin { provider, service });
    if spec.redshift.is_some() {
        return at(Provider::Aws, "Redshift");
    }
    if let Some(t) = spec.postgres.as_ref().or(spec.mysql.as_ref()) {
        return match t.cloud {
            Provider::Aws if t.iam_auth => at(Provider::Aws, "RDS"),
            Provider::Aws => None,
            // Cloud SQL or AlloyDB.
            Provider::Gcp => at(Provider::Gcp, ""),
            Provider::Azure => at(Provider::Azure, "Database"),
        };
    }
    if let Some(t) = &spec.redis {
        return match t.cloud {
            Provider::Aws if t.iam_auth => at(Provider::Aws, "ElastiCache"),
            Provider::Aws => None,
            Provider::Gcp => at(Provider::Gcp, "Memorystore"),
            Provider::Azure => at(Provider::Azure, "Redis"),
        };
    }
    if let Some(t) = &spec.kafka {
        return match t.cloud {
            Provider::Aws if t.aws => at(Provider::Aws, "MSK"),
            Provider::Aws => None,
            Provider::Gcp => at(Provider::Gcp, "Managed Kafka"),
            Provider::Azure => at(Provider::Azure, "Event Hubs"),
        };
    }
    if spec.rabbitmq.as_ref().is_some_and(|t| t.aws) {
        return at(Provider::Aws, "Amazon MQ");
    }
    if let Some(t) = spec.opensearch.as_ref().filter(|t| t.aws) {
        let service = if t.serverless {
            "OpenSearch Serverless"
        } else {
            "OpenSearch Service"
        };
        return at(Provider::Aws, service);
    }
    if spec
        .mongodb
        .as_ref()
        .is_some_and(|t| t.flavor == MongoFlavor::Documentdb)
    {
        return at(Provider::Aws, "DocumentDB");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_service_has_a_glyph_in_one_style_and_an_unknown_one_its_clouds_logo() {
        assert_eq!(Origin::from(Source::Ec2).icon(), "g-vm");
        assert_eq!(Origin::from(Source::Gke).icon(), "g-k8s");
        assert_eq!(Origin::from(Source::EventHubs).icon(), "g-stream");
        for s in Source::ALL {
            assert!(Origin::from(s).icon().starts_with("g-"), "{s:?}");
        }
        let unknown = Origin {
            provider: Provider::Gcp,
            service: "",
        };
        assert_eq!(unknown.icon(), "c-gcp");
    }

    fn of(labels: &str, spec: &str) -> String {
        let doc: ResourceDoc = serde_json::from_value(serde_json::json!({
            "version": "v1",
            "metadata": { "name": "r", "labels": serde_json::from_str::<serde_json::Value>(labels).expect("labels") },
            "spec": serde_json::from_str::<serde_json::Value>(spec).expect("spec"),
        }))
        .expect("resource");
        Origin::of(&doc).map_or_else(String::new, |o| o.to_string())
    }

    #[test]
    fn every_discovery_source_has_a_provider_and_a_service() {
        for source in Source::ALL {
            let origin = Origin::from(source);
            assert!(!origin.service.is_empty(), "{source:?}");
            let labels = format!(r#"{{"limen.io/source":"{}"}}"#, source.as_str());
            assert_eq!(
                of(&labels, r#"{"kubernetes":{"cluster_name":"c"}}"#),
                origin.to_string()
            );
        }
        // What discovery recorded beats the address.
        assert_eq!(
            of(
                r#"{"limen.io/source":"gke"}"#,
                r#"{"tcp":{"address":"a.b.eu-west-1.rds.amazonaws.com:1"}}"#
            ),
            "Google Cloud · GKE"
        );
    }

    #[test]
    fn a_cloud_host_name_says_which_service() {
        for (host, want) in [
            ("orders.abc.eu-west-1.rds.amazonaws.com", "AWS · RDS"),
            ("orders.abc.cn-north-1.rds.amazonaws.com.cn", "AWS · RDS"),
            ("wh.abc.eu-west-1.redshift.amazonaws.com", "AWS · Redshift"),
            ("master.c.abc.euw1.cache.amazonaws.com", "AWS · ElastiCache"),
            (
                "c.cluster-abc.eu-west-1.docdb.amazonaws.com",
                "AWS · DocumentDB",
            ),
            (
                "search-logs.eu-west-1.es.amazonaws.com",
                "AWS · OpenSearch Service",
            ),
            ("b-1.x.abc.c2.kafka.eu-west-1.amazonaws.com", "AWS · MSK"),
            ("b-123.mq.eu-west-1.amazonaws.com", "AWS · Amazon MQ"),
            ("ec2-1-2-3-4.eu-west-1.compute.amazonaws.com", "AWS · EC2"),
            ("ip-10-0-0-1.eu-west-1.compute.internal", "AWS · EC2"),
            ("something.eu-west-1.amazonaws.com", "AWS"),
            // A name the customer chose is not evidence.
            ("rds.kafka.x.eu-west-1.elb.amazonaws.com", "AWS"),
            ("abc.def.europe-west1.sql.goog", "Google Cloud · Cloud SQL"),
            (
                "abc.def.europe-west1.alloydb.goog",
                "Google Cloud · AlloyDB",
            ),
            (
                "bootstrap.c.europe-west1.managedkafka.p.cloud.goog",
                "Google Cloud · Managed Kafka",
            ),
            (
                "web-1.europe-west1-b.c.acme-prod.internal",
                "Google Cloud · Compute Engine",
            ),
            ("orders.postgres.database.azure.com", "Azure · Database"),
            ("ORDERS.MySQL.Database.Azure.com.", "Azure · Database"),
            ("c.westeurope.redis.azure.net", "Azure · Redis"),
            ("c.redis.cache.windows.net", "Azure · Redis"),
            ("acme.servicebus.windows.net", "Azure · Event Hubs"),
            // Not a cloud's name.
            ("10.0.0.1", ""),
            ("db.corp.internal", ""),
            ("rds.amazonaws.com.evil.example", ""),
            ("evilsql.goog", ""),
            ("sql.goog", ""),
        ] {
            assert_eq!(
                of("{}", &format!(r#"{{"tcp":{{"address":"{host}:1"}}}}"#)),
                want,
                "{host}"
            );
        }
    }

    #[test]
    fn settings_decide_when_the_address_does_not() {
        for (spec, want) in [
            (r#"{"postgres":{"endpoint":"db.corp:5432"}}"#, "AWS · RDS"),
            (
                r#"{"postgres":{"endpoint":"db.corp:5432","iam_auth":false}}"#,
                "",
            ),
            (
                r#"{"mysql":{"endpoint":"db.corp:1","cloud":"gcp"}}"#,
                "Google Cloud",
            ),
            (
                r#"{"mysql":{"endpoint":"db.corp:1","cloud":"azure","iam_auth":false}}"#,
                "Azure · Database",
            ),
            (
                r#"{"redshift":{"endpoint":"db.corp:1","iam_auth":false}}"#,
                "AWS · Redshift",
            ),
            (r#"{"redis":{"endpoint":"r.corp:1"}}"#, "AWS · ElastiCache"),
            (r#"{"redis":{"endpoint":"r.corp:1","iam_auth":false}}"#, ""),
            (
                r#"{"redis":{"endpoint":"r.corp:1","cloud":"gcp"}}"#,
                "Google Cloud · Memorystore",
            ),
            (r#"{"kafka":{"endpoint":"k.corp:1"}}"#, ""),
            (
                r#"{"kafka":{"endpoint":"k.corp:1","aws":true}}"#,
                "AWS · MSK",
            ),
            (
                r#"{"kafka":{"endpoint":"k.corp:1","cloud":"gcp"}}"#,
                "Google Cloud · Managed Kafka",
            ),
            (
                r#"{"rabbitmq":{"endpoint":"k.corp:1","aws":true}}"#,
                "AWS · Amazon MQ",
            ),
            (
                r#"{"opensearch":{"endpoint":"o.corp:1","aws":true,"serverless":true}}"#,
                "AWS · OpenSearch Serverless",
            ),
            (
                r#"{"mongodb":{"endpoint":"m.corp:1","flavor":"documentdb"}}"#,
                "AWS · DocumentDB",
            ),
            (r#"{"mongodb":{"endpoint":"m.corp:1"}}"#, ""),
            // Nothing in a hand-written cluster or host says where it runs.
            (r#"{"kubernetes":{"cluster_name":"prod"}}"#, ""),
            (r#"{"ssh":{"address":"10.0.0.1:22"}}"#, ""),
        ] {
            assert_eq!(of("{}", spec), want, "{spec}");
        }
    }
}
