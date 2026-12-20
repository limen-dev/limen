//! Connecting a cloud account (ADR-0058): the two files it takes. Terraform for
//! the read-only access, which the account's owner applies, and a discovery
//! document, which goes through policy like any other. Nothing is called.

use std::fmt::Write as _;

use crate::Policy;
use crate::discovery::{ALL_REGIONS, Provider, Source};

/// What to connect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub provider: Provider,
    /// The 12-digit account, project id or subscription id.
    pub account: String,
    /// Who may use the access: role ARNs, service account emails, or object
    /// ids of managed identities.
    pub workers: Vec<String>,
    /// Name of the document. Default: the provider and the account.
    pub name: Option<String>,
    /// Empty means every region the account uses.
    pub regions: Vec<String>,
    /// Which workers scan the account and serve what they find.
    pub worker_labels: Vec<(String, String)>,
    pub labels_from_tags: Vec<String>,
}

/// The two files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Files {
    pub name: String,
    pub terraform: String,
    pub document: String,
}

/// Every value goes into Terraform and YAML inside double quotes, so only
/// characters that mean nothing there are let through.
fn plain(what: &str, value: &str) -> Result<(), String> {
    let ok = !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:/@+=,".contains(&b));
    if ok {
        Ok(())
    } else {
        Err(format!("{what} {value:?} has characters it can't have"))
    }
}

fn quoted<'a>(values: impl IntoIterator<Item = &'a String>) -> String {
    let all: Vec<String> = values.into_iter().map(|v| format!("\"{v}\"")).collect();
    format!("[{}]", all.join(", "))
}

/// Write the files for `r`.
///
/// # Errors
/// If a value isn't what it should be, or doesn't make a valid document.
pub fn generate(r: &Request) -> Result<Files, String> {
    let (provider, workers) = (r.provider, &r.workers);
    if workers.is_empty() {
        return Err("name at least one worker identity".into());
    }
    let id = &r.account.trim().to_lowercase();
    plain("the account", id)?;
    for w in workers {
        plain("the worker identity", w)?;
    }
    for v in r.regions.iter().chain(&r.labels_from_tags) {
        plain("the value", v)?;
    }
    for (k, v) in &r.worker_labels {
        plain("the worker label", k)?;
        plain("the worker label", v)?;
    }
    let name = r
        .name
        .clone()
        .unwrap_or_else(|| format!("{}-{id}", provider.as_str()));
    plain("the name", &name)?;

    let (terraform, account) = match provider {
        Provider::Aws => aws(id, workers)?,
        Provider::Gcp => gcp(id, workers)?,
        Provider::Azure => azure(id, workers)?,
    };
    let document = document(&name, &account, r);
    // The same check the control plane makes, before anyone applies anything.
    Policy::parse_yaml([("discovery.yaml", document.as_str())])
        .map_err(|e| format!("these values don't make a valid discovery document: {e}"))?;
    Ok(Files {
        name,
        terraform,
        document,
    })
}

fn document(name: &str, account: &str, r: &Request) -> String {
    let regions = if r.regions.is_empty() {
        ALL_REGIONS.to_owned()
    } else {
        r.regions
            .iter()
            .map(|v| format!("\"{v}\""))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut out = format!(
        "# Written by `limen admin discovery connect`. What it finds waits for an admin,\n# and nobody can reach it until then.\nkind: discovery\nversion: v1\nmetadata: {{ name: \"{name}\" }}\nspec:\n  provider: {}\n  accounts:\n    - {account}\n  regions: [{regions}]\n",
        r.provider.as_str()
    );
    if !r.worker_labels.is_empty() {
        out.push_str("  worker_selector:\n");
        for (k, v) in &r.worker_labels {
            let _ = writeln!(out, "    \"{k}\": \"{v}\"");
        }
    }
    out.push_str("  match:\n");
    for source in Source::ALL.iter().filter(|s| s.provider() == r.provider) {
        let _ = writeln!(out, "    - type: {}", source.as_str());
        if !r.labels_from_tags.is_empty() {
            let _ = writeln!(
                out,
                "      labels_from_tags: {}",
                quoted(&r.labels_from_tags)
            );
        }
    }
    out
}

/// As `deploy/terraform/modules/discovery` grants (a test compares them).
const AWS_ACTIONS: [&str; 12] = [
    "ec2:DescribeInstances",
    "ec2:DescribeRegions",
    "ec2:GetConsoleOutput",
    "eks:DescribeCluster",
    "eks:ListClusters",
    "elasticache:DescribeReplicationGroups",
    "elasticache:ListTagsForResource",
    "rds:DescribeDBClusters",
    "rds:DescribeDBInstances",
    "rds:ListTagsForResource",
    "redshift:DescribeClusters",
    "sts:GetCallerIdentity",
];

/// The Terraform, and the document's `accounts` entry.
fn aws(account: &str, workers: &[String]) -> Result<(String, String), String> {
    let mut partition = "aws";
    for w in workers {
        let parts: Vec<&str> = w.splitn(6, ':').collect();
        match parts[..] {
            [
                "arn",
                p @ ("aws" | "aws-cn" | "aws-us-gov"),
                "iam",
                "",
                id,
                role,
            ] if id.len() == 12 && role.starts_with("role/") => {
                partition = p;
            }
            _ => {
                return Err(format!(
                    "{w:?} must look like arn:aws:iam::<12 digits>:role/<name>"
                ));
            }
        }
    }
    let region = crate::discovery::home_region(partition);
    let mut actions = String::new();
    for a in AWS_ACTIONS {
        let _ = writeln!(actions, "        \"{a}\",");
    }
    let terraform = format!(
        r#"# Read-only access for Limen to find resources in AWS account {account}.
# It can describe and list. It can't change anything or read stored data.

terraform {{
  required_providers {{
    aws = {{ source = "hashicorp/aws" }}
  }}
}}

provider "aws" {{
  region              = "{region}" # IAM is global; any region works
  allowed_account_ids = ["{account}"]
}}

resource "aws_iam_role" "discovery" {{
  name        = "limen-discovery"
  description = "Limen workers assume this role to find resources (describe only)"
  assume_role_policy = jsonencode({{
    Version = "2012-10-17"
    Statement = [{{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = {{ AWS = {workers} }}
    }}]
  }})
}}

resource "aws_iam_role_policy" "describe" {{
  name = "describe"
  role = aws_iam_role.discovery.id
  policy = jsonencode({{
    Version = "2012-10-17"
    Statement = [{{
      Effect   = "Allow"
      Resource = "*" # describe calls can't be limited to a resource
      Action = [
{actions}      ]
    }}]
  }})
}}

# A worker whose role is in another account also needs this policy there.
output "policy_for_workers_in_other_accounts" {{
  value = jsonencode({{
    Version = "2012-10-17"
    Statement = [{{
      Effect   = "Allow"
      Action   = "sts:AssumeRole"
      Resource = aws_iam_role.discovery.arn
    }}]
  }})
}}
"#,
        workers = quoted(workers)
    );
    Ok((
        terraform,
        format!("role_arn: \"arn:{partition}:iam::{account}:role/limen-discovery\""),
    ))
}

fn gcp(project: &str, workers: &[String]) -> Result<(String, String), String> {
    for w in workers {
        if !(w.ends_with(".gserviceaccount.com") && w.contains('@')) {
            return Err(format!("{w:?} must be a service account's email"));
        }
    }
    let terraform = format!(
        r#"# Read-only access for Limen to find resources in Google Cloud project {project}.
# It can list. It can't change, open or connect to anything.

terraform {{
  required_providers {{
    google = {{ source = "hashicorp/google" }}
  }}
}}

provider "google" {{
  project = "{project}"
}}

resource "google_service_account" "discovery" {{
  account_id   = "limen-discovery"
  display_name = "Limen discovery (list only)"
}}

# Not roles/container.clusterViewer: that also lets its holder connect.
resource "google_project_iam_custom_role" "discovery" {{
  role_id     = "limenDiscovery"
  title       = "Limen discovery"
  permissions = [
    "alloydb.instances.list",
    "cloudsql.instances.list",
    "compute.instances.getGuestAttributes",
    "compute.instances.list",
    "container.clusters.list",
    "managedkafka.clusters.list",
    "managedkafka.locations.list",
    "memorystore.instances.list",
    "redis.instances.list",
  ]
}}

resource "google_project_iam_member" "discovery" {{
  project = "{project}"
  role    = google_project_iam_custom_role.discovery.name
  member  = google_service_account.discovery.member
}}

# The workers act as it, for 15 minutes at a time. There is no key file.
resource "google_service_account_iam_member" "workers" {{
  for_each           = toset({workers})
  service_account_id = google_service_account.discovery.name
  role               = "roles/iam.serviceAccountTokenCreator"
  member             = "serviceAccount:${{each.value}}"
}}
"#,
        workers = quoted(workers)
    );
    Ok((
        terraform,
        format!(
            "project: \"{project}\"\n      service_account: \"limen-discovery@{project}.iam.gserviceaccount.com\""
        ),
    ))
}

fn azure(subscription: &str, workers: &[String]) -> Result<(String, String), String> {
    for w in workers {
        if !(w.len() == 36 && w.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')) {
            return Err(format!(
                "{w:?} must be the identity's object (principal) id"
            ));
        }
    }
    let terraform = format!(
        r#"# Read-only access for Limen to find resources in Azure subscription
# {subscription}. It can list. It can't change or connect to anything.

terraform {{
  required_providers {{
    azurerm = {{ source = "hashicorp/azurerm" }}
  }}
}}

provider "azurerm" {{
  features {{}}
  subscription_id = "{subscription}"
}}

resource "azurerm_role_definition" "discovery" {{
  name              = "Limen discovery {subscription}"
  scope             = "/subscriptions/{subscription}"
  assignable_scopes = ["/subscriptions/{subscription}"]
  permissions {{
    actions = [
      "Microsoft.Cache/redis/read",
      "Microsoft.Cache/redisEnterprise/databases/read",
      "Microsoft.Cache/redisEnterprise/read",
      "Microsoft.Compute/virtualMachines/read",
      "Microsoft.Compute/virtualMachines/retrieveBootDiagnosticsData/action",
      "Microsoft.ContainerService/managedClusters/read",
      "Microsoft.DBforMySQL/flexibleServers/read",
      "Microsoft.DBforPostgreSQL/flexibleServers/read",
      "Microsoft.EventHub/namespaces/read",
      "Microsoft.Network/networkInterfaces/read",
    ]
  }}
}}

resource "azurerm_role_assignment" "workers" {{
  for_each           = toset({workers})
  scope              = "/subscriptions/{subscription}"
  role_definition_id = azurerm_role_definition.discovery.role_definition_resource_id
  principal_id       = each.value
  principal_type     = "ServicePrincipal"
}}
"#,
        workers = quoted(workers)
    );
    Ok((terraform, format!("subscription: \"{subscription}\"")))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCOUNT: &str = "111122223333";

    fn request(provider: Provider) -> Request {
        let (account, worker) = match provider {
            Provider::Aws => (ACCOUNT, "arn:aws:iam::444455556666:role/limen-worker"),
            Provider::Gcp => ("acme-prod", "worker@acme-ops.iam.gserviceaccount.com"),
            Provider::Azure => (
                "0A1B2C3D-0000-1111-2222-333344445555",
                "99999999-0000-1111-2222-333344445555",
            ),
        };
        Request {
            provider,
            account: account.into(),
            workers: vec![worker.into()],
            name: None,
            regions: vec![],
            worker_labels: vec![("pool".into(), "prod".into())],
            labels_from_tags: vec!["env".into()],
        }
    }

    #[test]
    fn each_cloud_gets_every_source_in_every_region() {
        for provider in [Provider::Aws, Provider::Gcp, Provider::Azure] {
            let r = request(provider);
            let files = generate(&r).expect("files");
            let policy = Policy::parse_yaml([("d.yaml", files.document.as_str())]).expect("valid");
            let doc = policy.discovery().next().expect("document");
            assert!(doc.spec.all_regions());
            let found: Vec<Source> = doc.spec.matchers.iter().map(|m| m.source).collect();
            let want: Vec<Source> = Source::ALL
                .into_iter()
                .filter(|s| s.provider() == provider)
                .collect();
            assert_eq!(found, want);
            assert!(
                doc.spec
                    .matchers
                    .iter()
                    .all(|m| m.labels_from_tags == ["env"])
            );
            assert!(doc.spec.auto_accept.is_empty(), "everything waits");
            assert!(
                files.terraform.contains(&r.workers[0]),
                "the worker is trusted"
            );
            // For `terraform validate` by hand: the file as a person gets it.
            if let Ok(dir) = std::env::var("LIMEN_WRITE_CONNECT_FILES") {
                let dir = std::path::Path::new(&dir).join(provider.as_str());
                std::fs::create_dir_all(&dir).expect("dir");
                std::fs::write(dir.join("main.tf"), files.terraform).expect("write");
            }
        }
    }

    #[test]
    fn values_can_not_break_out_of_the_files() {
        let bad = |change: &dyn Fn(&mut Request), provider| {
            let mut r = request(provider);
            change(&mut r);
            assert!(generate(&r).is_err(), "{r:?}");
        };
        for account in ["1\" }\nresource \"x\" \"y\" {", "12345", ""] {
            bad(&|r| r.account = account.into(), Provider::Aws);
        }
        for worker in [
            "arn:aws:iam::444455556666:role/${file(\"/etc/passwd\")}",
            "arn:aws:iam::444455556666:user/me",
            "*",
        ] {
            bad(&|r| r.workers = vec![worker.into()], Provider::Aws);
        }
        bad(&|r| r.workers = vec![], Provider::Aws);
        bad(
            &|r| r.regions = vec!["eu-west-1\", all".into()],
            Provider::Aws,
        );
        bad(&|r| r.workers = vec!["allUsers".into()], Provider::Gcp);
        bad(
            &|r| r.workers = vec!["me@example.com".into()],
            Provider::Azure,
        );
    }

    #[test]
    fn the_aws_role_is_the_terraform_modules() {
        let module = include_str!("../../../deploy/terraform/modules/discovery/locals.tf");
        let mut theirs: Vec<&str> = module
            .lines()
            .filter_map(|l| l.trim().strip_prefix('"')?.strip_suffix("\","))
            .collect();
        theirs.sort_unstable();
        assert_eq!(theirs, AWS_ACTIONS);
    }
}
