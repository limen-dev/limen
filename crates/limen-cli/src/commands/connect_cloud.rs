//! `limen admin discovery connect`: what it takes to find everything in a cloud
//! account (ADR-0058). It writes two files and calls nothing: Terraform for
//! the read-only access, which the account's owner applies, and the discovery
//! document, which goes through policy like any other.

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail, ensure};
use clap::{Args, Subcommand};
use limen_policy::Policy;
use limen_policy::discovery::{ALL_REGIONS, Provider, Source};

use crate::ui;

#[derive(Debug, Subcommand)]
pub enum ConnectCommand {
    /// An AWS account.
    Aws {
        /// The 12-digit account to scan.
        #[arg(long)]
        account: String,
        /// The IAM role your Limen workers run as. Repeatable.
        #[arg(long = "worker-role", required = true, value_name = "ARN")]
        worker_roles: Vec<String>,
        #[command(flatten)]
        common: Common,
    },
    /// A Google Cloud project.
    Gcp {
        /// The project id to scan.
        #[arg(long)]
        project: String,
        /// The service account your Limen workers run as. Repeatable.
        #[arg(long = "worker-service-account", required = true, value_name = "EMAIL")]
        worker_service_accounts: Vec<String>,
        #[command(flatten)]
        common: Common,
    },
    /// An Azure subscription.
    Azure {
        /// The subscription id to scan.
        #[arg(long)]
        subscription: String,
        /// Object (principal) id of the managed identity your Limen workers run as. Repeatable.
        #[arg(long = "worker-principal", required = true, value_name = "ID")]
        worker_principals: Vec<String>,
        #[command(flatten)]
        common: Common,
    },
}

#[derive(Debug, Args)]
pub struct Common {
    /// Name of the discovery document. Default: the provider and the account.
    #[arg(long)]
    name: Option<String>,
    /// Only this region. Repeatable. Default: every region the account uses.
    #[arg(long = "region")]
    regions: Vec<String>,
    /// Label of the workers that scan the account and serve what they find. Repeatable.
    #[arg(long = "worker-label", value_name = "KEY=VALUE", value_parser = super::parse_label)]
    worker_labels: Vec<(String, String)>,
    /// A tag (a label, on Google Cloud) that becomes a Limen label, for roles to select on. Repeatable.
    #[arg(long = "label-from-tag", value_name = "TAG")]
    labels_from_tags: Vec<String>,
    /// Directory for the two files. Default: the document's name.
    #[arg(long)]
    out: Option<PathBuf>,
}

/// The two files.
struct Files {
    name: String,
    terraform: String,
    document: String,
}

pub fn run(command: &ConnectCommand) -> anyhow::Result<()> {
    let common = match command {
        ConnectCommand::Aws { common, .. }
        | ConnectCommand::Gcp { common, .. }
        | ConnectCommand::Azure { common, .. } => common,
    };
    let files = generate(command, common)?;
    let dir = common
        .out
        .clone()
        .unwrap_or_else(|| PathBuf::from(&files.name));
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let (terraform, document) = (dir.join("main.tf"), dir.join("discovery.yaml"));
    for path in [&terraform, &document] {
        ensure!(
            !path.exists(),
            "{} already exists; choose another --out",
            path.display()
        );
    }
    create(&terraform, &files.terraform)?;
    create(&document, &files.document)?;
    ui::success(&format!(
        "Wrote {} and {}.",
        terraform.display(),
        document.display()
    ));
    if common.worker_labels.is_empty() {
        ui::warn(
            "No --worker-label: every worker that runs discovery scans this account, and serves what it finds.",
        );
    }
    let dir = dir.display();
    ui::hint(&format!(
        "1. Read main.tf, then give Limen the read-only access it describes: terraform -chdir={dir} init && terraform -chdir={dir} apply"
    ));
    ui::hint("2. Start the workers with --discovery (`discovery: true` in the Helm chart).");
    ui::hint(
        "3. Add discovery.yaml to your policy: commit it, or run `limen admin apply` with it and the rest of your policy.",
    );
    ui::hint("4. After a few minutes: limen admin discovery accept --all");
    Ok(())
}

/// Never over an existing file: it may hold someone's changes, or Terraform
/// that is already applied.
fn create(path: &Path, text: &str) -> anyhow::Result<()> {
    std::fs::File::create_new(path)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .with_context(|| format!("writing {}", path.display()))
}

/// Every value goes into Terraform and YAML inside double quotes, so only
/// characters that mean nothing there are let through.
fn plain(what: &str, value: &str) -> anyhow::Result<()> {
    let ok = !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:/@+=,".contains(&b));
    ensure!(ok, "{what} {value:?} has characters it can't have");
    Ok(())
}

fn quoted<'a>(values: impl IntoIterator<Item = &'a String>) -> String {
    let all: Vec<String> = values.into_iter().map(|v| format!("\"{v}\"")).collect();
    format!("[{}]", all.join(", "))
}

fn generate(command: &ConnectCommand, common: &Common) -> anyhow::Result<Files> {
    let (provider, id, workers) = match command {
        ConnectCommand::Aws {
            account,
            worker_roles,
            ..
        } => (Provider::Aws, account, worker_roles),
        ConnectCommand::Gcp {
            project,
            worker_service_accounts,
            ..
        } => (Provider::Gcp, project, worker_service_accounts),
        ConnectCommand::Azure {
            subscription,
            worker_principals,
            ..
        } => (Provider::Azure, subscription, worker_principals),
    };
    let id = &id.to_lowercase();
    plain("the account", id)?;
    for w in workers {
        plain("the worker identity", w)?;
    }
    for v in common.regions.iter().chain(&common.labels_from_tags) {
        plain("the value", v)?;
    }
    for (k, v) in &common.worker_labels {
        plain("the worker label", k)?;
        plain("the worker label", v)?;
    }
    let name = common
        .name
        .clone()
        .unwrap_or_else(|| format!("{}-{id}", provider.as_str()));
    plain("the name", &name)?;

    let (terraform, account) = match provider {
        Provider::Aws => aws(id, workers)?,
        Provider::Gcp => gcp(id, workers)?,
        Provider::Azure => azure(id, workers)?,
    };
    let document = document(provider, &name, &account, common);
    // The same check the control plane makes, before anyone applies anything.
    Policy::parse_yaml([("discovery.yaml", document.as_str())])
        .context("these values don't make a valid discovery document")?;
    Ok(Files {
        name,
        terraform,
        document,
    })
}

fn document(provider: Provider, name: &str, account: &str, common: &Common) -> String {
    let regions = if common.regions.is_empty() {
        ALL_REGIONS.to_owned()
    } else {
        common
            .regions
            .iter()
            .map(|r| format!("\"{r}\""))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut out = format!(
        "# Written by `limen admin discovery connect`. What it finds waits for an admin,\n# and nobody can reach it until then.\nkind: discovery\nversion: v1\nmetadata: {{ name: \"{name}\" }}\nspec:\n  provider: {}\n  accounts:\n    - {account}\n  regions: [{regions}]\n",
        provider.as_str()
    );
    if !common.worker_labels.is_empty() {
        out.push_str("  worker_selector:\n");
        for (k, v) in &common.worker_labels {
            let _ = writeln!(out, "    \"{k}\": \"{v}\"");
        }
    }
    out.push_str("  match:\n");
    for source in Source::ALL.iter().filter(|s| s.provider() == provider) {
        let _ = writeln!(out, "    - type: {}", source.as_str());
        if !common.labels_from_tags.is_empty() {
            let _ = writeln!(
                out,
                "      labels_from_tags: {}",
                quoted(&common.labels_from_tags)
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
fn aws(account: &str, workers: &[String]) -> anyhow::Result<(String, String)> {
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
            _ => bail!("{w:?} must look like arn:aws:iam::<12 digits>:role/<name>"),
        }
    }
    let region = limen_policy::discovery::home_region(partition);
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

fn gcp(project: &str, workers: &[String]) -> anyhow::Result<(String, String)> {
    for w in workers {
        ensure!(
            w.ends_with(".gserviceaccount.com") && w.contains('@'),
            "{w:?} must be a service account's email"
        );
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
  permissions = ["container.clusters.list"]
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

fn azure(subscription: &str, workers: &[String]) -> anyhow::Result<(String, String)> {
    for w in workers {
        ensure!(
            w.len() == 36 && w.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'),
            "{w:?} must be the identity's object (principal) id"
        );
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
    actions = ["Microsoft.ContainerService/managedClusters/read"]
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
    use clap::Parser;

    use super::*;

    #[derive(Debug, Parser)]
    struct Cli {
        #[command(subcommand)]
        command: ConnectCommand,
    }

    fn connect(args: &[&str]) -> anyhow::Result<Files> {
        let cli = Cli::try_parse_from(std::iter::once(&"x").chain(args))?;
        let (ConnectCommand::Aws { common, .. }
        | ConnectCommand::Gcp { common, .. }
        | ConnectCommand::Azure { common, .. }) = &cli.command;
        generate(&cli.command, common)
    }

    const AWS: [&str; 5] = [
        "aws",
        "--account",
        "111122223333",
        "--worker-role",
        "arn:aws:iam::444455556666:role/limen-worker",
    ];
    const GCP: [&str; 5] = [
        "gcp",
        "--project",
        "acme-prod",
        "--worker-service-account",
        "worker@acme-ops.iam.gserviceaccount.com",
    ];
    const AZURE: [&str; 5] = [
        "azure",
        "--subscription",
        "0A1B2C3D-0000-1111-2222-333344445555",
        "--worker-principal",
        "99999999-0000-1111-2222-333344445555",
    ];

    #[test]
    fn each_cloud_gets_every_source_in_every_region() {
        for (args, provider) in [
            (AWS, Provider::Aws),
            (GCP, Provider::Gcp),
            (AZURE, Provider::Azure),
        ] {
            let mut all = args.to_vec();
            all.extend(["--worker-label", "pool=prod", "--label-from-tag", "env"]);
            let files = connect(&all).expect("files");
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
            assert!(files.terraform.contains(args[4]), "the worker is trusted");
            // For `terraform validate` by hand: the files as a person gets them.
            if let Ok(dir) = std::env::var("LIMEN_WRITE_CONNECT_FILES") {
                let dir = Path::new(&dir).join(args[0]);
                std::fs::create_dir_all(&dir).expect("dir");
                std::fs::write(dir.join("main.tf"), files.terraform).expect("write");
            }
        }
    }

    #[test]
    fn values_can_not_break_out_of_the_files() {
        for (i, bad) in [
            (2, "1\" }\nresource \"x\" \"y\" {"),
            (4, "arn:aws:iam::444455556666:role/${file(\"/etc/passwd\")}"),
            (4, "arn:aws:iam::444455556666:user/me"),
            (4, "*"),
            (2, "12345"),
        ] {
            let mut args = AWS;
            args[i] = bad;
            assert!(connect(&args).is_err(), "{bad}");
        }
        let mut args = AWS.to_vec();
        args.extend(["--region", "eu-west-1\", all"]);
        assert!(connect(&args).is_err());
        let mut args = GCP;
        args[4] = "allUsers";
        assert!(connect(&args).is_err());
    }

    #[test]
    fn the_aws_role_is_the_terraform_modules() {
        let module = include_str!("../../../../deploy/terraform/modules/discovery/locals.tf");
        let mut theirs: Vec<&str> = module
            .lines()
            .filter_map(|l| l.trim().strip_prefix('"')?.strip_suffix("\","))
            .collect();
        theirs.sort_unstable();
        assert_eq!(theirs, AWS_ACTIONS);
    }

    #[test]
    fn an_existing_file_is_not_replaced() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("main.tf");
        create(&path, "mine").expect("first");
        create(&path, "other").expect_err("exists");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), "mine");
    }
}
