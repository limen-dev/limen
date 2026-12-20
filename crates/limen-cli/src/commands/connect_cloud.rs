//! `limen admin connect`: what it takes to find everything in a cloud
//! account (ADR-0058). It writes two files and calls nothing: Terraform for
//! the read-only access, which the account's owner applies, and the discovery
//! document, which goes through policy like any other.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, ensure};
use clap::{Args, Subcommand};
use limen_policy::connect;
use limen_policy::discovery::Provider;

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

pub fn run(command: &ConnectCommand) -> anyhow::Result<()> {
    let common = match command {
        ConnectCommand::Aws { common, .. }
        | ConnectCommand::Gcp { common, .. }
        | ConnectCommand::Azure { common, .. } => common,
    };
    let (provider, account, workers) = match command {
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
    let files = connect::generate(&connect::Request {
        provider,
        account: account.clone(),
        workers: workers.clone(),
        name: common.name.clone(),
        regions: common.regions.clone(),
        worker_labels: common.worker_labels.clone(),
        labels_from_tags: common.labels_from_tags.clone(),
    })
    .map_err(anyhow::Error::msg)?;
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
    // Its own source: applied alone under the default one, it would replace
    // every other document there.
    ui::hint(&format!(
        "3. Add discovery.yaml to your policy: commit it with the rest, or run: limen admin apply {} --source {}",
        document.display(),
        files.name
    ));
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

#[cfg(test)]
mod tests {
    use super::create;

    #[test]
    fn an_existing_file_is_not_replaced() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("main.tf");
        create(&path, "mine").expect("first");
        create(&path, "other").expect_err("exists");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), "mine");
    }
}
