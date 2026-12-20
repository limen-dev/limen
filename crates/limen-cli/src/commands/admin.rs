//! `limen admin ...`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, bail};
use clap::Subcommand;
use limen_proto::v1::admin_client::AdminClient;
use limen_proto::v1::{
    ApplyPolicyRequest, CreateJoinTokenRequest, GetPolicyRequest, KillSessionRequest,
    ListComponentsRequest, ListLocksRequest, LockUserRequest, PolicySource, RevokeComponentRequest,
    UnlockUserRequest,
};

use crate::api;
use crate::ui;

#[derive(Debug, Subcommand)]
pub enum AdminCommand {
    /// The management API: read policy documents and write resources, as an admin or as a bot
    /// with a policy_writer grant.
    Manage {
        #[command(subcommand)]
        command: super::manage::ManageCommand,
    },
    /// Validate and apply role, mapping, and resource YAML. Files or directories.
    Apply {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Show what would change without applying it.
        #[arg(long)]
        dry_run: bool,
        /// Where the policy came from, recorded in the audit trail (for example a Git SHA).
        #[arg(long)]
        source_ref: Option<String>,
        /// Refuse to apply unless the policy's own `policy_test` cases pass.
        #[arg(long)]
        require_tests: bool,
        /// The source these files replace. Documents other sources (and
        /// Terraform) manage are left alone; naming one is refused.
        #[arg(long, default_value = "default")]
        source: String,
    },
    /// Show the active policy version.
    Policy,
    /// Join tokens for proxies and workers.
    Token {
        #[command(subcommand)]
        command: TokenCommand,
    },
    /// List enrolled proxies and workers, with their tunnels.
    Components,
    /// Refuse a user's logins and sessions, and end their open sessions.
    Lock {
        /// The user's name, as in the audit trail.
        username: String,
        /// Why. Recorded in the audit trail.
        #[arg(long)]
        reason: String,
    },
    /// Lift a lock. The user can log in again.
    Unlock { username: String },
    /// List locked users.
    Locks,
    /// Stop honouring a proxy's or worker's certificate. Its tunnels drop within about 10 seconds.
    Revoke {
        /// The component ID, from `limen admin components`.
        component_id: String,
        /// Why. Recorded in the audit trail.
        #[arg(long)]
        reason: String,
    },
    /// Access reviews and the roles they withhold.
    Review {
        #[command(subcommand)]
        command: super::review::ReviewCommand,
    },
    /// Test that the controls work, and keep a signed report (ADR-0053).
    Selftest {
        #[command(subcommand)]
        command: super::selftest::SelftestCommand,
    },
    /// A signed pack of compliance evidence for a period.
    Evidence {
        /// First day, as 2026-01-01.
        #[arg(long)]
        from: String,
        /// The day after the last, as 2026-04-01.
        #[arg(long)]
        to: String,
        #[arg(long, default_value = "limen-evidence.json")]
        out: PathBuf,
    },
    /// Resources workers found in a cloud account, waiting for you.
    Discovery {
        #[command(subcommand)]
        command: DiscoveryCommand,
    },
    /// Active access grants, from approved requests and break-glass.
    Grants {
        /// Also grants that ended in the last 30 days.
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// End an access grant, and the sessions it allowed.
    RevokeGrant {
        /// The request id, from `limen admin grants`.
        request_id: String,
        /// Why. Recorded in the audit trail.
        #[arg(long)]
        reason: String,
    },
    /// End one live session.
    KillSession {
        /// The session ID, from `session.start` in the audit trail.
        session_id: String,
        /// Why. Recorded in the audit trail.
        #[arg(long)]
        reason: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum DiscoveryCommand {
    /// List discovered resources. Pending ones and pending changes come first.
    Status {
        /// pending, accepted, rejected, stale, or changed.
        #[arg(long)]
        state: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Set up discovery for a whole cloud account: writes Terraform for read-only
    /// access, and the discovery document.
    Connect {
        #[command(subcommand)]
        cloud: super::connect_cloud::ConnectCommand,
    },
    /// Make a discovered resource (or its pending change) real.
    Accept {
        /// The key, from `limen admin discovery status`.
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        key: Option<String>,
        /// Every new resource that is waiting. Changes to accepted ones still
        /// need a look each.
        #[arg(long)]
        all: bool,
        /// With --all: only what this discovery document found.
        #[arg(long, requires = "all")]
        document: Option<String>,
        /// With --all: only this source (ec2, rds, gke, ...).
        #[arg(long, requires = "all")]
        source: Option<String>,
        /// With --all: don't ask.
        #[arg(long, requires = "all")]
        yes: bool,
        #[arg(long)]
        note: Option<String>,
    },
    /// Turn a discovered resource away.
    Reject {
        key: String,
        #[arg(long)]
        note: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum TokenCommand {
    /// Create a single-use join token.
    Create {
        /// proxy or worker.
        #[arg(long, default_value = "worker")]
        kind: String,
        /// Labels for the enrolled component, as key=value. Repeatable.
        #[arg(long = "label")]
        labels: Vec<String>,
        /// How long the token stays valid, for example 15m.
        #[arg(long, default_value = "15m")]
        ttl: String,
        /// DNS names a proxy may put in its certificate. Repeatable.
        #[arg(long = "dns-name")]
        dns_names: Vec<String>,
        /// Name the enrolled component may have: exact (given to it even if
        /// it asks for none), or a pattern with one `*` matching zero or more
        /// of a-z, 0-9 and - (it then picks one with `--name`), such as
        /// 'prod-a-*'. Names are for display; the ID stays the identity.
        #[arg(long)]
        name: Option<String>,
    },
}

#[allow(clippy::too_many_lines)] // one arm per command
pub async fn run(proxy: Option<&str>, command: AdminCommand) -> anyhow::Result<()> {
    // Only writes files, so it needs no login.
    let command = match command {
        AdminCommand::Discovery {
            command: DiscoveryCommand::Connect { cloud },
        } => return super::connect_cloud::run(&cloud),
        other => other,
    };
    let (_, channel) = api::authenticated(proxy)?;
    let mut admin = AdminClient::new(channel);
    match command {
        // Its own client and its own login check: bots may use it too.
        AdminCommand::Manage { command } => super::manage::run(proxy, command).await?,
        AdminCommand::Apply {
            paths,
            dry_run,
            source_ref,
            require_tests,
            source,
        } => {
            let sources = collect_sources(&paths)?;
            let resp = admin
                .apply_policy(ApplyPolicyRequest {
                    sources,
                    dry_run,
                    source_ref: source_ref.unwrap_or_default(),
                    require_tests,
                    source,
                    replay_days: 0,
                })
                .await
                .map_err(|s| api::status_error(&s))?
                .into_inner();
            let diff = resp.diff.unwrap_or_default();
            for name in &diff.added {
                anstream::println!("{}", ui::green(&format!("+ {name}")));
            }
            for name in &diff.changed {
                anstream::println!("{}", ui::yellow(&format!("~ {name}")));
            }
            for name in &diff.removed {
                anstream::println!("{}", ui::red(&format!("- {name}")));
            }
            if !resp.access_changes.is_empty() {
                anstream::println!("\n{}", ui::bold("Who gains or loses access"));
                for line in &resp.access_changes {
                    match line.strip_prefix("+ ") {
                        Some(text) => anstream::println!("  {}", ui::yellow(&format!("+ {text}"))),
                        None => anstream::println!("  {}", ui::green(line)),
                    }
                }
                println!();
            }
            for w in &resp.warnings {
                ui::warn(w);
            }
            let failed = resp.test_results.iter().filter(|t| !t.passed).count();
            if !resp.test_results.is_empty() {
                if failed == 0 {
                    ui::success(&format!(
                        "{} policy test case(s) pass.",
                        resp.test_results.len()
                    ));
                } else {
                    ui::warn(&format!(
                        "{failed} of {} policy test case(s) fail; run `limen policy test` for details.",
                        resp.test_results.len()
                    ));
                }
            }
            if diff.added.is_empty() && diff.changed.is_empty() && diff.removed.is_empty() {
                ui::success(&format!(
                    "No changes. Policy version {} is current.",
                    resp.version
                ));
            } else if !resp.pending_change_id.is_empty() {
                ui::warn(&format!(
                    "Held for approval: it widens standing access, and another admin approves it with `limen admin manage changes approve {}`.",
                    resp.pending_change_id
                ));
            } else if resp.applied {
                ui::success(&format!(
                    "Applied policy version {} ({})",
                    ui::bold(&resp.version.to_string()),
                    ui::dim(&resp.digest[..12.min(resp.digest.len())])
                ));
            } else {
                ui::info("Dry run: nothing was applied.");
            }
        }
        AdminCommand::Policy => {
            let p = admin
                .get_policy(GetPolicyRequest {})
                .await
                .map_err(|s| api::status_error(&s))?
                .into_inner();
            anstream::println!(
                "{}",
                ui::key_values(&[
                    ("Version", ui::bold(&p.version.to_string())),
                    ("Digest", p.digest.clone()),
                    (
                        "Author",
                        if p.author.is_empty() {
                            "-".into()
                        } else {
                            p.author.clone()
                        }
                    ),
                    ("Resources", p.resource_count.to_string()),
                ])
            );
        }
        AdminCommand::Token {
            command:
                TokenCommand::Create {
                    kind,
                    labels,
                    ttl,
                    dns_names,
                    name,
                },
        } => {
            let labels = labels
                .iter()
                .map(|l| {
                    l.split_once('=')
                        .map(|(k, v)| (k.to_owned(), v.to_owned()))
                        .with_context(|| format!("label {l:?} must be key=value"))
                })
                .collect::<anyhow::Result<HashMap<_, _>>>()?;
            let ttl = parse_ttl(&ttl)?;
            let resp = admin
                .create_join_token(CreateJoinTokenRequest {
                    kind,
                    ttl_seconds: u32::try_from(ttl.as_secs()).unwrap_or(u32::MAX),
                    labels,
                    dns_names,
                    name: name.unwrap_or_default(),
                })
                .await
                .map_err(|s| api::status_error(&s))?
                .into_inner();
            println!("{}", resp.token);
            ui::warn(&format!(
                "Single use. Expires at {}.",
                time::OffsetDateTime::from_unix_timestamp(resp.expires_at_unix)
                    .map(|t| t.to_string())
                    .unwrap_or_default()
            ));
        }
        AdminCommand::Components => {
            let resp = admin
                .list_components(ListComponentsRequest {})
                .await
                .map_err(|s| api::status_error(&s))?
                .into_inner();
            let now = time::OffsetDateTime::now_utc().unix_timestamp();
            let rows: Vec<[String; 6]> = resp
                .components
                .iter()
                .map(|c| {
                    // The name has its own column.
                    let mut labels: Vec<_> = c
                        .labels
                        .iter()
                        .filter(|(k, _)| *k != limen_core::names::NAME_LABEL)
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect();
                    labels.sort();
                    [
                        ui::bold(&c.id),
                        if c.name.is_empty() {
                            ui::dim("-")
                        } else {
                            c.name.clone()
                        },
                        c.kind.clone(),
                        ui::dim(&labels.join(" ")),
                        format!("{}s ago", now - c.last_seen_at_unix),
                        c.tunnels.len().to_string(),
                    ]
                })
                .collect();
            ui::print_table(
                ["id", "name", "kind", "labels", "last seen", "tunnels"],
                &rows,
            );
        }
        AdminCommand::Review { command } => super::review::run(proxy, command).await?,
        AdminCommand::Selftest { command } => super::selftest::run(proxy, command).await?,
        AdminCommand::Evidence { from, to, out } => {
            super::review::evidence(proxy, &from, &to, &out).await?;
        }
        AdminCommand::Discovery { command } => discovery(&mut admin, command).await?,
        AdminCommand::Grants { all, json } => super::access::grants(proxy, all, json).await?,
        AdminCommand::RevokeGrant { request_id, reason } => {
            super::access::revoke_grant(proxy, &request_id, &reason).await?;
        }
        lock_command @ (AdminCommand::Lock { .. }
        | AdminCommand::Unlock { .. }
        | AdminCommand::Locks
        | AdminCommand::Revoke { .. }
        | AdminCommand::KillSession { .. }) => run_locks(&mut admin, lock_command).await?,
    }
    Ok(())
}

/// The cloud and service a discovery source stands for.
fn origin(source: &str) -> Option<limen_policy::origin::Origin> {
    limen_policy::discovery::Source::parse(source).map(Into::into)
}

/// Discovered resources.
async fn discovery(
    admin: &mut AdminClient<crate::api::Channel>,
    command: DiscoveryCommand,
) -> anyhow::Result<()> {
    use limen_proto::v1::ListDiscoveredRequest;
    match command {
        DiscoveryCommand::Status { state, json } => {
            let listed = admin
                .list_discovered(ListDiscoveredRequest {
                    state: state.unwrap_or_default(),
                })
                .await
                .map_err(|s| api::status_error(&s))?
                .into_inner();
            let items = listed.items;
            for scan in &listed.scans {
                for e in &scan.errors {
                    let at = [&e.account, &e.region, &e.source]
                        .into_iter()
                        .filter(|s| !s.is_empty())
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .join(" ");
                    ui::warn(&format!(
                        "{} ({}): {at}: {}",
                        scan.document, scan.worker, e.message
                    ));
                }
            }
            if json {
                let v: Vec<_> = items
                    .iter()
                    .map(|i| serde_json::json!({
                        "key": i.key, "name": i.name, "kind": i.kind, "state": i.state, "labels": i.labels,
                        "provider": origin(&i.source).map(|o| o.provider.as_str()), "source": i.source,
                        "account": i.account, "region": i.region,
                        "target": i.target, "change_pending": i.change_pending, "changes": i.changes,
                        "blockers": i.blockers, "document": i.document,
                    }))
                    .collect();
                println!("{}", serde_json::to_string_pretty(&v)?);
                return Ok(());
            }
            if items.is_empty() {
                ui::info("Nothing discovered yet.");
                return Ok(());
            }
            let rows: Vec<[String; 6]> = items
                .iter()
                .map(|i| {
                    let state = match (i.state.as_str(), i.change_pending) {
                        ("accepted", true) => ui::yellow("accepted, change pending"),
                        ("pending", _) => ui::yellow("pending"),
                        ("accepted", _) => ui::green("accepted"),
                        ("stale", _) => ui::red("stale"),
                        (s, _) => ui::dim(s),
                    };
                    let mut labels: Vec<_> = i
                        .labels
                        .iter()
                        .filter(|(k, _)| !k.starts_with("limen.io/"))
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect();
                    labels.sort();
                    let note = if i.blockers.is_empty() {
                        labels.join(" ")
                    } else {
                        ui::red(&i.blockers.join("; "))
                    };
                    [
                        ui::bold(&i.name),
                        ui::kind_label(&i.kind),
                        origin(&i.source).map_or_else(|| i.source.clone(), |o| o.to_string()),
                        state,
                        ui::dim(&i.key),
                        note,
                    ]
                })
                .collect();
            ui::print_table(["name", "kind", "cloud", "state", "key", "labels"], &rows);
            for i in items.iter().filter(|i| i.change_pending) {
                for c in &i.changes {
                    anstream::println!("  {} {}", ui::bold(&i.name), c);
                }
            }
            ui::hint(
                "Accept with `limen admin discovery accept <key>`, or everything new with `--all`.",
            );
        }
        // Answered before signing in.
        DiscoveryCommand::Connect { cloud } => super::connect_cloud::run(&cloud)?,
        DiscoveryCommand::Accept {
            key: Some(key),
            note,
            ..
        } => {
            review_discovered(admin, &key, note, true).await?;
        }
        DiscoveryCommand::Accept {
            document,
            source,
            yes,
            note,
            ..
        } => accept_all(admin, document, source, yes, note).await?,
        DiscoveryCommand::Reject { key, note } => {
            review_discovered(admin, &key, note, false).await?;
        }
    }
    Ok(())
}

/// Accept every new resource that can be. Each accept is for what was listed
/// here: one that changes meanwhile is refused.
async fn accept_all(
    admin: &mut AdminClient<crate::api::Channel>,
    document: Option<String>,
    source: Option<String>,
    yes: bool,
    note: Option<String>,
) -> anyhow::Result<()> {
    use std::io::{IsTerminal as _, Write as _};
    let waiting: Vec<_> = admin
        .list_discovered(limen_proto::v1::ListDiscoveredRequest {
            state: "pending".into(),
        })
        .await
        .map_err(|s| api::status_error(&s))?
        .into_inner()
        .items
        .into_iter()
        .filter(|i| document.as_ref().is_none_or(|d| *d == i.document))
        .filter(|i| source.as_ref().is_none_or(|s| *s == i.source))
        .collect();
    let (ready, blocked): (Vec<_>, Vec<_>) =
        waiting.into_iter().partition(|i| i.blockers.is_empty());
    for i in &blocked {
        ui::warn(&format!("Skipping {}: {}", i.name, i.blockers.join("; ")));
    }
    if ready.is_empty() {
        ui::info("Nothing to accept.");
        return Ok(());
    }
    let rows: Vec<[String; 4]> = ready
        .iter()
        .map(|i| {
            let mut labels: Vec<_> = i
                .labels
                .iter()
                .filter(|(k, _)| !k.starts_with("limen.io/"))
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            labels.sort();
            [
                ui::bold(&i.name),
                ui::kind_label(&i.kind),
                ui::dim(&i.target),
                labels.join(" "),
            ]
        })
        .collect();
    ui::print_table(["name", "kind", "target", "labels"], &rows);
    if !yes {
        if !std::io::stdin().is_terminal() {
            bail!("nothing accepted: add --yes to accept without being asked");
        }
        let mut err = std::io::stderr();
        write!(
            err,
            "Accept these {}? Roles that select their labels can reach them at once. [y/N] ",
            ready.len()
        )?;
        err.flush()?;
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        if !matches!(answer.trim().to_lowercase().as_str(), "y" | "yes") {
            ui::info("Nothing accepted.");
            return Ok(());
        }
    }
    let total = ready.len();
    let mut failed = 0;
    for i in ready {
        let done = admin
            .review_discovered(limen_proto::v1::ReviewDiscoveredRequest {
                key: i.key,
                accept: true,
                note: note.clone().unwrap_or_default(),
                shown: i.shown,
            })
            .await;
        if let Err(s) = done {
            failed += 1;
            ui::warn(&format!("{}: {}", i.name, s.message()));
        }
    }
    ui::success(&format!("Accepted {} of {total}.", total - failed));
    if failed > 0 {
        bail!("{failed} could not be accepted");
    }
    Ok(())
}

async fn review_discovered(
    admin: &mut AdminClient<crate::api::Channel>,
    key: &str,
    note: Option<String>,
    accept: bool,
) -> anyhow::Result<()> {
    let info = admin
        .review_discovered(limen_proto::v1::ReviewDiscoveredRequest {
            key: key.to_owned(),
            accept,
            note: note.unwrap_or_default(),
            shown: String::new(),
        })
        .await
        .map_err(|s| api::status_error(&s))?
        .into_inner();
    if accept {
        ui::success(&format!(
            "Accepted {}. Roles that select its labels can now reach it.",
            ui::bold(&info.name)
        ));
    } else {
        ui::success(&format!("Rejected {}.", ui::bold(&info.name)));
    }
    Ok(())
}

/// Locks and session kills (ADR-0017).
async fn run_locks(
    admin: &mut AdminClient<crate::api::Channel>,
    command: AdminCommand,
) -> anyhow::Result<()> {
    match command {
        AdminCommand::Lock { username, reason } => {
            let resp = admin
                .lock_user(LockUserRequest {
                    username: username.clone(),
                    reason,
                })
                .await
                .map_err(|s| api::status_error(&s))?
                .into_inner();
            if resp.locked {
                ui::success(&format!("Locked {}", ui::bold(&username)));
                ui::hint(
                    "New logins and sessions are refused now; open sessions end within about 10 seconds.",
                );
            } else {
                ui::info(&format!("{username} was already locked."));
            }
        }
        AdminCommand::Unlock { username } => {
            let resp = admin
                .unlock_user(UnlockUserRequest {
                    username: username.clone(),
                })
                .await
                .map_err(|s| api::status_error(&s))?
                .into_inner();
            if resp.unlocked {
                ui::success(&format!("Unlocked {}", ui::bold(&username)));
            } else {
                ui::info(&format!("{username} wasn't locked."));
            }
        }
        AdminCommand::Locks => {
            let resp = admin
                .list_locks(ListLocksRequest {})
                .await
                .map_err(|s| api::status_error(&s))?
                .into_inner();
            let rows: Vec<[String; 4]> = resp
                .locks
                .iter()
                .map(|l| {
                    [
                        l.username.clone(),
                        l.locked_by.clone(),
                        time::OffsetDateTime::from_unix_timestamp(l.locked_at_unix)
                            .map(|t| t.to_string())
                            .unwrap_or_default(),
                        l.reason.clone(),
                    ]
                })
                .collect();
            if rows.is_empty() {
                ui::info("Nobody is locked.");
            } else {
                ui::print_table(["user", "locked by", "locked at", "reason"], &rows);
            }
        }
        AdminCommand::Revoke {
            component_id,
            reason,
        } => {
            let resp = admin
                .revoke_component(RevokeComponentRequest {
                    component_id: component_id.clone(),
                    reason,
                })
                .await
                .map_err(|s| api::status_error(&s))?
                .into_inner();
            if resp.revoked {
                ui::success(&format!("Revoked {}", ui::bold(&component_id)));
                ui::hint(
                    "Renewal is refused, and proxies drop its tunnels within about 10 seconds.",
                );
            } else {
                ui::info(&format!("{component_id} was already revoked."));
            }
        }
        AdminCommand::KillSession { session_id, reason } => {
            let resp = admin
                .kill_session(KillSessionRequest {
                    session_id: session_id.clone(),
                    reason,
                })
                .await
                .map_err(|s| api::status_error(&s))?
                .into_inner();
            if resp.killed {
                ui::success(&format!(
                    "Session {} will end within about 10 seconds",
                    ui::bold(&session_id)
                ));
            } else {
                ui::info(&format!("Session {session_id} was already marked to end."));
            }
        }
        _ => unreachable!("only lock commands are routed here"),
    }
    Ok(())
}

/// A token lifetime in whole seconds. Zero is refused: the API reads a TTL
/// of 0 as "the default", so `--ttl 0s` would make a 15-minute token.
fn parse_ttl(s: &str) -> anyhow::Result<Duration> {
    let ttl = limen_core::duration::parse_short(s)
        .map_err(|e| anyhow::anyhow!("invalid ttl {s:?}: {e}"))?;
    if ttl.as_secs() == 0 {
        bail!("invalid ttl {s:?}: must be at least one second");
    }
    Ok(ttl)
}

/// Read YAML files, recursing into directories. Sorted for stable output.
pub(crate) fn collect_sources(paths: &[PathBuf]) -> anyhow::Result<Vec<PolicySource>> {
    let mut files = Vec::new();
    for path in paths {
        collect(path, &mut files)?;
    }
    files.sort();
    if files.is_empty() {
        bail!("no .yaml or .yml files found");
    }
    files
        .into_iter()
        .map(|f| {
            Ok(PolicySource {
                content: std::fs::read_to_string(&f)
                    .with_context(|| format!("reading {}", f.display()))?,
                name: f.display().to_string(),
            })
        })
        .collect()
}

fn collect(path: &Path, out: &mut Vec<PathBuf>) -> anyhow::Result<()> {
    if path.is_dir() {
        for entry in std::fs::read_dir(path)? {
            collect(&entry?.path(), out)?;
        }
    } else if matches!(
        path.extension().and_then(|e| e.to_str()),
        Some("yaml" | "yml")
    ) {
        out.push(path.to_owned());
    } else if !path.exists() {
        bail!("{} does not exist", path.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn collects_yaml_from_directories() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/policy");
        let sources = super::collect_sources(&[dir]).expect("collect");
        assert_eq!(sources.len(), 18);
        assert!(sources.iter().all(|s| {
            std::path::Path::new(&s.name)
                .extension()
                .is_some_and(|e| e == "yaml")
        }));
        // Applied together, as the demos do, the examples are one valid policy.
        limen_policy::Policy::parse_yaml(
            sources
                .iter()
                .map(|s| (s.name.as_str(), s.content.as_str())),
        )
        .expect("examples/policy is a valid policy");
    }

    #[test]
    fn parses_ttl() {
        assert_eq!(super::parse_ttl("15m").expect("ok").as_secs(), 900);
        assert!(super::parse_ttl("15").is_err());
        assert!(super::parse_ttl("15d").is_err());
        // The API reads 0 as its default, so zero would mean 15 minutes.
        assert!(super::parse_ttl("0s").is_err());
        assert!(super::parse_ttl("0m").is_err());
        assert_eq!(super::parse_ttl("1s").expect("ok").as_secs(), 1);
    }
}
