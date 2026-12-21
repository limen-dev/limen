//! YAML document model. Parsing is strict: unknown fields are errors.

use std::collections::BTreeMap;

use limen_core::labels::Labels;
use limen_core::resource::ResourceKind;
use serde::{Deserialize, Serialize};

use crate::duration::DurationStr;
use crate::shadow::{RuleMode, ShadowDate};

/// One YAML document. The `kind` field selects the variant.
// Documents are parsed rarely and held in maps, so variant size doesn't matter.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Document {
    Role(RoleDoc),
    RoleMapping(RoleMappingDoc),
    Resource(ResourceDoc),
    Bot(crate::bot::BotDoc),
    Discovery(crate::discovery::DiscoveryDoc),
    PolicyTest(crate::testing::PolicyTestDoc),
    /// The fixed half of a resource that bot writers complete (ADR-0042).
    /// Control plane only: never in a snapshot.
    ResourceProfile(crate::delegation::ResourceProfileDoc),
    /// What one bot may write (ADR-0042). Control plane only.
    PolicyWriter(crate::delegation::PolicyWriterDoc),
}

impl Document {
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Document::Role(_) => "role",
            Document::RoleMapping(_) => "role_mapping",
            Document::Resource(_) => "resource",
            Document::Bot(_) => "bot",
            Document::Discovery(_) => "discovery",
            Document::PolicyTest(_) => "policy_test",
            Document::ResourceProfile(_) => "resource_profile",
            Document::PolicyWriter(_) => "policy_writer",
        }
    }

    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Document::Role(d) => &d.metadata.name,
            Document::RoleMapping(d) => &d.metadata.name,
            Document::Resource(d) => &d.metadata.name,
            Document::Bot(d) => &d.metadata.name,
            Document::Discovery(d) => &d.metadata.name,
            Document::PolicyTest(d) => &d.metadata.name,
            Document::ResourceProfile(d) => &d.metadata.name,
            Document::PolicyWriter(d) => &d.metadata.name,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub enum Version {
    #[serde(rename = "v1")]
    V1,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub labels: Labels,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RoleDoc {
    pub version: Version,
    pub metadata: Metadata,
    pub spec: RoleSpec,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RoleSpec {
    /// Lifetime of credentials issued at login. The shortest across a user's roles wins.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_ttl: Option<DurationStr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_session_ttl: Option<DurationStr>,
    #[serde(default)]
    pub allow: Vec<Rule>,
    #[serde(default)]
    pub deny: Vec<Rule>,
    /// `shadow` reports what this role's `deny` rules would refuse and
    /// ignores its `allow` rules, so the role can neither deny nor grant
    /// (ADR-0046). Needs `shadow_until`, and a `name` on every deny rule.
    #[serde(default, skip_serializing_if = "RuleMode::is_enforce")]
    pub mode: RuleMode,
    /// The day by which a shadow role must be enforced or renewed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shadow_until: Option<ShadowDate>,
    /// Makes the role *requestable*: people in `request.who` can ask for it
    /// for a limited time (ADR-0025).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<RequestSpec>,
    /// A break-glass role is granted at once, with a reason, for at most an
    /// hour, and always reviewed (ADR-0025). Needs `request.who`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub break_glass: bool,
    /// Tell people on sessions this role grants that an administrator may
    /// watch them (ADR-0030). Watching is audited whether or not this is set.
    #[serde(default, skip_serializing_if = "is_false")]
    pub notify_observed: bool,
}

impl RoleSpec {
    /// A shadow role reports its deny rules and grants nothing (ADR-0046).
    #[must_use]
    pub fn is_shadow(&self) -> bool {
        self.mode == RuleMode::Shadow
    }

    /// The allow rules that grant access: none for a shadow role.
    pub fn enforced_allow(&self) -> impl Iterator<Item = &Rule> {
        let rules: &[Rule] = if self.is_shadow() { &[] } else { &self.allow };
        rules.iter()
    }

    /// The deny rules that refuse access: none for a shadow role, and not
    /// the rules marked `mode: shadow`.
    pub fn enforced_deny(&self) -> impl Iterator<Item = &Rule> {
        let rules: &[Rule] = if self.is_shadow() { &[] } else { &self.deny };
        rules.iter().filter(|r| r.mode == RuleMode::Enforce)
    }

    /// The deny rules that only report, with their position in `deny`: all
    /// of a shadow role's, otherwise those marked `mode: shadow`.
    pub fn shadow_deny(&self) -> impl Iterator<Item = (usize, &Rule)> {
        let all = self.is_shadow();
        self.deny
            .iter()
            .enumerate()
            .filter(move |(_, r)| all || r.mode == RuleMode::Shadow)
    }

    /// The date by which `rule` (a deny rule of this role) must be settled:
    /// the role's own for a shadow role, otherwise the rule's.
    #[must_use]
    pub fn shadow_until_of(&self, rule: &Rule) -> Option<ShadowDate> {
        if self.is_shadow() {
            self.shadow_until
        } else {
            rule.shadow_until
        }
    }

    /// Whether a deny rule of this role is reported rather than enforced.
    #[must_use]
    pub fn deny_is_shadow(&self, rule: &Rule) -> bool {
        self.is_shadow() || rule.mode == RuleMode::Shadow
    }
}

/// Who may ask for a role, who may approve, and the limits (ADR-0025).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RequestSpec {
    /// IdP groups whose members may ask for the role.
    pub who: Vec<String>,
    /// IdP groups whose members may approve.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approvers: Vec<String>,
    /// Individual approvers, by user name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approver_users: Vec<String>,
    /// Different approvers needed. Default 1.
    #[serde(default = "one", skip_serializing_if = "is_one")]
    pub approvals_required: u32,
    /// The longest grant. Default 2h (1h for break-glass).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_duration: Option<DurationStr>,
    /// The request must carry a reason. Always on for break-glass.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub require_reason: bool,
    /// The reason must match this regular expression (a ticket id, say).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_pattern: Option<String>,
}

fn one() -> u32 {
    1
}
#[allow(clippy::trivially_copy_pass_by_ref)] // serde `skip_serializing_if` takes a reference
fn is_one(n: &u32) -> bool {
    *n == 1
}

/// The longest a request may run when the role doesn't say.
pub const DEFAULT_REQUEST_DURATION: std::time::Duration = std::time::Duration::from_hours(2);
/// The longest a break-glass grant may run.
pub const MAX_BREAK_GLASS_DURATION: std::time::Duration = std::time::Duration::from_hours(1);
/// No grant outlasts this, whatever the role says.
pub const MAX_REQUEST_DURATION: std::time::Duration = std::time::Duration::from_hours(24 * 7);

impl RequestSpec {
    /// The longest grant for a role with this spec.
    #[must_use]
    pub fn duration_limit(&self, break_glass: bool) -> std::time::Duration {
        let default = if break_glass {
            MAX_BREAK_GLASS_DURATION
        } else {
            DEFAULT_REQUEST_DURATION
        };
        let limit = self.max_duration.map_or(default, |d| d.0);
        if break_glass {
            limit.min(MAX_BREAK_GLASS_DURATION)
        } else {
            limit
        }
    }
}

/// Selects resources and, optionally, the principals that may be used on them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Names a `deny` rule. Required with `mode: shadow` (and on every deny
    /// rule of a shadow role): audit events and tests refer to it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// `shadow` (deny rules only) reports a match instead of enforcing it
    /// (ADR-0046). Needs `name` and `shadow_until`.
    #[serde(default, skip_serializing_if = "RuleMode::is_enforce")]
    pub mode: RuleMode,
    /// The day by which a shadow rule must be enforced or renewed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shadow_until: Option<ShadowDate>,
    pub resources: Selector,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh: Option<SshGrant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub db: Option<DbGrant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kube: Option<KubeGrant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redis: Option<RedisGrant>,
    // Planned integrations (ADR-0018, ADR-0022): the policy accepts them so
    // resources and roles can be written and reviewed now; no worker serves
    // them yet. Redshift uses `db`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mongo: Option<MongoGrant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search: Option<SearchGrant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mq: Option<MqGrant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kafka: Option<KafkaGrant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web: Option<WebGrant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp: Option<OpenGrant>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Selector {
    pub kind: Vec<ResourceKind>,
    /// Every key must match. Any value within a key may match. `"*"` as the only
    /// value means "the key is present with any value". The key `"*"` with
    /// value `["*"]` matches every resource.
    #[serde(default)]
    pub labels: BTreeMap<String, Vec<String>>,
    /// Optional explicit resource names. Both the names and the labels must match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub names: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SshGrant {
    pub logins: Vec<String>,
    #[serde(default)]
    pub port_forwarding: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DbGrant {
    pub roles: Vec<String>,
    #[serde(default = "all")]
    pub databases: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KubeGrant {
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RedisGrant {
    pub users: Vec<String>,
    /// Commands refused for this grant on top of the built-in deny list
    /// (ADR-0034). `NAME` or `NAME SUBCOMMAND`, case-insensitive.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny_commands: Vec<String>,
    /// Commands from the built-in deny list this grant opens up again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_commands: Vec<String>,
    /// Key patterns (`*` and `?`) the session may touch. Empty means any key.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<String>,
    /// Logical databases the session may `SELECT`. Empty means only 0.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub databases: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MongoGrant {
    /// Names the worker has a credential for (`credentials_dir` on the
    /// resource). With `x509` or `aws` they are labels for the identity the
    /// worker holds (ADR-0035).
    pub roles: Vec<String>,
    #[serde(default = "all")]
    pub databases: Vec<String>,
    /// Command names (case-insensitive) a session on this grant may not run,
    /// for example `drop`, `dropDatabase`, `createIndexes`. A session may do
    /// whatever any one grant that covers its database permits.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny_commands: Vec<String>,
}

/// What a search request does (ADR-0036). `Admin` is also what the worker
/// calls any API it doesn't recognise, so new APIs start closed.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SearchClass {
    Read,
    Write,
    Admin,
}

impl SearchClass {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            SearchClass::Read => "read",
            SearchClass::Write => "write",
            SearchClass::Admin => "admin",
        }
    }
}

/// `OpenSearch` or `Elasticsearch` roles the session may act as, and what it
/// may do as them (ADR-0036).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchGrant {
    pub roles: Vec<String>,
    /// Request classes this grant allows. Empty means `read` only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub classes: Vec<SearchClass>,
    /// Index patterns (`*` only) a request may name. Empty means any index
    /// that isn't hidden (a name starting with `.` needs a pattern that does).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub indices: Vec<String>,
}

impl SearchGrant {
    /// The classes this grant allows, with the default applied.
    #[must_use]
    pub fn allowed_classes(&self) -> &[SearchClass] {
        if self.classes.is_empty() {
            &[SearchClass::Read]
        } else {
            &self.classes
        }
    }
}

/// What a `RabbitMQ` session may do (ADR-0037), in the shape of the broker's
/// own permissions: configure, write, read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MqGrant {
    /// Broker users the session may act as (the credential selector).
    pub users: Vec<String>,
    /// Virtual hosts (`*` patterns). Empty means only `/`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vhosts: Vec<String>,
    /// Empty means `read` and `write`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub classes: Vec<MqClass>,
    /// Exchange and queue name patterns (`*` only). Empty means any name
    /// except the reserved `amq.*` ones.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<String>,
}

impl MqGrant {
    /// The classes in force: `read` and `write` unless the grant says more.
    #[must_use]
    pub fn effective_classes(&self) -> Vec<MqClass> {
        if self.classes.is_empty() {
            vec![MqClass::Read, MqClass::Write]
        } else {
            self.classes.clone()
        }
    }

    /// The vhost patterns in force: only `/` unless the grant lists some.
    #[must_use]
    pub fn effective_vhosts(&self) -> Vec<String> {
        if self.vhosts.is_empty() {
            vec!["/".to_owned()]
        } else {
            self.vhosts.clone()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum MqClass {
    /// Consume, get, acknowledge.
    Read,
    /// Publish.
    Write,
    /// Declare, delete, bind, and purge exchanges and queues.
    Configure,
}

/// What a `Kafka` session may do (ADR-0037), in the shape of Kafka's ACLs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KafkaGrant {
    /// Broker users the session may act as (the credential selector).
    pub users: Vec<String>,
    /// Empty means `read`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub classes: Vec<KafkaClass>,
    /// Topic patterns (`*` only). Empty means any topic that is not internal.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub topics: Vec<String>,
    /// Consumer group patterns (`*` only). Empty means any group.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
}

impl KafkaGrant {
    /// The classes in force: `read` unless the grant says more.
    #[must_use]
    pub fn effective_classes(&self) -> Vec<KafkaClass> {
        if self.classes.is_empty() {
            vec![KafkaClass::Read]
        } else {
            self.classes.clone()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum KafkaClass {
    /// Fetch, offsets, consumer groups, metadata.
    Read,
    /// Produce.
    Write,
    /// Create and delete topics.
    Admin,
}

/// TCP services have no upstream identity to choose: the grant is access
/// itself, written `tcp: {}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OpenGrant {}

/// Request-level restrictions for a browser web app. Empty lists leave that
/// dimension unrestricted; deny rules still take precedence.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WebGrant {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path_prefixes: Vec<String>,
}

fn all() -> Vec<String> {
    vec!["*".to_owned()]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RoleMappingDoc {
    pub version: Version,
    pub metadata: Metadata,
    pub spec: Vec<GroupMapping>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GroupMapping {
    pub idp_group: String,
    pub roles: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResourceDoc {
    pub version: Version,
    pub metadata: Metadata,
    pub spec: ResourceSpec,
}

/// Exactly one of the protocol sections must be set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResourceSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh: Option<SshTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub postgres: Option<DbTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mysql: Option<DbTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redis: Option<RedisTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kubernetes: Option<KubeTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redshift: Option<DbTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mongodb: Option<MongoTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opensearch: Option<SearchTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elasticsearch: Option<SearchTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rabbitmq: Option<BrokerTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kafka: Option<BrokerTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web: Option<WebTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp: Option<TcpTarget>,
    /// Labels a worker must carry to serve this resource.
    #[serde(default)]
    pub worker_selector: Labels,
    /// Set by the control plane on a resource built from a profile (ADR-0042
    /// §5). Left out otherwise, so components from before Phase 14 still read
    /// every other resource.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegated: Option<Delegated>,
}

/// Marks a resource a bot writer completed from a profile. The worker refuses
/// the addresses `delegation::forbidden_address` names for it, and, when
/// these bounds are set, any address outside them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Delegated {
    /// The profile it was built from.
    pub profile: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cidrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
}

impl ResourceSpec {
    /// What people call it: its kind, or the product where the target says it
    /// is another one. For names and logos; commands, roles and filters use
    /// the kind.
    #[must_use]
    pub fn product(&self) -> &'static str {
        if self
            .redis
            .as_ref()
            .is_some_and(|t| t.engine == RedisEngine::Valkey)
        {
            "valkey"
        } else if self
            .mysql
            .as_ref()
            .is_some_and(|t| t.engine == MysqlEngine::Mariadb)
        {
            "mariadb"
        } else if self
            .mongodb
            .as_ref()
            .is_some_and(|t| t.flavor == MongoFlavor::Documentdb)
        {
            "documentdb"
        } else {
            self.kinds().first().map_or("other", |k| k.as_str())
        }
    }

    /// Where the resource points, for admins: an address, or a cluster name.
    #[must_use]
    pub fn target(&self) -> Option<String> {
        if let Some(t) = &self.ssh {
            return Some(t.address.clone());
        }
        if let Some(t) = self
            .postgres
            .as_ref()
            .or(self.mysql.as_ref())
            .or(self.redshift.as_ref())
        {
            return Some(t.endpoint.clone());
        }
        if let Some(t) = &self.redis {
            return Some(t.endpoint.clone());
        }
        if let Some(t) = &self.kubernetes {
            return Some(t.cluster_name.clone());
        }
        if let Some(t) = &self.mongodb {
            return Some(match t.flavor {
                MongoFlavor::Standard => t.endpoint.clone(),
                MongoFlavor::Atlas => format!("{} (Atlas)", t.endpoint),
                MongoFlavor::Documentdb => format!("{} (DocumentDB)", t.endpoint),
            });
        }
        if let Some(t) = self.opensearch.as_ref().or(self.elasticsearch.as_ref()) {
            return Some(t.endpoint.clone());
        }
        if let Some(t) = self.rabbitmq.as_ref().or(self.kafka.as_ref()) {
            return Some(t.endpoint.clone());
        }
        if let Some(t) = &self.web {
            return Some(format!("{} → {}", t.host, t.address));
        }
        self.tcp.as_ref().map(|t| t.address.clone())
    }

    #[must_use]
    pub fn kinds(&self) -> Vec<ResourceKind> {
        let mut kinds = Vec::new();
        if self.ssh.is_some() {
            kinds.push(ResourceKind::Ssh);
        }
        if self.postgres.is_some() {
            kinds.push(ResourceKind::Postgres);
        }
        if self.mysql.is_some() {
            kinds.push(ResourceKind::Mysql);
        }
        if self.redis.is_some() {
            kinds.push(ResourceKind::Redis);
        }
        if self.kubernetes.is_some() {
            kinds.push(ResourceKind::Kubernetes);
        }
        let planned = [
            (self.redshift.is_some(), ResourceKind::Redshift),
            (self.mongodb.is_some(), ResourceKind::Mongodb),
            (self.opensearch.is_some(), ResourceKind::Opensearch),
            (self.elasticsearch.is_some(), ResourceKind::Elasticsearch),
            (self.rabbitmq.is_some(), ResourceKind::Rabbitmq),
            (self.kafka.is_some(), ResourceKind::Kafka),
            (self.web.is_some(), ResourceKind::Web),
            (self.tcp.is_some(), ResourceKind::Tcp),
        ];
        kinds.extend(planned.into_iter().filter(|(set, _)| *set).map(|(_, k)| k));
        kinds
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SshTarget {
    /// `host:port`.
    pub address: String,
    /// Pinned host public key in OpenSSH format, if the target has no host certificate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DbTarget {
    /// `host:port`.
    pub endpoint: String,
    /// `mysql` targets: which server it is, for people to read. Limen treats
    /// both alike. Left out of the snapshot when it is MySQL, since components
    /// from before this setting reject it.
    #[serde(default, skip_serializing_if = "MysqlEngine::is_mysql")]
    pub engine: MysqlEngine,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default = "yes")]
    pub iam_auth: bool,
    /// Where the database runs, which decides what `iam_auth` means
    /// (ADR-0057). This and the two below are left out of the snapshot when
    /// default, so older components still read it during an upgrade.
    #[serde(default, skip_serializing_if = "crate::discovery::Provider::is_aws")]
    pub cloud: crate::discovery::Provider,
    /// Google Cloud and Azure with `iam_auth`: the identity the worker logs in
    /// with for each `limen_*` role. A role that isn't here is refused.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub identities: BTreeMap<String, crate::cloud::CloudIdentity>,
    /// The identity role bootstrap logs in with, instead of
    /// `admin_password_file`. Azure needs it: only an Entra administrator can
    /// create the users.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_identity: Option<crate::cloud::CloudIdentity>,
    /// Secrets Manager ARN holding the admin credentials used for role bootstrap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_secret_arn: Option<String>,
    /// Redshift (provisioned): the cluster to ask for temporary credentials
    /// (`GetClusterCredentials`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_identifier: Option<String>,
    /// Redshift Serverless: the workgroup to ask for credentials.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workgroup: Option<String>,
    /// The database to use when the user doesn't name one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_database: Option<String>,
    /// Secret mode (ADR-0033): a directory on the worker with one file per DB
    /// role, named for the role, holding its password. Used when `iam_auth` is false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_dir: Option<String>,
    /// PEM bundle on the worker that signs the target's certificate (for
    /// example the RDS bundle). Without it the system roots are used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ca_file: Option<String>,
    /// The name the target's certificate must carry, when it differs from the
    /// host in `endpoint` (an IP address, a `PrivateLink` name, a tunnel).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_server_name: Option<String>,
    /// Talk to the target without TLS. Refused unless the worker was started
    /// with `--allow-insecure-db-targets` (the local compose profile).
    #[serde(default)]
    pub insecure_dev: bool,
    /// Replace literals in logged statement text with `?`. On by default, so
    /// the trail holds the shape of a statement and not the values in it; set
    /// `false` to log the full text. Always written to the snapshot (never
    /// skipped), so a component that reads it sees the setting and does not
    /// fall back to its own default during an upgrade.
    #[serde(default = "yes")]
    pub normalize_literals: bool,
    /// Role bootstrap (ADR-0015, ADR-0033): a dedicated admin login and the
    /// file on the worker that holds its password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_password_file: Option<String>,
    /// Roles to create and the grants they get (bootstrap).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bootstrap: Vec<DbRoleSpec>,
}

/// A database login role Limen creates and maintains (ADR-0015).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DbRoleSpec {
    /// Must start with `limen_`.
    pub role: String,
    /// Each entry is a database and the privileges the role gets in it.
    #[serde(default)]
    pub grants: Vec<DbGrantSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DbGrantSpec {
    pub database: String,
    /// `read` (SELECT) or `write` (SELECT, INSERT, UPDATE, DELETE), on every
    /// table in the listed schemas (default `public` for PostgreSQL).
    pub access: DbAccess,
    #[serde(default)]
    pub schemas: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DbAccess {
    Read,
    Write,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RedisTarget {
    pub endpoint: String,
    /// Which server it is, for people to read: Limen treats both alike. Left
    /// out of the snapshot when it is Redis, since components from before this
    /// setting reject it. Upgrade them all before using it.
    #[serde(default, skip_serializing_if = "RedisEngine::is_redis")]
    pub engine: RedisEngine,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default = "yes")]
    pub iam_auth: bool,
    /// Where the server runs, which decides whose identities are used
    /// (ADR-0057). Left out of the snapshot when default, like `identities`.
    #[serde(default, skip_serializing_if = "crate::discovery::Provider::is_aws")]
    pub cloud: crate::discovery::Provider,
    /// Google Cloud and Azure: the identity the worker logs in with for each
    /// Redis user a role names. One that isn't here is refused.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub identities: BTreeMap<String, crate::cloud::CloudIdentity>,
    /// The `ElastiCache` replication group ID, which names the IAM token's host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_name: Option<String>,
    /// TLS toward the target. On by default; `false` is for local servers only.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub tls: bool,
    /// Left out of the snapshot when default, so components from before
    /// Phase 7 (which reject unknown fields) still read it during an upgrade.
    #[serde(default, skip_serializing_if = "RedisAudit::is_default")]
    pub audit: RedisAudit,
}

/// The server behind a `mysql` resource.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum MysqlEngine {
    #[default]
    Mysql,
    Mariadb,
}

impl MysqlEngine {
    #[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if passes a reference
    fn is_mysql(&self) -> bool {
        *self == Self::Mysql
    }
}

/// The server behind a `redis` resource.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum RedisEngine {
    #[default]
    Redis,
    Valkey,
}

impl RedisEngine {
    #[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if passes a reference
    fn is_redis(&self) -> bool {
        *self == Self::Redis
    }
}

impl RedisAudit {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if passes a reference
fn is_true(b: &bool) -> bool {
    *b
}
#[allow(clippy::trivially_copy_pass_by_ref)] // serde `skip_serializing_if` takes a reference
fn is_false(b: &bool) -> bool {
    !*b
}

/// What a `redis.command` event may contain (ADR-0034). Values are never
/// logged unless `log_values` is set, and credential commands never are.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RedisAudit {
    #[serde(default)]
    pub log_values: bool,
    /// Replace key names with a hash, so the trail holds no ids or emails.
    #[serde(default)]
    pub redact_keys: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KubeTarget {
    pub cluster_name: String,
}

/// Where a MongoDB-compatible server runs, which decides how the worker will
/// authenticate (ADR-0018).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum MongoFlavor {
    #[default]
    Standard,
    Atlas,
    Documentdb,
}

/// How the worker logs in to a MongoDB-compatible server (ADR-0035).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum MongoAuth {
    /// `SCRAM-SHA-256` with the role's password from `credentials_dir`.
    #[default]
    Scram,
    /// `SCRAM-SHA-1`, for servers without SHA-256 (`DocumentDB` 4.0).
    ScramSha1,
    /// `MONGODB-X509`: a client certificate and key per role in `credentials_dir`.
    X509,
    /// `MONGODB-AWS`: the worker's IAM identity (Atlas and `DocumentDB`).
    /// Unverified against the real services.
    Aws,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MongoTarget {
    /// `host:port`. A replica set member is enough: the worker follows the
    /// primary the member names (no `mongodb+srv` resolution yet).
    pub endpoint: String,
    #[serde(default)]
    pub flavor: MongoFlavor,
    #[serde(default)]
    pub auth: MongoAuth,
    /// Hosts the worker may follow to when a member names the primary (exact
    /// names, `*.suffix` patterns, IP literals). Absent: only hosts in the
    /// same domain as `endpoint` (or the same /16 for an address).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    /// The database to use when the user doesn't name one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_database: Option<String>,
    /// Where the users are defined (`authSource`). Default `admin`, or
    /// `$external` for `x509` and `aws`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_source: Option<String>,
    /// A directory on the worker: `<role>` holds that role's password
    /// (`scram`, `scram_sha1`) and `<role>.pem` its client certificate and
    /// key (`x509`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials_dir: Option<String>,
    /// PEM bundle that signs the server's certificate. Required: for Atlas
    /// use the system bundle, for `DocumentDB` the AWS global bundle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ca_file: Option<String>,
    /// The name the server's certificate must carry, when it differs from
    /// the host in `endpoint`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_server_name: Option<String>,
    /// Talk to the server without TLS. Only for `standard` servers, and refused
    /// unless the worker runs with `--allow-insecure-db-targets`.
    #[serde(default)]
    pub insecure_dev: bool,
    /// Keep the values of commands in the audit trail (`audit.full_commands`).
    /// The default replaces every value in a filter, document, or pipeline
    /// with `?` and keeps the shape.
    #[serde(default)]
    pub full_commands: bool,
    /// Most commands per second one session may send. Over it, commands wait
    /// their turn (a burst of 100 passes at once), so a client in a loop can't
    /// flood the audit trail. 0 is no limit.
    #[serde(default = "default_commands_per_second")]
    pub max_commands_per_second: u32,
}

fn default_commands_per_second() -> u32 {
    500
}

/// `OpenSearch` or `Elasticsearch` over HTTP(S).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchTarget {
    /// `host:port`.
    pub endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// An AWS-managed domain (`OpenSearch` Service), reached with `SigV4`.
    #[serde(default)]
    pub aws: bool,
    /// `OpenSearch` Serverless: `SigV4` service `aoss` instead of `es`. Unverified.
    #[serde(default, skip_serializing_if = "is_false")]
    pub serverless: bool,
    /// TLS toward the target. On by default; `false` is for local servers only.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub tls: bool,
    /// Left out of the snapshot when default, so components from before
    /// Phase 10 (which reject unknown fields) still read it during an upgrade.
    #[serde(default, skip_serializing_if = "SearchAudit::is_default")]
    pub audit: SearchAudit,
}

/// What a `search.request` event may contain (ADR-0036). Request bodies are
/// never logged unless `log_bodies` is set, and never for security or
/// administrative APIs (their bodies can carry credentials).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchAudit {
    #[serde(default)]
    pub log_bodies: bool,
    /// Log query-string values, not only the parameter names.
    #[serde(default)]
    pub log_query: bool,
    /// Replace document ids in the path with a hash.
    #[serde(default)]
    pub redact_ids: bool,
}

impl SearchAudit {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// `RabbitMQ` or `Kafka`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BrokerTarget {
    /// `host:port` of one broker or bootstrap address.
    pub endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// Amazon MQ or `MSK`.
    #[serde(default)]
    pub aws: bool,
    /// Where the server runs, which decides whose identities are used
    /// (ADR-0057). Left out of the snapshot when default, like `identities`.
    #[serde(default, skip_serializing_if = "crate::discovery::Provider::is_aws")]
    pub cloud: crate::discovery::Provider,
    /// Google Cloud and Azure: the identity the worker logs in with for each
    /// Kafka user a role names. One that isn't here is refused.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub identities: BTreeMap<String, crate::cloud::CloudIdentity>,
    /// TLS toward the broker. On by default; `false` is for local brokers only.
    /// Left out of the snapshot when default, so components from before
    /// Phase 11 (which reject unknown fields) still read it during an upgrade.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub tls: bool,
    /// How the worker logs in to a `Kafka` cluster. Absent: `aws-msk-iam`
    /// for `aws: true`, else `plain`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sasl: Option<KafkaSasl>,
    /// Kafka: the broker hosts the worker may connect to when the cluster's
    /// Metadata names them (exact names, `*.suffix` patterns, IP literals).
    /// Absent: only hosts in the same domain as `endpoint` (or the same /16
    /// for an address), because the worker takes its credential along.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
}

/// The SASL mechanism the worker uses toward a Kafka cluster (ADR-0037).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum KafkaSasl {
    /// No SASL: an open listener, or mutual TLS alone.
    None,
    Plain,
    #[serde(rename = "scram-sha-256")]
    ScramSha256,
    #[serde(rename = "scram-sha-512")]
    ScramSha512,
    /// Amazon MSK IAM (`AWS_MSK_IAM`).
    AwsMskIam,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WebTarget {
    /// `host:port` of the app, as the worker reaches it.
    pub address: String,
    /// The public host name users open, such as `grafana.apps.example.com`.
    pub host: String,
    /// CA bundle on the worker used to verify the HTTPS upstream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ca_file: Option<String>,
    /// TLS certificate name when it differs from the address host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_server_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_path: Option<String>,
    /// Permit plain HTTP only for a development target, and only when the
    /// worker is started with its insecure web-target opt-in.
    #[serde(default)]
    pub insecure_dev: bool,
    /// Explicitly enable trusted identity headers for an app that consumes
    /// Limen's signed identity assertion. Disabled by default.
    #[serde(default)]
    pub identity_headers: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TcpTarget {
    /// `host:port`.
    pub address: String,
}

fn yes() -> bool {
    true
}
