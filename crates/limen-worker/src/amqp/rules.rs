//! Which AMQP methods a client may send, and what each one names (ADR-0037).
//!
//! The classes follow `RabbitMQ`'s own permission model: *configure*
//! (declare, delete, bind, purge), *write* (publish), *read* (consume, get,
//! acknowledge). A grant adds vhosts and name patterns. Anything the worker
//! doesn't know is refused, so a method added by a newer client stays closed
//! until someone decides about it.

use std::collections::HashSet;

use limen_policy::{MqClass, MqGrant};
use serde_json::{Value, json};

use super::codec::{Args, Malformed, ids};
use crate::broker::matches_any;

/// Names `*` never opens: the broker's own, such as the firehose tracer
/// `amq.rabbitmq.trace`.
const RESERVED: &str = "amq.rabbitmq.";
/// Direct reply-to is how RPC clients get answers; it is always theirs.
const REPLY_TO: &str = "amq.rabbitmq.reply-to";

/// What one client method asks for.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Inspected {
    /// The audit name of the operation.
    pub action: &'static str,
    /// The permission it needs, if it needs one.
    pub needs: Option<MqClass>,
    /// Names that must be covered by the grant's patterns.
    pub names: Vec<String>,
    pub exchange: Option<String>,
    pub queue: Option<String>,
    pub routing_key: Option<String>,
    /// The destination of an exchange-to-exchange binding.
    pub destination: Option<String>,
    /// Written to the audit trail (acknowledgements and channel housekeeping are not).
    pub audited: bool,
    /// `Basic.publish`: a content header and body follow.
    pub publish: bool,
    /// A passive declare only asks whether the name exists: any permission on
    /// it will do, as in `RabbitMQ`.
    pub passive: bool,
    /// Exchanges the declared object forwards to (a queue's dead-letter
    /// exchange, an exchange's alternate): the grant must let the role write
    /// to them, as `RabbitMQ` requires.
    pub forwards_to: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectError {
    Malformed,
    /// A method the worker doesn't relay.
    Unsupported,
    /// A method it relays, but not with these arguments.
    Refused(&'static str),
}

impl From<Malformed> for InspectError {
    fn from(_: Malformed) -> Self {
        InspectError::Malformed
    }
}

impl Inspected {
    /// Replace an empty queue name by `last`, the queue most recently declared
    /// on the channel, which is what the broker takes it to mean. A declare
    /// keeps its empty name (the server chooses one).
    pub fn resolve_queue(&mut self, last: Option<&str>) {
        if self.action == "declare_queue" || self.queue.as_deref() != Some("") {
            return;
        }
        // A server-named queue was recorded as "": it is the session's own.
        let Some(last) = last else { return };
        self.queue = Some(last.to_owned());
        if let Some(first) = self.names.first_mut() {
            last.clone_into(first);
        }
    }
}

fn housekeeping(action: &'static str) -> Inspected {
    Inspected {
        action,
        ..Inspected::default()
    }
}

fn unaudited(action: &'static str, needs: MqClass) -> Inspected {
    Inspected {
        action,
        needs: Some(needs),
        ..Inspected::default()
    }
}

/// The exchange a declare's arguments forward to under `key`. A passive
/// declare sends no arguments that matter, so they aren't read.
fn forward_targets(
    a: &mut Args<'_>,
    read_arguments: bool,
    key: &str,
) -> Result<Vec<String>, InspectError> {
    if !read_arguments {
        return Ok(Vec::new());
    }
    Ok(a.table_strings(&[key])?
        .into_iter()
        .map(|(_, v)| v)
        .collect())
}

/// What a queue declare's arguments forward dead letters to. A dead-letter
/// exchange of `""` is the default exchange, which delivers to the queue named
/// by the dead-letter routing key, so that key is a queue the role must be
/// able to write to. Without a key the message keeps its own routing key,
/// which can name any queue: refused.
fn queue_forwards(a: &mut Args<'_>, read_arguments: bool) -> Result<Vec<String>, InspectError> {
    if !read_arguments {
        return Ok(Vec::new());
    }
    let table = a.table_strings(&["x-dead-letter-exchange", "x-dead-letter-routing-key"])?;
    let get = |key: &str| table.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone());
    let Some(exchange) = get("x-dead-letter-exchange") else {
        return Ok(Vec::new());
    };
    if !exchange.is_empty() {
        return Ok(vec![exchange]);
    }
    match get("x-dead-letter-routing-key") {
        Some(key) if !key.is_empty() => Ok(vec![exchange, key]),
        _ => Err(InspectError::Refused(
            "a dead-letter exchange of \"\" needs an x-dead-letter-routing-key",
        )),
    }
}

/// Decode what a client method on a channel asks for.
///
/// # Errors
/// If the arguments are cut short, or the method isn't one the worker relays.
pub fn inspect(class: u16, method: u16, args: &[u8]) -> Result<Inspected, InspectError> {
    let insp = inspect_method(class, method, args)?;
    // `RabbitMQ` drops CR and LF from exchange and queue names before it
    // resolves them, so `amq.rabbitmq\n.log` reaches `amq.rabbitmq.log`, a name
    // `*` never opens (ADR-0037). The checks here see the name as sent.
    if insp
        .names
        .iter()
        .chain(&insp.forwards_to)
        .any(|n| n.contains(['\r', '\n']))
    {
        return Err(InspectError::Refused(
            "exchange and queue names can't contain CR or LF",
        ));
    }
    Ok(insp)
}

#[allow(clippy::too_many_lines)] // one flat table, clearer than split
fn inspect_method(class: u16, method: u16, args: &[u8]) -> Result<Inspected, InspectError> {
    let mut a = Args::new(args);
    Ok(match (class, method) {
        // Channel housekeeping: the worker handles open, close, and flow.
        (ids::CHANNEL, 10) => housekeeping("channel_open"),
        (ids::CHANNEL, 20 | 21) => housekeeping("channel_flow"),
        (ids::CHANNEL, 40) => housekeeping("channel_close"),
        (ids::CHANNEL, 41) => housekeeping("channel_close_ok"),

        (ids::EXCHANGE, 10) => {
            a.u16()?;
            let exchange = a.shortstr()?;
            let kind = a.shortstr()?;
            let bits = a.u8()?;
            let forwards_to = forward_targets(&mut a, bits & 1 == 0, "alternate-exchange")?;
            Inspected {
                action: "declare_exchange",
                needs: Some(MqClass::Configure),
                passive: bits & 1 != 0,
                forwards_to,
                names: vec![exchange.clone()],
                exchange: Some(exchange),
                // The exchange type is a name, not data.
                routing_key: Some(kind).filter(|k| !k.is_empty()),
                audited: true,
                ..Inspected::default()
            }
        }
        (ids::EXCHANGE, 20) => {
            a.u16()?;
            let exchange = a.shortstr()?;
            Inspected {
                action: "delete_exchange",
                needs: Some(MqClass::Configure),
                names: vec![exchange.clone()],
                exchange: Some(exchange),
                audited: true,
                ..Inspected::default()
            }
        }
        (ids::EXCHANGE, 30 | 40) => {
            a.u16()?;
            let destination = a.shortstr()?;
            let source = a.shortstr()?;
            let key = a.shortstr()?;
            Inspected {
                action: if method == 30 {
                    "bind_exchange"
                } else {
                    "unbind_exchange"
                },
                needs: Some(MqClass::Configure),
                names: vec![destination.clone(), source.clone()],
                exchange: Some(source),
                destination: Some(destination),
                routing_key: Some(key),
                audited: true,
                ..Inspected::default()
            }
        }

        (ids::QUEUE, 10) => {
            a.u16()?;
            let queue = a.shortstr()?;
            let bits = a.u8()?;
            let forwards_to = queue_forwards(&mut a, bits & 1 == 0)?;
            Inspected {
                action: "declare_queue",
                needs: Some(MqClass::Configure),
                passive: bits & 1 != 0,
                forwards_to,
                // An empty name asks the server to choose one.
                names: vec![queue.clone()],
                queue: Some(queue),
                audited: true,
                ..Inspected::default()
            }
        }
        (ids::QUEUE, 20 | 50) => {
            a.u16()?;
            let queue = a.shortstr()?;
            let exchange = a.shortstr()?;
            let key = a.shortstr()?;
            Inspected {
                action: if method == 20 {
                    "bind_queue"
                } else {
                    "unbind_queue"
                },
                needs: Some(MqClass::Configure),
                names: vec![queue.clone(), exchange.clone()],
                queue: Some(queue),
                exchange: Some(exchange),
                routing_key: Some(key),
                audited: true,
                ..Inspected::default()
            }
        }
        (ids::QUEUE, 30 | 40) => {
            a.u16()?;
            let queue = a.shortstr()?;
            Inspected {
                action: if method == 30 {
                    "purge_queue"
                } else {
                    "delete_queue"
                },
                needs: Some(MqClass::Configure),
                names: vec![queue.clone()],
                queue: Some(queue),
                audited: true,
                ..Inspected::default()
            }
        }

        (ids::BASIC, 10) => unaudited("qos", MqClass::Read),
        (ids::BASIC, 20) => {
            a.u16()?;
            let queue = a.shortstr()?;
            Inspected {
                action: "consume",
                needs: Some(MqClass::Read),
                names: vec![queue.clone()],
                queue: Some(queue),
                audited: true,
                ..Inspected::default()
            }
        }
        (ids::BASIC, 30) => unaudited("cancel", MqClass::Read),
        (ids::BASIC, 40) => {
            a.u16()?;
            let exchange = a.shortstr()?;
            let key = a.shortstr()?;
            // The default exchange delivers to the queue named by the routing key.
            let target = if exchange.is_empty() {
                key.clone()
            } else {
                exchange.clone()
            };
            Inspected {
                action: "publish",
                needs: Some(MqClass::Write),
                names: vec![target],
                exchange: Some(exchange),
                routing_key: Some(key),
                audited: true,
                publish: true,
                ..Inspected::default()
            }
        }
        (ids::BASIC, 70) => {
            a.u16()?;
            let queue = a.shortstr()?;
            Inspected {
                action: "get",
                needs: Some(MqClass::Read),
                names: vec![queue.clone()],
                queue: Some(queue),
                audited: true,
                ..Inspected::default()
            }
        }
        (ids::BASIC, 80) => unaudited("ack", MqClass::Read),
        (ids::BASIC, 90) => unaudited("reject", MqClass::Read),
        (ids::BASIC, 100 | 110) => unaudited("recover", MqClass::Read),
        (ids::BASIC, 120) => unaudited("nack", MqClass::Read),

        (ids::CONFIRM, 10) => unaudited("confirm_select", MqClass::Write),
        (ids::TX, 10) => unaudited("tx_select", MqClass::Write),
        (ids::TX, 20) => unaudited("tx_commit", MqClass::Write),
        (ids::TX, 30) => unaudited("tx_rollback", MqClass::Write),

        _ => return Err(InspectError::Unsupported),
    })
}

/// The grants a session runs under.
#[derive(Debug, Clone)]
pub struct Rules {
    grants: Vec<MqGrant>,
}

impl Rules {
    #[must_use]
    pub fn new(grants: Vec<MqGrant>) -> Self {
        Self { grants }
    }

    /// Does any grant open this vhost?
    #[must_use]
    pub fn vhost_allowed(&self, vhost: &str) -> bool {
        self.grants.iter().any(|g| vhost_matches(g, vhost))
    }

    /// Check one operation. `owned` holds the server-named queues this
    /// session created, which it may use whatever the patterns say.
    ///
    /// # Errors
    /// The reason, for the user and the audit trail.
    pub fn check(
        &self,
        vhost: &str,
        insp: &Inspected,
        owned: &HashSet<String>,
    ) -> Result<(), String> {
        let Some(needs) = insp.needs else {
            return Ok(());
        };
        if insp.passive {
            return self.check_passive(vhost, insp, owned);
        }
        // What the declared object forwards to is written to: the dead-letter
        // or alternate exchange must be one the role may publish to.
        for target in &insp.forwards_to {
            // Only checked: the refusal below names the declare, not this.
            let publish = Inspected {
                needs: Some(MqClass::Write),
                names: vec![target.clone()],
                ..Inspected::default()
            };
            self.check(vhost, &publish, owned).map_err(|_| {
                format!(
                    "{} forwards to {target:?}, which your role may not publish to",
                    insp.action
                )
            })?;
        }
        let in_vhost: Vec<&MqGrant> = self
            .grants
            .iter()
            .filter(|g| vhost_matches(g, vhost))
            .collect();
        if in_vhost.is_empty() {
            return Err(format!("vhost {vhost:?} is not allowed for your role"));
        }
        let with_class: Vec<&&MqGrant> = in_vhost
            .iter()
            .filter(|g| g.effective_classes().contains(&needs))
            .collect();
        if with_class.is_empty() {
            return Err(format!(
                "{} needs the {} permission, which your role doesn't grant on vhost {vhost:?}",
                insp.action,
                class_name(needs)
            ));
        }
        // One grant must cover every name: grants don't combine.
        let mut first_uncovered: Option<&str> = None;
        for g in with_class {
            match insp.names.iter().find(|n| !name_ok(g, n, owned)) {
                None => return Ok(()),
                Some(n) => {
                    first_uncovered.get_or_insert(n);
                }
            }
        }
        Err(format!(
            "{} is not allowed on {:?}: your role doesn't cover that name",
            insp.action,
            first_uncovered.unwrap_or_default()
        ))
    }
}

impl Rules {
    /// A passive declare: any permission on the name will do.
    fn check_passive(
        &self,
        vhost: &str,
        insp: &Inspected,
        owned: &HashSet<String>,
    ) -> Result<(), String> {
        let mut last = Err(format!("vhost {vhost:?} is not allowed for your role"));
        for class in [MqClass::Read, MqClass::Write, MqClass::Configure] {
            let probe = Inspected {
                needs: Some(class),
                passive: false,
                forwards_to: Vec::new(),
                ..insp.clone()
            };
            last = self.check(vhost, &probe, owned);
            if last.is_ok() {
                return Ok(());
            }
        }
        last
    }
}

fn class_name(c: MqClass) -> &'static str {
    match c {
        MqClass::Read => "read",
        MqClass::Write => "write",
        MqClass::Configure => "configure",
    }
}

fn vhost_matches(grant: &MqGrant, vhost: &str) -> bool {
    grant
        .effective_vhosts()
        .iter()
        .any(|p| crate::broker::glob(p, vhost))
}

fn name_ok(grant: &MqGrant, name: &str, owned: &HashSet<String>) -> bool {
    // An empty name is the server's choice, or "the queue declared last on
    // this channel", which was checked when it was declared.
    if name.is_empty() || owned.contains(name) {
        return true;
    }
    if name == REPLY_TO || name.starts_with("amq.rabbitmq.reply-to.") {
        return true;
    }
    if grant.names.is_empty() {
        return !name.starts_with(RESERVED);
    }
    matches_any(&grant.names, name, RESERVED)
}

/// The `mq.operation` event for an allowed operation.
#[must_use]
pub fn audit_data(
    insp: &Inspected,
    resource: &str,
    mq_user: &str,
    vhost: &str,
    channel: u16,
    size: Option<u64>,
) -> Value {
    let mut data = json!({
        "action": insp.action,
        "resource": resource,
        "mq_user": mq_user,
        "vhost": vhost,
        "channel": channel,
    });
    for (key, value) in [
        ("exchange", &insp.exchange),
        ("queue", &insp.queue),
        ("routing_key", &insp.routing_key),
        ("destination", &insp.destination),
    ] {
        if let Some(v) = value {
            data[key] = json!(v);
        }
    }
    if let Some(size) = size {
        data["size"] = json!(size);
    }
    data
}

/// The `auth.denied` event for a refused operation.
#[must_use]
pub fn denied_data(
    insp: &Inspected,
    resource: &str,
    mq_user: &str,
    vhost: &str,
    channel: u16,
    reason: &str,
) -> Value {
    let mut data = audit_data(insp, resource, mq_user, vhost, channel, None);
    data["operation"] = data["action"].take();
    data["action"] = json!("mq");
    data["reason"] = json!(reason);
    data
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::amqp::codec::Out;

    fn grant(vhosts: &[&str], classes: &[MqClass], names: &[&str]) -> MqGrant {
        MqGrant {
            users: vec!["u".into()],
            vhosts: vhosts.iter().map(|s| (*s).to_owned()).collect(),
            classes: classes.to_vec(),
            names: names.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    fn publish(exchange: &str, key: &str) -> Inspected {
        let args = Out::new()
            .u16(0)
            .shortstr(exchange)
            .shortstr(key)
            .u8(0)
            .finish();
        inspect(ids::BASIC, 40, &args).expect("publish")
    }

    fn consume(queue: &str) -> Inspected {
        let args = Out::new()
            .u16(0)
            .shortstr(queue)
            .shortstr("tag")
            .u8(0)
            .u32(0)
            .finish();
        inspect(ids::BASIC, 20, &args).expect("consume")
    }

    fn declare_queue(queue: &str) -> Inspected {
        let args = Out::new().u16(0).shortstr(queue).u8(0).u32(0).finish();
        inspect(ids::QUEUE, 10, &args).expect("declare")
    }

    fn none() -> HashSet<String> {
        HashSet::new()
    }

    #[test]
    fn publish_names_the_exchange_or_for_the_default_exchange_the_queue() {
        let p = publish("orders", "new");
        assert_eq!(p.names, ["orders"]);
        assert_eq!(p.routing_key.as_deref(), Some("new"));
        assert!(p.audited && p.publish);
        let d = publish("", "work-queue");
        assert_eq!(
            d.names,
            ["work-queue"],
            "the default exchange routes by queue name"
        );
    }

    #[test]
    fn methods_decode_to_what_they_name() {
        let bind = inspect(
            ids::QUEUE,
            20,
            &Out::new()
                .u16(0)
                .shortstr("q")
                .shortstr("x")
                .shortstr("k")
                .u8(0)
                .u32(0)
                .finish(),
        )
        .expect("bind");
        assert_eq!(
            (bind.action, bind.names),
            ("bind_queue", vec!["q".to_owned(), "x".to_owned()])
        );
        let ebind = inspect(
            ids::EXCHANGE,
            30,
            &Out::new()
                .u16(0)
                .shortstr("dst")
                .shortstr("src")
                .shortstr("k")
                .u8(0)
                .u32(0)
                .finish(),
        )
        .expect("exchange.bind");
        assert_eq!(ebind.destination.as_deref(), Some("dst"));
        assert_eq!(ebind.exchange.as_deref(), Some("src"));
        let get = inspect(
            ids::BASIC,
            70,
            &Out::new().u16(0).shortstr("q").u8(1).finish(),
        )
        .expect("get");
        assert_eq!((get.action, get.needs), ("get", Some(MqClass::Read)));
        // Acknowledgements are checked but not logged.
        let ack = inspect(ids::BASIC, 80, &[0; 9]).expect("ack");
        assert!(!ack.audited && ack.needs == Some(MqClass::Read));
    }

    /// Every method that names something, field by field: a permission or a
    /// name lost here is a check that never runs, or a hole in the trail.
    #[test]
    fn every_method_asks_for_the_right_permission_on_the_right_names() {
        let some = |s: &str| Some(s.to_owned());
        let names = |l: &[&str]| l.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let one = || Out::new().u16(0).shortstr("a").u8(0).finish();
        let three = || {
            let out = Out::new().u16(0).shortstr("a").shortstr("b").shortstr("k");
            out.u8(0).u32(0).finish()
        };
        let base = |action, needs| Inspected {
            action,
            needs: Some(needs),
            audited: true,
            ..Inspected::default()
        };
        let declared = |bits: u8, kind: &str| {
            let out = Out::new().u16(0).shortstr("a").shortstr(kind);
            out.u8(bits).u32(0).finish()
        };
        let exchange = |action| Inspected {
            names: names(&["a"]),
            exchange: some("a"),
            ..base(action, MqClass::Configure)
        };
        let queue = |action, needs| Inspected {
            names: names(&["a"]),
            queue: some("a"),
            ..base(action, needs)
        };
        let exchange_binding = |action| Inspected {
            names: names(&["a", "b"]),
            destination: some("a"),
            exchange: some("b"),
            routing_key: some("k"),
            ..base(action, MqClass::Configure)
        };
        let queue_binding = |action| Inspected {
            names: names(&["a", "b"]),
            queue: some("a"),
            exchange: some("b"),
            routing_key: some("k"),
            ..base(action, MqClass::Configure)
        };
        for (class, method, args, want) in [
            (
                ids::EXCHANGE,
                10,
                declared(0, "topic"),
                Inspected {
                    routing_key: some("topic"),
                    ..exchange("declare_exchange")
                },
            ),
            (
                ids::EXCHANGE,
                10,
                declared(1, ""),
                Inspected {
                    passive: true,
                    ..exchange("declare_exchange")
                },
            ),
            (ids::EXCHANGE, 20, one(), exchange("delete_exchange")),
            (
                ids::EXCHANGE,
                30,
                three(),
                exchange_binding("bind_exchange"),
            ),
            (
                ids::EXCHANGE,
                40,
                three(),
                exchange_binding("unbind_exchange"),
            ),
            (
                ids::QUEUE,
                10,
                Out::new().u16(0).shortstr("a").u8(0).u32(0).finish(),
                queue("declare_queue", MqClass::Configure),
            ),
            (ids::QUEUE, 20, three(), queue_binding("bind_queue")),
            (ids::QUEUE, 50, three(), queue_binding("unbind_queue")),
            (
                ids::QUEUE,
                30,
                one(),
                queue("purge_queue", MqClass::Configure),
            ),
            (
                ids::QUEUE,
                40,
                one(),
                queue("delete_queue", MqClass::Configure),
            ),
            (ids::BASIC, 20, one(), queue("consume", MqClass::Read)),
            (ids::BASIC, 70, one(), queue("get", MqClass::Read)),
            (
                ids::BASIC,
                40,
                three(),
                Inspected {
                    names: names(&["a"]),
                    exchange: some("a"),
                    routing_key: some("b"),
                    publish: true,
                    ..base("publish", MqClass::Write)
                },
            ),
        ] {
            assert_eq!(inspect(class, method, &args), Ok(want), "{class}.{method}");
        }
    }

    /// The methods that name nothing: housekeeping needs no permission, and
    /// the rest need the one their session is about. None is audited.
    #[test]
    fn methods_without_a_name_are_checked_but_not_audited() {
        for (class, method, action, needs) in [
            (ids::CHANNEL, 10, "channel_open", None),
            (ids::CHANNEL, 20, "channel_flow", None),
            (ids::CHANNEL, 21, "channel_flow", None),
            (ids::CHANNEL, 40, "channel_close", None),
            (ids::CHANNEL, 41, "channel_close_ok", None),
            (ids::BASIC, 10, "qos", Some(MqClass::Read)),
            (ids::BASIC, 30, "cancel", Some(MqClass::Read)),
            (ids::BASIC, 80, "ack", Some(MqClass::Read)),
            (ids::BASIC, 90, "reject", Some(MqClass::Read)),
            (ids::BASIC, 100, "recover", Some(MqClass::Read)),
            (ids::BASIC, 110, "recover", Some(MqClass::Read)),
            (ids::BASIC, 120, "nack", Some(MqClass::Read)),
            (ids::CONFIRM, 10, "confirm_select", Some(MqClass::Write)),
            (ids::TX, 10, "tx_select", Some(MqClass::Write)),
            (ids::TX, 20, "tx_commit", Some(MqClass::Write)),
            (ids::TX, 30, "tx_rollback", Some(MqClass::Write)),
        ] {
            let want = Inspected {
                action,
                needs,
                ..Inspected::default()
            };
            assert_eq!(inspect(class, method, &[]), Ok(want), "{class}.{method}");
        }
    }

    /// An empty queue name is the queue declared last on the channel, so the
    /// check and the trail must see that queue. A named queue stays itself.
    #[test]
    fn an_empty_queue_name_becomes_the_last_declared_queue() {
        let mut empty = consume("");
        empty.resolve_queue(Some("orders.q"));
        assert_eq!(empty.names, ["orders.q"]);
        assert_eq!(empty.queue.as_deref(), Some("orders.q"));

        let mut named = consume("mine");
        named.resolve_queue(Some("orders.q"));
        assert_eq!(named, consume("mine"));

        let mut declare = declare_queue("");
        declare.resolve_queue(Some("orders.q"));
        assert_eq!(declare, declare_queue(""), "the server chooses a new name");
    }

    #[test]
    fn what_the_worker_does_not_know_is_unsupported() {
        for (c, m) in [
            (ids::BASIC, 60),
            (ids::CONNECTION, 70),
            (ids::QUEUE, 99),
            (200, 1),
            (ids::TX, 40),
        ] {
            assert_eq!(
                inspect(c, m, &[]),
                Err(InspectError::Unsupported),
                "{c}.{m}"
            );
        }
    }

    #[test]
    fn truncated_arguments_are_malformed() {
        assert_eq!(
            inspect(ids::BASIC, 40, &[0, 0, 7, b'a']),
            Err(InspectError::Malformed)
        );
        assert_eq!(inspect(ids::QUEUE, 10, &[]), Err(InspectError::Malformed));
    }

    #[test]
    fn the_default_grant_reads_and_writes_on_slash_but_does_not_configure() {
        let r = Rules::new(vec![grant(&[], &[], &[])]);
        assert!(r.vhost_allowed("/"));
        assert!(!r.vhost_allowed("other"));
        assert!(r.check("/", &publish("x", "k"), &none()).is_ok());
        assert!(r.check("/", &consume("q"), &none()).is_ok());
        let err = r
            .check("/", &declare_queue("q"), &none())
            .expect_err("configure");
        assert!(err.contains("configure"), "{err}");
        let err = r
            .check("other", &publish("x", "k"), &none())
            .expect_err("vhost");
        assert!(err.contains("vhost"), "{err}");
    }

    #[test]
    fn names_limit_what_can_be_touched() {
        let r = Rules::new(vec![grant(
            &["/"],
            &[MqClass::Read, MqClass::Write],
            &["orders.*", "events"],
        )]);
        assert!(r.check("/", &publish("orders.new", ""), &none()).is_ok());
        assert!(r.check("/", &publish("events", "k"), &none()).is_ok());
        assert!(r.check("/", &publish("payments", ""), &none()).is_err());
        // Default exchange: the routing key is the queue.
        assert!(r.check("/", &publish("", "orders.q"), &none()).is_ok());
        assert!(r.check("/", &publish("", "payments.q"), &none()).is_err());
        assert!(r.check("/", &consume("orders.q"), &none()).is_ok());
        assert!(r.check("/", &consume("billing"), &none()).is_err());
    }

    #[test]
    fn a_star_never_opens_the_brokers_own_names_but_standard_exchanges_work() {
        let r = Rules::new(vec![grant(
            &[],
            &[MqClass::Read, MqClass::Write, MqClass::Configure],
            &["*"],
        )]);
        assert!(r.check("/", &publish("amq.topic", "k"), &none()).is_ok());
        assert!(
            r.check("/", &consume("amq.rabbitmq.trace"), &none())
                .is_err()
        );
        let bind = inspect(
            ids::QUEUE,
            20,
            &Out::new()
                .u16(0)
                .shortstr("mine")
                .shortstr("amq.rabbitmq.trace")
                .shortstr("#")
                .u8(0)
                .u32(0)
                .finish(),
        )
        .expect("bind");
        assert!(
            r.check("/", &bind, &none()).is_err(),
            "no tapping the firehose"
        );
        let open = Rules::new(vec![grant(&[], &[MqClass::Read], &[])]);
        assert!(
            open.check("/", &consume("amq.rabbitmq.trace"), &none())
                .is_err()
        );
        let explicit = Rules::new(vec![grant(&[], &[MqClass::Read], &["amq.rabbitmq.*"])]);
        assert!(
            explicit
                .check("/", &consume("amq.rabbitmq.trace"), &none())
                .is_ok()
        );
    }

    #[test]
    fn rpc_reply_queues_and_the_sessions_own_queues_are_always_usable() {
        let r = Rules::new(vec![grant(
            &[],
            &[MqClass::Read, MqClass::Write],
            &["orders.*"],
        )]);
        assert!(
            r.check("/", &consume("amq.rabbitmq.reply-to"), &none())
                .is_ok()
        );
        assert!(
            r.check("/", &publish("", "amq.rabbitmq.reply-to.g2dkABC"), &none())
                .is_ok()
        );
        assert!(r.check("/", &consume("amq.gen-Xyz"), &none()).is_err());
        let owned: HashSet<String> = ["amq.gen-Xyz".to_owned()].into();
        assert!(r.check("/", &consume("amq.gen-Xyz"), &owned).is_ok());
        // "" is the queue declared last on the channel.
        assert!(r.check("/", &consume(""), &none()).is_ok());
    }

    #[test]
    fn grants_do_not_combine() {
        let r = Rules::new(vec![
            grant(&[], &[MqClass::Read], &["a.*"]),
            grant(&[], &[MqClass::Write], &["b.*"]),
        ]);
        assert!(r.check("/", &consume("a.q"), &none()).is_ok());
        assert!(r.check("/", &publish("b.x", ""), &none()).is_ok());
        assert!(
            r.check("/", &consume("b.q"), &none()).is_err(),
            "read is only on a.*"
        );
        assert!(
            r.check("/", &publish("a.x", ""), &none()).is_err(),
            "write is only on b.*"
        );
    }

    #[test]
    fn server_named_queues_need_configure_but_no_name() {
        let r = Rules::new(vec![grant(&[], &[MqClass::Configure], &["orders.*"])]);
        assert!(r.check("/", &declare_queue(""), &none()).is_ok());
        assert!(r.check("/", &declare_queue("billing"), &none()).is_err());
    }

    fn declare_with(kind: &str, bits: u8, key: &str, target: &str) -> Inspected {
        use crate::amqp::codec::Field;
        let out = Out::new().u16(0).shortstr("orders.q");
        let out = if kind == "exchange" {
            out.shortstr("direct")
        } else {
            out
        };
        let args = out
            .u8(bits)
            .table(&[
                ("x-unrelated", Field::Bool(true)),
                (key, Field::Str(target)),
            ])
            .finish();
        let class = if kind == "exchange" {
            ids::EXCHANGE
        } else {
            ids::QUEUE
        };
        inspect(class, 10, &args).expect("declare")
    }

    #[test]
    fn a_dead_letter_or_alternate_exchange_needs_write_on_it() {
        let r = Rules::new(vec![grant(
            &[],
            &[MqClass::Configure, MqClass::Read],
            &["orders.*"],
        )]);
        let dlx = declare_with("queue", 0, "x-dead-letter-exchange", "payments");
        assert_eq!(dlx.forwards_to, ["payments"]);
        let err = r.check("/", &dlx, &none()).expect_err("no write");
        assert!(err.contains("payments"), "{err}");
        let plain = declare_with("exchange", 0, "x-unrelated", "payments");
        assert_eq!(plain.forwards_to, Vec::<String>::new());
        let named = declare_with("exchange", 0, "alternate-exchange", "payments");
        assert_eq!(named.forwards_to, ["payments"]);
        let ae = declare_with("exchange", 0, "alternate-exchange", "payments");
        assert!(r.check("/", &ae, &none()).is_err());
        let writer = Rules::new(vec![grant(
            &[],
            &[MqClass::Configure, MqClass::Write],
            &["orders.*"],
        )]);
        assert!(
            writer
                .check(
                    "/",
                    &declare_with("queue", 0, "x-dead-letter-exchange", "orders.dead"),
                    &none()
                )
                .is_ok()
        );
        assert!(
            writer
                .check(
                    "/",
                    &declare_with("queue", 0, "x-dead-letter-exchange", "payments"),
                    &none()
                )
                .is_err()
        );
    }

    #[test]
    fn a_passive_declare_needs_any_permission_on_the_name() {
        let reader = Rules::new(vec![grant(&[], &[MqClass::Read], &["orders.*"])]);
        let passive = declare_with("queue", 1, "x-unrelated", "ignored");
        assert!(passive.passive && passive.forwards_to.is_empty());
        assert!(reader.check("/", &passive, &none()).is_ok());
        let other = Inspected {
            names: vec!["payments".into()],
            ..passive.clone()
        };
        assert!(reader.check("/", &other, &none()).is_err());
        // It only asks, so it forwards nothing, whatever it lists.
        let listing = Inspected {
            forwards_to: vec!["payments".into()],
            ..passive.clone()
        };
        assert!(reader.check("/", &listing, &none()).is_ok());
        // Declaring for real still needs configure.
        assert!(
            reader
                .check("/", &declare_with("queue", 0, "x-unrelated", "n"), &none())
                .is_err()
        );
    }

    #[test]
    fn housekeeping_needs_no_permission() {
        let r = Rules::new(vec![grant(&[], &[MqClass::Read], &[])]);
        let open = inspect(ids::CHANNEL, 10, &[0]).expect("open");
        assert!(r.check("/", &open, &none()).is_ok());
        assert!(!open.audited);
    }

    #[test]
    fn events_carry_names_and_sizes_never_bodies() {
        let p = publish("orders", "new");
        let data = audit_data(&p, "mq-staging", "limen-app", "/", 3, Some(42));
        assert_eq!(data["action"], "publish");
        assert_eq!(data["exchange"], "orders");
        assert_eq!(data["routing_key"], "new");
        assert_eq!(data["size"], 42);
        assert_eq!(data["channel"], 3);
        let denied = denied_data(&p, "mq-staging", "limen-app", "/", 3, "nope");
        assert_eq!(denied["action"], "mq");
        assert_eq!(denied["operation"], "publish");
        assert_eq!(denied["reason"], "nope");
    }

    fn declare_with_dead_letter(
        exchange: Option<&str>,
        key: Option<&str>,
    ) -> Result<Inspected, InspectError> {
        let mut table = Vec::new();
        for (name, value) in [
            ("x-dead-letter-exchange", exchange),
            ("x-dead-letter-routing-key", key),
        ] {
            if let Some(value) = value {
                table.push(u8::try_from(name.len()).expect("short"));
                table.extend_from_slice(name.as_bytes());
                table.push(b'S');
                table.extend_from_slice(&u32::try_from(value.len()).expect("short").to_be_bytes());
                table.extend_from_slice(value.as_bytes());
            }
        }
        let args = Out::new()
            .u16(0)
            .shortstr("work")
            .u8(0)
            .longstr(&table)
            .finish();
        inspect(ids::QUEUE, 10, &args)
    }

    #[test]
    fn a_default_exchange_dead_letter_key_is_a_queue_the_role_must_write_to() {
        let g = [grant(&[], &[MqClass::Configure, MqClass::Write], &["work"])];
        let rules = Rules::new(g.to_vec());
        // Dead letters go to the queue `secret` through the default exchange.
        let insp = declare_with_dead_letter(Some(""), Some("secret")).expect("inspect");
        assert!(
            rules.check("/", &insp, &none()).is_err(),
            "{:?}",
            insp.forwards_to
        );
        // A key the role may write to is fine.
        let insp = declare_with_dead_letter(Some(""), Some("work")).expect("inspect");
        assert!(rules.check("/", &insp, &none()).is_ok());
        // Without a key the dead letters keep their own routing keys.
        assert!(matches!(
            declare_with_dead_letter(Some(""), None),
            Err(InspectError::Refused(_))
        ));
        assert!(matches!(
            declare_with_dead_letter(Some(""), Some("")),
            Err(InspectError::Refused(_))
        ));
        // No dead-letter exchange: the key means nothing.
        assert!(declare_with_dead_letter(None, Some("secret")).is_ok());
    }

    #[test]
    fn a_name_with_cr_or_lf_is_refused() {
        // The broker strips them, so this binds to `amq.rabbitmq.log`.
        for exchange in ["amq.rabbitmq\n.log", "amq.rabbitmq\r.trace"] {
            let args = Out::new()
                .u16(0)
                .shortstr("mine")
                .shortstr(exchange)
                .shortstr("#")
                .u8(0)
                .longstr(&[])
                .finish();
            assert!(
                matches!(
                    inspect(ids::QUEUE, 20, &args),
                    Err(InspectError::Refused(_))
                ),
                "{exchange:?}"
            );
        }
        let args = Out::new()
            .u16(0)
            .shortstr("work\n")
            .u8(0)
            .longstr(&[])
            .finish();
        assert!(matches!(
            inspect(ids::QUEUE, 10, &args),
            Err(InspectError::Refused(_))
        ));
        let args = Out::new()
            .u16(0)
            .shortstr("mine")
            .shortstr("amq.topic")
            .shortstr("a\nb")
            .u8(0)
            .longstr(&[])
            .finish();
        assert!(
            inspect(ids::QUEUE, 20, &args).is_ok(),
            "routing keys are data"
        );
    }
}
