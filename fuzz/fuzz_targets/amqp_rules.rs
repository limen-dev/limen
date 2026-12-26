#![no_main]
//! AMQP: decoding what a client method asks for and judging it, on any method and arguments.
use std::collections::HashSet;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

use limen_policy::{MqClass, MqGrant};
use limen_worker::amqp::rules::{Rules, audit_data, denied_data, inspect};

#[derive(Arbitrary, Debug)]
struct Input<'a> {
    class: u8,
    method: u8,
    args: &'a [u8],
}

fn grant(classes: &[MqClass], names: &[&str]) -> MqGrant {
    MqGrant {
        users: vec!["u".into()],
        vhosts: vec!["/".into()],
        classes: classes.to_vec(),
        names: names.iter().map(|s| (*s).to_owned()).collect(),
    }
}

fuzz_target!(|input: Input| {
    // Every AMQP 0-9-1 class and method the worker knows fits in a byte.
    let Ok(insp) = inspect(u16::from(input.class), u16::from(input.method), input.args) else {
        return;
    };
    let _ = audit_data(&insp, "mq", "u", "/", 1, None);
    let _ = denied_data(&insp, "mq", "u", "/", 1, "no");
    let Some(needs) = insp.needs else { return };

    // Deny by default: no grant, another vhost.
    let owned = HashSet::new();
    assert!(Rules::new(Vec::new()).check("/", &insp, &owned).is_err());
    let all = [MqClass::Read, MqClass::Write, MqClass::Configure];
    let open = Rules::new(vec![grant(&all, &["*"])]);
    assert!(open.check("other", &insp, &owned).is_err());

    // Reading is not enough for anything that writes or configures.
    let read = Rules::new(vec![grant(&[MqClass::Read], &["*"])]);
    if needs != MqClass::Read && !insp.passive {
        assert!(read.check("/", &insp, &owned).is_err());
    }
    // `*` never opens the broker's own names, direct reply-to aside.
    if open.check("/", &insp, &owned).is_ok() {
        for name in insp.names.iter().chain(&insp.forwards_to) {
            assert!(
                !name.starts_with("amq.rabbitmq.") || name.starts_with("amq.rabbitmq.reply-to"),
                "{name:?}"
            );
        }
    }
});
