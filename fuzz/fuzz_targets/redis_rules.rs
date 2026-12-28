#![no_main]
//! Redis: reading the target's `COMMAND INFO` table, finding a command's keys, and judging it.
//! The table comes from the target and the command from the client; neither is trusted.
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

use limen_policy::RedisGrant;
use limen_worker::redis::codec::parse_value;
use limen_worker::redis::rules::{KeySpecs, Rules, glob_match, selected_database};

/// A position as the target reports it: usually small, but any integer can arrive.
#[derive(Arbitrary, Debug)]
enum Position {
    Small(i8),
    Any(i64),
    Min,
    Max,
}

impl Position {
    fn get(&self) -> i64 {
        match self {
            Self::Small(n) => i64::from(*n),
            Self::Any(n) => *n,
            Self::Min => i64::MIN,
            Self::Max => i64::MAX,
        }
    }
}

#[derive(Arbitrary, Debug)]
struct Spec {
    first: Position,
    last: Position,
    step: Position,
}

#[derive(Arbitrary, Debug)]
struct Input {
    command: u8,
    args: Vec<Vec<u8>>,
    spec: Spec,
    table: Vec<u8>,
    db: u32,
    pattern: Vec<u8>,
}

/// Commands whose keys are found in different ways, then `X`, which takes the fuzzed spec.
const COMMANDS: [&str; 14] = [
    "X",
    "EVAL",
    "ZUNION",
    "BLMPOP",
    "ZUNIONSTORE",
    "XREAD",
    "XREADGROUP",
    "SORT",
    "GEORADIUS",
    "SELECT",
    "MOVE",
    "SWAPDB",
    "COPY",
    "SUBSCRIBE",
];

/// `glob_match` again, the slow and obvious way.
fn model(pattern: &[u8], text: &[u8]) -> bool {
    let mut row = vec![false; text.len() + 1];
    row[0] = true;
    for &p in pattern {
        let mut next = vec![false; text.len() + 1];
        for i in 0..=text.len() {
            next[i] = if p == b'*' {
                row[i] || (i > 0 && next[i - 1])
            } else {
                i > 0 && row[i - 1] && (p == b'?' || p == text[i - 1])
            };
        }
        row = next;
    }
    row[text.len()]
}

fuzz_target!(|input: Input| {
    if let Ok(value) = parse_value(&input.table) {
        let _ = KeySpecs::from_command_info(&value);
    }
    let table = format!(
        "*1\r\n*6\r\n$1\r\nx\r\n:-1\r\n*0\r\n:{}\r\n:{}\r\n:{}\r\n",
        input.spec.first.get(),
        input.spec.last.get(),
        input.spec.step.get()
    );
    let table = parse_value(table.as_bytes()).expect("a valid table");
    let specs = KeySpecs::from_command_info(&table).expect("one command");

    let mut args = vec![
        COMMANDS[usize::from(input.command) % COMMANDS.len()]
            .as_bytes()
            .to_vec(),
    ];
    args.extend(input.args);
    let _ = selected_database(&args);

    let grant = RedisGrant {
        users: vec!["u".into()],
        deny_commands: Vec::new(),
        allow_commands: Vec::new(),
        keys: vec!["app:*".into()],
        databases: Vec::new(),
    };
    let rules = Rules::new(vec![grant], specs.clone());
    let insp = rules.inspect(&args);
    // Deny by default.
    assert!(
        Rules::new(Vec::new(), specs)
            .check(&args, &insp, input.db)
            .is_err()
    );
    // A role held to some keys runs a command only when every key is known and covered.
    if rules.check(&args, &insp, input.db).is_ok() {
        let keys = insp.keys.as_ref().expect("allowed with unknown keys");
        assert!(keys.iter().all(|k| k.starts_with(b"app:")), "{insp:?}");
    }
    if let Some(text) = args.get(1)
        && input.pattern.len() * text.len() < 1 << 16
    {
        assert_eq!(
            glob_match(&input.pattern, text),
            model(&input.pattern, text)
        );
    }
});
