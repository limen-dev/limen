#![no_main]
//! MongoDB: judging a command, summarizing it for the audit trail and reading the reply, on any
//! bytes and on a well-formed command around them.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    limen_worker::mongo::fuzz::message(data);
    limen_worker::mongo::fuzz::filter_values_stay_out_of_the_trail(data);
});
