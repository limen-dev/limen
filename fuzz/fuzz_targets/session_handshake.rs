#![no_main]
//! The session handshake: a length-prefixed `SessionRequest`, the first bytes a client's stream
//! carries (docs/threat-model.md, "malformed SessionRequest").
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;

use limen_proto::v1::{SessionRequest, SessionResponse};
use limen_tunnel::framing::{read_message, write_message};

fn rt() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime")
    })
}

fuzz_target!(|data: &[u8]| {
    rt().block_on(async {
        let mut rest = data;
        while let Ok(request) = read_message::<_, SessionRequest>(&mut rest).await {
            // What was understood survives being sent on. (Re-encoding drops unknown fields, so
            // it is never larger than what came in.)
            let mut wire = Vec::new();
            write_message(&mut wire, &request).await.expect("encodes");
            let again: SessionRequest = read_message(&mut wire.as_slice()).await.expect("decodes");
            assert_eq!(request, again);
        }
        let mut rest = data;
        while read_message::<_, SessionResponse>(&mut rest).await.is_ok() {}
    });
});
