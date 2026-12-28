#![no_main]
//! Kubernetes exec and port-forward streams: the WebSocket and SPDY decoders, on any bytes and on
//! well-formed SPDY sessions a hostile client could open. What they decode is the recording, so
//! output the cluster sent must never go missing without an error (which ends the session).
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

use limen_kube::spdy::build::{Compressor, data};
use limen_kube::{Event, StreamDecoder, StreamKind};

const KINDS: [StreamKind; 5] = [
    StreamKind::ExecWebSocket,
    StreamKind::ExecSpdy,
    StreamKind::PortForwardWebSocket,
    StreamKind::PortForwardSpdy,
    StreamKind::PortForwardSpdyOverWebSocket,
];

#[derive(Arbitrary, Debug)]
enum ClientFrame {
    Open {
        id: u8,
        headers: Vec<(String, String)>,
    },
    Data {
        id: u8,
        fin: bool,
        body: Vec<u8>,
    },
    Raw(Vec<u8>),
}

#[derive(Arbitrary, Debug)]
struct Input {
    client: Vec<u8>,
    server: Vec<u8>,
    cut: u16,
    frames: Vec<ClientFrame>,
    stdout_id: u8,
    output: Vec<u8>,
}

/// Everything decoded from both directions, or `None` if either was refused.
fn decode(kind: StreamKind, client: &[&[u8]], server: &[&[u8]]) -> Option<Vec<Event>> {
    let mut d = StreamDecoder::new(kind);
    let mut events = Vec::new();
    for part in client {
        events.extend(d.client(part).ok()?);
    }
    for part in server {
        events.extend(d.server(part).ok()?);
    }
    Some(events)
}

fuzz_target!(|input: Input| {
    // How the network splits the bytes must not change what is recorded.
    for kind in KINDS {
        let whole = decode(kind, &[&input.client], &[&input.server]);
        let (c1, c2) = input
            .client
            .split_at(usize::from(input.cut) % (input.client.len() + 1));
        let (s1, s2) = input
            .server
            .split_at(usize::from(input.cut) % (input.server.len() + 1));
        assert_eq!(whole, decode(kind, &[c1, c2], &[s1, s2]), "{kind:?}");
    }

    // Whatever the client did before, if a new stdout stream is accepted its output is recorded.
    let mut d = StreamDecoder::new(StreamKind::ExecSpdy);
    let mut z = Compressor::default();
    for frame in &input.frames {
        let bytes = match frame {
            ClientFrame::Open { id, headers } => {
                let headers: Vec<(&str, &str)> = headers
                    .iter()
                    .map(|(n, v)| (n.as_str(), v.as_str()))
                    .collect();
                z.syn_stream(u32::from(*id), &headers)
            }
            ClientFrame::Data { id, fin, body } => data(u32::from(*id), *fin, body),
            ClientFrame::Raw(bytes) => bytes.clone(),
        };
        if d.client(&bytes).is_err() {
            return;
        }
    }
    // A raw frame may have left half a frame behind, which would swallow the next one.
    if input
        .frames
        .iter()
        .any(|f| matches!(f, ClientFrame::Raw(_)))
    {
        return;
    }
    let id = u32::from(input.stdout_id);
    if d.client(&z.syn_stream(id, &[("streamtype", "stdout")]))
        .is_ok()
        && !input.output.is_empty()
    {
        assert_eq!(
            d.server(&data(id, false, &input.output))
                .expect("a data frame"),
            [Event::Output(input.output.clone())],
            "container output is missing from the recording"
        );
    }
});
