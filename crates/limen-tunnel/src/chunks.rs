//! Reading a byte stream as the chunks tunnel frames carry.

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt as _};

/// The most one frame carries.
pub const CHUNK: usize = 32 * 1024;
/// Chunks up to this size are copied out. A frame holding a keystroke would
/// otherwise keep a whole buffer alive while it waits in a queue.
const SMALL: usize = 2 * 1024;

/// Reads chunks into one buffer after another. A large chunk is handed on as
/// it was read, not copied.
#[derive(Debug, Default)]
pub struct Chunks {
    buf: BytesMut,
}

impl Chunks {
    /// What the next read returns, at most [`CHUNK`] bytes; `None` at the end.
    /// Cancel safe, as [`tokio::io::AsyncReadExt::read_buf`] is.
    pub async fn next<R>(&mut self, reader: &mut R) -> std::io::Result<Option<Bytes>>
    where
        R: AsyncRead + Unpin + ?Sized,
    {
        if self.buf.capacity() < CHUNK / 2 {
            // Takes the buffer back if every chunk of it was let go of.
            self.buf.reserve(2 * CHUNK);
        }
        let mut limited = bytes::BufMut::limit(&mut self.buf, CHUNK);
        let n = reader.read_buf(&mut limited).await?;
        if n == 0 {
            return Ok(None);
        }
        Ok(Some(if n <= SMALL {
            let chunk = Bytes::copy_from_slice(&self.buf);
            self.buf.clear();
            chunk
        } else {
            self.buf.split().freeze()
        }))
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt as _;

    use super::*;

    #[tokio::test]
    async fn chunks_carry_every_byte_in_order_and_stay_within_the_limit() {
        let sent: Vec<u8> = (0..1_000_000u32).map(|i| (i % 251) as u8).collect();
        let (mut tx, mut rx) = tokio::io::duplex(100_000);
        let source = sent.clone();
        tokio::spawn(async move {
            let mut rest = source.as_slice();
            // Writes of many sizes, around both limits.
            for n in [1, 7, SMALL, SMALL + 1, CHUNK - 1, CHUNK, CHUNK + 1]
                .iter()
                .cycle()
            {
                let (now, later) = rest.split_at((*n).min(rest.len()));
                tx.write_all(now).await.expect("write");
                rest = later;
                if rest.is_empty() {
                    return;
                }
            }
        });
        let (mut chunks, mut held) = (Chunks::default(), Vec::new());
        while let Some(chunk) = chunks.next(&mut rx).await.expect("read") {
            assert!((1..=CHUNK).contains(&chunk.len()));
            // Held, as frames in a queue are: later reads must not touch them.
            held.push(chunk);
        }
        assert_eq!(held.concat(), sent);
    }
}
