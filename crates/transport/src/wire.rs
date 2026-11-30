//! Bounded SMTP line reads shared by the two sides of the protocol.
use std::{io, time::Duration};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::time::timeout;

pub(crate) trait Socket: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Socket for T {}
pub(crate) type Stream = Box<dyn Socket>;

pub(crate) struct Wire {
    socket: BufReader<Stream>,
    idle: Duration,
}

pub(crate) struct Line {
    pub bytes: Vec<u8>,
    pub overflow: bool,
    pub crlf: bool,
}

impl Wire {
    pub fn new(socket: impl Socket + 'static, idle: Duration) -> Self {
        Self {
            socket: BufReader::new(Box::new(socket)),
            idle,
        }
    }

    /// Any bytes prefetched before a STARTTLS boundary are discarded.
    pub fn into_stream(self) -> Stream {
        self.socket.into_inner()
    }

    pub async fn write(&mut self, data: &[u8]) -> io::Result<()> {
        timeout(self.idle, self.socket.get_mut().write_all(data)).await??;
        Ok(())
    }

    /// Consume a whole line, retaining at most `limit` bytes even after a size rejection.
    pub async fn line(&mut self, limit: usize) -> io::Result<Line> {
        let mut bytes = Vec::new();
        let mut overflow = false;
        let mut last = None;
        loop {
            let buf = timeout(self.idle, self.socket.fill_buf()).await??;
            if buf.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "SMTP peer disconnected",
                ));
            }
            let newline = buf.iter().position(|b| *b == b'\n');
            let used = newline.map_or(buf.len(), |idx| idx + 1);
            let keep = limit.saturating_sub(bytes.len()).min(used);
            bytes.extend_from_slice(&buf[..keep]);
            overflow |= used > keep;
            let crlf = newline.is_some_and(|idx| {
                if idx == 0 {
                    last == Some(b'\r')
                } else {
                    buf[idx - 1] == b'\r'
                }
            });
            last = Some(buf[used - 1]);
            self.socket.consume(used);
            if newline.is_some() {
                return Ok(Line {
                    bytes,
                    overflow,
                    crlf,
                });
            }
        }
    }
}
