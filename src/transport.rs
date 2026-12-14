//! The byte stream beneath a connection.

use crate::runtime::PgRuntime;
use futures_lite::{AsyncBufRead, AsyncRead, AsyncWrite};
use postgres_protocol::authentication::sasl;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

/// A connected socket, with or without TLS.
///
/// Postgres never offers TLS over Unix sockets, so there is no TLS Unix variant.
///
/// `Tcp` and `Unix` are what startup runs on. Once a connection is known to stay plain,
/// `buffer_reads` asks the runtime whether it wants to wrap them into the buffered
/// variants (e.g. completion-based kernel-lent receive buffers read through
/// `poll_fill_buf` / `consume`).
pub enum Transport<R: PgRuntime> {
    /// Plain TCP, during startup or on readiness-based runtimes.
    Tcp(R::TcpStream),
    /// A Unix domain socket, during startup or on readiness-based runtimes.
    Unix(R::UnixStream),
    /// Plain TCP reading through a runtime-supplied buffered stream.
    TcpBuffered(R::BufferedTcpStream),
    /// A Unix domain socket reading through a runtime-supplied buffered stream.
    UnixBuffered(R::BufferedUnixStream),
    /// TLS over TCP.
    #[cfg(feature = "rustls")]
    TlsTcp(Box<futures_rustls::client::TlsStream<R::TcpStream>>),
}

impl<R: PgRuntime> Transport<R> {
    /// Gives a plain socket its completion receive buffer when the runtime supports one.
    pub fn buffer_reads(self, runtime: &R) -> Transport<R> {
        match self {
            Transport::Tcp(s) => match runtime.buffer_tcp(s) {
                Ok(buffered) => Transport::TcpBuffered(buffered),
                Err(s) => Transport::Tcp(s),
            },
            Transport::Unix(s) => match runtime.buffer_unix(s) {
                Ok(buffered) => Transport::UnixBuffered(buffered),
                Err(s) => Transport::Unix(s),
            },
            other => other,
        }
    }

    /// Reads go through `poll_fill_buf` and `consume`, not `poll_read`.
    pub fn is_buffered(&self) -> bool {
        matches!(self, Transport::TcpBuffered(_) | Transport::UnixBuffered(_))
    }

    /// The buffered variants' read: bytes delivered, or `Pending` with a read in flight.
    /// Only for a transport that `is_buffered`.
    pub fn poll_fill_buf<'a>(
        self: Pin<&'a mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<&'a [u8]>> {
        match self.get_mut() {
            Transport::TcpBuffered(s) => Pin::new(s).poll_fill_buf(cx),
            Transport::UnixBuffered(s) => Pin::new(s).poll_fill_buf(cx),
            _ => unreachable!("poll_fill_buf on a transport without a receive buffer"),
        }
    }

    /// Marks `amt` bytes of the last `poll_fill_buf` as taken.
    pub fn consume(&mut self, amt: usize) {
        match self {
            Transport::TcpBuffered(s) => Pin::new(s).consume(amt),
            Transport::UnixBuffered(s) => Pin::new(s).consume(amt),
            _ => unreachable!("consume on a transport without a receive buffer"),
        }
    }

    /// The `tls-server-end-point` binding for SCRAM, when TLS provides one.
    pub fn channel_binding(&self) -> Option<sasl::ChannelBinding> {
        match self {
            #[cfg(feature = "rustls")]
            Transport::TlsTcp(stream) => {
                let cert = stream.get_ref().1.peer_certificates()?.first()?;
                crate::tls::cert_hash(cert).map(sasl::ChannelBinding::tls_server_end_point)
            }
            _ => None,
        }
    }
}

macro_rules! dispatch {
    ($self:ident, $stream:ident => $call:expr) => {
        match $self.get_mut() {
            Transport::Tcp($stream) => $call,
            Transport::Unix($stream) => $call,
            Transport::TcpBuffered($stream) => $call,
            Transport::UnixBuffered($stream) => $call,
            #[cfg(feature = "rustls")]
            Transport::TlsTcp($stream) => $call,
        }
    };
}

impl<R: PgRuntime> AsyncRead for Transport<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        dispatch!(self, s => Pin::new(s).poll_read(cx, buf))
    }
}

impl<R: PgRuntime> AsyncWrite for Transport<R> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        dispatch!(self, s => Pin::new(s).poll_write(cx, buf))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        dispatch!(self, s => Pin::new(s).poll_flush(cx))
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        dispatch!(self, s => Pin::new(s).poll_close(cx))
    }
}
