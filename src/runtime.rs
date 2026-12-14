//! Runtime abstraction for [`pg-client-core`](crate).
//!
//! Implement [`PgRuntime`] on a small (typically zero-sized) marker type to plug
//! any single-threaded / thread-per-core async executor (Glommio `io_uring`,
//! Tokio `LocalSet`, Monoio, Compio, `smol::LocalExecutor`, or a deterministic
//! simulator) underneath [`Client`](crate::Client) and [`Pool`](crate::Pool).

use crate::keepalive::KeepaliveConfig;
use futures_lite::{AsyncBufRead, AsyncRead, AsyncWrite};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

/// Recommended receive buffer size (64 KiB) for completion-buffered sockets.
pub const RECEIVE_BUFFER: usize = 64 * 1024;

/// Uninhabited stream placeholder for runtimes that do not use completion-buffered
/// read streams (e.g. readiness-based runtimes).
///
/// Because this type is uninhabited, the compiler eliminates the buffered variants
/// from [`Transport`](crate::__private::Transport) at monomorphization time.
#[derive(Debug)]
pub enum NoBufferedStream {}

impl AsyncRead for NoBufferedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        match *self.get_mut() {}
    }
}

impl AsyncBufRead for NoBufferedStream {
    fn poll_fill_buf(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        match *self.get_mut() {}
    }

    fn consume(self: Pin<&mut Self>, _amt: usize) {
        match *self.get_mut() {}
    }
}

impl AsyncWrite for NoBufferedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match *self.get_mut() {}
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match *self.get_mut() {}
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match *self.get_mut() {}
    }
}

/// Uninhabited Unix-socket placeholder for platforms or runtimes without Unix
/// domain socket support.
#[derive(Debug)]
pub enum UnsupportedUnix {}

impl AsyncRead for UnsupportedUnix {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        match *self.get_mut() {}
    }
}

impl AsyncWrite for UnsupportedUnix {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match *self.get_mut() {}
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match *self.get_mut() {}
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match *self.get_mut() {}
    }
}

/// Runtime hooks required by [`Client`](crate::Client) and [`Pool`](crate::Pool).
///
/// Implementations are typically zero-sized `Copy + Default + Send + Sync` types
/// (making [`CancelToken`](crate::CancelToken) `Send + Sync` automatically and
/// enabling zero-argument `Config::connect` / `Pool::new`).
pub trait PgRuntime: Clone + 'static {
    /// Plain TCP stream used during startup and (if unbuffered) query I/O.
    type TcpStream: AsyncRead + AsyncWrite + Unpin + 'static;

    /// Plain Unix domain socket stream (use [`UnsupportedUnix`] if unsupported).
    type UnixStream: AsyncRead + AsyncWrite + Unpin + 'static;

    /// Optional completion-buffered TCP stream used after startup
    /// (use [`NoBufferedStream`] if unused).
    type BufferedTcpStream: AsyncBufRead + AsyncWrite + Unpin + 'static;

    /// Optional completion-buffered Unix stream used after startup
    /// (use [`NoBufferedStream`] if unused).
    type BufferedUnixStream: AsyncBufRead + AsyncWrite + Unpin + 'static;

    /// Timer future returned by [`sleep`](Self::sleep).
    type Sleep: Future<Output = ()> + Unpin + 'static;

    /// Handle for a local background task spawned by [`spawn_local`](Self::spawn_local).
    ///
    /// Dropping this handle **must** cancel the associated task so dropping a
    /// [`Pool`](crate::Pool) does not leak its background cleaner task.
    type TaskHandle: 'static;

    /// Connects a TCP socket to `addr`, applying `TCP_NODELAY`, `tcp_user_timeout`,
    /// and `keepalive` when supported by the OS and requested.
    fn connect_tcp(
        &self,
        addr: SocketAddr,
        tcp_user_timeout: Option<Duration>,
        keepalive: Option<&KeepaliveConfig>,
    ) -> impl Future<Output = io::Result<Self::TcpStream>>;

    /// Connects a Unix domain socket at `path`.
    fn connect_unix(&self, path: &Path) -> impl Future<Output = io::Result<Self::UnixStream>>;

    /// Resolves `host:port` to one or more socket addresses without blocking the reactor.
    ///
    /// Implementations must never return `Ok(vec![])`; return an `io::Error` if
    /// resolution yields no addresses.
    fn resolve(&self, host: &str, port: u16) -> impl Future<Output = io::Result<Vec<SocketAddr>>>;

    /// Returns a future that completes after `duration`.
    fn sleep(&self, duration: Duration) -> Self::Sleep;

    /// Schedules `work` to run on the current shard **after** the current task
    /// yields (not inline), enabling same-tick pipelined write coalescing.
    fn defer(&self, work: Box<dyn FnOnce()>);

    /// Spawns a local background task whose returned handle cancels the task on drop.
    fn spawn_local<F>(&self, future: F) -> Self::TaskHandle
    where
        F: Future<Output = ()> + 'static;

    /// Spawns a detached local task (used for best-effort `Terminate` and query cancel).
    fn spawn_local_detached<F>(&self, future: F)
    where
        F: Future<Output = ()> + 'static;

    /// Optionally wraps a plain TCP stream in a completion-buffered receive stream
    /// once startup finishes.
    fn buffer_tcp(
        &self,
        stream: Self::TcpStream,
    ) -> Result<Self::BufferedTcpStream, Self::TcpStream> {
        Err(stream)
    }

    /// Optionally wraps a plain Unix stream in a completion-buffered receive stream
    /// once startup finishes.
    fn buffer_unix(
        &self,
        stream: Self::UnixStream,
    ) -> Result<Self::BufferedUnixStream, Self::UnixStream> {
        Err(stream)
    }
}
