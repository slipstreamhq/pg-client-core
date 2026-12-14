//! A scripted server and clock for testing the connection core without a socket.

use crate::keepalive::KeepaliveConfig;
use crate::runtime::{NoBufferedStream, PgRuntime, UnsupportedUnix};
use futures_lite::{AsyncRead, AsyncWrite};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

thread_local! {
    /// Work the connection handed to the executor, in the scripted world: closures the
    /// test runs by hand with `run_deferred`, as a tick of the executor would.
    static DEFERRED: RefCell<VecDeque<Box<dyn FnOnce()>>> = RefCell::new(VecDeque::new());
}

/// Queues work for the next `run_deferred`, as `glommio::spawn_local` would for the next
/// tick.
pub(crate) fn defer(work: Box<dyn FnOnce()>) {
    DEFERRED.with(|queue| queue.borrow_mut().push_back(work));
}

/// Runs everything deferred so far, in order, and reports how many closures ran. Work
/// deferred while running is run too, as a later tick would.
pub(crate) fn run_deferred() -> usize {
    let mut ran = 0;
    loop {
        let next = DEFERRED.with(|queue| queue.borrow_mut().pop_front());
        match next {
            Some(work) => {
                work();
                ran += 1;
            }
            None => return ran,
        }
    }
}

#[derive(Default)]
struct Script {
    incoming: VecDeque<u8>,
    written: Vec<u8>,
    /// Writes that took bytes.
    writes: usize,
    /// Reads allowed before the stream reports `Pending`. `None` means unlimited.
    read_credits: Option<usize>,
    /// Most bytes a single read returns.
    read_chunk: Option<usize>,
    /// Writes allowed before the stream reports `Pending`. `None` means unlimited.
    write_credits: Option<usize>,
    eof: bool,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
    /// Behave like a glommio socket: a read already armed stays pending until its event
    /// fires, a successful write drops any pending write readiness, and writes are partial.
    glommio: bool,
    /// Most bytes a single write takes, in glommio mode.
    write_chunk: usize,
    /// The scripted clock: time passes only when the test says so.
    now: Duration,
    timers: Vec<(Duration, u64, Waker)>,
    next_timer: u64,
}

/// The transport half, owned by the connection.
pub struct ScriptedStream(Rc<RefCell<Script>>);

/// The test's half, playing the server and the clock.
#[derive(Clone)]
pub(crate) struct ScriptHandle(Rc<RefCell<Script>>);

/// A [`PgRuntime`] backed by [`ScriptHandle`] and the thread-local deferred queue.
#[derive(Clone)]
pub(crate) struct ScriptedRuntime(pub(crate) ScriptHandle);

impl PgRuntime for ScriptedRuntime {
    type TcpStream = ScriptedStream;
    type UnixStream = UnsupportedUnix;
    type BufferedTcpStream = NoBufferedStream;
    type BufferedUnixStream = NoBufferedStream;
    type Sleep = ScriptedSleep;
    type TaskHandle = ();

    async fn connect_tcp(
        &self,
        _addr: SocketAddr,
        _tcp_user_timeout: Option<Duration>,
        _keepalive: Option<&KeepaliveConfig>,
    ) -> io::Result<Self::TcpStream> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "ScriptedRuntime does not dial sockets",
        ))
    }

    async fn connect_unix(&self, _path: &Path) -> io::Result<Self::UnixStream> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "ScriptedRuntime does not dial unix sockets",
        ))
    }

    async fn resolve(&self, _host: &str, _port: u16) -> io::Result<Vec<SocketAddr>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "ScriptedRuntime does not resolve hosts",
        ))
    }

    fn sleep(&self, duration: Duration) -> Self::Sleep {
        self.0.sleep(duration)
    }

    fn defer(&self, work: Box<dyn FnOnce()>) {
        defer(work);
    }

    fn spawn_local<F>(&self, _future: F) -> Self::TaskHandle
    where
        F: Future<Output = ()> + 'static,
    {
        unimplemented!("ScriptedRuntime does not spawn tasks")
    }

    fn spawn_local_detached<F>(&self, _future: F)
    where
        F: Future<Output = ()> + 'static,
    {
        unimplemented!("ScriptedRuntime does not spawn tasks")
    }
}

pub(crate) fn pair() -> (ScriptedStream, ScriptHandle) {
    let script = Rc::new(RefCell::new(Script::default()));
    (ScriptedStream(script.clone()), ScriptHandle(script))
}

impl ScriptHandle {
    /// Queues bytes from the server and fires the socket's waker, as a real socket
    /// becoming readable would.
    pub(crate) fn push(&self, bytes: &[u8]) {
        self.0.borrow_mut().incoming.extend(bytes);
        self.fire_read();
    }

    /// Queues bytes without firing the waker.
    pub(crate) fn push_silently(&self, bytes: &[u8]) {
        self.0.borrow_mut().incoming.extend(bytes);
    }

    /// Everything the client has written so far.
    pub(crate) fn written(&self) -> Vec<u8> {
        self.0.borrow().written.clone()
    }

    /// How many writes took bytes.
    pub(crate) fn write_count(&self) -> usize {
        self.0.borrow().writes
    }

    /// Bytes queued from the server and not yet read.
    pub(crate) fn incoming_len(&self) -> usize {
        self.0.borrow().incoming.len()
    }

    /// Closes the server's side.
    pub(crate) fn close(&self) {
        self.0.borrow_mut().eof = true;
        self.fire_read();
    }

    /// Limits how many reads may complete, from now on.
    pub(crate) fn limit_reads(&self, credits: usize, chunk: usize) {
        let mut script = self.0.borrow_mut();
        script.read_credits = Some(credits);
        script.read_chunk = Some(chunk);
    }

    /// Allows one more read, and fires the waker.
    pub(crate) fn grant_read(&self) {
        *self.0.borrow_mut().read_credits.get_or_insert(0) += 1;
        self.fire_read();
    }

    /// Blocks writes until `grant_writes`.
    pub(crate) fn block_writes(&self) {
        self.0.borrow_mut().write_credits = Some(0);
    }

    /// Allows `n` more writes, and fires the waker.
    pub(crate) fn grant_writes(&self, n: usize) {
        self.add_write_credits_silently(n);
        self.fire_write();
    }

    /// Allows `n` more writes, and nothing fires.
    pub(crate) fn add_write_credits_silently(&self, n: usize) {
        *self.0.borrow_mut().write_credits.get_or_insert(0) += n;
    }

    pub(crate) fn write_credits(&self) -> Option<usize> {
        self.0.borrow().write_credits
    }

    /// The socket has room again, and nothing fires. glommio behaves this way when a later
    /// send succeeds: it drops the pending write readiness, so that event never comes.
    pub(crate) fn allow_writes_silently(&self) {
        self.0.borrow_mut().write_credits = None;
    }

    /// Behaves like a glommio socket from now on. See `Script::glommio`.
    pub(crate) fn glommio_mode(&self, read_chunk: usize, write_chunk: usize) {
        let mut script = self.0.borrow_mut();
        script.glommio = true;
        script.read_chunk = Some(read_chunk);
        script.write_chunk = write_chunk;
    }

    /// The waker the connection left on the socket for reads.
    pub(crate) fn read_waker(&self) -> Option<Waker> {
        self.0.borrow().read_waker.clone()
    }

    /// Fires the read waker, as a real socket would on any readiness event. Reports
    /// whether there was one to fire.
    pub(crate) fn fire_read(&self) -> bool {
        let waker = self.0.borrow_mut().read_waker.take();
        waker.map(Waker::wake).is_some()
    }

    /// Fires the write waker, if a write is waiting for room.
    pub(crate) fn fire_write(&self) -> bool {
        let waker = self.0.borrow_mut().write_waker.take();
        waker.map(Waker::wake).is_some()
    }

    /// Moves the clock forward, firing every timer that comes due.
    pub(crate) fn advance(&self, by: Duration) {
        let due = {
            let mut script = self.0.borrow_mut();
            script.now += by;
            let now = script.now;
            let (due, later): (Vec<_>, Vec<_>) =
                script.timers.drain(..).partition(|(at, _, _)| *at <= now);
            script.timers = later;
            due
        };
        due.into_iter().for_each(|(_, _, waker)| waker.wake());
    }

    /// A timer on the scripted clock.
    pub(crate) fn sleep(&self, duration: Duration) -> ScriptedSleep {
        let mut script = self.0.borrow_mut();
        script.next_timer += 1;
        ScriptedSleep {
            script: self.0.clone(),
            due: script.now + duration,
            id: script.next_timer,
        }
    }
}

/// Ready once the scripted clock reaches `due`. Like glommio's `Timer`, it keeps one
/// registration, and dropping it removes that.
pub struct ScriptedSleep {
    script: Rc<RefCell<Script>>,
    due: Duration,
    id: u64,
}

impl Drop for ScriptedSleep {
    fn drop(&mut self) {
        let id = self.id;
        self.script
            .borrow_mut()
            .timers
            .retain(|(_, timer, _)| *timer != id);
    }
}

impl Future for ScriptedSleep {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut script = self.script.borrow_mut();
        if script.now >= self.due {
            return Poll::Ready(());
        }
        let (due, id) = (self.due, self.id);
        script.timers.retain(|(_, timer, _)| *timer != id);
        script.timers.push((due, id, cx.waker().clone()));
        Poll::Pending
    }
}

impl AsyncRead for ScriptedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let mut script = self.0.borrow_mut();
        // glommio: a receive already in flight completes through its event, never by
        // polling again.
        if script.glommio && script.read_waker.is_some() {
            script.read_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let allowed = script.read_credits != Some(0);
        if allowed && !script.incoming.is_empty() {
            let limit = script.read_chunk.unwrap_or(usize::MAX).min(buf.len());
            let n = limit.min(script.incoming.len());
            for slot in &mut buf[..n] {
                *slot = script.incoming.pop_front().expect("length checked");
            }
            if let Some(credits) = &mut script.read_credits {
                *credits -= 1;
            }
            // Like glommio: nothing stays registered after a read that succeeded, so
            // bytes arriving later wake nobody until someone polls again.
            script.read_waker = None;
            return Poll::Ready(Ok(n));
        }
        if script.incoming.is_empty() && script.eof {
            return Poll::Ready(Ok(0));
        }
        // Like glommio's `add_waiter_single`: only the latest poller's waker is kept.
        script.read_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for ScriptedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut script = self.0.borrow_mut();
        if script.write_credits == Some(0) {
            script.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        if let Some(credits) = &mut script.write_credits {
            *credits -= 1;
        }
        let n = if script.glommio {
            script.write_waker = None;
            buf.len().min(script.write_chunk)
        } else {
            buf.len()
        };
        script.written.extend_from_slice(&buf[..n]);
        if n > 0 {
            script.writes += 1;
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
