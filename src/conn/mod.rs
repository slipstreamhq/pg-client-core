//! The connection core.
//!
//! A connection is a socket, a write buffer, a read buffer, and a FIFO of tickets,
//! one per query. Postgres answers strictly in order, so routing a response is a
//! matter of handing it to the oldest unfinished ticket.
//!
//! There is no driver task. Whichever future is polled flushes what it can, reads what
//! it can, and routes what arrives, so a client needs nothing spawned and a task that
//! owns one takes it along when it is dropped. See `wake` for how that avoids one idle
//! future stranding the rest.

#[cfg(test)]
pub mod scripted;
#[cfg(test)]
mod tests;
mod ticket;
mod wake;

pub(crate) use self::ticket::{TicketRef, UnreadWait};

use self::ticket::{Admit, CopyState, Ticket};
use self::wake::WakeTarget;
use crate::Error;
use crate::config::NoticeHandler;
use crate::error::DbError;
use crate::notifications::{Notification, NotificationEvent};
use crate::prepare::TypeCache;
use crate::runtime::PgRuntime;
use crate::startup::Startup;
use crate::transport::Transport;
use bytes::{Buf, BytesMut};
use futures_lite::{AsyncRead, AsyncWrite};
use postgres_protocol::message::backend::{self, Message};
use postgres_protocol::message::frontend::{self, CopyData};
use std::cell::{Cell, RefCell, RefMut};
use std::collections::{HashMap, VecDeque};
use std::future::poll_fn;
use std::io;
use std::mem;
use std::pin::Pin;
use std::rc::{Rc, Weak};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

/// Most messages routed in one poll, so one big result cannot stall the shard.
const MESSAGE_BUDGET: usize = 128;

/// How much one read asks the socket for.
const READ_CHUNK: usize = 16 * 1024;

/// Most bytes read in one poll. The message budget alone would not stop a loop assembling
/// one huge message, which never completes a message to count.
const READ_BYTE_BUDGET: usize = 1024 * 1024;

/// Whether a query sent on an idle connection also waits for the deferred flusher, so a
/// batch of queries is always one write. When false, the first query of a batch goes out
/// on its first poll and the rest in one write behind it. Measured in the bench.
const DEFER_FIRST: bool = false;

/// Bounds on one connection's memory and pipeline.
pub(crate) struct Limits {
    pub max_pipeline_depth: usize,
    pub max_write_buffer_bytes: usize,
    pub max_buffered_response_bytes: usize,
    /// How long a query waits behind a full response buffer whose owner reads nothing.
    pub unread_stream_timeout: Duration,
    /// Most notifications held for the stream before the oldest are dropped.
    pub max_queued_notifications: usize,
    /// Prefer unnamed single-round-trip statements (PgBouncer transaction pooling mode).
    pub unnamed_statements: bool,
}

/// The transaction state the server last reported.
#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum TxStatus {
    Idle,
    InTransaction,
    Failed,
}

/// How a query's messages are framed.
#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum TicketKind {
    Extended,
    Simple,
    CopyIn,
}

/// Why the connection stopped working. Kept so every waiter gets its own error.
enum Failure {
    Closed,
    Io(io::ErrorKind, String),
    Parse(String),
    Unexpected,
}

impl Failure {
    fn to_error(&self) -> Error {
        match self {
            Failure::Closed => Error::closed(),
            Failure::Io(kind, message) => Error::io(io::Error::new(*kind, message.clone())),
            Failure::Parse(message) => {
                Error::parse(io::Error::new(io::ErrorKind::InvalidData, message.clone()))
            }
            Failure::Unexpected => Error::unexpected_message(),
        }
    }
}

/// Internal erased close-message sender held by [`Statement`](crate::Statement)
/// and [`Portal`](crate::Portal) so they stay non-generic over `PgRuntime`.
pub(crate) trait CloseSender {
    fn send_close_target(&self, kind: u8, name: &str);
}

/// Zero-sized inert [`CloseSender`] for unnamed statements that never send `Close`.
pub(crate) struct NoopCloseSender;

impl CloseSender for NoopCloseSender {
    fn send_close_target(&self, _kind: u8, _name: &str) {}
}

struct State<R: PgRuntime> {
    transport: Transport<R>,
    write: BytesMut,
    /// The transport may hold bytes until flushed, as TLS does.
    needs_flush: bool,
    /// A flusher task will send what is queued once the current task yields; until it
    /// runs, polls read but do not write, so queries queued in one tick go out together.
    flush_deferred: bool,
    read: BytesMut,
    read_chunk: Box<[u8]>,
    /// Stable slots, so that owners can outlive their turn in line.
    tickets: Vec<Option<Ticket>>,
    free: Vec<usize>,
    /// Slots of unfinished tickets, oldest first.
    in_flight: VecDeque<usize>,
    /// A waker for whoever calls `poll_drive`.
    drive_waker: Option<Waker>,
    /// Queries waiting for a turn to send, first in line first.
    line: VecDeque<InLine>,
    next_place: u64,
    /// The copy whose data must reach the server before anything else may be sent.
    gate: Option<usize>,
    /// Control messages from `Drop` held back by the gate, and the tickets they need:
    /// whether each only closes something.
    deferred: BytesMut,
    deferred_tickets: Vec<bool>,
    parameters: HashMap<String, String>,
    status: TxStatus,
    failure: Option<Failure>,
    discarded_bytes: usize,
    discarded_errors: u64,
    /// Someone stopped reading because the oldest ticket holds its cap's worth, and waits
    /// for its owner to take some. Everyone waiting is woken when the oldest ticket
    /// changes, or stops being limited; its owner taking rows wakes nobody.
    blocked_on_cap: bool,
    /// Counts each time the oldest ticket's owner looks, or a new ticket becomes oldest. A
    /// query waiting behind that ticket starts its wait again whenever this changes.
    owner_looks: u64,
    /// Work for after the borrow of this state ends.
    to_wake: Vec<Waker>,
    notices: Vec<DbError>,
    /// Notifications waiting for the stream, oldest first, at most `max_queued_notifications`.
    notifications: VecDeque<Notification>,
    max_queued_notifications: usize,
    /// Dropped from the front of `notifications` since the stream last asked.
    lost_notifications: usize,
    /// The notifications stream, if one is parked.
    notifications_waker: Option<Waker>,
    /// A notifications stream exists right now.
    stream_open: bool,
}

struct InLine {
    place: u64,
    waker: Option<Waker>,
}

/// What a pass over the connection means for the future that ran it.
pub(super) struct Drive {
    /// Poll again: the budget ran out, or a wake arrived while reading.
    pub(super) repoll: bool,
}

/// One connection to the server. Single-threaded: all access is through one `RefCell`,
/// which is never held across a return from a poll.
pub(crate) struct Inner<R: PgRuntime> {
    id: u64,
    /// For the deferred flusher, which must not keep the connection alive.
    self_weak: Weak<Inner<R>>,
    conn_waker: Waker,
    limits: Limits,
    runtime: R,
    notice_handler: NoticeHandler,
    /// A wake arrived while `state` was borrowed.
    woken: Cell<bool>,
    /// A notifications stream was created at some point, so `LISTEN` may have been run.
    listened: Cell<bool>,
    type_cache: TypeCache,
    /// Where a query is encoded, with `state` free: the caller's `ToSql` may look at this
    /// connection.
    scratch: RefCell<BytesMut>,
    /// Where the wakers of a socket event are gathered, kept so no event allocates.
    wake_scratch: RefCell<Vec<Waker>>,
    state: RefCell<State<R>>,
}

impl<R: PgRuntime> WakeTarget for Inner<R> {
    fn on_socket_event(&self) {
        Inner::on_socket_event(self);
    }
}

impl<R: PgRuntime> CloseSender for Inner<R> {
    fn send_close_target(&self, kind: u8, name: &str) {
        self.send_close(|buf| {
            // Our own statement and portal names contain no NUL, so this cannot fail.
            let _ = frontend::close(kind, name, buf);
            frontend::sync(buf);
        });
    }
}

impl<R: PgRuntime> Inner<R> {
    pub(crate) fn new(
        transport: Transport<R>,
        read_leftover: BytesMut,
        startup: Startup,
        limits: Limits,
        runtime: R,
        notice_handler: NoticeHandler,
    ) -> Rc<Inner<R>> {
        let (id, conn_waker) = wake::new_conn_waker();
        let max_queued_notifications = limits.max_queued_notifications;
        let inner = Rc::new_cyclic(|self_weak| Inner {
            id,
            self_weak: self_weak.clone(),
            conn_waker,
            limits,
            runtime,
            notice_handler,
            woken: Cell::new(false),
            listened: Cell::new(false),
            type_cache: TypeCache::default(),
            scratch: RefCell::new(BytesMut::new()),
            wake_scratch: RefCell::new(Vec::new()),
            state: RefCell::new(State {
                transport,
                write: BytesMut::new(),
                needs_flush: false,
                flush_deferred: false,
                read: read_leftover,
                read_chunk: vec![0; READ_CHUNK].into_boxed_slice(),
                tickets: Vec::new(),
                free: Vec::new(),
                in_flight: VecDeque::new(),
                drive_waker: None,
                line: VecDeque::new(),
                next_place: 0,
                gate: None,
                deferred: BytesMut::new(),
                deferred_tickets: Vec::new(),
                parameters: startup.parameters,
                status: TxStatus::Idle,
                failure: None,
                discarded_bytes: 0,
                discarded_errors: 0,
                blocked_on_cap: false,
                owner_looks: 0,
                to_wake: Vec::new(),
                notices: Vec::new(),
                notifications: VecDeque::new(),
                max_queued_notifications,
                lost_notifications: 0,
                notifications_waker: None,
                stream_open: false,
            }),
        });
        wake::register(id, &inner);
        inner
    }

    /// Type definitions this connection has already loaded.
    pub(crate) fn type_cache(&self) -> &TypeCache {
        &self.type_cache
    }

    pub(crate) fn unnamed_statements(&self) -> bool {
        self.limits.unnamed_statements
    }

    /// Identifies this connection among those on this thread.
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    /// Queues a query, waiting first if the connection is over a limit. `encode` appends
    /// its messages, which must lead to exactly one `ReadyForQuery`. If it fails or
    /// panics, none of its bytes stay in the stream and no ticket is created.
    pub(crate) async fn send<F>(
        &self,
        kind: TicketKind,
        encode: F,
    ) -> Result<TicketRef<'_, R>, Error>
    where
        F: FnOnce(&mut BytesMut) -> Result<(), Error>,
    {
        Admit {
            conn: self,
            place: None,
            unread_wait: None,
        }
        .await?;

        // Whatever happens next, including a panic, the next in line must get a look.
        let _next = WakeNextInLine(self);

        // Encoded on the side, so that nothing is borrowed while the caller's code runs.
        // If it panics, the scratch buffer goes with it and the stream is untouched.
        let mut scratch = self.scratch.take();
        scratch.clear();
        let encoded = encode(&mut scratch);
        let mut schedule_flusher = false;
        let result = encoded.and_then(|()| {
            let mut state = self.state.borrow_mut();
            if let Some(failure) = &state.failure {
                return Err(failure.to_error());
            }
            state.write.extend_from_slice(&scratch);
            state.needs_flush = true;
            // Behind something in flight, this query waits for the flusher, so whatever
            // else this tick queues goes out in the same write. On an idle connection it
            // goes out on its first poll; a connection with only statement closes in
            // flight is idle, as `is_reusable` says, since they go out with the query.
            let busy = state.in_flight.iter().any(|&index| {
                !state.tickets[index]
                    .as_ref()
                    .expect("ticket slot in use")
                    .only_closes
            });
            if (busy || DEFER_FIRST) && !state.flush_deferred {
                state.flush_deferred = true;
                schedule_flusher = true;
            }
            let index = state.push_ticket(kind, true);
            if kind == TicketKind::CopyIn {
                state.gate = Some(index);
            }
            Ok(index)
        });
        scratch.clear();
        self.scratch.replace(scratch);
        if schedule_flusher {
            let weak = self.self_weak.clone();
            self.runtime.defer(Box::new(move || {
                if let Some(inner) = weak.upgrade() {
                    inner.run_deferred_flush();
                }
            }));
        }
        Ok(TicketRef {
            conn: self,
            index: result?,
            ready_in_a_row: 0,
            unread_wait: None,
        })
    }

    /// The flusher: sends what the tick queued, and lets everyone waiting know.
    fn run_deferred_flush(&self) {
        self.state.borrow_mut().flush_deferred = false;
        let _ = self.drive(None);
        self.on_socket_event();
    }

    /// Queues messages nobody will read the answer to, from a `Drop`. Never awaits, and
    /// ignores the limits, but stays behind a copy in progress. `encode` must lead to
    /// exactly one `ReadyForQuery`.
    pub(crate) fn send_control<F>(&self, encode: F)
    where
        F: FnOnce(&mut BytesMut),
    {
        let wakers = {
            let mut state = self.state.borrow_mut();
            if state.failure.is_some() {
                return;
            }
            state.append_control(encode, false);
            // Something must send these bytes. Anyone waiting can.
            state
        };
        self.wake_everyone(wakers);
    }

    /// Queues a `Close`, which cannot take long or change the transaction state, so that it
    /// does not stop this connection being handed to someone else. See `is_reusable`.
    pub(crate) fn send_close<F>(&self, encode: F)
    where
        F: FnOnce(&mut BytesMut),
    {
        let wakers = {
            let mut state = self.state.borrow_mut();
            if state.failure.is_some() {
                return;
            }
            state.append_control(encode, true);
            state
        };
        self.wake_everyone(wakers);
    }

    pub(crate) fn status(&self) -> TxStatus {
        self.state.borrow().status
    }

    pub(crate) fn parameter(&self, name: &str) -> Option<String> {
        self.state.borrow().parameters.get(name).cloned()
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.state.borrow().failure.is_some()
    }

    /// Nothing in flight, nothing unsent, and no transaction open.
    #[cfg(test)]
    pub(crate) fn is_quiescent(&self) -> bool {
        let state = self.state.borrow();
        state.failure.is_none()
            && state.in_flight.is_empty()
            && state.write.is_empty()
            && !state.needs_flush
            && !state.flush_deferred
            && state.status == TxStatus::Idle
            && state.gate.is_none()
            && !state.has_held_tickets()
    }

    /// May someone else use this connection right now? Only statements being closed may
    /// remain on it, because a new query simply queues behind those. Anything else could
    /// take a long time, or leave a transaction open.
    pub(crate) fn is_reusable(&self) -> bool {
        let state = self.state.borrow();
        state.failure.is_none()
            && state.status == TxStatus::Idle
            && state.gate.is_none()
            && !state.flush_deferred
            && !state.has_held_tickets()
            && state.in_flight.iter().all(|&index| {
                state.tickets[index]
                    .as_ref()
                    .expect("ticket slot in use")
                    .only_closes
            })
    }

    /// Does an owner still hold a ticket?
    pub(crate) fn has_live_tickets(&self) -> bool {
        self.state.borrow().has_held_tickets()
    }

    /// Bytes thrown away because their owner left.
    pub(crate) fn discarded_bytes(&self) -> usize {
        self.state.borrow().discarded_bytes
    }

    /// Count of backend `ErrorResponse` frames observed on abandoned or control tickets.
    pub(crate) fn discarded_errors(&self) -> u64 {
        self.state.borrow().discarded_errors
    }

    /// The next thing for the notifications stream: how many were lost, if any, else the
    /// oldest notification. Does not read the socket.
    pub(crate) fn take_notification(&self) -> Option<NotificationEvent> {
        let mut state = self.state.borrow_mut();
        if state.lost_notifications > 0 {
            let lost = mem::take(&mut state.lost_notifications);
            return Some(NotificationEvent::Lost(lost));
        }
        state
            .notifications
            .pop_front()
            .map(NotificationEvent::Notification)
    }

    /// Where the notifications stream waits for the next one.
    pub(crate) fn park_notifications(&self, waker: &Waker) {
        self.state.borrow_mut().notifications_waker = Some(waker.clone());
    }

    /// Claims the one notifications stream. False if one is already open.
    pub(crate) fn open_notifications(&self) -> bool {
        let mut state = self.state.borrow_mut();
        if state.stream_open {
            return false;
        }
        state.stream_open = true;
        self.listened.set(true);
        true
    }

    /// Forgets what queued, for a connection about to serve someone else.
    pub(crate) fn clear_notifications(&self) {
        let mut state = self.state.borrow_mut();
        state.notifications.clear();
        state.lost_notifications = 0;
    }

    /// The stream went away. What queued stays for the next one.
    pub(crate) fn close_notifications(&self) {
        let mut state = self.state.borrow_mut();
        state.stream_open = false;
        state.notifications_waker = None;
    }

    /// Was a notifications stream ever created? Then `LISTEN` may have been run, and
    /// this connection must not serve anyone else.
    pub(crate) fn listened(&self) -> bool {
        self.listened.get()
    }

    /// The notifications stream's poll. `failed` remembers that the connection's failure
    /// was reported, so it is reported once and then the stream ends. `wait` is the wait
    /// behind a stream nobody reads, kept across polls.
    pub(crate) fn poll_notifications(
        &self,
        cx: &mut Context<'_>,
        wait: &mut Option<UnreadWait<R>>,
        failed: &mut bool,
    ) -> Poll<Option<Result<NotificationEvent, Error>>> {
        if let Some(ready) = self.notification_or_failure(failed) {
            return Poll::Ready(ready);
        }
        let drive = self.drive(None);
        if let Some(ready) = self.notification_or_failure(failed) {
            return Poll::Ready(ready);
        }
        if self.blocked_by_unread(None) {
            if UnreadWait::poll(wait, self, cx).is_ready() {
                // Nothing of the stream's was sent, so it loses nothing by waiting on.
                *wait = None;
                return Poll::Ready(Some(Err(Error::response_buffer_full(false))));
            }
        } else {
            *wait = None;
        }
        self.park_notifications(cx.waker());
        if drive.repoll {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }

    /// What queued comes first, then the failure once, then the end.
    fn notification_or_failure(
        &self,
        failed: &mut bool,
    ) -> Option<Option<Result<NotificationEvent, Error>>> {
        if let Some(event) = self.take_notification() {
            return Some(Some(Ok(event)));
        }
        let failure = self.state.borrow().failure.as_ref().map(Failure::to_error);
        let failure = failure?;
        Some(if mem::replace(failed, true) {
            None
        } else {
            Some(Err(failure))
        })
    }

    /// Runs the connection with no query of its own to wait for. Ready when nothing
    /// remains in flight or unsent, or the connection failed.
    pub(crate) fn poll_drive(&self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        let drive = self.drive(None);
        let mut state = self.state.borrow_mut();
        if let Some(failure) = &state.failure {
            return Poll::Ready(Err(failure.to_error()));
        }
        if state.in_flight.is_empty() && state.write.is_empty() && !state.needs_flush {
            return Poll::Ready(Ok(()));
        }
        state.drive_waker = Some(cx.waker().clone());
        if drive.repoll {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }

    /// Looks at the socket once, without waiting, and reports whether the connection is
    /// gone. A connection whose server hung up while it sat idle has nothing polling it,
    /// so this is how it finds out.
    pub(crate) fn probe_closed(&self) -> bool {
        self.drive_once_without_waiting();
        self.is_closed()
    }

    fn drive_once_without_waiting(&self) {
        let _ = self.drive(None);
    }

    /// Finishes what is on the connection, sends `Terminate`, and closes the socket.
    ///
    /// Closing takes the client, so nobody can still be reading a ticket. One that is
    /// still held was forgotten, and its results are discarded rather than waited for.
    pub(crate) async fn close(&self) -> Result<(), Error> {
        {
            let mut state = self.state.borrow_mut();
            state.disown_everything();
            self.wake_everyone(state);
        }
        if poll_fn(|cx| self.poll_drive(cx)).await.is_err() {
            return Ok(());
        }
        {
            let mut state = self.state.borrow_mut();
            if state.failure.is_some() {
                return Ok(());
            }
            frontend::terminate(&mut state.write);
            state.needs_flush = true;
        }
        poll_fn(|cx| {
            let mut state = self.state.borrow_mut();
            let mut conn_cx = Context::from_waker(&self.conn_waker);
            state.flush(&mut conn_cx);
            if state.failure.is_some() {
                return Poll::Ready(Ok(()));
            }
            if !state.write.is_empty() || state.needs_flush {
                state.drive_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            match Pin::new(&mut state.transport).poll_close(&mut conn_cx) {
                Poll::Ready(result) => Poll::Ready(result.map_err(Error::io)),
                Poll::Pending => {
                    state.drive_waker = Some(cx.waker().clone());
                    Poll::Pending
                }
            }
        })
        .await
    }

    /// Flushes, reads, and routes as far as possible right now.
    fn drive(&self, me: Option<usize>) -> Drive {
        let mut cx = Context::from_waker(&self.conn_waker);
        let (budget_ran_out, wakers, notices) = {
            let mut state = self.state.borrow_mut();
            let budget_ran_out = state.pump(&mut cx, me, &self.limits);
            (
                budget_ran_out,
                mem::take(&mut state.to_wake),
                mem::take(&mut state.notices),
            )
        };
        wakers.into_iter().for_each(Waker::wake);
        for notice in notices {
            (self.notice_handler)(notice);
        }

        // The transport woke us while we held the state, so nobody heard it.
        let woken = self.woken.replace(false);
        if woken {
            self.on_socket_event();
        }
        Drive {
            repoll: budget_ran_out || woken,
        }
    }

    /// Called by the connection waker. Anything waiting may be the one to make progress.
    fn on_socket_event(&self) {
        let Ok(state) = self.state.try_borrow_mut() else {
            self.woken.set(true);
            return;
        };
        self.wake_everyone(state);
    }

    /// Wakes everyone waiting on the connection, after releasing `state`. The wakers
    /// are gathered into one vector kept for this, so a socket event allocates nothing.
    fn wake_everyone(&self, mut state: RefMut<'_, State<R>>) {
        let mut wakers = mem::take(&mut *self.wake_scratch.borrow_mut());
        state.take_all_wakers_into(&mut wakers);
        drop(state);
        for waker in wakers.drain(..) {
            waker.wake();
        }
        *self.wake_scratch.borrow_mut() = wakers;
    }

    /// The owner takes the next message, if there is one. Taking makes room under the cap,
    /// but nobody is woken for that: there is no parallelism to gain by reading ahead on
    /// one thread, and the owner reads for itself once its queue is empty.
    fn take_message(&self, index: usize) -> Option<Result<Message, Error>> {
        let mut state = self.state.borrow_mut();
        state.note_owner_present(Some(index));
        let failure = state.failure.as_ref().map(Failure::to_error);
        let ticket = state.ticket_mut(index);
        if ticket.gave_up {
            return Some(Err(Error::response_buffer_full(true)));
        }
        if let Some(result) = ticket.next_for_owner() {
            return Some(result);
        }
        if ticket.broken || ticket.finished {
            return Some(Err(failure.unwrap_or_else(Error::closed)));
        }
        None
    }

    /// The owner of a ticket looked, without taking anything.
    fn note_look(&self, index: usize) {
        self.state.borrow_mut().note_owner_present(Some(index));
    }

    /// Would reading further only pile up bytes for someone not reading them?
    fn blocked_by_unread(&self, me: Option<usize>) -> bool {
        self.state
            .borrow()
            .head_over_cap(me, self.limits.max_buffered_response_bytes)
    }

    /// See `State::owner_looks`.
    fn owner_looks(&self) -> u64 {
        self.state.borrow().owner_looks
    }

    /// Starts the wait for the owner of the oldest ticket to read something.
    fn unread_wait(&self) -> R::Sleep {
        self.runtime.sleep(self.limits.unread_stream_timeout)
    }

    /// Gives up on a ticket stuck behind a stream nobody reads. Its responses are discarded
    /// when they eventually arrive.
    fn give_up(&self, index: usize) {
        let mut state = self.state.borrow_mut();
        let ticket = state.ticket_mut(index);
        ticket.gave_up = true;
        ticket.wanted = false;
        ticket.discard_queue();
        ticket.waker = None;
    }

    /// Lets a ticket's results pile up without limit, for while its owner must wait on
    /// another query before it can read them.
    fn set_ignores_cap(&self, index: usize, ignores_cap: bool) {
        let wakers = {
            let mut state = self.state.borrow_mut();
            state.ticket_mut(index).ignores_cap = ignores_cap;
            // Whoever toggles this is plainly there.
            state.note_owner_present(Some(index));
            state.unblock_cap_waiters()
        };
        wakers.into_iter().for_each(Waker::wake);
    }

    fn park(&self, index: usize, waker: &Waker) {
        let mut state = self.state.borrow_mut();
        state.ticket_mut(index).waker = Some(waker.clone());
    }

    fn set_close_name(&self, index: usize, name: Option<String>) {
        self.state.borrow_mut().ticket_mut(index).close_name = name;
    }

    /// The owner went away.
    fn abandon(&self, index: usize) {
        let wakers = {
            let mut state = self.state.borrow_mut();
            // Anyone waiting for this owner to read is free to read on, and discard.
            let mut changed = state.blocked_on_cap;
            let ticket = state.ticket_mut(index);
            ticket.held = false;
            ticket.wanted = false;
            ticket.waker = None;
            ticket.discard_queue();
            let done = ticket.finished || ticket.broken;
            let copying = ticket.copy == CopyState::Active;
            if done {
                let name = ticket.close_name.take();
                state.free_ticket(index);
                if let Some(name) = name
                    && state.failure.is_none()
                {
                    state.queue_close(&name);
                    changed = true;
                }
            } else if copying {
                state.abort_copy(index);
                changed = true;
            }
            if !changed {
                return;
            }
            state.blocked_on_cap = false;
            state
        };
        self.wake_everyone(wakers);
    }

    /// Takes a turn if one is free, joining the line otherwise. `Some` means finished,
    /// one way or the other.
    fn try_admit(&self, place: &mut Option<u64>) -> Option<Result<(), Error>> {
        let mut state = self.state.borrow_mut();
        if let Some(failure) = &state.failure {
            let error = failure.to_error();
            if let Some(mine) = place.take() {
                state.line.retain(|entry| entry.place != mine);
            }
            return Some(Err(error));
        }
        let free = state.gate.is_none()
            && state.in_flight.len() < self.limits.max_pipeline_depth
            && state.write.len() < self.limits.max_write_buffer_bytes;
        match *place {
            None if free && state.line.is_empty() => Some(Ok(())),
            None => {
                let mine = state.next_place;
                state.next_place += 1;
                state.line.push_back(InLine {
                    place: mine,
                    waker: None,
                });
                *place = Some(mine);
                None
            }
            Some(mine) if free && state.line.front().is_some_and(|e| e.place == mine) => {
                state.line.pop_front();
                *place = None;
                Some(Ok(()))
            }
            Some(_) => None,
        }
    }

    fn park_in_line(&self, place: Option<u64>, waker: &Waker) {
        let mut state = self.state.borrow_mut();
        let entry = state
            .line
            .iter_mut()
            .find(|entry| Some(entry.place) == place);
        if let Some(entry) = entry {
            entry.waker = Some(waker.clone());
        }
    }

    fn leave_line(&self, place: u64) {
        let waker = {
            let mut state = self.state.borrow_mut();
            state.line.retain(|entry| entry.place != place);
            state.line.front_mut().and_then(|entry| entry.waker.take())
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn copy_room(&self) -> Option<Result<(), Error>> {
        let state = self.state.borrow();
        if let Some(failure) = &state.failure {
            return Some(Err(failure.to_error()));
        }
        (state.write.len() < self.limits.max_write_buffer_bytes).then_some(Ok(()))
    }

    fn copy_flushed(&self) -> Option<Result<(), Error>> {
        let state = self.state.borrow();
        if let Some(failure) = &state.failure {
            return Some(Err(failure.to_error()));
        }
        (state.write.is_empty() && !state.needs_flush).then_some(Ok(()))
    }

    fn append_copy(&self, index: usize, data: impl Buf) -> Result<(), Error> {
        let data = CopyData::new(data).map_err(Error::encode)?;
        let mut state = self.state.borrow_mut();
        if let Some(failure) = &state.failure {
            return Err(failure.to_error());
        }
        if state.ticket_mut(index).copy == CopyState::Active {
            data.write(&mut state.write);
            state.needs_flush = true;
        }
        Ok(())
    }

    fn finish_copy(&self, index: usize) {
        let waker = {
            let mut state = self.state.borrow_mut();
            if state.failure.is_some() || state.ticket_mut(index).copy != CopyState::Active {
                return;
            }
            state.ticket_mut(index).copy = CopyState::None;
            frontend::copy_done(&mut state.write);
            frontend::sync(&mut state.write);
            state.needs_flush = true;
            state.open_gate();
            state.next_in_line()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

/// On drop, lets the next query in line check whether it can go.
struct WakeNextInLine<'a, R: PgRuntime>(&'a Inner<R>);

impl<R: PgRuntime> Drop for WakeNextInLine<'_, R> {
    fn drop(&mut self) {
        let waker = self.0.state.borrow_mut().next_in_line();
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

impl<R: PgRuntime> Drop for Inner<R> {
    fn drop(&mut self) {
        wake::deregister(self.id);
    }
}

impl<R: PgRuntime> State<R> {
    fn ticket_mut(&mut self, index: usize) -> &mut Ticket {
        self.tickets[index].as_mut().expect("ticket slot in use")
    }

    fn has_held_tickets(&self) -> bool {
        self.tickets.iter().flatten().any(|ticket| ticket.held)
    }

    /// Does the oldest ticket hold its cap's worth for an owner who has not taken it? The
    /// owner reading its own results is never limited, so one big message always reaches
    /// the query that asked for it. Bytes of a message still arriving count: the whole
    /// message is for the oldest ticket, however long it takes.
    fn head_over_cap(&self, me: Option<usize>, cap: usize) -> bool {
        let Some(&head) = self.in_flight.front() else {
            return false;
        };
        if Some(head) == me {
            return false;
        }
        let ticket = self.tickets[head].as_ref().expect("ticket slot in use");
        ticket.wanted && !ticket.ignores_cap && ticket.queued_bytes + self.read.len() >= cap
    }

    /// The oldest ticket's owner is looking, if `me` is that ticket.
    fn note_owner_present(&mut self, me: Option<usize>) {
        if me.is_some() && self.in_flight.front().copied() == me {
            self.owner_looks += 1;
        }
    }

    /// Wakes everyone who stopped reading at the cap, because what they waited on has
    /// changed: the oldest ticket is a different one, or no longer limited.
    fn unblock_cap_waiters(&mut self) -> Vec<Waker> {
        if !self.blocked_on_cap {
            return Vec::new();
        }
        self.blocked_on_cap = false;
        let mut wakers = Vec::new();
        self.take_all_wakers_into(&mut wakers);
        wakers
    }

    /// Nobody will read any of what is held or still to come. For `close`.
    fn disown_everything(&mut self) {
        for index in 0..self.tickets.len() {
            let Some(ticket) = &mut self.tickets[index] else {
                continue;
            };
            ticket.wanted = false;
            ticket.discard_queue();
            if ticket.copy == CopyState::Active && self.failure.is_none() {
                self.abort_copy(index);
            }
        }
        self.blocked_on_cap = false;
    }

    fn push_ticket(&mut self, kind: TicketKind, owned: bool) -> usize {
        let ticket = Ticket::new(kind, owned);
        let index = match self.free.pop() {
            Some(index) => {
                self.tickets[index] = Some(ticket);
                index
            }
            None => {
                self.tickets.push(Some(ticket));
                self.tickets.len() - 1
            }
        };
        self.in_flight.push_back(index);
        index
    }

    fn free_ticket(&mut self, index: usize) {
        self.tickets[index] = None;
        self.free.push(index);
    }

    /// Takes every waker parked on the connection into `out`: tickets, `poll_drive`, the
    /// notifications stream, the line, in that order.
    fn take_all_wakers_into(&mut self, out: &mut Vec<Waker>) {
        out.extend(
            self.tickets
                .iter_mut()
                .flatten()
                .filter_map(|ticket| ticket.waker.take()),
        );
        out.extend(self.drive_waker.take());
        out.extend(self.notifications_waker.take());
        out.extend(self.line.iter_mut().filter_map(|entry| entry.waker.take()));
    }

    fn next_in_line(&mut self) -> Option<Waker> {
        self.line.front_mut().and_then(|entry| entry.waker.take())
    }

    /// Lets the next in line look, once this pass ends.
    fn wake_next_in_line_later(&mut self) {
        if let Some(waker) = self.next_in_line() {
            self.to_wake.push(waker);
        }
    }

    /// Queues messages with a ticket nobody owns, behind a copy in progress if any.
    fn append_control<F>(&mut self, encode: F, only_closes: bool)
    where
        F: FnOnce(&mut BytesMut),
    {
        if self.gate.is_some() {
            encode(&mut self.deferred);
            self.deferred_tickets.push(only_closes);
        } else {
            encode(&mut self.write);
            self.needs_flush = true;
            self.push_control_ticket(only_closes);
        }
    }

    fn push_control_ticket(&mut self, only_closes: bool) {
        let index = self.push_ticket(TicketKind::Extended, false);
        self.ticket_mut(index).only_closes = only_closes;
    }

    /// The copy no longer holds the wire. Anything held back goes first.
    fn open_gate(&mut self) {
        self.gate = None;
        if !self.deferred.is_empty() {
            let deferred = self.deferred.split();
            self.write.unsplit(deferred);
            self.needs_flush = true;
        }
        for only_closes in mem::take(&mut self.deferred_tickets) {
            self.push_control_ticket(only_closes);
        }
    }

    /// Aborts a copy the server is in the middle of, keeping the connection usable.
    fn abort_copy(&mut self, index: usize) {
        self.ticket_mut(index).copy = CopyState::None;
        // An empty message contains no NUL, so this cannot fail.
        let _ = frontend::copy_fail("", &mut self.write);
        frontend::sync(&mut self.write);
        self.needs_flush = true;
        if self.gate == Some(index) {
            self.open_gate();
        }
    }

    /// Queues `Close` for a statement, with a ticket nobody owns.
    fn queue_close(&mut self, name: &str) {
        self.append_control(
            |buf| {
                // Our own statement names contain no NUL, so this cannot fail.
                let _ = frontend::close(b'S', name, buf);
                frontend::sync(buf);
            },
            true,
        );
    }

    /// One pass. Returns true if the message budget ran out with more to do.
    fn pump(&mut self, cx: &mut Context<'_>, me: Option<usize>, limits: &Limits) -> bool {
        // Any poll by the owner counts, including one waiting for copy room or a flush.
        self.note_owner_present(me);
        let mut budget = MESSAGE_BUDGET;
        let ran_out = self.pump_inner(cx, me, &mut budget, limits);
        // Routing can queue more to send, such as the Close for an abandoned prepare.
        self.flush(cx);
        ran_out
    }

    fn pump_inner(
        &mut self,
        cx: &mut Context<'_>,
        me: Option<usize>,
        budget: &mut usize,
        limits: &Limits,
    ) -> bool {
        let mut bytes_left = READ_BYTE_BUDGET;
        loop {
            self.flush(cx);
            if self.failure.is_some() {
                return false;
            }
            if self.route(me, budget) {
                return true;
            }
            if self.failure.is_some() {
                return false;
            }
            // The owner has something to do. Reading further now would only buffer.
            if let Some(me) = me
                && self.ticket_mut(me).has_news()
            {
                return false;
            }
            if bytes_left == 0 {
                return true;
            }
            // Not without bound for someone who isn't reading. The caller decides what
            // that means for it.
            if self.head_over_cap(me, limits.max_buffered_response_bytes) {
                self.blocked_on_cap = true;
                return false;
            }
            match self.read_some(cx) {
                Poll::Ready(Ok(0)) => {
                    self.fail(Failure::Closed);
                    return false;
                }
                Poll::Ready(Ok(n)) => bytes_left = bytes_left.saturating_sub(n),
                Poll::Ready(Err(e)) => {
                    self.fail(Failure::Io(e.kind(), e.to_string()));
                    return false;
                }
                Poll::Pending => return false,
            }
        }
    }

    /// One read from the transport into `read`: through the kernel-lent buffer on a plain
    /// socket, through the chunk otherwise. `Ok(0)` is the end of the stream.
    fn read_some(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let State {
            transport,
            read,
            read_chunk,
            ..
        } = self;
        if transport.is_buffered() {
            let filled = match Pin::new(&mut *transport).poll_fill_buf(cx) {
                Poll::Ready(Ok(filled)) => filled,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            };
            let n = filled.len();
            read.extend_from_slice(filled);
            transport.consume(n);
            return Poll::Ready(Ok(n));
        }
        match Pin::new(transport).poll_read(cx, read_chunk) {
            Poll::Ready(Ok(n)) => {
                read.extend_from_slice(&read_chunk[..n]);
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    /// Whoever made this progress may have used up the socket event someone else was
    /// parked on: glommio drops its pending write readiness when a later send succeeds.
    /// So those waiting for room hear it from here. Only the query next in line and a copy
    /// wait for room. Anything else waits for a reply, with a read armed.
    fn wake_those_waiting_for_write_room(&mut self) {
        self.wake_next_in_line_later();
        if let Some(gate) = self.gate
            && let Some(waker) = self.ticket_mut(gate).waker.take()
        {
            self.to_wake.push(waker);
        }
    }

    /// Sends what the socket will take. Must not stop reads: a server blocked sending
    /// us results cannot read what we send until we read from it.
    fn flush(&mut self, cx: &mut Context<'_>) {
        // The flusher will write, with everything this tick queues; writing now would
        // split the batch.
        if self.failure.is_some() || self.flush_deferred {
            return;
        }
        while !self.write.is_empty() {
            let State {
                transport, write, ..
            } = self;
            match Pin::new(transport).poll_write(cx, write) {
                Poll::Ready(Ok(0)) => {
                    self.fail(Failure::Closed);
                    return;
                }
                Poll::Ready(Ok(n)) => {
                    self.write.advance(n);
                    self.wake_those_waiting_for_write_room();
                }
                Poll::Ready(Err(e)) => {
                    self.fail(Failure::Io(e.kind(), e.to_string()));
                    return;
                }
                Poll::Pending => return,
            }
        }
        if self.needs_flush {
            match Pin::new(&mut self.transport).poll_flush(cx) {
                Poll::Ready(Ok(())) => {
                    self.needs_flush = false;
                    self.wake_those_waiting_for_write_room();
                }
                Poll::Ready(Err(e)) => self.fail(Failure::Io(e.kind(), e.to_string())),
                Poll::Pending => {}
            }
        }
    }

    /// Routes every complete message in the read buffer. Returns true if the budget ran
    /// out first.
    fn route(&mut self, me: Option<usize>, budget: &mut usize) -> bool {
        loop {
            // Gather a run of messages for one ticket, to hand over in one piece.
            let mut end = 0;
            let mut finished_with = None;
            let mut asynchronous = false;
            let mut copy_in = false;
            // The server ended the oldest ticket's copy: with an error, or by answering
            // a statement that was not a copy. It now wants a Sync.
            let mut copy_ended = false;
            let mut ran_out = false;
            let head_copy = match self.in_flight.front() {
                Some(&head) => self.ticket_mut(head).copy,
                None => CopyState::None,
            };
            loop {
                let header = match backend::Header::parse(&self.read[end..]) {
                    Ok(Some(header)) => header,
                    Ok(None) => break,
                    Err(e) => {
                        self.fail(Failure::Parse(e.to_string()));
                        return false;
                    }
                };
                let len = header.len() as usize + 1;
                if self.read.len() - end < len {
                    break;
                }
                if *budget == 0 {
                    ran_out = true;
                    break;
                }
                *budget -= 1;
                match header.tag() {
                    backend::NOTICE_RESPONSE_TAG
                    | backend::NOTIFICATION_RESPONSE_TAG
                    | backend::PARAMETER_STATUS_TAG => {
                        asynchronous = true;
                        break;
                    }
                    backend::READY_FOR_QUERY_TAG => {
                        // Tag, four length bytes, then the status.
                        if len < 6 {
                            self.fail(Failure::Parse("short ReadyForQuery".to_string()));
                            return false;
                        }
                        finished_with = Some(self.read[end + 5]);
                        end += len;
                        break;
                    }
                    backend::COPY_IN_RESPONSE_TAG => {
                        copy_in = true;
                        end += len;
                        break;
                    }
                    backend::ERROR_RESPONSE_TAG if head_copy != CopyState::None => {
                        copy_ended = true;
                        end += len;
                        break;
                    }
                    backend::PARSE_COMPLETE_TAG | backend::BIND_COMPLETE_TAG => end += len,
                    _ if head_copy == CopyState::AwaitingResponse => {
                        copy_ended = true;
                        end += len;
                        break;
                    }
                    _ => end += len,
                }
            }

            if end > 0 {
                let chunk = self.read.split_to(end);
                self.deliver(chunk, finished_with, me);
                if self.failure.is_some() {
                    return false;
                }
            }
            if copy_in {
                self.handle_copy_in_response();
                if self.failure.is_some() {
                    return false;
                }
                continue;
            }
            if copy_ended {
                self.handle_copy_ended();
                continue;
            }
            if asynchronous {
                self.handle_asynchronous();
                if self.failure.is_some() {
                    return false;
                }
                continue;
            }
            if ran_out {
                return true;
            }
            if finished_with.is_some() {
                continue;
            }
            return false;
        }
    }

    /// Hands messages to the oldest unfinished ticket.
    fn deliver(&mut self, chunk: BytesMut, finished_with: Option<u8>, me: Option<usize>) {
        let Some(&head) = self.in_flight.front() else {
            self.fail_on_unsolicited(chunk);
            return;
        };

        let len = chunk.len();
        let ticket = self.ticket_mut(head);
        if ticket.wanted {
            ticket.queued_bytes += len;
            ticket.queue.push_back(chunk);
            if me != Some(head)
                && let Some(waker) = ticket.waker.take()
            {
                self.to_wake.push(waker);
            }
        } else {
            if chunk.first() == Some(&b'E') {
                self.discarded_errors += 1;
            }
            self.discarded_bytes += len;
        }

        if let Some(status) = finished_with {
            self.status = match status {
                b'T' => TxStatus::InTransaction,
                b'E' => TxStatus::Failed,
                _ => TxStatus::Idle,
            };
            self.in_flight.pop_front();
            self.owner_looks += 1;
            // Whoever waited on this owner now waits on the next, or on nobody.
            let unblocked = self.unblock_cap_waiters();
            self.to_wake.extend(unblocked);
            let ticket = self.ticket_mut(head);
            ticket.finished = true;
            ticket.copy = CopyState::None;
            if !ticket.held {
                let name = ticket.close_name.take();
                self.free_ticket(head);
                if self.gate == Some(head) {
                    self.open_gate();
                }
                if let Some(name) = name {
                    self.queue_close(&name);
                }
            } else if self.gate == Some(head) {
                self.open_gate();
            }
            self.wake_next_in_line_later();
        }
    }

    /// The server entered copy mode for the oldest ticket.
    fn handle_copy_in_response(&mut self) {
        let Some(&head) = self.in_flight.front() else {
            return;
        };
        let ticket = self.ticket_mut(head);
        let kind = ticket.kind;
        let wanted = ticket.wanted;
        if ticket.copy == CopyState::AwaitingResponse {
            ticket.copy = CopyState::Active;
            if !wanted {
                self.abort_copy(head);
                self.wake_next_in_line_later();
            }
            return;
        }

        // The query was not expected to start a copy. The server now reads everything
        // we send as copy input, so if more already went out it has been swallowed and
        // the ticket count can no longer be trusted.
        if self.in_flight.len() > 1 || !self.write.is_empty() {
            log::warn!("unexpected COPY FROM STDIN with queries behind it, closing connection");
            self.fail(Failure::Unexpected);
            return;
        }
        // An empty message contains no NUL, so this cannot fail.
        let _ = frontend::copy_fail("", &mut self.write);
        // A simple query ends at its own ReadyForQuery. On the extended protocol the
        // earlier Sync was swallowed by copy mode, so another is needed to get one.
        if kind == TicketKind::Extended {
            frontend::sync(&mut self.write);
        }
        self.needs_flush = true;
    }

    /// The server ended the oldest ticket's copy before the owner did: it rejected the
    /// copy, or the statement was never one. A copy ticket sends no Sync up front, since
    /// copy mode would ignore it, so the server waits for this one. Whatever the owner
    /// sends after this is dropped by the server, and `finish_copy` and `abort_copy`
    /// send nothing more.
    fn handle_copy_ended(&mut self) {
        let Some(&head) = self.in_flight.front() else {
            return;
        };
        let ticket = self.ticket_mut(head);
        if ticket.copy == CopyState::None {
            return;
        }
        ticket.copy = CopyState::None;
        frontend::sync(&mut self.write);
        self.needs_flush = true;
        if self.gate == Some(head) {
            self.open_gate();
        }
        self.wake_next_in_line_later();
    }

    /// The server spoke with no query waiting. Usually a FATAL before it hangs up.
    fn fail_on_unsolicited(&mut self, mut chunk: BytesMut) {
        match Message::parse(&mut chunk) {
            Ok(Some(Message::ErrorResponse(body))) => {
                match DbError::parse(&mut body.fields()) {
                    Ok(error) => log::warn!("server closing connection: {error}"),
                    Err(e) => log::warn!("server closing connection: {e}"),
                }
                self.fail(Failure::Closed);
            }
            _ => self.fail(Failure::Unexpected),
        }
    }

    /// Handles a message that can arrive at any time, at the front of the read buffer.
    fn handle_asynchronous(&mut self) {
        match Message::parse(&mut self.read) {
            Ok(Some(Message::NoticeResponse(body))) => match DbError::parse(&mut body.fields()) {
                Ok(notice) => self.notices.push(notice),
                Err(e) => log::warn!("unreadable notice: {e}"),
            },
            Ok(Some(Message::ParameterStatus(body))) => {
                if let (Ok(name), Ok(value)) = (body.name(), body.value()) {
                    self.parameters.insert(name.to_string(), value.to_string());
                }
            }
            Ok(Some(Message::NotificationResponse(body))) => {
                match (body.channel(), body.message()) {
                    (Ok(channel), Ok(payload)) => {
                        let notification = Notification::new(
                            body.process_id(),
                            channel.to_string(),
                            payload.to_string(),
                        );
                        self.queue_notification(notification);
                    }
                    (Err(e), _) | (_, Err(e)) => self.fail(Failure::Parse(e.to_string())),
                }
            }
            Ok(_) => self.fail(Failure::Unexpected),
            Err(e) => self.fail(Failure::Parse(e.to_string())),
        }
    }

    /// Holds a notification for the stream, dropping the oldest at the bound, and wakes
    /// the stream once this pass ends.
    fn queue_notification(&mut self, notification: Notification) {
        if self.notifications.len() >= self.max_queued_notifications {
            self.notifications.pop_front();
            self.lost_notifications += 1;
        }
        self.notifications.push_back(notification);
        if let Some(waker) = self.notifications_waker.take() {
            self.to_wake.push(waker);
        }
    }

    /// Everything still waiting gets an error, and the connection stays closed.
    fn fail(&mut self, failure: Failure) {
        if self.failure.is_none() {
            self.failure = Some(failure);
        }
        self.write.clear();
        self.needs_flush = false;
        self.gate = None;
        self.deferred.clear();
        self.deferred_tickets.clear();
        while let Some(index) = self.in_flight.pop_front() {
            let ticket = self.ticket_mut(index);
            ticket.broken = true;
            if !ticket.held {
                self.free_ticket(index);
            }
        }
        let mut wakers = mem::take(&mut self.to_wake);
        self.take_all_wakers_into(&mut wakers);
        self.to_wake = wakers;
    }
}
