//! Tickets: one per query in flight, answered in order.

use super::{Inner, TicketKind};
use crate::Error;
use crate::runtime::PgRuntime;
use bytes::{Buf, BytesMut};
use postgres_protocol::message::backend::Message;
use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

/// Most messages one owner takes before giving way to other tasks.
pub(super) const READY_BUDGET: usize = 256;

/// Where a `COPY FROM STDIN` has got to.
#[derive(Clone, Copy, PartialEq, Debug)]
pub(super) enum CopyState {
    /// Not a copy, or one that has ended.
    None,
    /// Sent, and the server has not yet said whether it entered copy mode.
    AwaitingResponse,
    /// The server is reading copy data.
    Active,
}

/// A query's place in line, as the connection sees it.
pub(super) struct Ticket {
    pub(super) kind: TicketKind,
    /// Nobody owns it, and all it does is close a statement or portal.
    pub(super) only_closes: bool,
    /// Is there still a `TicketRef`? The slot must survive for as long as there is.
    pub(super) held: bool,
    /// Does anyone want the responses? Otherwise they are thrown away as they arrive.
    pub(super) wanted: bool,
    /// The owner was told it could not wait behind an unread stream.
    pub(super) gave_up: bool,
    /// The owner is waiting on another query before it can read these results.
    pub(super) ignores_cap: bool,
    pub(super) copy: CopyState,
    /// Has its `ReadyForQuery` arrived?
    pub(super) finished: bool,
    /// Did the connection fail before it finished?
    pub(super) broken: bool,
    /// Complete messages waiting for the owner.
    pub(super) queue: VecDeque<BytesMut>,
    /// How much `queue` holds. Compared with the cap.
    pub(super) queued_bytes: usize,
    pub(super) waker: Option<Waker>,
    /// A prepared statement to close if the owner goes away without adopting it.
    pub(super) close_name: Option<String>,
}

impl Ticket {
    pub(super) fn new(kind: TicketKind, owned: bool) -> Ticket {
        Ticket {
            kind,
            only_closes: false,
            held: owned,
            wanted: owned,
            gave_up: false,
            ignores_cap: false,
            copy: match kind {
                TicketKind::CopyIn => CopyState::AwaitingResponse,
                _ => CopyState::None,
            },
            finished: false,
            broken: false,
            queue: VecDeque::new(),
            queued_bytes: 0,
            waker: None,
            close_name: None,
        }
    }

    pub(super) fn has_news(&self) -> bool {
        !self.queue.is_empty() || self.finished || self.broken
    }

    /// Takes the next complete message. Empty chunks never stay queued.
    fn pop_message(&mut self) -> Option<Result<Message, Error>> {
        let chunk = self.queue.front_mut()?;
        let before = chunk.len();
        let parsed = Message::parse(chunk).map_err(Error::parse).transpose();
        self.queued_bytes -= before - chunk.len();
        if chunk.is_empty() {
            self.queue.pop_front();
        }
        parsed
    }

    pub(super) fn discard_queue(&mut self) {
        self.queue.clear();
        self.queued_bytes = 0;
    }
}

/// A wait, behind the oldest ticket, for its owner to read something. Starts over
/// whenever the owner looks, so only an owner who never does runs it out.
pub(crate) struct UnreadWait<R: PgRuntime> {
    /// `State::owner_looks` when the wait started.
    looks: u64,
    sleep: R::Sleep,
}

impl<R: PgRuntime> UnreadWait<R> {
    /// Ready when the owner has read nothing for the whole timeout.
    pub(crate) fn poll(
        slot: &mut Option<UnreadWait<R>>,
        conn: &Inner<R>,
        cx: &mut Context<'_>,
    ) -> Poll<()> {
        let looks = conn.owner_looks();
        let wait = match slot {
            Some(wait) if wait.looks == looks => wait,
            _ => slot.insert(UnreadWait {
                looks,
                sleep: conn.unread_wait(),
            }),
        };
        Pin::new(&mut wait.sleep).poll(cx)
    }
}

/// The owner's handle on a ticket. Dropping it abandons the query, whose responses are
/// then discarded as they arrive.
pub(crate) struct TicketRef<'a, R: PgRuntime> {
    pub(super) conn: &'a Inner<R>,
    pub(super) index: usize,
    /// Messages returned since this owner last gave way to other tasks.
    pub(super) ready_in_a_row: usize,
    /// Stopped behind a stream holding its cap's worth, waiting for its owner to read.
    pub(super) unread_wait: Option<UnreadWait<R>>,
}

impl<R: PgRuntime> TicketRef<'_, R> {
    /// The next message for this query. `ErrorResponse` becomes an error, and
    /// `ReadyForQuery` arrives as an ordinary message and ends the ticket.
    pub(crate) fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Result<Message, Error>> {
        // A loop reading rows off a fast server may never see `Pending` otherwise, and
        // would hold the shard for as long as the results last.
        if self.gives_way(cx) {
            self.conn.note_look(self.index);
            return Poll::Pending;
        }

        if let Some(result) = self.conn.take_message(self.index) {
            self.ready_in_a_row += 1;
            return Poll::Ready(result);
        }

        let drive = self.conn.drive(Some(self.index));

        if let Some(result) = self.conn.take_message(self.index) {
            self.ready_in_a_row += 1;
            return Poll::Ready(result);
        }
        self.ready_in_a_row = 0;

        // Reading further would only hold more for an owner who has not taken what is
        // there. Wait for it to, and only give up if it never does.
        if self.conn.blocked_by_unread(Some(self.index)) {
            if UnreadWait::poll(&mut self.unread_wait, self.conn, cx).is_ready() {
                self.conn.give_up(self.index);
                return Poll::Ready(Err(Error::response_buffer_full(true)));
            }
        } else {
            self.unread_wait = None;
        }

        self.conn.park(self.index, cx.waker());
        if drive.repoll {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }

    /// Once every `READY_BUDGET` answers taken without a wait, true: return `Pending`
    /// and let other tasks run.
    fn gives_way(&mut self, cx: &mut Context<'_>) -> bool {
        if self.ready_in_a_row < READY_BUDGET {
            return false;
        }
        self.ready_in_a_row = 0;
        cx.waker().wake_by_ref();
        true
    }

    /// While set, this query's results may pile up without limit. For use while its owner
    /// is waiting on another query before it can read them, which would otherwise take
    /// them for a stream nobody is reading. The whole result may be held meanwhile: the
    /// other query is behind it, and nothing can be read on its behalf without reading
    /// this one's first.
    pub(crate) fn set_ignores_cap(&mut self, ignores_cap: bool) {
        self.conn.set_ignores_cap(self.index, ignores_cap);
    }

    /// Ready when there is room for more copy data. Fails early if the server has
    /// already rejected the copy, rather than sending the rest of it to be ignored.
    pub(crate) fn poll_copy_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        // A loop feeding a socket that keeps up would never see `Pending` otherwise.
        if self.gives_way(cx) {
            return Poll::Pending;
        }
        let drive = self.conn.drive(Some(self.index));
        if let Some(result) = self.conn.take_message(self.index) {
            return Poll::Ready(match result {
                Ok(_) => Err(Error::unexpected_message()),
                Err(e) => Err(e),
            });
        }
        if let Some(result) = self.conn.copy_room() {
            self.ready_in_a_row += 1;
            return Poll::Ready(result);
        }
        self.ready_in_a_row = 0;
        self.conn.park(self.index, cx.waker());
        if drive.repoll {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }

    /// Ready when all copy data so far has reached the socket.
    pub(crate) fn poll_copy_flushed(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        let drive = self.conn.drive(Some(self.index));
        if let Some(result) = self.conn.copy_flushed() {
            return Poll::Ready(result);
        }
        self.conn.park(self.index, cx.waker());
        if drive.repoll {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }

    /// Queues copy data. Does nothing once the copy has ended, as it does when the
    /// server has rejected it: the owner learns why at `next`.
    pub(crate) fn append_copy(&self, data: impl Buf) -> Result<(), Error> {
        self.conn.append_copy(self.index, data)
    }

    /// Ends the copy successfully, and lets queries behind it proceed.
    pub(crate) fn finish_copy(&mut self) {
        self.conn.finish_copy(self.index);
    }

    pub(crate) async fn next(&mut self) -> Result<Message, Error> {
        poll_fn(|cx| self.poll_next(cx)).await
    }

    /// Arms a `Close` for this statement, sent if the owner goes away first. The
    /// statement would otherwise stay on the server for the connection's lifetime,
    /// which on a pooled connection is a slow leak.
    pub(crate) fn close_statement_if_discarded(&mut self, name: String) {
        self.conn.set_close_name(self.index, Some(name));
    }

    /// A `Statement` now owns closing the name.
    pub(crate) fn statement_adopted(&mut self) {
        self.conn.set_close_name(self.index, None);
    }
}

impl<R: PgRuntime> Drop for TicketRef<'_, R> {
    fn drop(&mut self) {
        self.conn.abandon(self.index);
    }
}

pub(super) fn error_for_message(message: Message) -> Result<Message, Error> {
    match message {
        Message::ErrorResponse(body) => Err(Error::db(body)),
        message => Ok(message),
    }
}

impl Ticket {
    pub(super) fn next_for_owner(&mut self) -> Option<Result<Message, Error>> {
        self.pop_message()
            .map(|parsed| parsed.and_then(error_for_message))
    }
}

/// Waiting for a turn to send. Queries over a limit line up here in FIFO order, and
/// each drives the connection itself so that progress never depends on another future.
pub(super) struct Admit<'a, R: PgRuntime> {
    pub(super) conn: &'a Inner<R>,
    /// Our place in line. `None` before joining and after leaving.
    pub(super) place: Option<u64>,
    /// Stopped behind a stream holding its cap's worth, waiting for its owner to read.
    pub(super) unread_wait: Option<UnreadWait<R>>,
}

impl<R: PgRuntime> Future for Admit<'_, R> {
    type Output = Result<(), Error>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if let Some(result) = this.conn.try_admit(&mut this.place) {
            return Poll::Ready(result);
        }

        let drive = this.conn.drive(None);

        if let Some(result) = this.conn.try_admit(&mut this.place) {
            return Poll::Ready(result);
        }
        if this.conn.blocked_by_unread(None) {
            if UnreadWait::poll(&mut this.unread_wait, this.conn, cx).is_ready() {
                this.leave();
                return Poll::Ready(Err(Error::response_buffer_full(false)));
            }
        } else {
            this.unread_wait = None;
        }

        this.conn.park_in_line(this.place, cx.waker());
        if drive.repoll {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }
}

impl<R: PgRuntime> Admit<'_, R> {
    fn leave(&mut self) {
        if let Some(place) = self.place.take() {
            self.conn.leave_line(place);
        }
    }
}

impl<R: PgRuntime> Drop for Admit<'_, R> {
    fn drop(&mut self) {
        self.leave();
    }
}
