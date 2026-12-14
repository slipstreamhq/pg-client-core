use super::scripted::{self, ScriptHandle, ScriptedRuntime, pair};
use super::ticket::READY_BUDGET;
use super::*;
use crate::error::DbError;
use crate::notifications::{Notification, NotificationEvent, Notifications};
use crate::startup::Startup;
use crate::transport::Transport;

type Inner = super::Inner<ScriptedRuntime>;
use postgres_protocol::message::backend::{BIND_COMPLETE_TAG, Message};
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

// ---- server messages ----

fn framed(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&(body.len() as i32 + 4).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn data_row(text: &str) -> Vec<u8> {
    let mut body = 1i16.to_be_bytes().to_vec();
    body.extend_from_slice(&(text.len() as i32).to_be_bytes());
    body.extend_from_slice(text.as_bytes());
    framed(b'D', &body)
}

fn command_complete(tag: &str) -> Vec<u8> {
    let mut body = tag.as_bytes().to_vec();
    body.push(0);
    framed(b'C', &body)
}

fn ready(status: u8) -> Vec<u8> {
    framed(b'Z', &[status])
}

fn error_fields(severity: &str, code: &str) -> Vec<u8> {
    let mut body = Vec::new();
    for (field, value) in [
        (b'S', severity),
        (b'V', severity),
        (b'C', code),
        (b'M', "boom"),
    ] {
        body.push(field);
        body.extend_from_slice(value.as_bytes());
        body.push(0);
    }
    body.push(0);
    body
}

fn error_response(code: &str) -> Vec<u8> {
    framed(b'E', &error_fields("ERROR", code))
}

fn notice() -> Vec<u8> {
    framed(b'N', &error_fields("NOTICE", "00000"))
}

fn parameter_status(name: &str, value: &str) -> Vec<u8> {
    let mut body = name.as_bytes().to_vec();
    body.push(0);
    body.extend_from_slice(value.as_bytes());
    body.push(0);
    framed(b'S', &body)
}

/// One query's complete reply: rows, then CommandComplete, then ReadyForQuery.
fn reply(rows: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for row in rows {
        out.extend_from_slice(&data_row(row));
    }
    out.extend_from_slice(&command_complete("SELECT"));
    out.extend_from_slice(&ready(b'I'));
    out
}

// ---- connections and futures, driven by hand ----

/// The scripted clock's timeout for a query behind a stream nobody reads.
const TIMEOUT: Duration = Duration::from_secs(5);

fn limits() -> Limits {
    Limits {
        max_pipeline_depth: 256,
        max_write_buffer_bytes: 1024 * 1024,
        max_buffered_response_bytes: 64 * 1024 * 1024,
        unread_stream_timeout: TIMEOUT,
        max_queued_notifications: 10_000,
        unnamed_statements: false,
    }
}

fn conn_with(handler: NoticeHandler) -> (Rc<Inner>, ScriptHandle) {
    conn_limited(handler, limits())
}

fn conn_limited(handler: NoticeHandler, limits: Limits) -> (Rc<Inner>, ScriptHandle) {
    conn_full(handler, limits, &[])
}

/// A connection whose startup read past the final `ReadyForQuery`: `leftover` is what
/// it read, handed to the connection as bytes to route before touching the socket.
fn conn_with_leftover(leftover: &[u8]) -> (Rc<Inner>, ScriptHandle) {
    conn_full(Arc::new(|_| {}), limits(), leftover)
}

fn conn_full(handler: NoticeHandler, limits: Limits, leftover: &[u8]) -> (Rc<Inner>, ScriptHandle) {
    let (stream, server) = pair();
    let startup = Startup {
        parameters: HashMap::new(),
        process_id: 1,
        secret_key: 2,
    };
    let inner = Inner::new(
        Transport::Tcp(stream),
        BytesMut::from(leftover),
        startup,
        limits,
        ScriptedRuntime(server.clone()),
        handler,
    );
    (inner, server)
}

fn conn() -> (Rc<Inner>, ScriptHandle) {
    conn_with(Arc::new(|_| {}))
}

#[derive(Default)]
struct WakeCount(AtomicUsize);

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// A future polled by hand, which can say whether it was woken since its last poll.
struct Driven<T> {
    future: Option<Pin<Box<dyn Future<Output = T>>>>,
    count: Arc<WakeCount>,
    seen: usize,
    output: Option<T>,
    polls: usize,
}

impl<T> Driven<T> {
    fn new(future: impl Future<Output = T> + 'static) -> Driven<T> {
        Driven {
            future: Some(Box::pin(future)),
            count: Arc::default(),
            seen: 0,
            output: None,
            polls: 0,
        }
    }

    fn waker(&self) -> Waker {
        self.count.clone().into()
    }

    /// One executor tick: polls the future, then runs whatever the connection deferred
    /// to the executor (a flusher), as a real tick would after the task yields.
    fn poll(&mut self) -> bool {
        let ready = self.poll_only();
        super::scripted::run_deferred();
        ready
    }

    /// Polls the future and nothing else: what the connection deferred stays queued.
    fn poll_only(&mut self) -> bool {
        let Some(future) = &mut self.future else {
            return true;
        };
        self.seen = self.count.0.load(Ordering::SeqCst);
        self.polls += 1;
        let waker: Waker = self.count.clone().into();
        match future.as_mut().poll(&mut Context::from_waker(&waker)) {
            Poll::Ready(output) => {
                self.output = Some(output);
                self.future = None;
                true
            }
            Poll::Pending => false,
        }
    }

    /// Woken since the last poll?
    fn woken(&self) -> bool {
        self.count.0.load(Ordering::SeqCst) > self.seen
    }

    fn done(&self) -> bool {
        self.future.is_none()
    }

    fn take(&mut self) -> T {
        self.output.take().expect("future should have finished")
    }

    /// Cancels the future.
    fn cancel(&mut self) {
        self.future = None;
    }
}

/// What a query's owner saw.
#[derive(Debug, PartialEq, Clone)]
enum Seen {
    Row(String),
    Done(String),
    Failed(String),
    Closed,
}

fn message_to_seen(message: Message) -> Option<Seen> {
    match message {
        Message::DataRow(body) => {
            // The buffer holds each column as a length prefix and its bytes.
            let text = String::from_utf8_lossy(&body.buffer()[4..]).to_string();
            Some(Seen::Row(text))
        }
        Message::CommandComplete(body) => Some(Seen::Done(body.tag().unwrap().to_string())),
        _ => None,
    }
}

/// A query whose owner reads its results to the end.
fn query(inner: &Rc<Inner>, sql: &'static [u8]) -> Driven<Vec<Seen>> {
    let inner = inner.clone();
    Driven::new(async move {
        let mut seen = Vec::new();
        let mut ticket = match inner
            .send(TicketKind::Extended, |buf| {
                buf.extend_from_slice(sql);
                Ok(())
            })
            .await
        {
            Ok(ticket) => ticket,
            Err(_) => return vec![Seen::Closed],
        };
        loop {
            match ticket.next().await {
                Ok(Message::ReadyForQuery(_)) => return seen,
                Ok(message) => seen.extend(message_to_seen(message)),
                Err(e) => {
                    match e.code() {
                        Some(code) => seen.push(Seen::Failed(code.code().to_string())),
                        None => seen.push(Seen::Closed),
                    }
                    return seen;
                }
            }
        }
    })
}

fn rows(rows: &[&str]) -> Vec<Seen> {
    let mut out: Vec<Seen> = rows.iter().map(|r| Seen::Row(r.to_string())).collect();
    out.push(Seen::Done("SELECT".to_string()));
    out
}

// ---- routing ----

#[test]
fn single_ticket_gets_messages_then_ready() {
    let (inner, server) = conn();
    let mut a = query(&inner, b"A");
    assert!(!a.poll());
    assert_eq!(server.written(), b"A");
    server.push(&reply(&["x", "y"]));
    assert!(a.woken());
    assert!(a.poll());
    assert_eq!(a.take(), rows(&["x", "y"]));
}

#[test]
fn pipelined_tickets_are_routed_in_fifo_order() {
    let (inner, server) = conn();
    let mut a = query(&inner, b"A");
    let mut b = query(&inner, b"B");
    assert!(!a.poll());
    assert!(!b.poll());

    server.push(&reply(&["from a"]));
    server.push_silently(&reply(&["from b"]));

    // B is polled first, so B does the reading, and must hand A's rows to A.
    assert!(b.poll());
    assert_eq!(b.take(), rows(&["from b"]));
    assert!(a.woken());
    assert!(a.poll());
    assert_eq!(a.take(), rows(&["from a"]));
}

#[test]
fn first_poll_order_is_pipeline_order() {
    let (inner, server) = conn();
    let mut a = query(&inner, b"A");
    let mut b = query(&inner, b"B");
    assert!(!b.poll());
    assert!(!a.poll());
    assert_eq!(server.written(), b"BA");
}

#[test]
fn leftover_bytes_are_routed_before_the_socket_is_read() {
    let (inner, server) = conn_with_leftover(&parameter_status("TimeZone", "UTC"));
    assert_eq!(inner.parameter("TimeZone"), None);
    let mut a = query(&inner, b"A");
    assert!(!a.poll());
    assert_eq!(inner.parameter("TimeZone").as_deref(), Some("UTC"));
    assert_eq!(server.incoming_len(), 0);
}

// ---- the deferred flush ----

#[test]
fn queries_polled_in_one_tick_go_out_in_one_write() {
    let (inner, server) = conn();
    let mut a = query(&inner, b"A");
    let mut b = query(&inner, b"B");
    let mut c = query(&inner, b"C");
    assert!(!a.poll_only());
    assert!(!b.poll_only());
    assert!(!c.poll_only());
    assert_eq!(
        server.written(),
        b"A",
        "the first query on an idle connection goes out at once"
    );
    assert_eq!(server.write_count(), 1);
    assert_eq!(scripted::run_deferred(), 1, "one flusher for the batch");
    assert_eq!(server.written(), b"ABC");
    assert_eq!(server.write_count(), 2, "B and C in one write");
    server.push(&reply(&["a"]));
    server.push_silently(&reply(&["b"]));
    server.push_silently(&reply(&["c"]));
    assert!(a.poll());
    assert!(b.poll());
    assert!(c.poll());
}

#[test]
fn a_single_query_on_an_idle_connection_is_not_deferred() {
    let (inner, server) = conn();
    let mut a = query(&inner, b"A");
    assert!(!a.poll_only());
    assert_eq!(server.written(), b"A");
    assert_eq!(scripted::run_deferred(), 0);
}

#[test]
fn a_query_behind_only_a_close_is_not_deferred() {
    // The statement of the previous query was dropped: its Close is queued, unsent,
    // and the connection counts as idle. The next query still goes out at once.
    let (inner, server) = conn();
    inner.send_close(|buf| buf.extend_from_slice(b"CLOSE"));
    assert!(inner.is_reusable());
    let mut a = query(&inner, b"A");
    assert!(!a.poll_only());
    assert_eq!(server.written(), b"CLOSEA", "Close and query in one write");
    assert_eq!(server.write_count(), 1);
    assert_eq!(
        scripted::run_deferred(),
        0,
        "no flusher for an idle connection"
    );
}

#[test]
fn polls_while_a_flush_is_deferred_still_read() {
    let (inner, server) = conn();
    let mut a = query(&inner, b"A");
    let mut b = query(&inner, b"B");
    assert!(!a.poll_only());
    assert!(!b.poll_only());
    server.push(&reply(&["a"]));
    assert!(
        a.poll_only(),
        "A's reply is routed although B's flush is deferred"
    );
    assert_eq!(server.written(), b"A");
    assert_eq!(scripted::run_deferred(), 1);
    assert_eq!(server.written(), b"AB");
}

#[test]
fn deferred_flush_survives_the_owner_leaving() {
    let (inner, server) = conn();
    let mut a = query(&inner, b"A");
    let mut b = query(&inner, b"B");
    assert!(!a.poll_only());
    assert!(!b.poll_only());
    b.cancel();
    assert_eq!(scripted::run_deferred(), 1);
    assert_eq!(
        server.written(),
        b"AB",
        "B was sent; its reply will be discarded"
    );
    assert!(!inner.state.borrow().flush_deferred);
}

#[test]
fn control_messages_ride_the_deferred_flush() {
    let (inner, server) = conn();
    let mut a = query(&inner, b"A");
    let mut b = query(&inner, b"B");
    assert!(!a.poll_only());
    assert!(!b.poll_only());
    inner.send_control(|buf| buf.extend_from_slice(b"X"));
    assert_eq!(server.written(), b"A");
    assert_eq!(scripted::run_deferred(), 1);
    assert_eq!(server.written(), b"ABX");
    assert_eq!(server.write_count(), 2);
}

#[test]
fn flusher_after_the_connection_is_gone_does_nothing() {
    let (inner, server) = conn();
    let mut a = query(&inner, b"A");
    let mut b = query(&inner, b"B");
    assert!(!a.poll_only());
    assert!(!b.poll_only());
    a.cancel();
    b.cancel();
    drop(inner);
    assert_eq!(
        scripted::run_deferred(),
        1,
        "the closure runs and finds nothing"
    );
    assert_eq!(server.written(), b"A");
}

#[test]
fn a_deferred_connection_is_not_quiescent() {
    let (inner, _server) = conn();
    let mut a = query(&inner, b"A");
    let mut b = query(&inner, b"B");
    assert!(!a.poll_only());
    assert!(!b.poll_only());
    assert!(!inner.is_quiescent());
    assert!(!inner.is_reusable());
}

#[test]
fn error_in_one_ticket_leaves_neighbour_intact() {
    let (inner, server) = conn();
    let mut a = query(&inner, b"A");
    let mut b = query(&inner, b"B");
    a.poll();
    b.poll();
    let mut replies = error_response("42601");
    replies.extend_from_slice(&ready(b'I'));
    replies.extend_from_slice(&reply(&["fine"]));
    server.push(&replies);
    assert!(a.poll());
    assert!(b.poll());
    assert_eq!(a.take(), [Seen::Failed("42601".to_string())]);
    assert_eq!(b.take(), rows(&["fine"]));
}

#[test]
fn dropped_future_discards_its_responses_only() {
    let (inner, server) = conn();
    let mut a = query(&inner, b"A");
    let mut b = query(&inner, b"B");
    a.poll();
    b.poll();
    a.cancel();

    let mut replies = reply(&["for nobody"]);
    replies.extend_from_slice(&reply(&["for b"]));
    server.push(&replies);

    assert!(b.poll());
    assert_eq!(b.take(), rows(&["for b"]));
    assert_eq!(inner.discarded_bytes(), reply(&["for nobody"]).len());
}

#[test]
fn encode_failure_leaves_stream_clean() {
    let (inner, server) = conn();
    let attempt = inner.clone();
    let mut failing = Driven::new(async move {
        let result = attempt
            .send(TicketKind::Extended, |buf| {
                buf.extend_from_slice(b"half a mess");
                Err(Error::closed())
            })
            .await;
        result.is_err()
    });
    assert!(failing.poll());
    assert!(failing.take(), "send should report the failure");
    assert!(!inner.has_live_tickets());

    let mut next = query(&inner, b"next");
    next.poll();
    assert_eq!(server.written(), b"next");
}

#[test]
fn encode_panic_leaves_stream_clean() {
    let (inner, server) = conn();
    let attempt = inner.clone();
    let mut panicking = Driven::new(async move {
        let _ = attempt
            .send(TicketKind::Extended, |buf| {
                buf.extend_from_slice(b"half a mess");
                panic!("user ToSql panicked");
            })
            .await;
    });
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| panicking.poll()));
    assert!(result.is_err());

    let mut next = query(&inner, b"next");
    next.poll();
    assert_eq!(server.written(), b"next");
}

#[test]
fn connection_failure_errors_every_waiter() {
    let (inner, server) = conn();
    let mut a = query(&inner, b"A");
    let mut b = query(&inner, b"B");
    let mut c = query(&inner, b"C");
    a.poll();
    b.poll();
    c.poll();

    server.push_silently(&data_row("partial for a"));
    server.close();

    // Only A runs: B and C must learn of the failure and be woken.
    assert!(a.woken());
    assert!(a.poll());
    assert_eq!(
        a.take(),
        [Seen::Row("partial for a".to_string()), Seen::Closed]
    );
    assert!(b.woken());
    assert!(c.woken());
    assert!(b.poll());
    assert!(c.poll());
    assert_eq!(b.take(), [Seen::Closed]);
    assert_eq!(c.take(), [Seen::Closed]);

    assert!(inner.is_closed());
    let mut later = query(&inner, b"later");
    assert!(later.poll());
    assert_eq!(later.take(), [Seen::Closed]);
}

#[test]
fn notices_and_parameter_status_are_absorbed_anywhere() {
    let notices: Arc<Mutex<Vec<String>>> = Arc::default();
    let sink = notices.clone();
    let (inner, server) = conn_with(Arc::new(move |notice: DbError| {
        sink.lock().unwrap().push(notice.message().to_string());
    }));
    let mut a = query(&inner, b"A");
    a.poll();

    let mut replies = data_row("one");
    replies.extend_from_slice(&notice());
    replies.extend_from_slice(&data_row("two"));
    replies.extend_from_slice(&parameter_status("TimeZone", "UTC"));
    replies.extend_from_slice(&command_complete("SELECT"));
    replies.extend_from_slice(&ready(b'I'));
    server.push(&replies);

    assert!(a.poll());
    assert_eq!(a.take(), rows(&["one", "two"]));
    assert_eq!(*notices.lock().unwrap(), ["boom"]);
    assert_eq!(inner.parameter("TimeZone").as_deref(), Some("UTC"));
}

#[test]
fn prepare_dropped_after_parse_closes_statement_later() {
    let (inner, server) = conn();
    let owner = inner.clone();
    let mut prepare = Driven::new(async move {
        let mut ticket = owner
            .send(TicketKind::Extended, |buf| {
                buf.extend_from_slice(b"PARSE");
                Ok(())
            })
            .await
            .unwrap();
        ticket.close_statement_if_discarded("s1".to_string());
        ticket.next().await.map(|_| ()).unwrap();
    });
    prepare.poll();
    prepare.cancel();
    assert_eq!(server.written(), b"PARSE");

    // Keep a query in flight so something drives the connection.
    let mut watcher = query(&inner, b"Q");
    watcher.poll();

    let mut replies = ready(b'I');
    replies.extend_from_slice(&reply(&["watching"]));
    server.push(&replies);
    assert!(watcher.poll());
    assert_eq!(watcher.take(), rows(&["watching"]));

    let written = server.written();
    assert!(
        written.windows(3).any(|w| w == b"s1\0"),
        "Close for the statement should have been written: {written:?}"
    );
}

#[test]
fn prepare_adopted_by_a_statement_sends_no_close() {
    let (inner, server) = conn();
    let owner = inner.clone();
    let mut prepare = Driven::new(async move {
        let mut ticket = owner
            .send(TicketKind::Extended, |buf| {
                buf.extend_from_slice(b"PARSE");
                Ok(())
            })
            .await
            .unwrap();
        ticket.close_statement_if_discarded("s1".to_string());
        ticket.next().await.map(|_| ()).unwrap();
        ticket.statement_adopted();
    });
    prepare.poll();
    server.push(&ready(b'I'));
    assert!(prepare.poll());
    assert_eq!(server.written(), b"PARSE");
    assert!(inner.is_quiescent());
}

#[test]
fn budget_exhaustion_yields() {
    let (inner, server) = conn();
    let mut a = query(&inner, b"A");
    let mut b = query(&inner, b"B");
    a.poll();
    b.poll();
    a.cancel();

    // A's huge discarded result, all readable at once. Nobody may process all of it
    // in one poll, or the shard stalls.
    let mut big = Vec::new();
    for _ in 0..10_000 {
        big.extend_from_slice(&data_row("r"));
    }
    big.extend_from_slice(&command_complete("SELECT"));
    big.extend_from_slice(&ready(b'I'));
    big.extend_from_slice(&reply(&["for b"]));
    server.push(&big);

    assert!(!b.poll(), "one poll must not chew through everything");
    assert!(b.woken(), "exhausted budget must leave the future runnable");
    let mut polls = 1;
    while !b.done() {
        assert!(b.woken(), "must stay runnable until done");
        b.poll();
        polls += 1;
    }
    assert!(polls > 10, "only {polls} polls for 10000 messages");
    assert_eq!(b.take(), rows(&["for b"]));
}

// ---- waking ----

#[test]
fn caller_waker_never_reaches_transport() {
    let (inner, server) = conn();
    let mut a = query(&inner, b"A");
    a.poll();
    let on_socket = server.read_waker().expect("socket should have a waker");
    assert!(on_socket.will_wake(&inner.conn_waker));
    assert!(!on_socket.will_wake(&a.waker()));
}

#[test]
fn pending_but_unpolled_future_cannot_starve_others() {
    // Whichever polled last holds the socket registration in a naive design, so try
    // the held future in both positions.
    for hold_last_poller in [true, false] {
        let (inner, server) = conn();
        let mut first = query(&inner, b"1");
        let mut second = query(&inner, b"2");
        first.poll();
        second.poll();

        let mut replies = reply(&["first row"]);
        replies.extend_from_slice(&reply(&["second row"]));
        server.push(&replies);

        // The other future stays alive but is never polled again.
        let (runner, expected) = if hold_last_poller {
            (&mut first, rows(&["first row"]))
        } else {
            (&mut second, rows(&["second row"]))
        };
        assert!(
            runner.woken(),
            "the socket must wake it (hold_last_poller={hold_last_poller})"
        );
        assert!(runner.poll());
        assert_eq!(runner.take(), expected);
    }
}

#[test]
fn completion_of_last_poller_does_not_strand_waiters() {
    let (inner, server) = conn();
    let mut a = query(&inner, b"A");
    let mut b = query(&inner, b"B");
    a.poll();
    b.poll();
    a.poll(); // A polled last, so A's poll left the latest registration on the socket.

    // A's reply arrives alone, and A finishes.
    server.push(&reply(&["a row"]));
    assert!(a.poll());
    assert_eq!(a.take(), rows(&["a row"]));

    // Nobody polls in between. B's reply must still reach B.
    if b.woken() {
        assert!(!b.poll());
    }
    server.push(&reply(&["b row"]));
    assert!(b.woken(), "b must not be stranded when a finished");
    assert!(b.poll());
    assert_eq!(b.take(), rows(&["b row"]));
}

#[test]
fn inline_wake_during_read_is_not_lost() {
    // rustls may wake inline while being polled. That must not be lost or panic on a
    // reentrant borrow.
    let (inner, _server) = conn();
    let waker = inner.conn_waker.clone();
    let state = inner.state.borrow_mut();
    waker.wake_by_ref();
    assert!(inner.woken.get());
    drop(state);
}

/// Runs queries to completion, polling only those whose wakers fired, feeding the
/// server's bytes in tiny pieces. Returns false if progress stopped.
fn run_to_completion(queries: &mut [&mut Driven<Vec<Seen>>], server: &ScriptHandle) -> bool {
    for _ in 0..200_000 {
        if queries.iter().all(|q| q.done()) {
            return true;
        }
        let mut progressed = false;
        for q in queries.iter_mut() {
            if !q.done() && q.woken() {
                q.poll();
                progressed = true;
            }
        }
        if !progressed {
            server.grant_read();
            if !queries.iter().any(|q| !q.done() && q.woken()) {
                return false;
            }
        }
    }
    false
}

#[test]
fn cancel_at_every_poll_point() {
    let replies: [&[&str]; 3] = [&["a1", "a2"], &["b1"], &["c1", "c2", "c3"]];
    let mut all_replies = Vec::new();
    for reply_rows in replies {
        all_replies.extend_from_slice(&reply(reply_rows));
    }

    let total_polls = 400;
    for victim in 0..3 {
        for cancel_after in 0..total_polls {
            let (inner, server) = conn();
            server.limit_reads(0, 3);
            server.push_silently(&all_replies);

            let mut queries = [
                query(&inner, b"A"),
                query(&inner, b"B"),
                query(&inner, b"C"),
            ];
            for q in &mut queries {
                q.poll();
            }

            // Step until the victim has been polled `cancel_after` times, then drop it.
            for _ in 0..100_000 {
                if queries[victim].done() || queries[victim].polls > cancel_after {
                    break;
                }
                server.grant_read();
                for q in &mut queries {
                    if !q.done() && q.woken() {
                        q.poll();
                    }
                }
            }
            let finished_early = queries[victim].done();
            queries[victim].cancel();

            let [a, b, c] = &mut queries;
            assert!(
                run_to_completion(&mut [&mut *a, &mut *b, &mut *c], &server),
                "hung: victim {victim}, cancel after {cancel_after}"
            );

            for (i, q) in queries.iter_mut().enumerate() {
                if i == victim {
                    continue;
                }
                assert_eq!(
                    q.take(),
                    rows(replies[i]),
                    "survivor {i}, victim {victim}, cancel after {cancel_after}"
                );
            }

            // The connection must still work, with nothing left over.
            let mut d = query(&inner, b"D");
            d.poll();
            server.push_silently(&reply(&["d1"]));
            assert!(
                run_to_completion(&mut [&mut d], &server),
                "follow-up hung: victim {victim}, cancel after {cancel_after}"
            );
            assert_eq!(d.take(), rows(&["d1"]));

            if finished_early {
                break;
            }
        }
    }
}

#[test]
fn nothing_remains_after_every_ticket_finishes() {
    let (inner, server) = conn();
    let mut a = query(&inner, b"A");
    a.poll();
    assert!(!inner.is_quiescent());
    server.push(&reply(&["x"]));
    assert!(a.poll());
    assert!(inner.is_quiescent());
    assert_eq!(inner.status(), TxStatus::Idle);
}

#[test]
fn transaction_status_is_tracked() {
    let (inner, server) = conn();
    let mut a = query(&inner, b"A");
    a.poll();
    let mut replies = command_complete("BEGIN");
    replies.extend_from_slice(&ready(b'T'));
    server.push(&replies);
    assert!(a.poll());
    assert_eq!(inner.status(), TxStatus::InTransaction);
    assert!(!inner.is_quiescent());
}

#[test]
fn control_message_needs_no_owner_and_wakes_a_waiter_to_send_it() {
    let (inner, server) = conn();
    let mut a = query(&inner, b"A");
    a.poll();
    inner.send_control(|buf| buf.extend_from_slice(b"CTRL"));
    assert!(a.woken(), "a waiter must wake to flush control bytes");
    a.poll();
    assert_eq!(server.written(), b"ACTRL");

    let mut replies = reply(&["for a"]);
    replies.extend_from_slice(&ready(b'I'));
    server.push(&replies);
    assert!(a.poll());
    assert_eq!(a.take(), rows(&["for a"]));
}

#[test]
fn poll_drive_finishes_when_nothing_remains() {
    let (inner, server) = conn();
    let mut a = query(&inner, b"A");
    a.poll();
    a.cancel();
    let drained = inner.clone();
    let mut drive = Driven::new(async move {
        std::future::poll_fn(|cx| drained.poll_drive(cx))
            .await
            .is_ok()
    });
    assert!(!drive.poll());
    server.push(&reply(&["unwanted"]));
    assert!(drive.woken());
    assert!(drive.poll());
    assert!(drive.take());
    assert!(inner.is_quiescent());
}

#[test]
fn leftover_bytes_from_startup_are_read_first() {
    let (stream, server) = pair();
    let startup = Startup {
        parameters: HashMap::from([("server_version".to_string(), "18".to_string())]),
        process_id: 1,
        secret_key: 2,
    };
    let leftover = BytesMut::from(&parameter_status("a", "b")[..]);
    let inner = Inner::new(
        Transport::Tcp(stream),
        leftover,
        startup,
        limits(),
        ScriptedRuntime(server),
        Arc::new(|_| {}),
    );
    let mut a = query(&inner, b"A");
    a.poll();
    assert_eq!(inner.parameter("a").as_deref(), Some("b"));
    assert_eq!(inner.parameter("server_version").as_deref(), Some("18"));
}

#[test]
fn inner_deregisters_its_waker_on_drop() {
    let (inner, _server) = conn();
    let waker = inner.conn_waker.clone();
    drop(inner);
    // A wake after the connection is gone must do nothing.
    waker.wake();
}

// ---- limits ----

fn conn_depth(depth: usize) -> (Rc<Inner>, ScriptHandle) {
    conn_limited(
        Arc::new(|_| {}),
        Limits {
            max_pipeline_depth: depth,
            ..limits()
        },
    )
}

#[test]
fn depth_limit_waits_in_fifo_order() {
    let (inner, server) = conn_depth(2);
    let (mut a, mut b, mut c, mut d) = (
        query(&inner, b"A"),
        query(&inner, b"B"),
        query(&inner, b"C"),
        query(&inner, b"D"),
    );
    a.poll();
    b.poll();
    c.poll();
    d.poll();
    assert_eq!(server.written(), b"AB");

    // D is polled first, yet C was first in line.
    server.push(&reply(&["a"]));
    d.poll();
    assert_eq!(server.written(), b"AB", "D must not jump ahead of C");
    assert!(c.woken(), "C is next and must be woken");
    c.poll();
    assert_eq!(server.written(), b"ABC");
    assert!(a.poll());
    assert_eq!(a.take(), rows(&["a"]));
}

#[test]
fn depth_one_runs_serially_with_same_api() {
    let (inner, server) = conn_depth(1);
    let mut a = query(&inner, b"A");
    let mut b = query(&inner, b"B");
    a.poll();
    b.poll();
    assert_eq!(server.written(), b"A");

    server.push(&reply(&["a"]));
    assert!(a.poll());
    assert_eq!(a.take(), rows(&["a"]));
    assert!(b.woken());
    b.poll();
    assert_eq!(server.written(), b"AB");

    server.push(&reply(&["b"]));
    assert!(b.poll());
    assert_eq!(b.take(), rows(&["b"]));
}

#[test]
fn cancelled_admission_wakes_next_waiter() {
    let (inner, server) = conn_depth(1);
    let mut a = query(&inner, b"A");
    let mut b = query(&inner, b"B");
    let mut c = query(&inner, b"C");
    a.poll();
    b.poll();
    c.poll();

    // B is first in line. If it leaves, C must not wait on a turn nobody will take.
    server.push(&reply(&["a"]));
    a.poll();
    b.cancel();
    assert!(c.woken());
    c.poll();
    assert_eq!(server.written(), b"AC");
}

#[test]
fn a_waiting_query_drives_the_connection_itself() {
    // Nobody but the waiting query is left to read. It must not depend on anyone else.
    let (inner, server) = conn_depth(1);
    let mut a = query(&inner, b"A");
    let mut b = query(&inner, b"B");
    a.poll();
    b.poll();
    a.cancel();

    server.push(&reply(&["unwanted"]));
    assert!(b.woken());
    b.poll();
    assert_eq!(server.written(), b"AB");
}

#[test]
fn write_buffer_limit_applies_backpressure_and_reads_meanwhile() {
    let (inner, server) = conn_limited(
        Arc::new(|_| {}),
        Limits {
            max_write_buffer_bytes: 4,
            ..limits()
        },
    );
    server.block_writes();
    let mut a = query(&inner, b"AAAA");
    let mut b = query(&inner, b"BBBB");
    a.poll();
    b.poll();
    assert_eq!(server.written(), b"", "the socket takes nothing yet");

    // Writes are stuck, but the server's reply must still be read.
    server.push(&reply(&["early"]));
    assert!(a.poll());
    assert_eq!(a.take(), rows(&["early"]));

    server.grant_writes(4);
    assert!(b.woken());
    b.poll();
    assert_eq!(server.written(), b"AAAABBBB");
}

// ---- unread streams ----

fn conn_capped(cap: usize) -> (Rc<Inner>, ScriptHandle) {
    conn_limited(
        Arc::new(|_| {}),
        Limits {
            max_buffered_response_bytes: cap,
            ..limits()
        },
    )
}

/// A query that takes its ticket, reads `read` messages, then holds still forever.
fn stalled_stream(inner: &Rc<Inner>, read: usize) -> Driven<Vec<Seen>> {
    let inner = inner.clone();
    Driven::new(async move {
        let mut ticket = inner
            .send(TicketKind::Extended, |buf| {
                buf.extend_from_slice(b"STREAM");
                Ok(())
            })
            .await
            .unwrap();
        for _ in 0..read {
            ticket.next().await.unwrap();
        }
        std::future::pending::<()>().await;
        vec![]
    })
}

/// A query that reports whether it failed because of an unread stream.
fn behind_stream(inner: &Rc<Inner>) -> Driven<bool> {
    let inner = inner.clone();
    Driven::new(async move {
        let result = async {
            let mut ticket = inner
                .send(TicketKind::Extended, |buf| {
                    buf.extend_from_slice(b"B");
                    Ok(())
                })
                .await?;
            loop {
                if let Message::ReadyForQuery(_) = ticket.next().await? {
                    return Ok::<_, Error>(());
                }
            }
        }
        .await;
        matches!(result, Err(e) if e.is_response_buffer_full())
    })
}

/// Gives the scheduler a turn, as awaiting anything else would.
async fn yield_once() {
    let mut done = false;
    std::future::poll_fn(|cx| {
        if done {
            Poll::Ready(())
        } else {
            done = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await
}

/// A query whose owner reads its results to the end, awaiting something else between
/// messages: one message per poll, as anyone writing rows somewhere would.
fn slow_query(inner: &Rc<Inner>, sql: &'static [u8]) -> Driven<Vec<Seen>> {
    let inner = inner.clone();
    Driven::new(async move {
        let mut seen = Vec::new();
        let mut ticket = inner
            .send(TicketKind::Extended, |buf| {
                buf.extend_from_slice(sql);
                Ok(())
            })
            .await
            .unwrap();
        loop {
            match ticket.next().await.unwrap() {
                Message::ReadyForQuery(_) => return seen,
                message => seen.extend(message_to_seen(message)),
            }
            yield_once().await;
        }
    })
}

/// Bytes held for owners who have not taken them yet.
fn queued_bytes(inner: &Inner) -> usize {
    let state = inner.state.borrow();
    state
        .tickets
        .iter()
        .flatten()
        .map(|ticket| ticket.queue.iter().map(BytesMut::len).sum::<usize>())
        .sum::<usize>()
        + state.read.len()
}

/// Polls until nothing wakes it any more, which must come soon and without finishing.
fn settle<T>(task: &mut Driven<T>) {
    assert!(!task.poll());
    let mut polls = 0;
    while task.woken() {
        polls += 1;
        assert!(polls < 100, "spinning");
        assert!(!task.poll());
    }
}

fn rows_of(size: usize, count: usize) -> Vec<u8> {
    rows_tagged(size, count, "SELECT")
}

/// Rows, then `CommandComplete` with `tag`, then `ReadyForQuery`.
fn rows_tagged(size: usize, count: usize, tag: &str) -> Vec<u8> {
    let row = "x".repeat(size);
    let mut out = Vec::new();
    for _ in 0..count {
        out.extend_from_slice(&data_row(&row));
    }
    out.extend_from_slice(&command_complete(tag));
    out.extend_from_slice(&ready(b'I'));
    out
}

#[test]
fn unread_stream_fails_later_query_only_after_the_timeout() {
    let (inner, server) = conn_capped(1024);

    // A reads nothing at all, so nothing but B reads its rows.
    let reader = inner.clone();
    let mut a = Driven::new(async move {
        let mut ticket = reader
            .send(TicketKind::Extended, |buf| {
                buf.extend_from_slice(b"A");
                Ok(())
            })
            .await
            .unwrap();
        let mut seen = Vec::new();
        // Parks after its first look, then is left alone until told to continue.
        loop {
            match ticket.next().await.unwrap() {
                Message::ReadyForQuery(_) => return seen,
                message => seen.extend(message_to_seen(message)),
            }
        }
    });
    a.poll();
    let mut b = behind_stream(&inner);
    b.poll();

    // More than one read's worth, so that A's rows outrun the cap before they end.
    let mut replies = rows_of(100, 1000);
    replies.extend_from_slice(&reply(&["for b"]));
    server.push(&replies);

    // B stops at the cap and waits, holding no more than that for A.
    settle(&mut b);
    assert!(queued_bytes(&inner) < 1024 + READ_CHUNK);
    assert!(server.incoming_len() > 0, "B must stop reading");
    server.advance(TIMEOUT - Duration::from_millis(1));
    assert!(!b.woken(), "B must not fail before the timeout");

    // The timeout passes with A never looking, and B fails rather than waiting forever.
    server.advance(Duration::from_millis(1));
    assert!(b.woken());
    assert!(b.poll());
    assert!(b.take(), "B should fail with the buffer-full error");

    // A still gets every row, and B's discarded reply does not reach anyone.
    assert!(a.woken());
    while !a.poll() {
        assert!(a.woken());
    }
    assert_eq!(a.take().len(), 1001);

    let mut c = query(&inner, b"C");
    c.poll();
    server.push(&reply(&["for c"]));
    assert!(c.poll());
    assert_eq!(c.take(), rows(&["for c"]));
}

#[test]
fn a_stream_read_slowly_only_slows_its_neighbour() {
    let (inner, server) = conn_capped(1024);
    let mut a = slow_query(&inner, b"A");
    let mut b = behind_stream(&inner);
    a.poll();
    b.poll();

    // Far more than the cap, all readable at once. B's reply comes separately, later.
    server.push(&rows_of(1000, 6000));

    // Each task runs only when woken, and time passes, as on a real shard.
    let mut peak = 0;
    let mut a_done_at = None;
    let mut rounds = 0;
    while !(a.done() && b.done()) {
        rounds += 1;
        assert!(rounds < 100_000, "stuck");
        server.advance(Duration::from_millis(1));
        if !a.done() && a.woken() && a.poll() {
            a_done_at = Some(rounds);
            server.push(&reply(&["for b"]));
        }
        if !b.done() && b.woken() {
            b.poll();
        }
        peak = peak.max(queued_bytes(&inner));
    }
    assert_eq!(a.take().len(), 6001);
    assert!(!b.take(), "B must not be told A is not reading");
    assert!(
        peak <= 1024 + READ_CHUNK,
        "{peak} bytes were held for A, with a cap of 1024"
    );
    // And B is told the moment A is done, rather than when its own wait runs out.
    assert!(
        rounds <= a_done_at.unwrap() + 2,
        "B finished {rounds}, A {a_done_at:?}"
    );
}

#[test]
fn a_neighbour_reads_on_once_the_owner_has_taken_its_rows() {
    let (inner, server) = conn_capped(3000);
    let mut a = slow_query(&inner, b"A");
    let mut b = behind_stream(&inner);
    a.poll();
    b.poll();

    // B reads one chunk for A, and holds it: over the cap now.
    let mut replies = rows_of(1000, 100);
    replies.extend_from_slice(&reply(&["for b"]));
    server.push(&replies);
    settle(&mut b);
    let left = server.incoming_len();
    assert!(left > 0);

    // A takes most of what was read for it, so B's next look can hold more for it.
    let mut polls = 0;
    while queued_bytes(&inner) >= 3000 {
        polls += 1;
        assert!(polls < 100);
        a.poll();
    }
    assert!(!b.poll());
    assert!(server.incoming_len() < left, "B must read on");
}

#[test]
fn each_row_the_owner_takes_restarts_the_timeout() {
    let (inner, server) = conn_capped(1024);
    let mut a = slow_query(&inner, b"A");
    let mut b = behind_stream(&inner);
    a.poll();
    b.poll();

    let mut replies = rows_of(1000, 100);
    replies.extend_from_slice(&reply(&["for b"]));
    server.push(&replies);

    settle(&mut b);
    server.advance(TIMEOUT - Duration::from_millis(1));

    // A takes one row. When B next looks, that restarts its wait.
    a.poll();
    server.advance(Duration::from_millis(1));
    assert!(b.woken());
    settle(&mut b);
    server.advance(TIMEOUT - Duration::from_millis(1));
    assert!(!b.woken(), "B must not fail while A keeps reading");

    server.advance(Duration::from_millis(1));
    assert!(b.woken());
    assert!(b.poll());
    assert!(b.take(), "B fails once A has read nothing for the timeout");
}

#[test]
fn admission_behind_an_unread_stream_fails_after_the_timeout() {
    let (inner, server) = conn_limited(
        Arc::new(|_| {}),
        Limits {
            max_pipeline_depth: 1,
            max_buffered_response_bytes: 1024,
            ..limits()
        },
    );
    let mut a = stalled_stream(&inner, 0);
    a.poll();
    let mut b = behind_stream(&inner);
    let mut c = behind_stream(&inner);
    b.poll();
    c.poll();
    assert_eq!(server.written(), b"STREAM", "B and C wait for a turn");

    server.push(&rows_of(1000, 100));
    assert!(!b.poll());
    assert!(!c.poll());
    server.advance(TIMEOUT - Duration::from_millis(1));
    assert!(!b.woken() && !c.woken());

    server.advance(Duration::from_millis(1));
    let mut polls = 0;
    while !(b.done() && c.done()) {
        polls += 1;
        assert!(polls < 100);
        assert!(b.done() || b.woken() || c.woken(), "both parked");
        if b.woken() && !b.done() {
            b.poll();
        }
        if c.woken() && !c.done() {
            c.poll();
        }
    }
    assert!(b.take());
    assert!(c.take());
    assert_eq!(server.written(), b"STREAM", "neither was ever sent");
    drop(a);
}

#[test]
fn a_poll_that_only_gives_way_counts_as_the_owner_looking() {
    let (inner, server) = conn();
    let mut a = slow_query(&inner, b"A");
    a.poll();
    server.push(&rows_of(1, 300));

    // One row per poll, so after `READY_BUDGET` of them the next poll takes nothing and
    // only gives way. The owner is there all the same.
    for _ in 0..READY_BUDGET {
        a.poll();
    }
    let before = inner.owner_looks();
    assert!(!a.poll());
    assert!(inner.owner_looks() > before);
}

#[test]
fn close_discards_a_forgotten_stream_over_the_cap() {
    let (inner, server) = conn_capped(1024);
    let leaker = inner.clone();
    let mut a = Driven::new(async move {
        let ticket = leaker
            .send(TicketKind::Extended, |buf| {
                buf.extend_from_slice(b"A");
                Ok(())
            })
            .await
            .unwrap();
        std::mem::forget(ticket);
    });
    assert!(a.poll());

    // Nobody can read that stream now, so closing must not wait for anyone to.
    let closer = inner.clone();
    let mut c = Driven::new(async move { closer.close().await });
    assert!(!c.poll());
    server.push(&rows_of(1000, 100));
    let mut polls = 0;
    while !c.done() {
        polls += 1;
        assert!(polls < 1000 && c.woken(), "close parked for good");
        c.poll();
    }
    c.take().unwrap();
    assert!(server.written().ends_with(&framed(b'X', &[])));
}

#[test]
fn a_copy_sending_many_chunks_gives_way_to_other_tasks() {
    let (inner, server) = conn();
    let copier = inner.clone();
    let mut copy = Driven::new(async move {
        let mut ticket = copier
            .send(TicketKind::CopyIn, |buf| {
                buf.extend_from_slice(b"BIND");
                Ok(())
            })
            .await
            .unwrap();
        ticket.next().await.unwrap();
        for _ in 0..2000 {
            std::future::poll_fn(|cx| ticket.poll_copy_ready(cx))
                .await
                .unwrap();
            ticket.append_copy(&b"chunk"[..]).unwrap();
        }
    });
    copy.poll();
    server.push(&copy_in_response());

    // The socket takes everything, so nothing stops it but a budget.
    let mut polls = 0;
    while !copy.poll() {
        polls += 1;
        assert!(copy.woken(), "it must stay runnable while it gives way");
    }
    assert!(
        polls >= 2000 / READY_BUDGET,
        "only {polls} polls for 2000 chunks"
    );
}

#[test]
fn encoding_a_query_may_look_at_the_connection() {
    let (inner, server) = conn();
    let sender = inner.clone();
    let mut a = Driven::new(async move {
        let conn = &sender;
        let mut ticket = conn
            .send(TicketKind::Extended, |buf| {
                // A `ToSql` with a reference to the client, say.
                assert!(!conn.is_closed());
                buf.extend_from_slice(b"A");
                Ok(())
            })
            .await
            .unwrap();
        ticket.next().await.unwrap();
    });
    assert!(!a.poll());
    assert_eq!(server.written(), b"A");
}

#[test]
fn admission_stays_runnable_after_a_poll_that_ran_out_of_budget() {
    let (inner, server) = conn_depth(1);
    let mut a = query(&inner, b"A");
    let mut b = query(&inner, b"B");
    a.poll();
    b.poll();

    // B, waiting for a turn, reads more of A's result than one poll may route.
    server.push(&rows_of(1, 300));
    assert!(!b.poll());
    assert!(
        b.woken(),
        "there is more to route, and B must come back for it"
    );
}

/// A query ahead of a copy, with the write buffer full, so the copy waits for room.
fn copy_waiting_for_room(inner: &Rc<Inner>) -> (Driven<Vec<Seen>>, Driven<()>) {
    let mut a = query(inner, b"AA");
    a.poll();
    let copier = inner.clone();
    let mut copy = Driven::new(async move {
        let mut ticket = copier
            .send(TicketKind::CopyIn, |buf| {
                buf.extend_from_slice(b"CC");
                Ok(())
            })
            .await
            .unwrap();
        std::future::poll_fn(|cx| ticket.poll_copy_ready(cx))
            .await
            .unwrap();
        std::future::poll_fn(|cx| ticket.poll_copy_flushed(cx))
            .await
            .unwrap();
    });
    assert!(!copy.poll());
    (a, copy)
}

#[test]
fn copy_waiting_for_room_stays_runnable_after_a_poll_that_ran_out_of_budget() {
    let (inner, server) = conn_limited(
        Arc::new(|_| {}),
        Limits {
            max_write_buffer_bytes: 4,
            ..limits()
        },
    );
    server.block_writes();
    let (_a, mut copy) = copy_waiting_for_room(&inner);
    server.push(&rows_of(1, 300));
    assert!(!copy.poll());
    assert!(copy.woken(), "there is more to route");
}

#[test]
fn copy_waiting_for_flush_stays_runnable_after_a_poll_that_ran_out_of_budget() {
    let (inner, server) = conn_limited(
        Arc::new(|_| {}),
        Limits {
            max_write_buffer_bytes: 1024,
            ..limits()
        },
    );
    server.block_writes();
    let (_a, mut copy) = copy_waiting_for_room(&inner);
    // Room, but nothing flushed: the copy waits for the flush now.
    assert!(!copy.poll());
    server.push(&rows_of(1, 300));
    assert!(!copy.poll());
    assert!(copy.woken(), "there is more to route");
}

#[test]
fn drive_stays_runnable_after_a_poll_that_ran_out_of_budget() {
    let (inner, server) = conn();
    let mut a = query(&inner, b"A");
    a.poll();
    a.cancel();
    server.push(&rows_of(1, 300));
    let driver = inner.clone();
    let mut drive = Driven::new(async move {
        std::future::poll_fn(|cx| driver.poll_drive(cx))
            .await
            .unwrap();
    });
    assert!(!drive.poll());
    assert!(drive.woken(), "there is more to route");
}

#[test]
fn a_query_taking_its_turn_lets_the_next_in_line_check_for_one_too() {
    let (inner, server) = conn_depth(2);
    let (mut a, mut b, mut c, mut d) = (
        query(&inner, b"A"),
        query(&inner, b"B"),
        query(&inner, b"C"),
        query(&inner, b"D"),
    );
    a.poll();
    b.poll();
    c.poll();
    d.poll();

    // Both finish, so there is room for both C and D. Finishing wakes the front of the
    // line only, so C must pass the word on when it takes its turn. The socket is stuck,
    // or sending C's query would wake D as a side effect.
    let mut replies = reply(&["a"]);
    replies.extend_from_slice(&reply(&["b"]));
    server.push(&replies);
    assert!(a.poll());
    assert!(b.poll());
    assert!(!d.poll(), "C is ahead of D");
    server.block_writes();
    assert!(c.woken());
    c.poll();
    assert!(d.woken(), "D has room now and nobody else will tell it");
    d.poll();
    server.grant_writes(2);
    c.poll();
    assert_eq!(server.written(), b"ABCD");
}

/// A query that never reads, whose owner sets `ignores_cap` to whatever the switch says
/// each time it is polled with the switch set.
fn switchable_stream(inner: &Rc<Inner>) -> (Driven<()>, Rc<std::cell::Cell<Option<bool>>>) {
    let switch = Rc::new(std::cell::Cell::new(None));
    let seen = switch.clone();
    let reader = inner.clone();
    let task = Driven::new(async move {
        let mut ticket = reader
            .send(TicketKind::Extended, |buf| {
                buf.extend_from_slice(b"A");
                Ok(())
            })
            .await
            .unwrap();
        std::future::poll_fn(|_| {
            if let Some(ignores) = seen.take() {
                ticket.set_ignores_cap(ignores);
            }
            Poll::<()>::Pending
        })
        .await;
    });
    (task, switch)
}

fn rows_only(count: usize) -> Vec<u8> {
    let row = "x".repeat(1000);
    let mut out = Vec::new();
    for _ in 0..count {
        out.extend_from_slice(&data_row(&row));
    }
    out
}

#[test]
fn cap_applies_again_once_a_stream_stops_ignoring_it() {
    let (inner, server) = conn_capped(1024);
    let (mut a, switch) = switchable_stream(&inner);
    switch.set(Some(true));
    a.poll();
    let mut b = behind_stream(&inner);
    b.poll();

    // While A is waiting on something else, B may read any amount for it.
    server.push(&rows_only(100));
    assert!(!b.poll());
    assert!(server.incoming_len() == 0, "B reads everything for A");

    // A no longer waits on anything, so from now on B holds no more than the cap for it.
    switch.set(Some(false));
    a.poll();
    server.push(&rows_only(100));
    assert!(!b.poll());
    assert!(server.incoming_len() > 0, "B must stop at the cap");
    server.advance(TIMEOUT);
    assert!(b.woken());
    assert!(b.poll());
    assert!(b.take());
}

#[test]
fn a_waiter_is_told_when_the_stream_ahead_stops_being_limited() {
    let (inner, server) = conn_capped(1024);
    let (mut a, switch) = switchable_stream(&inner);
    a.poll();
    let mut b = behind_stream(&inner);
    b.poll();
    server.push(&rows_only(100));
    settle(&mut b);
    assert!(server.incoming_len() > 0, "B waits at the cap");

    switch.set(Some(true));
    a.poll();
    assert!(b.woken(), "B may read on now, and nobody else will tell it");
    assert!(!b.poll());
    assert_eq!(server.incoming_len(), 0);
}

#[test]
fn a_waiter_is_told_when_the_stream_ahead_ends() {
    let (inner, server) = conn_capped(1024);
    let holder = inner.clone();
    let mut a = Driven::new(async move {
        let mut ticket = holder
            .send(TicketKind::Extended, |buf| {
                buf.extend_from_slice(b"A");
                Ok(())
            })
            .await
            .unwrap();
        loop {
            if let Message::ReadyForQuery(_) = ticket.next().await.unwrap() {
                break;
            }
            yield_once().await;
        }
        // Done reading, but keeps the stream around.
        std::future::pending::<()>().await;
    });
    a.poll();
    let mut b = behind_stream(&inner);
    b.poll();
    server.push(&rows_of(1000, 20));
    settle(&mut b);

    // A reads to the end. Nothing is left armed on the socket when it has.
    let mut polls = 0;
    while a.woken() {
        polls += 1;
        assert!(polls < 100);
        a.poll();
    }
    server.push(&reply(&["for b"]));
    assert!(b.woken(), "the stream ahead has ended, and B must be told");
    assert!(b.poll());
    assert!(!b.take());
}

#[test]
fn own_huge_message_ignores_cap() {
    let (inner, server) = conn_capped(1024);
    let mut a = query(&inner, b"A");
    a.poll();

    let big = "x".repeat(10 * 1024);
    let mut replies = data_row(&big);
    replies.extend_from_slice(&command_complete("SELECT"));
    replies.extend_from_slice(&ready(b'I'));
    server.push(&replies);

    while !a.poll() {
        assert!(a.woken());
    }
    assert_eq!(a.take(), rows(&[&big]));
}

#[test]
fn partial_message_for_someone_else_counts_toward_cap() {
    // One enormous row for an unread stream never becomes complete while B reads it,
    // so only counting the partial bytes stops B reading without bound.
    let (inner, server) = conn_capped(1024);
    let mut a = stalled_stream(&inner, 0);
    a.poll();
    let mut b = behind_stream(&inner);
    b.poll();

    let mut replies = (1_000_000i32).to_be_bytes().to_vec();
    replies.insert(0, b'D');
    replies.extend_from_slice(&vec![b'x'; 200 * 1024]);
    server.push(&replies);

    settle(&mut b);
    assert!(server.incoming_len() > 0, "B must stop reading at the cap");
    server.advance(TIMEOUT);
    assert!(b.woken());
    assert!(b.poll());
    assert!(b.take());
    drop(a);
}

#[test]
fn stream_under_the_cap_lets_a_later_query_finish() {
    let (inner, server) = conn_capped(1024 * 1024);
    let mut a = stalled_stream(&inner, 0);
    a.poll();
    let mut b = query(&inner, b"B");
    b.poll();

    let mut replies = reply(&["for a"]);
    replies.extend_from_slice(&reply(&["for b"]));
    server.push(&replies);

    assert!(b.poll());
    assert_eq!(b.take(), rows(&["for b"]));
}

// ---- COPY ----

fn copy_in_response() -> Vec<u8> {
    framed(b'G', &[0, 0, 0])
}

/// A copy that waits for the go-ahead, then sends `data` and finishes.
fn copy_flow(inner: &Rc<Inner>, data: &'static [u8]) -> Driven<Vec<Seen>> {
    let inner = inner.clone();
    Driven::new(async move {
        let mut ticket = inner
            .send(TicketKind::CopyIn, |buf| {
                buf.extend_from_slice(b"BIND");
                Ok(())
            })
            .await
            .unwrap();
        match ticket.next().await {
            Ok(Message::CopyInResponse(_)) => {}
            _ => return vec![Seen::Closed],
        }
        std::future::poll_fn(|cx| ticket.poll_copy_ready(cx))
            .await
            .unwrap();
        ticket.append_copy(data).unwrap();
        ticket.finish_copy();
        let mut seen = Vec::new();
        loop {
            match ticket.next().await {
                Ok(Message::ReadyForQuery(_)) => return seen,
                Ok(message) => seen.extend(message_to_seen(message)),
                Err(_) => {
                    seen.push(Seen::Closed);
                    return seen;
                }
            }
        }
    })
}

/// A copy that takes its ticket and sits waiting for `CopyInResponse`, until cancelled.
fn copy_started(inner: &Rc<Inner>) -> Driven<()> {
    let inner = inner.clone();
    Driven::new(async move {
        let mut ticket = inner
            .send(TicketKind::CopyIn, |buf| {
                buf.extend_from_slice(b"BIND");
                Ok(())
            })
            .await
            .unwrap();
        ticket.next().await.ok();
        std::future::pending::<()>().await;
    })
}

fn after_bind(written: &[u8]) -> Vec<u8> {
    written[b"BIND".len()..].to_vec()
}

fn copy_data_frame(data: &[u8]) -> Vec<u8> {
    framed(b'd', data)
}

fn copy_done_and_sync() -> Vec<u8> {
    let mut out = framed(b'c', &[]);
    out.extend_from_slice(&framed(b'S', &[]));
    out
}

fn copy_fail_frame() -> Vec<u8> {
    framed(b'f', &[0])
}

fn sync_frame() -> Vec<u8> {
    framed(b'S', &[])
}

#[test]
fn copy_flow_sends_data_then_done_and_sync() {
    let (inner, server) = conn();
    let mut copy = copy_flow(&inner, b"row\n");
    copy.poll();
    assert_eq!(server.written(), b"BIND");

    server.push(&copy_in_response());
    copy.poll();
    let mut expected = copy_data_frame(b"row\n");
    expected.extend_from_slice(&copy_done_and_sync());
    assert_eq!(after_bind(&server.written()), expected);

    let mut replies = command_complete("COPY 1");
    replies.extend_from_slice(&ready(b'I'));
    server.push(&replies);
    assert!(copy.poll());
    assert_eq!(copy.take(), [Seen::Done("COPY 1".to_string())]);
    assert!(inner.is_quiescent());
}

#[test]
fn copy_gate_holds_later_queries() {
    let (inner, server) = conn();
    let mut copy = copy_flow(&inner, b"row\n");
    copy.poll();
    let mut later = query(&inner, b"LATER");
    later.poll();
    assert_eq!(
        server.written(),
        b"BIND",
        "the server accepts nothing else mid-copy"
    );

    server.push(&copy_in_response());
    copy.poll();
    assert!(later.woken(), "the gate opened");
    later.poll();

    let mut expected = copy_data_frame(b"row\n");
    expected.extend_from_slice(&copy_done_and_sync());
    expected.extend_from_slice(b"LATER");
    assert_eq!(after_bind(&server.written()), expected);
}

#[test]
fn control_message_waits_for_gate() {
    let (inner, server) = conn();
    let mut copy = copy_flow(&inner, b"row\n");
    copy.poll();

    inner.send_control(|buf| buf.extend_from_slice(b"CTRL"));
    copy.poll();
    assert_eq!(server.written(), b"BIND");

    server.push(&copy_in_response());
    copy.poll();
    let mut expected = copy_data_frame(b"row\n");
    expected.extend_from_slice(&copy_done_and_sync());
    expected.extend_from_slice(b"CTRL");
    assert_eq!(after_bind(&server.written()), expected);

    // The control message has a ticket: its reply must not reach anyone.
    let mut replies = command_complete("COPY 1");
    replies.extend_from_slice(&ready(b'I'));
    replies.extend_from_slice(&ready(b'I'));
    server.push(&replies);
    assert!(copy.poll());
    let mut drain = {
        let inner = inner.clone();
        Driven::new(async move {
            std::future::poll_fn(|cx| inner.poll_drive(cx))
                .await
                .unwrap();
        })
    };
    assert!(drain.poll());
    assert!(inner.is_quiescent());
}

#[test]
fn sink_dropped_after_copy_response_sends_copyfail_and_sync() {
    let (inner, server) = conn();
    let holder = inner.clone();
    let mut sink = Driven::new(async move {
        let mut ticket = holder
            .send(TicketKind::CopyIn, |buf| {
                buf.extend_from_slice(b"BIND");
                Ok(())
            })
            .await
            .unwrap();
        ticket.next().await.unwrap();
        std::future::pending::<()>().await;
    });
    sink.poll();
    server.push(&copy_in_response());
    sink.poll();
    sink.cancel();

    let mut later = query(&inner, b"LATER");
    later.poll();
    let mut expected = copy_fail_frame();
    expected.extend_from_slice(&sync_frame());
    expected.extend_from_slice(b"LATER");
    assert_eq!(after_bind(&server.written()), expected);

    let mut replies = error_response("57014");
    replies.extend_from_slice(&ready(b'I'));
    replies.extend_from_slice(&reply(&["fine"]));
    server.push(&replies);
    assert!(later.poll());
    assert_eq!(later.take(), rows(&["fine"]));
}

#[test]
fn sink_dropped_before_copy_response_then_bind_fails_sends_only_a_sync() {
    let (inner, server) = conn();
    let mut copy = copy_started(&inner);
    copy.poll();
    copy.cancel();
    let mut later = query(&inner, b"LATER");
    later.poll();
    assert_eq!(
        server.written(),
        b"BIND",
        "still gated, waiting to learn the outcome"
    );

    // The server discards everything until a Sync, so the Sync goes before LATER.
    server.push(&error_response("42P01"));
    later.poll();
    let mut expected = sync_frame();
    expected.extend_from_slice(b"LATER");
    assert_eq!(after_bind(&server.written()), expected, "no CopyFail");
    server.push(&ready(b'I'));
    server.push(&reply(&["fine"]));
    assert!(later.poll());
    assert_eq!(later.take(), rows(&["fine"]));
}

#[test]
fn sink_dropped_before_copy_response_then_copy_starts_sends_copyfail() {
    let (inner, server) = conn();
    let mut copy = copy_started(&inner);
    copy.poll();
    copy.cancel();
    let mut later = query(&inner, b"LATER");
    later.poll();

    server.push(&copy_in_response());
    later.poll();
    let mut expected = copy_fail_frame();
    expected.extend_from_slice(&sync_frame());
    expected.extend_from_slice(b"LATER");
    assert_eq!(after_bind(&server.written()), expected);

    let mut replies = error_response("57014");
    replies.extend_from_slice(&ready(b'I'));
    replies.extend_from_slice(&reply(&["fine"]));
    server.push(&replies);
    assert!(later.poll());
    assert_eq!(later.take(), rows(&["fine"]));
}

/// A query of the given kind that reports what its owner saw, including errors.
fn query_kind(inner: &Rc<Inner>, kind: TicketKind) -> Driven<Result<(), bool>> {
    let inner = inner.clone();
    Driven::new(async move {
        let mut ticket = inner
            .send(kind, |buf| {
                buf.extend_from_slice(b"Q");
                Ok(())
            })
            .await
            .unwrap();
        loop {
            match ticket.next().await {
                // What ported query code does with a message it cannot use.
                Ok(Message::CopyInResponse(_)) => return Err(false),
                Ok(Message::ReadyForQuery(_)) => return Ok(()),
                Ok(_) => {}
                Err(_) => return Err(true),
            }
        }
    })
}

#[test]
fn unexpected_copy_in_alone_recovers() {
    for (kind, expected_tail) in [
        (TicketKind::Extended, {
            let mut tail = copy_fail_frame();
            tail.extend_from_slice(&sync_frame());
            tail
        }),
        // A simple query already ends at its own ReadyForQuery. An extra Sync would
        // produce a second one and desynchronise every later reply.
        (TicketKind::Simple, copy_fail_frame()),
    ] {
        let (inner, server) = conn();
        let mut q = query_kind(&inner, kind);
        q.poll();
        server.push(&copy_in_response());
        assert!(q.poll());
        assert!(q.take().is_err());
        let mut drain = {
            let inner = inner.clone();
            Driven::new(async move {
                std::future::poll_fn(|cx| inner.poll_drive(cx))
                    .await
                    .unwrap();
            })
        };
        drain.poll();
        assert_eq!(&server.written()[1..], &expected_tail[..]);

        let mut replies = error_response("57014");
        replies.extend_from_slice(&ready(b'I'));
        replies.extend_from_slice(&reply(&["fine"]));
        server.push(&replies);
        let mut next = query(&inner, b"N");
        while !next.poll() {
            if !next.woken() {
                break;
            }
        }
        assert_eq!(next.take(), rows(&["fine"]));
        assert!(!inner.is_closed());
    }
}

#[test]
fn unexpected_copy_in_with_pipeline_behind_fails_connection() {
    let (inner, server) = conn();
    let mut a = query(&inner, b"A");
    let mut b = query(&inner, b"B");
    a.poll();
    b.poll();

    server.push(&copy_in_response());
    a.poll();
    assert!(inner.is_closed(), "the server took B as copy input");
    assert!(a.done());
    assert_eq!(a.take(), [Seen::Closed]);
    assert!(b.woken());
    assert!(b.poll());
    assert_eq!(b.take(), [Seen::Closed]);
}

#[test]
fn cancel_at_every_poll_point_with_depth_one() {
    let replies: [&[&str]; 3] = [&["a1", "a2"], &["b1"], &["c1", "c2", "c3"]];
    let mut all_replies = Vec::new();
    for reply_rows in replies {
        all_replies.extend_from_slice(&reply(reply_rows));
    }

    for victim in 0..3 {
        for cancel_after in 0..400 {
            let (inner, server) = conn_depth(1);
            server.limit_reads(0, 3);
            server.push_silently(&all_replies);

            let mut queries = [
                query(&inner, b"A"),
                query(&inner, b"B"),
                query(&inner, b"C"),
            ];
            for q in &mut queries {
                q.poll();
            }

            for _ in 0..100_000 {
                if queries[victim].done() || queries[victim].polls > cancel_after {
                    break;
                }
                server.grant_read();
                for q in &mut queries {
                    if !q.done() && q.woken() {
                        q.poll();
                    }
                }
            }
            let finished_early = queries[victim].done();
            queries[victim].cancel();

            let [a, b, c] = &mut queries;
            assert!(
                run_to_completion(&mut [&mut *a, &mut *b, &mut *c], &server),
                "hung: victim {victim}, cancel after {cancel_after}"
            );

            // With depth 1 the victim may never have been sent, so its reply is still
            // queued and the rest shift up by one. Survivors see some valid reply in
            // order, never crossed or torn.
            for (i, q) in queries.iter_mut().enumerate() {
                if i == victim {
                    continue;
                }
                let seen = q.take();
                assert!(
                    replies.iter().any(|reply_rows| seen == rows(reply_rows)),
                    "survivor {i}, victim {victim}, cancel after {cancel_after}: {seen:?}"
                );
            }
            if finished_early {
                break;
            }
        }
    }
}

#[test]
fn reading_a_long_result_gives_way_to_other_tasks() {
    let (inner, server) = conn();
    let mut a = query(&inner, b"A");
    a.poll();

    let mut replies = Vec::new();
    for _ in 0..2000 {
        replies.extend_from_slice(&data_row("r"));
    }
    replies.extend_from_slice(&command_complete("SELECT"));
    replies.extend_from_slice(&ready(b'I'));
    server.push(&replies);

    let mut polls = 0;
    while !a.poll() {
        polls += 1;
        assert!(a.woken(), "it must stay runnable while it gives way");
    }
    assert!(polls >= 2000 / 256, "only {polls} polls for 2000 rows");
    assert_eq!(a.take().len(), 2001);
}

#[test]
fn a_pending_close_leaves_a_connection_reusable() {
    let (inner, server) = conn();
    let mut a = query(&inner, b"A");
    a.poll();
    server.push(&reply(&["x"]));
    assert!(a.poll());
    assert!(inner.is_reusable());

    // Closing a statement cannot take long or change the transaction state, and the
    // next borrower's query just queues behind it.
    inner.send_close(|buf| buf.extend_from_slice(b"CLOSE"));
    assert!(!inner.is_quiescent());
    assert!(inner.is_reusable());
}

#[test]
fn abandoned_work_leaves_a_connection_unusable_until_drained() {
    let (inner, server) = conn();
    let mut a = query(&inner, b"A");
    a.poll();
    a.cancel();
    assert!(!inner.is_reusable(), "its results may take a long time");

    server.push(&reply(&["unwanted"]));
    let drained = inner.clone();
    let mut drive = Driven::new(async move {
        std::future::poll_fn(|cx| drained.poll_drive(cx))
            .await
            .unwrap();
    });
    assert!(drive.poll());
    assert!(inner.is_reusable());
}

#[test]
fn a_rollback_leaves_a_connection_unusable_until_drained() {
    let (inner, _server) = conn();
    inner.send_control(|buf| buf.extend_from_slice(b"ROLLBACK"));
    assert!(
        !inner.is_reusable(),
        "the transaction state is about to change"
    );
}

#[test]
fn an_open_transaction_leaves_a_connection_unusable() {
    let (inner, server) = conn();
    let mut a = query(&inner, b"A");
    a.poll();
    let mut replies = command_complete("BEGIN");
    replies.extend_from_slice(&ready(b'T'));
    server.push(&replies);
    assert!(a.poll());
    assert!(!inner.is_reusable());
}

#[test]
fn a_forgotten_owner_leaves_a_connection_unusable() {
    let (inner, _server) = conn();
    let holder = inner.clone();
    let mut forgotten = Driven::new(async move {
        let ticket = holder
            .send(TicketKind::Extended, |buf| {
                buf.extend_from_slice(b"A");
                Ok(())
            })
            .await
            .unwrap();
        std::mem::forget(ticket);
    });
    assert!(forgotten.poll());
    assert!(!inner.is_reusable());
}

// ---- found by review ----

#[test]
fn sink_parked_on_room_is_woken_when_another_future_flushes() {
    let (inner, server) = conn_limited(
        Arc::new(|_| {}),
        Limits {
            max_write_buffer_bytes: 64,
            ..limits()
        },
    );
    let owner = inner.clone();
    let mut copy = Driven::new(async move {
        let mut ticket = owner
            .send(TicketKind::CopyIn, |buf| {
                buf.extend_from_slice(b"BIND");
                Ok(())
            })
            .await
            .unwrap();
        ticket.next().await.unwrap();
        for _ in 0..2 {
            std::future::poll_fn(|cx| ticket.poll_copy_ready(cx))
                .await
                .unwrap();
            ticket.append_copy(&[7u8; 128][..]).unwrap();
        }
        ticket.finish_copy();
    });
    copy.poll();
    server.block_writes();
    server.push(&copy_in_response());
    assert!(!copy.poll(), "parked waiting for room");

    // The socket drains, and a new query gets its first poll before the reactor notices.
    server.allow_writes_silently();
    let mut later = query(&inner, b"LATER");
    assert!(!later.poll());
    assert!(
        copy.woken(),
        "the sink has room now, and no socket event will ever say so"
    );
}

#[test]
fn stream_being_read_does_not_fail_its_neighbour() {
    let (inner, server) = conn_capped(1024);
    let mut a = query(&inner, b"A");
    let mut b = behind_stream(&inner);
    a.poll();
    b.poll();

    // One row far over the cap, arriving in pieces. A is reading it the whole time, polled
    // in turn with its neighbour, exactly as `zip` does.
    let big = "x".repeat(64 * 1024);
    server.limit_reads(0, 512);
    server.push_silently(&reply(&[&big]));
    server.push_silently(&reply(&["for b"]));
    for _ in 0..100_000 {
        if a.done() && b.done() {
            break;
        }
        server.grant_read();
        server.advance(Duration::from_millis(100));
        if !a.done() {
            a.poll();
        }
        if !b.done() {
            b.poll();
        }
    }
    assert_eq!(a.take(), rows(&[&big]));
    assert!(!b.take(), "B must not be told A is not reading");
}

#[test]
fn several_rows_for_a_stream_being_read_do_not_fail_its_neighbour() {
    let (inner, server) = conn_capped(1024);
    let mut a = query(&inner, b"A");
    let mut b = behind_stream(&inner);
    a.poll();
    b.poll();

    // Everything readable at once, so that one poll by B delivers far more than the cap to
    // A, who has had no chance to run yet.
    let row = "x".repeat(4 * 1024);
    let row_refs: Vec<&str> = (0..20).map(|_| row.as_str()).collect();
    let mut replies = reply(&row_refs);
    replies.extend_from_slice(&reply(&["for b"]));
    server.push(&replies);

    for _ in 0..10_000 {
        if b.done() && a.done() {
            break;
        }
        server.advance(Duration::from_millis(100));
        if !b.done() {
            b.poll();
        }
        if !a.done() {
            a.poll();
        }
    }
    assert_eq!(a.take().len(), 21);
    assert!(!b.take(), "B must not be told A is not reading");
}

#[test]
fn short_ready_for_query_is_an_error_not_a_panic() {
    let (inner, server) = conn();
    let mut a = query(&inner, b"A");
    a.poll();
    server.push(&framed(b'Z', &[]));
    assert!(a.poll());
    assert_eq!(a.take(), [Seen::Closed]);
    assert!(inner.is_closed());
}

#[test]
fn reading_one_huge_message_gives_way_to_other_tasks() {
    let (inner, server) = conn();
    let mut a = query(&inner, b"A");
    a.poll();

    // All readable at once, and no complete message until the very end, so counting
    // messages would never stop it.
    let big = "x".repeat(16 * 1024 * 1024);
    let mut replies = data_row(&big);
    replies.extend_from_slice(&command_complete("SELECT"));
    replies.extend_from_slice(&ready(b'I'));
    server.push(&replies);

    let mut polls = 0;
    while !a.poll() {
        polls += 1;
        assert!(a.woken(), "it must stay runnable while it gives way");
    }
    assert!(polls >= 8, "only {polls} polls to read 16 MiB");
    assert_eq!(a.take(), rows(&[&big]));
}

#[test]
fn stream_being_read_survives_every_neighbour_poll_reaching_the_cap() {
    let (inner, server) = conn_capped(1024);
    let mut a = query(&inner, b"A");
    let mut b = behind_stream(&inner);
    a.poll();
    b.poll();

    // Everything is readable, so each poll by B reads far past the cap, and is blocked
    // every time. A looks between each of them, so A is not absent.
    let big = "x".repeat(8 * 1024 * 1024);
    let mut replies = reply(&[&big]);
    replies.extend_from_slice(&reply(&["for b"]));
    server.push(&replies);

    for _ in 0..10_000 {
        if a.done() && b.done() {
            break;
        }
        server.advance(Duration::from_millis(100));
        if !a.done() {
            a.poll();
        }
        if !b.done() {
            b.poll();
        }
    }
    assert_eq!(a.take(), rows(&[&big]));
    assert!(!b.take(), "B must not be told A is not reading");
}

#[test]
fn the_wait_behind_one_stream_does_not_carry_over_to_the_next_in_line() {
    // B has waited most of the timeout behind unread A. Then A is dropped, and B moves on
    // to wait behind C, which is being read, slowly. C's time starts fresh.
    let (inner, server) = conn_capped(1024);
    let mut a = query(&inner, b"A");
    let mut c = slow_query(&inner, b"C");
    let mut b = behind_stream(&inner);
    a.poll();
    c.poll();
    b.poll();

    let mut replies = rows_of(1000, 20);
    replies.extend_from_slice(&rows_of(1000, 100));
    replies.extend_from_slice(&reply(&["for b"]));
    server.push(&replies);

    assert!(!b.poll(), "waits for A");
    server.advance(TIMEOUT - Duration::from_millis(1));
    a.cancel();
    assert!(b.woken(), "A's rows are nobody's now, so B can read on");

    for _ in 0..10_000 {
        if b.done() && c.done() {
            break;
        }
        server.advance(Duration::from_millis(100));
        if !b.done() && b.woken() {
            b.poll();
        }
        if !c.done() && c.woken() {
            c.poll();
        }
    }
    assert_eq!(c.take().len(), 101);
    assert!(!b.take(), "C was being read, so B must not fail");
}

#[test]
fn close_finishes_with_a_forgotten_active_copy() {
    let (inner, server) = conn();
    let leaker = inner.clone();
    let mut a = Driven::new(async move {
        let mut ticket = leaker
            .send(TicketKind::CopyIn, |buf| {
                buf.extend_from_slice(b"BIND");
                Ok(())
            })
            .await
            .unwrap();
        ticket.next().await.unwrap();
        std::mem::forget(ticket);
    });
    assert!(!a.poll());
    server.push(&copy_in_response());
    assert!(a.poll());

    // The server is in copy mode and nobody will ever finish it, so close must.
    let closer = inner.clone();
    let mut c = Driven::new(async move { closer.close().await });
    assert!(!c.poll());
    let mut aborted = copy_fail_frame();
    aborted.extend_from_slice(&sync_frame());
    assert!(
        server.written().ends_with(&aborted),
        "close must abort the copy"
    );
    let mut replies = error_response("57014");
    replies.extend_from_slice(&ready(b'I'));
    server.push(&replies);
    let mut polls = 0;
    while !c.done() {
        polls += 1;
        assert!(polls < 100 && c.woken(), "close parked for good");
        c.poll();
    }
    c.take().unwrap();
}

#[test]
fn a_dropped_stream_with_a_huge_partial_row_does_not_cap_its_neighbour() {
    let (inner, server) = conn_capped(1024);
    let mut a = stalled_stream(&inner, 0);
    a.poll();
    let mut b = behind_stream(&inner);
    b.poll();
    let mut replies = (1_000_000i32).to_be_bytes().to_vec();
    replies.insert(0, b'D');
    replies.extend_from_slice(&vec![b'x'; 200 * 1024]);
    server.push(&replies);
    settle(&mut b);
    assert!(server.incoming_len() > 0);

    // A is dropped. Its half-arrived row is nobody's, so B reads on and discards it.
    a.cancel();
    assert!(b.woken());
    settle(&mut b);
    assert_eq!(server.incoming_len(), 0, "B must read on for a dropped A");
    server.advance(TIMEOUT);
    if b.woken() {
        assert!(!b.poll());
    }
    assert!(!b.done(), "B must not fail behind a dropped stream");
}

#[test]
fn the_cap_is_reached_at_exactly_the_cap() {
    // Rows adding up to exactly the cap, all in one read.
    let row = "x".repeat(1000 - 11);
    let one = data_row(&row);
    assert_eq!(one.len(), 1000);
    let (inner, server) = conn_capped(4 * one.len());
    let mut a = stalled_stream(&inner, 0);
    a.poll();
    let mut b = behind_stream(&inner);
    b.poll();
    let mut replies = Vec::new();
    for _ in 0..4 {
        replies.extend_from_slice(&one);
    }
    replies.extend_from_slice(&data_row("one more"));
    // One read takes exactly the cap's worth.
    server.limit_reads(1000, 4 * one.len());
    server.push(&replies);
    settle(&mut b);
    assert!(
        server.incoming_len() > 0,
        "at the cap, B must not read the next row"
    );
    drop(a);
}

#[test]
fn a_query_that_gave_up_discards_its_reply_and_keeps_saying_so() {
    let (inner, server) = conn_capped(1024);
    let mut a = stalled_stream(&inner, 0);
    a.poll();
    let seen = Rc::new(std::cell::Cell::new((false, false)));
    let report = seen.clone();
    let asker = inner.clone();
    let mut b = Driven::new(async move {
        let mut ticket = asker
            .send(TicketKind::Extended, |buf| {
                buf.extend_from_slice(b"B");
                Ok(())
            })
            .await
            .unwrap();
        let is_full =
            |r: Result<Message, Error>| matches!(r, Err(e) if e.is_response_buffer_full());
        let first = is_full(ticket.next().await);
        // Polled again, as a stream whose error was ignored would be, and then kept.
        let again = is_full(ticket.next().await);
        report.set((first, again));
        std::future::pending::<()>().await;
    });
    b.poll();
    let mut replies = rows_of(1000, 100);
    replies.extend_from_slice(&reply(&["for b"]));
    server.push(&replies);
    settle(&mut b);
    server.advance(TIMEOUT);
    assert!(!b.poll());
    assert_eq!(seen.get(), (true, true));

    // Its reply is thrown away when it comes, rather than held for nobody.
    a.cancel();
    let mut c = query(&inner, b"C");
    c.poll();
    server.push(&reply(&["for c"]));
    while !c.poll() {
        assert!(c.woken());
    }
    assert_eq!(c.take(), rows(&["for c"]));
    let for_b = reply(&["for b"]).len();
    assert!(
        inner.discarded_bytes() >= for_b,
        "B's reply was not discarded"
    );
    assert_eq!(queued_bytes(&inner), 0);
    b.cancel();
}

// ---- notifications ----

fn notification(channel: &str, payload: &str) -> Vec<u8> {
    let mut body = 7i32.to_be_bytes().to_vec();
    body.extend_from_slice(channel.as_bytes());
    body.push(0);
    body.extend_from_slice(payload.as_bytes());
    body.push(0);
    framed(b'A', &body)
}

fn conn_notifying(max_queued: usize) -> (Rc<Inner>, ScriptHandle) {
    conn_limited(
        Arc::new(|_| {}),
        Limits {
            max_queued_notifications: max_queued,
            ..limits()
        },
    )
}

#[test]
fn notification_read_by_a_query_waits_for_the_stream() {
    let (inner, server) = conn();
    let mut a = query(&inner, b"A");
    a.poll();
    let mut replies = data_row("row");
    replies.extend_from_slice(&notification("orders", "id=42"));
    replies.extend_from_slice(&command_complete("SELECT"));
    replies.extend_from_slice(&ready(b'I'));
    server.push(&replies);
    assert!(a.poll());
    assert_eq!(a.take(), rows(&["row"]));
    assert_eq!(
        inner.take_notification(),
        Some(NotificationEvent::Notification(Notification::new(
            7,
            "orders".into(),
            "id=42".into()
        )))
    );
    assert_eq!(inner.take_notification(), None);
}

#[test]
fn the_bound_drops_the_oldest_and_counts_them() {
    let (inner, server) = conn_notifying(2);
    let mut a = query(&inner, b"A");
    a.poll();
    let mut replies = Vec::new();
    for i in 0..5 {
        replies.extend_from_slice(&notification("c", &i.to_string()));
    }
    replies.extend_from_slice(&reply(&["row"]));
    server.push(&replies);
    assert!(a.poll());
    assert_eq!(inner.take_notification(), Some(NotificationEvent::Lost(3)));
    let next = |inner: &Inner| match inner.take_notification() {
        Some(NotificationEvent::Notification(n)) => n.payload().to_string(),
        other => panic!("{other:?}"),
    };
    assert_eq!(next(&inner), "3");
    assert_eq!(next(&inner), "4");
    assert_eq!(inner.take_notification(), None);
}

#[test]
fn a_parked_notifications_waker_is_fired_by_an_arrival_and_by_failure() {
    let (inner, server) = conn();
    let count = Arc::new(WakeCount::default());
    let waker: Waker = count.clone().into();
    inner.park_notifications(&waker);
    let mut a = query(&inner, b"A");
    a.poll();
    server.push(&notification("c", "x"));
    a.poll();
    assert_eq!(
        count.0.load(Ordering::SeqCst),
        1,
        "arrival must wake the stream"
    );
    inner.park_notifications(&waker);
    server.close();
    a.poll();
    assert_eq!(
        count.0.load(Ordering::SeqCst),
        2,
        "failure must wake the stream"
    );
}

#[test]
fn clearing_forgets_what_queued_and_what_was_lost() {
    let (inner, server) = conn_notifying(1);
    let mut a = query(&inner, b"A");
    a.poll();
    let mut replies = notification("c", "1");
    replies.extend_from_slice(&notification("c", "2"));
    replies.extend_from_slice(&reply(&["row"]));
    server.push(&replies);
    assert!(a.poll());
    inner.clear_notifications();
    assert_eq!(inner.take_notification(), None);
}

#[test]
fn only_one_notifications_stream_may_be_open() {
    let (inner, _server) = conn();
    assert!(!inner.listened());
    assert!(inner.open_notifications());
    assert!(!inner.open_notifications());
    inner.close_notifications();
    assert!(inner.open_notifications());
    assert!(inner.listened());
}

fn stream_events(inner: &Rc<Inner>, take: usize) -> Driven<Vec<Result<NotificationEvent, Error>>> {
    let inner = inner.clone();
    Driven::new(async move {
        let mut stream = Notifications::new(&inner);
        let mut seen = Vec::new();
        while seen.len() < take {
            match futures_lite::StreamExt::next(&mut stream).await {
                Some(item) => seen.push(item),
                None => break,
            }
        }
        seen
    })
}

fn payload_of(item: &Result<NotificationEvent, Error>) -> &str {
    match item {
        Ok(NotificationEvent::Notification(n)) => n.payload(),
        other => panic!("not a notification: {other:?}"),
    }
}

#[test]
fn a_parked_stream_alone_is_woken_by_a_notification() {
    let (inner, server) = conn();
    let mut s = stream_events(&inner, 1);
    assert!(!s.poll());
    assert!(
        server.read_waker().is_some(),
        "the stream alone must keep a read armed"
    );
    server.push(&notification("c", "x"));
    assert!(s.woken());
    assert!(s.poll());
    assert_eq!(payload_of(&s.take()[0]), "x");
}

#[test]
fn a_query_alongside_the_stream_still_works() {
    let (inner, server) = conn();
    let mut s = stream_events(&inner, 1);
    let mut a = query(&inner, b"A");
    s.poll();
    a.poll();
    let mut replies = notification("c", "x");
    replies.extend_from_slice(&reply(&["row"]));
    server.push(&replies);
    assert!(a.poll());
    assert_eq!(a.take(), rows(&["row"]));
    assert!(s.woken());
    assert!(s.poll());
    assert_eq!(payload_of(&s.take()[0]), "x");
}

#[test]
fn the_stream_stays_runnable_after_a_poll_that_ran_out_of_budget() {
    let (inner, server) = conn();
    let mut a = query(&inner, b"A");
    a.poll();
    a.cancel();
    server.push(&rows_of(1, 300));
    let mut s = stream_events(&inner, 1);
    assert!(!s.poll());
    assert!(s.woken(), "there is more to route");
}

#[test]
fn a_second_stream_fails_and_a_later_one_sees_what_queued() {
    let (inner, server) = conn();
    let mut first = stream_events(&inner, 1);
    assert!(!first.poll());
    let mut second = stream_events(&inner, 2);
    assert!(second.poll());
    let seen = second.take();
    assert_eq!(seen.len(), 1, "one error, then the end");
    assert!(matches!(&seen[0], Err(e) if e.is_notifications_taken()));

    first.cancel();
    server.push_silently(&notification("c", "queued"));
    let mut a = query(&inner, b"A");
    a.poll();
    server.push(&reply(&["row"]));
    assert!(a.poll());
    let mut third = stream_events(&inner, 1);
    assert!(third.poll());
    assert_eq!(payload_of(&third.take()[0]), "queued");
}

#[test]
fn a_taken_stream_going_away_does_not_close_the_live_one() {
    let (inner, server) = conn();
    let mut first = stream_events(&inner, 1);
    assert!(!first.poll());
    let mut second = stream_events(&inner, 1);
    assert!(second.poll());
    drop(second);
    let mut third = stream_events(&inner, 1);
    assert!(third.poll(), "the slot still belongs to the first stream");
    assert!(matches!(&third.take()[0], Err(e) if e.is_notifications_taken()));
    server.push(&notification("c", "x"));
    assert!(first.woken(), "the first stream's waker must survive");
    assert!(first.poll());
    assert_eq!(payload_of(&first.take()[0]), "x");
}

#[test]
fn a_connection_failure_ends_the_stream_after_what_was_queued() {
    let (inner, server) = conn();
    let mut s = stream_events(&inner, 10);
    assert!(!s.poll());
    server.push_silently(&notification("c", "last"));
    server.close();
    assert!(s.woken());
    assert!(s.poll());
    let seen = s.take();
    assert_eq!(seen.len(), 2);
    assert_eq!(payload_of(&seen[0]), "last");
    assert!(matches!(&seen[1], Err(e) if e.is_closed()));
}

#[test]
fn lost_is_reported_before_the_next_notification() {
    let (inner, server) = conn_notifying(1);
    let mut s = stream_events(&inner, 2);
    assert!(!s.poll());
    let mut replies = notification("c", "1");
    replies.extend_from_slice(&notification("c", "2"));
    server.push(&replies);
    assert!(s.poll());
    let seen = s.take();
    assert!(matches!(seen[0], Ok(NotificationEvent::Lost(1))));
    assert_eq!(payload_of(&seen[1]), "2");
}

#[test]
fn behind_an_unread_stream_the_notifications_fail_only_after_the_timeout_and_go_on() {
    let (inner, server) = conn_capped(1024);
    let mut a = stalled_stream(&inner, 0);
    a.poll();
    let mut s = stream_events(&inner, 2);
    s.poll();
    server.push(&rows_of(1000, 100));
    settle(&mut s);
    server.advance(TIMEOUT - Duration::from_millis(1));
    assert!(!s.woken());
    server.advance(Duration::from_millis(1));
    assert!(s.woken());
    assert!(!s.poll(), "one error, then it keeps waiting");

    a.cancel();
    server.push(&notification("c", "after"));
    assert!(s.woken());
    assert!(s.poll());
    let seen = s.take();
    assert!(matches!(&seen[0], Err(e) if e.is_response_buffer_full()));
    assert_eq!(payload_of(&seen[1]), "after");
}

// ---- randomised schedules on a glommio-like socket ----
//
// Tasks are polled only when woken, in FIFO or random order, against a model server that
// answers at random moments, with a socket that reads in pieces, writes in pieces, and
// forgets its write readiness like glommio's. Every run must end with every task done.

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn chance(&mut self, pct: u64) -> bool {
        self.below(100) < pct
    }
}

#[derive(Default)]
struct ModelServer {
    pos: usize,
    in_copy: bool,
    /// Notifications sent so far, each carrying its number as payload.
    sent: usize,
}

impl ModelServer {
    /// Consumes what the client wrote and queues replies. True if it did anything.
    fn step(&mut self, server: &ScriptHandle, rng: &mut Rng) -> bool {
        let written = server.written();
        let mut out = Vec::new();
        let start = self.pos;
        loop {
            let rest = &written[self.pos..];
            if rest.is_empty() {
                break;
            }
            if self.in_copy {
                if rest.len() < 5 {
                    break;
                }
                let len = i32::from_be_bytes(rest[1..5].try_into().unwrap()) as usize + 1;
                if rest.len() < len {
                    break;
                }
                let tag = rest[0];
                self.pos += len;
                match tag {
                    b'd' => {}
                    b'c' => out.extend_from_slice(&command_complete("COPY 1")),
                    b'f' => out.extend_from_slice(&error_response("57014")),
                    b'S' => {
                        out.extend_from_slice(&ready(b'I'));
                        self.in_copy = false;
                    }
                    other => panic!("server got {other} in copy"),
                }
                continue;
            }
            let tag = rest[0];
            self.pos += 1;
            match tag {
                // A query is its tag and an id byte, echoed in its CommandComplete so that
                // the owner can tell a reply meant for someone else.
                b'Q' | b'R' if rest.len() < 2 => {
                    self.pos -= 1;
                    break;
                }
                b'Q' => {
                    let id = rest[1];
                    self.pos += 1;
                    let n = rng.below(40) as usize;
                    let size = if rng.chance(3) {
                        2 * 1024 * 1024
                    } else {
                        rng.below(4096) as usize
                    };
                    out.extend_from_slice(&rows_tagged(size, n.max(1), &format!("Q{id}")));
                }
                b'X' => out.extend_from_slice(&ready(b'I')),
                b'R' => {
                    self.pos += 1;
                    out.extend_from_slice(&error_response("42000"));
                    out.extend_from_slice(&ready(b'I'));
                }
                b'C' => {
                    out.extend_from_slice(&framed(b'2', &[]));
                    out.extend_from_slice(&copy_in_response());
                    self.in_copy = true;
                }
                other => panic!("server got {other}"),
            }
        }
        // Now and then, somebody else NOTIFYs, outside copy mode.
        if !self.in_copy && rng.chance(10) {
            out.extend_from_slice(&notification("fuzz", &self.sent.to_string()));
            self.sent += 1;
        }
        let did = self.pos != start || !out.is_empty();
        if !out.is_empty() {
            server.push(&out);
        }
        did
    }
}

#[derive(Debug)]
enum Outcome {
    Fine,
    BufferFull,
    Other(String),
}

fn outcome(e: Error) -> Outcome {
    if e.is_response_buffer_full() {
        Outcome::BufferFull
    } else if e.code().is_some() {
        Outcome::Fine
    } else {
        Outcome::Other(e.to_string())
    }
}

fn model_query(inner: &Rc<Inner>, tag: u8, id: u8, yields: bool) -> Driven<Outcome> {
    let inner = inner.clone();
    Driven::new(async move {
        let run = async {
            let mut ticket = inner
                .send(TicketKind::Extended, move |buf| {
                    buf.extend_from_slice(&[tag, id]);
                    Ok(())
                })
                .await?;
            loop {
                match ticket.next().await? {
                    Message::ReadyForQuery(_) => return Ok::<_, Error>(()),
                    Message::CommandComplete(body) => {
                        let expected = format!("Q{id}");
                        if body.tag().map_err(Error::parse)? != expected {
                            return Err(Error::unexpected_message());
                        }
                    }
                    _ => {}
                }
                if yields {
                    yield_once().await;
                }
            }
        };
        match run.await {
            Ok(()) => Outcome::Fine,
            Err(e) => outcome(e),
        }
    })
}

fn model_copy(inner: &Rc<Inner>, chunks: usize) -> Driven<Outcome> {
    let inner = inner.clone();
    Driven::new(async move {
        let run = async {
            let mut ticket = inner
                .send(TicketKind::CopyIn, |buf| {
                    buf.extend_from_slice(b"C");
                    Ok(())
                })
                .await?;
            ticket.next().await?;
            ticket.next().await?;
            for _ in 0..chunks {
                std::future::poll_fn(|cx| ticket.poll_copy_ready(cx)).await?;
                ticket.append_copy(&[7u8; 2000][..])?;
            }
            std::future::poll_fn(|cx| ticket.poll_copy_flushed(cx)).await?;
            std::future::poll_fn(|cx| ticket.poll_copy_ready(cx)).await?;
            ticket.finish_copy();
            loop {
                if let Message::ReadyForQuery(_) = ticket.next().await? {
                    return Ok::<_, Error>(());
                }
            }
        };
        match run.await {
            Ok(()) => Outcome::Fine,
            Err(e) => outcome(e),
        }
    })
}

#[derive(Default, Debug)]
struct FuzzStats {
    finished: usize,
    buffer_full: usize,
    received: usize,
    lost: usize,
}

#[derive(Clone, Copy)]
struct Schedule {
    fifo: bool,
    yields: bool,
    cancels: bool,
    /// Time passes now and then. Otherwise no timeout can run out.
    time: bool,
}

fn fuzz_one(seed: u64, schedule: Schedule) -> Result<FuzzStats, String> {
    let mut rng = Rng(seed.wrapping_mul(0x9E3779B97F4A7C15) | 1);
    let cap = [1024usize, 64 * 1024, 1024 * 1024][rng.below(3) as usize];
    let depth = [1usize, 2, 8, 256][rng.below(4) as usize];
    let wbuf = [64usize, 4096, 1024 * 1024][rng.below(3) as usize];
    let (inner, server) = conn_limited(
        Arc::new(|_| {}),
        Limits {
            max_pipeline_depth: depth,
            max_write_buffer_bytes: wbuf,
            max_buffered_response_bytes: cap,
            unread_stream_timeout: TIMEOUT,
            max_queued_notifications: [1usize, 4, 10_000][rng.below(3) as usize],
            unnamed_statements: false,
        },
    );
    server.glommio_mode(
        [512usize, 16 * 1024][rng.below(2) as usize],
        [1usize, 7, 1024, 1 << 20][rng.below(4) as usize],
    );
    server.add_write_credits_silently(rng.below(4) as usize);
    let mut model = ModelServer::default();
    let total = 2 + rng.below(12) as usize;
    let mut spawned = 0;
    let mut tasks: Vec<Driven<Outcome>> = Vec::new();
    let mut queue: VecDeque<usize> = VecDeque::new();
    let mut queued: Vec<bool> = Vec::new();
    let mut stats = FuzzStats::default();
    let mut log: Vec<String> = Vec::new();
    // One task listens throughout, taking at most this many a poll, so it falls behind.
    let counts = Rc::new(std::cell::Cell::new((0usize, 0usize)));
    let listener = {
        let (inner, counts) = (inner.clone(), counts.clone());
        Driven::new(async move {
            let mut stream = Notifications::new(&inner);
            loop {
                match futures_lite::StreamExt::next(&mut stream).await {
                    Some(Ok(NotificationEvent::Notification(_))) => {
                        counts.set((counts.get().0 + 1, counts.get().1));
                    }
                    Some(Ok(NotificationEvent::Lost(n))) => {
                        counts.set((counts.get().0, counts.get().1 + n));
                    }
                    Some(Err(e)) if e.is_response_buffer_full() => {}
                    other => panic!("listener saw {other:?}"),
                }
                yield_once().await;
            }
        })
    };
    let mut listener = listener;
    // Polled once, then only when woken, as a real executor would.
    assert!(!listener.poll(), "the listener never ends");
    for _ in 0..3_000_000u64 {
        if listener.woken() && rng.chance(30) {
            assert!(!listener.poll(), "the listener never ends");
        }
        if spawned < total && rng.chance(20) {
            spawned += 1;
            let task = match rng.below(10) {
                0 => {
                    inner.send_control(|b| b.extend_from_slice(b"X"));
                    log.push("control".into());
                    continue;
                }
                1 => model_query(&inner, b'R', spawned as u8, schedule.yields),
                2 | 3 => model_copy(&inner, rng.below(6) as usize),
                _ => model_query(&inner, b'Q', spawned as u8, schedule.yields),
            };
            tasks.push(task);
            queued.push(true);
            queue.push_back(tasks.len() - 1);
            log.push(format!("spawn {}", tasks.len() - 1));
        }
        if schedule.cancels && rng.chance(1) && !tasks.is_empty() {
            let i = rng.below(tasks.len() as u64) as usize;
            if !tasks[i].done() {
                tasks[i].cancel();
                log.push(format!("cancel {i}"));
            }
        }
        if rng.chance(15) {
            model.step(&server, &mut rng);
        }
        if rng.chance(5) {
            server.add_write_credits_silently(rng.below(3) as usize + 1);
        }
        if rng.chance(5) {
            server.fire_write();
        }
        if rng.chance(5) && server.incoming_len() > 0 {
            server.fire_read();
        }
        if schedule.time && rng.chance(5) {
            server.advance(Duration::from_millis(10));
        }
        // Whatever was woken joins the run queue.
        for (i, t) in tasks.iter().enumerate() {
            if !t.done() && t.woken() && !queued[i] {
                queued[i] = true;
                queue.push_back(i);
            }
        }
        let pick = if schedule.fifo {
            queue.pop_front()
        } else if queue.is_empty() {
            None
        } else {
            let at = rng.below(queue.len() as u64) as usize;
            queue.remove(at)
        };
        if let Some(i) = pick {
            queued[i] = false;
            if tasks[i].done() {
                continue;
            }
            if tasks[i].poll() {
                log.push(format!("done {i}"));
                match tasks[i].take() {
                    Outcome::Fine => stats.finished += 1,
                    Outcome::BufferFull => stats.buffer_full += 1,
                    Outcome::Other(e) => {
                        return Err(format!("seed {seed}: task {i} failed: {e}\n{log:?}"));
                    }
                }
            } else if tasks[i].woken() {
                queued[i] = true;
                queue.push_back(i);
            }
            continue;
        }
        // Idle: only the outside world can act.
        let mut progress = model.step(&server, &mut rng);
        if server.incoming_len() > 0 {
            progress |= server.fire_read();
        }
        // A blocked socket becomes writable eventually, and then the reactor fires.
        if server.write_credits() == Some(0) {
            server.add_write_credits_silently(1);
        }
        progress |= server.fire_write();
        if progress {
            continue;
        }
        if spawned < total {
            continue;
        }
        if tasks.iter().all(Driven::done) {
            // Let the listener catch up, then every notification is accounted for.
            while listener.woken() {
                assert!(!listener.poll());
            }
            let (received, lost) = counts.get();
            if received + lost != model.sent {
                return Err(format!(
                    "seed {seed}: sent {} notifications, received {received}, lost {lost}",
                    model.sent
                ));
            }
            stats.received = received;
            stats.lost = lost;
            return Ok(stats);
        }
        // Did a wake arrive just now? Then not idle.
        let any_woken = |tasks: &[Driven<Outcome>], listener: &Driven<()>| {
            listener.woken() || tasks.iter().any(|t| !t.done() && t.woken())
        };
        if any_woken(&tasks, &listener) {
            continue;
        }
        // Time is the last thing that can still change anything.
        if schedule.time {
            server.advance(TIMEOUT);
            if any_woken(&tasks, &listener) {
                continue;
            }
        }
        let stuck: Vec<usize> = (0..tasks.len()).filter(|&i| !tasks[i].done()).collect();
        return Err(format!(
            "seed {seed}: HANG cap={cap} depth={depth} wbuf={wbuf} stuck={stuck:?} incoming={} \
             written_unseen={} read_armed={} write_buf={} inflight={} line={} gate={:?}\n{log:?}",
            server.incoming_len(),
            server.written().len() - model.pos,
            server.read_waker().is_some(),
            inner.state.borrow().write.len(),
            inner.state.borrow().in_flight.len(),
            inner.state.borrow().line.len(),
            inner.state.borrow().gate,
        ));
    }
    Err(format!("seed {seed}: step limit, livelock?\n{log:?}"))
}

/// Runs `FUZZ_SEEDS` seeds, 60 by default, and returns the totals and the failures.
fn fuzz_range(schedule: Schedule) -> (FuzzStats, Vec<String>) {
    let n: u64 = std::env::var("FUZZ_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(60);
    let mut total = FuzzStats::default();
    let mut failures = Vec::new();
    for seed in 1..=n {
        match fuzz_one(seed, schedule) {
            Ok(s) => {
                total.finished += s.finished;
                total.buffer_full += s.buffer_full;
                total.received += s.received;
                total.lost += s.lost;
            }
            Err(e) => failures.push(e),
        }
    }
    (total, failures)
}

fn assert_no_failures(failures: &[String]) {
    assert!(
        failures.is_empty(),
        "{}",
        failures
            .iter()
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n\n")
    );
}

#[test]
fn fuzz_fifo_schedule_finishes_everything_with_no_false_buffer_full() {
    for (yields, time) in [(false, false), (true, false), (true, true)] {
        let (stats, failures) = fuzz_range(Schedule {
            fifo: true,
            yields,
            cancels: false,
            time,
        });
        assert_no_failures(&failures);
        assert!(stats.finished > 0);
        assert_eq!(
            stats.buffer_full, 0,
            "yields={yields} time={time}: every stream was being read"
        );
    }
}

#[test]
fn fuzz_fifo_schedule_with_cancels_finishes_everything() {
    let (stats, failures) = fuzz_range(Schedule {
        fifo: true,
        yields: false,
        cancels: true,
        time: true,
    });
    assert_no_failures(&failures);
    assert!(stats.finished > 0);
    // A cancelled stream is nobody's, so nothing may be told to wait behind it.
    assert_eq!(stats.buffer_full, 0);
}

#[test]
fn fuzz_random_schedule_with_cancels_finishes_everything() {
    let (stats, failures) = fuzz_range(Schedule {
        fifo: false,
        yields: true,
        cancels: true,
        time: true,
    });
    assert_no_failures(&failures);
    assert!(stats.finished > 0);
    assert_eq!(stats.buffer_full, 0);
}

// ---- COPY ended by the server ----
//
// A copy ticket sends no Sync up front: a Sync reaching the server in copy mode is
// ignored, and one reaching it after it rejected the copy produces a ReadyForQuery that
// the next query would receive. The ticket sends exactly one Sync when the copy ends,
// whichever way it ends.

/// A copy whose owner records what `poll_copy_ready` said, then lets the ticket go.
fn copy_until_error(inner: &Rc<Inner>) -> Driven<Vec<Seen>> {
    let inner = inner.clone();
    Driven::new(async move {
        let mut ticket = inner
            .send(TicketKind::CopyIn, |buf| {
                buf.extend_from_slice(b"BIND");
                Ok(())
            })
            .await
            .unwrap();
        match ticket.next().await {
            Ok(Message::CopyInResponse(_)) => {}
            Ok(_) => return vec![Seen::Done("not a copy".to_string())],
            Err(e) => return vec![Seen::Failed(e.to_string())],
        }
        if let Err(e) = std::future::poll_fn(|cx| ticket.poll_copy_ready(cx)).await {
            return vec![Seen::Failed(e.to_string())];
        }
        ticket.append_copy(&b"row\n"[..]).unwrap();
        // Waiting for the server's verdict, as a sink's `finish` does.
        match ticket.next().await {
            Ok(message) => message_to_seen(message).into_iter().collect(),
            Err(e) => vec![Seen::Failed(e.to_string())],
        }
    })
}

#[test]
fn copy_rejected_after_it_began_sends_one_sync_and_nothing_else() {
    let (inner, server) = conn();
    let mut copy = copy_until_error(&inner);
    copy.poll();
    server.push(&copy_in_response());
    copy.poll();
    server.push(&error_response("55000"));
    assert!(copy.poll());
    assert!(matches!(&copy.take()[..], [Seen::Failed(e)] if e.contains("boom")));
    let mut expected = copy_data_frame(b"row\n");
    expected.extend_from_slice(&sync_frame());
    assert_eq!(
        after_bind(&server.written()),
        expected,
        "no CopyDone or CopyFail"
    );

    // The owner is gone; the ReadyForQuery for that Sync ends the ticket and a later
    // query gets its own answers.
    let mut later = query(&inner, b"LATER");
    later.poll();
    server.push(&ready(b'I'));
    later.poll();
    expected.extend_from_slice(b"LATER");
    assert_eq!(after_bind(&server.written()), expected);
    server.push(&reply(&["for later"]));
    assert!(later.poll());
    assert_eq!(later.take(), rows(&["for later"]));
    assert!(inner.is_quiescent());
}

#[test]
fn copy_rejected_after_done_was_sent_gets_no_second_sync() {
    let (inner, server) = conn();
    let mut copy = copy_flow(&inner, b"row\n");
    copy.poll();
    server.push(&copy_in_response());
    copy.poll();
    let mut expected = copy_data_frame(b"row\n");
    expected.extend_from_slice(&copy_done_and_sync());
    assert_eq!(after_bind(&server.written()), expected);

    let mut replies = error_response("22P02");
    replies.extend_from_slice(&ready(b'I'));
    server.push(&replies);
    assert!(copy.poll());
    assert_eq!(after_bind(&server.written()), expected, "nothing more");
    assert!(inner.is_quiescent());
}

#[test]
fn copy_of_a_statement_that_is_not_a_copy_sends_a_sync() {
    let (inner, server) = conn();
    let mut copy = copy_until_error(&inner);
    copy.poll();
    let mut replies = framed(BIND_COMPLETE_TAG, &[]);
    replies.extend_from_slice(&data_row("1"));
    replies.extend_from_slice(&command_complete("SELECT 1"));
    server.push(&replies);
    assert!(copy.poll());
    assert_eq!(copy.take(), [Seen::Done("not a copy".to_string())]);
    assert_eq!(after_bind(&server.written()), sync_frame());
    server.push(&ready(b'I'));
    inner.drive(None);
    assert!(inner.is_quiescent());
}

#[test]
fn copy_in_answered_with_copy_out_sends_a_sync_and_drains_the_data() {
    let (inner, server) = conn();
    let mut copy = copy_until_error(&inner);
    copy.poll();
    // `COPY ... TO STDOUT` through `copy_in`: the server starts a copy out instead.
    server.push(&framed(b'H', &[0, 0, 0]));
    assert!(copy.poll());
    assert_eq!(copy.take(), [Seen::Done("not a copy".to_string())]);
    assert_eq!(after_bind(&server.written()), sync_frame());

    // The owner is gone; the rows, CopyDone and the tag go to the dead ticket, and the
    // ReadyForQuery for our Sync ends it. A later query gets its own answers.
    let mut later = query(&inner, b"LATER");
    later.poll();
    let mut replies = copy_data_frame(b"1\n");
    replies.extend_from_slice(&framed(b'c', &[]));
    replies.extend_from_slice(&command_complete("COPY 1"));
    replies.extend_from_slice(&ready(b'I'));
    server.push(&replies);
    later.poll();
    let mut expected = sync_frame();
    expected.extend_from_slice(b"LATER");
    assert_eq!(after_bind(&server.written()), expected);
    server.push(&reply(&["for later"]));
    assert!(later.poll());
    assert_eq!(later.take(), rows(&["for later"]));
    assert!(inner.is_quiescent());
}

#[test]
fn sink_dropped_before_copy_response_then_statement_is_not_a_copy_sends_only_a_sync() {
    let (inner, server) = conn();
    let mut copy = copy_started(&inner);
    copy.poll();
    copy.cancel();
    let mut later = query(&inner, b"LATER");
    later.poll();
    assert_eq!(server.written(), b"BIND", "still gated");

    // A plain SELECT answered to the dropped copy ticket: no CopyFail, one Sync, then
    // LATER goes out after the ReadyForQuery.
    let mut replies = framed(BIND_COMPLETE_TAG, &[]);
    replies.extend_from_slice(&data_row("1"));
    replies.extend_from_slice(&command_complete("SELECT 1"));
    server.push(&replies);
    later.poll();
    let mut expected = sync_frame();
    expected.extend_from_slice(b"LATER");
    assert_eq!(after_bind(&server.written()), expected, "no CopyFail");
    server.push(&ready(b'I'));
    server.push(&reply(&["fine"]));
    assert!(later.poll());
    assert_eq!(later.take(), rows(&["fine"]));
    assert!(inner.is_quiescent());
}

#[test]
fn copy_whose_bind_fails_sends_a_sync() {
    let (inner, server) = conn();
    let mut copy = copy_until_error(&inner);
    copy.poll();
    server.push(&error_response("42P01"));
    assert!(copy.poll());
    assert!(matches!(&copy.take()[..], [Seen::Failed(e)] if e.contains("boom")));
    assert_eq!(after_bind(&server.written()), sync_frame());
    server.push(&ready(b'I'));
    inner.drive(None);
    assert!(inner.is_quiescent());
}
