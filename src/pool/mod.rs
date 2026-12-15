//! A per-shard connection pool.
//!
//! Each shard builds its own [`Pool`] from a shared [`PoolConfig`]. A pool belongs to its
//! shard, so nothing here needs a lock or an atomic. Checkout is a pop from a `Vec`, and
//! dropping a [`PooledClient`] returns its connection.

mod cleaner;
mod config;

pub use self::config::{OnConnectHook, PoolConfig};

use self::cleaner::Dirty;
use crate::obs;
use crate::runtime::PgRuntime;
use crate::tls::Tls;
use crate::{Client, Error};
use futures_lite::future;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::rc::{Rc, Weak};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

/// A connection and the facts that decide whether it may be used again.
struct Connection<R: PgRuntime> {
    client: Client<R>,
    created: Instant,
    returned: Instant,
}

struct Waiter {
    place: u64,
    waker: Option<Waker>,
}

struct PoolState<R: PgRuntime> {
    /// Most recently returned last, so the warmest socket goes first.
    idle: Vec<Connection<R>>,
    /// Connections left in an unknown state, being cleaned by the pool's task.
    dirty: Vec<Dirty<R>>,
    /// Connections counted against `max_size`: idle, in use, opening, being cleaned.
    size: usize,
    connecting: usize,
    waiters: VecDeque<Waiter>,
    next_place: u64,
    cleaner_waker: Option<Waker>,
    /// The cleaner has a timer set, so an idle connection needs no wakeup to be noticed.
    timer_armed: bool,
    /// Something now needs attention sooner than the cleaner's timer knows.
    deadlines_changed: bool,
    /// Set by [`Pool::close`]; prevents new checkouts and drains idle/waiter queues.
    closed: bool,
    /// Cumulative lifetime metrics for this pool.
    metrics: PoolMetrics,
}

struct Shared<R: PgRuntime> {
    runtime: R,
    config: PoolConfig<R>,
    tls: Tls,
    state: RefCell<PoolState<R>>,
    /// Cancelled when the pool goes away.
    cleaner: RefCell<Option<R::TaskHandle>>,
}

/// A point-in-time view of a pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PoolStatus {
    /// Connections counted against `max_size`: idle, in use, or opening.
    pub size: usize,
    /// Connections ready to hand out.
    pub idle: usize,
    /// Connections being cleaned after an abandoned query.
    pub dirty: usize,
    /// Calls to `get` waiting for a connection.
    pub waiting: usize,
    /// Connections being opened right now.
    pub connecting: usize,
}

/// Cumulative lifetime counters for a [`Pool`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PoolMetrics {
    /// Total successful [`Pool::get`] checkouts.
    pub checkouts: u64,
    /// Checkouts served from the idle list without opening a new connection.
    pub idle_hits: u64,
    /// Calls to [`Pool::get`] that had to wait in the FIFO queue before acquiring a slot.
    pub wait_count: u64,
    /// Cumulative time spent inside [`Pool::get`] across all completed acquisitions
    /// (including queue wait, connection establishment, and optional `test_before_acquire`).
    pub total_wait_time: Duration,
    /// Calls to [`Pool::get`] that failed with `acquire_timeout`.
    pub acquire_timeouts: u64,
    /// Total connections successfully opened (including [`Pool::warm_up`] and `on_connect`).
    pub connections_opened: u64,
    /// Total connection open attempts (including `on_connect` hooks) that failed.
    pub connect_errors: u64,
    /// Idle connections closed due to `idle_timeout`, `max_lifetime`, or a closed socket probe.
    pub idle_evictions: u64,
    /// Idle connections discarded after failing `test_before_acquire` (`check_connection`).
    pub health_check_failures: u64,
    /// Connections routed to the background cleaner (returned mid-query/mid-tx or for `reset_on_return`).
    pub dirty_returns: u64,
    /// Dirty connections cleanly recovered by the background cleaner and returned to idle.
    pub dirty_recovered: u64,
    /// Dirty connections discarded or cancelled by the background cleaner.
    pub dirty_discarded: u64,
}

/// A per-shard pool of connections. Clones share the same connections.
///
/// `max_size` is per shard: the total against the server is shards times `max_size`.
///
/// Session state such as `SET` persists across checkouts, as in most pools. A connection
/// on which [`Client::notifications`] was called is closed when it comes back, so its
/// `LISTEN` subscriptions never reach another borrower.
pub struct Pool<R: PgRuntime>(Rc<Shared<R>>);

impl<R: PgRuntime> Clone for Pool<R> {
    fn clone(&self) -> Self {
        Pool(Rc::clone(&self.0))
    }
}

impl<R: PgRuntime> fmt::Debug for Pool<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pool")
            .field("status", &self.status())
            .finish_non_exhaustive()
    }
}

impl<R: PgRuntime + Default> Pool<R> {
    /// Creates this shard's pool using `R::default()`, which must happen on the
    /// shard's executor. No connection opens until one is needed.
    pub fn new(config: PoolConfig<R>, tls: impl Into<Tls>) -> Result<Pool<R>, Error> {
        Pool::new_with(R::default(), config, tls)
    }
}

impl<R: PgRuntime> Pool<R> {
    /// Creates this shard's pool with an explicit runtime instance.
    pub fn new_with<C>(
        runtime: R,
        config: PoolConfig<C>,
        tls: impl Into<Tls>,
    ) -> Result<Pool<R>, Error> {
        let spawner_rt = runtime.clone();
        Pool::new_with_spawner(runtime, config, tls, move |fut| {
            Ok::<_, std::convert::Infallible>(spawner_rt.spawn_local(fut))
        })
    }

    /// Creates this shard's pool using a custom cleaner-task spawner (for example,
    /// spawning onto a specific Glommio `TaskQueueHandle`).
    pub fn new_with_spawner<C, S, E>(
        runtime: R,
        config: PoolConfig<C>,
        tls: impl Into<Tls>,
        spawn_cleaner: S,
    ) -> Result<Pool<R>, Error>
    where
        S: FnOnce(Pin<Box<dyn Future<Output = ()>>>) -> Result<R::TaskHandle, E>,
        E: Into<Box<dyn std::error::Error + Sync + Send>>,
    {
        let mut config = config.into_runtime();
        if let Some(ref sql) = config.reset_on_return_sql
            && sql.contains('\0')
        {
            return Err(Error::config(
                "reset_on_return_sql may not contain NUL bytes".into(),
            ));
        }
        config.config.resolve_service()?;
        let tls = tls.into().resolve(&config.config)?;
        let shared = Rc::new(Shared {
            runtime,
            config,
            tls,
            state: RefCell::new(PoolState {
                idle: Vec::new(),
                dirty: Vec::new(),
                size: 0,
                connecting: 0,
                waiters: VecDeque::new(),
                next_place: 0,
                cleaner_waker: None,
                timer_armed: false,
                deadlines_changed: false,
                closed: false,
                metrics: PoolMetrics::default(),
            }),
            cleaner: RefCell::new(None),
        });
        let work = Box::pin(cleaner::run(Rc::downgrade(&shared)));
        let task = spawn_cleaner(work).map_err(|e| Error::config(e.into()))?;
        *shared.cleaner.borrow_mut() = Some(task);
        Ok(Pool(shared))
    }

    /// Returns a connection, opening one or waiting in line as needed. Dropping the
    /// returned client gives its connection back.
    pub async fn get(&self) -> Result<PooledClient<R>, Error> {
        let started = Instant::now();
        obs::instrument!(
            async {
                match self.0.config.acquire_timeout {
                    Some(limit) => {
                        future::or(self.acquire(started), async {
                            self.0.runtime.sleep(limit).await;
                            self.0.state.borrow_mut().metrics.acquire_timeouts += 1;
                            obs::trace_warn!(
                                timeout_ms = limit.as_millis() as u64,
                                "pg.pool.get timed out waiting for connection"
                            );
                            Err(Error::timeout())
                        })
                        .await
                    }
                    None => self.acquire(started).await,
                }
            },
            "pg.pool.get",
            db.system = "postgresql",
        )
        .await
    }

    async fn acquire(&self, started: Instant) -> Result<PooledClient<R>, Error> {
        loop {
            let turn = Turn {
                shared: &self.0,
                place: None,
            };
            let (connection, idle_hit) = match turn.await {
                Taken::Closed => return Err(Error::closed()),
                Taken::Idle(connection) => {
                    if self.0.config.test_before_acquire {
                        let mut guard = CheckingGuard {
                            shared: &self.0,
                            connection: Some(connection),
                        };
                        let check = guard
                            .connection
                            .as_ref()
                            .expect("present while checking")
                            .client
                            .check_connection()
                            .await;
                        let connection = guard
                            .connection
                            .take()
                            .expect("present until guard disarmed");
                        match check {
                            Ok(()) => {
                                if self.0.state.borrow().closed {
                                    {
                                        let mut state = self.0.state.borrow_mut();
                                        state.size = state.size.saturating_sub(1);
                                    }
                                    self.0.runtime.spawn_local_detached(async move {
                                        let _ = connection.client.close().await;
                                    });
                                    return Err(Error::closed());
                                }
                                (connection, true)
                            }
                            Err(err) => {
                                let _ = &err;
                                obs::trace_warn!(
                                    error = %err,
                                    "pg.pool test_before_acquire health check failed; discarding connection"
                                );
                                {
                                    let mut state = self.0.state.borrow_mut();
                                    state.size = state.size.saturating_sub(1);
                                    state.metrics.health_check_failures += 1;
                                }
                                drop(connection);
                                self.0.wake_next();
                                continue;
                            }
                        }
                    } else {
                        (connection, true)
                    }
                }
                Taken::Opening(slot) => {
                    let connection = self.0.open_connection().await?;
                    if self.0.state.borrow().closed {
                        drop(connection);
                        return Err(Error::closed());
                    }
                    slot.opened();
                    (connection, false)
                }
            };
            let elapsed = started.elapsed();
            {
                let mut state = self.0.state.borrow_mut();
                state.metrics.checkouts += 1;
                if idle_hit {
                    state.metrics.idle_hits += 1;
                }
                state.metrics.total_wait_time += elapsed;
                obs::trace_debug!(
                    idle_hit,
                    wait_ms = elapsed.as_millis() as u64,
                    pool.size = state.size,
                    pool.idle = state.idle.len(),
                    pool.waiting = state.waiters.len(),
                    "pg.pool checkout acquired"
                );
            }
            return Ok(PooledClient {
                connection: Some(connection),
                pool: Rc::downgrade(&self.0),
            });
        }
    }

    /// Pre-opens idle connections until at least `count` connections (capped at `max_size`)
    /// are open on this shard, returning how many new connections were opened.
    ///
    /// Runs `on_connect_sql` / `on_connect` hooks on every connection opened. If the pool
    /// is closed before or during warm-up, returns `Err(Error::closed())`.
    pub async fn warm_up(&self, count: usize) -> Result<usize, Error> {
        obs::instrument!(
            async {
                let target = count.min(self.0.config.max_size);
                let mut opened = 0;

                loop {
                    let slot = {
                        let mut state = self.0.state.borrow_mut();
                        if state.closed {
                            return Err(Error::closed());
                        }
                        if state.size >= target || state.connecting >= self.0.config.max_connecting
                        {
                            None
                        } else {
                            state.size += 1;
                            state.connecting += 1;
                            Some(OpeningSlot {
                                shared: &self.0,
                                opened: false,
                            })
                        }
                    };
                    let Some(slot) = slot else {
                        obs::trace_debug!(target, opened, "pg.pool warm_up complete");
                        return Ok(opened);
                    };

                    let mut connection = Some(self.0.open_connection().await?);
                    let mut wake_cleaner = false;
                    {
                        let mut state = self.0.state.borrow_mut();
                        if !state.closed {
                            state.idle.push(connection.take().expect("just opened"));
                            wake_cleaner = !state.timer_armed;
                            state.deadlines_changed |= wake_cleaner;
                        }
                    }
                    if connection.is_some() {
                        drop(connection);
                        return Err(Error::closed());
                    }
                    slot.opened();
                    if wake_cleaner {
                        let waker = self.0.state.borrow_mut().cleaner_waker.take();
                        if let Some(waker) = waker {
                            waker.wake();
                        }
                    }
                    opened += 1;
                }
            },
            "pg.pool.warm_up",
            db.system = "postgresql",
            target = count,
        )
        .await
    }

    /// Closes this pool: rejects future [`get`](Self::get) and [`warm_up`](Self::warm_up)
    /// calls with `Error::closed()`, wakes all queued waiters with `Error::closed()`,
    /// closes currently idle connections, and cancels the background cleaner task.
    ///
    /// Connections currently checked out remain usable until dropped, at which point they
    /// are closed rather than returned to the idle list.
    pub fn close(&self) {
        let (idle, dirty, wakers) = {
            let mut state = self.0.state.borrow_mut();
            if state.closed {
                return;
            }
            state.closed = true;
            let idle = std::mem::take(&mut state.idle);
            let dirty = std::mem::take(&mut state.dirty);
            state.size = state
                .size
                .saturating_sub(idle.len().saturating_add(dirty.len()));
            let wakers: Vec<_> = state
                .waiters
                .iter_mut()
                .filter_map(|w| w.waker.take())
                .collect();
            let _ = state.cleaner_waker.take();
            (idle, dirty, wakers)
        };

        obs::trace_debug!(
            closed_idle = idle.len(),
            dropped_dirty = dirty.len(),
            woken_waiters = wakers.len(),
            "pg.pool closed"
        );

        // Drop the background cleaner handle outside the `state` borrow.
        drop(self.0.cleaner.borrow_mut().take());

        for waker in wakers {
            waker.wake();
        }
        for connection in idle {
            self.0.runtime.spawn_local_detached(async move {
                let _ = connection.client.close().await;
            });
        }
        drop(dirty);
    }

    /// Reports whether [`close`](Self::close) has been called on this pool.
    pub fn is_closed(&self) -> bool {
        self.0.state.borrow().closed
    }

    /// Returns a point-in-time view of this pool.
    pub fn status(&self) -> PoolStatus {
        let state = self.0.state.borrow();
        PoolStatus {
            size: state.size,
            idle: state.idle.len(),
            dirty: state.dirty.len(),
            waiting: state.waiters.len(),
            connecting: state.connecting,
        }
    }

    /// Returns cumulative lifetime metrics for this pool.
    pub fn metrics(&self) -> PoolMetrics {
        self.0.state.borrow().metrics
    }
}

impl<R: PgRuntime> Shared<R> {
    async fn open_connection(&self) -> Result<Connection<R>, Error> {
        let result: Result<Connection<R>, Error> = async {
            let client = self
                .config
                .config
                .connect_with(self.runtime.clone(), self.tls.clone())
                .await?;
            if let Some(sql) = &self.config.on_connect_sql {
                client.batch_execute(sql).await?;
            }
            if let Some(hook) = self.config.on_connect_hook() {
                hook(&client).await?;
            }
            let now = Instant::now();
            Ok(Connection {
                client,
                created: now,
                returned: now,
            })
        }
        .await;
        match result {
            Ok(conn) => {
                self.state.borrow_mut().metrics.connections_opened += 1;
                Ok(conn)
            }
            Err(err) => {
                self.state.borrow_mut().metrics.connect_errors += 1;
                Err(err)
            }
        }
    }

    /// May this connection serve another query?
    fn still_good(&self, connection: &Connection<R>, now: Instant) -> bool {
        let expired = |limit: Option<std::time::Duration>, since: Instant| {
            limit.is_some_and(|limit| now.duration_since(since) >= limit)
        };
        !expired(self.config.max_lifetime, connection.created)
            && !expired(self.config.idle_timeout, connection.returned)
            && !connection.client.inner().probe_closed()
    }

    fn wake_next(&self) {
        let waker = self
            .state
            .borrow_mut()
            .waiters
            .front_mut()
            .and_then(|waiter| waiter.waker.take());
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// A connection comes back. This runs in `Drop`, so it never waits or spawns: at most
    /// it pushes onto a list and wakes the pool's task.
    fn take_back(&self, mut connection: Connection<R>) {
        let inner = connection.client.inner();
        let (closed, abandoned_owner, reusable, listened) = (
            inner.is_closed(),
            inner.has_live_tickets(),
            inner.is_reusable(),
            inner.listened(),
        );

        let mut discard = None;
        let mut wake_cleaner = false;
        {
            let mut state = self.state.borrow_mut();
            if state.closed || listened || closed {
                // Pool closed or LISTEN subscriptions would reach the next borrower, so close
                // rather than reuse: tell goodbye if still healthy and reusable, drop if not.
                state.size = state.size.saturating_sub(1);
                discard = Some((connection, reusable && !closed));
            } else if reusable {
                // Anything that arrived for a stream nobody opened is not the next
                // borrower's business.
                inner.clear_notifications();
                if self.config.reset_on_return_sql.is_some() {
                    state.metrics.dirty_returns += 1;
                    state
                        .dirty
                        .push(Dirty::new(connection, self.config.drain_deadline));
                    state.deadlines_changed = true;
                    wake_cleaner = true;
                } else {
                    connection.returned = Instant::now();
                    state.idle.push(connection);
                    // A timer already running will notice this one in time. Checkout checks too.
                    wake_cleaner = !state.timer_armed;
                    state.deadlines_changed |= wake_cleaner;
                }
            } else if abandoned_owner {
                // A ticket still held means a stream was forgotten: its query is unknowable.
                state.size -= 1;
                state.metrics.dirty_discarded += 1;
                discard = Some((connection, false));
            } else {
                state.metrics.dirty_returns += 1;
                state
                    .dirty
                    .push(Dirty::new(connection, self.config.drain_deadline));
                state.deadlines_changed = true;
                wake_cleaner = true;
            }
        }
        if let Some((connection, true)) = discard {
            // Nothing is in flight on it, so this does not linger.
            self.runtime.spawn_local_detached(async move {
                let _ = connection.client.close().await;
            });
        }

        if wake_cleaner {
            let waker = self.state.borrow_mut().cleaner_waker.take();
            if let Some(waker) = waker {
                waker.wake();
            }
        }
        self.wake_next();
    }
}

/// What a turn at the front of the line produced. Short-lived, so its size does not matter.
#[allow(clippy::large_enum_variant)]
enum Taken<'a, R: PgRuntime> {
    Closed,
    Idle(Connection<R>),
    Opening(OpeningSlot<'a, R>),
}

/// Returns an idle connection to the pool if a `test_before_acquire` health check is
/// cancelled mid-flight, preventing slot leaks.
struct CheckingGuard<'a, R: PgRuntime> {
    shared: &'a Shared<R>,
    connection: Option<Connection<R>>,
}

impl<R: PgRuntime> Drop for CheckingGuard<'_, R> {
    fn drop(&mut self) {
        if let Some(connection) = self.connection.take() {
            self.shared.take_back(connection);
        }
    }
}

/// Holds a place in `size` and `connecting` while a connection opens, giving both back if
/// that fails or the caller goes away.
struct OpeningSlot<'a, R: PgRuntime> {
    shared: &'a Shared<R>,
    opened: bool,
}

impl<R: PgRuntime> OpeningSlot<'_, R> {
    fn opened(mut self) {
        self.opened = true;
    }
}

impl<R: PgRuntime> Drop for OpeningSlot<'_, R> {
    fn drop(&mut self) {
        {
            let mut state = self.shared.state.borrow_mut();
            state.connecting -= 1;
            if !self.opened {
                state.size -= 1;
            }
        }
        self.shared.wake_next();
    }
}

/// Waits in FIFO order until a connection is available or may be opened.
struct Turn<'a, R: PgRuntime> {
    shared: &'a Shared<R>,
    place: Option<u64>,
}

impl<'a, R: PgRuntime> Future for Turn<'a, R> {
    type Output = Taken<'a, R>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Taken<'a, R>> {
        let this = self.get_mut();
        let shared = this.shared;
        let config = &shared.config;
        let now = Instant::now();

        // Closing a stale connection runs code that must not see this state borrowed.
        let mut stale = Vec::new();
        let taken = {
            let mut state = shared.state.borrow_mut();
            if state.closed {
                if let Some(mine) = this.place.take() {
                    state.waiters.retain(|w| w.place != mine);
                }
                Some(Taken::Closed)
            } else {
                let at_front = match this.place {
                    None => state.waiters.is_empty(),
                    Some(mine) => state.waiters.front().is_some_and(|w| w.place == mine),
                };
                let mut taken = None;
                if at_front {
                    while let Some(connection) = state.idle.pop() {
                        if shared.still_good(&connection, now) {
                            taken = Some(Taken::Idle(connection));
                            break;
                        }
                        state.size -= 1;
                        state.metrics.idle_evictions += 1;
                        stale.push(connection);
                    }
                    if taken.is_none()
                        && state.size < config.max_size
                        && state.connecting < config.max_connecting
                    {
                        state.size += 1;
                        state.connecting += 1;
                        taken = Some(Taken::Opening(OpeningSlot {
                            shared,
                            opened: false,
                        }));
                    }
                }
                match taken {
                    Some(taken) => {
                        if this.place.take().is_some() {
                            state.waiters.pop_front();
                        }
                        Some(taken)
                    }
                    None => {
                        let mine = match this.place {
                            Some(mine) => mine,
                            None => {
                                let mine = state.next_place;
                                state.next_place += 1;
                                state.metrics.wait_count += 1;
                                state.waiters.push_back(Waiter {
                                    place: mine,
                                    waker: None,
                                });
                                this.place = Some(mine);
                                mine
                            }
                        };
                        let waiter = state.waiters.iter_mut().find(|w| w.place == mine);
                        if let Some(waiter) = waiter {
                            waiter.waker = Some(cx.waker().clone());
                        }
                        None
                    }
                }
            }
        };
        drop(stale);

        match taken {
            Some(taken) => {
                // There may be more for whoever is next.
                shared.wake_next();
                Poll::Ready(taken)
            }
            None => Poll::Pending,
        }
    }
}

impl<R: PgRuntime> Drop for Turn<'_, R> {
    fn drop(&mut self) {
        if let Some(mine) = self.place {
            self.shared
                .state
                .borrow_mut()
                .waiters
                .retain(|waiter| waiter.place != mine);
            self.shared.wake_next();
        }
    }
}

/// A connection borrowed from a [`Pool`]. Dereferences to [`Client`], and gives the
/// connection back when dropped.
pub struct PooledClient<R: PgRuntime> {
    connection: Option<Connection<R>>,
    pool: Weak<Shared<R>>,
}

impl<R: PgRuntime> fmt::Debug for PooledClient<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PooledClient").finish_non_exhaustive()
    }
}

impl<R: PgRuntime> Deref for PooledClient<R> {
    type Target = Client<R>;

    fn deref(&self) -> &Client<R> {
        &self.connection.as_ref().expect("present until drop").client
    }
}

impl<R: PgRuntime> DerefMut for PooledClient<R> {
    fn deref_mut(&mut self) -> &mut Client<R> {
        &mut self.connection.as_mut().expect("present until drop").client
    }
}

impl<R: PgRuntime> Drop for PooledClient<R> {
    fn drop(&mut self) {
        let connection = self.connection.take().expect("present until drop");
        if let Some(pool) = self.pool.upgrade() {
            pool.take_back(connection);
        }
    }
}
