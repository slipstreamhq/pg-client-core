//! The pool's background task, which is the only thing a pool runs in the background.
//!
//! `Drop` cannot wait, and a query abandoned by a dropped task may still be running on the
//! server. So a connection in that state goes on a list, and this task reads off what is
//! left of the query and hands the connection back, with no borrower ever paying for it.
//! A query whose results are too large, or which goes on too long, is cancelled and its
//! connection closed instead. The task also closes idle connections as they expire.
//!
//! It holds only a `Weak` across any wait, and the pool holds its `Task`, so the two go
//! away together.

use super::{Connection, Shared};
use crate::conn::TxStatus;
use crate::obs;
use crate::runtime::PgRuntime;
use futures_lite::future;
use std::future::poll_fn;
use std::mem;
use std::rc::{Rc, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

/// How long a best-effort cancel request may take.
const CANCEL_TIME_LIMIT: Duration = Duration::from_secs(1);

/// A connection being cleaned.
pub(super) struct Dirty<R: PgRuntime> {
    pub(super) connection: Connection<R>,
    deadline: Instant,
    /// `discarded_bytes` when cleaning started.
    discarded_baseline: usize,
    rolled_back: bool,
    reset_sent: bool,
    reset_error_baseline: u64,
}

impl<R: PgRuntime> Dirty<R> {
    pub(super) fn new(connection: Connection<R>, drain_deadline: Duration) -> Dirty<R> {
        let discarded_baseline = connection.client.inner().discarded_bytes();
        Dirty {
            connection,
            deadline: Instant::now() + drain_deadline,
            discarded_baseline,
            rolled_back: false,
            reset_sent: false,
            reset_error_baseline: 0,
        }
    }
}

fn sql_invalidates_prepared_statements(sql: &str) -> bool {
    let lower = sql.to_ascii_lowercase();
    lower.contains("discard") || lower.contains("deallocate")
}

enum Outcome {
    StillGoing,
    Clean,
    Gone,
    TooMuch,
}

pub(super) async fn run<R: PgRuntime>(pool: Weak<Shared<R>>) {
    loop {
        let Some((runtime, wait)) = pool.upgrade().and_then(|pool| {
            if pool.state.borrow().closed {
                return None;
            }
            Some((pool.runtime.clone(), pool.next_deadline()))
        }) else {
            return;
        };
        let work = poll_fn(|cx| match pool.upgrade() {
            Some(pool) => pool.poll_clean(cx).map(|()| true),
            None => Poll::Ready(false),
        });
        let carry_on = match wait {
            Some(wait) => {
                future::or(work, async {
                    runtime.sleep(wait).await;
                    true
                })
                .await
            }
            None => work.await,
        };
        if !carry_on {
            return;
        }
    }
}

impl<R: PgRuntime> Shared<R> {
    /// The soonest anything here needs attention without being woken.
    fn next_deadline(&self) -> Option<Duration> {
        let now = Instant::now();
        let mut state = self.state.borrow_mut();
        let config = &self.config;
        let idle = state.idle.iter().flat_map(|connection| {
            let idle_until = config.idle_timeout.map(|limit| connection.returned + limit);
            let life_until = config.max_lifetime.map(|limit| connection.created + limit);
            idle_until.into_iter().chain(life_until)
        });
        let soonest = state
            .dirty
            .iter()
            .map(|dirty| dirty.deadline)
            .chain(idle)
            .min();
        state.timer_armed = soonest.is_some();
        // Rounded up, or an expiry a moment away would spin.
        soonest.map(|at| at.saturating_duration_since(now) + Duration::from_millis(1))
    }

    /// Cleans what it can. Ready when the next deadline needs working out again.
    fn poll_clean(self: Rc<Self>, cx: &mut Context<'_>) -> Poll<()> {
        let now = Instant::now();

        let (mut dirty, expired) = {
            let mut state = self.state.borrow_mut();
            state.cleaner_waker = Some(cx.waker().clone());
            let expired = self.take_expired_idle(&mut state, now);
            (mem::take(&mut state.dirty), expired)
        };

        let mut changed = !expired.is_empty();
        if !expired.is_empty() {
            obs::trace_debug!(
                evicted = expired.len(),
                "pg.pool.cleaner evicted expired idle connections"
            );
        }
        for connection in expired {
            // Tells the server goodbye. Nothing is in flight, so this does not linger.
            self.runtime.spawn_local_detached(async move {
                let _ = connection.client.close().await;
            });
        }

        let mut still_dirty = Vec::with_capacity(dirty.len());
        for mut item in dirty.drain(..) {
            match self.step(&mut item, cx, now) {
                Outcome::StillGoing => still_dirty.push(item),
                Outcome::Clean => {
                    changed = true;
                    let mut connection = item.connection;
                    connection.returned = now;
                    {
                        let mut state = self.state.borrow_mut();
                        state.idle.push(connection);
                        state.metrics.dirty_recovered += 1;
                    }
                    obs::trace_debug!("pg.pool.cleaner recovered connection to idle");
                    self.wake_next();
                }
                Outcome::Gone => {
                    changed = true;
                    {
                        let mut state = self.state.borrow_mut();
                        state.size -= 1;
                        state.metrics.dirty_discarded += 1;
                    }
                    obs::trace_warn!("pg.pool.cleaner discarded failed or broken connection");
                    drop(item);
                    self.wake_next();
                }
                Outcome::TooMuch => {
                    changed = true;
                    self.give_up_on(item);
                }
            }
        }

        let mut state = self.state.borrow_mut();
        state.dirty.append(&mut still_dirty);
        if mem::take(&mut state.deadlines_changed) || changed {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }

    fn take_expired_idle(
        &self,
        state: &mut super::PoolState<R>,
        now: Instant,
    ) -> Vec<Connection<R>> {
        let config = &self.config;
        let before = state.idle.len();
        let mut expired = Vec::new();
        let mut kept = Vec::with_capacity(before);
        for connection in state.idle.drain(..) {
            let over = |limit: Option<Duration>, since: Instant| {
                limit.is_some_and(|limit| now.duration_since(since) >= limit)
            };
            if over(config.idle_timeout, connection.returned)
                || over(config.max_lifetime, connection.created)
            {
                expired.push(connection);
            } else {
                kept.push(connection);
            }
        }
        state.idle = kept;
        state.size -= expired.len();
        state.metrics.idle_evictions += expired.len() as u64;
        expired
    }

    fn step(&self, item: &mut Dirty<R>, cx: &mut Context<'_>, now: Instant) -> Outcome {
        let client = &item.connection.client;
        let inner = client.inner();
        loop {
            match inner.poll_drive(cx) {
                Poll::Ready(Err(_)) => return Outcome::Gone,
                Poll::Ready(Ok(())) => match inner.status() {
                    TxStatus::Idle => {
                        if item.reset_sent {
                            return if inner.discarded_errors() != item.reset_error_baseline {
                                Outcome::Gone
                            } else {
                                Outcome::Clean
                            };
                        }
                        if let Some(sql) = self.config.reset_on_return_sql.as_deref() {
                            item.reset_sent = true;
                            if sql_invalidates_prepared_statements(sql) {
                                client.clear_statement_cache();
                            }
                            item.reset_error_baseline = inner.discarded_errors();
                            if !client.enqueue_simple_query_without_waiting(sql) {
                                return Outcome::Gone;
                            }
                        } else {
                            return Outcome::Clean;
                        }
                    }
                    // Rolling back did not work, or reset left an active/failed transaction.
                    _ if item.rolled_back || item.reset_sent => return Outcome::Gone,
                    _ => {
                        item.rolled_back = true;
                        client.rollback_without_waiting(None);
                    }
                },
                Poll::Pending => {
                    let drained = inner.discarded_bytes() - item.discarded_baseline;
                    let too_long = now >= item.deadline;
                    return if too_long || drained > self.config.drain_byte_cap {
                        Outcome::TooMuch
                    } else {
                        Outcome::StillGoing
                    };
                }
            }
        }
    }

    /// Closing alone may not stop a query that writes nothing, so ask for it to be
    /// cancelled too. That takes a new connection, which may fail, and nothing depends on it.
    fn give_up_on(&self, item: Dirty<R>) {
        let token = item.connection.client.cancel_token();
        let runtime = self.runtime.clone();
        self.runtime.spawn_local_detached(async move {
            let cancel = async {
                let _ = token.cancel_query().await;
            };
            future::or(cancel, async {
                runtime.sleep(CANCEL_TIME_LIMIT).await;
            })
            .await;
        });
        obs::trace_warn!(
            "pg.pool.cleaner gave up draining abandoned query; cancelling backend query and closing connection"
        );
        {
            let mut state = self.state.borrow_mut();
            state.size -= 1;
            state.metrics.dirty_discarded += 1;
        }
        drop(item);
        self.wake_next();
    }
}
