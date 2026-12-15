//! Pool configuration.

use crate::runtime::PgRuntime;
use crate::{Client, Config, Error};
use std::any::Any;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

/// Async per-connection initialization hook invoked whenever a [`Pool`](super::Pool)
/// opens a fresh [`Client`].
pub type OnConnectHook<R> = Arc<
    dyn for<'a> Fn(&'a Client<R>) -> Pin<Box<dyn Future<Output = Result<(), Error>> + 'a>>
        + Send
        + Sync,
>;

/// Settings for a [`Pool`](super::Pool). `Send + Sync + Clone`, so one value can be
/// handed to each shard, which then builds its own pool from it.
pub struct PoolConfig<R = ()> {
    pub(super) config: Config<R>,
    pub(super) max_size: usize,
    pub(super) max_connecting: usize,
    pub(super) acquire_timeout: Option<Duration>,
    pub(super) idle_timeout: Option<Duration>,
    pub(super) max_lifetime: Option<Duration>,
    pub(super) drain_byte_cap: usize,
    pub(super) drain_deadline: Duration,
    pub(super) on_connect_sql: Option<String>,
    pub(super) on_connect: Option<Arc<dyn Any + Send + Sync>>,
    pub(super) test_before_acquire: bool,
    pub(super) reset_on_return_sql: Option<String>,
}

impl<R> fmt::Debug for PoolConfig<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PoolConfig")
            .field("config", &self.config)
            .field("max_size", &self.max_size)
            .field("max_connecting", &self.max_connecting)
            .field("acquire_timeout", &self.acquire_timeout)
            .field("idle_timeout", &self.idle_timeout)
            .field("max_lifetime", &self.max_lifetime)
            .field("drain_byte_cap", &self.drain_byte_cap)
            .field("drain_deadline", &self.drain_deadline)
            .field("on_connect_sql", &self.on_connect_sql)
            .field("has_on_connect", &self.on_connect.is_some())
            .field("test_before_acquire", &self.test_before_acquire)
            .field("reset_on_return_sql", &self.reset_on_return_sql)
            .finish()
    }
}

impl<R> Clone for PoolConfig<R> {
    fn clone(&self) -> Self {
        PoolConfig {
            config: self.config.clone(),
            max_size: self.max_size,
            max_connecting: self.max_connecting,
            acquire_timeout: self.acquire_timeout,
            idle_timeout: self.idle_timeout,
            max_lifetime: self.max_lifetime,
            drain_byte_cap: self.drain_byte_cap,
            drain_deadline: self.drain_deadline,
            on_connect_sql: self.on_connect_sql.clone(),
            on_connect: self.on_connect.clone(),
            test_before_acquire: self.test_before_acquire,
            reset_on_return_sql: self.reset_on_return_sql.clone(),
        }
    }
}

impl<R> PoolConfig<R> {
    /// Creates a pool configuration for connections made with `config`.
    pub fn new(config: Config<R>) -> PoolConfig<R> {
        PoolConfig {
            config,
            max_size: 8,
            max_connecting: 2,
            acquire_timeout: Some(Duration::from_secs(30)),
            idle_timeout: Some(Duration::from_secs(10 * 60)),
            max_lifetime: Some(Duration::from_secs(30 * 60)),
            drain_byte_cap: 16 * 1024 * 1024,
            drain_deadline: Duration::from_secs(5),
            on_connect_sql: None,
            on_connect: None,
            test_before_acquire: false,
            reset_on_return_sql: None,
        }
    }

    /// Converts this pool configuration to target a different runtime type marker.
    pub fn into_runtime<R2>(self) -> PoolConfig<R2> {
        PoolConfig {
            config: self.config.into_runtime(),
            max_size: self.max_size,
            max_connecting: self.max_connecting,
            acquire_timeout: self.acquire_timeout,
            idle_timeout: self.idle_timeout,
            max_lifetime: self.max_lifetime,
            drain_byte_cap: self.drain_byte_cap,
            drain_deadline: self.drain_deadline,
            on_connect_sql: self.on_connect_sql,
            on_connect: self.on_connect,
            test_before_acquire: self.test_before_acquire,
            reset_on_return_sql: self.reset_on_return_sql,
        }
    }

    /// Sets the most connections this shard's pool may have open.
    ///
    /// This limit is per shard: the total against the server is shards times this, and
    /// must stay under the server's `max_connections`. Defaults to 8. Values below 1
    /// become 1.
    pub fn max_size(mut self, n: usize) -> PoolConfig<R> {
        self.max_size = n.max(1);
        self
    }

    /// Sets how many connections may be opening at once. A TLS handshake is CPU work on
    /// the shard, so a burst of them would hold up everything else on it. Defaults to 2.
    /// Values below 1 become 1.
    pub fn max_connecting(mut self, n: usize) -> PoolConfig<R> {
        self.max_connecting = n.max(1);
        self
    }

    /// Sets how long [`get`](super::Pool::get) waits for a connection. Defaults to 30s.
    pub fn acquire_timeout(mut self, timeout: Option<Duration>) -> PoolConfig<R> {
        self.acquire_timeout = timeout;
        self
    }

    /// Sets how long a connection may stay idle before it is closed. Defaults to 10 minutes.
    pub fn idle_timeout(mut self, timeout: Option<Duration>) -> PoolConfig<R> {
        self.idle_timeout = timeout;
        self
    }

    /// Sets how long a connection may live. Defaults to 30 minutes.
    pub fn max_lifetime(mut self, lifetime: Option<Duration>) -> PoolConfig<R> {
        self.max_lifetime = lifetime;
        self
    }

    /// Sets how many bytes of an abandoned query's results to read and discard before
    /// giving up on its connection. Defaults to 16 MiB.
    pub fn drain_byte_cap(mut self, bytes: usize) -> PoolConfig<R> {
        self.drain_byte_cap = bytes;
        self
    }

    /// Sets how long to wait for an abandoned query to finish before giving up on its
    /// connection. Defaults to 5s.
    pub fn drain_deadline(mut self, deadline: Duration) -> PoolConfig<R> {
        self.drain_deadline = deadline;
        self
    }

    /// Sets a SQL batch executed via [`Client::batch_execute`] on every newly opened
    /// pooled connection (for example, `"SET statement_timeout = '5s'; SET search_path = app"`).
    ///
    /// If the SQL fails, the new connection is discarded and the error is returned to
    /// the caller of [`Pool::get`](super::Pool::get) or [`Pool::warm_up`](super::Pool::warm_up).
    pub fn on_connect_sql(mut self, sql: impl Into<String>) -> PoolConfig<R> {
        self.on_connect_sql = Some(sql.into());
        self
    }

    /// When enabled, [`Pool::get`](super::Pool::get) runs [`Client::check_connection`] on
    /// every idle connection before handing it out, automatically discarding stale or
    /// half-open connections (e.g. dropped silently by a NAT gateway or NLB) and retrying
    /// until a healthy connection is acquired or `acquire_timeout` elapses.
    ///
    /// Defaults to `false` (only a non-blocking socket-closed probe runs on checkout).
    pub fn test_before_acquire(mut self, enable: bool) -> PoolConfig<R> {
        self.test_before_acquire = enable;
        self
    }

    /// When enabled, runs `DISCARD ALL` asynchronously in the pool's background cleaner
    /// every time a connection is returned to the pool, clearing session GUCs, temp
    /// tables, advisory locks, and cached plans (automatically invalidating the client's
    /// statement cache as well).
    ///
    /// Defaults to `false`. Use [`reset_on_return_sql`](Self::reset_on_return_sql) for
    /// lighter resets such as `"RESET ALL"` (which keeps prepared statements cached).
    pub fn reset_on_return(mut self, enable: bool) -> PoolConfig<R> {
        self.reset_on_return_sql = enable.then(|| "DISCARD ALL".to_owned());
        self
    }

    /// Sets custom SQL executed asynchronously in the pool's background cleaner whenever a
    /// connection is returned to the pool (for example, `"RESET ALL"`, `"DISCARD ALL"`, or
    /// `"DISCARD TEMP; RESET ROLE"`).
    ///
    /// Passing an empty string disables reset-on-return. If the SQL fails or returns a
    /// PostgreSQL error, the connection is discarded rather than returned to idle. If the
    /// SQL contains `DISCARD` or `DEALLOCATE`, the connection's `prepare_cached` statement
    /// cache is cleared automatically.
    pub fn reset_on_return_sql(mut self, sql: impl Into<String>) -> PoolConfig<R> {
        let sql = sql.into();
        self.reset_on_return_sql = if sql.is_empty() { None } else { Some(sql) };
        self
    }
}

impl<R: PgRuntime> PoolConfig<R> {
    /// Sets an async initialization hook invoked on every newly opened pooled connection
    /// (after [`on_connect_sql`](Self::on_connect_sql), if also configured).
    ///
    /// The returned future need not be `Send`, while the hook closure itself is
    /// `Send + Sync + 'static` so `PoolConfig` remains shareable across shards.
    pub fn on_connect<F>(mut self, hook: F) -> PoolConfig<R>
    where
        F: for<'a> Fn(&'a Client<R>) -> Pin<Box<dyn Future<Output = Result<(), Error>> + 'a>>
            + Send
            + Sync
            + 'static,
    {
        let boxed: OnConnectHook<R> = Arc::new(hook);
        self.on_connect = Some(Arc::new(boxed));
        self
    }

    pub(super) fn on_connect_hook(&self) -> Option<&OnConnectHook<R>> {
        self.on_connect
            .as_deref()
            .and_then(|any| any.downcast_ref::<OnConnectHook<R>>())
    }
}
