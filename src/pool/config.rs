//! Pool configuration.

use crate::Config;
use std::time::Duration;

/// Settings for a [`Pool`](super::Pool). `Send + Clone`, so one value can be handed to
/// each shard, which then builds its own pool from it.
#[derive(Debug)]
pub struct PoolConfig<R = ()> {
    pub(super) config: Config<R>,
    pub(super) max_size: usize,
    pub(super) max_connecting: usize,
    pub(super) acquire_timeout: Option<Duration>,
    pub(super) idle_timeout: Option<Duration>,
    pub(super) max_lifetime: Option<Duration>,
    pub(super) drain_byte_cap: usize,
    pub(super) drain_deadline: Duration,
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
}
