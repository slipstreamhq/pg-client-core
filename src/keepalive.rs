//! TCP keepalive settings passed to [`PgRuntime::connect_tcp`](crate::runtime::PgRuntime::connect_tcp).

use std::time::Duration;

/// TCP keepalive parameters parsed from libpq connection options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeepaliveConfig {
    /// Time a connection must stay idle before sending keepalive probes (`keepalives_idle`).
    pub idle: Duration,
    /// Interval between individual keepalive probes (`keepalives_interval`).
    pub interval: Option<Duration>,
    /// Number of unacknowledged probes before dropping the connection (`keepalives_count`).
    pub retries: Option<u32>,
}
