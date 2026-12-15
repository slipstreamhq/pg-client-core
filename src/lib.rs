//! A pure-Rust, runtime-agnostic, driverless PostgreSQL client and per-shard connection
//! pool core.
//!
//! `pg-client-core` contains the entire PostgreSQL v3 wire-protocol client, implicit
//! query pipelining, cancellation-safe state machine, `COPY IN`/`COPY OUT`, prepared
//! statement cache, `LISTEN`/`NOTIFY`, TLS (`rustls` + SCRAM-SHA-256-PLUS channel
//! binding), and per-shard connection pool — parameterized over a small [`PgRuntime`]
//! trait with zero runtime dependencies and `#![forbid(unsafe_code)]`.
//!
//! ```no_run
//! use pg_client_core::{Error, NoTls, PgRuntime, connect};
//!
//! # async fn example<R: PgRuntime>(runtime: R) -> Result<(), Error> {
//! // There is nothing to spawn: the client does its own I/O as its queries are polled.
//! let client = connect(runtime, "host=localhost user=postgres", NoTls).await?;
//!
//! let rows = client.query("SELECT $1::TEXT", &[&"hello world"]).await?;
//! let value: &str = rows[0].get(0);
//! assert_eq!(value, "hello world");
//! # Ok(())
//! # }
//! ```
//!
//! Queries take `&self` and may run concurrently, pipelined on one connection in the order
//! they are first polled. [`Pool`] is a per-shard connection pool.
//!
//! # What the compiler prevents
//!
//! A client stays on its shard:
//!
//! ```compile_fail
//! fn check<T: Send>(_: T) {}
//! fn moves<R: pg_client_core::PgRuntime>(client: pg_client_core::Client<R>) {
//!     check(client);
//! }
//! ```
//!
//! A connection cannot go back to the pool while results are still arriving on it:
//!
//! ```compile_fail
//! # use pg_client_core::{PgRuntime, Pool, types::ToSql};
//! async fn returns_early<R: PgRuntime>(pool: &Pool<R>) {
//!     let client = pool.get().await.unwrap();
//!     let params: [&dyn ToSql; 0] = [];
//!     let stream = client.query_raw("SELECT 1", params).await.unwrap();
//!     drop(client);
//!     drop(stream);
//! }
//! ```
//!
//! A transaction cannot commit while results are still arriving in it:
//!
//! ```compile_fail
//! # use pg_client_core::{Client, PgRuntime, types::ToSql};
//! async fn commits_early<R: PgRuntime>(client: &mut Client<R>) {
//!     let tx = client.transaction().await.unwrap();
//!     let params: [&dyn ToSql; 0] = [];
//!     let stream = tx.query_raw("SELECT 1", params).await.unwrap();
//!     tx.commit().await.unwrap();
//!     drop(stream);
//! }
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(doc, deny(rustdoc::broken_intra_doc_links))]

pub mod auth;
pub mod binary_copy;
mod cancel;
mod client;
pub mod config;
mod conn;
mod copy;
pub mod error;
mod generic_client;
mod keepalive;
mod notifications;
mod obs;
pub mod pool;
mod portal;
mod prepare;
mod query;
pub mod row;
pub mod runtime;
mod simple_query;
mod startup;
mod statement;
mod statement_cache;
mod tls;
mod to_statement;
mod transaction;
mod transaction_builder;
mod transport;
pub mod types;

pub use crate::auth::{
    AuthContext, OAuthTokenProvider, PasswordProvider, RequireAuth, RequireAuthMethod,
};
#[cfg(feature = "cloud-auth")]
pub use crate::auth::{
    AwsCredentials, DEFAULT_RDS_IAM_EXPIRES_SECS, OAuthToken, build_rds_iam_auth_token,
    build_rds_iam_auth_token_at,
};
#[cfg(feature = "gssapi")]
pub use crate::auth::{GssapiConfig, GssapiCredentialsSource};
pub use crate::cancel::CancelToken;
pub use crate::client::{Client, connect};
pub use crate::config::{
    Config, GssEncMode, ReplicationMode, SslCertMode, SslMode, SslNegotiation, SslProtocolVersion,
};
pub use crate::copy::{CopyInSink, CopyOutStream};
pub use crate::error::{Error, SqlState};
pub use crate::generic_client::GenericClient;
pub use crate::keepalive::KeepaliveConfig;
pub use crate::notifications::{Notification, NotificationEvent, Notifications};
pub use crate::pool::{OnConnectHook, Pool, PoolConfig, PoolMetrics, PoolStatus, PooledClient};
pub use crate::portal::Portal;
pub use crate::query::RowStream;
pub use crate::row::{Row, SimpleQueryRow};
pub use crate::runtime::{NoBufferedStream, PgRuntime, RECEIVE_BUFFER, UnsupportedUnix};
pub use crate::simple_query::{SimpleColumn, SimpleQueryMessage, SimpleQueryStream};
pub use crate::statement::{Column, Statement};
#[cfg(feature = "rustls")]
pub use crate::tls::{AutoTls, RustlsConnector, RustlsConnectorBuilder};
pub use crate::tls::{NoTls, Tls};
pub use crate::to_statement::ToStatement;
pub use crate::transaction::Transaction;
pub use crate::transaction_builder::{IsolationLevel, TransactionBuilder};

use crate::types::ToSql;

fn slice_iter<'a>(
    s: &'a [&'a (dyn ToSql + Sync)],
) -> impl ExactSizeIterator<Item = &'a dyn ToSql> + 'a {
    s.iter().map(|s| *s as _)
}

/// Internals exposed for runtime adapter integration tests. Not part of the public API.
#[doc(hidden)]
pub mod __private {
    pub use crate::startup::{Opened, Startup, open};
    pub use crate::tls::negotiate;
    #[cfg(feature = "rustls")]
    pub use crate::tls::{cert_hash, root_store_from};
    pub use crate::transport::Transport;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::{Future, Pending};
    use std::io;
    use std::net::SocketAddr;
    use std::path::Path;
    use std::time::Duration;

    #[derive(Clone, Default)]
    struct SendRuntime;

    impl PgRuntime for SendRuntime {
        type TcpStream = UnsupportedUnix;
        type UnixStream = UnsupportedUnix;
        type BufferedTcpStream = NoBufferedStream;
        type BufferedUnixStream = NoBufferedStream;
        type Sleep = Pending<()>;
        type TaskHandle = ();

        async fn connect_tcp(
            &self,
            _addr: SocketAddr,
            _tcp_user_timeout: Option<Duration>,
            _keepalive: Option<&KeepaliveConfig>,
        ) -> io::Result<Self::TcpStream> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "dummy"))
        }

        async fn connect_unix(&self, _path: &Path) -> io::Result<Self::UnixStream> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "dummy"))
        }

        async fn resolve(&self, _host: &str, _port: u16) -> io::Result<Vec<SocketAddr>> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "dummy"))
        }

        fn sleep(&self, _duration: Duration) -> Self::Sleep {
            std::future::pending()
        }

        fn defer(&self, _work: Box<dyn FnOnce()>) {}

        fn spawn_local<F>(&self, _future: F) -> Self::TaskHandle
        where
            F: Future<Output = ()> + 'static,
        {
        }

        fn spawn_local_detached<F>(&self, _future: F)
        where
            F: Future<Output = ()> + 'static,
        {
        }
    }

    #[test]
    fn cancel_token_is_send_and_sync_when_runtime_is() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<CancelToken<SendRuntime>>();
    }

    #[test]
    fn async_client_and_pool_futures_monomorphize_without_layout_cycles() {
        // Forces concrete layout computation of query/prepare/query_typed/execute/pool
        // futures so recursive async cycles (E0391) fail at compile time inside this crate.
        async fn check_client(
            c: &'static mut Client<SendRuntime>,
            p: &'static Pool<SendRuntime>,
        ) -> Result<(), Error> {
            let _ = c.prepare("SELECT 1").await?;
            let _ = c.prepare_cached("SELECT 1").await?;
            c.clear_statement_cache();
            let _ = c.query_one("SELECT 1", &[]).await?;
            let _ = c
                .query_typed("SELECT $1", &[(&1i32, types::Type::INT4)])
                .await?;
            let _ = c.execute("SELECT 1", &[]).await?;
            let _ = c
                .execute_typed("SELECT $1", &[(&1i32, types::Type::INT4)])
                .await?;
            c.batch_execute("SELECT 1").await?;
            c.check_connection().await?;
            let _ = c
                .with_timeout(Duration::from_millis(50), c.query_one("SELECT 1", &[]))
                .await?;
            let tx = c
                .build_transaction()
                .statement_timeout(Duration::from_millis(500))
                .lock_timeout(Duration::from_millis(100))
                .start()
                .await?;
            let _ = tx
                .with_timeout(Duration::from_millis(50), tx.query_one("SELECT 1", &[]))
                .await?;
            tx.commit().await?;
            let _ = p.warm_up(1).await?;
            let _ = p.get().await?;
            let _ = p.metrics();
            p.close();
            Ok(())
        }
        fn assert_future_layout<A, B, F: Future>(_: fn(A, B) -> F) {
            assert!(std::mem::size_of::<F>() > 0);
        }
        assert_future_layout(check_client);
    }

    #[test]
    fn pool_config_rejects_nul_in_reset_on_return_sql_and_toggles_options() {
        let cfg = PoolConfig::<SendRuntime>::new(Config::new())
            .test_before_acquire(true)
            .reset_on_return(true);
        let dbg = format!("{cfg:?}");
        assert!(dbg.contains("test_before_acquire: true"));
        assert!(dbg.contains("DISCARD ALL"));

        let bad =
            PoolConfig::<SendRuntime>::new(Config::new()).reset_on_return_sql("RESET ALL\0bad");
        let err = Pool::new(bad, NoTls).unwrap_err();
        assert!(err.to_string().contains("NUL"));
    }

    #[cfg(feature = "tracing")]
    #[test]
    fn tracing_feature_emits_balanced_spans_and_notice_events() {
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::{Arc, Mutex};
        use tracing::span::{Attributes, Id, Record};
        use tracing::{Event, Metadata, Subscriber};

        struct RecordingSubscriber {
            next_id: AtomicU64,
            spans: Mutex<Vec<String>>,
            events: Mutex<Vec<String>>,
            balance: Mutex<i64>,
        }

        impl Subscriber for RecordingSubscriber {
            fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, span: &Attributes<'_>) -> Id {
                self.spans
                    .lock()
                    .unwrap()
                    .push(span.metadata().name().to_owned());
                Id::from_u64(self.next_id.fetch_add(1, Ordering::Relaxed))
            }
            fn record(&self, _span: &Id, _values: &Record<'_>) {}
            fn record_follows_from(&self, _span: &Id, _follows: &Id) {}
            fn event(&self, event: &Event<'_>) {
                self.events
                    .lock()
                    .unwrap()
                    .push(event.metadata().target().to_owned());
            }
            fn enter(&self, _span: &Id) {
                *self.balance.lock().unwrap() += 1;
            }
            fn exit(&self, _span: &Id) {
                *self.balance.lock().unwrap() -= 1;
            }
        }

        let sub = Arc::new(RecordingSubscriber {
            next_id: AtomicU64::new(1),
            spans: Mutex::new(Vec::new()),
            events: Mutex::new(Vec::new()),
            balance: Mutex::new(0),
        });
        let sub_ref = Arc::clone(&sub);
        tracing::subscriber::with_default(sub, || {
            let cfg = Config::<SendRuntime>::new();
            cfg.effective_notice_handler()(crate::error::DbError::for_test_notice());

            let pool = Pool::new(PoolConfig::new(cfg), NoTls).unwrap();
            pool.close();
            let err = futures_lite::future::block_on(pool.get()).unwrap_err();
            assert!(err.is_closed());
            let err2 = futures_lite::future::block_on(pool.warm_up(1)).unwrap_err();
            assert!(err2.is_closed());
        });

        let spans = sub_ref.spans.lock().unwrap();
        assert!(spans.iter().any(|s| s == "pg.pool.get"), "spans: {spans:?}");
        assert!(
            spans.iter().any(|s| s == "pg.pool.warm_up"),
            "spans: {spans:?}"
        );
        let events = sub_ref.events.lock().unwrap();
        assert!(
            events.iter().any(|t| t == "pg_client_core::notice"),
            "events: {events:?}"
        );
        assert_eq!(*sub_ref.balance.lock().unwrap(), 0);
    }
}
