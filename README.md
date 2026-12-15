# `pg-client-core`

> [!WARNING]
> **NB: Beta software — use with caution.** This crate is in beta and under active development; public APIs and interfaces may change without further notice prior to `1.0`.

Pure-Rust, runtime-agnostic, **`#![forbid(unsafe_code)]`** **driverless, thread-per-core (`!Send`) PostgreSQL client & per-shard connection pool core** — zero Tokio, zero Glommio, zero `Arc`/`Mutex`/channel overhead on the query path.

Bring any single-threaded / local-executor runtime (**Glommio `io_uring`**, **Tokio `LocalSet`**, **Monoio**, **Compio**, **`smol::LocalExecutor`**, or a deterministic simulator) by implementing the small `PgRuntime` trait.

Powers [`glommio-postgres`](https://github.com/dahankzter/glommio-postgres).

---

## Key Properties

- **Driverless (`poll`-driven) connection core:** No background connection task to spawn, detach, or babysit. Whichever query future is being polled flushes writes, reads responses, and routes FIFO tickets; dropping a task cleanly takes its connection with it.
- **Zero locks or atomics on the query path (`Rc<RefCell<...>>`):** Designed for thread-per-core / shard-local architectures with cooperative message & byte budgets so one huge result never starves sibling tasks on the same shard.
- **Zero-copy completion-read fast path:** `PgRuntime::buffer_tcp` / `PgRuntime::buffer_unix` allow completion-based runtimes (such as Glommio `io_uring` `Preallocated` / multishot buffers) to feed bytes directly via `AsyncBufRead::poll_fill_buf` + `consume` without intermediate copies.
- **Cancel-safe by construction:** Dropping a query, row stream, statement, portal, or `COPY IN` sink mid-flight never corrupts protocol framing or stalls later pipelined queries; bounded response buffering + `unread_stream_timeout` prevent abandoned streams from wedging a connection.
- **Same-tick pipeline coalescing:** `PgRuntime::defer` batches queries queued by one or several tasks in the same executor tick into a single socket write.
- **First-class TLS, auth & libpq connection strings:** Full PostgreSQL 18 URI (`postgresql://` / `postgres://`) and `key=value` connection-string parity (50 options, 36 `PG*` env vars via `Config::from_env()` / `apply_env_defaults()`), pure-Rust `.pgpass` (`passfile`) and `pg_service.conf` (`service`/`servicefile`) loaders, optional `rustls` (enabled by default) with `AutoTls` (builds `RustlsConnector` directly from `sslrootcert`, `sslcert`, `sslkey`, `sslcertmode`, `sslsni`, `ssl_min/max_protocol_version`, `sslcrl`/`sslcrldir`, `sslkeylogfile`), `SSLRequest` & PG 17 `sslnegotiation=direct` (`ALPN: postgresql`), all 6 `sslmode` values (`disable|allow|prefer|require|verify-ca|verify-full`), ergonomic `RustlsConnector::builder()`, SCRAM-SHA-256 and SCRAM-SHA-256-PLUS (`channel_binding`), PostgreSQL 18 SASL `OAUTHBEARER` (RFC 7628), libpq `require_auth` downgrade protection, dynamic per-connection `PasswordProvider` / `OAuthTokenProvider`, optional pure-Rust Kerberos 5 / GSS-API (`gssapi` via `kerberos-gss`), optional AWS RDS IAM SigV4 & OIDC helpers (`cloud-auth` via `cloud-auth-core` / `cloud-auth-sigv4`), MD5, cleartext, multi-host failover, `load_balance_hosts`, and full `target_session_attrs` (`any|read-write|read-only|primary|standby|prefer-standby`).
- **Per-shard connection pool (`Pool<R>`), observability & PgBouncer compatibility:** Lock-free `Vec` checkout, FIFO waiters, bounded `max_connecting`, idle/lifetime expiry, `PoolConfig::on_connect_sql` / `on_connect` session init hooks, `PoolConfig::test_before_acquire` (`check_connection()` ping with dead-idle retry), `PoolConfig::reset_on_return` / `reset_on_return_sql` (`DISCARD ALL` / `RESET ALL` in the background cleaner with automatic statement-cache invalidation), `Pool::warm_up`, `Pool::close` / `is_closed`, cumulative `Pool::metrics()` (`PoolMetrics`), optional `tracing` feature emitting async-safe structured spans/events (`pg.connect`, `pg.query`, `pg.prepare`, `pg.copy`, `pg.transaction`, `pg.cancel`, `pg.pool.*`), background dirty-connection draining/cancellation, and `Config::unnamed_statements(true)` (also configurable via `pgbouncer=true`) for PgBouncer / AWS RDS Proxy transaction-pooling mode.
- **Typed session, transaction & per-query timeouts:** Zero-RTT startup session timeouts (`Config::{statement_timeout, lock_timeout, idle_in_transaction_session_timeout, idle_session_timeout}`, also accepted in URI/KV connection strings and preserved across `DISCARD ALL`), single-round-trip per-transaction `SET LOCAL` timeouts (`TransactionBuilder::{statement_timeout, lock_timeout}`), and client-side per-operation deadlines with automatic best-effort `CancelRequest` (`Client::with_timeout` / `Transaction::with_timeout` / `GenericClient::with_timeout`).
- **Full `postgres-types` ecosystem compatibility:** Re-exports `postgres-types` as `types` with all `derive`, `array-impls`, and `with-*` feature flags.

---

## Implementing a Runtime Adapter

Implement `PgRuntime` on a zero-sized marker type (e.g., `#[derive(Clone, Copy, Default)] pub struct MyRuntime;`) and expose concrete type aliases:

```rust,ignore
pub type Config = pg_client_core::Config<MyRuntime>;
pub type PoolConfig = pg_client_core::PoolConfig<MyRuntime>;
pub type Pool = pg_client_core::Pool<MyRuntime>;
pub type Client = pg_client_core::Client<MyRuntime>;
```

When `MyRuntime: PgRuntime + Default`, `Config::connect(tls)` and `Pool::new(pool_config, tls)` work directly without passing the runtime on every call, and `CancelToken<MyRuntime>` is automatically `Send + Sync` whenever `MyRuntime: Send + Sync`.

---

## Verification

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --all-features --no-deps
```

Includes 190+ deterministic scripted-server, cancellation-at-every-poll-point, and randomized schedule fuzz tests running with zero sockets or OS runtime dependencies.

---

## License & Attribution

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option.
Parts of the client API, `Config`, `Error`, `Row`, and `COPY` modules are adapted from [`rust-postgres`](https://github.com/sfackler/rust-postgres); see [THIRD_PARTY.md](THIRD_PARTY.md).
