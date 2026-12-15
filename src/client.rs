//! The client.

use crate::cancel::CancelToken;
use crate::conn::{Inner, Limits};
use crate::copy::{self, CopyInSink, CopyOutStream};
use crate::notifications::Notifications;
use crate::obs;
use crate::query::{self, RowStream};
use crate::runtime::PgRuntime;
use crate::simple_query::{SimpleQueryMessage, SimpleQueryStream};
use crate::startup::open;
use crate::statement_cache::StatementCache;
use crate::tls::Tls;
use crate::transaction_builder::TransactionBuilder;
use crate::types::{BorrowToSql, FromSqlOwned, ToSql, Type};
use crate::{
    Config, Error, Row, Statement, ToStatement, Transaction, prepare, simple_query, slice_iter,
};
use bytes::Buf;
use futures_lite::StreamExt;
use postgres_protocol::message::frontend;
use std::fmt;
use std::future::Future;
use std::rc::Rc;
use std::task::Poll;
use std::time::Duration;

/// Connects to a PostgreSQL database using `runtime`.
///
/// `config` is a libpq-style connection string, as [`Config`] describes. There is nothing
/// to spawn: the returned client does its own I/O as its queries are polled, and closing
/// is a matter of dropping it.
pub async fn connect<Rt: PgRuntime>(
    runtime: Rt,
    config: &str,
    tls: impl Into<Tls>,
) -> Result<Client<Rt>, Error> {
    config.parse::<Config>()?.connect_with(runtime, tls).await
}

impl<C> Config<C> {
    /// Opens a connection to a PostgreSQL database using `runtime`.
    pub async fn connect_with<Rt: PgRuntime>(
        &self,
        runtime: Rt,
        tls: impl Into<Tls>,
    ) -> Result<Client<Rt>, Error> {
        let resolved_owned;
        let effective = if self.service.is_some() {
            let mut cloned = self.clone();
            cloned.resolve_service()?;
            resolved_owned = cloned;
            &resolved_owned
        } else {
            self
        };
        let tls = tls.into().resolve(effective)?;
        let opened = open(&runtime, effective, &tls).await?;
        let cancel = CancelToken {
            runtime: runtime.clone(),
            target: opened.target,
            tls,
            process_id: opened.startup.process_id,
            secret_key: opened.startup.secret_key,
        };
        let inner = Inner::new(
            opened.transport,
            opened.read_leftover,
            opened.startup,
            Limits {
                max_pipeline_depth: effective.max_pipeline_depth,
                max_write_buffer_bytes: effective.max_write_buffer_bytes,
                max_buffered_response_bytes: effective.max_buffered_response_bytes,
                unread_stream_timeout: effective.unread_stream_timeout,
                max_queued_notifications: effective.max_queued_notifications,
                unnamed_statements: effective.unnamed_statements,
            },
            runtime,
            effective.effective_notice_handler(),
        );
        let cache_cap = if effective.unnamed_statements {
            0
        } else {
            effective.statement_cache_capacity
        };
        Ok(Client {
            inner,
            statement_cache: StatementCache::new(cache_cap),
            cancel,
        })
    }
}

impl<Rt: PgRuntime + Default> Config<Rt> {
    /// Opens a connection to a PostgreSQL database using `Rt::default()`.
    pub async fn connect(&self, tls: impl Into<Tls>) -> Result<Client<Rt>, Error> {
        self.connect_with(Rt::default(), tls).await
    }
}

/// A connection to a PostgreSQL database.
///
/// Queries take `&self` and may run concurrently, for instance through
/// `futures_lite::future::zip` or several tasks sharing an `Rc<Client>`. They are pipelined
/// on the connection in the order they are first polled.
///
/// A client belongs to its shard and is `!Send`. There is no task behind it: whichever
/// query is being polled does the I/O, so a task that owns a client takes the connection
/// with it when dropped.
pub struct Client<Rt: PgRuntime> {
    inner: Rc<Inner<Rt>>,
    statement_cache: StatementCache,
    cancel: CancelToken<Rt>,
}

impl<Rt: PgRuntime> fmt::Debug for Client<Rt> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client").finish_non_exhaustive()
    }
}

impl<Rt: PgRuntime> Client<Rt> {
    pub(crate) fn inner(&self) -> &Rc<Inner<Rt>> {
        &self.inner
    }

    /// Forgets a cached statement the server has just reported as stale.
    pub(crate) fn evict_if_stale(&self, statement: &Statement, error: &Error) {
        self.statement_cache.evict_if_stale(statement, error);
    }

    /// Queues a rollback from a `Drop`, without waiting for it.
    pub(crate) fn rollback_without_waiting(&self, savepoint: Option<&str>) {
        self.inner.send_control(|buf| {
            // A name containing NUL would have failed when the savepoint was created.
            let _ = match savepoint {
                Some(name) => frontend::query(&format!("ROLLBACK TO {name}"), buf),
                None => frontend::query("ROLLBACK", buf),
            };
        });
    }

    /// Queues a simple SQL query from the pool cleaner without waiting for a stream owner.
    ///
    /// Returns `false` if `sql` contains an interior NUL byte and could not be encoded.
    pub(crate) fn enqueue_simple_query_without_waiting(&self, sql: &str) -> bool {
        if sql.contains('\0') {
            return false;
        }
        self.inner.send_control(|buf| {
            let _ = frontend::query(sql, buf);
        });
        true
    }

    /// Clears this connection's per-connection `prepare_cached` statement cache.
    ///
    /// Useful after manually executing `DISCARD ALL`, `DISCARD PLANS`, or `DEALLOCATE ALL`.
    pub fn clear_statement_cache(&self) {
        self.statement_cache.clear();
    }

    /// Creates a new prepared statement.
    ///
    /// Prepared statements can be executed repeatedly, and may contain query parameters (indicated by `$1`, `$2`, etc),
    /// which are set when executed. Prepared statements can only be used with the connection that created them.
    pub async fn prepare(&self, query: &str) -> Result<Statement, Error> {
        self.prepare_typed(query, &[]).await
    }

    /// Like `prepare`, but allows the types of query parameters to be explicitly specified.
    ///
    /// The list of types may be smaller than the number of parameters - the types of the remaining parameters will be
    /// inferred. For example, `client.prepare_typed(query, &[])` is equivalent to `client.prepare(query)`.
    pub async fn prepare_typed(
        &self,
        query: &str,
        parameter_types: &[Type],
    ) -> Result<Statement, Error> {
        obs::instrument!(
            prepare::prepare(&self.inner, query, parameter_types),
            "pg.prepare",
            db.system = "postgresql",
            param_types = parameter_types.len(),
        )
        .await
    }

    /// Executes a statement, returning a vector of the resulting rows.
    ///
    /// A statement may contain parameters, specified by `$n`, where `n` is the index of the parameter of the list
    /// provided, 1-indexed.
    ///
    /// The `statement` argument can either be a `Statement`, or a raw query string. If the same statement will be
    /// repeatedly executed (perhaps with different query parameters), consider preparing the statement up front
    /// with the `prepare` method.
    pub async fn query<T>(
        &self,
        statement: &T,
        params: &[&(dyn ToSql + Sync)],
    ) -> Result<Vec<Row>, Error>
    where
        T: ?Sized + ToStatement,
    {
        self.query_raw(statement, slice_iter(params))
            .await?
            .try_collect()
            .await
    }

    /// Returns a vector of scalars.
    pub async fn query_scalar<R: FromSqlOwned, T>(
        &self,
        statement: &T,
        params: &[&(dyn ToSql + Sync)],
    ) -> Result<Vec<R>, Error>
    where
        T: ?Sized + ToStatement + fmt::Debug,
    {
        let rows: Vec<Row> = self
            .query_raw(statement, slice_iter(params))
            .await?
            .try_collect()
            .await?;

        if let Some(row) = rows.first()
            && row.len() != 1
        {
            return Err(Error::column_count());
        };

        rows.into_iter().map(|r| r.try_get(0)).collect()
    }

    /// Executes a statement which returns a single row, returning it.
    ///
    /// Returns an error if the query does not return exactly one row.
    ///
    /// A statement may contain parameters, specified by `$n`, where `n` is the index of the parameter of the list
    /// provided, 1-indexed.
    ///
    /// The `statement` argument can either be a `Statement`, or a raw query string. If the same statement will be
    /// repeatedly executed (perhaps with different query parameters), consider preparing the statement up front
    /// with the `prepare` method.
    pub async fn query_one<T>(
        &self,
        statement: &T,
        params: &[&(dyn ToSql + Sync)],
    ) -> Result<Row, Error>
    where
        T: ?Sized + ToStatement,
    {
        self.query_opt(statement, params)
            .await
            .and_then(|res| res.ok_or_else(Error::row_count))
    }

    /// Like [`Client::query_one`] but returns one scalar.
    pub async fn query_one_scalar<R: FromSqlOwned, T>(
        &self,
        statement: &T,
        params: &[&(dyn ToSql + Sync)],
    ) -> Result<R, Error>
    where
        T: ?Sized + ToStatement + fmt::Debug,
    {
        let row = self.query_one(statement, params).await?;

        if row.len() != 1 {
            return Err(Error::column_count());
        }

        row.try_get(0)
    }

    /// Executes a statements which returns zero or one rows, returning it.
    ///
    /// Returns an error if the query returns more than one row.
    ///
    /// A statement may contain parameters, specified by `$n`, where `n` is the index of the parameter of the list
    /// provided, 1-indexed.
    ///
    /// The `statement` argument can either be a `Statement`, or a raw query string. If the same statement will be
    /// repeatedly executed (perhaps with different query parameters), consider preparing the statement up front
    /// with the `prepare` method.
    pub async fn query_opt<T>(
        &self,
        statement: &T,
        params: &[&(dyn ToSql + Sync)],
    ) -> Result<Option<Row>, Error>
    where
        T: ?Sized + ToStatement,
    {
        let mut stream = self.query_raw(statement, slice_iter(params)).await?;

        let mut first = None;

        // Originally this was two calls to `try_next().await?`,
        // once for the first element, and second to error if more than one.
        //
        // However, this new form with only one .await in a loop generates
        // slightly smaller codegen/stack usage for the resulting future.
        while let Some(row) = stream.try_next().await? {
            if first.is_some() {
                return Err(Error::row_count());
            }

            first = Some(row);
        }

        Ok(first)
    }

    /// Like [`Client::query_opt`] but returns an optional scalar.
    pub async fn query_opt_scalar<R: FromSqlOwned, T>(
        &self,
        statement: &T,
        params: &[&(dyn ToSql + Sync)],
    ) -> Result<Option<R>, Error>
    where
        T: ?Sized + ToStatement + fmt::Debug,
    {
        let row = self.query_opt(statement, params).await?;

        if let Some(row) = &row
            && row.len() != 1
        {
            return Err(Error::column_count());
        }

        row.map(|x| x.try_get::<_, R>(0)).transpose()
    }

    /// The maximally flexible version of [`query`].
    ///
    /// A statement may contain parameters, specified by `$n`, where `n` is the index of the parameter of the list
    /// provided, 1-indexed.
    ///
    /// The `statement` argument can either be a `Statement`, or a raw query string. If the same statement will be
    /// repeatedly executed (perhaps with different query parameters), consider preparing the statement up front
    /// with the `prepare` method.
    ///
    /// [`query`]: #method.query
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn async_main<R: pg_client_core::PgRuntime>(client: &pg_client_core::Client<R>) -> Result<(), pg_client_core::Error> {
    /// use std::pin::pin;
    /// use futures_lite::StreamExt;
    ///
    /// let params: Vec<String> = vec![
    ///     "first param".into(),
    ///     "second param".into(),
    /// ];
    /// let mut it = pin!(client.query_raw(
    ///     "SELECT foo FROM bar WHERE biz = $1 AND baz = $2",
    ///     params,
    /// ).await?);
    ///
    /// while let Some(row) = it.try_next().await? {
    ///     let foo: i32 = row.get("foo");
    ///     println!("foo: {}", foo);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn query_raw<T, P, I>(
        &self,
        statement: &T,
        params: I,
    ) -> Result<RowStream<'_, Rt>, Error>
    where
        T: ?Sized + ToStatement,
        P: BorrowToSql,
        I: IntoIterator<Item = P>,
        I::IntoIter: ExactSizeIterator,
    {
        obs::instrument!(
            async {
                let converted = statement.__convert();
                let params = params.into_iter();
                if self.inner.unnamed_statements()
                    && params.len() == 0
                    && let Some(sql) = converted.as_query()
                {
                    return query::query_typed(&self.inner, sql, std::iter::empty::<(i32, Type)>())
                        .await;
                }
                let statement = converted.into_statement(&self.inner).await?;
                match query::query(&self.inner, statement.clone(), params).await {
                    Err(e) => {
                        self.statement_cache.evict_if_stale(&statement, &e);
                        Err(e)
                    }
                    ok => ok,
                }
            },
            "pg.query",
            db.system = "postgresql",
            db.operation = "query",
        )
        .await
    }

    /// Like `query`, but requires the types of query parameters to be explicitly specified.
    ///
    /// Compared to `query`, this method allows performing queries without three round trips (for
    /// prepare, execute, and close) by requiring the caller to specify parameter values along with
    /// their Postgres type. Thus, this is suitable in environments where prepared statements aren't
    /// supported (such as Cloudflare Workers with Hyperdrive).
    ///
    /// A statement may contain parameters, specified by `$n`, where `n` is the index of the
    /// parameter of the list provided, 1-indexed.
    pub async fn query_typed(
        &self,
        query: &str,
        params: &[(&(dyn ToSql + Sync), Type)],
    ) -> Result<Vec<Row>, Error> {
        self.query_typed_raw(query, params.iter().map(|(v, t)| (*v, t.clone())))
            .await?
            .try_collect()
            .await
    }

    /// Like `query_one`, but requires the types of query parameters to be explicitly specified.
    ///
    /// Compared to `query_one`, this method allows performing queries without three round trips (for
    /// prepare, execute, and close) by requiring the caller to specify parameter values along with
    /// their Postgres type. Thus, this is suitable in environments where prepared statements aren't
    /// supported (such as Cloudflare Workers with Hyperdrive).
    ///
    /// Executes a statement which returns a single row, returning it.
    ///
    /// Returns an error if the query does not return exactly one row.
    ///
    /// A statement may contain parameters, specified by `$n`, where `n` is the index of the parameter of the list
    /// provided, 1-indexed.
    ///
    pub async fn query_typed_one(
        &self,
        statement: &str,
        params: &[(&(dyn ToSql + Sync), Type)],
    ) -> Result<Row, Error> {
        self.query_typed_opt(statement, params)
            .await
            .and_then(|res| res.ok_or_else(Error::row_count))
    }

    /// Like `query_one`, but requires the types of query parameters to be explicitly specified.
    ///
    /// Compared to `query_one`, this method allows performing queries without three round trips (for
    /// prepare, execute, and close) by requiring the caller to specify parameter values along with
    /// their Postgres type. Thus, this is suitable in environments where prepared statements aren't
    /// supported (such as Cloudflare Workers with Hyperdrive).
    ///
    /// A statement may contain parameters, specified by `$n`, where `n` is the index of the
    /// parameter of the list provided, 1-indexed.
    /// Executes a statements which returns zero or one rows, returning it.
    ///
    /// Returns an error if the query returns more than one row.
    pub async fn query_typed_opt(
        &self,
        statement: &str,
        params: &[(&(dyn ToSql + Sync), Type)],
    ) -> Result<Option<Row>, Error> {
        let mut stream = self
            .query_typed_raw(statement, params.iter().map(|(v, t)| (*v, t.clone())))
            .await?;

        let mut first = None;

        // Originally this was two calls to `try_next().await?`,
        // once for the first element, and second to error if more than one.
        //
        // However, this new form with only one .await in a loop generates
        // slightly smaller codegen/stack usage for the resulting future.
        while let Some(row) = stream.try_next().await? {
            if first.is_some() {
                return Err(Error::row_count());
            }

            first = Some(row);
        }

        Ok(first)
    }

    /// The maximally flexible version of [`query_typed`].
    ///
    /// Compared to `query`, this method allows performing queries without three round trips (for
    /// prepare, execute, and close) by requiring the caller to specify parameter values along with
    /// their Postgres type. Thus, this is suitable in environments where prepared statements aren't
    /// supported (such as Cloudflare Workers with Hyperdrive).
    ///
    /// A statement may contain parameters, specified by `$n`, where `n` is the index of the
    /// parameter of the list provided, 1-indexed.
    ///
    /// [`query_typed`]: #method.query_typed
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn async_main<R: pg_client_core::PgRuntime>(client: &pg_client_core::Client<R>) -> Result<(), pg_client_core::Error> {
    /// use std::pin::pin;
    /// use futures_lite::StreamExt;
    /// use pg_client_core::types::Type;
    ///
    /// let params: Vec<(String, Type)> = vec![
    ///     ("first param".into(), Type::TEXT),
    ///     ("second param".into(), Type::TEXT),
    /// ];
    /// let mut it = pin!(client.query_typed_raw(
    ///     "SELECT foo FROM bar WHERE biz = $1 AND baz = $2",
    ///     params,
    /// ).await?);
    ///
    /// while let Some(row) = it.try_next().await? {
    ///     let foo: i32 = row.get("foo");
    ///     println!("foo: {}", foo);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn query_typed_raw<P, I>(
        &self,
        query: &str,
        params: I,
    ) -> Result<RowStream<'_, Rt>, Error>
    where
        P: BorrowToSql,
        I: IntoIterator<Item = (P, Type)>,
    {
        obs::instrument!(
            query::query_typed(&self.inner, query, params),
            "pg.query",
            db.system = "postgresql",
            db.operation = "query_typed",
        )
        .await
    }

    /// Executes a statement, returning the number of rows modified.
    ///
    /// A statement may contain parameters, specified by `$n`, where `n` is the index of the parameter of the list
    /// provided, 1-indexed.
    ///
    /// The `statement` argument can either be a `Statement`, or a raw query string. If the same statement will be
    /// repeatedly executed (perhaps with different query parameters), consider preparing the statement up front
    /// with the `prepare` method.
    ///
    /// If the statement does not modify any rows (e.g. `SELECT`), 0 is returned.
    pub async fn execute<T>(
        &self,
        statement: &T,
        params: &[&(dyn ToSql + Sync)],
    ) -> Result<u64, Error>
    where
        T: ?Sized + ToStatement,
    {
        self.execute_raw(statement, slice_iter(params)).await
    }

    /// Executes a statement, returning the number of rows modified.
    ///
    /// A statement may contain parameters, specified by `$n`, where `n` is the index of the parameter of the list
    /// provided, 1-indexed.
    ///
    /// The `statement` argument can either be a `Statement`, or a raw query string. If the same statement will be
    /// repeatedly executed (perhaps with different query parameters), consider preparing the statement up front
    /// with the `prepare` method.
    ///
    /// If the statement does not modify any rows (e.g. `SELECT`), 0 is returned.
    pub async fn execute_typed(
        &self,
        statement: &str,
        params: &[(&(dyn ToSql + Sync), Type)],
    ) -> Result<u64, Error> {
        obs::instrument!(
            query::execute_typed(
                &self.inner,
                statement,
                params.iter().map(|(v, t)| (*v, t.clone())),
            ),
            "pg.query",
            db.system = "postgresql",
            db.operation = "execute_typed",
        )
        .await
    }

    /// The maximally flexible version of [`execute`].
    ///
    /// A statement may contain parameters, specified by `$n`, where `n` is the index of the parameter of the list
    /// provided, 1-indexed.
    ///
    /// The `statement` argument can either be a `Statement`, or a raw query string. If the same statement will be
    /// repeatedly executed (perhaps with different query parameters), consider preparing the statement up front
    /// with the `prepare` method.
    ///
    /// [`execute`]: #method.execute
    pub async fn execute_raw<T, P, I>(&self, statement: &T, params: I) -> Result<u64, Error>
    where
        T: ?Sized + ToStatement,
        P: BorrowToSql,
        I: IntoIterator<Item = P>,
        I::IntoIter: ExactSizeIterator,
    {
        obs::instrument!(
            async {
                let converted = statement.__convert();
                let params = params.into_iter();
                if self.inner.unnamed_statements()
                    && params.len() == 0
                    && let Some(sql) = converted.as_query()
                {
                    return query::execute_typed(
                        &self.inner,
                        sql,
                        std::iter::empty::<(i32, Type)>(),
                    )
                    .await;
                }
                let statement = converted.into_statement(&self.inner).await?;
                let result = query::execute(&self.inner, statement.clone(), params).await;
                if let Err(e) = &result {
                    self.statement_cache.evict_if_stale(&statement, e);
                }
                result
            },
            "pg.query",
            db.system = "postgresql",
            db.operation = "execute",
        )
        .await
    }

    /// Executes a `COPY FROM STDIN` statement, returning a sink used to write the copy data.
    ///
    /// PostgreSQL does not support parameters in `COPY` statements, so this method does not take any. The copy *must*
    /// be explicitly completed via the `finish` method. If it is not, dropping the sink aborts the copy and the
    /// connection stays usable.
    ///
    /// Later queries on this client wait until the copy ends, because the server accepts nothing else meanwhile.
    pub async fn copy_in<T, U>(&self, statement: &T) -> Result<CopyInSink<'_, U, Rt>, Error>
    where
        T: ?Sized + ToStatement,
        U: Buf + 'static,
    {
        obs::instrument!(
            async {
                let statement = statement.__convert().into_statement(&self.inner).await?;
                copy::copy_in(&self.inner, statement.clone())
                    .await
                    .inspect_err(|e| self.statement_cache.evict_if_stale(&statement, e))
            },
            "pg.copy",
            db.system = "postgresql",
            db.operation = "copy_in",
        )
        .await
    }

    /// Executes a `COPY TO STDOUT` statement, returning a stream of the resulting data.
    ///
    /// PostgreSQL does not support parameters in `COPY` statements, so this method does not take any.
    pub async fn copy_out<T>(&self, statement: &T) -> Result<CopyOutStream<'_, Rt>, Error>
    where
        T: ?Sized + ToStatement,
    {
        obs::instrument!(
            async {
                let statement = statement.__convert().into_statement(&self.inner).await?;
                copy::copy_out(&self.inner, statement.clone())
                    .await
                    .inspect_err(|e| self.statement_cache.evict_if_stale(&statement, e))
            },
            "pg.copy",
            db.system = "postgresql",
            db.operation = "copy_out",
        )
        .await
    }

    /// Like [`prepare`](Self::prepare), but keeps the statement in a bounded per-connection
    /// cache keyed by SQL, so that repeating a query costs no extra round trips. This is
    /// worth most on pooled connections, which would otherwise prepare again on every
    /// checkout.
    ///
    /// If the server reports a cached statement as stale, because a schema change altered
    /// its result or `DEALLOCATE` or `DISCARD` removed it, the query fails with that error
    /// and the entry is dropped, so that preparing again gets a fresh one.
    ///
    /// [`Config::statement_cache_capacity`] sets the size.
    pub async fn prepare_cached(&self, query: &str) -> Result<Statement, Error> {
        if let Some(statement) = self.statement_cache.get(query) {
            obs::trace_debug!(cache_hit = true, "pg.prepare_cached");
            return Ok(statement);
        }
        obs::trace_debug!(cache_hit = false, "pg.prepare_cached");
        let statement = self.prepare(query).await?;
        self.statement_cache.insert(query, &statement);
        Ok(statement)
    }

    /// The notifications arriving on this connection, as a stream. Run `LISTEN` first, as
    /// an ordinary statement.
    ///
    /// There is no task behind a client, so notifications are read when something on the
    /// client is polled, and this stream is the natural thing. Keep awaiting it in a task
    /// for as long as you want to listen; queries on the same client keep working
    /// alongside it:
    ///
    /// ```no_run
    /// # use pg_client_core::{Client, Error, NotificationEvent, PgRuntime};
    /// # use futures_lite::StreamExt;
    /// # use std::rc::Rc;
    /// # async fn example<R: PgRuntime>(client: Rc<Client<R>>) -> Result<(), Error> {
    /// client.batch_execute("LISTEN orders").await?;
    /// let mut notifications = std::pin::pin!(client.notifications());
    /// while let Some(event) = notifications.next().await {
    ///     match event? {
    ///         NotificationEvent::Notification(n) => {
    ///             let row = client.query_one("SELECT $1::TEXT", &[&n.payload()]).await?;
    ///             let _ = row;
    ///         }
    ///         NotificationEvent::Lost(n) => log::warn!("{n} notifications dropped"),
    ///     }
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// Notifications that arrive while nothing takes them are held, up to
    /// [`Config::max_queued_notifications`](crate::Config::max_queued_notifications);
    /// past that the oldest are dropped and the stream reports how many as
    /// [`NotificationEvent::Lost`](crate::NotificationEvent::Lost). A connection failure
    /// ends the stream with one error.
    /// Only one stream may be open per client at a time: a second one yields an error for
    /// which [`Error::is_notifications_taken`] is true, then ends. Dropping the stream
    /// keeps what was held for the next one.
    ///
    /// A notification read while a query on this client is being answered may come out
    /// of the stream before that query's own result is taken; the server promises
    /// delivery after the notifying transaction commits, and nothing about order against
    /// your own results. Behind a row stream nobody reads, this waits as a query would
    /// and yields the buffer-full error after
    /// [`unread_stream_timeout`](crate::Config::unread_stream_timeout), then waits on.
    ///
    /// A pooled connection on which this was called is closed when it goes back to the
    /// pool, so its `LISTEN` subscriptions never reach another borrower.
    pub fn notifications(&self) -> Notifications<'_, Rt> {
        Notifications::new(&self.inner)
    }

    /// Executes a sequence of SQL statements using the simple query protocol.
    ///
    /// Statements should be separated by semicolons. If an error occurs, execution of the sequence will stop at that
    /// point. This is intended for use when, for example, initializing a database schema.
    ///
    /// # Warning
    ///
    /// Prepared statements should be use for any query which contains user-specified data, as they provided the
    /// functionality to safely embed that data in the request. Do not form statements via string concatenation and pass
    /// them to this method!
    pub async fn batch_execute(&self, query: &str) -> Result<(), Error> {
        obs::instrument!(
            simple_query::batch_execute(&self.inner, query),
            "pg.query",
            db.system = "postgresql",
            db.operation = "batch_execute",
        )
        .await
    }

    /// Executes a sequence of SQL statements using the simple query protocol, returning the resulting rows.
    ///
    /// Statements should be separated by semicolons. If an error occurs, execution of the sequence will stop at that
    /// point. The simple query protocol returns the values in rows as strings rather than in their binary encodings,
    /// so the associated row type doesn't work with the `FromSql` trait. Rather than simply returning a list of the
    /// rows, this method returns a list of an enum which indicates either the completion of one of the commands,
    /// or a row of data. This preserves the framing between the separate statements in the request.
    ///
    /// # Warning
    ///
    /// Prepared statements should be use for any query which contains user-specified data, as they provided the
    /// functionality to safely embed that data in the request. Do not form statements via string concatenation and pass
    /// them to this method!
    pub async fn simple_query(&self, query: &str) -> Result<Vec<SimpleQueryMessage>, Error> {
        self.simple_query_raw(query).await?.try_collect().await
    }

    /// Like [`simple_query`](Self::simple_query), but returns a stream rather than collecting the results.
    pub async fn simple_query_raw(&self, query: &str) -> Result<SimpleQueryStream<'_, Rt>, Error> {
        obs::instrument!(
            simple_query::simple_query(&self.inner, query),
            "pg.query",
            db.system = "postgresql",
            db.operation = "simple_query",
        )
        .await
    }

    /// Check that the connection is alive and wait for the confirmation.
    pub async fn check_connection(&self) -> Result<(), Error> {
        obs::instrument!(
            query::sync(&self.inner),
            "pg.query",
            db.system = "postgresql",
            db.operation = "check_connection",
        )
        .await
    }

    /// Constructs a cancellation token that can later be used to request cancellation of a query running on the
    /// connection associated with this client.
    pub fn cancel_token(&self) -> CancelToken<Rt> {
        self.cancel.clone()
    }

    /// Runs `future` with a client-side deadline of `timeout`.
    ///
    /// If `future` completes before `timeout` elapses, its result is returned directly.
    /// If `timeout` expires first, `future` is dropped (abandoning its in-flight ticket
    /// cleanly), a best-effort detached PostgreSQL `CancelRequest` is sent via
    /// [`cancel_token`](Self::cancel_token) (when the connection is still open) so the
    /// server stops executing promptly, and an error with [`Error::is_timeout`] is
    /// returned.
    ///
    /// # Pipelining note
    ///
    /// PostgreSQL's wire-level `CancelRequest` cancels whichever statement the backend is
    /// currently executing on this connection, not a specific pipelined query. On heavily
    /// pipelined connections, prefer server-side [`Config::statement_timeout`] or
    /// [`TransactionBuilder::statement_timeout`] when you need per-statement isolation
    /// without affecting sibling queries.
    pub async fn with_timeout<F, T>(&self, timeout: Duration, future: F) -> Result<T, Error>
    where
        F: Future<Output = Result<T, Error>>,
    {
        let outcome = {
            let mut future = std::pin::pin!(future);
            let mut sleep = std::pin::pin!(self.cancel.runtime.sleep(timeout));
            std::future::poll_fn(|cx| {
                // Poll `future` first so an already-ready result wins over a zero/expired timeout.
                if let Poll::Ready(res) = future.as_mut().poll(cx) {
                    return Poll::Ready(Ok(res));
                }
                if sleep.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(()));
                }
                Poll::Pending
            })
            .await
        };

        match outcome {
            Ok(result) => result,
            Err(()) => {
                obs::trace_warn!(
                    timeout_ms = timeout.as_millis() as u64,
                    "pg.query client timeout expired; sending best-effort CancelRequest"
                );
                if !self.is_closed() {
                    let cancel = self.cancel.clone();
                    self.cancel.runtime.spawn_local_detached(async move {
                        let _ = cancel.cancel_query().await;
                    });
                }
                Err(Error::timeout())
            }
        }
    }

    /// Closes the connection gracefully: finishes what is on it, tells the server, and
    /// closes the socket. Simply dropping a client also closes it, but the server may log
    /// that as an unexpected disconnect, and anything unsent is lost.
    ///
    /// A connection that has already failed closes without an error.
    pub async fn close(self) -> Result<(), Error> {
        self.inner.close().await
    }

    /// Begins a new database transaction.
    ///
    /// The transaction will roll back by default - use the `commit` method to commit it.
    pub async fn transaction(&mut self) -> Result<Transaction<'_, Rt>, Error> {
        self.build_transaction().start().await
    }

    /// Returns a builder for a transaction with custom settings.
    ///
    /// Unlike the `transaction` method, the builder can be used to control the transaction's isolation level and other
    /// attributes.
    pub fn build_transaction(&mut self) -> TransactionBuilder<'_, Rt> {
        TransactionBuilder::new(self)
    }

    /// Clears the client's type information cache.
    ///
    /// When user-defined types are used in a query, the client loads their definitions from the database and caches
    /// them for the lifetime of the client. If those definitions are changed in the database, this method can be used
    /// to flush the local cache and allow the new, updated definitions to be loaded.
    pub fn clear_type_cache(&self) {
        self.inner.type_cache().clear();
    }

    /// Determines if the connection to the server has already closed.
    ///
    /// In that case, all future queries will fail. An idle client has nothing polling its
    /// socket, so it learns of a closed connection on its next query.
    pub fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }

    /// Returns the value of a runtime parameter reported by the server, such as
    /// `server_version`.
    pub fn parameter(&self, name: &str) -> Option<String> {
        self.inner.parameter(name)
    }
}
