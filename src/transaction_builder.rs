use crate::config::duration_to_pg_millis;
use crate::obs;
use crate::runtime::PgRuntime;
use crate::{Client, Error, Transaction};
use std::fmt::Write as _;
use std::time::Duration;

/// The isolation level of a database transaction.
#[derive(Debug, Copy, Clone)]
#[non_exhaustive]
pub enum IsolationLevel {
    /// Equivalent to `ReadCommitted`.
    ReadUncommitted,

    /// An individual statement in the transaction will see rows committed before it began.
    ReadCommitted,

    /// All statements in the transaction will see the same view of rows committed before the first query in the
    /// transaction.
    RepeatableRead,

    /// The reads and writes in this transaction must be able to be committed as an atomic "unit" with respect to reads
    /// and writes of all other concurrent serializable transactions without interleaving.
    Serializable,
}

/// A builder for database transactions.
pub struct TransactionBuilder<'a, R: PgRuntime> {
    client: &'a mut Client<R>,
    isolation_level: Option<IsolationLevel>,
    read_only: Option<bool>,
    deferrable: Option<bool>,
    statement_timeout: Option<Duration>,
    lock_timeout: Option<Duration>,
}

impl<'a, R: PgRuntime> TransactionBuilder<'a, R> {
    pub(crate) fn new(client: &'a mut Client<R>) -> TransactionBuilder<'a, R> {
        TransactionBuilder {
            client,
            isolation_level: None,
            read_only: None,
            deferrable: None,
            statement_timeout: None,
            lock_timeout: None,
        }
    }

    /// Sets the isolation level of the transaction.
    pub fn isolation_level(mut self, isolation_level: IsolationLevel) -> Self {
        self.isolation_level = Some(isolation_level);
        self
    }

    /// Sets the access mode of the transaction.
    pub fn read_only(mut self, read_only: bool) -> Self {
        self.read_only = Some(read_only);
        self
    }

    /// Sets the deferrability of the transaction.
    ///
    /// If the transaction is also serializable and read only, creation of the transaction may block, but when it
    /// completes the transaction is able to run with less overhead and a guarantee that it will not be aborted due to
    /// serialization failure.
    pub fn deferrable(mut self, deferrable: bool) -> Self {
        self.deferrable = Some(deferrable);
        self
    }

    /// Sets PostgreSQL's `statement_timeout` for this transaction only (`SET LOCAL
    /// statement_timeout = <ms>`), sent in the same round trip as `START TRANSACTION`.
    ///
    /// Reverts automatically when the transaction commits or rolls back, making it safe
    /// on pooled connections. Pass [`Duration::ZERO`] to disable `statement_timeout`
    /// for this transaction.
    pub fn statement_timeout(mut self, timeout: Duration) -> Self {
        self.statement_timeout = Some(timeout);
        self
    }

    /// Sets PostgreSQL's `lock_timeout` for this transaction only (`SET LOCAL
    /// lock_timeout = <ms>`), sent in the same round trip as `START TRANSACTION`.
    ///
    /// Reverts automatically when the transaction commits or rolls back, making it safe
    /// on pooled connections. Pass [`Duration::ZERO`] to disable `lock_timeout`
    /// for this transaction.
    pub fn lock_timeout(mut self, timeout: Duration) -> Self {
        self.lock_timeout = Some(timeout);
        self
    }

    /// Begins the transaction.
    ///
    /// The transaction will roll back by default - use the `commit` method to commit it.
    pub async fn start(self) -> Result<Transaction<'a, R>, Error> {
        let mut query = "START TRANSACTION".to_string();
        let mut first = true;

        if let Some(level) = self.isolation_level {
            first = false;

            query.push_str(" ISOLATION LEVEL ");
            let level = match level {
                IsolationLevel::ReadUncommitted => "READ UNCOMMITTED",
                IsolationLevel::ReadCommitted => "READ COMMITTED",
                IsolationLevel::RepeatableRead => "REPEATABLE READ",
                IsolationLevel::Serializable => "SERIALIZABLE",
            };
            query.push_str(level);
        }

        if let Some(read_only) = self.read_only {
            if !first {
                query.push(',');
            }
            first = false;

            let s = if read_only {
                " READ ONLY"
            } else {
                " READ WRITE"
            };
            query.push_str(s);
        }

        if let Some(deferrable) = self.deferrable {
            if !first {
                query.push(',');
            }

            let s = if deferrable {
                " DEFERRABLE"
            } else {
                " NOT DEFERRABLE"
            };
            query.push_str(s);
        }

        if let Some(timeout) = self.statement_timeout {
            let _ = write!(
                query,
                "; SET LOCAL statement_timeout = {}",
                duration_to_pg_millis(timeout)
            );
        }

        if let Some(timeout) = self.lock_timeout {
            let _ = write!(
                query,
                "; SET LOCAL lock_timeout = {}",
                duration_to_pg_millis(timeout)
            );
        }

        struct RollbackIfNotDone<'me, R: PgRuntime> {
            client: &'me Client<R>,
            done: bool,
        }

        impl<R: PgRuntime> Drop for RollbackIfNotDone<'_, R> {
            fn drop(&mut self) {
                if self.done {
                    return;
                }

                self.client.rollback_without_waiting(None);
            }
        }

        // This is done as `Future` created by this method can be dropped after
        // `RequestMessages` is synchronously send to the `Connection` by
        // `batch_execute()`, but before `Responses` is asynchronously polled to
        // completion. In that case `Transaction` won't be created and thus
        // won't be rolled back.
        obs::instrument!(
            async {
                {
                    let mut cleaner = RollbackIfNotDone {
                        client: self.client,
                        done: false,
                    };
                    self.client.batch_execute(&query).await?;
                    cleaner.done = true;
                }
                Ok(Transaction::new(self.client))
            },
            "pg.transaction",
            db.system = "postgresql",
            db.operation = "begin",
        )
        .await
    }
}
