//! Prepared statements.

use crate::Error;
use crate::conn::{CloseSender, Inner};
use crate::runtime::PgRuntime;
use crate::types::Type;
use std::rc::{Rc, Weak};

struct StatementInner {
    conn: Weak<dyn CloseSender>,
    conn_id: u64,
    name: String,
    params: Vec<Type>,
    columns: Vec<Column>,
}

impl Drop for StatementInner {
    fn drop(&mut self) {
        if self.name.is_empty() {
            // Unnamed statements don't need to be closed
            return;
        }
        if let Some(conn) = self.conn.upgrade() {
            conn.send_close_target(b'S', &self.name);
        }
    }
}

/// A prepared statement.
///
/// Prepared statements can only be used with the connection that created them. Using one
/// on another connection returns an error.
#[derive(Clone)]
pub struct Statement(Rc<StatementInner>);

impl Statement {
    pub(crate) fn new<R: PgRuntime>(
        conn: &Rc<Inner<R>>,
        name: String,
        params: Vec<Type>,
        columns: Vec<Column>,
    ) -> Statement {
        let weak: Weak<dyn CloseSender> = Rc::downgrade(conn) as Weak<dyn CloseSender>;
        Statement(Rc::new(StatementInner {
            conn: weak,
            conn_id: conn.id(),
            name,
            params,
            columns,
        }))
    }

    pub(crate) fn unnamed(params: Vec<Type>, columns: Vec<Column>) -> Statement {
        let weak: Weak<crate::conn::NoopCloseSender> = Weak::new();
        Statement(Rc::new(StatementInner {
            conn: weak,
            conn_id: u64::MAX,
            name: String::new(),
            params,
            columns,
        }))
    }

    pub(crate) fn name(&self) -> &str {
        &self.0.name
    }

    /// Fails if this statement was prepared on a different connection. Whatever has this
    /// name there is some other query.
    pub(crate) fn check_connection<R: PgRuntime>(&self, conn: &Inner<R>) -> Result<(), Error> {
        if self.0.conn_id != conn.id() {
            return Err(Error::statement_wrong_connection());
        }
        Ok(())
    }

    /// Returns the expected types of the statement's parameters.
    pub fn params(&self) -> &[Type] {
        &self.0.params
    }

    /// Returns information about the columns returned when the statement is queried.
    pub fn columns(&self) -> &[Column] {
        &self.0.columns
    }
}

impl std::fmt::Debug for Statement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> Result<(), std::fmt::Error> {
        f.debug_struct("Statement")
            .field("name", &self.0.name)
            .field("params", &self.0.params)
            .field("columns", &self.0.columns)
            .finish_non_exhaustive()
    }
}

/// Information about a column of a query.
#[derive(Debug)]
pub struct Column {
    pub(crate) name: String,
    pub(crate) table_oid: Option<u32>,
    pub(crate) column_id: Option<i16>,
    pub(crate) type_modifier: i32,
    pub(crate) r#type: Type,
}

impl Column {
    /// Returns the name of the column.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the OID of the underlying database table.
    pub fn table_oid(&self) -> Option<u32> {
        self.table_oid
    }

    /// Return the column ID within the underlying database table.
    pub fn column_id(&self) -> Option<i16> {
        self.column_id
    }

    /// Return the type modifier
    pub fn type_modifier(&self) -> i32 {
        self.type_modifier
    }

    /// Returns the type of the column.
    pub fn type_(&self) -> &Type {
        &self.r#type
    }
}
