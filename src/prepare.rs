//! Preparing statements, and loading the definitions of types they mention.

use crate::conn::{Inner, TicketKind};
use crate::error::SqlState;
use crate::runtime::PgRuntime;
use crate::statement::Column;
use crate::statement_cache::is_stale_statement_error;
use crate::types::{Field, Kind, Oid, Type};
use crate::{Error, Statement, query, slice_iter};
use fallible_iterator::FallibleIterator;
use futures_lite::StreamExt;
use log::debug;
use postgres_protocol::message::backend::Message;
use postgres_protocol::message::frontend;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;

const TYPEINFO_QUERY: &str = "\
SELECT t.typname, t.typtype, t.typelem, r.rngsubtype, t.typbasetype, n.nspname, t.typrelid
FROM pg_catalog.pg_type t
LEFT OUTER JOIN pg_catalog.pg_range r ON r.rngtypid = t.oid
INNER JOIN pg_catalog.pg_namespace n ON t.typnamespace = n.oid
WHERE t.oid = $1
";

// Range types weren't added until Postgres 9.2, so pg_range may not exist
const TYPEINFO_FALLBACK_QUERY: &str = "\
SELECT t.typname, t.typtype, t.typelem, NULL::OID, t.typbasetype, n.nspname, t.typrelid
FROM pg_catalog.pg_type t
INNER JOIN pg_catalog.pg_namespace n ON t.typnamespace = n.oid
WHERE t.oid = $1
";

const TYPEINFO_ENUM_QUERY: &str = "\
SELECT enumlabel
FROM pg_catalog.pg_enum
WHERE enumtypid = $1
ORDER BY enumsortorder
";

// Postgres 9.0 didn't have enumsortorder
const TYPEINFO_ENUM_FALLBACK_QUERY: &str = "\
SELECT enumlabel
FROM pg_catalog.pg_enum
WHERE enumtypid = $1
ORDER BY oid
";

const TYPEINFO_COMPOSITE_QUERY: &str = "\
SELECT attname, atttypid
FROM pg_catalog.pg_attribute
WHERE attrelid = $1
AND NOT attisdropped
AND attnum > 0
ORDER BY attnum
";

thread_local! {
    // Statement names only need to be unique per connection, and a connection never
    // leaves its thread.
    static NEXT_ID: Cell<u64> = const { Cell::new(0) };
}

/// Type definitions a connection has already loaded, and the statements that load them.
#[derive(Default)]
pub(crate) struct TypeCache(RefCell<CachedTypes>);

#[derive(Default)]
struct CachedTypes {
    typeinfo: Option<Statement>,
    typeinfo_composite: Option<Statement>,
    typeinfo_enum: Option<Statement>,
    types: HashMap<Oid, Type>,
}

impl TypeCache {
    pub(crate) fn clear(&self) {
        self.0.borrow_mut().types.clear();
    }

    /// Our lookup statements can vanish too, through `DEALLOCATE` or `DISCARD`. Without
    /// this, every later lookup of an unknown type would keep failing.
    fn forget_statements_if_stale(&self, error: &Error) {
        if is_stale_statement_error(error) {
            let stale = {
                let mut cached = self.0.borrow_mut();
                (
                    cached.typeinfo.take(),
                    cached.typeinfo_composite.take(),
                    cached.typeinfo_enum.take(),
                )
            };
            // Dropping sends a Close, so not while borrowed.
            drop(stale);
        }
    }
}

/// Sends `Close` if dropped, for a statement on the server that no `Statement` owns yet.
/// Looking up its types can take several queries, and the caller may go away during them.
struct UnownedStatement<'a, R: PgRuntime> {
    conn: &'a Inner<R>,
    name: Option<String>,
}

impl<R: PgRuntime> UnownedStatement<'_, R> {
    fn into_name(mut self) -> String {
        self.name.take().expect("taken only once")
    }
}

impl<R: PgRuntime> Drop for UnownedStatement<'_, R> {
    fn drop(&mut self) {
        if let Some(name) = &self.name {
            self.conn.send_close(|buf| {
                // Our own statement names contain no NUL, so this cannot fail.
                let _ = frontend::close(b'S', name, buf);
                frontend::sync(buf);
            });
        }
    }
}

pub(crate) async fn prepare<R: PgRuntime>(
    conn: &Rc<Inner<R>>,
    query: &str,
    types: &[Type],
) -> Result<Statement, Error> {
    let name = format!("s{}", NEXT_ID.with(|id| id.replace(id.get() + 1)));
    if types.is_empty() {
        debug!("preparing query {name}: {query}");
    } else {
        debug!("preparing query {name} with types {types:?}: {query}");
    }

    let mut responses = conn
        .send(TicketKind::Extended, |buf| {
            frontend::parse(&name, query, types.iter().map(Type::oid), buf)
                .map_err(Error::encode)?;
            frontend::describe(b'S', &name, buf).map_err(Error::encode)?;
            frontend::sync(buf);
            Ok(())
        })
        .await?;
    responses.close_statement_if_discarded(name.clone());

    match responses.next().await {
        Ok(Message::ParseComplete) => {}
        Ok(_) => return Err(Error::unexpected_message()),
        Err(e) => {
            // The server refused it, so there is no statement to close. Any other error
            // only means the answer is not coming here, and the Parse may yet succeed.
            if e.code().is_some() {
                responses.statement_adopted();
            }
            return Err(e);
        }
    }

    let parameter_description = match responses.next().await? {
        Message::ParameterDescription(body) => body,
        _ => return Err(Error::unexpected_message()),
    };

    let row_description = match responses.next().await? {
        Message::RowDescription(body) => Some(body),
        Message::NoData => None,
        _ => return Err(Error::unexpected_message()),
    };

    // From here on it exists on the server, whatever happens to this future.
    responses.statement_adopted();
    drop(responses);
    let unowned = UnownedStatement {
        conn,
        name: Some(name),
    };

    let mut parameters = vec![];
    let mut it = parameter_description.parameters();
    while let Some(oid) = it.next().map_err(Error::parse)? {
        let type_ = get_type(conn, oid).await?;
        parameters.push(type_);
    }

    let mut columns = vec![];
    if let Some(row_description) = row_description {
        let mut it = row_description.fields();
        while let Some(field) = it.next().map_err(Error::parse)? {
            let type_ = get_type(conn, field.type_oid()).await?;
            let column = Column {
                name: field.name().to_string(),
                table_oid: Some(field.table_oid()).filter(|n| *n != 0),
                column_id: Some(field.column_id()).filter(|n| *n != 0),
                type_modifier: field.type_modifier(),
                r#type: type_,
            };
            columns.push(column);
        }
    }

    Ok(Statement::new(
        conn,
        unowned.into_name(),
        parameters,
        columns,
    ))
}

fn prepare_rec<'a, R: PgRuntime>(
    conn: &'a Rc<Inner<R>>,
    query: &'a str,
    types: &'a [Type],
) -> Pin<Box<dyn Future<Output = Result<Statement, Error>> + 'a>> {
    Box::pin(prepare(conn, query, types))
}

fn query_typed_oid_rec<'a, R: PgRuntime>(
    conn: &'a Rc<Inner<R>>,
    sql: &'a str,
    oid: Oid,
) -> Pin<Box<dyn Future<Output = Result<query::RowStream<'a, R>, Error>> + 'a>> {
    Box::pin(query::query_typed(conn, sql, [(oid, Type::OID)]))
}

async fn lookup<'a, R: PgRuntime>(
    conn: &'a Rc<Inner<R>>,
    statement: Statement,
    oid: Oid,
) -> Result<query::RowStream<'a, R>, Error> {
    query::query(conn, statement, slice_iter(&[&oid]))
        .await
        .inspect_err(|e| conn.type_cache().forget_statements_if_stale(e))
}

pub(crate) async fn get_type<R: PgRuntime>(conn: &Rc<Inner<R>>, oid: Oid) -> Result<Type, Error> {
    if let Some(type_) = Type::from_oid(oid) {
        return Ok(type_);
    }

    let cached = conn.type_cache().0.borrow().types.get(&oid).cloned();
    if let Some(type_) = cached {
        return Ok(type_);
    }

    let row = if conn.unnamed_statements() {
        let mut rows = match query_typed_oid_rec(conn, TYPEINFO_QUERY, oid).await {
            Ok(rows) => rows,
            Err(ref e) if e.code() == Some(&SqlState::UNDEFINED_TABLE) => {
                query_typed_oid_rec(conn, TYPEINFO_FALLBACK_QUERY, oid).await?
            }
            Err(e) => return Err(e),
        };
        match rows.try_next().await? {
            Some(row) => row,
            None => return Err(Error::unexpected_message()),
        }
    } else {
        let stmt = typeinfo_statement(conn).await?;
        let mut rows = lookup(conn, stmt, oid).await?;
        match rows.try_next().await? {
            Some(row) => row,
            None => return Err(Error::unexpected_message()),
        }
    };

    let name: String = row.try_get(0)?;
    let type_: i8 = row.try_get(1)?;
    let elem_oid: Oid = row.try_get(2)?;
    let rngsubtype: Option<Oid> = row.try_get(3)?;
    let basetype: Oid = row.try_get(4)?;
    let schema: String = row.try_get(5)?;
    let relid: Oid = row.try_get(6)?;

    let kind = if type_ == b'e' as i8 {
        let variants = get_enum_variants(conn, oid).await?;
        Kind::Enum(variants)
    } else if type_ == b'p' as i8 {
        Kind::Pseudo
    } else if basetype != 0 {
        let type_ = get_type_rec(conn, basetype).await?;
        Kind::Domain(type_)
    } else if elem_oid != 0 {
        let type_ = get_type_rec(conn, elem_oid).await?;
        Kind::Array(type_)
    } else if relid != 0 {
        let fields = get_composite_fields(conn, relid).await?;
        Kind::Composite(fields)
    } else if let Some(rngsubtype) = rngsubtype {
        let type_ = get_type_rec(conn, rngsubtype).await?;
        Kind::Range(type_)
    } else {
        Kind::Simple
    };

    let type_ = Type::new(name, oid, kind, schema);
    conn.type_cache()
        .0
        .borrow_mut()
        .types
        .insert(oid, type_.clone());

    Ok(type_)
}

fn get_type_rec<'a, R: PgRuntime>(
    conn: &'a Rc<Inner<R>>,
    oid: Oid,
) -> Pin<Box<dyn Future<Output = Result<Type, Error>> + 'a>> {
    Box::pin(get_type(conn, oid))
}

async fn typeinfo_statement<R: PgRuntime>(conn: &Rc<Inner<R>>) -> Result<Statement, Error> {
    let cached = conn.type_cache().0.borrow().typeinfo.clone();
    if let Some(stmt) = cached {
        return Ok(stmt);
    }

    let stmt = match prepare_rec(conn, TYPEINFO_QUERY, &[]).await {
        Ok(stmt) => stmt,
        Err(ref e) if e.code() == Some(&SqlState::UNDEFINED_TABLE) => {
            prepare_rec(conn, TYPEINFO_FALLBACK_QUERY, &[]).await?
        }
        Err(e) => return Err(e),
    };

    conn.type_cache().0.borrow_mut().typeinfo = Some(stmt.clone());
    Ok(stmt)
}

async fn get_enum_variants<R: PgRuntime>(
    conn: &Rc<Inner<R>>,
    oid: Oid,
) -> Result<Vec<String>, Error> {
    let mut rows = if conn.unnamed_statements() {
        match query_typed_oid_rec(conn, TYPEINFO_ENUM_QUERY, oid).await {
            Ok(rows) => rows,
            Err(ref e) if e.code() == Some(&SqlState::UNDEFINED_COLUMN) => {
                query_typed_oid_rec(conn, TYPEINFO_ENUM_FALLBACK_QUERY, oid).await?
            }
            Err(e) => return Err(e),
        }
    } else {
        let stmt = typeinfo_enum_statement(conn).await?;
        lookup(conn, stmt, oid).await?
    };

    let mut variants = vec![];
    while let Some(row) = rows.try_next().await? {
        variants.push(row.try_get(0)?);
    }
    Ok(variants)
}

async fn typeinfo_enum_statement<R: PgRuntime>(conn: &Rc<Inner<R>>) -> Result<Statement, Error> {
    let cached = conn.type_cache().0.borrow().typeinfo_enum.clone();
    if let Some(stmt) = cached {
        return Ok(stmt);
    }

    let stmt = match prepare_rec(conn, TYPEINFO_ENUM_QUERY, &[]).await {
        Ok(stmt) => stmt,
        Err(ref e) if e.code() == Some(&SqlState::UNDEFINED_COLUMN) => {
            prepare_rec(conn, TYPEINFO_ENUM_FALLBACK_QUERY, &[]).await?
        }
        Err(e) => return Err(e),
    };

    conn.type_cache().0.borrow_mut().typeinfo_enum = Some(stmt.clone());
    Ok(stmt)
}

async fn get_composite_fields<R: PgRuntime>(
    conn: &Rc<Inner<R>>,
    oid: Oid,
) -> Result<Vec<Field>, Error> {
    let mut named = vec![];
    {
        let mut rows = if conn.unnamed_statements() {
            query_typed_oid_rec(conn, TYPEINFO_COMPOSITE_QUERY, oid).await?
        } else {
            let stmt = typeinfo_composite_statement(conn).await?;
            lookup(conn, stmt, oid).await?
        };
        while let Some(row) = rows.try_next().await? {
            let name: String = row.try_get(0)?;
            let oid: Oid = row.try_get(1)?;
            named.push((name, oid));
        }
    }

    let mut fields = vec![];
    for (name, oid) in named {
        let type_ = get_type_rec(conn, oid).await?;
        fields.push(Field::new(name, type_));
    }

    Ok(fields)
}

async fn typeinfo_composite_statement<R: PgRuntime>(
    conn: &Rc<Inner<R>>,
) -> Result<Statement, Error> {
    let cached = conn.type_cache().0.borrow().typeinfo_composite.clone();
    if let Some(stmt) = cached {
        return Ok(stmt);
    }

    let stmt = prepare_rec(conn, TYPEINFO_COMPOSITE_QUERY, &[]).await?;

    conn.type_cache().0.borrow_mut().typeinfo_composite = Some(stmt.clone());
    Ok(stmt)
}
