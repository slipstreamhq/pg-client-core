//! Running queries.

use crate::conn::{Inner, TicketKind, TicketRef};
use crate::portal::Portal;
use crate::prepare::get_type;
use crate::runtime::PgRuntime;
use crate::statement::Column;
use crate::types::{BorrowToSql, IsNull};
use crate::{Error, Row, Statement};
use bytes::BytesMut;
use fallible_iterator::FallibleIterator;
use futures_core::Stream;
use log::{Level, debug, log_enabled};
use postgres_protocol::message::backend::{CommandCompleteBody, Message};
use postgres_protocol::message::frontend;
use postgres_types::Type;
use std::fmt;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, ready};

struct BorrowToSqlParamsDebug<'a, T>(&'a [T]);

impl<T> fmt::Debug for BorrowToSqlParamsDebug<'_, T>
where
    T: BorrowToSql,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.0.iter().map(|x| x.borrow_to_sql()))
            .finish()
    }
}

pub(crate) async fn query<'a, R, P, I>(
    conn: &'a Rc<Inner<R>>,
    statement: Statement,
    params: I,
) -> Result<RowStream<'a, R>, Error>
where
    R: PgRuntime,
    P: BorrowToSql,
    I: IntoIterator<Item = P>,
    I::IntoIter: ExactSizeIterator,
{
    let mut responses = start(conn, &statement, params).await?;
    match responses.next().await? {
        Message::BindComplete => {}
        _ => return Err(Error::unexpected_message()),
    }
    Ok(RowStream {
        statement,
        responses,
        rows_affected: None,
    })
}

pub(crate) async fn query_typed<'a, R, P, I>(
    conn: &'a Rc<Inner<R>>,
    query: &str,
    params: I,
) -> Result<RowStream<'a, R>, Error>
where
    R: PgRuntime,
    P: BorrowToSql,
    I: IntoIterator<Item = (P, Type)>,
{
    let mut responses = send_typed(conn, query, params).await?;

    loop {
        match responses.next().await? {
            Message::ParseComplete | Message::BindComplete | Message::ParameterDescription(_) => {}
            Message::NoData => {
                return Ok(RowStream {
                    statement: Statement::unnamed(vec![], vec![]),
                    responses,
                    rows_affected: None,
                });
            }
            Message::RowDescription(row_description) => {
                // A type lookup waits behind this query's own results, which nobody can read
                // until it finishes.
                responses.set_ignores_cap(true);
                let mut columns: Vec<Column> = vec![];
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
                responses.set_ignores_cap(false);
                return Ok(RowStream {
                    statement: Statement::unnamed(vec![], columns),
                    responses,
                    rows_affected: None,
                });
            }
            _ => return Err(Error::unexpected_message()),
        }
    }
}

async fn send_typed<'a, R, P, I>(
    conn: &'a Rc<Inner<R>>,
    query: &str,
    params: I,
) -> Result<TicketRef<'a, R>, Error>
where
    R: PgRuntime,
    P: BorrowToSql,
    I: IntoIterator<Item = (P, Type)>,
{
    let params = params.into_iter().collect::<Vec<_>>();
    let param_oids = params.iter().map(|(_, t)| t.oid()).collect::<Vec<_>>();

    conn.send(TicketKind::Extended, |buf| {
        frontend::parse("", query, param_oids, buf).map_err(Error::parse)?;
        encode_bind_raw("", params, "", buf)?;
        frontend::describe(b'S', "", buf).map_err(Error::encode)?;
        frontend::execute("", 0, buf).map_err(Error::encode)?;
        frontend::sync(buf);
        Ok(())
    })
    .await
}

pub(crate) async fn execute_typed<R, P, I>(
    conn: &Rc<Inner<R>>,
    query: &str,
    params: I,
) -> Result<u64, Error>
where
    R: PgRuntime,
    P: BorrowToSql,
    I: IntoIterator<Item = (P, Type)>,
{
    let mut responses = send_typed(conn, query, params).await?;

    let mut rows = 0;

    loop {
        match responses.next().await? {
            Message::ParseComplete
            | Message::BindComplete
            | Message::ParameterDescription(_)
            | Message::RowDescription(_) => {}
            Message::NoData => {
                rows = 0;
            }

            Message::DataRow(_) => {}
            Message::CommandComplete(body) => {
                rows = extract_row_affected(&body)?;
            }

            Message::EmptyQueryResponse => rows = 0,
            Message::ReadyForQuery(_) => return Ok(rows),
            _ => {
                return Err(Error::unexpected_message());
            }
        }
    }
}

pub(crate) async fn query_portal<'a, R: PgRuntime>(
    conn: &'a Rc<Inner<R>>,
    portal: &Portal,
    max_rows: i32,
) -> Result<RowStream<'a, R>, Error> {
    let responses = conn
        .send(TicketKind::Extended, |buf| {
            frontend::execute(portal.name(), max_rows, buf).map_err(Error::encode)?;
            frontend::sync(buf);
            Ok(())
        })
        .await?;

    Ok(RowStream {
        statement: portal.statement().clone(),
        responses,
        rows_affected: None,
    })
}

/// Extract the number of rows affected from [`CommandCompleteBody`].
pub(crate) fn extract_row_affected(body: &CommandCompleteBody) -> Result<u64, Error> {
    let rows = body
        .tag()
        .map_err(Error::parse)?
        .rsplit(' ')
        .next()
        .unwrap()
        .parse()
        .unwrap_or(0);
    Ok(rows)
}

pub(crate) async fn execute<R, P, I>(
    conn: &Rc<Inner<R>>,
    statement: Statement,
    params: I,
) -> Result<u64, Error>
where
    R: PgRuntime,
    P: BorrowToSql,
    I: IntoIterator<Item = P>,
    I::IntoIter: ExactSizeIterator,
{
    let mut responses = start(conn, &statement, params).await?;
    match responses.next().await? {
        Message::BindComplete => {}
        _ => return Err(Error::unexpected_message()),
    }

    let mut rows = 0;
    loop {
        match responses.next().await? {
            Message::DataRow(_) => {}
            Message::CommandComplete(body) => {
                rows = extract_row_affected(&body)?;
            }
            Message::EmptyQueryResponse => rows = 0,
            Message::ReadyForQuery(_) => return Ok(rows),
            _ => return Err(Error::unexpected_message()),
        }
    }
}

async fn start<'a, R, P, I>(
    conn: &'a Rc<Inner<R>>,
    statement: &Statement,
    params: I,
) -> Result<TicketRef<'a, R>, Error>
where
    R: PgRuntime,
    P: BorrowToSql,
    I: IntoIterator<Item = P>,
    I::IntoIter: ExactSizeIterator,
{
    let params: Vec<P> = params.into_iter().collect();
    if log_enabled!(Level::Debug) {
        debug!(
            "executing statement {} with parameters: {:?}",
            statement.name(),
            BorrowToSqlParamsDebug(params.as_slice()),
        );
    }
    conn.send(TicketKind::Extended, |buf| encode(statement, params, buf))
        .await
}

/// Round-trips a bare `Sync`, the quickest thing the server will answer.
pub(crate) async fn sync<R: PgRuntime>(conn: &Inner<R>) -> Result<(), Error> {
    let mut responses = conn
        .send(TicketKind::Extended, |buf| {
            frontend::sync(buf);
            Ok(())
        })
        .await?;

    match responses.next().await? {
        Message::ReadyForQuery(_) => Ok(()),
        _ => Err(Error::unexpected_message()),
    }
}

/// Appends the messages that bind and run a statement, ending with `Sync`.
pub(crate) fn encode<P, I>(
    statement: &Statement,
    params: I,
    buf: &mut BytesMut,
) -> Result<(), Error>
where
    P: BorrowToSql,
    I: IntoIterator<Item = P>,
    I::IntoIter: ExactSizeIterator,
{
    encode_bind(statement, params, "", buf)?;
    frontend::execute("", 0, buf).map_err(Error::encode)?;
    frontend::sync(buf);
    Ok(())
}

pub(crate) fn encode_bind<P, I>(
    statement: &Statement,
    params: I,
    portal: &str,
    buf: &mut BytesMut,
) -> Result<(), Error>
where
    P: BorrowToSql,
    I: IntoIterator<Item = P>,
    I::IntoIter: ExactSizeIterator,
{
    let params = params.into_iter();
    if params.len() != statement.params().len() {
        return Err(Error::parameters(params.len(), statement.params().len()));
    }

    encode_bind_raw(
        statement.name(),
        params.zip(statement.params().iter().cloned()),
        portal,
        buf,
    )
}

fn encode_bind_raw<P, I>(
    statement_name: &str,
    params: I,
    portal: &str,
    buf: &mut BytesMut,
) -> Result<(), Error>
where
    P: BorrowToSql,
    I: IntoIterator<Item = (P, Type)>,
    I::IntoIter: ExactSizeIterator,
{
    let (param_formats, params): (Vec<_>, Vec<_>) = params
        .into_iter()
        .map(|(p, ty)| (p.borrow_to_sql().encode_format(&ty) as i16, (p, ty)))
        .unzip();

    let mut error_idx = 0;
    let r = frontend::bind(
        portal,
        statement_name,
        param_formats,
        params.into_iter().enumerate(),
        |(idx, (param, ty)), buf| match param.borrow_to_sql().to_sql_checked(&ty, buf) {
            Ok(IsNull::No) => Ok(postgres_protocol::IsNull::No),
            Ok(IsNull::Yes) => Ok(postgres_protocol::IsNull::Yes),
            Err(e) => {
                error_idx = idx;
                Err(e)
            }
        },
        Some(1),
        buf,
    );
    match r {
        Ok(()) => Ok(()),
        Err(frontend::BindError::Conversion(e)) => Err(Error::to_sql(e, error_idx)),
        Err(frontend::BindError::Serialization(e)) => Err(Error::encode(e)),
    }
}

/// A stream of table rows. It borrows its client, so that a client cannot go back to a
/// pool, or a transaction commit, while results are still arriving.
pub struct RowStream<'a, R: PgRuntime> {
    pub(crate) statement: Statement,
    pub(crate) responses: TicketRef<'a, R>,
    pub(crate) rows_affected: Option<u64>,
}

impl<R: PgRuntime> fmt::Debug for RowStream<'_, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RowStream")
            .field("statement", &self.statement)
            .field("rows_affected", &self.rows_affected)
            .finish_non_exhaustive()
    }
}

impl<R: PgRuntime> Stream for RowStream<'_, R> {
    type Item = Result<Row, Error>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        loop {
            match ready!(this.responses.poll_next(cx)?) {
                Message::DataRow(body) => {
                    return Poll::Ready(Some(Ok(Row::new(this.statement.clone(), body)?)));
                }
                Message::CommandComplete(body) => {
                    this.rows_affected = Some(extract_row_affected(&body)?);
                }
                Message::EmptyQueryResponse | Message::PortalSuspended => {}
                Message::ReadyForQuery(_) => return Poll::Ready(None),
                _ => return Poll::Ready(Some(Err(Error::unexpected_message()))),
            }
        }
    }
}

impl<R: PgRuntime> RowStream<'_, R> {
    /// Returns the number of rows affected by the query.
    ///
    /// This function will return `None` until the stream has been exhausted.
    pub fn rows_affected(&self) -> Option<u64> {
        self.rows_affected
    }
}
