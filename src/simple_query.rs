//! Simple queries.

use crate::Error;
use crate::conn::{Inner, TicketKind, TicketRef};
use crate::query::extract_row_affected;
use crate::row::SimpleQueryRow;
use crate::runtime::PgRuntime;
use fallible_iterator::FallibleIterator;
use futures_core::Stream;
use log::debug;
use postgres_protocol::message::backend::Message;
use postgres_protocol::message::frontend;
use std::fmt;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, ready};

/// Message returned by the `SimpleQuery` stream.
#[derive(Debug)]
#[non_exhaustive]
pub enum SimpleQueryMessage {
    /// A row of data.
    Row(SimpleQueryRow),
    /// A statement in the query has completed.
    ///
    /// The number of rows modified or selected is returned.
    CommandComplete(u64),
    /// Column values of the proceeding row values
    RowDescription(Rc<[SimpleColumn]>),
}

pub(crate) async fn simple_query<'a, R: PgRuntime>(
    conn: &'a Inner<R>,
    query: &str,
) -> Result<SimpleQueryStream<'a, R>, Error> {
    debug!("executing simple query: {query}");

    let responses = conn
        .send(TicketKind::Simple, |buf| {
            frontend::query(query, buf).map_err(Error::encode)
        })
        .await?;

    Ok(SimpleQueryStream {
        responses,
        columns: None,
    })
}

/// A stream of simple query results.
pub struct SimpleQueryStream<'a, R: PgRuntime> {
    responses: TicketRef<'a, R>,
    columns: Option<Rc<[SimpleColumn]>>,
}

impl<R: PgRuntime> fmt::Debug for SimpleQueryStream<'_, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimpleQueryStream").finish_non_exhaustive()
    }
}

impl<R: PgRuntime> Stream for SimpleQueryStream<'_, R> {
    type Item = Result<SimpleQueryMessage, Error>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        match ready!(this.responses.poll_next(cx)?) {
            Message::CommandComplete(body) => {
                let rows = extract_row_affected(&body)?;
                Poll::Ready(Some(Ok(SimpleQueryMessage::CommandComplete(rows))))
            }
            Message::EmptyQueryResponse => {
                Poll::Ready(Some(Ok(SimpleQueryMessage::CommandComplete(0))))
            }
            Message::RowDescription(body) => {
                let columns: Rc<[SimpleColumn]> = body
                    .fields()
                    .map(|f| Ok(SimpleColumn::new(f.name().to_string())))
                    .collect::<Vec<_>>()
                    .map_err(Error::parse)?
                    .into();

                this.columns = Some(columns.clone());
                Poll::Ready(Some(Ok(SimpleQueryMessage::RowDescription(columns))))
            }
            Message::DataRow(body) => {
                let row = match &this.columns {
                    Some(columns) => SimpleQueryRow::new(columns.clone(), body)?,
                    None => return Poll::Ready(Some(Err(Error::unexpected_message()))),
                };
                Poll::Ready(Some(Ok(SimpleQueryMessage::Row(row))))
            }
            Message::ReadyForQuery(_) => Poll::Ready(None),
            _ => Poll::Ready(Some(Err(Error::unexpected_message()))),
        }
    }
}

pub(crate) async fn batch_execute<R: PgRuntime>(conn: &Inner<R>, query: &str) -> Result<(), Error> {
    finish_batch(start_batch(conn, query).await?).await
}

/// Queues a batch. Once this returns, it will reach the server.
pub(crate) async fn start_batch<'a, R: PgRuntime>(
    conn: &'a Inner<R>,
    query: &str,
) -> Result<TicketRef<'a, R>, Error> {
    debug!("executing statement batch: {query}");
    conn.send(TicketKind::Simple, |buf| {
        frontend::query(query, buf).map_err(Error::encode)
    })
    .await
}

pub(crate) async fn finish_batch<R: PgRuntime>(
    mut responses: TicketRef<'_, R>,
) -> Result<(), Error> {
    loop {
        match responses.next().await? {
            Message::ReadyForQuery(_) => return Ok(()),
            Message::CommandComplete(_)
            | Message::EmptyQueryResponse
            | Message::RowDescription(_)
            | Message::DataRow(_) => {}
            _ => return Err(Error::unexpected_message()),
        }
    }
}

/// Information about a column of a simple query.
#[derive(Debug)]
pub struct SimpleColumn {
    name: String,
}

impl SimpleColumn {
    pub(crate) fn new(name: String) -> SimpleColumn {
        SimpleColumn { name }
    }

    /// Returns the name of the column.
    pub fn name(&self) -> &str {
        &self.name
    }
}
