//! `COPY FROM STDIN` and `COPY TO STDOUT`.

use crate::conn::{Inner, TicketKind, TicketRef};
use crate::query::{self, extract_row_affected};
use crate::runtime::PgRuntime;
use crate::{Error, Statement, slice_iter};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures_core::Stream;
use futures_sink::Sink;
use log::debug;
use postgres_protocol::message::backend::Message;
use postgres_protocol::message::frontend;
use std::fmt;
use std::future::poll_fn;
use std::marker::PhantomData;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

/// Smaller chunks than this are gathered up before being sent.
const GATHER_BYTES: usize = 4096;

pub(crate) async fn copy_in<'a, U, R>(
    conn: &'a Inner<R>,
    statement: Statement,
) -> Result<CopyInSink<'a, U, R>, Error>
where
    U: Buf + 'static,
    R: PgRuntime,
{
    debug!("executing copy in statement {}", statement.name());

    // No Sync yet: the server ignores one received in copy mode, and answers one received
    // after rejecting the copy with a ReadyForQuery the next query would get. The
    // connection sends the one Sync when the copy ends, whichever way it ends.
    let mut responses = conn
        .send(TicketKind::CopyIn, |buf| {
            query::encode_bind(&statement, slice_iter(&[]), "", buf)?;
            frontend::execute("", 0, buf).map_err(Error::encode)?;
            frontend::flush(buf);
            Ok(())
        })
        .await?;

    match responses.next().await? {
        Message::BindComplete => {}
        _ => return Err(Error::unexpected_message()),
    }

    match responses.next().await? {
        Message::CopyInResponse(_) => {}
        _ => return Err(Error::unexpected_message()),
    }

    Ok(CopyInSink {
        responses,
        gathered: BytesMut::new(),
        finished: false,
        _data: PhantomData,
    })
}

/// A sink for `COPY ... FROM STDIN` query data.
///
/// The copy *must* be explicitly completed via [`finish`](Self::finish) or `Sink::poll_close`.
/// If it is not, dropping the sink aborts the copy, and the connection stays usable.
pub struct CopyInSink<'a, U, R: PgRuntime> {
    responses: TicketRef<'a, R>,
    gathered: BytesMut,
    finished: bool,
    _data: PhantomData<fn(U)>,
}

impl<U, R: PgRuntime> fmt::Debug for CopyInSink<'_, U, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CopyInSink").finish_non_exhaustive()
    }
}

impl<U, R: PgRuntime> CopyInSink<'_, U, R>
where
    U: Buf + 'static,
{
    /// Sends a chunk of data, waiting for room if the connection's write buffer is full.
    pub async fn send(&mut self, data: U) -> Result<(), Error> {
        poll_fn(|cx| self.responses.poll_copy_ready(cx)).await?;
        self.queue(data)
    }

    /// Completes the copy, returning the number of rows inserted.
    pub async fn finish(mut self) -> Result<u64, Error> {
        poll_fn(|cx| self.poll_finish(cx)).await
    }

    fn queue(&mut self, data: U) -> Result<(), Error> {
        if data.remaining() > GATHER_BYTES {
            if !self.gathered.is_empty() {
                self.responses.append_copy(self.gathered.split())?;
            }
            return self.responses.append_copy(data);
        }
        self.gathered.put(data);
        if self.gathered.len() > GATHER_BYTES {
            self.responses.append_copy(self.gathered.split())?;
        }
        Ok(())
    }

    fn send_gathered(&mut self) -> Result<(), Error> {
        if !self.gathered.is_empty() {
            self.responses.append_copy(self.gathered.split())?;
        }
        Ok(())
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<u64, Error>> {
        if !self.finished {
            ready!(self.responses.poll_copy_ready(cx))?;
            self.send_gathered()?;
            self.responses.finish_copy();
            self.finished = true;
        }
        match ready!(self.responses.poll_next(cx))? {
            Message::CommandComplete(body) => Poll::Ready(extract_row_affected(&body)),
            _ => Poll::Ready(Err(Error::unexpected_message())),
        }
    }
}

impl<U, R: PgRuntime> Sink<U> for CopyInSink<'_, U, R>
where
    U: Buf + 'static,
{
    type Error = Error;

    fn poll_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        self.get_mut().responses.poll_copy_ready(cx)
    }

    fn start_send(self: Pin<&mut Self>, item: U) -> Result<(), Error> {
        self.get_mut().queue(item)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        let this = self.get_mut();
        this.send_gathered()?;
        this.responses.poll_copy_flushed(cx)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        self.get_mut().poll_finish(cx).map_ok(|_| ())
    }
}

pub(crate) async fn copy_out<'a, R: PgRuntime>(
    conn: &'a Inner<R>,
    statement: Statement,
) -> Result<CopyOutStream<'a, R>, Error> {
    debug!("executing copy out statement {}", statement.name());

    let mut responses = conn
        .send(TicketKind::Extended, |buf| {
            query::encode(&statement, slice_iter(&[]), buf)
        })
        .await?;

    match responses.next().await? {
        Message::BindComplete => {}
        _ => return Err(Error::unexpected_message()),
    }

    match responses.next().await? {
        Message::CopyOutResponse(_) => {}
        _ => return Err(Error::unexpected_message()),
    }

    Ok(CopyOutStream { responses })
}

/// A stream of `COPY ... TO STDOUT` query data.
pub struct CopyOutStream<'a, R: PgRuntime> {
    responses: TicketRef<'a, R>,
}

impl<R: PgRuntime> fmt::Debug for CopyOutStream<'_, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CopyOutStream").finish_non_exhaustive()
    }
}

impl<R: PgRuntime> Stream for CopyOutStream<'_, R> {
    type Item = Result<Bytes, Error>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        match ready!(this.responses.poll_next(cx)?) {
            Message::CopyData(body) => Poll::Ready(Some(Ok(body.into_bytes()))),
            Message::CopyDone => Poll::Ready(None),
            _ => Poll::Ready(Some(Err(Error::unexpected_message()))),
        }
    }
}
