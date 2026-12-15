//! Cancelling a running query.

use crate::Error;
use crate::obs;
use crate::runtime::PgRuntime;
use crate::startup::SocketTarget;
use crate::tls::{Tls, negotiate};
use bytes::BytesMut;
use futures_lite::AsyncWriteExt;
use postgres_protocol::message::frontend;

/// The data needed to cancel queries on a connection, from anywhere.
///
/// Automatically `Send + Sync` whenever `R: Send + Sync`, so it can move to another
/// shard or thread and open its own cancel connection on that shard's executor.
#[derive(Clone)]
pub struct CancelToken<R: PgRuntime> {
    pub(crate) runtime: R,
    pub(crate) target: SocketTarget,
    pub(crate) tls: Tls,
    pub(crate) process_id: i32,
    pub(crate) secret_key: i32,
}

impl<R: PgRuntime> CancelToken<R> {
    /// Attempts to cancel the in-progress query on the connection associated
    /// with this `CancelToken`.
    ///
    /// The server provides no information about whether a cancellation attempt was successful or not. An error will
    /// only be returned if the client was unable to connect to the database.
    ///
    /// Cancellation is inherently racy. There is no guarantee that the
    /// cancellation request will reach the server before the query terminates
    /// normally, or that the connection associated with this token is still
    /// active.
    ///
    /// The `connect_timeout` this connection was opened with bounds the whole request.
    pub async fn cancel_query(&self) -> Result<(), Error> {
        obs::instrument!(
            self.target.within_connect_timeout(&self.runtime, async {
                let stream = self.target.connect_socket(&self.runtime).await?;
                let mut stream = negotiate(
                    stream,
                    self.target.ssl_mode,
                    self.target.ssl_negotiation,
                    &self.tls,
                    self.target.hostname.as_deref(),
                )
                .await?;

                let mut buf = BytesMut::new();
                frontend::cancel_request(self.process_id, self.secret_key, &mut buf);

                stream.write_all(&buf).await.map_err(Error::io)?;
                stream.flush().await.map_err(Error::io)?;
                stream.close().await.map_err(Error::io)
            }),
            "pg.cancel",
            db.system = "postgresql",
            server.port = self.target.port,
            backend_pid = self.process_id,
        )
        .await
    }
}

impl<R: PgRuntime> std::fmt::Debug for CancelToken<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CancelToken")
            .field("process_id", &self.process_id)
            .finish_non_exhaustive()
    }
}
