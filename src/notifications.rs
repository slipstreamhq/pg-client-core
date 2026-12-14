//! `LISTEN`/`NOTIFY`.
//!
//! Postgres has a pub/sub built in. A session runs `LISTEN channel`, and from then on
//! every `NOTIFY channel, 'payload'` committed by any session reaches it as a message on
//! its connection, carrying the notifying backend's process id, the channel and the
//! payload. Nothing is persisted: a session not listening at commit time has missed it.
//!
//! Here those messages come out of [`Client::notifications`](crate::Client::notifications),
//! a plain stream. `LISTEN` and `UNLISTEN` are ordinary statements.

use crate::Error;
use crate::conn::{Inner, UnreadWait};
use crate::runtime::PgRuntime;
use futures_core::Stream;
use std::fmt;
use std::pin::Pin;
use std::task::{Context, Poll};

/// A notification from the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notification {
    process_id: i32,
    channel: String,
    payload: String,
}

impl Notification {
    pub(crate) fn new(process_id: i32, channel: String, payload: String) -> Notification {
        Notification {
            process_id,
            channel,
            payload,
        }
    }

    /// The process id of the backend that sent the notification.
    pub fn process_id(&self) -> i32 {
        self.process_id
    }

    /// The channel it was sent on.
    pub fn channel(&self) -> &str {
        &self.channel
    }

    /// The payload string, empty if none was given.
    pub fn payload(&self) -> &str {
        &self.payload
    }
}

/// An item of the [`Client::notifications`](crate::Client::notifications) stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotificationEvent {
    /// A notification from the server.
    Notification(Notification),
    /// This many notifications arrived faster than they were taken and were dropped,
    /// oldest first, once the client held
    /// [`max_queued_notifications`](crate::Config::max_queued_notifications) of them.
    /// Reported once, before the next notification.
    Lost(usize),
}

/// The stream of notifications on one client. See
/// [`Client::notifications`](crate::Client::notifications).
pub struct Notifications<'a, R: PgRuntime> {
    conn: &'a Inner<R>,
    state: StreamState,
    wait: Option<UnreadWait<R>>,
}

enum StreamState {
    /// This is the client's one stream.
    Open {
        failed: bool,
    },
    /// Another stream was open when this one was made: one error, then the end.
    Taken,
    Ended,
}

impl<'a, R: PgRuntime> Notifications<'a, R> {
    pub(crate) fn new(conn: &'a Inner<R>) -> Notifications<'a, R> {
        let state = if conn.open_notifications() {
            StreamState::Open { failed: false }
        } else {
            StreamState::Taken
        };
        Notifications {
            conn,
            state,
            wait: None,
        }
    }
}

impl<R: PgRuntime> Stream for Notifications<'_, R> {
    type Item = Result<NotificationEvent, Error>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        match &mut this.state {
            StreamState::Open { failed } => {
                this.conn.poll_notifications(cx, &mut this.wait, failed)
            }
            StreamState::Taken => {
                this.state = StreamState::Ended;
                Poll::Ready(Some(Err(Error::notifications_taken())))
            }
            StreamState::Ended => Poll::Ready(None),
        }
    }
}

impl<R: PgRuntime> Drop for Notifications<'_, R> {
    fn drop(&mut self) {
        if let StreamState::Open { .. } = self.state {
            self.conn.close_notifications();
        }
    }
}

impl<R: PgRuntime> fmt::Debug for Notifications<'_, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Notifications").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notification_exposes_its_three_fields() {
        let n = Notification::new(7, "orders".into(), "id=42".into());
        assert_eq!(
            (n.process_id(), n.channel(), n.payload()),
            (7, "orders", "id=42")
        );
        assert_eq!(NotificationEvent::Lost(3), NotificationEvent::Lost(3));
    }
}
