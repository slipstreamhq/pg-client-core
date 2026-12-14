//! Portals.

use crate::conn::{CloseSender, Inner, TicketKind};
use crate::runtime::PgRuntime;
use crate::types::BorrowToSql;
use crate::{Error, Statement, query};
use postgres_protocol::message::backend::Message;
use postgres_protocol::message::frontend;
use std::cell::Cell;
use std::rc::{Rc, Weak};

thread_local! {
    // Portal names only need to be unique per connection, and a connection never leaves
    // its thread.
    static NEXT_ID: Cell<u64> = const { Cell::new(0) };
}

struct PortalInner {
    conn: Weak<dyn CloseSender>,
    name: String,
    statement: Statement,
}

impl Drop for PortalInner {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.upgrade() {
            conn.send_close_target(b'P', &self.name);
        }
    }
}

/// A portal.
///
/// Portals can only be used with the connection that created them, and only exist for the duration of the transaction
/// in which they were created.
#[derive(Clone)]
pub struct Portal(Rc<PortalInner>);

impl Portal {
    pub(crate) fn name(&self) -> &str {
        &self.0.name
    }

    pub(crate) fn statement(&self) -> &Statement {
        &self.0.statement
    }
}

pub(crate) async fn bind<R, P, I>(
    conn: &Rc<Inner<R>>,
    statement: Statement,
    params: I,
) -> Result<Portal, Error>
where
    R: PgRuntime,
    P: BorrowToSql,
    I: IntoIterator<Item = P>,
    I::IntoIter: ExactSizeIterator,
{
    let name = format!("p{}", NEXT_ID.with(|id| id.replace(id.get() + 1)));
    let mut responses = conn
        .send(TicketKind::Extended, |buf| {
            query::encode_bind(&statement, params, &name, buf)?;
            frontend::sync(buf);
            Ok(())
        })
        .await?;

    match responses.next().await? {
        Message::BindComplete => {}
        _ => return Err(Error::unexpected_message()),
    }

    let weak: Weak<dyn CloseSender> = Rc::downgrade(conn) as Weak<dyn CloseSender>;
    Ok(Portal(Rc::new(PortalInner {
        conn: weak,
        name,
        statement,
    })))
}
