//! The connection waker.
//!
//! The socket keeps only the waker of its most recent poll, so if callers registered
//! their own, a future that returned `Pending` and was then never polled again could
//! absorb a wakeup while every other query on the connection hung. The transport is
//! therefore only ever polled with this waker, which wakes everything waiting on the
//! connection.
//!
//! `Waker` must be `Send + Sync`, while `Inner` is neither, so this holds just an id
//! and finds the connection through a thread-local table. A wake from another thread
//! finds nothing useful there and at worst wakes something spuriously, which is safe:
//! a shard-local runtime wakes a socket on its own shard. This `Arc` is the one on the
//! I/O path, one per connection, uncontended, and touched per socket registration rather
//! than per request.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::{Rc, Weak};
use std::sync::Arc;
use std::task::{Wake, Waker};

/// Internal erased target for socket wakeup callbacks.
pub(super) trait WakeTarget {
    fn on_socket_event(&self);
}

thread_local! {
    static CONNECTIONS: RefCell<HashMap<u64, Weak<dyn WakeTarget>>> = RefCell::new(HashMap::new());
    static NEXT_ID: Cell<u64> = const { Cell::new(0) };
}

struct ConnWake {
    id: u64,
}

impl Wake for ConnWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let inner = CONNECTIONS
            .try_with(|table| table.borrow().get(&self.id).and_then(Weak::upgrade))
            .ok()
            .flatten();
        if let Some(inner) = inner {
            inner.on_socket_event();
        }
    }
}

/// Allocates an id and the waker for a new connection.
pub(super) fn new_conn_waker() -> (u64, Waker) {
    let id = NEXT_ID.with(|next| next.replace(next.get() + 1));
    (id, Arc::new(ConnWake { id }).into())
}

pub(super) fn register<T: WakeTarget + 'static>(id: u64, inner: &Rc<T>) {
    let weak: Weak<dyn WakeTarget> = Rc::downgrade(inner) as Weak<dyn WakeTarget>;
    CONNECTIONS.with(|table| table.borrow_mut().insert(id, weak));
}

pub(super) fn deregister(id: u64) {
    // During thread teardown the table may already be gone, which is fine.
    let _ = CONNECTIONS.try_with(|table| table.borrow_mut().remove(&id));
}
