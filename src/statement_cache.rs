//! The statement cache behind `prepare_cached`.

use crate::error::SqlState;
use crate::{Error, Statement};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;

/// A bounded per-connection cache of prepared statements, keyed by SQL. Evicting drops the
/// cache's reference, and the statement closes on the server with the last one.
pub(crate) struct StatementCache {
    capacity: usize,
    clock: Cell<u64>,
    entries: RefCell<HashMap<String, Entry>>,
}

struct Entry {
    statement: Statement,
    last_used: u64,
}

impl StatementCache {
    pub(crate) fn new(capacity: usize) -> StatementCache {
        StatementCache {
            capacity,
            clock: Cell::new(0),
            entries: RefCell::new(HashMap::new()),
        }
    }

    fn tick(&self) -> u64 {
        self.clock.replace(self.clock.get() + 1)
    }

    pub(crate) fn get(&self, query: &str) -> Option<Statement> {
        let mut entries = self.entries.borrow_mut();
        let entry = entries.get_mut(query)?;
        entry.last_used = self.tick();
        Some(entry.statement.clone())
    }

    pub(crate) fn insert(&self, query: &str, statement: &Statement) {
        if self.capacity == 0 {
            return;
        }
        let (evicted, replaced) = {
            let mut entries = self.entries.borrow_mut();
            let mut evicted = None;
            if entries.len() >= self.capacity && !entries.contains_key(query) {
                let oldest = entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_used)
                    .map(|(query, _)| query.clone());
                evicted = oldest.and_then(|oldest| entries.remove(&oldest));
            }
            let replaced = entries.insert(
                query.to_owned(),
                Entry {
                    statement: statement.clone(),
                    last_used: self.tick(),
                },
            );
            (evicted, replaced)
        };
        // Dropping sends a Close, so not while borrowed.
        drop((evicted, replaced));
    }

    /// Forgets a statement the server has just reported as stale, so that the next
    /// `prepare_cached` makes a fresh one.
    pub(crate) fn evict_if_stale(&self, statement: &Statement, error: &Error) {
        if !is_stale_statement_error(error) {
            return;
        }
        let evicted = {
            let mut entries = self.entries.borrow_mut();
            let key = entries
                .iter()
                .find(|(_, entry)| entry.statement.name() == statement.name())
                .map(|(query, _)| query.clone());
            key.and_then(|key| entries.remove(&key))
        };
        drop(evicted);
    }

    /// Evicts every entry in this statement cache, queuing `Close` frames on the server
    /// once the borrow ends.
    pub(crate) fn clear(&self) {
        let removed: Vec<Entry> = {
            let mut entries = self.entries.borrow_mut();
            entries.drain().map(|(_, entry)| entry).collect()
        };
        drop(removed);
    }
}

/// `FEATURE_NOT_SUPPORTED` is "cached plan must not change result type", after a schema
/// change. `INVALID_SQL_STATEMENT_NAME` is a statement removed by `DEALLOCATE` or
/// `DISCARD`.
pub(crate) fn is_stale_statement_error(error: &Error) -> bool {
    matches!(
        error.code(),
        Some(&SqlState::FEATURE_NOT_SUPPORTED) | Some(&SqlState::INVALID_SQL_STATEMENT_NAME)
    )
}
