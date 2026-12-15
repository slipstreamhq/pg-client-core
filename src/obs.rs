//! Optional `tracing` instrumentation helpers.
//!
//! When the `tracing` crate feature is disabled, every macro expands to a zero-cost
//! pass-through / no-op. When enabled, async operations are wrapped with
//! `tracing::Instrument` so span entry/exit is strictly scoped to each `Future::poll`
//! call (never held across `.await` points on single-threaded `!Send` executors).

#[cfg(feature = "tracing")]
macro_rules! instrument {
    ($fut:expr, $($span:tt)+) => {
        ::tracing::Instrument::instrument($fut, ::tracing::debug_span!($($span)+))
    };
}

#[cfg(not(feature = "tracing"))]
macro_rules! instrument {
    ($fut:expr, $($span:tt)+) => {
        $fut
    };
}

#[cfg(feature = "tracing")]
macro_rules! trace_debug {
    ($($arg:tt)*) => {
        ::tracing::debug!($($arg)*);
    };
}

#[cfg(not(feature = "tracing"))]
macro_rules! trace_debug {
    ($($arg:tt)*) => {};
}

#[cfg(feature = "tracing")]
macro_rules! trace_warn {
    ($($arg:tt)*) => {
        ::tracing::warn!($($arg)*);
    };
}

#[cfg(not(feature = "tracing"))]
macro_rules! trace_warn {
    ($($arg:tt)*) => {};
}

pub(crate) use {instrument, trace_debug, trace_warn};
