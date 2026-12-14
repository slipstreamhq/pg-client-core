# Third-party code

Parts of this crate are adapted from
[rust-postgres](https://github.com/sfackler/rust-postgres) at commit `6c161e3`,
copyright (c) 2016 Steven Fackler, licensed `MIT OR Apache-2.0`. `LICENSE-MIT` and
`LICENSE-APACHE` here apply to them.

| File here | Adapted from |
|---|---|
| `src/config.rs` | `tokio-postgres/src/config.rs` |
| `src/error/mod.rs`, `src/error/sqlstate.rs` | `tokio-postgres/src/error/` |
| `src/client.rs`, `src/prepare.rs`, `src/query.rs`, `src/row.rs`, `src/statement.rs`, `src/to_statement.rs`, `src/simple_query.rs`, `src/types.rs`, `src/transaction.rs`, `src/transaction_builder.rs`, `src/generic_client.rs`, `src/portal.rs` (with `bind.rs`) | files of the same names in `tokio-postgres/src/` |
| `src/copy.rs`, `src/binary_copy.rs` | `tokio-postgres/src/{copy_in,copy_out,binary_copy}.rs` |
| `src/cancel.rs` | `tokio-postgres/src/{cancel_token,cancel_query,cancel_query_raw}.rs` |
| `src/startup.rs` | `tokio-postgres/src/{connect,connect_socket,connect_raw}.rs` |
| `src/tls.rs` (`negotiate`) | `tokio-postgres/src/connect_tls.rs` |
