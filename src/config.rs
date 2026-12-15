//! Connection configuration.

#![allow(clippy::doc_overindented_list_items)]

pub(crate) mod files;

use crate::Error;
#[cfg(feature = "gssapi")]
use crate::auth::GssapiSlot;
use crate::auth::{AuthContext, OAuthTokenSlot, PasswordSlot, RequireAuth};
use crate::error::DbError;
use crate::keepalive::KeepaliveConfig;
use std::borrow::Cow;
#[cfg(unix)]
use std::ffi::OsStr;
use std::marker::PhantomData;
use std::net::IpAddr;
use std::ops::Deref;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::str;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use std::{error, fmt, iter, mem};

/// Properties required of a session (`target_session_attrs`).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TargetSessionAttrs {
    /// No special properties are required (`any`).
    Any,
    /// The session must allow writes (`read-write`).
    ReadWrite,
    /// The session must allow only reads (`read-only`).
    ReadOnly,
    /// The server must not be in hot standby / recovery (`primary`).
    Primary,
    /// The server must be in hot standby / recovery (`standby`).
    Standby,
    /// Prefer a standby server, falling back to any server if none is available (`prefer-standby`).
    PreferStandby,
}

/// TLS configuration (`sslmode`).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SslMode {
    /// Do not use TLS (`disable`).
    Disable,
    /// Try plaintext first; if the server refuses plaintext, retry with TLS (`allow`).
    Allow,
    /// Attempt to connect with TLS but allow sessions without (`prefer`).
    Prefer,
    /// Require the use of TLS (`require`; with rustls, verifies the certificate chain and
    /// host name unless a custom `ClientConfig` overrides verification).
    Require,
    /// Require the use of TLS and verify that the server certificate is signed by a
    /// trusted CA, without checking the server host name (`verify-ca`).
    VerifyCa,
    /// Require the use of TLS and verify both the CA chain and that the server host name
    /// matches the certificate (`verify-full`).
    VerifyFull,
}

impl SslMode {
    /// Reports whether this mode mandates TLS (`Require`, `VerifyCa`, or `VerifyFull`).
    pub fn requires_tls(self) -> bool {
        matches!(self, Self::Require | Self::VerifyCa | Self::VerifyFull)
    }
}

/// Client TLS certificate behavior (`sslcertmode`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum SslCertMode {
    /// Never send a client certificate, even if `sslcert`/`sslkey` are configured (`disable`).
    Disable,
    /// Send a client certificate when configured and requested by the server (`allow`).
    #[default]
    Allow,
    /// Require a client certificate (`sslcert` and `sslkey` must be present and valid) (`require`).
    Require,
}

/// TLS protocol version bound for `ssl_min_protocol_version` and `ssl_max_protocol_version`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum SslProtocolVersion {
    /// TLS 1.0 (`TLSv1`; not supported by rustls).
    TlsV1,
    /// TLS 1.1 (`TLSv1.1`; not supported by rustls).
    TlsV1_1,
    /// TLS 1.2 (`TLSv1.2`).
    TlsV1_2,
    /// TLS 1.3 (`TLSv1.3`).
    TlsV1_3,
}

impl SslProtocolVersion {
    fn parse(s: &str) -> Option<Self> {
        if s.eq_ignore_ascii_case("TLSv1") {
            Some(Self::TlsV1)
        } else if s.eq_ignore_ascii_case("TLSv1.1") {
            Some(Self::TlsV1_1)
        } else if s.eq_ignore_ascii_case("TLSv1.2") {
            Some(Self::TlsV1_2)
        } else if s.eq_ignore_ascii_case("TLSv1.3") {
            Some(Self::TlsV1_3)
        } else {
            None
        }
    }
}

/// GSS-API transport encryption mode (`gssencmode`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum GssEncMode {
    /// Do not use GSS-API transport encryption (`disable`).
    Disable,
    /// Attempt GSS-API transport encryption if available, otherwise fall back (`prefer`).
    #[default]
    Prefer,
    /// Require GSS-API transport encryption (`require`).
    Require,
}

/// PostgreSQL replication connection mode (`replication`).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReplicationMode {
    /// Standard SQL connection (`false`).
    False,
    /// Physical replication mode (`true`).
    True,
    /// Logical replication mode bound to a specific database (`database`).
    Database,
}

impl ReplicationMode {
    pub(crate) fn as_startup_value(self) -> Option<&'static str> {
        match self {
            Self::False => None,
            Self::True => Some("true"),
            Self::Database => Some("database"),
        }
    }
}

/// TLS negotiation configuration
///
/// See more information at
/// <https://www.postgresql.org/docs/current/libpq-connect.html#LIBPQ-CONNECT-SSLNEGOTIATION>
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum SslNegotiation {
    /// Use PostgreSQL SslRequest for Ssl negotiation
    #[default]
    Postgres,
    /// Start Ssl handshake without negotiation, only works for PostgreSQL 17+
    Direct,
}

/// Channel binding configuration.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChannelBinding {
    /// Do not use channel binding.
    Disable,
    /// Attempt to use channel binding but allow sessions without.
    Prefer,
    /// Require the use of channel binding.
    Require,
}

/// Load balancing configuration.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LoadBalanceHosts {
    /// Make connection attempts to hosts in the order provided.
    Disable,
    /// Make connection attempts to hosts in a random order.
    Random,
}

/// A host specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Host {
    /// A TCP hostname.
    Tcp(String),
    /// A path to a directory containing the server's Unix socket.
    ///
    /// This variant is only available on Unix platforms.
    #[cfg(unix)]
    Unix(PathBuf),
}

mod explicit {
    pub const USER: u64 = 1 << 0;
    pub const PASSWORD: u64 = 1 << 1;
    pub const PASSFILE: u64 = 1 << 2;
    pub const SERVICE: u64 = 1 << 3;
    pub const SERVICEFILE: u64 = 1 << 4;
    pub const DBNAME: u64 = 1 << 5;
    pub const OPTIONS: u64 = 1 << 6;
    pub const APPLICATION_NAME: u64 = 1 << 7;
    pub const FALLBACK_APPLICATION_NAME: u64 = 1 << 8;
    pub const CLIENT_ENCODING: u64 = 1 << 9;
    pub const SSL_MODE: u64 = 1 << 10;
    pub const SSL_NEGOTIATION: u64 = 1 << 11;
    pub const SSL_ROOT_CERT: u64 = 1 << 12;
    pub const SSL_CERT: u64 = 1 << 13;
    pub const SSL_KEY: u64 = 1 << 14;
    pub const SSL_CERT_MODE: u64 = 1 << 15;
    pub const SSL_SNI: u64 = 1 << 16;
    pub const SSL_COMPRESSION: u64 = 1 << 17;
    pub const SSL_MIN_PROTOCOL_VERSION: u64 = 1 << 18;
    pub const SSL_MAX_PROTOCOL_VERSION: u64 = 1 << 19;
    pub const SSL_CRL: u64 = 1 << 20;
    pub const SSL_CRL_DIR: u64 = 1 << 21;
    pub const SSL_PASSWORD: u64 = 1 << 22;
    pub const SSL_KEY_LOG_FILE: u64 = 1 << 23;
    pub const HOST: u64 = 1 << 24;
    pub const HOSTADDR: u64 = 1 << 25;
    pub const PORT: u64 = 1 << 26;
    pub const CONNECT_TIMEOUT: u64 = 1 << 27;
    pub const TCP_USER_TIMEOUT: u64 = 1 << 28;
    pub const KEEPALIVES: u64 = 1 << 29;
    pub const KEEPALIVES_IDLE: u64 = 1 << 30;
    pub const KEEPALIVES_INTERVAL: u64 = 1 << 31;
    pub const KEEPALIVES_COUNT: u64 = 1 << 32;
    pub const TARGET_SESSION_ATTRS: u64 = 1 << 33;
    pub const CHANNEL_BINDING: u64 = 1 << 34;
    pub const LOAD_BALANCE_HOSTS: u64 = 1 << 35;
    pub const REQUIRE_AUTH: u64 = 1 << 36;
    pub const KRBSRVNAME: u64 = 1 << 37;
    pub const GSS_ENC_MODE: u64 = 1 << 38;
    pub const GSS_LIB: u64 = 1 << 39;
    pub const GSS_DELEGATION: u64 = 1 << 40;
    pub const REQUIRE_PEER: u64 = 1 << 41;
    pub const REPLICATION: u64 = 1 << 42;
    pub const MIN_PROTOCOL_VERSION: u64 = 1 << 43;
    pub const MAX_PROTOCOL_VERSION: u64 = 1 << 44;
    pub const OAUTH_ISSUER: u64 = 1 << 45;
    pub const OAUTH_CLIENT_ID: u64 = 1 << 46;
    pub const OAUTH_CLIENT_SECRET: u64 = 1 << 47;
    pub const OAUTH_SCOPE: u64 = 1 << 48;
    pub const PGBOUNCER: u64 = 1 << 49;
    pub const STATEMENT_TIMEOUT: u64 = 1 << 50;
    pub const LOCK_TIMEOUT: u64 = 1 << 51;
    pub const IDLE_IN_TRANSACTION_SESSION_TIMEOUT: u64 = 1 << 52;
    pub const IDLE_SESSION_TIMEOUT: u64 = 1 << 53;

    pub fn bit_for_key(key: &str) -> Option<u64> {
        Some(match key {
            "user" => USER,
            "password" => PASSWORD,
            "passfile" => PASSFILE,
            "service" => SERVICE,
            "servicefile" => SERVICEFILE,
            "dbname" => DBNAME,
            "options" => OPTIONS,
            "application_name" => APPLICATION_NAME,
            "fallback_application_name" => FALLBACK_APPLICATION_NAME,
            "client_encoding" => CLIENT_ENCODING,
            "sslmode" => SSL_MODE,
            "sslnegotiation" => SSL_NEGOTIATION,
            "sslrootcert" => SSL_ROOT_CERT,
            "sslcert" => SSL_CERT,
            "sslkey" => SSL_KEY,
            "sslcertmode" => SSL_CERT_MODE,
            "sslsni" => SSL_SNI,
            "sslcompression" => SSL_COMPRESSION,
            "ssl_min_protocol_version" => SSL_MIN_PROTOCOL_VERSION,
            "ssl_max_protocol_version" => SSL_MAX_PROTOCOL_VERSION,
            "sslcrl" => SSL_CRL,
            "sslcrldir" => SSL_CRL_DIR,
            "sslpassword" => SSL_PASSWORD,
            "sslkeylogfile" => SSL_KEY_LOG_FILE,
            "host" => HOST,
            "hostaddr" => HOSTADDR,
            "port" => PORT,
            "connect_timeout" => CONNECT_TIMEOUT,
            "tcp_user_timeout" => TCP_USER_TIMEOUT,
            "keepalives" => KEEPALIVES,
            "keepalives_idle" => KEEPALIVES_IDLE,
            "keepalives_interval" => KEEPALIVES_INTERVAL,
            "keepalives_count" | "keepalives_retries" => KEEPALIVES_COUNT,
            "target_session_attrs" => TARGET_SESSION_ATTRS,
            "channel_binding" => CHANNEL_BINDING,
            "load_balance_hosts" => LOAD_BALANCE_HOSTS,
            "require_auth" => REQUIRE_AUTH,
            "krbsrvname" => KRBSRVNAME,
            "gssencmode" => GSS_ENC_MODE,
            "gsslib" => GSS_LIB,
            "gssdelegation" => GSS_DELEGATION,
            "requirepeer" => REQUIRE_PEER,
            "replication" => REPLICATION,
            "min_protocol_version" => MIN_PROTOCOL_VERSION,
            "max_protocol_version" => MAX_PROTOCOL_VERSION,
            "oauth_issuer" => OAUTH_ISSUER,
            "oauth_client_id" => OAUTH_CLIENT_ID,
            "oauth_client_secret" => OAUTH_CLIENT_SECRET,
            "oauth_scope" => OAUTH_SCOPE,
            "pgbouncer" => PGBOUNCER,
            "statement_timeout" => STATEMENT_TIMEOUT,
            "lock_timeout" => LOCK_TIMEOUT,
            "idle_in_transaction_session_timeout" => IDLE_IN_TRANSACTION_SESSION_TIMEOUT,
            "idle_session_timeout" => IDLE_SESSION_TIMEOUT,
            _ => return None,
        })
    }
}

/// Connection configuration.
///
/// Configuration can be parsed from libpq-style connection strings. These strings come in two formats:
///
/// # Key-Value
///
/// This format consists of space-separated key-value pairs. Values which are either the empty string or contain
/// whitespace should be wrapped in `'`. `'` and `\` characters should be backslash-escaped.
///
/// ## Keys
///
/// * `user` - The username to authenticate with. Defaults to the user executing this process.
/// * `password` - The password to authenticate with.
/// * `dbname` - The name of the database to connect to. Defaults to the username.
/// * `options` - Command line options used to configure the server.
/// * `application_name` - Sets the `application_name` parameter on the server.
/// * `sslmode` - Controls usage of TLS. If set to `disable`, TLS will not be used. If set to `prefer`, TLS will be used
///     if available, but not used otherwise. If set to `require`, TLS will be forced to be used. Defaults to `prefer`.
/// * `host` - The host to connect to. On Unix platforms, if the host starts with a `/` character it is treated as the
///     path to the directory containing Unix domain sockets. Otherwise, it is treated as a hostname. Multiple hosts
///     can be specified, separated by commas. Each host will be tried in turn when connecting. Required if connecting
///     with the `connect` method.
/// * `sslnegotiation` - TLS negotiation method. If set to `direct`, the client
///     will perform direct TLS handshake, this only works for PostgreSQL 17 and
///     newer.
///     Note that you will need to setup ALPN of TLS client configuration to
///     `postgresql` when using direct TLS. If you are using postgres_openssl
///     as TLS backend, a `postgres_openssl::set_postgresql_alpn` helper is
///     provided for that.
///     If set to `postgres`, the default value, it follows original postgres
///     wire protocol to perform the negotiation.
/// * `hostaddr` - Numeric IP address of host to connect to. This should be in the standard IPv4 address format,
///     e.g., 172.28.40.9. If your machine supports IPv6, you can also use those addresses.
///     If this parameter is not specified, the value of `host` will be looked up to find the corresponding IP address,
///     or if host specifies an IP address, that value will be used directly.
///     Using `hostaddr` allows the application to avoid a host name look-up, which might be important in applications
///     with time constraints. However, a host name is required for TLS certificate verification.
///     Specifically:
///         * If `hostaddr` is specified without `host`, the value for `hostaddr` gives the server network address.
///             The connection attempt will fail if the authentication method requires a host name;
///         * If `host` is specified without `hostaddr`, a host name lookup occurs;
///         * If both `host` and `hostaddr` are specified, the value for `hostaddr` gives the server network address.
///             The value for `host` is ignored unless the authentication method requires it,
///             in which case it will be used as the host name.
/// * `port` - The port to connect to. Multiple ports can be specified, separated by commas. The number of ports must be
///     either 1, in which case it will be used for all hosts, or the same as the number of hosts. Defaults to 5432 if
///     omitted or the empty string.
/// * `connect_timeout` - The time limit in seconds applied to each connection attempt: the socket, TLS and
///     authentication together. Hostnames can resolve to several addresses, and each address of each host is timed
///     separately. Looking up the hostname itself is not included. The same limit bounds a cancel request. Defaults
///     to no limit.
/// * `tcp_user_timeout` - The time limit in milliseconds that transmitted data may remain unacknowledged before a connection is forcibly closed.
///     This is ignored for Unix domain socket connections. It is only supported on systems where TCP_USER_TIMEOUT is available
///     and will default to the system default if omitted or set to 0; on other systems, it has no effect.
/// * `keepalives` - Controls the use of TCP keepalive. A value of 0 disables keepalive and nonzero integers enable it.
///     This option is ignored when connecting with Unix sockets. Defaults to on.
/// * `keepalives_idle` - The number of seconds of inactivity after which a keepalive message is sent to the server.
///     This option is ignored when connecting with Unix sockets. Defaults to 2 hours.
/// * `keepalives_interval` - The time interval between TCP keepalive probes.
///     This option is ignored when connecting with Unix sockets.
/// * `keepalives_count` / `keepalives_retries` - The maximum number of TCP keepalive probes that will be sent before dropping a connection.
///     This option is ignored when connecting with Unix sockets.
/// * `target_session_attrs` - Specifies requirements of the session: `any`, `read-write`, `read-only`,
///     `primary`, `standby`, or `prefer-standby`. Defaults to `any`.
/// * `channel_binding` - Controls usage of channel binding in the authentication process (`disable`, `prefer`, `require`). Defaults to `prefer`.
/// * `load_balance_hosts` - Controls the order in which the client tries hosts/addresses (`disable`, `random`). Defaults to `disable`.
/// * `fallback_application_name` - Used as `application_name` when `application_name` is unset.
/// * `client_encoding` - Client character encoding (must be UTF-8 compatible: `UTF8`, `UTF-8`, `UNICODE`, `auto`).
/// * `passfile` - Path to a libpq `.pgpass` file consulted when no explicit password is set.
/// * `service` / `servicefile` - Service section name and optional `pg_service.conf` file path.
/// * `sslrootcert`, `sslcert`, `sslkey`, `sslcertmode`, `sslsni`, `sslcompression`,
///   `ssl_min_protocol_version`, `ssl_max_protocol_version`, `sslcrl`, `sslcrldir`,
///   `sslpassword`, `sslkeylogfile` - Standard libpq TLS options (consumed automatically by `AutoTls` or `Config::rustls_connector`).
/// * `require_auth`, `krbsrvname`, `gssencmode`, `gsslib`, `gssdelegation`, `requirepeer` - Authentication & transport policy options.
/// * `replication`, `min_protocol_version`, `max_protocol_version` - Protocol and replication options.
/// * `oauth_issuer`, `oauth_client_id`, `oauth_client_secret`, `oauth_scope` - PostgreSQL 18 OAuth parameters.
/// * `pgbouncer` - Boolean (`true`/`false`/`1`/`0`) toggling [`unnamed_statements`](Self::unnamed_statements) for transaction-mode poolers.
/// * `statement_timeout` - Convenience session `statement_timeout` sent in the startup packet (milliseconds, or PostgreSQL units `ms`, `s`, `min`, `h`, `d`; `0` disables).
/// * `lock_timeout` - Convenience session `lock_timeout` sent in the startup packet (milliseconds, or `ms`, `s`, `min`, `h`, `d`; `0` disables).
/// * `idle_in_transaction_session_timeout` - Convenience session `idle_in_transaction_session_timeout` sent in the startup packet (milliseconds, or `ms`, `s`, `min`, `h`, `d`; `0` disables).
/// * `idle_session_timeout` - Convenience session `idle_session_timeout` sent in the startup packet (milliseconds, or `ms`, `s`, `min`, `h`, `d`; `0` disables; PostgreSQL 14+).
///
/// ## Examples
///
/// ```not_rust
/// host=localhost user=postgres connect_timeout=10 keepalives=0
/// ```
///
/// ```not_rust
/// host=/var/run/postgresql,localhost port=1234 user=postgres password='password with spaces'
/// ```
///
/// ```not_rust
/// host=host1,host2,host3 port=1234,,5678 hostaddr=127.0.0.1,127.0.0.2,127.0.0.3 user=postgres target_session_attrs=read-write
/// ```
///
/// ```not_rust
/// host=host1,host2,host3 port=1234,,5678 user=postgres target_session_attrs=read-write
/// ```
///
/// # Url
///
/// This format resembles a URL with a scheme of either `postgres://` or `postgresql://`. All components are optional,
/// and the format accepts query parameters for all of the key-value pairs described in the section above. Multiple
/// host/port pairs can be comma-separated. Unix socket paths in the host section of the URL should be percent-encoded,
/// as the path component of the URL specifies the database name.
///
/// ## Examples
///
/// ```not_rust
/// postgresql://user@localhost
/// ```
///
/// ```not_rust
/// postgresql://user:password@%2Fvar%2Frun%2Fpostgresql/mydb?connect_timeout=10
/// ```
///
/// ```not_rust
/// postgresql://user@host1:1234,host2,host3:5678?target_session_attrs=read-write
/// ```
///
/// ```not_rust
/// postgresql:///mydb?user=user&host=/var/run/postgresql
/// ```
pub struct Config<R = ()> {
    pub(crate) user: Option<String>,
    pub(crate) password: Option<Vec<u8>>,
    pub(crate) passfile: Option<PathBuf>,
    pub(crate) use_default_passfile: bool,
    pub(crate) service: Option<String>,
    pub(crate) servicefile: Option<PathBuf>,
    pub(crate) dbname: Option<String>,
    pub(crate) options: Option<String>,
    pub(crate) application_name: Option<String>,
    pub(crate) fallback_application_name: Option<String>,
    pub(crate) client_encoding: Option<String>,
    pub(crate) ssl_mode: SslMode,
    pub(crate) ssl_negotiation: SslNegotiation,
    pub(crate) ssl_root_cert: Option<String>,
    pub(crate) ssl_cert: Option<PathBuf>,
    pub(crate) ssl_key: Option<PathBuf>,
    pub(crate) ssl_cert_mode: SslCertMode,
    pub(crate) ssl_sni: bool,
    pub(crate) ssl_compression: bool,
    pub(crate) ssl_min_protocol_version: Option<SslProtocolVersion>,
    pub(crate) ssl_max_protocol_version: Option<SslProtocolVersion>,
    pub(crate) ssl_crl: Option<PathBuf>,
    pub(crate) ssl_crl_dir: Option<PathBuf>,
    pub(crate) ssl_password: Option<String>,
    pub(crate) ssl_key_log_file: Option<PathBuf>,
    pub(crate) host: Vec<Host>,
    pub(crate) hostaddr: Vec<IpAddr>,
    pub(crate) port: Vec<u16>,
    pub(crate) connect_timeout: Option<Duration>,
    pub(crate) tcp_user_timeout: Option<Duration>,
    pub(crate) statement_timeout: Option<Duration>,
    pub(crate) lock_timeout: Option<Duration>,
    pub(crate) idle_in_transaction_session_timeout: Option<Duration>,
    pub(crate) idle_session_timeout: Option<Duration>,
    pub(crate) keepalives: bool,
    pub(crate) keepalive_config: KeepaliveConfig,
    pub(crate) target_session_attrs: TargetSessionAttrs,
    pub(crate) channel_binding: ChannelBinding,
    pub(crate) load_balance_hosts: LoadBalanceHosts,
    pub(crate) require_auth: Option<RequireAuth>,
    pub(crate) krbsrvname: Option<String>,
    pub(crate) gss_enc_mode: GssEncMode,
    pub(crate) gss_lib: Option<String>,
    pub(crate) gss_delegation: bool,
    pub(crate) require_peer: Option<String>,
    pub(crate) replication: Option<ReplicationMode>,
    pub(crate) min_protocol_version: Option<String>,
    pub(crate) max_protocol_version: Option<String>,
    pub(crate) oauth_issuer: Option<String>,
    pub(crate) oauth_client_id: Option<String>,
    pub(crate) oauth_client_secret: Option<String>,
    pub(crate) oauth_scope: Option<String>,
    pub(crate) max_pipeline_depth: usize,
    pub(crate) max_write_buffer_bytes: usize,
    pub(crate) max_buffered_response_bytes: usize,
    pub(crate) unread_stream_timeout: Duration,
    pub(crate) max_queued_notifications: usize,
    pub(crate) statement_cache_capacity: usize,
    pub(crate) unnamed_statements: bool,
    pub(crate) password_provider: PasswordSlot,
    pub(crate) oauth_token_provider: OAuthTokenSlot,
    #[cfg(feature = "gssapi")]
    pub(crate) gssapi: GssapiSlot,
    notice_handler: NoticeSlot,
    explicit_mask: u64,
    _runtime: PhantomData<fn() -> R>,
}

impl<R> Clone for Config<R> {
    fn clone(&self) -> Self {
        Config {
            user: self.user.clone(),
            password: self.password.clone(),
            passfile: self.passfile.clone(),
            use_default_passfile: self.use_default_passfile,
            service: self.service.clone(),
            servicefile: self.servicefile.clone(),
            dbname: self.dbname.clone(),
            options: self.options.clone(),
            application_name: self.application_name.clone(),
            fallback_application_name: self.fallback_application_name.clone(),
            client_encoding: self.client_encoding.clone(),
            ssl_mode: self.ssl_mode,
            ssl_negotiation: self.ssl_negotiation,
            ssl_root_cert: self.ssl_root_cert.clone(),
            ssl_cert: self.ssl_cert.clone(),
            ssl_key: self.ssl_key.clone(),
            ssl_cert_mode: self.ssl_cert_mode,
            ssl_sni: self.ssl_sni,
            ssl_compression: self.ssl_compression,
            ssl_min_protocol_version: self.ssl_min_protocol_version,
            ssl_max_protocol_version: self.ssl_max_protocol_version,
            ssl_crl: self.ssl_crl.clone(),
            ssl_crl_dir: self.ssl_crl_dir.clone(),
            ssl_password: self.ssl_password.clone(),
            ssl_key_log_file: self.ssl_key_log_file.clone(),
            host: self.host.clone(),
            hostaddr: self.hostaddr.clone(),
            port: self.port.clone(),
            connect_timeout: self.connect_timeout,
            tcp_user_timeout: self.tcp_user_timeout,
            statement_timeout: self.statement_timeout,
            lock_timeout: self.lock_timeout,
            idle_in_transaction_session_timeout: self.idle_in_transaction_session_timeout,
            idle_session_timeout: self.idle_session_timeout,
            keepalives: self.keepalives,
            keepalive_config: self.keepalive_config,
            target_session_attrs: self.target_session_attrs,
            channel_binding: self.channel_binding,
            load_balance_hosts: self.load_balance_hosts,
            require_auth: self.require_auth.clone(),
            krbsrvname: self.krbsrvname.clone(),
            gss_enc_mode: self.gss_enc_mode,
            gss_lib: self.gss_lib.clone(),
            gss_delegation: self.gss_delegation,
            require_peer: self.require_peer.clone(),
            replication: self.replication,
            min_protocol_version: self.min_protocol_version.clone(),
            max_protocol_version: self.max_protocol_version.clone(),
            oauth_issuer: self.oauth_issuer.clone(),
            oauth_client_id: self.oauth_client_id.clone(),
            oauth_client_secret: self.oauth_client_secret.clone(),
            oauth_scope: self.oauth_scope.clone(),
            max_pipeline_depth: self.max_pipeline_depth,
            max_write_buffer_bytes: self.max_write_buffer_bytes,
            max_buffered_response_bytes: self.max_buffered_response_bytes,
            unread_stream_timeout: self.unread_stream_timeout,
            max_queued_notifications: self.max_queued_notifications,
            statement_cache_capacity: self.statement_cache_capacity,
            unnamed_statements: self.unnamed_statements,
            password_provider: self.password_provider.clone(),
            oauth_token_provider: self.oauth_token_provider.clone(),
            #[cfg(feature = "gssapi")]
            gssapi: self.gssapi.clone(),
            notice_handler: self.notice_handler.clone(),
            explicit_mask: self.explicit_mask,
            _runtime: PhantomData,
        }
    }
}

impl<R> PartialEq for Config<R> {
    fn eq(&self, other: &Self) -> bool {
        let base = self.user == other.user
            && self.password == other.password
            && self.passfile == other.passfile
            && self.use_default_passfile == other.use_default_passfile
            && self.service == other.service
            && self.servicefile == other.servicefile
            && self.dbname == other.dbname
            && self.options == other.options
            && self.application_name == other.application_name
            && self.fallback_application_name == other.fallback_application_name
            && self.client_encoding == other.client_encoding
            && self.ssl_mode == other.ssl_mode
            && self.ssl_negotiation == other.ssl_negotiation
            && self.ssl_root_cert == other.ssl_root_cert
            && self.ssl_cert == other.ssl_cert
            && self.ssl_key == other.ssl_key
            && self.ssl_cert_mode == other.ssl_cert_mode
            && self.ssl_sni == other.ssl_sni
            && self.ssl_compression == other.ssl_compression
            && self.ssl_min_protocol_version == other.ssl_min_protocol_version
            && self.ssl_max_protocol_version == other.ssl_max_protocol_version
            && self.ssl_crl == other.ssl_crl
            && self.ssl_crl_dir == other.ssl_crl_dir
            && self.ssl_password == other.ssl_password
            && self.ssl_key_log_file == other.ssl_key_log_file
            && self.host == other.host
            && self.hostaddr == other.hostaddr
            && self.port == other.port
            && self.connect_timeout == other.connect_timeout
            && self.tcp_user_timeout == other.tcp_user_timeout
            && self.statement_timeout == other.statement_timeout
            && self.lock_timeout == other.lock_timeout
            && self.idle_in_transaction_session_timeout
                == other.idle_in_transaction_session_timeout
            && self.idle_session_timeout == other.idle_session_timeout
            && self.keepalives == other.keepalives
            && self.keepalive_config == other.keepalive_config
            && self.target_session_attrs == other.target_session_attrs
            && self.channel_binding == other.channel_binding
            && self.load_balance_hosts == other.load_balance_hosts
            && self.require_auth == other.require_auth
            && self.krbsrvname == other.krbsrvname
            && self.gss_enc_mode == other.gss_enc_mode
            && self.gss_lib == other.gss_lib
            && self.gss_delegation == other.gss_delegation
            && self.require_peer == other.require_peer
            && self.replication == other.replication
            && self.min_protocol_version == other.min_protocol_version
            && self.max_protocol_version == other.max_protocol_version
            && self.oauth_issuer == other.oauth_issuer
            && self.oauth_client_id == other.oauth_client_id
            && self.oauth_client_secret == other.oauth_client_secret
            && self.oauth_scope == other.oauth_scope
            && self.max_pipeline_depth == other.max_pipeline_depth
            && self.max_write_buffer_bytes == other.max_write_buffer_bytes
            && self.max_buffered_response_bytes == other.max_buffered_response_bytes
            && self.unread_stream_timeout == other.unread_stream_timeout
            && self.max_queued_notifications == other.max_queued_notifications
            && self.statement_cache_capacity == other.statement_cache_capacity
            && self.unnamed_statements == other.unnamed_statements
            && self.password_provider == other.password_provider
            && self.oauth_token_provider == other.oauth_token_provider
            && self.notice_handler == other.notice_handler;
        #[cfg(feature = "gssapi")]
        {
            base && self.gssapi == other.gssapi
        }
        #[cfg(not(feature = "gssapi"))]
        {
            base
        }
    }
}

impl<R> Eq for Config<R> {}

/// Receives each notice the server sends.
pub(crate) type NoticeHandler = Arc<dyn Fn(DbError) + Send + Sync>;

/// Lets `Config` keep deriving `Clone` and `Eq` while holding a closure.
#[derive(Clone)]
struct NoticeSlot(Option<NoticeHandler>);

impl PartialEq for NoticeSlot {
    fn eq(&self, other: &NoticeSlot) -> bool {
        match (&self.0, &other.0) {
            (None, None) => true,
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

impl Eq for NoticeSlot {}

impl<R> Default for Config<R> {
    fn default() -> Config<R> {
        Config::new()
    }
}

impl<R> Config<R> {
    /// Creates a new configuration.
    pub fn new() -> Config<R> {
        Config {
            user: None,
            password: None,
            passfile: None,
            use_default_passfile: false,
            service: None,
            servicefile: None,
            dbname: None,
            options: None,
            application_name: None,
            fallback_application_name: None,
            client_encoding: None,
            ssl_mode: SslMode::Prefer,
            ssl_negotiation: SslNegotiation::Postgres,
            ssl_root_cert: None,
            ssl_cert: None,
            ssl_key: None,
            ssl_cert_mode: SslCertMode::Allow,
            ssl_sni: true,
            ssl_compression: false,
            ssl_min_protocol_version: None,
            ssl_max_protocol_version: None,
            ssl_crl: None,
            ssl_crl_dir: None,
            ssl_password: None,
            ssl_key_log_file: None,
            host: vec![],
            hostaddr: vec![],
            port: vec![],
            connect_timeout: None,
            tcp_user_timeout: None,
            statement_timeout: None,
            lock_timeout: None,
            idle_in_transaction_session_timeout: None,
            idle_session_timeout: None,
            keepalives: true,
            keepalive_config: KeepaliveConfig {
                idle: Duration::from_secs(2 * 60 * 60),
                interval: None,
                retries: None,
            },
            target_session_attrs: TargetSessionAttrs::Any,
            channel_binding: ChannelBinding::Prefer,
            load_balance_hosts: LoadBalanceHosts::Disable,
            require_auth: None,
            krbsrvname: None,
            gss_enc_mode: GssEncMode::Prefer,
            gss_lib: None,
            gss_delegation: false,
            require_peer: None,
            replication: None,
            min_protocol_version: None,
            max_protocol_version: None,
            oauth_issuer: None,
            oauth_client_id: None,
            oauth_client_secret: None,
            oauth_scope: None,
            max_pipeline_depth: 256,
            max_write_buffer_bytes: 1024 * 1024,
            max_buffered_response_bytes: 64 * 1024 * 1024,
            unread_stream_timeout: Duration::from_secs(5),
            max_queued_notifications: 10_000,
            statement_cache_capacity: 256,
            unnamed_statements: false,
            password_provider: PasswordSlot(None),
            oauth_token_provider: OAuthTokenSlot(None),
            #[cfg(feature = "gssapi")]
            gssapi: GssapiSlot(None),
            notice_handler: NoticeSlot(None),
            explicit_mask: 0,
            _runtime: PhantomData,
        }
    }

    /// Converts this configuration to target a different runtime type marker.
    pub fn into_runtime<R2>(self) -> Config<R2> {
        Config {
            user: self.user,
            password: self.password,
            passfile: self.passfile,
            use_default_passfile: self.use_default_passfile,
            service: self.service,
            servicefile: self.servicefile,
            dbname: self.dbname,
            options: self.options,
            application_name: self.application_name,
            fallback_application_name: self.fallback_application_name,
            client_encoding: self.client_encoding,
            ssl_mode: self.ssl_mode,
            ssl_negotiation: self.ssl_negotiation,
            ssl_root_cert: self.ssl_root_cert,
            ssl_cert: self.ssl_cert,
            ssl_key: self.ssl_key,
            ssl_cert_mode: self.ssl_cert_mode,
            ssl_sni: self.ssl_sni,
            ssl_compression: self.ssl_compression,
            ssl_min_protocol_version: self.ssl_min_protocol_version,
            ssl_max_protocol_version: self.ssl_max_protocol_version,
            ssl_crl: self.ssl_crl,
            ssl_crl_dir: self.ssl_crl_dir,
            ssl_password: self.ssl_password,
            ssl_key_log_file: self.ssl_key_log_file,
            host: self.host,
            hostaddr: self.hostaddr,
            port: self.port,
            connect_timeout: self.connect_timeout,
            tcp_user_timeout: self.tcp_user_timeout,
            statement_timeout: self.statement_timeout,
            lock_timeout: self.lock_timeout,
            idle_in_transaction_session_timeout: self.idle_in_transaction_session_timeout,
            idle_session_timeout: self.idle_session_timeout,
            keepalives: self.keepalives,
            keepalive_config: self.keepalive_config,
            target_session_attrs: self.target_session_attrs,
            channel_binding: self.channel_binding,
            load_balance_hosts: self.load_balance_hosts,
            require_auth: self.require_auth,
            krbsrvname: self.krbsrvname,
            gss_enc_mode: self.gss_enc_mode,
            gss_lib: self.gss_lib,
            gss_delegation: self.gss_delegation,
            require_peer: self.require_peer,
            replication: self.replication,
            min_protocol_version: self.min_protocol_version,
            max_protocol_version: self.max_protocol_version,
            oauth_issuer: self.oauth_issuer,
            oauth_client_id: self.oauth_client_id,
            oauth_client_secret: self.oauth_client_secret,
            oauth_scope: self.oauth_scope,
            max_pipeline_depth: self.max_pipeline_depth,
            max_write_buffer_bytes: self.max_write_buffer_bytes,
            max_buffered_response_bytes: self.max_buffered_response_bytes,
            unread_stream_timeout: self.unread_stream_timeout,
            max_queued_notifications: self.max_queued_notifications,
            statement_cache_capacity: self.statement_cache_capacity,
            unnamed_statements: self.unnamed_statements,
            password_provider: self.password_provider,
            oauth_token_provider: self.oauth_token_provider,
            #[cfg(feature = "gssapi")]
            gssapi: self.gssapi,
            notice_handler: self.notice_handler,
            explicit_mask: self.explicit_mask,
            _runtime: PhantomData,
        }
    }

    /// Sets the user to authenticate with.
    ///
    /// Defaults to the user executing this process.
    pub fn user(&mut self, user: impl Into<String>) -> &mut Self {
        self.user = Some(user.into());
        self.explicit_mask |= explicit::USER;
        self
    }

    /// Gets the user to authenticate with, if one has been configured with
    /// the `user` method.
    pub fn get_user(&self) -> Option<&str> {
        self.user.as_deref()
    }

    /// Sets the password to authenticate with.
    pub fn password<T>(&mut self, password: T) -> &mut Self
    where
        T: AsRef<[u8]>,
    {
        self.password = Some(password.as_ref().to_vec());
        self.explicit_mask |= explicit::PASSWORD;
        self
    }

    /// Gets the password to authenticate with, if one has been configured with
    /// the `password` method.
    pub fn get_password(&self) -> Option<&[u8]> {
        self.password.as_deref()
    }

    /// Sets the path to a libpq `.pgpass` password file (`passfile`).
    pub fn passfile(&mut self, path: impl AsRef<Path>) -> &mut Self {
        self.passfile = Some(path.as_ref().to_path_buf());
        self.explicit_mask |= explicit::PASSFILE;
        self
    }

    /// Gets the configured `.pgpass` file path, if any.
    pub fn get_passfile(&self) -> Option<&Path> {
        self.passfile.as_deref()
    }

    /// Controls whether the default user `.pgpass` (`$PGPASSFILE` or `~/.pgpass`) is
    /// consulted when no explicit password, `password_provider`, or `passfile` is set.
    ///
    /// Enabled automatically by [`Config::from_env`] / [`Config::apply_env`].
    pub fn use_default_passfile(&mut self, enable: bool) -> &mut Self {
        self.use_default_passfile = enable;
        self
    }

    /// Reports whether the default `.pgpass` fallback is enabled.
    pub fn get_use_default_passfile(&self) -> bool {
        self.use_default_passfile
    }

    /// Sets the `pg_service.conf` service section name (`service`).
    pub fn service(&mut self, service: impl Into<String>) -> &mut Self {
        self.service = Some(service.into());
        self.explicit_mask |= explicit::SERVICE;
        self
    }

    /// Gets the configured `service` name, if any.
    pub fn get_service(&self) -> Option<&str> {
        self.service.as_deref()
    }

    /// Sets an explicit `pg_service.conf` file path (`servicefile`).
    pub fn servicefile(&mut self, path: impl AsRef<Path>) -> &mut Self {
        self.servicefile = Some(path.as_ref().to_path_buf());
        self.explicit_mask |= explicit::SERVICEFILE;
        self
    }

    /// Gets the configured `servicefile` path, if any.
    pub fn get_servicefile(&self) -> Option<&Path> {
        self.servicefile.as_deref()
    }

    /// Sets the name of the database to connect to.
    ///
    /// Defaults to the user.
    pub fn dbname(&mut self, dbname: impl Into<String>) -> &mut Self {
        self.dbname = Some(dbname.into());
        self.explicit_mask |= explicit::DBNAME;
        self
    }

    /// Gets the name of the database to connect to, if one has been configured
    /// with the `dbname` method.
    pub fn get_dbname(&self) -> Option<&str> {
        self.dbname.as_deref()
    }

    /// Sets command line options used to configure the server.
    pub fn options(&mut self, options: impl Into<String>) -> &mut Self {
        self.options = Some(options.into());
        self.explicit_mask |= explicit::OPTIONS;
        self
    }

    /// Gets the command line options used to configure the server, if the
    /// options have been set with the `options` method.
    pub fn get_options(&self) -> Option<&str> {
        self.options.as_deref()
    }

    /// Sets the value of the `application_name` runtime parameter.
    pub fn application_name(&mut self, application_name: impl Into<String>) -> &mut Self {
        self.application_name = Some(application_name.into());
        self.explicit_mask |= explicit::APPLICATION_NAME;
        self
    }

    /// Gets the value of the `application_name` runtime parameter, if it has
    /// been set with the `application_name` method.
    pub fn get_application_name(&self) -> Option<&str> {
        self.application_name.as_deref()
    }

    /// Sets `fallback_application_name`, used as `application_name` only when
    /// `application_name` is not set.
    pub fn fallback_application_name(&mut self, name: impl Into<String>) -> &mut Self {
        self.fallback_application_name = Some(name.into());
        self.explicit_mask |= explicit::FALLBACK_APPLICATION_NAME;
        self
    }

    /// Gets the configured `fallback_application_name`, if any.
    pub fn get_fallback_application_name(&self) -> Option<&str> {
        self.fallback_application_name.as_deref()
    }

    /// Returns the effective `application_name` (`application_name` if set, otherwise
    /// `fallback_application_name`).
    pub fn effective_application_name(&self) -> Option<&str> {
        self.application_name
            .as_deref()
            .or(self.fallback_application_name.as_deref())
    }

    /// Sets the client character encoding (`client_encoding`).
    ///
    /// Must be UTF-8 compatible (`UTF8`, `UTF-8`, `UNICODE`, `auto`, or `SQL_ASCII`).
    pub fn client_encoding(&mut self, encoding: impl Into<String>) -> &mut Self {
        self.client_encoding = Some(encoding.into());
        self.explicit_mask |= explicit::CLIENT_ENCODING;
        self
    }

    /// Gets the configured `client_encoding`, if explicitly set.
    pub fn get_client_encoding(&self) -> Option<&str> {
        self.client_encoding.as_deref()
    }

    pub(crate) fn effective_client_encoding(&self) -> &str {
        self.client_encoding.as_deref().unwrap_or("UTF8")
    }

    /// Sets the SSL configuration.
    ///
    /// Defaults to `prefer`.
    pub fn ssl_mode(&mut self, ssl_mode: SslMode) -> &mut Self {
        self.ssl_mode = ssl_mode;
        self.explicit_mask |= explicit::SSL_MODE;
        self
    }

    /// Gets the SSL configuration.
    pub fn get_ssl_mode(&self) -> SslMode {
        self.ssl_mode
    }

    /// Sets the SSL negotiation method.
    ///
    /// Defaults to `postgres`.
    pub fn ssl_negotiation(&mut self, ssl_negotiation: SslNegotiation) -> &mut Self {
        self.ssl_negotiation = ssl_negotiation;
        self.explicit_mask |= explicit::SSL_NEGOTIATION;
        self
    }

    /// Gets the SSL negotiation method.
    pub fn get_ssl_negotiation(&self) -> SslNegotiation {
        self.ssl_negotiation
    }

    /// Sets the CA certificate path or `"system"` (`sslrootcert`).
    pub fn ssl_root_cert(&mut self, root_cert: impl Into<String>) -> &mut Self {
        let value = root_cert.into();
        self.ssl_root_cert = if value.is_empty() { None } else { Some(value) };
        self.explicit_mask |= explicit::SSL_ROOT_CERT;
        self
    }

    /// Gets the configured `sslrootcert` value (file path or `"system"`), if any.
    pub fn get_ssl_root_cert(&self) -> Option<&str> {
        self.ssl_root_cert.as_deref()
    }

    /// Sets the mTLS client certificate PEM file path (`sslcert`).
    pub fn ssl_cert(&mut self, path: impl AsRef<Path>) -> &mut Self {
        self.ssl_cert = Some(path.as_ref().to_path_buf());
        self.explicit_mask |= explicit::SSL_CERT;
        self
    }

    /// Gets the configured `sslcert` path, if any.
    pub fn get_ssl_cert(&self) -> Option<&Path> {
        self.ssl_cert.as_deref()
    }

    /// Sets the mTLS client private key PEM file path (`sslkey`).
    pub fn ssl_key(&mut self, path: impl AsRef<Path>) -> &mut Self {
        self.ssl_key = Some(path.as_ref().to_path_buf());
        self.explicit_mask |= explicit::SSL_KEY;
        self
    }

    /// Gets the configured `sslkey` path, if any.
    pub fn get_ssl_key(&self) -> Option<&Path> {
        self.ssl_key.as_deref()
    }

    /// Sets client certificate usage mode (`sslcertmode`). Defaults to [`SslCertMode::Allow`].
    pub fn ssl_cert_mode(&mut self, mode: SslCertMode) -> &mut Self {
        self.ssl_cert_mode = mode;
        self.explicit_mask |= explicit::SSL_CERT_MODE;
        self
    }

    /// Gets the configured `sslcertmode`.
    pub fn get_ssl_cert_mode(&self) -> SslCertMode {
        self.ssl_cert_mode
    }

    /// Controls whether TLS Server Name Indication (SNI) is sent (`sslsni`). Defaults to `true`.
    pub fn ssl_sni(&mut self, sni: bool) -> &mut Self {
        self.ssl_sni = sni;
        self.explicit_mask |= explicit::SSL_SNI;
        self
    }

    /// Reports whether TLS SNI is enabled (`sslsni`).
    pub fn get_ssl_sni(&self) -> bool {
        self.ssl_sni
    }

    /// Sets `sslcompression` (accepted for libpq compatibility; TLS compression is not
    /// negotiated by modern TLS stacks). Defaults to `false`.
    pub fn ssl_compression(&mut self, compression: bool) -> &mut Self {
        self.ssl_compression = compression;
        self.explicit_mask |= explicit::SSL_COMPRESSION;
        self
    }

    /// Reports the configured `sslcompression` flag.
    pub fn get_ssl_compression(&self) -> bool {
        self.ssl_compression
    }

    /// Sets the minimum allowed TLS protocol version (`ssl_min_protocol_version`).
    pub fn ssl_min_protocol_version(&mut self, version: SslProtocolVersion) -> &mut Self {
        self.ssl_min_protocol_version = Some(version);
        self.explicit_mask |= explicit::SSL_MIN_PROTOCOL_VERSION;
        self
    }

    /// Gets the configured `ssl_min_protocol_version`, if any.
    pub fn get_ssl_min_protocol_version(&self) -> Option<SslProtocolVersion> {
        self.ssl_min_protocol_version
    }

    /// Sets the maximum allowed TLS protocol version (`ssl_max_protocol_version`).
    pub fn ssl_max_protocol_version(&mut self, version: SslProtocolVersion) -> &mut Self {
        self.ssl_max_protocol_version = Some(version);
        self.explicit_mask |= explicit::SSL_MAX_PROTOCOL_VERSION;
        self
    }

    /// Gets the configured `ssl_max_protocol_version`, if any.
    pub fn get_ssl_max_protocol_version(&self) -> Option<SslProtocolVersion> {
        self.ssl_max_protocol_version
    }

    /// Sets the PEM certificate revocation list file path (`sslcrl`).
    pub fn ssl_crl(&mut self, path: impl AsRef<Path>) -> &mut Self {
        self.ssl_crl = Some(path.as_ref().to_path_buf());
        self.explicit_mask |= explicit::SSL_CRL;
        self
    }

    /// Gets the configured `sslcrl` path, if any.
    pub fn get_ssl_crl(&self) -> Option<&Path> {
        self.ssl_crl.as_deref()
    }

    /// Sets the directory of PEM certificate revocation lists (`sslcrldir`).
    pub fn ssl_crl_dir(&mut self, path: impl AsRef<Path>) -> &mut Self {
        self.ssl_crl_dir = Some(path.as_ref().to_path_buf());
        self.explicit_mask |= explicit::SSL_CRL_DIR;
        self
    }

    /// Gets the configured `sslcrldir` path, if any.
    pub fn get_ssl_crl_dir(&self) -> Option<&Path> {
        self.ssl_crl_dir.as_deref()
    }

    /// Sets the private-key passphrase (`sslpassword`). Redacted from `Debug` output.
    pub fn ssl_password(&mut self, password: impl Into<String>) -> &mut Self {
        self.ssl_password = Some(password.into());
        self.explicit_mask |= explicit::SSL_PASSWORD;
        self
    }

    /// Gets the configured `sslpassword`, if any.
    pub fn get_ssl_password(&self) -> Option<&str> {
        self.ssl_password.as_deref()
    }

    /// Sets the path to an NSS `SSLKEYLOGFILE` output file (`sslkeylogfile`) for TLS debugging.
    pub fn ssl_key_log_file(&mut self, path: impl AsRef<Path>) -> &mut Self {
        self.ssl_key_log_file = Some(path.as_ref().to_path_buf());
        self.explicit_mask |= explicit::SSL_KEY_LOG_FILE;
        self
    }

    /// Gets the configured `sslkeylogfile` path, if any.
    pub fn get_ssl_key_log_file(&self) -> Option<&Path> {
        self.ssl_key_log_file.as_deref()
    }

    /// Builds a [`RustlsConnector`](crate::RustlsConnector) configured from this `Config`'s
    /// `sslrootcert`, `sslcert`, `sslkey`, `sslcertmode`, `sslsni`,
    /// `ssl_min_protocol_version`, `ssl_max_protocol_version`, `sslcrl`, `sslcrldir`,
    /// and `sslkeylogfile` parameters.
    #[cfg(feature = "rustls")]
    pub fn rustls_connector(&self) -> Result<crate::RustlsConnector, Error> {
        crate::RustlsConnector::from_config(self)
    }

    /// Adds a host to the configuration.
    ///
    /// Multiple hosts can be specified by calling this method multiple times, and each will be tried in order. On Unix
    /// systems, a host starting with a `/` is interpreted as a path to a directory containing Unix domain sockets.
    /// There must be either no hosts, or the same number of hosts as hostaddrs.
    pub fn host(&mut self, host: impl Into<String>) -> &mut Self {
        let host = host.into();
        self.explicit_mask |= explicit::HOST;

        #[cfg(unix)]
        {
            if host.starts_with('/') {
                return self.host_path(host);
            }
        }

        self.host.push(Host::Tcp(host));
        self
    }

    /// Gets the hosts that have been added to the configuration with `host`.
    pub fn get_hosts(&self) -> &[Host] {
        &self.host
    }

    /// Gets the hostaddrs that have been added to the configuration with `hostaddr`.
    pub fn get_hostaddrs(&self) -> &[IpAddr] {
        self.hostaddr.deref()
    }

    /// Adds a Unix socket host to the configuration.
    ///
    /// Unlike `host`, this method allows non-UTF8 paths.
    #[cfg(unix)]
    pub fn host_path<T>(&mut self, host: T) -> &mut Self
    where
        T: AsRef<Path>,
    {
        self.explicit_mask |= explicit::HOST;
        self.host.push(Host::Unix(host.as_ref().to_path_buf()));
        self
    }

    /// Adds a hostaddr to the configuration.
    ///
    /// Multiple hostaddrs can be specified by calling this method multiple times, and each will be tried in order.
    /// There must be either no hostaddrs, or the same number of hostaddrs as hosts.
    pub fn hostaddr(&mut self, hostaddr: IpAddr) -> &mut Self {
        self.explicit_mask |= explicit::HOSTADDR;
        self.hostaddr.push(hostaddr);
        self
    }

    /// Adds a port to the configuration.
    ///
    /// Multiple ports can be specified by calling this method multiple times. There must either be no ports, in which
    /// case the default of 5432 is used, a single port, in which it is used for all hosts, or the same number of ports
    /// as hosts.
    pub fn port(&mut self, port: u16) -> &mut Self {
        self.explicit_mask |= explicit::PORT;
        self.port.push(port);
        self
    }

    /// Gets the ports that have been added to the configuration with `port`.
    pub fn get_ports(&self) -> &[u16] {
        &self.port
    }

    /// Sets the timeout applied to each connection attempt: the socket, TLS and authentication together. The same
    /// limit bounds a cancel request.
    ///
    /// Note that hostnames can resolve to multiple IP addresses, and this timeout will apply to each address of each
    /// host separately. Looking up the hostname itself is not included. Defaults to no limit.
    pub fn connect_timeout(&mut self, connect_timeout: Duration) -> &mut Self {
        self.connect_timeout = Some(connect_timeout);
        self.explicit_mask |= explicit::CONNECT_TIMEOUT;
        self
    }

    /// Gets the connection timeout, if one has been set with the
    /// `connect_timeout` method.
    pub fn get_connect_timeout(&self) -> Option<&Duration> {
        self.connect_timeout.as_ref()
    }

    /// Sets the TCP user timeout.
    ///
    /// This is ignored for Unix domain socket connections. It is only supported on systems where
    /// TCP_USER_TIMEOUT is available and will default to the system default if omitted or set to 0;
    /// on other systems, it has no effect.
    pub fn tcp_user_timeout(&mut self, tcp_user_timeout: Duration) -> &mut Self {
        self.tcp_user_timeout = Some(tcp_user_timeout);
        self.explicit_mask |= explicit::TCP_USER_TIMEOUT;
        self
    }

    /// Gets the TCP user timeout, if one has been set with the
    /// `tcp_user_timeout` method.
    pub fn get_tcp_user_timeout(&self) -> Option<&Duration> {
        self.tcp_user_timeout.as_ref()
    }

    /// Sets PostgreSQL's session-level `statement_timeout` via the startup packet
    /// (zero extra round trips; preserved across `DISCARD ALL`).
    ///
    /// Pass [`Duration::ZERO`] to explicitly disable the server's default
    /// `statement_timeout` (`0`). Non-zero sub-millisecond durations round up to `1ms`
    /// so a tight deadline is never silently disabled, and durations above `i32::MAX` ms
    /// saturate to `i32::MAX` ms.
    pub fn statement_timeout(&mut self, timeout: Duration) -> &mut Self {
        self.statement_timeout = Some(timeout);
        self.explicit_mask |= explicit::STATEMENT_TIMEOUT;
        self
    }

    /// Gets the session `statement_timeout`, if set.
    pub fn get_statement_timeout(&self) -> Option<Duration> {
        self.statement_timeout
    }

    /// Sets PostgreSQL's session-level `lock_timeout` via the startup packet
    /// (zero extra round trips; preserved across `DISCARD ALL`).
    ///
    /// Pass [`Duration::ZERO`] to explicitly disable (`0`). Non-zero sub-millisecond
    /// durations round up to `1ms`, and durations above `i32::MAX` ms saturate.
    pub fn lock_timeout(&mut self, timeout: Duration) -> &mut Self {
        self.lock_timeout = Some(timeout);
        self.explicit_mask |= explicit::LOCK_TIMEOUT;
        self
    }

    /// Gets the session `lock_timeout`, if set.
    pub fn get_lock_timeout(&self) -> Option<Duration> {
        self.lock_timeout
    }

    /// Sets PostgreSQL's session-level `idle_in_transaction_session_timeout` via the
    /// startup packet (zero extra round trips; preserved across `DISCARD ALL`).
    ///
    /// Pass [`Duration::ZERO`] to explicitly disable (`0`). Non-zero sub-millisecond
    /// durations round up to `1ms`, and durations above `i32::MAX` ms saturate.
    pub fn idle_in_transaction_session_timeout(&mut self, timeout: Duration) -> &mut Self {
        self.idle_in_transaction_session_timeout = Some(timeout);
        self.explicit_mask |= explicit::IDLE_IN_TRANSACTION_SESSION_TIMEOUT;
        self
    }

    /// Gets the session `idle_in_transaction_session_timeout`, if set.
    pub fn get_idle_in_transaction_session_timeout(&self) -> Option<Duration> {
        self.idle_in_transaction_session_timeout
    }

    /// Sets PostgreSQL's session-level `idle_session_timeout` (PostgreSQL 14+) via the
    /// startup packet (zero extra round trips; preserved across `DISCARD ALL`).
    ///
    /// Pass [`Duration::ZERO`] to explicitly disable (`0`). Non-zero sub-millisecond
    /// durations round up to `1ms`, and durations above `i32::MAX` ms saturate.
    pub fn idle_session_timeout(&mut self, timeout: Duration) -> &mut Self {
        self.idle_session_timeout = Some(timeout);
        self.explicit_mask |= explicit::IDLE_SESSION_TIMEOUT;
        self
    }

    /// Gets the session `idle_session_timeout`, if set.
    pub fn get_idle_session_timeout(&self) -> Option<Duration> {
        self.idle_session_timeout
    }

    /// Controls the use of TCP keepalive.
    ///
    /// This is ignored for Unix domain socket connections. Defaults to `true`.
    pub fn keepalives(&mut self, keepalives: bool) -> &mut Self {
        self.keepalives = keepalives;
        self.explicit_mask |= explicit::KEEPALIVES;
        self
    }

    /// Reports whether TCP keepalives will be used.
    pub fn get_keepalives(&self) -> bool {
        self.keepalives
    }

    /// Sets the amount of idle time before a keepalive packet is sent on the connection.
    ///
    /// This is ignored for Unix domain sockets, or if the `keepalives` option is disabled. Defaults to 2 hours.
    pub fn keepalives_idle(&mut self, keepalives_idle: Duration) -> &mut Self {
        self.keepalive_config.idle = keepalives_idle;
        self.explicit_mask |= explicit::KEEPALIVES_IDLE;
        self
    }

    /// Gets the configured amount of idle time before a keepalive packet will
    /// be sent on the connection.
    pub fn get_keepalives_idle(&self) -> Duration {
        self.keepalive_config.idle
    }

    /// Sets the time interval between TCP keepalive probes.
    /// On Windows, this sets the value of the tcp_keepalive struct’s keepaliveinterval field.
    ///
    /// This is ignored for Unix domain sockets, or if the `keepalives` option is disabled.
    pub fn keepalives_interval(&mut self, keepalives_interval: Duration) -> &mut Self {
        self.keepalive_config.interval = Some(keepalives_interval);
        self.explicit_mask |= explicit::KEEPALIVES_INTERVAL;
        self
    }

    /// Gets the time interval between TCP keepalive probes.
    pub fn get_keepalives_interval(&self) -> Option<Duration> {
        self.keepalive_config.interval
    }

    /// Sets the maximum number of TCP keepalive probes that will be sent before dropping a connection.
    ///
    /// This is ignored for Unix domain sockets, or if the `keepalives` option is disabled.
    /// Alias for libpq's [`keepalives_count`](Self::keepalives_count).
    pub fn keepalives_retries(&mut self, keepalives_retries: u32) -> &mut Self {
        self.keepalive_config.retries = Some(keepalives_retries);
        self.explicit_mask |= explicit::KEEPALIVES_COUNT;
        self
    }

    /// Gets the maximum number of TCP keepalive probes that will be sent before dropping a connection.
    pub fn get_keepalives_retries(&self) -> Option<u32> {
        self.keepalive_config.retries
    }

    /// Sets the maximum number of TCP keepalive probes (`keepalives_count`, libpq name for
    /// [`keepalives_retries`](Self::keepalives_retries)).
    pub fn keepalives_count(&mut self, count: u32) -> &mut Self {
        self.keepalives_retries(count)
    }

    /// Gets the configured `keepalives_count` (same as [`get_keepalives_retries`](Self::get_keepalives_retries)).
    pub fn get_keepalives_count(&self) -> Option<u32> {
        self.get_keepalives_retries()
    }

    /// Sets the requirements of the session.
    ///
    /// This can be used to connect to the primary or standby server in a clustered database.
    /// Defaults to `Any`.
    pub fn target_session_attrs(&mut self, target_session_attrs: TargetSessionAttrs) -> &mut Self {
        self.target_session_attrs = target_session_attrs;
        self.explicit_mask |= explicit::TARGET_SESSION_ATTRS;
        self
    }

    /// Gets the requirements of the session.
    pub fn get_target_session_attrs(&self) -> TargetSessionAttrs {
        self.target_session_attrs
    }

    /// Sets the channel binding behavior.
    ///
    /// Defaults to `prefer`.
    pub fn channel_binding(&mut self, channel_binding: ChannelBinding) -> &mut Self {
        self.channel_binding = channel_binding;
        self.explicit_mask |= explicit::CHANNEL_BINDING;
        self
    }

    /// Gets the channel binding behavior.
    pub fn get_channel_binding(&self) -> ChannelBinding {
        self.channel_binding
    }

    /// Sets the host load balancing behavior.
    ///
    /// Defaults to `disable`.
    pub fn load_balance_hosts(&mut self, load_balance_hosts: LoadBalanceHosts) -> &mut Self {
        self.load_balance_hosts = load_balance_hosts;
        self.explicit_mask |= explicit::LOAD_BALANCE_HOSTS;
        self
    }

    /// Gets the host load balancing behavior.
    pub fn get_load_balance_hosts(&self) -> LoadBalanceHosts {
        self.load_balance_hosts
    }

    /// Sets the GSS-API transport encryption mode (`gssencmode`). Defaults to [`GssEncMode::Prefer`].
    pub fn gss_enc_mode(&mut self, mode: GssEncMode) -> &mut Self {
        self.gss_enc_mode = mode;
        self.explicit_mask |= explicit::GSS_ENC_MODE;
        self
    }

    /// Gets the configured `gssencmode`.
    pub fn get_gss_enc_mode(&self) -> GssEncMode {
        self.gss_enc_mode
    }

    /// Sets the GSS-API library selection string (`gsslib`).
    pub fn gss_lib(&mut self, lib: impl Into<String>) -> &mut Self {
        self.gss_lib = Some(lib.into());
        self.explicit_mask |= explicit::GSS_LIB;
        self
    }

    /// Gets the configured `gsslib`, if any.
    pub fn get_gss_lib(&self) -> Option<&str> {
        self.gss_lib.as_deref()
    }

    /// Sets whether Kerberos credential delegation is requested (`gssdelegation`). Defaults to `false`.
    pub fn gss_delegation(&mut self, delegation: bool) -> &mut Self {
        self.gss_delegation = delegation;
        self.explicit_mask |= explicit::GSS_DELEGATION;
        self
    }

    /// Reports whether `gssdelegation` is enabled.
    pub fn get_gss_delegation(&self) -> bool {
        self.gss_delegation
    }

    /// Sets the required Unix-socket peer username (`requirepeer`).
    pub fn require_peer(&mut self, peer: impl Into<String>) -> &mut Self {
        self.require_peer = Some(peer.into());
        self.explicit_mask |= explicit::REQUIRE_PEER;
        self
    }

    /// Gets the configured `requirepeer` username, if any.
    pub fn get_require_peer(&self) -> Option<&str> {
        self.require_peer.as_deref()
    }

    /// Sets the PostgreSQL replication mode (`replication`).
    pub fn replication(&mut self, mode: ReplicationMode) -> &mut Self {
        self.replication = Some(mode);
        self.explicit_mask |= explicit::REPLICATION;
        self
    }

    /// Gets the configured `replication` mode, if any.
    pub fn get_replication(&self) -> Option<ReplicationMode> {
        self.replication
    }

    /// Sets the minimum wire protocol version (`min_protocol_version`, e.g. `"3.0"` or `"latest"`).
    pub fn min_protocol_version(&mut self, version: impl Into<String>) -> &mut Self {
        let v = version.into();
        self.min_protocol_version = if v.is_empty() { None } else { Some(v) };
        self.explicit_mask |= explicit::MIN_PROTOCOL_VERSION;
        self
    }

    /// Gets the configured `min_protocol_version`, if any.
    pub fn get_min_protocol_version(&self) -> Option<&str> {
        self.min_protocol_version.as_deref()
    }

    /// Sets the maximum wire protocol version (`max_protocol_version`, e.g. `"3.0"` or `"latest"`).
    pub fn max_protocol_version(&mut self, version: impl Into<String>) -> &mut Self {
        let v = version.into();
        self.max_protocol_version = if v.is_empty() { None } else { Some(v) };
        self.explicit_mask |= explicit::MAX_PROTOCOL_VERSION;
        self
    }

    /// Gets the configured `max_protocol_version`, if any.
    pub fn get_max_protocol_version(&self) -> Option<&str> {
        self.max_protocol_version.as_deref()
    }

    /// Sets the PostgreSQL 18 OAuth 2.0 issuer URI (`oauth_issuer`).
    pub fn oauth_issuer(&mut self, issuer: impl Into<String>) -> &mut Self {
        self.oauth_issuer = Some(issuer.into());
        self.explicit_mask |= explicit::OAUTH_ISSUER;
        self
    }

    /// Gets the configured `oauth_issuer`, if any.
    pub fn get_oauth_issuer(&self) -> Option<&str> {
        self.oauth_issuer.as_deref()
    }

    /// Sets the PostgreSQL 18 OAuth 2.0 client identifier (`oauth_client_id`).
    pub fn oauth_client_id(&mut self, client_id: impl Into<String>) -> &mut Self {
        self.oauth_client_id = Some(client_id.into());
        self.explicit_mask |= explicit::OAUTH_CLIENT_ID;
        self
    }

    /// Gets the configured `oauth_client_id`, if any.
    pub fn get_oauth_client_id(&self) -> Option<&str> {
        self.oauth_client_id.as_deref()
    }

    /// Sets the PostgreSQL 18 OAuth 2.0 client secret (`oauth_client_secret`). Redacted from `Debug`.
    pub fn oauth_client_secret(&mut self, secret: impl Into<String>) -> &mut Self {
        self.oauth_client_secret = Some(secret.into());
        self.explicit_mask |= explicit::OAUTH_CLIENT_SECRET;
        self
    }

    /// Gets the configured `oauth_client_secret`, if any.
    pub fn get_oauth_client_secret(&self) -> Option<&str> {
        self.oauth_client_secret.as_deref()
    }

    /// Sets the PostgreSQL 18 OAuth 2.0 requested scope (`oauth_scope`).
    pub fn oauth_scope(&mut self, scope: impl Into<String>) -> &mut Self {
        self.oauth_scope = Some(scope.into());
        self.explicit_mask |= explicit::OAUTH_SCOPE;
        self
    }

    /// Gets the configured `oauth_scope`, if any.
    pub fn get_oauth_scope(&self) -> Option<&str> {
        self.oauth_scope.as_deref()
    }

    fn parse_pg_bool(key: &'static str, value: &str) -> Result<bool, Error> {
        if value.eq_ignore_ascii_case("true")
            || value.eq_ignore_ascii_case("on")
            || value.eq_ignore_ascii_case("yes")
            || value == "1"
        {
            Ok(true)
        } else if value.eq_ignore_ascii_case("false")
            || value.eq_ignore_ascii_case("off")
            || value.eq_ignore_ascii_case("no")
            || value == "0"
        {
            Ok(false)
        } else {
            Err(Error::config_parse(Box::new(InvalidValue(key))))
        }
    }

    fn parse_protocol_version(key: &'static str, value: &str) -> Result<Option<String>, Error> {
        if value.is_empty() {
            return Ok(None);
        }
        if value == "3.0" || value == "3.2" || value.eq_ignore_ascii_case("latest") {
            Ok(Some(if value.eq_ignore_ascii_case("latest") {
                "latest".to_owned()
            } else {
                value.to_owned()
            }))
        } else {
            Err(Error::config_parse(Box::new(InvalidValue(key))))
        }
    }

    fn param(&mut self, key: &str, value: &str) -> Result<(), Error> {
        match key {
            "user" => {
                self.user(value);
            }
            "password" => {
                self.password(value);
            }
            "passfile" => {
                if value.is_empty() {
                    self.passfile = None;
                    self.explicit_mask |= explicit::PASSFILE;
                } else {
                    self.passfile(value);
                }
            }
            "service" => {
                if value.is_empty() {
                    self.service = None;
                    self.explicit_mask |= explicit::SERVICE;
                } else {
                    self.service(value);
                }
            }
            "servicefile" => {
                if value.is_empty() {
                    self.servicefile = None;
                    self.explicit_mask |= explicit::SERVICEFILE;
                } else {
                    self.servicefile(value);
                }
            }
            "dbname" => {
                self.dbname(value);
            }
            "options" => {
                self.options(value);
            }
            "application_name" => {
                self.application_name(value);
            }
            "fallback_application_name" => {
                self.fallback_application_name(value);
            }
            "client_encoding" => {
                let normalized = if value.is_empty()
                    || value.eq_ignore_ascii_case("utf8")
                    || value.eq_ignore_ascii_case("utf-8")
                    || value.eq_ignore_ascii_case("unicode")
                    || value.eq_ignore_ascii_case("auto")
                {
                    "UTF8"
                } else if value.eq_ignore_ascii_case("sql_ascii") {
                    "SQL_ASCII"
                } else {
                    return Err(Error::config_parse(
                        format!(
                            "unsupported client_encoding `{value}` (only UTF8-compatible encodings are supported)"
                        )
                        .into(),
                    ));
                };
                self.client_encoding(normalized);
            }
            "sslmode" => {
                let mode = match value {
                    "disable" => SslMode::Disable,
                    "allow" => SslMode::Allow,
                    "prefer" => SslMode::Prefer,
                    "require" => SslMode::Require,
                    "verify-ca" => SslMode::VerifyCa,
                    "verify-full" => SslMode::VerifyFull,
                    _ => return Err(Error::config_parse(Box::new(InvalidValue("sslmode")))),
                };
                self.ssl_mode(mode);
            }
            "sslnegotiation" => {
                let mode = match value {
                    "postgres" => SslNegotiation::Postgres,
                    "direct" => SslNegotiation::Direct,
                    _ => {
                        return Err(Error::config_parse(Box::new(InvalidValue(
                            "sslnegotiation",
                        ))));
                    }
                };
                self.ssl_negotiation(mode);
            }
            "sslrootcert" => {
                self.ssl_root_cert(value);
            }
            "sslcert" => {
                if value.is_empty() {
                    self.ssl_cert = None;
                    self.explicit_mask |= explicit::SSL_CERT;
                } else {
                    self.ssl_cert(value);
                }
            }
            "sslkey" => {
                if value.is_empty() {
                    self.ssl_key = None;
                    self.explicit_mask |= explicit::SSL_KEY;
                } else {
                    self.ssl_key(value);
                }
            }
            "sslcertmode" => {
                let mode = match value {
                    "disable" => SslCertMode::Disable,
                    "allow" => SslCertMode::Allow,
                    "require" => SslCertMode::Require,
                    _ => {
                        return Err(Error::config_parse(Box::new(InvalidValue("sslcertmode"))));
                    }
                };
                self.ssl_cert_mode(mode);
            }
            "sslsni" => {
                let sni = match value {
                    "0" => false,
                    "1" => true,
                    _ => return Err(Error::config_parse(Box::new(InvalidValue("sslsni")))),
                };
                self.ssl_sni(sni);
            }
            "sslcompression" => {
                let comp = value
                    .parse::<i64>()
                    .map_err(|_| Error::config_parse(Box::new(InvalidValue("sslcompression"))))?;
                self.ssl_compression(comp != 0);
            }
            "ssl_min_protocol_version" => {
                if value.is_empty() {
                    self.ssl_min_protocol_version = None;
                    self.explicit_mask |= explicit::SSL_MIN_PROTOCOL_VERSION;
                } else {
                    let ver = SslProtocolVersion::parse(value).ok_or_else(|| {
                        Error::config_parse(Box::new(InvalidValue("ssl_min_protocol_version")))
                    })?;
                    self.ssl_min_protocol_version(ver);
                }
            }
            "ssl_max_protocol_version" => {
                if value.is_empty() {
                    self.ssl_max_protocol_version = None;
                    self.explicit_mask |= explicit::SSL_MAX_PROTOCOL_VERSION;
                } else {
                    let ver = SslProtocolVersion::parse(value).ok_or_else(|| {
                        Error::config_parse(Box::new(InvalidValue("ssl_max_protocol_version")))
                    })?;
                    self.ssl_max_protocol_version(ver);
                }
            }
            "sslcrl" => {
                if value.is_empty() {
                    self.ssl_crl = None;
                    self.explicit_mask |= explicit::SSL_CRL;
                } else {
                    self.ssl_crl(value);
                }
            }
            "sslcrldir" => {
                if value.is_empty() {
                    self.ssl_crl_dir = None;
                    self.explicit_mask |= explicit::SSL_CRL_DIR;
                } else {
                    self.ssl_crl_dir(value);
                }
            }
            "sslpassword" => {
                if value.is_empty() {
                    self.ssl_password = None;
                    self.explicit_mask |= explicit::SSL_PASSWORD;
                } else {
                    self.ssl_password(value);
                }
            }
            "sslkeylogfile" => {
                if value.is_empty() {
                    self.ssl_key_log_file = None;
                    self.explicit_mask |= explicit::SSL_KEY_LOG_FILE;
                } else {
                    self.ssl_key_log_file(value);
                }
            }
            "host" => {
                for host in value.split(',') {
                    self.host(host);
                }
            }
            "hostaddr" => {
                for hostaddr in value.split(',') {
                    let addr = hostaddr
                        .parse()
                        .map_err(|_| Error::config_parse(Box::new(InvalidValue("hostaddr"))))?;
                    self.hostaddr(addr);
                }
            }
            "port" => {
                for port in value.split(',') {
                    let port = if port.is_empty() {
                        5432
                    } else {
                        port.parse()
                            .map_err(|_| Error::config_parse(Box::new(InvalidValue("port"))))?
                    };
                    self.port(port);
                }
            }
            "connect_timeout" => {
                let timeout = value
                    .parse::<i64>()
                    .map_err(|_| Error::config_parse(Box::new(InvalidValue("connect_timeout"))))?;
                if timeout > 0 {
                    self.connect_timeout(Duration::from_secs(timeout as u64));
                } else {
                    self.connect_timeout = None;
                    self.explicit_mask |= explicit::CONNECT_TIMEOUT;
                }
            }
            "tcp_user_timeout" => {
                // libpq and Linux TCP_USER_TIMEOUT specify milliseconds.
                let timeout = value
                    .parse::<i64>()
                    .map_err(|_| Error::config_parse(Box::new(InvalidValue("tcp_user_timeout"))))?;
                if timeout > 0 {
                    self.tcp_user_timeout(Duration::from_millis(timeout as u64));
                } else {
                    self.tcp_user_timeout = None;
                    self.explicit_mask |= explicit::TCP_USER_TIMEOUT;
                }
            }
            "keepalives" => {
                let keepalives = value
                    .parse::<u64>()
                    .map_err(|_| Error::config_parse(Box::new(InvalidValue("keepalives"))))?;
                self.keepalives(keepalives != 0);
            }
            "keepalives_idle" => {
                let keepalives_idle = value
                    .parse::<i64>()
                    .map_err(|_| Error::config_parse(Box::new(InvalidValue("keepalives_idle"))))?;
                if keepalives_idle > 0 {
                    self.keepalives_idle(Duration::from_secs(keepalives_idle as u64));
                }
            }
            "keepalives_interval" => {
                let keepalives_interval = value.parse::<i64>().map_err(|_| {
                    Error::config_parse(Box::new(InvalidValue("keepalives_interval")))
                })?;
                if keepalives_interval > 0 {
                    self.keepalives_interval(Duration::from_secs(keepalives_interval as u64));
                }
            }
            "keepalives_count" => {
                let count = value
                    .parse::<u32>()
                    .map_err(|_| Error::config_parse(Box::new(InvalidValue("keepalives_count"))))?;
                self.keepalives_count(count);
            }
            "keepalives_retries" => {
                let keepalives_retries = value.parse::<u32>().map_err(|_| {
                    Error::config_parse(Box::new(InvalidValue("keepalives_retries")))
                })?;
                self.keepalives_retries(keepalives_retries);
            }
            "target_session_attrs" => {
                let target_session_attrs = match value {
                    "any" => TargetSessionAttrs::Any,
                    "read-write" => TargetSessionAttrs::ReadWrite,
                    "read-only" => TargetSessionAttrs::ReadOnly,
                    "primary" => TargetSessionAttrs::Primary,
                    "standby" => TargetSessionAttrs::Standby,
                    "prefer-standby" => TargetSessionAttrs::PreferStandby,
                    _ => {
                        return Err(Error::config_parse(Box::new(InvalidValue(
                            "target_session_attrs",
                        ))));
                    }
                };
                self.target_session_attrs(target_session_attrs);
            }
            "channel_binding" => {
                let channel_binding = match value {
                    "disable" => ChannelBinding::Disable,
                    "prefer" => ChannelBinding::Prefer,
                    "require" => ChannelBinding::Require,
                    _ => {
                        return Err(Error::config_parse(Box::new(InvalidValue(
                            "channel_binding",
                        ))));
                    }
                };
                self.channel_binding(channel_binding);
            }
            "load_balance_hosts" => {
                let load_balance_hosts = match value {
                    "disable" => LoadBalanceHosts::Disable,
                    "random" => LoadBalanceHosts::Random,
                    _ => {
                        return Err(Error::config_parse(Box::new(InvalidValue(
                            "load_balance_hosts",
                        ))));
                    }
                };
                self.load_balance_hosts(load_balance_hosts);
            }
            "require_auth" => {
                let require_auth = RequireAuth::parse(value)?;
                self.require_auth(require_auth);
            }
            "krbsrvname" => {
                self.krbsrvname(value);
            }
            "gssencmode" => {
                let mode = match value {
                    "disable" => GssEncMode::Disable,
                    "prefer" => GssEncMode::Prefer,
                    "require" => GssEncMode::Require,
                    _ => return Err(Error::config_parse(Box::new(InvalidValue("gssencmode")))),
                };
                self.gss_enc_mode(mode);
            }
            "gsslib" => {
                if value.is_empty() {
                    self.gss_lib = None;
                    self.explicit_mask |= explicit::GSS_LIB;
                } else {
                    self.gss_lib(value);
                }
            }
            "gssdelegation" => {
                let deleg = match value {
                    "0" => false,
                    "1" => true,
                    _ => {
                        return Err(Error::config_parse(Box::new(InvalidValue("gssdelegation"))));
                    }
                };
                self.gss_delegation(deleg);
            }
            "requirepeer" => {
                if value.is_empty() {
                    self.require_peer = None;
                    self.explicit_mask |= explicit::REQUIRE_PEER;
                } else {
                    self.require_peer(value);
                }
            }
            "replication" => {
                let mode = if value.eq_ignore_ascii_case("database") {
                    ReplicationMode::Database
                } else if Self::parse_pg_bool("replication", value)? {
                    ReplicationMode::True
                } else {
                    ReplicationMode::False
                };
                self.replication(mode);
            }
            "min_protocol_version" => {
                self.min_protocol_version =
                    Self::parse_protocol_version("min_protocol_version", value)?;
                self.explicit_mask |= explicit::MIN_PROTOCOL_VERSION;
            }
            "max_protocol_version" => {
                self.max_protocol_version =
                    Self::parse_protocol_version("max_protocol_version", value)?;
                self.explicit_mask |= explicit::MAX_PROTOCOL_VERSION;
            }
            "oauth_issuer" => {
                self.oauth_issuer(value);
            }
            "oauth_client_id" => {
                self.oauth_client_id(value);
            }
            "oauth_client_secret" => {
                self.oauth_client_secret(value);
            }
            "oauth_scope" => {
                self.oauth_scope(value);
            }
            "pgbouncer" => {
                let enabled = Self::parse_pg_bool("pgbouncer", value)?;
                self.unnamed_statements(enabled);
            }
            "statement_timeout" => {
                if value.is_empty() {
                    self.statement_timeout = None;
                    self.explicit_mask |= explicit::STATEMENT_TIMEOUT;
                } else {
                    self.statement_timeout(parse_pg_timeout("statement_timeout", value)?);
                }
            }
            "lock_timeout" => {
                if value.is_empty() {
                    self.lock_timeout = None;
                    self.explicit_mask |= explicit::LOCK_TIMEOUT;
                } else {
                    self.lock_timeout(parse_pg_timeout("lock_timeout", value)?);
                }
            }
            "idle_in_transaction_session_timeout" => {
                if value.is_empty() {
                    self.idle_in_transaction_session_timeout = None;
                    self.explicit_mask |= explicit::IDLE_IN_TRANSACTION_SESSION_TIMEOUT;
                } else {
                    self.idle_in_transaction_session_timeout(parse_pg_timeout(
                        "idle_in_transaction_session_timeout",
                        value,
                    )?);
                }
            }
            "idle_session_timeout" => {
                if value.is_empty() {
                    self.idle_session_timeout = None;
                    self.explicit_mask |= explicit::IDLE_SESSION_TIMEOUT;
                } else {
                    self.idle_session_timeout(parse_pg_timeout("idle_session_timeout", value)?);
                }
            }
            key => {
                return Err(Error::config_parse(Box::new(UnknownOption(
                    key.to_string(),
                ))));
            }
        }

        Ok(())
    }

    fn apply_param_if_unset(&mut self, key: &str, value: &str) -> Result<(), Error> {
        let Some(bit) = explicit::bit_for_key(key) else {
            return Err(Error::config_parse(Box::new(UnknownOption(
                key.to_string(),
            ))));
        };
        if self.explicit_mask & bit != 0 {
            return Ok(());
        }
        // Clear any URI authority default port (5432) before applying a fallback port.
        if key == "port" {
            self.port.clear();
        }
        self.param(key, value)
    }

    /// Resolves a configured `service` entry from `servicefile` (or standard libpq
    /// `pg_service.conf` search paths), filling in any parameters not already explicitly
    /// set on `self`.
    ///
    /// Called automatically when opening a connection or creating a [`Pool`](crate::Pool)
    /// if `service` is configured; calling it explicitly lets you inspect the resolved
    /// settings ahead of time.
    pub fn resolve_service(&mut self) -> Result<&mut Self, Error> {
        let Some(service_name) = self.service.clone() else {
            return Ok(self);
        };
        let entries = files::load_service_entries(&service_name, self.servicefile.as_deref())?;
        for (key, value) in entries {
            self.apply_param_if_unset(&key, &value)?;
        }
        self.service = None;
        Ok(self)
    }

    /// Loads parameters for `service_name` from a specific `pg_service.conf` file path,
    /// applying only options not already explicitly set on `self`.
    pub fn apply_service_file(
        &mut self,
        service_name: &str,
        path: impl AsRef<Path>,
    ) -> Result<&mut Self, Error> {
        let entries = files::load_service_entries(service_name, Some(path.as_ref()))?;
        for (key, value) in entries {
            self.apply_param_if_unset(&key, &value)?;
        }
        if self.service.as_deref() == Some(service_name) {
            self.service = None;
        }
        Ok(self)
    }

    /// Sets the most queries that may be in flight on one connection. A query over
    /// the limit waits its turn. A depth of 1 runs one query at a time.
    ///
    /// Defaults to 256. Values below 1 become 1.
    pub fn max_pipeline_depth(&mut self, depth: usize) -> &mut Self {
        self.max_pipeline_depth = depth.max(1);
        self
    }

    /// Gets the limit set by [`max_pipeline_depth`](Self::max_pipeline_depth).
    pub fn get_max_pipeline_depth(&self) -> usize {
        self.max_pipeline_depth
    }

    /// Sets how many unsent bytes a connection will hold before later queries wait.
    ///
    /// Defaults to 1 MiB. Values below 1 become 1.
    pub fn max_write_buffer_bytes(&mut self, bytes: usize) -> &mut Self {
        self.max_write_buffer_bytes = bytes.max(1);
        self
    }

    /// Gets the limit set by [`max_write_buffer_bytes`](Self::max_write_buffer_bytes).
    pub fn get_max_write_buffer_bytes(&self) -> usize {
        self.max_write_buffer_bytes
    }

    /// Sets how many response bytes a connection holds for a query whose owner has not
    /// read them yet, before queries behind it stop reading on its behalf and wait.
    ///
    /// Answers arrive in order, so a query behind a row stream reads that stream's rows
    /// on its way to its own. This bounds how far ahead it reads: at the limit it waits
    /// for the stream's owner to take rows, which a slow reader does and a forgotten
    /// stream never does. See [`unread_stream_timeout`](Self::unread_stream_timeout) for
    /// what happens then. A query reading its own results is not limited, however large
    /// they are.
    ///
    /// Defaults to 64 MiB. Values below 1 become 1.
    pub fn max_buffered_response_bytes(&mut self, bytes: usize) -> &mut Self {
        self.max_buffered_response_bytes = bytes.max(1);
        self
    }

    /// Gets the limit set by
    /// [`max_buffered_response_bytes`](Self::max_buffered_response_bytes).
    pub fn get_max_buffered_response_bytes(&self) -> usize {
        self.max_buffered_response_bytes
    }

    /// Sets how long a query waits behind a stream whose buffered rows have reached
    /// [`max_buffered_response_bytes`](Self::max_buffered_response_bytes) while the
    /// stream's owner reads nothing. Each row the owner takes starts the wait again.
    /// Once it runs out, the waiting query fails with an error for which
    /// [`Error::is_response_buffer_full`](crate::Error::is_response_buffer_full) is true,
    /// instead of waiting forever as `tokio-postgres` would.
    ///
    /// Defaults to 5 seconds.
    pub fn unread_stream_timeout(&mut self, timeout: Duration) -> &mut Self {
        self.unread_stream_timeout = timeout;
        self
    }

    /// Gets the limit set by [`unread_stream_timeout`](Self::unread_stream_timeout).
    pub fn get_unread_stream_timeout(&self) -> Duration {
        self.unread_stream_timeout
    }

    /// Sets how many notifications a connection holds for
    /// [`Client::notifications`](crate::Client::notifications) before dropping the oldest.
    /// The stream reports how many were dropped as
    /// [`NotificationEvent::Lost`](crate::NotificationEvent::Lost).
    ///
    /// Defaults to 10 000. Values below 1 become 1.
    pub fn max_queued_notifications(&mut self, count: usize) -> &mut Self {
        self.max_queued_notifications = count.max(1);
        self
    }

    /// Gets the limit set by [`max_queued_notifications`](Self::max_queued_notifications).
    pub fn get_max_queued_notifications(&self) -> usize {
        self.max_queued_notifications
    }

    /// Sets how many statements `prepare_cached` keeps per connection. 0 disables
    /// caching.
    ///
    /// Defaults to 256.
    pub fn statement_cache_capacity(&mut self, capacity: usize) -> &mut Self {
        self.statement_cache_capacity = capacity;
        self
    }

    /// Gets the limit set by
    /// [`statement_cache_capacity`](Self::statement_cache_capacity).
    pub fn get_statement_cache_capacity(&self) -> usize {
        self.statement_cache_capacity
    }

    /// Enables unnamed-statement mode for transaction poolers such as PgBouncer
    /// (`pool_mode = transaction` with `max_prepared_statements = 0`) and AWS RDS Proxy.
    ///
    /// When enabled:
    /// - Per-connection named statement caching (`prepare_cached`) is disabled.
    /// - Internal `pg_type` / enum / composite catalog lookups execute via single-round-trip
    ///   unnamed statements instead of preparing named statements on the server.
    /// - Zero-parameter `Client::query` / `Client::execute` calls on raw SQL strings execute
    ///   via single-round-trip unnamed statements.
    ///
    /// For parameterized queries behind a transaction pooler without protocol-level prepared
    /// statement support, use [`Client::query_typed`](crate::Client::query_typed),
    /// [`Client::query_typed_one`](crate::Client::query_typed_one),
    /// [`Client::query_typed_opt`](crate::Client::query_typed_opt),
    /// [`Client::query_typed_raw`](crate::Client::query_typed_raw), or
    /// [`Client::execute_typed`](crate::Client::execute_typed), which also send unnamed
    /// statements in a single round trip.
    pub fn unnamed_statements(&mut self, unnamed: bool) -> &mut Self {
        self.unnamed_statements = unnamed;
        self.explicit_mask |= explicit::PGBOUNCER;
        self
    }

    /// Reports whether [`unnamed_statements`](Self::unnamed_statements) is enabled.
    pub fn get_unnamed_statements(&self) -> bool {
        self.unnamed_statements
    }

    /// Builds a configuration populated from standard libpq `PG*` environment variables.
    ///
    /// Reads all standard PostgreSQL 18 libpq `PG*` environment variables (`PGHOST`,
    /// `PGHOSTADDR`, `PGPORT`, `PGDATABASE`, `PGUSER`, `PGPASSWORD`, `PGPASSFILE`,
    /// `PGSERVICE`, `PGSERVICEFILE`, `PGCLIENTENCODING`, `PGOPTIONS`, `PGAPPNAME`,
    /// `PGSSLMODE`, `PGSSLNEGOTIATION`, `PGSSLROOTCERT`, `PGSSLCERT`, `PGSSLKEY`,
    /// `PGSSLCERTMODE`, `PGSSLSNI`, `PGSSLCOMPRESSION`, `PGSSLMINPROTOCOLVERSION`,
    /// `PGSSLMAXPROTOCOLVERSION`, `PGSSLCRL`, `PGSSLCRLDIR`, `PGCONNECT_TIMEOUT`,
    /// `PGTARGETSESSIONATTRS`, `PGCHANNELBINDING`, `PGLOADBALANCEHOSTS`, `PGREQUIREAUTH`,
    /// `PGREQUIREPEER`, `PGMINPROTOCOLVERSION`, `PGMAXPROTOCOLVERSION`, `PGGSSENCMODE`,
    /// `PGKRBSRVNAME`, `PGGSSLIB`, and `PGGSSDELEGATION`). Empty values are ignored,
    /// matching libpq, and the default `~/.pgpass` lookup is enabled.
    ///
    /// Unlike `FromStr` (which never touches the process environment), this method reads
    /// environment variables explicitly.
    pub fn from_env() -> Result<Config<R>, Error> {
        let mut config = Config::new();
        config.apply_env()?;
        Ok(config)
    }

    /// Applies any non-empty standard libpq `PG*` environment variables onto `self`
    /// (overwriting existing fields) and enables default `~/.pgpass` fallback.
    pub fn apply_env(&mut self) -> Result<&mut Self, Error> {
        self.apply_env_with(|key| std::env::var(key).ok(), true)
    }

    /// Applies any non-empty standard libpq `PG*` environment variables ONLY for fields
    /// not already explicitly set on `self` (matching libpq's precedence: connection string
    /// overrides `PG*` environment variables) and enables default `~/.pgpass` fallback.
    pub fn apply_env_defaults(&mut self) -> Result<&mut Self, Error> {
        self.apply_env_with(|key| std::env::var(key).ok(), false)
    }

    fn apply_env_with<F>(&mut self, lookup: F, overwrite: bool) -> Result<&mut Self, Error>
    where
        F: Fn(&str) -> Option<String>,
    {
        const ENV_MAP: &[(&str, &str)] = &[
            ("PGSERVICEFILE", "servicefile"),
            ("PGSERVICE", "service"),
            ("PGHOST", "host"),
            ("PGHOSTADDR", "hostaddr"),
            ("PGPORT", "port"),
            ("PGDATABASE", "dbname"),
            ("PGUSER", "user"),
            ("PGPASSWORD", "password"),
            ("PGPASSFILE", "passfile"),
            ("PGCLIENTENCODING", "client_encoding"),
            ("PGOPTIONS", "options"),
            ("PGAPPNAME", "application_name"),
            ("PGSSLMODE", "sslmode"),
            ("PGSSLNEGOTIATION", "sslnegotiation"),
            ("PGSSLCOMPRESSION", "sslcompression"),
            ("PGSSLCERT", "sslcert"),
            ("PGSSLKEY", "sslkey"),
            ("PGSSLCERTMODE", "sslcertmode"),
            ("PGSSLROOTCERT", "sslrootcert"),
            ("PGSSLCRL", "sslcrl"),
            ("PGSSLCRLDIR", "sslcrldir"),
            ("PGSSLSNI", "sslsni"),
            ("PGSSLMINPROTOCOLVERSION", "ssl_min_protocol_version"),
            ("PGSSLMAXPROTOCOLVERSION", "ssl_max_protocol_version"),
            ("PGCONNECT_TIMEOUT", "connect_timeout"),
            ("PGTARGETSESSIONATTRS", "target_session_attrs"),
            ("PGCHANNELBINDING", "channel_binding"),
            ("PGLOADBALANCEHOSTS", "load_balance_hosts"),
            ("PGREQUIREAUTH", "require_auth"),
            ("PGREQUIREPEER", "requirepeer"),
            ("PGMINPROTOCOLVERSION", "min_protocol_version"),
            ("PGMAXPROTOCOLVERSION", "max_protocol_version"),
            ("PGGSSENCMODE", "gssencmode"),
            ("PGKRBSRVNAME", "krbsrvname"),
            ("PGGSSLIB", "gsslib"),
            ("PGGSSDELEGATION", "gssdelegation"),
        ];
        self.use_default_passfile = true;
        for &(env_key, param_key) in ENV_MAP {
            if let Some(value) = lookup(env_key)
                && !value.is_empty()
            {
                if overwrite {
                    self.param(param_key, &value)?;
                } else {
                    self.apply_param_if_unset(param_key, &value)?;
                }
            }
        }
        Ok(self)
    }

    /// Sets the libpq `require_auth` policy restricting which authentication methods
    /// the server may request, preventing silent downgrade attacks.
    pub fn require_auth(&mut self, require_auth: RequireAuth) -> &mut Self {
        self.require_auth = Some(require_auth);
        self.explicit_mask |= explicit::REQUIRE_AUTH;
        self
    }

    /// Gets the configured `require_auth` policy, if any.
    pub fn get_require_auth(&self) -> Option<&RequireAuth> {
        self.require_auth.as_ref()
    }

    /// Sets the Kerberos service primary name (`krbsrvname`), defaulting to `"postgres"`.
    pub fn krbsrvname(&mut self, service_name: impl Into<String>) -> &mut Self {
        self.krbsrvname = Some(service_name.into());
        self.explicit_mask |= explicit::KRBSRVNAME;
        self
    }

    /// Gets the configured Kerberos service primary name (`krbsrvname`), if any.
    pub fn get_krbsrvname(&self) -> Option<&str> {
        self.krbsrvname.as_deref()
    }

    /// Sets a dynamic password provider invoked on each new connection attempt.
    ///
    /// When set, this takes precedence over a static [`password`](Self::password) and
    /// allows long-lived pools to rotate short-lived credentials (such as AWS RDS IAM
    /// auth tokens or rotated secrets) automatically on reconnect.
    pub fn password_provider<F>(&mut self, provider: F) -> &mut Self
    where
        F: Fn(&AuthContext<'_>) -> Result<Vec<u8>, Box<dyn error::Error + Send + Sync>>
            + Send
            + Sync
            + 'static,
    {
        self.password_provider = PasswordSlot(Some(Arc::new(provider)));
        self
    }

    /// Sets a dynamic OAuth 2.0 bearer token provider for PostgreSQL 18 SASL
    /// `OAUTHBEARER` (RFC 7628) authentication.
    pub fn oauth_token_provider<F>(&mut self, provider: F) -> &mut Self
    where
        F: Fn(&AuthContext<'_>) -> Result<String, Box<dyn error::Error + Send + Sync>>
            + Send
            + Sync
            + 'static,
    {
        self.oauth_token_provider = OAuthTokenSlot(Some(Arc::new(provider)));
        self
    }

    /// Configures AWS RDS / Aurora IAM Database Authentication (`rds-db:connect`) using
    /// a thread-safe AWS credentials reader (such as
    /// `cloud_auth_core::AwsCredentialsClient::credentials_reader` or
    /// `glommio_auth::AwsCredentialsSource::credentials_reader`).
    ///
    /// On every new connection attempt, signs a fresh 15-minute SigV4 RDS auth token for
    /// the target `host`, `port`, and `user` and supplies it as the PostgreSQL password.
    #[cfg(feature = "cloud-auth")]
    pub fn aws_rds_iam_auth<F>(
        &mut self,
        region: impl Into<String>,
        credentials_reader: F,
    ) -> &mut Self
    where
        F: Fn() -> Result<crate::auth::AwsCredentials, String> + Send + Sync + 'static,
    {
        let region = region.into();
        self.password_provider(move |ctx| {
            let creds = credentials_reader()
                .map_err(|e| -> Box<dyn error::Error + Send + Sync> { e.into() })?;
            let token = crate::auth::build_rds_iam_auth_token(
                ctx.host,
                ctx.port,
                &region,
                ctx.user,
                &creds.as_sigv4(),
                crate::auth::DEFAULT_RDS_IAM_EXPIRES_SECS,
            );
            Ok(token.into_bytes())
        })
    }

    /// Configures PostgreSQL 18 SASL `OAUTHBEARER` authentication from a thread-safe
    /// OIDC / OAuth2 token reader (such as
    /// `cloud_auth_core::OidcTokenClient::token_reader` or
    /// `glommio_auth::OidcTokenSource::token_reader`).
    #[cfg(feature = "cloud-auth")]
    pub fn oidc_token_reader<F>(&mut self, token_reader: F) -> &mut Self
    where
        F: Fn() -> Result<crate::auth::OAuthToken, String> + Send + Sync + 'static,
    {
        self.oauth_token_provider(move |_| {
            let tok =
                token_reader().map_err(|e| -> Box<dyn error::Error + Send + Sync> { e.into() })?;
            Ok(tok.access_token.clone())
        })
    }

    /// Configures pure-Rust Kerberos 5 / GSS-API authentication powered by `kerberos-gss`.
    #[cfg(feature = "gssapi")]
    pub fn gssapi(&mut self, config: crate::auth::GssapiConfig) -> &mut Self {
        self.gssapi = GssapiSlot(Some(Arc::new(config)));
        self
    }

    /// Gets the configured Kerberos 5 / GSS-API configuration, if any.
    #[cfg(feature = "gssapi")]
    pub fn get_gssapi(&self) -> Option<&crate::auth::GssapiConfig> {
        self.gssapi.0.as_deref()
    }

    pub(crate) fn has_oauth_token_provider(&self) -> bool {
        self.oauth_token_provider.0.is_some()
    }

    pub(crate) fn resolve_password<'a>(
        &'a self,
        ctx: &AuthContext<'_>,
    ) -> Result<Cow<'a, [u8]>, Error> {
        if let Some(provider) = &self.password_provider.0 {
            let bytes = provider(ctx).map_err(Error::authentication)?;
            return Ok(Cow::Owned(bytes));
        }
        if let Some(pw) = self.password.as_deref() {
            return Ok(Cow::Borrowed(pw));
        }
        let passfile_path = self.passfile.clone().or_else(|| {
            self.use_default_passfile
                .then(files::default_pgpass_path)
                .flatten()
        });
        if let Some(path) = passfile_path {
            let db = ctx.dbname.unwrap_or(ctx.user);
            if let Some(pw) = files::lookup_pgpass_file(&path, ctx.host, ctx.port, db, ctx.user) {
                return Ok(Cow::Owned(pw));
            }
            if ctx.host.starts_with('/')
                && let Some(pw) =
                    files::lookup_pgpass_file(&path, "localhost", ctx.port, db, ctx.user)
            {
                return Ok(Cow::Owned(pw));
            }
        }
        Err(Error::config("password missing".into()))
    }

    pub(crate) fn resolve_oauth_token(&self, ctx: &AuthContext<'_>) -> Result<String, Error> {
        let provider = self
            .oauth_token_provider
            .0
            .as_ref()
            .ok_or_else(|| Error::config("OAuth token provider missing".into()))?;
        provider(ctx).map_err(Error::authentication)
    }

    /// Sets the function called with each notice the server sends.
    ///
    /// Defaults to logging at `info`.
    pub fn notice_handler<F>(&mut self, handler: F) -> &mut Self
    where
        F: Fn(DbError) + Send + Sync + 'static,
    {
        self.notice_handler = NoticeSlot(Some(Arc::new(handler)));
        self
    }

    pub(crate) fn effective_notice_handler(&self) -> NoticeHandler {
        match &self.notice_handler.0 {
            Some(handler) => handler.clone(),
            None => Arc::new(|notice: DbError| {
                #[cfg(feature = "tracing")]
                tracing::info!(
                    target: "pg_client_core::notice",
                    severity = notice.severity(),
                    code = notice.code().code(),
                    "{}: {}",
                    notice.severity(),
                    notice.message()
                );
                #[cfg(not(feature = "tracing"))]
                log::info!("{}: {}", notice.severity(), notice.message());
            }),
        }
    }
}

impl<R> FromStr for Config<R> {
    type Err = Error;

    fn from_str(s: &str) -> Result<Config<R>, Error> {
        match UrlParser::parse(s)? {
            Some(config) => Ok(config.into_runtime()),
            None => Parser::parse(s).map(Config::into_runtime),
        }
    }
}

// Omit password from debug output
impl<R> fmt::Debug for Config<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        struct Redaction {}
        impl fmt::Debug for Redaction {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "_")
            }
        }

        let mut config_dbg = &mut f.debug_struct("Config");
        config_dbg = config_dbg
            .field("user", &self.user)
            .field("password", &self.password.as_ref().map(|_| Redaction {}))
            .field("passfile", &self.passfile)
            .field("service", &self.service)
            .field("servicefile", &self.servicefile)
            .field("dbname", &self.dbname)
            .field("options", &self.options)
            .field("application_name", &self.application_name)
            .field("fallback_application_name", &self.fallback_application_name)
            .field("client_encoding", &self.client_encoding)
            .field("ssl_mode", &self.ssl_mode)
            .field("ssl_negotiation", &self.ssl_negotiation)
            .field("ssl_root_cert", &self.ssl_root_cert)
            .field("ssl_cert", &self.ssl_cert)
            .field("ssl_key", &self.ssl_key)
            .field("ssl_cert_mode", &self.ssl_cert_mode)
            .field("ssl_sni", &self.ssl_sni)
            .field("ssl_compression", &self.ssl_compression)
            .field("ssl_min_protocol_version", &self.ssl_min_protocol_version)
            .field("ssl_max_protocol_version", &self.ssl_max_protocol_version)
            .field("ssl_crl", &self.ssl_crl)
            .field("ssl_crl_dir", &self.ssl_crl_dir)
            .field(
                "ssl_password",
                &self.ssl_password.as_ref().map(|_| Redaction {}),
            )
            .field("ssl_key_log_file", &self.ssl_key_log_file)
            .field("host", &self.host)
            .field("hostaddr", &self.hostaddr)
            .field("port", &self.port)
            .field("connect_timeout", &self.connect_timeout)
            .field("tcp_user_timeout", &self.tcp_user_timeout)
            .field("statement_timeout", &self.statement_timeout)
            .field("lock_timeout", &self.lock_timeout)
            .field(
                "idle_in_transaction_session_timeout",
                &self.idle_in_transaction_session_timeout,
            )
            .field("idle_session_timeout", &self.idle_session_timeout)
            .field("keepalives", &self.keepalives);

        {
            config_dbg = config_dbg
                .field("keepalives_idle", &self.keepalive_config.idle)
                .field("keepalives_interval", &self.keepalive_config.interval)
                .field("keepalives_retries", &self.keepalive_config.retries);
        }

        config_dbg
            .field("target_session_attrs", &self.target_session_attrs)
            .field("channel_binding", &self.channel_binding)
            .field("load_balance_hosts", &self.load_balance_hosts)
            .field("require_auth", &self.require_auth)
            .field("krbsrvname", &self.krbsrvname)
            .field("gss_enc_mode", &self.gss_enc_mode)
            .field("gss_lib", &self.gss_lib)
            .field("gss_delegation", &self.gss_delegation)
            .field("require_peer", &self.require_peer)
            .field("replication", &self.replication)
            .field("min_protocol_version", &self.min_protocol_version)
            .field("max_protocol_version", &self.max_protocol_version)
            .field("oauth_issuer", &self.oauth_issuer)
            .field("oauth_client_id", &self.oauth_client_id)
            .field(
                "oauth_client_secret",
                &self.oauth_client_secret.as_ref().map(|_| Redaction {}),
            )
            .field("oauth_scope", &self.oauth_scope)
            .field("has_password_provider", &self.password_provider.0.is_some())
            .field(
                "has_oauth_token_provider",
                &self.oauth_token_provider.0.is_some(),
            )
            .field("max_pipeline_depth", &self.max_pipeline_depth)
            .field("max_write_buffer_bytes", &self.max_write_buffer_bytes)
            .field(
                "max_buffered_response_bytes",
                &self.max_buffered_response_bytes,
            )
            .field("unread_stream_timeout", &self.unread_stream_timeout)
            .field("max_queued_notifications", &self.max_queued_notifications)
            .field("statement_cache_capacity", &self.statement_cache_capacity)
            .field("unnamed_statements", &self.unnamed_statements)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct UnknownOption(String);

impl fmt::Display for UnknownOption {
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(fmt, "unknown option `{}`", self.0)
    }
}

impl error::Error for UnknownOption {}

#[derive(Debug)]
struct InvalidValue(&'static str);

impl fmt::Display for InvalidValue {
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(fmt, "invalid value for option `{}`", self.0)
    }
}

impl error::Error for InvalidValue {}

/// Converts a [`Duration`] to PostgreSQL's integer millisecond GUC range (`0..=i32::MAX`).
///
/// - `Duration::ZERO` maps to `0` (explicitly disables the timeout on the server).
/// - Non-zero sub-millisecond durations round up to `1` ms so a tight deadline is never
///   silently converted into `0` (disabled/infinite).
/// - Durations above `i32::MAX` milliseconds (~24.85 days) saturate to `i32::MAX` so
///   PostgreSQL never rejects the startup or `SET LOCAL` parameter as out of range.
pub(crate) fn duration_to_pg_millis(d: Duration) -> u32 {
    if d.is_zero() {
        return 0;
    }
    let ms = d.as_millis();
    if ms == 0 {
        1
    } else {
        ms.min(i32::MAX as u128) as u32
    }
}

/// Parses a PostgreSQL millisecond timeout GUC value from a connection string.
///
/// Accepts non-negative integer milliseconds (`"0"`, `"5000"`) or PostgreSQL duration
/// units (`"ms"`, `"s"`, `"min"`, `"h"`, `"d"`, case-insensitive, optional ASCII
/// whitespace between digits and unit). Rejects negative values, fractional values,
/// unknown suffixes, and overflow.
fn parse_pg_timeout(key: &'static str, raw: &str) -> Result<Duration, Error> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(Error::config_parse(Box::new(InvalidValue(key))));
    }
    let bytes = s.as_bytes();
    let mut digit_end = 0;
    while digit_end < bytes.len() && bytes[digit_end].is_ascii_digit() {
        digit_end += 1;
    }
    if digit_end == 0 {
        return Err(Error::config_parse(Box::new(InvalidValue(key))));
    }
    // `digit_end` only advances over ASCII digits, so slicing is always on a UTF-8 boundary.
    let num: u64 = s[..digit_end]
        .parse()
        .map_err(|_| Error::config_parse(Box::new(InvalidValue(key))))?;
    let unit = s[digit_end..].trim();
    let multiplier_ms: u64 = if unit.is_empty() || unit.eq_ignore_ascii_case("ms") {
        1
    } else if unit.eq_ignore_ascii_case("s") {
        1_000
    } else if unit.eq_ignore_ascii_case("min") {
        60_000
    } else if unit.eq_ignore_ascii_case("h") {
        3_600_000
    } else if unit.eq_ignore_ascii_case("d") {
        86_400_000
    } else {
        return Err(Error::config_parse(Box::new(InvalidValue(key))));
    };
    let total_ms = num
        .checked_mul(multiplier_ms)
        .ok_or_else(|| Error::config_parse(Box::new(InvalidValue(key))))?;
    Ok(Duration::from_millis(total_ms))
}

struct Parser<'a> {
    s: &'a str,
    it: iter::Peekable<str::CharIndices<'a>>,
}

impl<'a> Parser<'a> {
    fn parse(s: &'a str) -> Result<Config, Error> {
        let mut parser = Parser {
            s,
            it: s.char_indices().peekable(),
        };

        let mut config = Config::<()>::new();

        while let Some((key, value)) = parser.parameter()? {
            config.param(key, &value)?;
        }

        Ok(config)
    }

    fn skip_ws(&mut self) {
        self.take_while(char::is_whitespace);
    }

    fn take_while<F>(&mut self, f: F) -> &'a str
    where
        F: Fn(char) -> bool,
    {
        let start = match self.it.peek() {
            Some(&(i, _)) => i,
            None => return "",
        };

        loop {
            match self.it.peek() {
                Some(&(_, c)) if f(c) => {
                    self.it.next();
                }
                Some(&(i, _)) => return &self.s[start..i],
                None => return &self.s[start..],
            }
        }
    }

    fn eat(&mut self, target: char) -> Result<(), Error> {
        match self.it.next() {
            Some((_, c)) if c == target => Ok(()),
            Some((i, c)) => {
                let m =
                    format!("unexpected character at byte {i}: expected `{target}` but got `{c}`");
                Err(Error::config_parse(m.into()))
            }
            None => Err(Error::config_parse("unexpected EOF".into())),
        }
    }

    fn eat_if(&mut self, target: char) -> bool {
        match self.it.peek() {
            Some(&(_, c)) if c == target => {
                self.it.next();
                true
            }
            _ => false,
        }
    }

    fn keyword(&mut self) -> Option<&'a str> {
        let s = self.take_while(|c| match c {
            c if c.is_whitespace() => false,
            '=' => false,
            _ => true,
        });

        if s.is_empty() { None } else { Some(s) }
    }

    fn value(&mut self) -> Result<String, Error> {
        let value = if self.eat_if('\'') {
            let value = self.quoted_value()?;
            self.eat('\'')?;
            value
        } else {
            self.simple_value()?
        };

        Ok(value)
    }

    fn simple_value(&mut self) -> Result<String, Error> {
        let mut value = String::new();

        while let Some(&(_, c)) = self.it.peek() {
            if c.is_whitespace() {
                break;
            }

            self.it.next();
            if c == '\\' {
                if let Some((_, c2)) = self.it.next() {
                    value.push(c2);
                }
            } else {
                value.push(c);
            }
        }

        if value.is_empty() {
            return Err(Error::config_parse("unexpected EOF".into()));
        }

        Ok(value)
    }

    fn quoted_value(&mut self) -> Result<String, Error> {
        let mut value = String::new();

        while let Some(&(_, c)) = self.it.peek() {
            if c == '\'' {
                return Ok(value);
            }

            self.it.next();
            if c == '\\' {
                if let Some((_, c2)) = self.it.next() {
                    value.push(c2);
                }
            } else {
                value.push(c);
            }
        }

        Err(Error::config_parse(
            "unterminated quoted connection parameter value".into(),
        ))
    }

    fn parameter(&mut self) -> Result<Option<(&'a str, String)>, Error> {
        self.skip_ws();
        let keyword = match self.keyword() {
            Some(keyword) => keyword,
            None => return Ok(None),
        };
        self.skip_ws();
        self.eat('=')?;
        self.skip_ws();
        let value = self.value()?;

        Ok(Some((keyword, value)))
    }
}

// This is a pretty sloppy "URL" parser, but it matches the behavior of libpq, where things really aren't very strict
struct UrlParser<'a> {
    s: &'a str,
    config: Config,
    /// Ports from the authority, one per host there, `None` where the host gave none.
    /// Applied at the end, unless the query gave `port`, which wins as it does in libpq.
    authority_ports: Vec<Option<u16>>,
}

impl<'a> UrlParser<'a> {
    fn parse(s: &'a str) -> Result<Option<Config>, Error> {
        let s = match Self::remove_url_prefix(s) {
            Some(s) => s,
            None => return Ok(None),
        };

        let mut parser = UrlParser {
            s,
            config: Config::<()>::new(),
            authority_ports: Vec::new(),
        };

        parser.parse_credentials()?;
        parser.parse_host()?;
        parser.parse_path()?;
        parser.parse_params()?;
        if parser.config.port.is_empty() {
            let had_explicit_port = parser.authority_ports.iter().any(Option::is_some);
            for port in &parser.authority_ports {
                parser.config.port.push(port.unwrap_or(5432));
            }
            if had_explicit_port {
                parser.config.explicit_mask |= explicit::PORT;
            }
        }

        Ok(Some(parser.config))
    }

    /// Percent-decodes, rejecting a `%` not followed by two hex digits, and a NUL, as
    /// libpq does: a NUL cannot be sent, and a bare `%` is a mistake, not a name.
    fn strict_decode(s: &str) -> Result<Vec<u8>, Error> {
        let bytes = s.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                let hex = bytes.get(i + 1..i + 3).and_then(|h| str::from_utf8(h).ok());
                let byte = hex.and_then(|h| u8::from_str_radix(h, 16).ok());
                match byte {
                    Some(0) | None => {
                        return Err(Error::config_parse(Box::new(InvalidValue(
                            "percent-encoded value",
                        ))));
                    }
                    Some(byte) => out.push(byte),
                }
                i += 3;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        Ok(out)
    }

    fn remove_url_prefix(s: &str) -> Option<&str> {
        for prefix in &["postgres://", "postgresql://"] {
            if let Some(stripped) = s.strip_prefix(prefix) {
                return Some(stripped);
            }
        }

        None
    }

    fn take_until(&mut self, end: &[char]) -> Option<&'a str> {
        match self.s.find(end) {
            Some(pos) => {
                let (head, tail) = self.s.split_at(pos);
                self.s = tail;
                Some(head)
            }
            None => None,
        }
    }

    fn take_all(&mut self) -> &'a str {
        mem::take(&mut self.s)
    }

    fn eat_byte(&mut self) {
        self.s = &self.s[1..];
    }

    fn parse_credentials(&mut self) -> Result<(), Error> {
        // Only treat `@` as the userinfo delimiter when it occurs within the authority
        // (before any `/` path or `?` query delimiter), matching RFC 3986 / libpq.
        let Some(pos) = self.s.find(['@', '/', '?']) else {
            return Ok(());
        };
        if self.s.as_bytes()[pos] != b'@' {
            return Ok(());
        }
        let creds = &self.s[..pos];
        self.s = &self.s[pos + 1..];

        let mut it = creds.splitn(2, ':');
        let user = self.decode(it.next().unwrap())?;
        // `postgres://@host` names nobody, as in libpq.
        if !user.is_empty() {
            self.config.user(user);
        }

        if let Some(password) = it.next() {
            let password = Self::strict_decode(password)?;
            self.config.password(password);
        }

        Ok(())
    }

    fn parse_host(&mut self) -> Result<(), Error> {
        let host = match self.take_until(&['/', '?']) {
            Some(host) => host,
            None => self.take_all(),
        };

        if host.is_empty() {
            return Ok(());
        }

        let host_list = host;
        for chunk in host_list.split(',') {
            let (host, port) = if chunk.starts_with('[') {
                let idx = match chunk.find(']') {
                    Some(idx) => idx,
                    None => return Err(Error::config_parse(InvalidValue("host").into())),
                };

                let host = &chunk[1..idx];
                if host.is_empty() {
                    return Err(Error::config_parse(InvalidValue("host").into()));
                }
                let remaining = &chunk[idx + 1..];
                let port = if let Some(port) = remaining.strip_prefix(':') {
                    Some(port)
                } else if remaining.is_empty() {
                    None
                } else {
                    return Err(Error::config_parse(InvalidValue("host").into()));
                };

                (host, port)
            } else {
                let mut it = chunk.splitn(2, ':');
                (it.next().unwrap(), it.next())
            };

            // An empty port, as in `host:/`, means the default; an empty host, as in
            // `:5433`, means no host at all, as in libpq.
            let port = match port {
                Some("") | None => None,
                Some(port) => Some(
                    self.decode(port)?
                        .parse()
                        .map_err(|_| Error::config_parse(Box::new(InvalidValue("port"))))?,
                ),
            };
            if host.is_empty() {
                // Only on its own: `h:1,:2` names no second host to give port 2 to.
                if chunk.len() != host_list.len() {
                    return Err(Error::config_parse(InvalidValue("host").into()));
                }
                if let Some(port) = port {
                    self.config.port(port);
                }
                continue;
            }
            self.host_param(host)?;
            self.authority_ports.push(port);
        }

        Ok(())
    }

    fn parse_path(&mut self) -> Result<(), Error> {
        if !self.s.starts_with('/') {
            return Ok(());
        }
        self.eat_byte();

        let dbname = match self.take_until(&['?']) {
            Some(dbname) => dbname,
            None => self.take_all(),
        };

        if !dbname.is_empty() {
            self.config.dbname(self.decode(dbname)?);
        }

        Ok(())
    }

    fn parse_params(&mut self) -> Result<(), Error> {
        if !self.s.starts_with('?') {
            return Ok(());
        }
        self.eat_byte();

        while !self.s.is_empty() {
            let key = match self.take_until(&['=']) {
                Some(key) => self.decode(key)?,
                None => return Err(Error::config_parse("unterminated parameter".into())),
            };
            self.eat_byte();

            let value = match self.take_until(&['&']) {
                Some(value) => {
                    self.eat_byte();
                    value
                }
                None => self.take_all(),
            };

            // Spaces around a key or value are ignored, as in libpq; spaces inside and a
            // second `=` are mistakes, as there: encode them as %20 and %3D.
            let key = key.trim();
            let value = value.trim();
            if key.contains(' ') || value.contains(' ') || value.contains('=') {
                return Err(Error::config_parse(Box::new(InvalidValue(
                    "query parameter",
                ))));
            }
            if key == "host" {
                for host in value.split(',') {
                    self.host_param(host)?;
                }
            } else {
                let value = self.decode(value)?;
                self.config.param(key, &value)?;
            }
        }

        Ok(())
    }

    #[cfg(unix)]
    fn host_param(&mut self, s: &str) -> Result<(), Error> {
        let decoded = Self::strict_decode(s)?;
        if decoded.first() == Some(&b'/') {
            self.config.host_path(OsStr::from_bytes(&decoded));
        } else {
            let decoded = str::from_utf8(&decoded).map_err(|e| Error::config_parse(Box::new(e)))?;
            self.config.host(decoded);
        }

        Ok(())
    }

    #[cfg(not(unix))]
    fn host_param(&mut self, s: &str) -> Result<(), Error> {
        let s = self.decode(s)?;
        self.config.param("host", &s)
    }

    fn decode(&self, s: &'a str) -> Result<Cow<'a, str>, Error> {
        let decoded = Self::strict_decode(s)?;
        String::from_utf8(decoded)
            .map(Cow::Owned)
            .map_err(|e| Error::config_parse(e.into()))
    }
}

#[cfg(test)]
mod upstream_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Error;
    use std::net::IpAddr;

    #[test]
    fn test_simple_parsing() {
        let s = "user=pass_user dbname=postgres host=host1,host2 hostaddr=127.0.0.1,127.0.0.2 port=26257";
        let config = s.parse::<Config>().unwrap();
        assert_eq!(Some("pass_user"), config.get_user());
        assert_eq!(Some("postgres"), config.get_dbname());
        assert_eq!(
            [
                Host::Tcp("host1".to_string()),
                Host::Tcp("host2".to_string())
            ],
            config.get_hosts(),
        );

        assert_eq!(
            [
                "127.0.0.1".parse::<IpAddr>().unwrap(),
                "127.0.0.2".parse::<IpAddr>().unwrap()
            ],
            config.get_hostaddrs(),
        );
    }

    #[test]
    fn test_invalid_hostaddr_parsing() {
        let s = "user=pass_user dbname=postgres host=host1 hostaddr=127.0.0 port=26257";
        s.parse::<Config>().err().unwrap();
    }

    #[test]
    fn percent_encoded_password_in_url() {
        let c: Config = "postgres://u:p%40ss%2Fw@h/db".parse().unwrap();
        assert_eq!(c.get_password(), Some(&b"p@ss/w"[..]));
    }

    #[cfg(unix)]
    #[test]
    fn url_with_socket_directory_and_several_hosts() {
        let c: Config = "postgresql://user@%2Fvar%2Frun%2Fpostgresql,other:1234/mydb"
            .parse()
            .unwrap();
        assert_eq!(
            c.get_hosts(),
            [
                Host::Unix("/var/run/postgresql".into()),
                Host::Tcp("other".to_string())
            ]
        );
        assert_eq!(c.get_ports(), [5432, 1234]);
        assert_eq!(c.get_dbname(), Some("mydb"));
    }

    #[test]
    fn sslmode_and_negotiation_parse_with_prefer_default() {
        assert_eq!(Config::<()>::new().get_ssl_mode(), SslMode::Prefer);
        assert_eq!(
            Config::<()>::new().get_ssl_negotiation(),
            SslNegotiation::Postgres
        );
        let c: Config = "sslmode=require sslnegotiation=direct".parse().unwrap();
        assert_eq!(c.get_ssl_mode(), SslMode::Require);
        assert_eq!(c.get_ssl_negotiation(), SslNegotiation::Direct);
        assert_eq!(
            "sslmode=verify-ca"
                .parse::<Config>()
                .unwrap()
                .get_ssl_mode(),
            SslMode::VerifyCa
        );
        assert_eq!(
            "sslmode=verify-full"
                .parse::<Config>()
                .unwrap()
                .get_ssl_mode(),
            SslMode::VerifyFull
        );
        assert_eq!(
            "sslmode=allow".parse::<Config>().unwrap().get_ssl_mode(),
            SslMode::Allow
        );
        assert!("sslmode=bogus".parse::<Config>().is_err());
    }

    #[test]
    fn debug_output_redacts_secrets() {
        let c: Config =
            "user=u password=hunter2 sslpassword=keysecret oauth_client_secret=oauthsecret"
                .parse()
                .unwrap();
        let dbg = format!("{c:?}");
        assert!(!dbg.contains("hunter2"));
        assert!(!dbg.contains("keysecret"));
        assert!(!dbg.contains("oauthsecret"));
    }

    #[test]
    fn pipeline_limits_have_defaults_and_setters() {
        let mut c = Config::<()>::new();
        assert_eq!(c.get_max_pipeline_depth(), 256);
        assert_eq!(c.max_pipeline_depth(1).get_max_pipeline_depth(), 1);
        assert_eq!(c.get_max_write_buffer_bytes(), 1024 * 1024);
        assert_eq!(
            c.max_write_buffer_bytes(10).get_max_write_buffer_bytes(),
            10
        );
        assert_eq!(c.get_max_buffered_response_bytes(), 64 * 1024 * 1024);
        assert_eq!(
            c.max_buffered_response_bytes(10)
                .get_max_buffered_response_bytes(),
            10
        );
        assert_eq!(c.get_statement_cache_capacity(), 256);
        assert_eq!(
            c.statement_cache_capacity(0).get_statement_cache_capacity(),
            0
        );
        assert_eq!(c.get_unread_stream_timeout(), Duration::from_secs(5));
        assert_eq!(
            c.unread_stream_timeout(Duration::from_millis(10))
                .get_unread_stream_timeout(),
            Duration::from_millis(10)
        );
        assert_eq!(c.get_max_queued_notifications(), 10_000);
        assert_eq!(
            c.max_queued_notifications(0).get_max_queued_notifications(),
            1
        );
    }

    #[test]
    fn zero_limits_clamp_to_one_so_queries_cannot_wait_forever() {
        let mut c = Config::<()>::new();
        assert_eq!(c.max_pipeline_depth(0).get_max_pipeline_depth(), 1);
        assert_eq!(c.max_write_buffer_bytes(0).get_max_write_buffer_bytes(), 1);
        assert_eq!(
            c.max_buffered_response_bytes(0)
                .get_max_buffered_response_bytes(),
            1
        );
    }

    #[test]
    fn notice_handler_can_be_replaced() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        let called = Arc::new(AtomicBool::new(false));
        let seen = called.clone();
        let mut c = Config::<()>::new();
        c.notice_handler(move |_| seen.store(true, Ordering::SeqCst));
        let handler = c.effective_notice_handler();
        handler(crate::error::DbError::for_test_notice());
        assert!(called.load(Ordering::SeqCst));
    }

    #[test]
    fn config_is_send_sync_and_clone() {
        use std::rc::Rc;
        struct NotSend(#[allow(dead_code)] Rc<()>);
        fn check<T: Send + Sync + Clone + PartialEq + Eq>() {}
        check::<Config>();
        check::<Config<NotSend>>();
        fn check_error<T: Send + Sync>() {}
        check_error::<Error>();
    }

    #[test]
    fn require_auth_and_krbsrvname_parse_in_kv_and_url() {
        let kv: Config = "user=alice require_auth=scram-sha-256,gss krbsrvname=pgcustom"
            .parse()
            .unwrap();
        assert_eq!(
            kv.get_require_auth().map(RequireAuth::as_str),
            Some("scram-sha-256,gss")
        );
        assert_eq!(kv.get_krbsrvname(), Some("pgcustom"));

        let url: Config =
            "postgresql://alice@db.example/app?require_auth=!password,!md5&krbsrvname=postgres"
                .parse()
                .unwrap();
        assert_eq!(
            url.get_require_auth().map(RequireAuth::as_str),
            Some("!password,!md5")
        );
        assert_eq!(url.get_krbsrvname(), Some("postgres"));

        assert!("require_auth=password,!md5".parse::<Config>().is_err());
    }

    #[test]
    fn apply_env_with_reads_all_standard_libpq_vars_and_ignores_empty() {
        use std::collections::HashMap;
        let vars: HashMap<&str, &str> = [
            ("PGHOST", "db1.example,db2.example"),
            ("PGPORT", "5432,5433"),
            ("PGDATABASE", "appdb"),
            ("PGUSER", "appuser"),
            ("PGPASSWORD", "s3cr3t"),
            ("PGOPTIONS", "-c search_path=app"),
            ("PGAPPNAME", "orders-svc"),
            ("PGSSLMODE", "verify-full"),
            ("PGSSLNEGOTIATION", "direct"),
            ("PGCONNECT_TIMEOUT", "12"),
            ("PGTARGETSESSIONATTRS", "read-write"),
            ("PGCHANNELBINDING", "require"),
            ("PGLOADBALANCEHOSTS", "random"),
            ("PGREQUIREAUTH", "scram-sha-256"),
            ("PGKRBSRVNAME", "pgsvc"),
            ("PGHOSTADDR", ""), // empty must be ignored
        ]
        .into_iter()
        .collect();

        let mut cfg = Config::<()>::new();
        cfg.apply_env_with(|k| vars.get(k).map(|v| (*v).to_owned()), true)
            .unwrap();
        assert_eq!(
            cfg.get_hosts(),
            [
                Host::Tcp("db1.example".into()),
                Host::Tcp("db2.example".into())
            ]
        );
        assert_eq!(cfg.get_ports(), [5432, 5433]);
        assert_eq!(cfg.get_dbname(), Some("appdb"));
        assert_eq!(cfg.get_user(), Some("appuser"));
        assert_eq!(cfg.get_password(), Some(&b"s3cr3t"[..]));
        assert_eq!(cfg.get_options(), Some("-c search_path=app"));
        assert_eq!(cfg.get_application_name(), Some("orders-svc"));
        assert_eq!(cfg.get_ssl_mode(), SslMode::VerifyFull);
        assert_eq!(cfg.get_ssl_negotiation(), SslNegotiation::Direct);
        assert_eq!(cfg.get_connect_timeout(), Some(&Duration::from_secs(12)));
        assert_eq!(
            cfg.get_target_session_attrs(),
            TargetSessionAttrs::ReadWrite
        );
        assert_eq!(cfg.get_channel_binding(), ChannelBinding::Require);
        assert_eq!(cfg.get_load_balance_hosts(), LoadBalanceHosts::Random);
        assert_eq!(
            cfg.get_require_auth().map(RequireAuth::as_str),
            Some("scram-sha-256")
        );
        assert_eq!(cfg.get_krbsrvname(), Some("pgsvc"));
        assert!(cfg.get_hostaddrs().is_empty());
        assert!(cfg.get_use_default_passfile());

        // `apply_env_defaults` (overwrite=false) preserves explicit connection-string values.
        let mut partial: Config = "postgresql://explicit-user@explicit-host:5439/explicit-db"
            .parse()
            .unwrap();
        partial
            .apply_env_with(|k| vars.get(k).map(|v| (*v).to_owned()), false)
            .unwrap();
        assert_eq!(partial.get_user(), Some("explicit-user"));
        assert_eq!(partial.get_hosts(), [Host::Tcp("explicit-host".into())]);
        assert_eq!(partial.get_ports(), [5439]);
        assert_eq!(partial.get_dbname(), Some("explicit-db"));
        assert_eq!(partial.get_password(), Some(&b"s3cr3t"[..]));
        assert_eq!(partial.get_ssl_mode(), SslMode::VerifyFull);

        let mut bad = Config::<()>::new();
        assert!(
            bad.apply_env_with(|k| (k == "PGSSLMODE").then(|| "bogus".to_owned()), true)
                .is_err()
        );
    }

    #[test]
    fn unnamed_statements_defaults_false_and_toggles() {
        let mut cfg = Config::<()>::new();
        assert!(!cfg.get_unnamed_statements());
        assert!(cfg.unnamed_statements(true).get_unnamed_statements());
    }

    #[test]
    fn uri_and_kv_formats_match_across_all_connection_string_options() {
        let uri = concat!(
            "postgresql://myuser:mypassword@localhost:5432/mydatabase?",
            "hostaddr=127.0.0.1",
            "&options=-c%20search_path%3Dapp",
            "&application_name=orders-api",
            "&fallback_application_name=fallback-api",
            "&client_encoding=UTF8",
            "&sslmode=verify-full",
            "&sslnegotiation=direct",
            "&sslrootcert=system",
            "&sslcert=/etc/ssl/client.crt",
            "&sslkey=/etc/ssl/client.key",
            "&sslcertmode=require",
            "&sslsni=0",
            "&sslcompression=0",
            "&ssl_min_protocol_version=TLSv1.2",
            "&ssl_max_protocol_version=TLSv1.3",
            "&sslcrl=/etc/ssl/root.crl",
            "&sslcrldir=/etc/ssl/crls",
            "&sslpassword=pempass",
            "&sslkeylogfile=/tmp/pg.keylog",
            "&connect_timeout=15",
            "&tcp_user_timeout=30000",
            "&keepalives=1",
            "&keepalives_idle=60",
            "&keepalives_interval=10",
            "&keepalives_count=5",
            "&target_session_attrs=prefer-standby",
            "&channel_binding=require",
            "&load_balance_hosts=random",
            "&require_auth=scram-sha-256",
            "&krbsrvname=pgcustom",
            "&gssencmode=disable",
            "&gsslib=gssapi",
            "&gssdelegation=1",
            "&requirepeer=postgres",
            "&replication=database",
            "&min_protocol_version=3.0",
            "&max_protocol_version=latest",
            "&oauth_issuer=https://idp.example",
            "&oauth_client_id=cid-123",
            "&oauth_client_secret=csec-456",
            "&oauth_scope=pg.read",
            "&passfile=/etc/pgpass",
            "&service=prod",
            "&servicefile=/etc/pg_service.conf",
            "&pgbouncer=true",
        );

        let kv = concat!(
            "host=localhost port=5432 dbname=mydatabase user=myuser password=mypassword ",
            "hostaddr=127.0.0.1 ",
            "options='-c search_path=app' ",
            "application_name=orders-api ",
            "fallback_application_name=fallback-api ",
            "client_encoding=UTF8 ",
            "sslmode=verify-full ",
            "sslnegotiation=direct ",
            "sslrootcert=system ",
            "sslcert=/etc/ssl/client.crt ",
            "sslkey=/etc/ssl/client.key ",
            "sslcertmode=require ",
            "sslsni=0 ",
            "sslcompression=0 ",
            "ssl_min_protocol_version=TLSv1.2 ",
            "ssl_max_protocol_version=TLSv1.3 ",
            "sslcrl=/etc/ssl/root.crl ",
            "sslcrldir=/etc/ssl/crls ",
            "sslpassword=pempass ",
            "sslkeylogfile=/tmp/pg.keylog ",
            "connect_timeout=15 ",
            "tcp_user_timeout=30000 ",
            "keepalives=1 ",
            "keepalives_idle=60 ",
            "keepalives_interval=10 ",
            "keepalives_count=5 ",
            "target_session_attrs=prefer-standby ",
            "channel_binding=require ",
            "load_balance_hosts=random ",
            "require_auth=scram-sha-256 ",
            "krbsrvname=pgcustom ",
            "gssencmode=disable ",
            "gsslib=gssapi ",
            "gssdelegation=1 ",
            "requirepeer=postgres ",
            "replication=database ",
            "min_protocol_version=3.0 ",
            "max_protocol_version=latest ",
            "oauth_issuer=https://idp.example ",
            "oauth_client_id=cid-123 ",
            "oauth_client_secret=csec-456 ",
            "oauth_scope=pg.read ",
            "passfile=/etc/pgpass ",
            "service=prod ",
            "servicefile=/etc/pg_service.conf ",
            "pgbouncer=true",
        );

        let from_uri: Config = uri.parse().unwrap();
        let from_kv: Config = kv.parse().unwrap();
        assert_eq!(from_uri, from_kv);

        assert_eq!(from_uri.get_user(), Some("myuser"));
        assert_eq!(from_uri.get_password(), Some(&b"mypassword"[..]));
        assert_eq!(from_uri.get_dbname(), Some("mydatabase"));
        assert_eq!(from_uri.get_hosts(), [Host::Tcp("localhost".into())]);
        assert_eq!(from_uri.get_ports(), [5432]);
        assert_eq!(
            from_uri.get_tcp_user_timeout(),
            Some(&Duration::from_millis(30_000))
        );
        assert_eq!(from_uri.get_keepalives_count(), Some(5));
        assert_eq!(from_uri.get_keepalives_retries(), Some(5));
        assert_eq!(
            from_uri.get_target_session_attrs(),
            TargetSessionAttrs::PreferStandby
        );
        assert_eq!(
            from_uri.get_fallback_application_name(),
            Some("fallback-api")
        );
        assert_eq!(from_uri.effective_application_name(), Some("orders-api"));
        assert_eq!(from_uri.get_client_encoding(), Some("UTF8"));
        assert_eq!(from_uri.get_ssl_root_cert(), Some("system"));
        assert_eq!(
            from_uri.get_ssl_cert(),
            Some(Path::new("/etc/ssl/client.crt"))
        );
        assert_eq!(
            from_uri.get_ssl_key(),
            Some(Path::new("/etc/ssl/client.key"))
        );
        assert_eq!(from_uri.get_ssl_cert_mode(), SslCertMode::Require);
        assert!(!from_uri.get_ssl_sni());
        assert!(!from_uri.get_ssl_compression());
        assert_eq!(
            from_uri.get_ssl_min_protocol_version(),
            Some(SslProtocolVersion::TlsV1_2)
        );
        assert_eq!(
            from_uri.get_ssl_max_protocol_version(),
            Some(SslProtocolVersion::TlsV1_3)
        );
        assert_eq!(from_uri.get_ssl_crl(), Some(Path::new("/etc/ssl/root.crl")));
        assert_eq!(from_uri.get_ssl_crl_dir(), Some(Path::new("/etc/ssl/crls")));
        assert_eq!(from_uri.get_ssl_password(), Some("pempass"));
        assert_eq!(
            from_uri.get_ssl_key_log_file(),
            Some(Path::new("/tmp/pg.keylog"))
        );
        assert_eq!(from_uri.get_gss_enc_mode(), GssEncMode::Disable);
        assert_eq!(from_uri.get_gss_lib(), Some("gssapi"));
        assert!(from_uri.get_gss_delegation());
        assert_eq!(from_uri.get_require_peer(), Some("postgres"));
        assert_eq!(from_uri.get_replication(), Some(ReplicationMode::Database));
        assert_eq!(from_uri.get_min_protocol_version(), Some("3.0"));
        assert_eq!(from_uri.get_max_protocol_version(), Some("latest"));
        assert_eq!(from_uri.get_oauth_issuer(), Some("https://idp.example"));
        assert_eq!(from_uri.get_oauth_client_id(), Some("cid-123"));
        assert_eq!(from_uri.get_oauth_client_secret(), Some("csec-456"));
        assert_eq!(from_uri.get_oauth_scope(), Some("pg.read"));
        assert_eq!(from_uri.get_passfile(), Some(Path::new("/etc/pgpass")));
        assert_eq!(from_uri.get_service(), Some("prod"));
        assert_eq!(
            from_uri.get_servicefile(),
            Some(Path::new("/etc/pg_service.conf"))
        );
        assert!(from_uri.get_unnamed_statements());
    }

    #[test]
    fn uri_handles_at_sign_in_query_and_comma_hosts_in_query() {
        let c1: Config =
            "postgresql://localhost/mydb?user=alice@tenant.example&application_name=svc@prod"
                .parse()
                .unwrap();
        assert_eq!(c1.get_hosts(), [Host::Tcp("localhost".into())]);
        assert_eq!(c1.get_dbname(), Some("mydb"));
        assert_eq!(c1.get_user(), Some("alice@tenant.example"));
        assert_eq!(c1.get_application_name(), Some("svc@prod"));

        let c2: Config = "postgresql://localhost?user=bob@corp".parse().unwrap();
        assert_eq!(c2.get_hosts(), [Host::Tcp("localhost".into())]);
        assert_eq!(c2.get_user(), Some("bob@corp"));

        let c3: Config = "postgresql:///mydb?host=h1.example,h2.example&port=5432,5433"
            .parse()
            .unwrap();
        assert_eq!(
            c3.get_hosts(),
            [
                Host::Tcp("h1.example".into()),
                Host::Tcp("h2.example".into())
            ]
        );
        assert_eq!(c3.get_ports(), [5432, 5433]);
        assert_eq!(c3.get_dbname(), Some("mydb"));
    }

    #[test]
    fn target_session_attrs_and_client_encoding_validation() {
        for (val, expected) in [
            ("any", TargetSessionAttrs::Any),
            ("read-write", TargetSessionAttrs::ReadWrite),
            ("read-only", TargetSessionAttrs::ReadOnly),
            ("primary", TargetSessionAttrs::Primary),
            ("standby", TargetSessionAttrs::Standby),
            ("prefer-standby", TargetSessionAttrs::PreferStandby),
        ] {
            let c: Config = format!("target_session_attrs={val}").parse().unwrap();
            assert_eq!(c.get_target_session_attrs(), expected);
        }
        assert!(
            "client_encoding=UTF-8"
                .parse::<Config>()
                .unwrap()
                .effective_client_encoding()
                == "UTF8"
        );
        assert!(
            "client_encoding=auto"
                .parse::<Config>()
                .unwrap()
                .effective_client_encoding()
                == "UTF8"
        );
        assert!("client_encoding=LATIN1".parse::<Config>().is_err());
        assert!(
            "fallback_application_name=fb"
                .parse::<Config>()
                .unwrap()
                .effective_application_name()
                == Some("fb")
        );
    }

    #[test]
    fn resolve_service_preserves_explicit_overrides() {
        let dir = std::env::temp_dir().join(format!(
            "pg_client_core_service_test_{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let svc_file = dir.join("pg_service.conf");
        std::fs::write(
            &svc_file,
            "[prod]\nhost=prod.internal\nport=5433\ndbname=prod_db\nuser=svc_user\nsslmode=verify-full\n",
        )
        .unwrap();

        // URI without explicit port gets port from service file; explicit host overrides service host.
        let mut cfg: Config = format!(
            "postgresql://override.internal?service=prod&servicefile={}",
            svc_file.display()
        )
        .parse()
        .unwrap();
        cfg.resolve_service().unwrap();
        assert_eq!(cfg.get_hosts(), [Host::Tcp("override.internal".into())]);
        assert_eq!(cfg.get_ports(), [5433]);
        assert_eq!(cfg.get_dbname(), Some("prod_db"));
        assert_eq!(cfg.get_user(), Some("svc_user"));
        assert_eq!(cfg.get_ssl_mode(), SslMode::VerifyFull);
        assert_eq!(cfg.get_service(), None);

        // Explicit port in URI wins over service file port.
        let mut cfg2: Config = format!(
            "postgresql://override.internal:5499?service=prod&servicefile={}",
            svc_file.display()
        )
        .parse()
        .unwrap();
        cfg2.resolve_service().unwrap();
        assert_eq!(cfg2.get_ports(), [5499]);

        let _ = std::fs::remove_file(&svc_file);
        let _ = std::fs::remove_dir(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn resolve_password_falls_back_to_passfile() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "pg_client_core_resolve_pgpass_{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let passfile = dir.join(".pgpass");
        std::fs::write(&passfile, "db.example:5432:mydb:alice:from_pgpass\n").unwrap();
        std::fs::set_permissions(&passfile, std::fs::Permissions::from_mode(0o600)).unwrap();

        let cfg: Config = format!(
            "postgresql://alice@db.example:5432/mydb?passfile={}",
            passfile.display()
        )
        .parse()
        .unwrap();
        let ctx = AuthContext {
            host: "db.example",
            port: 5432,
            user: "alice",
            dbname: Some("mydb"),
        };
        assert_eq!(cfg.resolve_password(&ctx).unwrap().as_ref(), b"from_pgpass");

        let _ = std::fs::remove_file(&passfile);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn session_timeout_options_parse_uri_kv_clamp_and_fuzz_hostile_inputs() {
        // KV parsing with bare milliseconds and PostgreSQL time units.
        let kv: Config = "host=db.example statement_timeout=250 lock_timeout=5s \
            idle_in_transaction_session_timeout=2min idle_session_timeout=0"
            .parse()
            .unwrap();
        assert_eq!(kv.get_statement_timeout(), Some(Duration::from_millis(250)));
        assert_eq!(kv.get_lock_timeout(), Some(Duration::from_secs(5)));
        assert_eq!(
            kv.get_idle_in_transaction_session_timeout(),
            Some(Duration::from_secs(120))
        );
        assert_eq!(kv.get_idle_session_timeout(), Some(Duration::ZERO));

        // URI parsing with case-insensitive units, hours/days, and empty-string clearing.
        let uri: Config = "postgresql://db.example/app?statement_timeout=250ms&lock_timeout=5S\
            &idle_in_transaction_session_timeout=2MIN&idle_session_timeout=0"
            .parse()
            .unwrap();
        assert_eq!(kv.get_statement_timeout(), uri.get_statement_timeout());
        assert_eq!(kv.get_lock_timeout(), uri.get_lock_timeout());
        assert_eq!(
            kv.get_idle_in_transaction_session_timeout(),
            uri.get_idle_in_transaction_session_timeout()
        );
        assert_eq!(
            kv.get_idle_session_timeout(),
            uri.get_idle_session_timeout()
        );

        let hr_day: Config = "statement_timeout=1h lock_timeout=1d idle_session_timeout=''"
            .parse()
            .unwrap();
        assert_eq!(
            hr_day.get_statement_timeout(),
            Some(Duration::from_secs(3600))
        );
        assert_eq!(hr_day.get_lock_timeout(), Some(Duration::from_secs(86_400)));
        assert_eq!(hr_day.get_idle_session_timeout(), None);

        let cleared_uri: Config = "postgresql://db.example/app?idle_session_timeout="
            .parse()
            .unwrap();
        assert_eq!(cleared_uri.get_idle_session_timeout(), None);

        // duration_to_pg_millis boundaries: 0 stays 0, sub-ms non-zero rounds up to 1, > i32::MAX clamps.
        assert_eq!(duration_to_pg_millis(Duration::ZERO), 0);
        assert_eq!(duration_to_pg_millis(Duration::from_nanos(1)), 1);
        assert_eq!(duration_to_pg_millis(Duration::from_micros(999)), 1);
        assert_eq!(duration_to_pg_millis(Duration::from_millis(1)), 1);
        assert_eq!(duration_to_pg_millis(Duration::from_millis(42)), 42);
        assert_eq!(
            duration_to_pg_millis(Duration::from_millis(i32::MAX as u64)),
            i32::MAX as u32
        );
        assert_eq!(
            duration_to_pg_millis(Duration::from_millis(i32::MAX as u64 + 1)),
            i32::MAX as u32
        );
        assert_eq!(duration_to_pg_millis(Duration::MAX), i32::MAX as u32);

        // Invalid values rejected cleanly.
        for bad in [
            "-1",
            "-5s",
            "1.5s",
            "5x",
            "ms",
            "18446744073709551615s",
            "500µs",
            "NaN",
        ] {
            assert!(
                parse_pg_timeout("statement_timeout", bad).is_err(),
                "expected invalid timeout `{bad}` to fail"
            );
        }

        // Deterministic 10,000-iteration hostile-input fuzz loop (UTF-8, NUL, boundaries).
        let alphabet: &[&str] = &[
            "0",
            "1",
            "9",
            "-",
            "+",
            ".",
            " ",
            "\t",
            "\0",
            "ms",
            "s",
            "MIN",
            "h",
            "d",
            "x",
            "é",
            "🦀",
            "99999999999999999999",
        ];
        let mut seed: u64 = 0x51a7_cafe_beef_1234;
        let mut buf = String::new();
        for _ in 0..10_000 {
            buf.clear();
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let parts = ((seed >> 32) % 6) as usize;
            for _ in 0..parts {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                let idx = ((seed >> 32) as usize) % alphabet.len();
                buf.push_str(alphabet[idx]);
            }
            let _ = parse_pg_timeout("statement_timeout", &buf);
        }
    }
}
