//! Connection configuration.

#![allow(clippy::doc_overindented_list_items)]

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
#[cfg(unix)]
use std::path::{Path, PathBuf};
use std::str;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use std::{error, fmt, iter, mem};

/// Properties required of a session.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TargetSessionAttrs {
    /// No special properties are required.
    Any,
    /// The session must allow writes.
    ReadWrite,
    /// The session allow only reads.
    ReadOnly,
}

/// TLS configuration.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SslMode {
    /// Do not use TLS.
    Disable,
    /// Attempt to connect with TLS but allow sessions without.
    Prefer,
    /// Require the use of TLS (with rustls, verifies the certificate chain and host name
    /// unless a custom `ClientConfig` overrides verification).
    Require,
    /// Require the use of TLS and verify that the server certificate is signed by a
    /// trusted CA, without checking the server host name.
    VerifyCa,
    /// Require the use of TLS and verify both the CA chain and that the server host name
    /// matches the certificate.
    VerifyFull,
}

impl SslMode {
    /// Reports whether this mode mandates TLS (`Require`, `VerifyCa`, or `VerifyFull`).
    pub fn requires_tls(self) -> bool {
        matches!(self, Self::Require | Self::VerifyCa | Self::VerifyFull)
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
/// * `tcp_user_timeout` - The time limit that transmitted data may remain unacknowledged before a connection is forcibly closed.
///     This is ignored for Unix domain socket connections. It is only supported on systems where TCP_USER_TIMEOUT is available
///     and will default to the system default if omitted or set to 0; on other systems, it has no effect.
/// * `keepalives` - Controls the use of TCP keepalive. A value of 0 disables keepalive and nonzero integers enable it.
///     This option is ignored when connecting with Unix sockets. Defaults to on.
/// * `keepalives_idle` - The number of seconds of inactivity after which a keepalive message is sent to the server.
///     This option is ignored when connecting with Unix sockets. Defaults to 2 hours.
/// * `keepalives_interval` - The time interval between TCP keepalive probes.
///     This option is ignored when connecting with Unix sockets.
/// * `keepalives_retries` - The maximum number of TCP keepalive probes that will be sent before dropping a connection.
///     This option is ignored when connecting with Unix sockets.
/// * `target_session_attrs` - Specifies requirements of the session. If set to `read-write`, the client will check that
///     the `transaction_read_write` session parameter is set to `on`. This can be used to connect to the primary server
///     in a database cluster as opposed to the secondary read-only mirrors. Defaults to `all`.
/// * `channel_binding` - Controls usage of channel binding in the authentication process. If set to `disable`, channel
///     binding will not be used. If set to `prefer`, channel binding will be used if available, but not used otherwise.
///     If set to `require`, the authentication process will fail if channel binding is not used. Defaults to `prefer`.
/// * `load_balance_hosts` - Controls the order in which the client tries to connect to the available hosts and
///     addresses. Once a connection attempt is successful no other hosts and addresses will be tried. This parameter
///     is typically used in combination with multiple host names or a DNS record that returns multiple IPs. If set to
///     `disable`, hosts and addresses will be tried in the order provided. If set to `random`, hosts will be tried
///     in a random order, and the IP addresses resolved from a hostname will also be tried in a random order. Defaults
///     to `disable`.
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
    pub(crate) dbname: Option<String>,
    pub(crate) options: Option<String>,
    pub(crate) application_name: Option<String>,
    pub(crate) ssl_mode: SslMode,
    pub(crate) ssl_negotiation: SslNegotiation,
    pub(crate) host: Vec<Host>,
    pub(crate) hostaddr: Vec<IpAddr>,
    pub(crate) port: Vec<u16>,
    pub(crate) connect_timeout: Option<Duration>,
    pub(crate) tcp_user_timeout: Option<Duration>,
    pub(crate) keepalives: bool,
    pub(crate) keepalive_config: KeepaliveConfig,
    pub(crate) target_session_attrs: TargetSessionAttrs,
    pub(crate) channel_binding: ChannelBinding,
    pub(crate) load_balance_hosts: LoadBalanceHosts,
    pub(crate) require_auth: Option<RequireAuth>,
    pub(crate) krbsrvname: Option<String>,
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
    _runtime: PhantomData<fn() -> R>,
}

impl<R> Clone for Config<R> {
    fn clone(&self) -> Self {
        Config {
            user: self.user.clone(),
            password: self.password.clone(),
            dbname: self.dbname.clone(),
            options: self.options.clone(),
            application_name: self.application_name.clone(),
            ssl_mode: self.ssl_mode,
            ssl_negotiation: self.ssl_negotiation,
            host: self.host.clone(),
            hostaddr: self.hostaddr.clone(),
            port: self.port.clone(),
            connect_timeout: self.connect_timeout,
            tcp_user_timeout: self.tcp_user_timeout,
            keepalives: self.keepalives,
            keepalive_config: self.keepalive_config,
            target_session_attrs: self.target_session_attrs,
            channel_binding: self.channel_binding,
            load_balance_hosts: self.load_balance_hosts,
            require_auth: self.require_auth.clone(),
            krbsrvname: self.krbsrvname.clone(),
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
            _runtime: PhantomData,
        }
    }
}

impl<R> PartialEq for Config<R> {
    fn eq(&self, other: &Self) -> bool {
        let base = self.user == other.user
            && self.password == other.password
            && self.dbname == other.dbname
            && self.options == other.options
            && self.application_name == other.application_name
            && self.ssl_mode == other.ssl_mode
            && self.ssl_negotiation == other.ssl_negotiation
            && self.host == other.host
            && self.hostaddr == other.hostaddr
            && self.port == other.port
            && self.connect_timeout == other.connect_timeout
            && self.tcp_user_timeout == other.tcp_user_timeout
            && self.keepalives == other.keepalives
            && self.keepalive_config == other.keepalive_config
            && self.target_session_attrs == other.target_session_attrs
            && self.channel_binding == other.channel_binding
            && self.load_balance_hosts == other.load_balance_hosts
            && self.require_auth == other.require_auth
            && self.krbsrvname == other.krbsrvname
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
            dbname: None,
            options: None,
            application_name: None,
            ssl_mode: SslMode::Prefer,
            ssl_negotiation: SslNegotiation::Postgres,
            host: vec![],
            hostaddr: vec![],
            port: vec![],
            connect_timeout: None,
            tcp_user_timeout: None,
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
            _runtime: PhantomData,
        }
    }

    /// Converts this configuration to target a different runtime type marker.
    pub fn into_runtime<R2>(self) -> Config<R2> {
        Config {
            user: self.user,
            password: self.password,
            dbname: self.dbname,
            options: self.options,
            application_name: self.application_name,
            ssl_mode: self.ssl_mode,
            ssl_negotiation: self.ssl_negotiation,
            host: self.host,
            hostaddr: self.hostaddr,
            port: self.port,
            connect_timeout: self.connect_timeout,
            tcp_user_timeout: self.tcp_user_timeout,
            keepalives: self.keepalives,
            keepalive_config: self.keepalive_config,
            target_session_attrs: self.target_session_attrs,
            channel_binding: self.channel_binding,
            load_balance_hosts: self.load_balance_hosts,
            require_auth: self.require_auth,
            krbsrvname: self.krbsrvname,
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
            _runtime: PhantomData,
        }
    }

    /// Sets the user to authenticate with.
    ///
    /// Defaults to the user executing this process.
    pub fn user(&mut self, user: impl Into<String>) -> &mut Self {
        self.user = Some(user.into());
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
        self
    }

    /// Gets the password to authenticate with, if one has been configured with
    /// the `password` method.
    pub fn get_password(&self) -> Option<&[u8]> {
        self.password.as_deref()
    }

    /// Sets the name of the database to connect to.
    ///
    /// Defaults to the user.
    pub fn dbname(&mut self, dbname: impl Into<String>) -> &mut Self {
        self.dbname = Some(dbname.into());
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
        self
    }

    /// Gets the value of the `application_name` runtime parameter, if it has
    /// been set with the `application_name` method.
    pub fn get_application_name(&self) -> Option<&str> {
        self.application_name.as_deref()
    }

    /// Sets the SSL configuration.
    ///
    /// Defaults to `prefer`.
    pub fn ssl_mode(&mut self, ssl_mode: SslMode) -> &mut Self {
        self.ssl_mode = ssl_mode;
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
        self
    }

    /// Gets the SSL negotiation method.
    pub fn get_ssl_negotiation(&self) -> SslNegotiation {
        self.ssl_negotiation
    }

    /// Adds a host to the configuration.
    ///
    /// Multiple hosts can be specified by calling this method multiple times, and each will be tried in order. On Unix
    /// systems, a host starting with a `/` is interpreted as a path to a directory containing Unix domain sockets.
    /// There must be either no hosts, or the same number of hosts as hostaddrs.
    pub fn host(&mut self, host: impl Into<String>) -> &mut Self {
        let host = host.into();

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
        self.host.push(Host::Unix(host.as_ref().to_path_buf()));
        self
    }

    /// Adds a hostaddr to the configuration.
    ///
    /// Multiple hostaddrs can be specified by calling this method multiple times, and each will be tried in order.
    /// There must be either no hostaddrs, or the same number of hostaddrs as hosts.
    pub fn hostaddr(&mut self, hostaddr: IpAddr) -> &mut Self {
        self.hostaddr.push(hostaddr);
        self
    }

    /// Adds a port to the configuration.
    ///
    /// Multiple ports can be specified by calling this method multiple times. There must either be no ports, in which
    /// case the default of 5432 is used, a single port, in which it is used for all hosts, or the same number of ports
    /// as hosts.
    pub fn port(&mut self, port: u16) -> &mut Self {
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
        self
    }

    /// Gets the TCP user timeout, if one has been set with the
    /// `user_timeout` method.
    pub fn get_tcp_user_timeout(&self) -> Option<&Duration> {
        self.tcp_user_timeout.as_ref()
    }

    /// Controls the use of TCP keepalive.
    ///
    /// This is ignored for Unix domain socket connections. Defaults to `true`.
    pub fn keepalives(&mut self, keepalives: bool) -> &mut Self {
        self.keepalives = keepalives;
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
        self
    }

    /// Gets the time interval between TCP keepalive probes.
    pub fn get_keepalives_interval(&self) -> Option<Duration> {
        self.keepalive_config.interval
    }

    /// Sets the maximum number of TCP keepalive probes that will be sent before dropping a connection.
    ///
    /// This is ignored for Unix domain sockets, or if the `keepalives` option is disabled.
    pub fn keepalives_retries(&mut self, keepalives_retries: u32) -> &mut Self {
        self.keepalive_config.retries = Some(keepalives_retries);
        self
    }

    /// Gets the maximum number of TCP keepalive probes that will be sent before dropping a connection.
    pub fn get_keepalives_retries(&self) -> Option<u32> {
        self.keepalive_config.retries
    }

    /// Sets the requirements of the session.
    ///
    /// This can be used to connect to the primary server in a clustered database rather than one of the read-only
    /// secondary servers. Defaults to `Any`.
    pub fn target_session_attrs(
        &mut self,
        target_session_attrs: TargetSessionAttrs,
    ) -> &mut Self {
        self.target_session_attrs = target_session_attrs;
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
        self
    }

    /// Gets the host load balancing behavior.
    pub fn get_load_balance_hosts(&self) -> LoadBalanceHosts {
        self.load_balance_hosts
    }

    fn param(&mut self, key: &str, value: &str) -> Result<(), Error> {
        match key {
            "user" => {
                self.user(value);
            }
            "password" => {
                self.password(value);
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
            "sslmode" => {
                let mode = match value {
                    "disable" => SslMode::Disable,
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
                }
            }
            "tcp_user_timeout" => {
                let timeout = value
                    .parse::<i64>()
                    .map_err(|_| Error::config_parse(Box::new(InvalidValue("tcp_user_timeout"))))?;
                if timeout > 0 {
                    self.tcp_user_timeout(Duration::from_secs(timeout as u64));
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
            key => {
                return Err(Error::config_parse(Box::new(UnknownOption(
                    key.to_string(),
                ))));
            }
        }

        Ok(())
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
        self
    }

    /// Reports whether [`unnamed_statements`](Self::unnamed_statements) is enabled.
    pub fn get_unnamed_statements(&self) -> bool {
        self.unnamed_statements
    }

    /// Builds a configuration populated from standard libpq `PG*` environment variables.
    ///
    /// Reads `PGHOST`, `PGHOSTADDR`, `PGPORT`, `PGDATABASE`, `PGUSER`, `PGPASSWORD`,
    /// `PGOPTIONS`, `PGAPPNAME`, `PGSSLMODE`, `PGSSLNEGOTIATION`, `PGCONNECT_TIMEOUT`,
    /// `PGTARGETSESSIONATTRS`, `PGCHANNELBINDING`, `PGLOADBALANCEHOSTS`, `PGREQUIREAUTH`,
    /// and `PGKRBSRVNAME`. Empty values are ignored, matching libpq.
    ///
    /// Unlike `FromStr` (which never touches the process environment), this method reads
    /// environment variables explicitly.
    pub fn from_env() -> Result<Config<R>, Error> {
        let mut config = Config::new();
        config.apply_env()?;
        Ok(config)
    }

    /// Applies any non-empty standard libpq `PG*` environment variables onto `self`.
    pub fn apply_env(&mut self) -> Result<&mut Self, Error> {
        self.apply_env_with(|key| std::env::var(key).ok())
    }

    fn apply_env_with<F>(&mut self, lookup: F) -> Result<&mut Self, Error>
    where
        F: Fn(&str) -> Option<String>,
    {
        const ENV_MAP: &[(&str, &str)] = &[
            ("PGHOST", "host"),
            ("PGHOSTADDR", "hostaddr"),
            ("PGPORT", "port"),
            ("PGDATABASE", "dbname"),
            ("PGUSER", "user"),
            ("PGPASSWORD", "password"),
            ("PGOPTIONS", "options"),
            ("PGAPPNAME", "application_name"),
            ("PGSSLMODE", "sslmode"),
            ("PGSSLNEGOTIATION", "sslnegotiation"),
            ("PGCONNECT_TIMEOUT", "connect_timeout"),
            ("PGTARGETSESSIONATTRS", "target_session_attrs"),
            ("PGCHANNELBINDING", "channel_binding"),
            ("PGLOADBALANCEHOSTS", "load_balance_hosts"),
            ("PGREQUIREAUTH", "require_auth"),
            ("PGKRBSRVNAME", "krbsrvname"),
        ];
        for &(env_key, param_key) in ENV_MAP {
            if let Some(value) = lookup(env_key)
                && !value.is_empty()
            {
                self.param(param_key, &value)?;
            }
        }
        Ok(self)
    }

    /// Sets the libpq `require_auth` policy restricting which authentication methods
    /// the server may request, preventing silent downgrade attacks.
    pub fn require_auth(&mut self, require_auth: RequireAuth) -> &mut Self {
        self.require_auth = Some(require_auth);
        self
    }

    /// Gets the configured `require_auth` policy, if any.
    pub fn get_require_auth(&self) -> Option<&RequireAuth> {
        self.require_auth.as_ref()
    }

    /// Sets the Kerberos service primary name (`krbsrvname`), defaulting to `"postgres"`.
    pub fn krbsrvname(&mut self, service_name: impl Into<String>) -> &mut Self {
        self.krbsrvname = Some(service_name.into());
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
            let tok = token_reader()
                .map_err(|e| -> Box<dyn error::Error + Send + Sync> { e.into() })?;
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
        self.password
            .as_deref()
            .map(Cow::Borrowed)
            .ok_or_else(|| Error::config("password missing".into()))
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
            .field("dbname", &self.dbname)
            .field("options", &self.options)
            .field("application_name", &self.application_name)
            .field("ssl_mode", &self.ssl_mode)
            .field("host", &self.host)
            .field("hostaddr", &self.hostaddr)
            .field("port", &self.port)
            .field("connect_timeout", &self.connect_timeout)
            .field("tcp_user_timeout", &self.tcp_user_timeout)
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
            for port in &parser.authority_ports {
                parser.config.port(port.unwrap_or(5432));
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
        let creds = match self.take_until(&['@']) {
            Some(creds) => creds,
            None => return Ok(()),
        };
        self.eat_byte();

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
                self.host_param(value)?;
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
            "sslmode=verify-ca".parse::<Config>().unwrap().get_ssl_mode(),
            SslMode::VerifyCa
        );
        assert_eq!(
            "sslmode=verify-full"
                .parse::<Config>()
                .unwrap()
                .get_ssl_mode(),
            SslMode::VerifyFull
        );
        assert!("sslmode=allow".parse::<Config>().is_err());
    }

    #[test]
    fn debug_output_redacts_password() {
        let c: Config = "user=u password=hunter2".parse().unwrap();
        assert!(!format!("{c:?}").contains("hunter2"));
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
        cfg.apply_env_with(|k| vars.get(k).map(|v| (*v).to_owned()))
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

        let mut bad = Config::<()>::new();
        assert!(
            bad.apply_env_with(|k| (k == "PGSSLMODE").then(|| "bogus".to_owned()))
                .is_err()
        );
    }

    #[test]
    fn unnamed_statements_defaults_false_and_toggles() {
        let mut cfg = Config::<()>::new();
        assert!(!cfg.get_unnamed_statements());
        assert!(cfg.unnamed_statements(true).get_unnamed_statements());
    }
}
