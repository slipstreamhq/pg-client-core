//! Opening a connection: socket, TLS, startup and authentication.

use crate::auth::{AuthContext, OAUTHBEARER, RequireAuthMethod, encode_oauthbearer_initial};
use crate::config::{
    ChannelBinding, GssEncMode, Host, LoadBalanceHosts, ReplicationMode, SslMode, SslNegotiation,
    TargetSessionAttrs,
};
use crate::error::DbError;
use crate::keepalive::KeepaliveConfig;
use crate::obs;
use crate::runtime::PgRuntime;
use crate::tls::{Tls, negotiate};
use crate::transport::Transport;
use crate::{Config, Error};
use bytes::BytesMut;
use fallible_iterator::FallibleIterator;
use futures_lite::{AsyncReadExt, AsyncWriteExt, future};
use postgres_protocol::authentication;
use postgres_protocol::authentication::sasl::{self, ScramSha256};
use postgres_protocol::message::backend::{AuthenticationSaslBody, Message};
use postgres_protocol::message::frontend;
use rand::seq::SliceRandom;
use std::borrow::Cow;
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

/// What the server told us during startup.
pub struct Startup {
    /// Runtime parameters reported by the server.
    pub parameters: HashMap<String, String>,
    /// The backend's process id, for cancelling.
    pub process_id: i32,
    /// The backend's secret key, for cancelling.
    pub secret_key: i32,
}

/// Where a connection went, and how, so that a cancel request can follow it there.
#[derive(Clone)]
pub struct SocketTarget {
    addr: Addr,
    /// What TLS verifies, which may differ from `addr` when `hostaddr` is set.
    pub(crate) hostname: Option<String>,
    pub(crate) port: u16,
    connect_timeout: Option<Duration>,
    tcp_user_timeout: Option<Duration>,
    keepalive: Option<KeepaliveConfig>,
    pub(crate) ssl_mode: SslMode,
    pub(crate) ssl_negotiation: SslNegotiation,
}

#[derive(Clone)]
enum Addr {
    Tcp(SocketAddr),
    /// The socket file itself.
    Unix(PathBuf),
}

impl SocketTarget {
    fn new<C>(addr: Addr, hostname: Option<&str>, port: u16, config: &Config<C>) -> SocketTarget {
        SocketTarget {
            addr,
            hostname: hostname.map(str::to_owned),
            port,
            connect_timeout: config.connect_timeout,
            tcp_user_timeout: config.tcp_user_timeout,
            keepalive: config.keepalives.then_some(config.keepalive_config),
            ssl_mode: config.ssl_mode,
            ssl_negotiation: config.ssl_negotiation,
        }
    }

    fn auth_host(&self) -> Cow<'_, str> {
        if let Some(host) = self.hostname.as_deref() {
            return Cow::Borrowed(host);
        }
        match &self.addr {
            Addr::Tcp(sa) => Cow::Owned(sa.ip().to_string()),
            Addr::Unix(path) => path.to_string_lossy(),
        }
    }

    /// Bounds `attempt` by the connect timeout this connection was opened with.
    pub(crate) async fn within_connect_timeout<R, F, T>(
        &self,
        runtime: &R,
        attempt: F,
    ) -> Result<T, Error>
    where
        R: PgRuntime,
        F: Future<Output = Result<T, Error>>,
    {
        with_timeout(runtime, self.connect_timeout, attempt).await
    }

    /// Opens the socket, with no TLS on it yet.
    pub(crate) async fn connect_socket<R: PgRuntime>(
        &self,
        runtime: &R,
    ) -> Result<Transport<R>, Error> {
        match &self.addr {
            Addr::Tcp(addr) => {
                let stream = runtime
                    .connect_tcp(*addr, self.tcp_user_timeout, self.keepalive.as_ref())
                    .await
                    .map_err(Error::connect)?;
                Ok(Transport::Tcp(stream))
            }
            Addr::Unix(path) => {
                let stream = runtime.connect_unix(path).await.map_err(Error::connect)?;
                Ok(Transport::Unix(stream))
            }
        }
    }
}

/// A connection, ready for queries.
pub struct Opened<R: PgRuntime> {
    /// The authenticated socket.
    pub transport: Transport<R>,
    /// Bytes read past the final `ReadyForQuery`, which belong to whatever reads next.
    pub read_leftover: BytesMut,
    /// What the server said during startup.
    pub startup: Startup,
    /// Where the socket went.
    pub target: SocketTarget,
}

fn validate_startup_options<C>(config: &Config<C>) -> Result<(), Error> {
    if config.gss_enc_mode == GssEncMode::Require {
        return Err(Error::tls(
            "gssencmode=require (GSS-API transport encryption) is not supported; use TLS with gssapi authentication instead"
                .into(),
        ));
    }
    fn proto_num(v: &str) -> u32 {
        match v {
            "3.0" => 300,
            "3.2" => 302,
            _ => 300,
        }
    }
    if let Some(min) = config.min_protocol_version.as_deref()
        && proto_num(min) > 300
    {
        return Err(Error::config(
            format!(
                "min_protocol_version={min} is not supported (this client implements PostgreSQL wire protocol 3.0)"
            )
            .into(),
        ));
    }
    if let (Some(min), Some(max)) = (
        config.min_protocol_version.as_deref(),
        config.max_protocol_version.as_deref(),
    ) && min != "latest"
        && max != "latest"
        && proto_num(min) > proto_num(max)
    {
        return Err(Error::config(
            format!(
                "min_protocol_version ({min}) cannot be greater than max_protocol_version ({max})"
            )
            .into(),
        ));
    }
    Ok(())
}

/// Connects and authenticates, trying each host in turn.
pub async fn open<R: PgRuntime, C>(
    runtime: &R,
    config: &Config<C>,
    tls: &Tls,
) -> Result<Opened<R>, Error> {
    let resolved_owned;
    let config = if config.service.is_some() {
        let mut cloned = config.clone();
        cloned.resolve_service()?;
        resolved_owned = cloned;
        &resolved_owned
    } else {
        config
    };

    validate_startup_options(config)?;
    let tls = tls.resolve(config)?;

    if config.host.is_empty() && config.hostaddr.is_empty() {
        return Err(Error::config("both host and hostaddr are missing".into()));
    }

    if !config.host.is_empty()
        && !config.hostaddr.is_empty()
        && config.host.len() != config.hostaddr.len()
    {
        let msg = format!(
            "number of hosts ({}) is different from number of hostaddrs ({})",
            config.host.len(),
            config.hostaddr.len(),
        );
        return Err(Error::config(msg.into()));
    }

    let num_hosts = config.host.len().max(config.hostaddr.len());

    if config.port.len() > 1 && config.port.len() != num_hosts {
        return Err(Error::config("invalid number of ports".into()));
    }

    let mut indices = (0..num_hosts).collect::<Vec<_>>();
    if config.load_balance_hosts == LoadBalanceHosts::Random {
        indices.shuffle(&mut rand::rng());
    }

    let pass_list: [TargetSessionAttrs; 2];
    let passes: &[TargetSessionAttrs] = match config.target_session_attrs {
        TargetSessionAttrs::PreferStandby => {
            pass_list = [TargetSessionAttrs::Standby, TargetSessionAttrs::Any];
            &pass_list
        }
        other => {
            pass_list = [other, other];
            &pass_list[..1]
        }
    };

    let mut error = None;
    for &required_attrs in passes {
        for &i in &indices {
            let host = config.host.get(i);
            let hostaddr = config.hostaddr.get(i);
            let port = config
                .port
                .get(i)
                .or_else(|| config.port.first())
                .copied()
                .unwrap_or(5432);

            // The value of host is what TLS verifies, even when hostaddr is what we
            // connect to.
            let hostname = match host {
                Some(Host::Tcp(host)) => Some(host.as_str()),
                #[cfg(unix)]
                Some(Host::Unix(_)) => None,
                None => None,
            };
            let target = match hostaddr {
                Some(ip) => Host::Tcp(ip.to_string()),
                None => host.cloned().expect("host or hostaddr is present"),
            };

            match open_host(
                runtime,
                &target,
                hostname,
                port,
                config,
                &tls,
                required_attrs,
            )
            .await
            {
                Ok(opened) => return Ok(opened),
                Err(e) => {
                    obs::trace_warn!(
                        server.address = hostname.unwrap_or(""),
                        server.port = port,
                        error = %e,
                        "pg.connect host attempt failed"
                    );
                    error = Some(e);
                }
            }
        }
    }

    Err(error.expect("at least one host was tried"))
}

async fn open_host<R: PgRuntime, C>(
    runtime: &R,
    target: &Host,
    hostname: Option<&str>,
    port: u16,
    config: &Config<C>,
    tls: &Tls,
    required_attrs: TargetSessionAttrs,
) -> Result<Opened<R>, Error> {
    match target {
        Host::Tcp(host) => {
            let mut addrs = runtime.resolve(host, port).await.map_err(Error::connect)?;
            if addrs.is_empty() {
                return Err(Error::connect(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "DNS lookup returned no addresses",
                )));
            }
            if config.load_balance_hosts == LoadBalanceHosts::Random {
                addrs.shuffle(&mut rand::rng());
            }
            let mut last_err = None;
            for addr in addrs {
                let target = SocketTarget::new(Addr::Tcp(addr), hostname, port, config);
                match establish(runtime, target, config, tls, required_attrs).await {
                    Ok(opened) => return Ok(opened),
                    Err(e) => last_err = Some(e),
                }
            }
            Err(last_err.expect("addrs is non-empty"))
        }
        #[cfg(unix)]
        Host::Unix(dir) => {
            if config.require_peer.is_some() {
                return Err(Error::authentication(
                    "requirepeer verification on Unix domain sockets is not supported without OS peer-credential support"
                        .into(),
                ));
            }
            let path = dir.join(format!(".s.PGSQL.{port}"));
            let target = SocketTarget::new(Addr::Unix(path), hostname, port, config);
            establish(runtime, target, config, tls, required_attrs).await
        }
    }
}

/// Bounds one whole attempt: socket, TLS and authentication. `tokio-postgres` bounds
/// only the socket, which lets a server that accepts and then says nothing hang
/// `connect` forever. Looking up a hostname happens before this, per host.
async fn with_timeout<R, F, T>(runtime: &R, limit: Option<Duration>, attempt: F) -> Result<T, Error>
where
    R: PgRuntime,
    F: Future<Output = Result<T, Error>>,
{
    match limit {
        Some(limit) => {
            future::or(attempt, async {
                runtime.sleep(limit).await;
                Err(Error::connect(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "connection timed out",
                )))
            })
            .await
        }
        None => attempt.await,
    }
}

async fn establish<R: PgRuntime, C>(
    runtime: &R,
    target: SocketTarget,
    config: &Config<C>,
    tls: &Tls,
    required_attrs: TargetSessionAttrs,
) -> Result<Opened<R>, Error> {
    if config.ssl_mode == SslMode::Allow {
        if config.ssl_negotiation == SslNegotiation::Direct {
            return Err(Error::tls(
                "weak sslmode \"allow\" may not be used with sslnegotiation=direct (use \"require\", \"verify-ca\", or \"verify-full\")"
                    .into(),
            ));
        }
        let mut plain_target = target.clone();
        plain_target.ssl_mode = SslMode::Disable;
        match establish_once(runtime, plain_target, config, tls, required_attrs).await {
            Ok(opened) => return Ok(opened),
            Err(err)
                if err.as_db_error().is_some()
                    && tls.can_connect()
                    && matches!(target.addr, Addr::Tcp(_)) =>
            {
                obs::trace_debug!(
                    server.port = target.port,
                    "sslmode=allow plaintext attempt rejected by server; retrying with TLS"
                );
                let mut tls_target = target;
                tls_target.ssl_mode = SslMode::Require;
                return establish_once(runtime, tls_target, config, tls, required_attrs).await;
            }
            Err(err) => return Err(err),
        }
    }

    establish_once(runtime, target, config, tls, required_attrs).await
}

async fn establish_once<R: PgRuntime, C>(
    runtime: &R,
    target: SocketTarget,
    config: &Config<C>,
    tls: &Tls,
    required_attrs: TargetSessionAttrs,
) -> Result<Opened<R>, Error> {
    let connect_fut = with_timeout(runtime, config.connect_timeout, async {
        let stream = target.connect_socket(runtime).await?;
        let stream = negotiate(
            stream,
            target.ssl_mode,
            target.ssl_negotiation,
            tls,
            target.hostname.as_deref(),
        )
        .await?;

        let mut stream = StartupStream {
            inner: stream,
            read: BytesMut::new(),
        };

        let user = match config.user.as_deref() {
            Some(user) => Cow::Borrowed(user),
            None => Cow::Owned(whoami::username().map_err(|err| Error::io(err.into()))?),
        };

        send_startup(&mut stream, config, &user).await?;
        authenticate(runtime, &mut stream, &target, config, &user).await?;
        let startup = read_info(&mut stream, config).await?;
        check_session_attrs(&mut stream, config, &startup, required_attrs).await?;

        Ok(Opened {
            // Startup is over; allow completion-based runtimes to attach a receive buffer.
            transport: stream.inner.buffer_reads(runtime),
            read_leftover: stream.read,
            startup,
            target: target.clone(),
        })
    });
    obs::instrument!(
        connect_fut,
        "pg.connect",
        db.system = "postgresql",
        server.address = %target.auth_host(),
        server.port = target.port,
        db.namespace = config.dbname.as_deref().unwrap_or(""),
        sslmode = ?target.ssl_mode,
    )
    .await
}

/// Runs a simple single-column query during startup and returns the first column value.
async fn startup_query_single_value<R: PgRuntime, C>(
    stream: &mut StartupStream<R>,
    config: &Config<C>,
    sql: &str,
) -> Result<Option<Vec<u8>>, Error> {
    let mut buf = BytesMut::new();
    frontend::query(sql, &mut buf).map_err(Error::encode)?;
    stream.send(&buf).await?;

    let mut value = None;
    loop {
        match stream.next().await? {
            Message::DataRow(body) => {
                let mut ranges = body.ranges();
                if let Some(Some(range)) = ranges.next().map_err(Error::parse)? {
                    value = Some(body.buffer()[range].to_vec());
                }
            }
            Message::NoticeResponse(body) => {
                let notice = DbError::parse(&mut body.fields()).map_err(Error::parse)?;
                config.effective_notice_handler()(notice);
            }
            Message::ParameterStatus(_)
            | Message::RowDescription(_)
            | Message::CommandComplete(_) => {}
            Message::ReadyForQuery(_) => break,
            Message::ErrorResponse(body) => return Err(Error::db(body)),
            _ => return Err(Error::unexpected_message()),
        }
    }
    Ok(value)
}

/// Verifies `target_session_attrs` (`read-write`, `read-only`, `primary`, `standby`),
/// using startup `ParameterStatus` values when reported (PG 14+) and falling back to
/// `SHOW transaction_read_only` / `SELECT pg_catalog.pg_is_in_recovery()` otherwise.
async fn check_session_attrs<R: PgRuntime, C>(
    stream: &mut StartupStream<R>,
    config: &Config<C>,
    startup: &Startup,
    required: TargetSessionAttrs,
) -> Result<(), Error> {
    match required {
        TargetSessionAttrs::Any => Ok(()),
        TargetSessionAttrs::ReadWrite | TargetSessionAttrs::ReadOnly => {
            let is_read_only = match (
                startup.parameters.get("default_transaction_read_only"),
                startup.parameters.get("in_hot_standby"),
            ) {
                (Some(dro), Some(ihs)) => dro == "on" || ihs == "on",
                _ => {
                    let val =
                        startup_query_single_value(stream, config, "SHOW transaction_read_only")
                            .await?;
                    match val.as_deref() {
                        Some(b"on") => true,
                        Some(b"off") => false,
                        Some(_) => false,
                        None => return Err(Error::unexpected_message()),
                    }
                }
            };

            let refused = match (is_read_only, required) {
                (true, TargetSessionAttrs::ReadWrite) => Some("database does not allow writes"),
                (false, TargetSessionAttrs::ReadOnly) => Some("database is not read only"),
                _ => None,
            };
            match refused {
                Some(reason) => Err(Error::connect(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    reason,
                ))),
                None => Ok(()),
            }
        }
        TargetSessionAttrs::Primary
        | TargetSessionAttrs::Standby
        | TargetSessionAttrs::PreferStandby => {
            let in_recovery = match startup.parameters.get("in_hot_standby").map(String::as_str) {
                Some("on") => true,
                Some("off") => false,
                _ => {
                    let val = startup_query_single_value(
                        stream,
                        config,
                        "SELECT pg_catalog.pg_is_in_recovery()",
                    )
                    .await?;
                    match val.as_deref() {
                        Some(bytes) => bytes.starts_with(b"t"),
                        None => return Err(Error::unexpected_message()),
                    }
                }
            };

            let refused = match (in_recovery, required) {
                (true, TargetSessionAttrs::Primary) => {
                    Some("server is not a primary (in recovery)")
                }
                (false, TargetSessionAttrs::Standby | TargetSessionAttrs::PreferStandby) => {
                    Some("server is not a standby")
                }
                _ => None,
            };
            match refused {
                Some(reason) => Err(Error::connect(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    reason,
                ))),
                None => Ok(()),
            }
        }
    }
}

struct StartupStream<R: PgRuntime> {
    inner: Transport<R>,
    read: BytesMut,
}

impl<R: PgRuntime> StartupStream<R> {
    async fn send(&mut self, buf: &[u8]) -> Result<(), Error> {
        self.inner.write_all(buf).await.map_err(Error::io)?;
        // TLS holds data back until flushed.
        self.inner.flush().await.map_err(Error::io)
    }

    async fn next(&mut self) -> Result<Message, Error> {
        let mut chunk = [0u8; 4096];
        loop {
            if let Some(message) = Message::parse(&mut self.read).map_err(Error::parse)? {
                return Ok(message);
            }
            let read = self.inner.read(&mut chunk).await.map_err(Error::io)?;
            if read == 0 {
                return Err(Error::closed());
            }
            self.read.extend_from_slice(&chunk[..read]);
        }
    }
}

async fn send_startup<R: PgRuntime, C>(
    stream: &mut StartupStream<R>,
    config: &Config<C>,
    user: &str,
) -> Result<(), Error> {
    let statement_timeout = config
        .statement_timeout
        .map(|d| crate::config::duration_to_pg_millis(d).to_string());
    let lock_timeout = config
        .lock_timeout
        .map(|d| crate::config::duration_to_pg_millis(d).to_string());
    let idle_in_tx_timeout = config
        .idle_in_transaction_session_timeout
        .map(|d| crate::config::duration_to_pg_millis(d).to_string());
    let idle_session_timeout = config
        .idle_session_timeout
        .map(|d| crate::config::duration_to_pg_millis(d).to_string());

    let mut params = vec![
        ("client_encoding", config.effective_client_encoding()),
        ("user", user),
    ];
    if let Some(dbname) = &config.dbname {
        params.push(("database", dbname));
    }
    if let Some(options) = &config.options {
        params.push(("options", options));
    }
    if let Some(application_name) = config.effective_application_name() {
        params.push(("application_name", application_name));
    }
    if let Some(replication) = config
        .replication
        .and_then(ReplicationMode::as_startup_value)
    {
        params.push(("replication", replication));
    }
    if let Some(timeout) = &statement_timeout {
        params.push(("statement_timeout", timeout));
    }
    if let Some(timeout) = &lock_timeout {
        params.push(("lock_timeout", timeout));
    }
    if let Some(timeout) = &idle_in_tx_timeout {
        params.push(("idle_in_transaction_session_timeout", timeout));
    }
    if let Some(timeout) = &idle_session_timeout {
        params.push(("idle_session_timeout", timeout));
    }

    let mut buf = BytesMut::new();
    frontend::startup_message(params, &mut buf).map_err(Error::encode)?;
    stream.send(&buf).await
}

async fn authenticate<R: PgRuntime, C>(
    runtime: &R,
    stream: &mut StartupStream<R>,
    target: &SocketTarget,
    config: &Config<C>,
    user: &str,
) -> Result<(), Error> {
    let auth_host = target.auth_host();
    let ctx = AuthContext {
        host: auth_host.as_ref(),
        port: target.port,
        user,
        dbname: config.dbname.as_deref(),
    };

    match stream.next().await? {
        Message::AuthenticationOk => {
            check_require_auth(config, RequireAuthMethod::None, "no authentication")?;
            can_skip_channel_binding(config)?;
            return Ok(());
        }
        Message::AuthenticationCleartextPassword => {
            check_require_auth(config, RequireAuthMethod::Password, "password")?;
            can_skip_channel_binding(config)?;
            let pwd = config.resolve_password(&ctx)?;
            send_password(stream, &pwd).await?;
        }
        Message::AuthenticationMd5Password(body) => {
            check_require_auth(config, RequireAuthMethod::Md5, "md5")?;
            can_skip_channel_binding(config)?;
            let pwd = config.resolve_password(&ctx)?;
            let hash = authentication::md5_hash(user.as_bytes(), &pwd, body.salt());
            send_password(stream, hash.as_bytes()).await?;
        }
        Message::AuthenticationSasl(body) => {
            if let Some(ref req) = config.require_auth
                && !req.allows_any_sasl()
            {
                return Err(Error::authentication(
                    format!(
                        "authentication method requirement \"{req}\" failed: server requested SASL authentication"
                    )
                    .into(),
                ));
            }
            if authenticate_sasl(stream, body, config, &ctx).await? {
                // Mechanism (such as OAUTHBEARER) already consumed `AuthenticationOk`.
                return Ok(());
            }
        }
        Message::AuthenticationGss => {
            check_require_auth(config, RequireAuthMethod::Gss, "gss")?;
            can_skip_channel_binding(config)?;
            authenticate_gss(runtime, stream, target, config).await?;
        }
        Message::AuthenticationKerberosV5
        | Message::AuthenticationScmCredential
        | Message::AuthenticationSspi => {
            return Err(Error::authentication(
                "unsupported authentication method".into(),
            ));
        }
        Message::ErrorResponse(body) => return Err(Error::db(body)),
        _ => return Err(Error::unexpected_message()),
    }

    match stream.next().await? {
        Message::AuthenticationOk => Ok(()),
        Message::ErrorResponse(body) => Err(Error::db(body)),
        _ => Err(Error::unexpected_message()),
    }
}

fn check_require_auth<C>(
    config: &Config<C>,
    method: RequireAuthMethod,
    description: &str,
) -> Result<(), Error> {
    if let Some(req) = &config.require_auth
        && !req.allows(method)
    {
        return Err(Error::authentication(
            format!(
                "authentication method requirement \"{req}\" failed: server requested {description}"
            )
            .into(),
        ));
    }
    Ok(())
}

fn can_skip_channel_binding<C>(config: &Config<C>) -> Result<(), Error> {
    match config.channel_binding {
        ChannelBinding::Disable | ChannelBinding::Prefer => Ok(()),
        ChannelBinding::Require => Err(Error::authentication(
            "server did not use channel binding".into(),
        )),
    }
}

async fn send_password<R: PgRuntime>(
    stream: &mut StartupStream<R>,
    password: &[u8],
) -> Result<(), Error> {
    let mut buf = BytesMut::new();
    frontend::password_message(password, &mut buf).map_err(Error::encode)?;
    stream.send(&buf).await
}

/// Runs a SASL exchange. Returns `Ok(true)` if the mechanism already consumed the
/// terminating `AuthenticationOk` (as PG 18 `OAUTHBEARER` does), or `Ok(false)` when
/// the caller should read `AuthenticationOk` next (as SCRAM does).
async fn authenticate_sasl<R: PgRuntime, C>(
    stream: &mut StartupStream<R>,
    body: AuthenticationSaslBody,
    config: &Config<C>,
    ctx: &AuthContext<'_>,
) -> Result<bool, Error> {
    let mut has_scram = false;
    let mut has_scram_plus = false;
    let mut has_oauthbearer = false;
    let mut mechanisms = body.mechanisms();
    while let Some(mechanism) = mechanisms.next().map_err(Error::parse)? {
        match mechanism {
            sasl::SCRAM_SHA_256 => has_scram = true,
            sasl::SCRAM_SHA_256_PLUS => has_scram_plus = true,
            OAUTHBEARER => has_oauthbearer = true,
            _ => {}
        }
    }

    let prefer_oauth =
        has_oauthbearer && (config.has_oauth_token_provider() || (!has_scram && !has_scram_plus));
    if prefer_oauth {
        check_require_auth(config, RequireAuthMethod::OAuth, OAUTHBEARER)?;
        can_skip_channel_binding(config)?;
        authenticate_oauthbearer(stream, config, ctx).await?;
        return Ok(true);
    }

    if !has_scram_plus && !has_scram {
        return Err(Error::authentication("unsupported SASL mechanism".into()));
    }

    check_require_auth(config, RequireAuthMethod::ScramSha256, sasl::SCRAM_SHA_256)?;

    let binding = stream
        .inner
        .channel_binding()
        .filter(|_| config.channel_binding != ChannelBinding::Disable);

    let (binding, mechanism) = if has_scram_plus {
        match binding {
            Some(binding) => (binding, sasl::SCRAM_SHA_256_PLUS),
            None => (sasl::ChannelBinding::unsupported(), sasl::SCRAM_SHA_256),
        }
    } else {
        match binding {
            Some(_) => (sasl::ChannelBinding::unrequested(), sasl::SCRAM_SHA_256),
            None => (sasl::ChannelBinding::unsupported(), sasl::SCRAM_SHA_256),
        }
    };

    if mechanism != sasl::SCRAM_SHA_256_PLUS {
        can_skip_channel_binding(config)?;
    }

    let password = config.resolve_password(ctx)?;
    let mut scram = ScramSha256::new(&password, binding);

    let mut buf = BytesMut::new();
    frontend::sasl_initial_response(mechanism, scram.message(), &mut buf).map_err(Error::encode)?;
    stream.send(&buf).await?;

    let body = match stream.next().await? {
        Message::AuthenticationSaslContinue(body) => body,
        Message::ErrorResponse(body) => return Err(Error::db(body)),
        _ => return Err(Error::unexpected_message()),
    };
    scram
        .update(body.data())
        .map_err(|e| Error::authentication(e.into()))?;

    let mut buf = BytesMut::new();
    frontend::sasl_response(scram.message(), &mut buf).map_err(Error::encode)?;
    stream.send(&buf).await?;

    let body = match stream.next().await? {
        Message::AuthenticationSaslFinal(body) => body,
        Message::ErrorResponse(body) => return Err(Error::db(body)),
        _ => return Err(Error::unexpected_message()),
    };
    scram
        .finish(body.data())
        .map_err(|e| Error::authentication(e.into()))?;
    Ok(false)
}

/// PostgreSQL 18 SASL `OAUTHBEARER` (RFC 7628) exchange.
async fn authenticate_oauthbearer<R: PgRuntime, C>(
    stream: &mut StartupStream<R>,
    config: &Config<C>,
    ctx: &AuthContext<'_>,
) -> Result<(), Error> {
    let token = config.resolve_oauth_token(ctx)?;
    let initial = encode_oauthbearer_initial(&token)?;

    let mut buf = BytesMut::new();
    frontend::sasl_initial_response(OAUTHBEARER, &initial, &mut buf).map_err(Error::encode)?;
    stream.send(&buf).await?;

    match stream.next().await? {
        Message::AuthenticationOk => Ok(()),
        Message::AuthenticationSaslContinue(body) => {
            // RFC 7628 §3.2.3 & PG 18 `fe-auth-oauth.c`: server returned a JSON error
            // challenge. Send the required `\x01` dummy response and await the server's
            // FATAL `ErrorResponse`.
            let challenge = String::from_utf8_lossy(body.data()).into_owned();
            let mut ack = BytesMut::new();
            frontend::sasl_response(b"\x01", &mut ack).map_err(Error::encode)?;
            stream.send(&ack).await?;

            match stream.next().await? {
                Message::ErrorResponse(err) => Err(Error::db(err)),
                _ => Err(Error::authentication(
                    format!("OAUTHBEARER server rejected token ({challenge}) and failed to send ErrorResponse").into(),
                )),
            }
        }
        Message::AuthenticationSaslFinal(_) => Err(Error::authentication(
            "server sent unexpected AuthenticationSaslFinal for OAUTHBEARER".into(),
        )),
        Message::ErrorResponse(body) => Err(Error::db(body)),
        _ => Err(Error::unexpected_message()),
    }
}

#[cfg(feature = "gssapi")]
async fn authenticate_gss<R: PgRuntime, C>(
    runtime: &R,
    stream: &mut StartupStream<R>,
    target: &SocketTarget,
    config: &Config<C>,
) -> Result<(), Error> {
    let gss_cfg = config.get_gssapi().ok_or_else(|| {
        Error::config(
            "GSSAPI authentication requested by server but no GssapiConfig configured".into(),
        )
    })?;
    let peer_host = gss_cfg
        .target_host_override
        .as_deref()
        .or(target.hostname.as_deref())
        .ok_or_else(|| {
            Error::config(
                "GSSAPI authentication requires a target hostname or GssapiConfig::with_target_host"
                    .into(),
            )
        })?;
    let default_service = config.get_krbsrvname().unwrap_or("postgres");
    let timeout = config
        .connect_timeout
        .unwrap_or(crate::auth::gssapi::DEFAULT_KDC_TIMEOUT);
    let kdc = crate::auth::gssapi::PgKdcTransport::new(runtime, timeout);

    let (mut initiator, init_token) =
        kerberos_gss::GssapiInitiator::start(&kdc, gss_cfg, default_service, peer_host, timeout)
            .await
            .map_err(|e| Error::authentication(Box::new(e)))?;

    let mut buf = BytesMut::new();
    // PostgreSQL `GSSResponse` uses tag `p` + length + raw GSS token bytes (no NUL).
    frontend::sasl_response(&init_token, &mut buf).map_err(Error::encode)?;
    stream.send(&buf).await?;

    match stream.next().await? {
        Message::AuthenticationGssContinue(body) => {
            initiator
                .verify_server_ap_rep(body.data())
                .map_err(|e| Error::authentication(Box::new(e)))?;
            Ok(())
        }
        Message::AuthenticationOk => Err(Error::authentication(
            "server completed GSSAPI without mutual authentication token".into(),
        )),
        Message::ErrorResponse(body) => Err(Error::db(body)),
        _ => Err(Error::unexpected_message()),
    }
}

#[cfg(not(feature = "gssapi"))]
async fn authenticate_gss<R: PgRuntime, C>(
    _runtime: &R,
    _stream: &mut StartupStream<R>,
    _target: &SocketTarget,
    _config: &Config<C>,
) -> Result<(), Error> {
    Err(Error::authentication(
        "GSSAPI authentication requires the `gssapi` crate feature".into(),
    ))
}

async fn read_info<R: PgRuntime, C>(
    stream: &mut StartupStream<R>,
    config: &Config<C>,
) -> Result<Startup, Error> {
    let mut startup = Startup {
        parameters: HashMap::new(),
        process_id: 0,
        secret_key: 0,
    };

    loop {
        match stream.next().await? {
            Message::BackendKeyData(body) => {
                startup.process_id = body.process_id();
                startup.secret_key = body.secret_key();
            }
            Message::ParameterStatus(body) => {
                startup.parameters.insert(
                    body.name().map_err(Error::parse)?.to_string(),
                    body.value().map_err(Error::parse)?.to_string(),
                );
            }
            Message::NoticeResponse(body) => {
                let notice = DbError::parse(&mut body.fields()).map_err(Error::parse)?;
                config.effective_notice_handler()(notice);
            }
            Message::ReadyForQuery(_) => return Ok(startup),
            Message::ErrorResponse(body) => return Err(Error::db(body)),
            _ => return Err(Error::unexpected_message()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conn::scripted::{ScriptHandle, ScriptedRuntime, pair};
    use futures_lite::future::block_on;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn framed(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + body.len());
        out.push(tag);
        out.extend_from_slice(&((body.len() + 4) as i32).to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    fn auth_ok() -> Vec<u8> {
        framed(b'R', &0i32.to_be_bytes())
    }

    fn auth_cleartext() -> Vec<u8> {
        framed(b'R', &3i32.to_be_bytes())
    }

    fn auth_md5() -> Vec<u8> {
        let mut body = 5i32.to_be_bytes().to_vec();
        body.extend_from_slice(&[1, 2, 3, 4]);
        framed(b'R', &body)
    }

    fn auth_gss() -> Vec<u8> {
        framed(b'R', &7i32.to_be_bytes())
    }

    fn auth_sasl(mechs: &[&str]) -> Vec<u8> {
        let mut body = 10i32.to_be_bytes().to_vec();
        for m in mechs {
            body.extend_from_slice(m.as_bytes());
            body.push(0);
        }
        body.push(0);
        framed(b'R', &body)
    }

    fn auth_sasl_continue(data: &[u8]) -> Vec<u8> {
        let mut body = 11i32.to_be_bytes().to_vec();
        body.extend_from_slice(data);
        framed(b'R', &body)
    }

    fn auth_sasl_final(data: &[u8]) -> Vec<u8> {
        let mut body = 12i32.to_be_bytes().to_vec();
        body.extend_from_slice(data);
        framed(b'R', &body)
    }

    fn error_response(code: &str) -> Vec<u8> {
        let mut body = Vec::new();
        for (field, val) in [
            (b'S', "FATAL"),
            (b'V', "FATAL"),
            (b'C', code),
            (b'M', "denied"),
        ] {
            body.push(field);
            body.extend_from_slice(val.as_bytes());
            body.push(0);
        }
        body.push(0);
        framed(b'E', &body)
    }

    fn run_auth(config: &Config, server_bytes: &[u8]) -> (Result<(), Error>, ScriptHandle) {
        let (stream, server) = pair();
        server.push_silently(server_bytes);
        let runtime = ScriptedRuntime(server.clone());
        let target = SocketTarget::new(
            Addr::Tcp("127.0.0.1:5432".parse().unwrap()),
            Some("mydb.rds.amazonaws.com"),
            5432,
            config,
        );
        let mut startup_stream = StartupStream {
            inner: Transport::Tcp(stream),
            read: BytesMut::new(),
        };
        let user = config.get_user().unwrap_or("alice");
        let res = block_on(authenticate(
            &runtime,
            &mut startup_stream,
            &target,
            config,
            user,
        ));
        (res, server)
    }

    #[test]
    fn require_auth_prevents_downgrade_and_blocks_trust() {
        let called = Arc::new(AtomicBool::new(false));
        let called_clone = called.clone();
        let mut cfg: Config = "user=alice require_auth=scram-sha-256".parse().unwrap();
        cfg.password_provider(move |_| {
            called_clone.store(true, Ordering::SeqCst);
            Ok(b"secret".to_vec())
        });

        // Trust (`AuthenticationOk`) rejected when `require_auth=scram-sha-256`.
        let (res, _) = run_auth(&cfg, &auth_ok());
        assert!(res.is_err());

        // Cleartext rejected BEFORE invoking password provider or writing bytes.
        let (res, server) = run_auth(&cfg, &auth_cleartext());
        assert!(res.is_err());
        assert!(!called.load(Ordering::SeqCst));
        assert!(server.written().is_empty());

        // Negative denylist rejects md5 before writing bytes.
        let cfg_neg: Config = "user=alice password=pw require_auth=!password,!md5,!none"
            .parse()
            .unwrap();
        let (res, server) = run_auth(&cfg_neg, &auth_md5());
        assert!(res.is_err());
        assert!(server.written().is_empty());

        // Explicit `require_auth=none` permits trust auth.
        let cfg_none: Config = "user=alice require_auth=none".parse().unwrap();
        let (res, _) = run_auth(&cfg_none, &auth_ok());
        assert!(res.is_ok());
    }

    #[test]
    fn dynamic_password_provider_receives_context_and_overrides_static() {
        let mut cfg: Config = "user=iam_user dbname=prod password=stale".parse().unwrap();
        cfg.password_provider(|ctx| {
            assert_eq!(ctx.host, "mydb.rds.amazonaws.com");
            assert_eq!(ctx.port, 5432);
            assert_eq!(ctx.user, "iam_user");
            assert_eq!(ctx.dbname, Some("prod"));
            Ok(b"fresh-token-123".to_vec())
        });

        let mut bytes = auth_cleartext();
        bytes.extend_from_slice(&auth_ok());
        let (res, server) = run_auth(&cfg, &bytes);
        assert!(res.is_ok());

        let written = server.written();
        assert_eq!(written[0], b'p');
        assert!(written.windows(15).any(|w| w == b"fresh-token-123"));
    }

    #[test]
    fn oauthbearer_success_and_error_flows_match_pg18_rfc7628() {
        let mut cfg: Config = "user=oidc_user require_auth=oauth".parse().unwrap();
        cfg.oauth_token_provider(|ctx| {
            assert_eq!(ctx.user, "oidc_user");
            Ok(String::from("my-jwt-token"))
        });

        // Success: AuthenticationSasl(["OAUTHBEARER"]) -> AuthenticationOk.
        let mut bytes = auth_sasl(&["OAUTHBEARER"]);
        bytes.extend_from_slice(&auth_ok());
        let (res, server) = run_auth(&cfg, &bytes);
        assert!(res.is_ok());
        let expected_payload = b"n,,\x01auth=Bearer my-jwt-token\x01\x01";
        let written = server.written();
        assert_eq!(written[0], b'p');
        assert!(
            written
                .windows(expected_payload.len())
                .any(|w| w == expected_payload)
        );

        // Error challenge: AuthenticationSaslContinue -> client sends `\x01` -> ErrorResponse.
        let mut err_bytes = auth_sasl(&["OAUTHBEARER"]);
        err_bytes.extend_from_slice(&auth_sasl_continue(br#"{"status":"invalid_token"}"#));
        err_bytes.extend_from_slice(&error_response("28P01"));
        let (res, server) = run_auth(&cfg, &err_bytes);
        let err = res.unwrap_err();
        assert_eq!(err.code(), Some(&crate::SqlState::INVALID_PASSWORD));
        let written = server.written();
        assert!(written.ends_with(&[b'p', 0, 0, 0, 5, 0x01]));

        // Unexpected AuthenticationSaslFinal on OAUTHBEARER must be rejected.
        let mut bad_final = auth_sasl(&["OAUTHBEARER"]);
        bad_final.extend_from_slice(&auth_sasl_final(b"unexpected"));
        let (res, _) = run_auth(&cfg, &bad_final);
        assert!(res.is_err());

        // `channel_binding=require` rejects OAUTHBEARER before sending the token.
        let mut cb_cfg: Config = "user=oidc_user channel_binding=require".parse().unwrap();
        cb_cfg.oauth_token_provider(|_| Ok(String::from("should-not-be-sent")));
        let (res, server) = run_auth(&cb_cfg, &auth_sasl(&["OAUTHBEARER"]));
        assert!(res.is_err());
        assert!(server.written().is_empty());

        // `require_auth=scram-sha-256` rejects OAUTHBEARER-only server.
        let mut scram_only: Config = "user=oidc_user require_auth=scram-sha-256".parse().unwrap();
        scram_only.oauth_token_provider(|_| Ok(String::from("should-not-be-sent")));
        let (res, server) = run_auth(&scram_only, &auth_sasl(&["OAUTHBEARER"]));
        assert!(res.is_err());
        assert!(server.written().is_empty());
    }

    #[cfg(feature = "cloud-auth")]
    #[test]
    fn cloud_auth_rds_iam_and_oidc_readers_integrate_into_startup() {
        let mut rds_cfg: Config = "user=iam_user".parse().unwrap();
        rds_cfg.aws_rds_iam_auth("us-east-1", || {
            Ok(crate::auth::AwsCredentials::new(
                "AKIAIOSFODNN7EXAMPLE",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            ))
        });

        let mut bytes = auth_cleartext();
        bytes.extend_from_slice(&auth_ok());
        let (res, server) = run_auth(&rds_cfg, &bytes);
        assert!(res.is_ok());
        let raw = server.written();
        let written = String::from_utf8_lossy(&raw);
        assert!(written.contains("mydb.rds.amazonaws.com:5432/?Action=connect&DBUser=iam_user"));
        assert!(written.contains("X-Amz-Signature="));

        let mut oidc_cfg: Config = "user=oidc_user require_auth=oauth".parse().unwrap();
        oidc_cfg.oidc_token_reader(|| Ok(crate::auth::OAuthToken::new("oidc-token-xyz")));
        let mut oauth_bytes = auth_sasl(&["OAUTHBEARER"]);
        oauth_bytes.extend_from_slice(&auth_ok());
        let (res, server) = run_auth(&oidc_cfg, &oauth_bytes);
        assert!(res.is_ok());
        assert!(String::from_utf8_lossy(&server.written()).contains("auth=Bearer oidc-token-xyz"));
    }

    #[cfg(feature = "gssapi")]
    #[test]
    fn gssapi_enforces_require_auth_and_missing_config() {
        let cfg_denied: Config = "user=alice require_auth=!gss".parse().unwrap();
        let (res, server) = run_auth(&cfg_denied, &auth_gss());
        assert!(res.is_err());
        assert!(server.written().is_empty());

        let cfg_missing: Config = "user=alice require_auth=gss".parse().unwrap();
        let (res, server) = run_auth(&cfg_missing, &auth_gss());
        assert!(res.is_err());
        assert!(server.written().is_empty());
    }

    #[cfg(not(feature = "gssapi"))]
    #[test]
    fn gssapi_without_feature_returns_clear_error() {
        let cfg: Config = "user=alice".parse().unwrap();
        let (res, server) = run_auth(&cfg, &auth_gss());
        let err = res.unwrap_err();
        assert!(err.to_string().contains("gssapi"));
        assert!(server.written().is_empty());
    }

    #[test]
    fn startup_sends_fallback_app_name_client_encoding_and_replication() {
        let cfg: Config =
            "user=alice fallback_application_name=fb-app client_encoding=UTF-8 replication=database"
                .parse()
                .unwrap();
        let (stream, server) = pair();
        let mut startup_stream = StartupStream {
            inner: Transport::<ScriptedRuntime>::Tcp(stream),
            read: BytesMut::new(),
        };
        block_on(send_startup(&mut startup_stream, &cfg, "alice")).unwrap();
        let raw = server.written();
        let text = String::from_utf8_lossy(&raw);
        assert!(text.contains("client_encoding\0UTF8\0"));
        assert!(text.contains("application_name\0fb-app\0"));
        assert!(text.contains("replication\0database\0"));
    }

    #[test]
    fn validate_startup_options_rejects_unsupported_gssenc_and_protocol() {
        let gss_req: Config = "host=localhost gssencmode=require".parse().unwrap();
        assert!(validate_startup_options(&gss_req).is_err());

        let proto_32: Config = "host=localhost min_protocol_version=3.2".parse().unwrap();
        assert!(validate_startup_options(&proto_32).is_err());

        let proto_ok: Config =
            "host=localhost min_protocol_version=3.0 max_protocol_version=latest gssencmode=prefer"
                .parse()
                .unwrap();
        assert!(validate_startup_options(&proto_ok).is_ok());
    }

    #[test]
    fn check_session_attrs_handles_primary_and_standby_via_param_status_and_query() {
        let cfg: Config = "user=alice".parse().unwrap();
        let mut primary_startup = Startup {
            parameters: HashMap::from([("in_hot_standby".into(), "off".into())]),
            process_id: 1,
            secret_key: 2,
        };
        let (stream, server) = pair();
        let mut s = StartupStream {
            inner: Transport::<ScriptedRuntime>::Tcp(stream),
            read: BytesMut::new(),
        };
        // Uses startup parameter with zero extra round trip.
        block_on(check_session_attrs(
            &mut s,
            &cfg,
            &primary_startup,
            TargetSessionAttrs::Primary,
        ))
        .unwrap();
        assert!(server.written().is_empty());
        assert!(
            block_on(check_session_attrs(
                &mut s,
                &cfg,
                &primary_startup,
                TargetSessionAttrs::Standby
            ))
            .is_err()
        );

        // Standby parameter accepted for Standby, rejected for Primary.
        primary_startup
            .parameters
            .insert("in_hot_standby".into(), "on".into());
        block_on(check_session_attrs(
            &mut s,
            &cfg,
            &primary_startup,
            TargetSessionAttrs::Standby,
        ))
        .unwrap();
        assert!(
            block_on(check_session_attrs(
                &mut s,
                &cfg,
                &primary_startup,
                TargetSessionAttrs::Primary
            ))
            .is_err()
        );

        // Fallback to `SELECT pg_catalog.pg_is_in_recovery()` when `in_hot_standby` is absent.
        let empty_startup = Startup {
            parameters: HashMap::new(),
            process_id: 1,
            secret_key: 2,
        };
        let (stream2, server2) = pair();
        // DataRow with 1 column = "t", CommandComplete, ReadyForQuery('I')
        let mut resp = Vec::new();
        let mut row_body = Vec::new();
        row_body.extend_from_slice(&1i16.to_be_bytes());
        row_body.extend_from_slice(&1i32.to_be_bytes());
        row_body.push(b't');
        resp.extend_from_slice(&framed(b'D', &row_body));
        resp.extend_from_slice(&framed(b'C', b"SELECT 1\0"));
        resp.extend_from_slice(&framed(b'Z', b"I"));
        server2.push_silently(&resp);
        let mut s2 = StartupStream {
            inner: Transport::<ScriptedRuntime>::Tcp(stream2),
            read: BytesMut::new(),
        };
        block_on(check_session_attrs(
            &mut s2,
            &cfg,
            &empty_startup,
            TargetSessionAttrs::Standby,
        ))
        .unwrap();
        assert!(
            String::from_utf8_lossy(&server2.written())
                .contains("SELECT pg_catalog.pg_is_in_recovery()")
        );
    }

    #[test]
    fn startup_sends_typed_session_timeouts_with_subms_rounding_and_zero_disable() {
        let (stream, server) = pair();
        let mut cfg = Config::<()>::new();
        cfg.user("alice")
            .statement_timeout(Duration::from_micros(250))
            .lock_timeout(Duration::ZERO)
            .idle_in_transaction_session_timeout(Duration::from_secs(15))
            .idle_session_timeout(Duration::MAX);

        let mut s = StartupStream {
            inner: Transport::<ScriptedRuntime>::Tcp(stream),
            read: BytesMut::new(),
        };
        block_on(send_startup(&mut s, &cfg, "alice")).unwrap();

        let written = server.written();
        let contains = |needle: &[u8]| written.windows(needle.len()).any(|w| w == needle);
        assert!(contains(b"statement_timeout\x001\x00"));
        assert!(contains(b"lock_timeout\x000\x00"));
        assert!(contains(
            b"idle_in_transaction_session_timeout\x0015000\x00"
        ));
        assert!(contains(b"idle_session_timeout\x002147483647\x00"));
    }
}
