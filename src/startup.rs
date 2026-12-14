//! Opening a connection: socket, TLS, startup and authentication.

use crate::config::{
    ChannelBinding, Host, LoadBalanceHosts, SslMode, SslNegotiation, TargetSessionAttrs,
};
use crate::error::DbError;
use crate::keepalive::KeepaliveConfig;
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
    fn new<C>(addr: Addr, hostname: Option<&str>, config: &Config<C>) -> SocketTarget {
        SocketTarget {
            addr,
            hostname: hostname.map(str::to_owned),
            connect_timeout: config.connect_timeout,
            tcp_user_timeout: config.tcp_user_timeout,
            keepalive: config.keepalives.then_some(config.keepalive_config),
            ssl_mode: config.ssl_mode,
            ssl_negotiation: config.ssl_negotiation,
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

/// Connects and authenticates, trying each host in turn.
pub async fn open<R: PgRuntime, C>(
    runtime: &R,
    config: &Config<C>,
    tls: &Tls,
) -> Result<Opened<R>, Error> {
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

    let mut error = None;
    for i in indices {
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
            Some(Host::Unix(_)) | None => None,
        };
        let target = match hostaddr {
            Some(ip) => Host::Tcp(ip.to_string()),
            None => host.cloned().expect("host or hostaddr is present"),
        };

        match open_host(runtime, &target, hostname, port, config, tls).await {
            Ok(opened) => return Ok(opened),
            Err(e) => error = Some(e),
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
                let target = SocketTarget::new(Addr::Tcp(addr), hostname, config);
                match establish(runtime, target, config, tls).await {
                    Ok(opened) => return Ok(opened),
                    Err(e) => last_err = Some(e),
                }
            }
            Err(last_err.expect("addrs is non-empty"))
        }
        #[cfg(unix)]
        Host::Unix(dir) => {
            let path = dir.join(format!(".s.PGSQL.{port}"));
            let target = SocketTarget::new(Addr::Unix(path), hostname, config);
            establish(runtime, target, config, tls).await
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
) -> Result<Opened<R>, Error> {
    with_timeout(runtime, config.connect_timeout, async {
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
        authenticate(&mut stream, config, &user).await?;
        let startup = read_info(&mut stream, config).await?;
        check_session_attrs(&mut stream, config).await?;

        Ok(Opened {
            // Startup is over; allow completion-based runtimes to attach a receive buffer.
            transport: stream.inner.buffer_reads(runtime),
            read_leftover: stream.read,
            startup,
            target: target.clone(),
        })
    })
    .await
}

/// Asks the server whether it allows writes, if the configuration cares.
async fn check_session_attrs<R: PgRuntime, C>(
    stream: &mut StartupStream<R>,
    config: &Config<C>,
) -> Result<(), Error> {
    if config.target_session_attrs == TargetSessionAttrs::Any {
        return Ok(());
    }

    let mut buf = BytesMut::new();
    frontend::query("SHOW transaction_read_only", &mut buf).map_err(Error::encode)?;
    stream.send(&buf).await?;

    let mut read_only = None;
    loop {
        match stream.next().await? {
            Message::DataRow(body) => {
                let mut ranges = body.ranges();
                if let Some(Some(range)) = ranges.next().map_err(Error::parse)? {
                    read_only = Some(body.buffer()[range].to_vec());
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

    let refused = match (read_only.as_deref(), config.target_session_attrs) {
        (Some(b"on"), TargetSessionAttrs::ReadWrite) => Some("database does not allow writes"),
        (Some(b"off"), TargetSessionAttrs::ReadOnly) => Some("database is not read only"),
        (Some(_), _) => None,
        (None, _) => return Err(Error::unexpected_message()),
    };
    match refused {
        Some(reason) => Err(Error::connect(io::Error::new(
            io::ErrorKind::PermissionDenied,
            reason,
        ))),
        None => Ok(()),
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
    let mut params = vec![("client_encoding", "UTF8"), ("user", user)];
    if let Some(dbname) = &config.dbname {
        params.push(("database", dbname));
    }
    if let Some(options) = &config.options {
        params.push(("options", options));
    }
    if let Some(application_name) = &config.application_name {
        params.push(("application_name", application_name));
    }

    let mut buf = BytesMut::new();
    frontend::startup_message(params, &mut buf).map_err(Error::encode)?;
    stream.send(&buf).await
}

async fn authenticate<R: PgRuntime, C>(
    stream: &mut StartupStream<R>,
    config: &Config<C>,
    user: &str,
) -> Result<(), Error> {
    match stream.next().await? {
        Message::AuthenticationOk => {
            can_skip_channel_binding(config)?;
            return Ok(());
        }
        Message::AuthenticationCleartextPassword => {
            can_skip_channel_binding(config)?;
            send_password(stream, password(config)?).await?;
        }
        Message::AuthenticationMd5Password(body) => {
            can_skip_channel_binding(config)?;
            let hash = authentication::md5_hash(user.as_bytes(), password(config)?, body.salt());
            send_password(stream, hash.as_bytes()).await?;
        }
        Message::AuthenticationSasl(body) => authenticate_sasl(stream, body, config).await?,
        Message::AuthenticationKerberosV5
        | Message::AuthenticationScmCredential
        | Message::AuthenticationGss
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

fn password<C>(config: &Config<C>) -> Result<&[u8], Error> {
    config
        .password
        .as_deref()
        .ok_or_else(|| Error::config("password missing".into()))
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

async fn authenticate_sasl<R: PgRuntime, C>(
    stream: &mut StartupStream<R>,
    body: AuthenticationSaslBody,
    config: &Config<C>,
) -> Result<(), Error> {
    let password = password(config)?;

    let mut has_scram = false;
    let mut has_scram_plus = false;
    let mut mechanisms = body.mechanisms();
    while let Some(mechanism) = mechanisms.next().map_err(Error::parse)? {
        match mechanism {
            sasl::SCRAM_SHA_256 => has_scram = true,
            sasl::SCRAM_SHA_256_PLUS => has_scram_plus = true,
            _ => {}
        }
    }

    let binding = stream
        .inner
        .channel_binding()
        .filter(|_| config.channel_binding != ChannelBinding::Disable);

    let (binding, mechanism) = if has_scram_plus {
        match binding {
            Some(binding) => (binding, sasl::SCRAM_SHA_256_PLUS),
            None => (sasl::ChannelBinding::unsupported(), sasl::SCRAM_SHA_256),
        }
    } else if has_scram {
        match binding {
            Some(_) => (sasl::ChannelBinding::unrequested(), sasl::SCRAM_SHA_256),
            None => (sasl::ChannelBinding::unsupported(), sasl::SCRAM_SHA_256),
        }
    } else {
        return Err(Error::authentication("unsupported SASL mechanism".into()));
    };

    if mechanism != sasl::SCRAM_SHA_256_PLUS {
        can_skip_channel_binding(config)?;
    }

    let mut scram = ScramSha256::new(password, binding);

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
        .map_err(|e| Error::authentication(e.into()))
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
