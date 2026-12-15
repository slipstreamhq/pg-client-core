//! Authentication policies, dynamic credential/token providers, PG 18 `OAUTHBEARER`,
//! AWS RDS IAM token signing, and pure-Rust Kerberos 5 / GSS-API integration.

use crate::Error;
use std::error;
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

#[cfg(feature = "cloud-auth")]
pub use cloud_auth_core::{AwsCredentials, OAuthToken};
#[cfg(feature = "cloud-auth")]
pub use cloud_auth_sigv4;
#[cfg(feature = "gssapi")]
pub use kerberos_gss::{GssapiConfig, GssapiCredentialsSource};

/// Maximum recommended validity window (15 minutes) for an AWS RDS IAM auth token.
#[cfg(feature = "cloud-auth")]
pub const DEFAULT_RDS_IAM_EXPIRES_SECS: u64 = 900;

/// Context passed to a dynamic password or OAuth token provider when opening a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthContext<'a> {
    /// Target PostgreSQL hostname or IP literal.
    pub host: &'a str,
    /// Target PostgreSQL TCP or Unix socket port.
    pub port: u16,
    /// Effective PostgreSQL username.
    pub user: &'a str,
    /// Configured database name, if any.
    pub dbname: Option<&'a str>,
}

/// Dynamic password provider closure invoked on every new connection attempt.
pub type PasswordProvider = Arc<
    dyn Fn(&AuthContext<'_>) -> Result<Vec<u8>, Box<dyn error::Error + Send + Sync>> + Send + Sync,
>;

/// Dynamic OAuth bearer token provider closure invoked on every PG 18 `OAUTHBEARER`
/// authentication attempt.
pub type OAuthTokenProvider = Arc<
    dyn Fn(&AuthContext<'_>) -> Result<String, Box<dyn error::Error + Send + Sync>> + Send + Sync,
>;

/// Wrapper holding an optional [`PasswordProvider`] so `Config` stays `Clone + PartialEq + Eq`.
#[derive(Clone, Default)]
pub(crate) struct PasswordSlot(pub(crate) Option<PasswordProvider>);

impl PartialEq for PasswordSlot {
    fn eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (None, None) => true,
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

impl Eq for PasswordSlot {}

/// Wrapper holding an optional [`OAuthTokenProvider`] so `Config` stays `Clone + PartialEq + Eq`.
#[derive(Clone, Default)]
pub(crate) struct OAuthTokenSlot(pub(crate) Option<OAuthTokenProvider>);

impl PartialEq for OAuthTokenSlot {
    fn eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (None, None) => true,
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

impl Eq for OAuthTokenSlot {}

/// Wrapper holding an optional [`GssapiConfig`] so `Config` stays `Clone + PartialEq + Eq`.
#[cfg(feature = "gssapi")]
#[derive(Clone, Default)]
pub(crate) struct GssapiSlot(pub(crate) Option<Arc<GssapiConfig>>);

#[cfg(feature = "gssapi")]
impl PartialEq for GssapiSlot {
    fn eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (None, None) => true,
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

#[cfg(feature = "gssapi")]
impl Eq for GssapiSlot {}

/// An individual authentication method recognized by libpq's `require_auth` option.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RequireAuthMethod {
    /// Cleartext password (`password`).
    Password,
    /// MD5-hashed password (`md5`).
    Md5,
    /// GSSAPI / Kerberos 5 (`gss`).
    Gss,
    /// Windows SSPI (`sspi`).
    Sspi,
    /// SASL `SCRAM-SHA-256` or `SCRAM-SHA-256-PLUS` (`scram-sha-256`).
    ScramSha256,
    /// PostgreSQL 18 SASL `OAUTHBEARER` (`oauth`).
    OAuth,
    /// No server authentication challenge, e.g. `trust` or `cert` (`none`).
    None,
}

impl RequireAuthMethod {
    fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Md5 => "md5",
            Self::Gss => "gss",
            Self::Sspi => "sspi",
            Self::ScramSha256 => "scram-sha-256",
            Self::OAuth => "oauth",
            Self::None => "none",
        }
    }

    fn bit(self) -> u8 {
        match self {
            Self::Password => 1 << 0,
            Self::Md5 => 1 << 1,
            Self::Gss => 1 << 2,
            Self::Sspi => 1 << 3,
            Self::ScramSha256 => 1 << 4,
            Self::OAuth => 1 << 5,
            Self::None => 1 << 6,
        }
    }
}

const ALL_METHODS_MASK: u8 = (1 << 7) - 1;

/// Parsed libpq `require_auth` policy restricting which authentication methods a server
/// may request, preventing silent authentication downgrades.
///
/// Follows PostgreSQL 18 libpq syntax:
/// - Positive comma-separated allowlist, e.g. `"scram-sha-256"` or `"scram-sha-256,gss"`.
/// - Negative comma-separated denylist (every item prefixed with `!`), e.g. `"!password,!md5,!none"`.
/// - Mixing positive and negative methods or repeating a method is rejected.
#[derive(Clone, PartialEq, Eq)]
pub struct RequireAuth {
    raw: String,
    allowed_mask: u8,
}

impl RequireAuth {
    /// Parses a libpq `require_auth` specification.
    pub fn parse(spec: &str) -> Result<Self, Error> {
        spec.parse()
    }

    /// Creates a policy allowing only the listed `methods`.
    ///
    /// Returns an error if `methods` is empty or contains duplicates.
    pub fn allow_only(methods: impl IntoIterator<Item = RequireAuthMethod>) -> Result<Self, Error> {
        let mut allowed_mask = 0u8;
        let mut names = Vec::new();
        for method in methods {
            let bit = method.bit();
            if allowed_mask & bit != 0 {
                return Err(Error::config_parse(
                    format!(
                        "require_auth method \"{}\" is specified more than once",
                        method.as_str()
                    )
                    .into(),
                ));
            }
            allowed_mask |= bit;
            names.push(method.as_str());
        }
        if names.is_empty() {
            return Err(Error::config_parse(
                "require_auth must specify at least one method".into(),
            ));
        }
        Ok(Self {
            raw: names.join(","),
            allowed_mask,
        })
    }

    /// Creates a policy allowing all methods except `disallowed`.
    ///
    /// Returns an error if `disallowed` is empty or contains duplicates.
    pub fn disallow(
        disallowed: impl IntoIterator<Item = RequireAuthMethod>,
    ) -> Result<Self, Error> {
        let mut allowed_mask = ALL_METHODS_MASK;
        let mut names = Vec::new();
        for method in disallowed {
            let bit = method.bit();
            if allowed_mask & bit == 0 {
                return Err(Error::config_parse(
                    format!(
                        "require_auth method \"!{}\" is specified more than once",
                        method.as_str()
                    )
                    .into(),
                ));
            }
            allowed_mask &= !bit;
            names.push(format!("!{}", method.as_str()));
        }
        if names.is_empty() {
            return Err(Error::config_parse(
                "require_auth must specify at least one method".into(),
            ));
        }
        Ok(Self {
            raw: names.join(","),
            allowed_mask,
        })
    }

    /// Returns the canonical libpq string representation of this policy.
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Reports whether `method` is permitted by this policy.
    pub fn allows(&self, method: RequireAuthMethod) -> bool {
        self.allowed_mask & method.bit() != 0
    }

    /// Reports whether an unauthenticated connection (`AuthenticationOk` without a prior
    /// challenge, such as `trust` or `cert`) is allowed.
    pub fn allows_unauthenticated(&self) -> bool {
        self.allows(RequireAuthMethod::None)
    }

    /// Reports whether any SASL mechanism (`scram-sha-256` or `oauth`) is allowed.
    pub fn allows_any_sasl(&self) -> bool {
        self.allows(RequireAuthMethod::ScramSha256) || self.allows(RequireAuthMethod::OAuth)
    }
}

impl fmt::Display for RequireAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

impl fmt::Debug for RequireAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("RequireAuth").field(&self.raw).finish()
    }
}

impl FromStr for RequireAuth {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        if s.is_empty() {
            return Err(Error::config_parse(
                "invalid require_auth value: \"\"".into(),
            ));
        }

        let mut negated: Option<bool> = None;
        let mut allowed_mask: u8 = 0;

        for part in s.split(',') {
            let (is_neg, name) = match part.strip_prefix('!') {
                Some(rest) => (true, rest),
                None => (false, part),
            };

            match negated {
                None => {
                    negated = Some(is_neg);
                    allowed_mask = if is_neg { ALL_METHODS_MASK } else { 0 };
                }
                Some(prev) if prev != is_neg => {
                    let msg = if is_neg {
                        format!(
                            "negative require_auth method \"{part}\" cannot be mixed with non-negative methods"
                        )
                    } else {
                        format!(
                            "require_auth method \"{part}\" cannot be mixed with negative methods"
                        )
                    };
                    return Err(Error::config_parse(msg.into()));
                }
                Some(_) => {}
            }

            let method = match name {
                "password" => RequireAuthMethod::Password,
                "md5" => RequireAuthMethod::Md5,
                "gss" => RequireAuthMethod::Gss,
                "sspi" => RequireAuthMethod::Sspi,
                "scram-sha-256" => RequireAuthMethod::ScramSha256,
                "oauth" => RequireAuthMethod::OAuth,
                "none" => RequireAuthMethod::None,
                _ => {
                    return Err(Error::config_parse(
                        format!("invalid require_auth value: \"{name}\"").into(),
                    ));
                }
            };

            let bit = method.bit();
            if is_neg {
                if allowed_mask & bit == 0 {
                    return Err(Error::config_parse(
                        format!("require_auth method \"{part}\" is specified more than once")
                            .into(),
                    ));
                }
                allowed_mask &= !bit;
            } else {
                if allowed_mask & bit != 0 {
                    return Err(Error::config_parse(
                        format!("require_auth method \"{part}\" is specified more than once")
                            .into(),
                    ));
                }
                allowed_mask |= bit;
            }
        }

        Ok(Self {
            raw: s.to_owned(),
            allowed_mask,
        })
    }
}

/// SASL mechanism name for PostgreSQL 18 OAuth 2.0 bearer token authentication (RFC 7628).
pub(crate) const OAUTHBEARER: &str = "OAUTHBEARER";

/// Encodes an RFC 7628 §3.1 `OAUTHBEARER` client initial response matching PostgreSQL 18
/// libpq (`n,,\x01auth=Bearer <token>\x01\x01`).
pub(crate) fn encode_oauthbearer_initial(token: &str) -> Result<Vec<u8>, Error> {
    if token.is_empty() {
        return Err(Error::authentication("OAuth bearer token is empty".into()));
    }
    if token
        .bytes()
        .any(|b| b == 0 || b == 0x01 || b == b'\r' || b == b'\n')
    {
        return Err(Error::authentication(
            "OAuth bearer token contains invalid control characters".into(),
        ));
    }
    let mut out = Vec::with_capacity(14 + token.len());
    out.extend_from_slice(b"n,,\x01auth=Bearer ");
    out.extend_from_slice(token.as_bytes());
    out.extend_from_slice(b"\x01\x01");
    Ok(out)
}

/// Generates an AWS RDS / Aurora IAM Database Authentication token signed with SigV4
/// (`service = "rds-db"`, `Action=connect`) using the current system UTC clock.
///
/// The returned string is passed as the PostgreSQL password over TLS (`sslmode=require`).
/// `expires_secs` defaults to [`DEFAULT_RDS_IAM_EXPIRES_SECS`] (900 seconds, the AWS maximum)
/// when `0` is passed.
#[cfg(feature = "cloud-auth")]
#[must_use]
pub fn build_rds_iam_auth_token(
    hostname: &str,
    port: u16,
    region: &str,
    db_user: &str,
    creds: &cloud_auth_sigv4::SigV4Credentials<'_>,
    expires_secs: u64,
) -> String {
    let unix_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    build_rds_iam_auth_token_at(
        hostname,
        port,
        region,
        db_user,
        creds,
        expires_secs,
        unix_secs,
    )
}

/// Deterministic variant of [`build_rds_iam_auth_token`] using an explicit `unix_secs`
/// UTC timestamp (useful for testing and reproducible verification).
#[cfg(feature = "cloud-auth")]
#[must_use]
pub fn build_rds_iam_auth_token_at(
    hostname: &str,
    port: u16,
    region: &str,
    db_user: &str,
    creds: &cloud_auth_sigv4::SigV4Credentials<'_>,
    expires_secs: u64,
    unix_secs: u64,
) -> String {
    let expires = if expires_secs == 0 {
        DEFAULT_RDS_IAM_EXPIRES_SECS
    } else {
        expires_secs
    };
    let host_port = format!("{hostname}:{port}");
    let (_, amz_date) = cloud_auth_sigv4::unix_secs_to_amz_date(unix_secs);
    let params = cloud_auth_sigv4::SigV4Params {
        region,
        service: "rds-db",
        amz_date: &amz_date,
        normalize_uri_path: true,
        include_payload_hash_header: false,
        omit_session_token_from_signature: false,
    };
    let req = cloud_auth_sigv4::SigV4Request {
        method: "GET",
        path: "/",
        query: vec![
            (String::from("Action"), String::from("connect")),
            (String::from("DBUser"), db_user.to_owned()),
        ],
        headers: vec![(String::from("host"), host_port.clone())],
        body: b"",
        payload_hash_override: None,
        encode_path: false,
    };
    let signed = cloud_auth_sigv4::sign_query(creds, &params, &req, expires);
    format!("{host_port}/?{}", signed.signed_query)
}

#[cfg(feature = "gssapi")]
pub(crate) mod gssapi {
    use crate::runtime::PgRuntime;
    use futures_lite::{AsyncReadExt, AsyncWriteExt, future};
    use std::io;
    use std::time::Duration;

    /// Default timeout per KDC TCP exchange when `connect_timeout` is unset.
    pub(crate) const DEFAULT_KDC_TIMEOUT: Duration = Duration::from_secs(10);

    /// Bridges [`PgRuntime`] to [`kerberos_gss::KdcTransport`] without requiring
    /// `R: Default` (timeouts are enforced directly via `runtime.sleep`).
    pub(crate) struct PgKdcTransport<'a, R: PgRuntime> {
        runtime: &'a R,
        timeout: Duration,
    }

    impl<'a, R: PgRuntime> PgKdcTransport<'a, R> {
        pub(crate) fn new(runtime: &'a R, timeout: Duration) -> Self {
            Self { runtime, timeout }
        }
    }

    impl<R: PgRuntime> kerberos_gss::KdcTransport for PgKdcTransport<'_, R> {
        async fn tcp_framed_exchange(
            &self,
            addr: &str,
            payload: &[u8],
            max_response_bytes: usize,
        ) -> io::Result<Vec<u8>> {
            let (host, port) = parse_host_port(addr)?;
            let payload_len = u32::try_from(payload.len()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "KDC request exceeds u32::MAX")
            })?;

            future::or(
                async move {
                    let addrs = self.runtime.resolve(host, port).await?;
                    let mut last_err = None;
                    let mut stream = None;
                    for sa in addrs {
                        match self.runtime.connect_tcp(sa, None, None).await {
                            Ok(s) => {
                                stream = Some(s);
                                break;
                            }
                            Err(e) => last_err = Some(e),
                        }
                    }
                    let mut stream = stream.ok_or_else(|| {
                        last_err.unwrap_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::AddrNotAvailable,
                                "could not resolve KDC address",
                            )
                        })
                    })?;

                    let mut framed = Vec::with_capacity(4 + payload.len());
                    framed.extend_from_slice(&payload_len.to_be_bytes());
                    framed.extend_from_slice(payload);
                    stream.write_all(&framed).await?;
                    stream.flush().await?;

                    let mut len_buf = [0u8; 4];
                    stream.read_exact(&mut len_buf).await?;
                    let reply_len = u32::from_be_bytes(len_buf) as usize;
                    if reply_len == 0 || reply_len > max_response_bytes {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "KDC TCP response length {reply_len} out of bounds (1..={max_response_bytes})"
                            ),
                        ));
                    }
                    let mut reply = vec![0u8; reply_len];
                    stream.read_exact(&mut reply).await?;
                    Ok(reply)
                },
                async {
                    self.runtime.sleep(self.timeout).await;
                    Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "Kerberos KDC TCP exchange timed out",
                    ))
                },
            )
            .await
        }

        async fn sleep(_dur: Duration) {
            // `tcp_framed_exchange` enforces the exact `self.runtime.sleep(self.timeout)`
            // deadline directly, so this fallback never needs `R: Default`.
            std::future::pending::<()>().await;
        }
    }

    pub(crate) fn parse_host_port(addr: &str) -> io::Result<(&str, u16)> {
        if let Some(rest) = addr.strip_prefix('[') {
            let (host, port_str) = rest.split_once("]:").ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid bracketed KDC address: {addr}"),
                )
            })?;
            let port = port_str.parse::<u16>().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid KDC port in: {addr}"),
                )
            })?;
            return Ok((host, port));
        }

        let (host, port_str) = addr.rsplit_once(':').ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("KDC address missing port: {addr}"),
            )
        })?;
        if host.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("KDC address missing host: {addr}"),
            ));
        }
        let port = port_str.parse::<u16>().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid KDC port in: {addr}"),
            )
        })?;
        Ok((host, port))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn require_auth_parses_positive_and_negative_lists() {
        let p: RequireAuth = "scram-sha-256,gss".parse().unwrap();
        assert!(p.allows(RequireAuthMethod::ScramSha256));
        assert!(p.allows(RequireAuthMethod::Gss));
        assert!(!p.allows(RequireAuthMethod::Password));
        assert!(!p.allows(RequireAuthMethod::Md5));
        assert!(!p.allows_unauthenticated());
        assert!(p.allows_any_sasl());

        let n: RequireAuth = "!password,!md5,!none".parse().unwrap();
        assert!(!n.allows(RequireAuthMethod::Password));
        assert!(!n.allows(RequireAuthMethod::Md5));
        assert!(!n.allows_unauthenticated());
        assert!(n.allows(RequireAuthMethod::ScramSha256));
        assert!(n.allows(RequireAuthMethod::Gss));
        assert!(n.allows(RequireAuthMethod::OAuth));

        let none_only: RequireAuth = "none".parse().unwrap();
        assert!(none_only.allows_unauthenticated());
        assert!(!none_only.allows(RequireAuthMethod::Password));
        assert!(!none_only.allows_any_sasl());

        let oauth_only: RequireAuth = "oauth".parse().unwrap();
        assert!(oauth_only.allows(RequireAuthMethod::OAuth));
        assert!(oauth_only.allows_any_sasl());
        assert!(!oauth_only.allows(RequireAuthMethod::ScramSha256));
    }

    #[test]
    fn require_auth_rejects_mixed_duplicate_and_invalid_values() {
        assert!("".parse::<RequireAuth>().is_err());
        assert!("unknown".parse::<RequireAuth>().is_err());
        assert!("password,!md5".parse::<RequireAuth>().is_err());
        assert!("!password,md5".parse::<RequireAuth>().is_err());
        assert!("password,password".parse::<RequireAuth>().is_err());
        assert!("!none,!none".parse::<RequireAuth>().is_err());
        assert!("scram-sha-256,".parse::<RequireAuth>().is_err());
        assert!(RequireAuth::allow_only([]).is_err());
        assert!(RequireAuth::allow_only([RequireAuthMethod::Gss, RequireAuthMethod::Gss]).is_err());
        assert!(RequireAuth::disallow([]).is_err());
        assert!(RequireAuth::disallow([RequireAuthMethod::Md5, RequireAuthMethod::Md5]).is_err());
    }

    #[test]
    fn oauthbearer_initial_response_matches_rfc7628_and_pg18() {
        let encoded = encode_oauthbearer_initial("eyJhbGciOiJSUzI1NiJ9.payload.sig").unwrap();
        assert_eq!(
            encoded,
            b"n,,\x01auth=Bearer eyJhbGciOiJSUzI1NiJ9.payload.sig\x01\x01"
        );
        assert!(encode_oauthbearer_initial("").is_err());
        assert!(encode_oauthbearer_initial("bad\x01tok").is_err());
        assert!(encode_oauthbearer_initial("bad\ntok").is_err());
        assert!(encode_oauthbearer_initial("bad\0tok").is_err());
    }

    #[cfg(feature = "cloud-auth")]
    #[test]
    fn rds_iam_auth_token_format_and_sigv4_fields() {
        let creds = cloud_auth_sigv4::SigV4Credentials {
            access_key_id: "AKIAIOSFODNN7EXAMPLE",
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            session_token: Some("FwoGZXIvYXdzEBYaDTestSessionToken"),
        };
        let token = build_rds_iam_auth_token_at(
            "mydb.123456789012.us-east-1.rds.amazonaws.com",
            5432,
            "us-east-1",
            "iam_user",
            &creds,
            900,
            1_700_000_000,
        );
        assert!(!token.starts_with("https://"));
        assert!(token.starts_with("mydb.123456789012.us-east-1.rds.amazonaws.com:5432/?"));
        assert!(token.contains("Action=connect"));
        assert!(token.contains("DBUser=iam_user"));
        assert!(token.contains("X-Amz-Algorithm=AWS4-HMAC-SHA256"));
        assert!(token.contains(
            "X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20231114%2Fus-east-1%2Frds-db%2Faws4_request"
        ));
        assert!(token.contains("X-Amz-Date=20231114T221320Z"));
        assert!(token.contains("X-Amz-Expires=900"));
        assert!(token.contains("X-Amz-SignedHeaders=host"));
        assert!(token.contains("X-Amz-Security-Token=FwoGZXIvYXdzEBYaDTestSessionToken"));
        assert!(token.contains("&X-Amz-Signature="));

        // Deterministic: same inputs produce byte-identical signature.
        let token2 = build_rds_iam_auth_token_at(
            "mydb.123456789012.us-east-1.rds.amazonaws.com",
            5432,
            "us-east-1",
            "iam_user",
            &creds,
            0, // 0 defaults to 900
            1_700_000_000,
        );
        assert_eq!(token, token2);
    }

    #[cfg(feature = "gssapi")]
    #[test]
    fn kdc_host_port_parser_handles_ipv4_ipv6_and_hostnames() {
        assert_eq!(
            gssapi::parse_host_port("kdc.example.com:88").unwrap(),
            ("kdc.example.com", 88)
        );
        assert_eq!(
            gssapi::parse_host_port("127.0.0.1:1088").unwrap(),
            ("127.0.0.1", 1088)
        );
        assert_eq!(gssapi::parse_host_port("[::1]:88").unwrap(), ("::1", 88));
        assert!(gssapi::parse_host_port("no-port").is_err());
        assert!(gssapi::parse_host_port(":88").is_err());
        assert!(gssapi::parse_host_port("[::1]").is_err());
    }
}
