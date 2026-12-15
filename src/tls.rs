//! TLS negotiation and ergonomic `rustls` connector builders.

use crate::config::{Config, SslMode, SslNegotiation};
use crate::error::Error;
use crate::runtime::PgRuntime;
use crate::transport::Transport;
use bytes::BytesMut;
use futures_lite::{AsyncReadExt, AsyncWriteExt};
use postgres_protocol::message::frontend;

/// Connect without TLS.
#[derive(Debug, Copy, Clone)]
pub struct NoTls;

/// Build a [`RustlsConnector`] automatically from the connection string / [`Config`]
/// (`sslrootcert`, `sslcert`, `sslkey`, `sslcertmode`, `sslsni`,
/// `ssl_min_protocol_version`, `ssl_max_protocol_version`, `sslcrl`, `sslcrldir`,
/// and `sslkeylogfile`).
///
/// Pass `AutoTls` to [`connect`](crate::connect), [`Config::connect`], or
/// [`Pool::new`](crate::Pool::new) so TLS settings embedded in a `DATABASE_URL` or
/// `PGSSL*` environment variables work without manually constructing a
/// [`RustlsConnector`]. For pools, the connector is built once when the pool is created
/// and reused for every connection.
#[cfg(feature = "rustls")]
#[derive(Debug, Copy, Clone)]
pub struct AutoTls;

/// How to secure a connection. Usually built implicitly from [`NoTls`], [`AutoTls`], or a
/// [`RustlsConnector`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Tls {
    /// No TLS.
    None,
    /// TLS through rustls.
    #[cfg(feature = "rustls")]
    Rustls(RustlsConnector),
    /// Build a [`RustlsConnector`] automatically from [`Config`]'s `ssl*` parameters.
    #[cfg(feature = "rustls")]
    Auto,
}

impl Tls {
    pub(crate) fn can_connect(&self) -> bool {
        !matches!(self, Tls::None)
    }

    /// Resolves [`Tls::Auto`] into a concrete [`Tls::Rustls`] (or [`Tls::None`] when
    /// `sslmode=disable`) using `config`'s `ssl*` parameters.
    pub(crate) fn resolve<C>(&self, config: &Config<C>) -> Result<Tls, Error> {
        let _ = config;
        match self {
            Tls::None => Ok(Tls::None),
            #[cfg(feature = "rustls")]
            Tls::Rustls(c) => Ok(Tls::Rustls(c.clone())),
            #[cfg(feature = "rustls")]
            Tls::Auto => {
                if config.ssl_mode == SslMode::Disable {
                    Ok(Tls::None)
                } else {
                    Ok(Tls::Rustls(RustlsConnector::from_config(config)?))
                }
            }
        }
    }
}

impl From<NoTls> for Tls {
    fn from(_: NoTls) -> Tls {
        Tls::None
    }
}

#[cfg(feature = "rustls")]
impl From<AutoTls> for Tls {
    fn from(_: AutoTls) -> Tls {
        Tls::Auto
    }
}

/// Negotiates TLS on a freshly connected socket, following `sslmode` and
/// `sslnegotiation`.
pub async fn negotiate<R: PgRuntime>(
    mut stream: Transport<R>,
    mode: SslMode,
    negotiation: SslNegotiation,
    tls: &Tls,
    server_name: Option<&str>,
) -> Result<Transport<R>, Error> {
    match mode {
        SslMode::Disable => return Ok(stream),
        SslMode::Allow if negotiation == SslNegotiation::Direct => {
            return Err(Error::tls(
                "weak sslmode \"allow\" may not be used with sslnegotiation=direct (use \"require\", \"verify-ca\", or \"verify-full\")"
                    .into(),
            ));
        }
        SslMode::Allow => return Ok(stream),
        SslMode::Prefer if !tls.can_connect() => return Ok(stream),
        m if m.requires_tls() && !tls.can_connect() => {
            return Err(Error::tls(
                "TLS is required by sslmode but no TLS connector was provided".into(),
            ));
        }
        SslMode::Prefer if negotiation == SslNegotiation::Direct => {
            return Err(Error::tls(
                "weak sslmode \"prefer\" may not be used with sslnegotiation=direct (use \"require\", \"verify-ca\", or \"verify-full\")"
                    .into(),
            ));
        }
        _ => {}
    }

    // Postgres never offers TLS over a Unix socket, so don't ask.
    if matches!(stream, Transport::Unix(_)) {
        return if mode.requires_tls() {
            Err(Error::tls(
                "server does not support TLS over Unix sockets".into(),
            ))
        } else {
            Ok(stream)
        };
    }

    if negotiation == SslNegotiation::Postgres {
        let mut buf = BytesMut::new();
        frontend::ssl_request(&mut buf);
        stream.write_all(&buf).await.map_err(Error::io)?;
        stream.flush().await.map_err(Error::io)?;

        // Exactly one byte: anything after it must come through TLS, or a
        // network attacker could inject plaintext ahead of the handshake.
        let mut reply = [0u8; 1];
        stream.read_exact(&mut reply).await.map_err(Error::io)?;

        if reply[0] != b'S' {
            return if mode.requires_tls() {
                Err(Error::tls("server does not support TLS".into()))
            } else {
                Ok(stream)
            };
        }
    }

    let verify_hostname = mode != SslMode::VerifyCa;
    let server_name = match (server_name, verify_hostname) {
        (Some(name), _) => name,
        (None, false) => "localhost",
        (None, true) => {
            return Err(Error::tls("no hostname provided for TLS handshake".into()));
        }
    };

    match tls {
        #[cfg(feature = "rustls")]
        Tls::Rustls(connector) => {
            connector
                .handshake(stream, server_name, verify_hostname)
                .await
        }
        _ => {
            let _ = (server_name, verify_hostname);
            unreachable!("can_connect checked above")
        }
    }
}

#[cfg(feature = "rustls")]
pub use self::rustls_backend::{RustlsConnector, RustlsConnectorBuilder};
#[cfg(feature = "rustls")]
pub use self::rustls_backend::{cert_hash, root_store_from};

#[cfg(feature = "rustls")]
mod rustls_backend {
    use super::*;
    use crate::config::{SslCertMode, SslProtocolVersion};
    use rustls::client::WebPkiServerVerifier;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::{
        CertificateError, ClientConfig, DigitallySignedStruct, KeyLog, RootCertStore,
        SignatureScheme, SupportedProtocolVersion,
    };
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{
        CertificateDer, CertificateRevocationListDer, PrivateKeyDer, ServerName, UnixTime,
    };
    use sha2::{Digest, Sha256, Sha384, Sha512};
    use std::fmt;
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::path::Path;
    use std::sync::{Arc, Mutex};
    use x509_parser::certificate::X509Certificate;
    use x509_parser::prelude::FromDer;
    use x509_parser::signature_algorithm::SignatureAlgorithm;

    /// Appends NSS `SSLKEYLOGFILE` lines to a configured file path (`sslkeylogfile`).
    #[derive(Debug)]
    struct FileKeyLog(Mutex<std::fs::File>);

    impl FileKeyLog {
        fn open(path: &Path) -> Result<Self, Error> {
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map_err(|e| Error::tls(Box::new(e)))?;
            Ok(Self(Mutex::new(file)))
        }
    }

    impl KeyLog for FileKeyLog {
        fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
            fn hex(bytes: &[u8]) -> String {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                let mut out = String::with_capacity(bytes.len() * 2);
                for &b in bytes {
                    out.push(HEX[(b >> 4) as usize] as char);
                    out.push(HEX[(b & 0x0f) as usize] as char);
                }
                out
            }
            if let Ok(mut file) = self.0.lock() {
                let _ = writeln!(file, "{label} {} {}", hex(client_random), hex(secret));
            }
        }

        fn will_log(&self, _label: &str) -> bool {
            true
        }
    }

    /// The ALPN protocol PostgreSQL 17 requires for direct TLS negotiation. Older
    /// servers ignore it.
    const ALPN_POSTGRESQL: &[u8] = b"postgresql";

    /// Wraps [`WebPkiServerVerifier`] to verify the CA chain, trust anchor, expiry,
    /// extensions, and handshake signatures while skipping only server-name matching
    /// (for libpq `sslmode=verify-ca`).
    #[derive(Debug)]
    struct VerifyCaServerVerifier(Arc<dyn ServerCertVerifier>);

    impl ServerCertVerifier for VerifyCaServerVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            intermediates: &[CertificateDer<'_>],
            server_name: &ServerName<'_>,
            ocsp_response: &[u8],
            now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            match self.0.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            ) {
                Ok(verified) => Ok(verified),
                // `WebPkiServerVerifier::verify_server_cert` validates the full certificate
                // chain, trust anchor, expiry, and purpose BEFORE checking the server name.
                Err(rustls::Error::InvalidCertificate(
                    CertificateError::NotValidForName
                    | CertificateError::NotValidForNameContext { .. },
                )) => Ok(ServerCertVerified::assertion()),
                Err(err) => Err(err),
            }
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            self.0.verify_tls12_signature(message, cert, dss)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            self.0.verify_tls13_signature(message, cert, dss)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.supported_verify_schemes()
        }
    }

    fn default_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
        // Intentionally use `ring` to keep the default `rustls` feature free of
        // C/CMake toolchain dependencies (`aws-lc-rs`).
        #[allow(deprecated)]
        Arc::new(rustls::crypto::ring::default_provider())
    }

    /// Builder for [`RustlsConnector`] supporting OS roots, custom PEM CA bundles
    /// (such as AWS RDS / Cloud SQL bundles), mTLS client certificates, SNI, protocol
    /// version bounds, PEM CRLs, `sslkeylogfile`, and both `sslmode=verify-full` and
    /// `sslmode=verify-ca`.
    pub struct RustlsConnectorBuilder {
        roots: RootCertStore,
        client_auth: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
        crls: Vec<CertificateRevocationListDer<'static>>,
        enable_sni: bool,
        min_protocol_version: Option<SslProtocolVersion>,
        max_protocol_version: Option<SslProtocolVersion>,
        key_log: Option<Arc<dyn KeyLog>>,
    }

    impl fmt::Debug for RustlsConnectorBuilder {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("RustlsConnectorBuilder")
                .field("root_count", &self.roots.len())
                .field("has_client_auth", &self.client_auth.is_some())
                .field("crl_count", &self.crls.len())
                .field("enable_sni", &self.enable_sni)
                .field("min_protocol_version", &self.min_protocol_version)
                .field("max_protocol_version", &self.max_protocol_version)
                .field("has_key_log", &self.key_log.is_some())
                .finish()
        }
    }

    impl Default for RustlsConnectorBuilder {
        fn default() -> Self {
            Self::new()
        }
    }

    impl RustlsConnectorBuilder {
        /// Starts a builder with an empty root certificate store.
        pub fn new() -> Self {
            Self {
                roots: RootCertStore::empty(),
                client_auth: None,
                crls: Vec::new(),
                enable_sni: true,
                min_protocol_version: None,
                max_protocol_version: None,
                key_log: None,
            }
        }

        /// Controls whether TLS Server Name Indication (SNI) is sent (`sslsni`).
        /// Defaults to `true`.
        pub fn with_sni(mut self, enable: bool) -> Self {
            self.enable_sni = enable;
            self
        }

        /// Sets optional minimum and maximum allowed TLS protocol versions
        /// (`ssl_min_protocol_version` / `ssl_max_protocol_version`).
        pub fn with_protocol_versions(
            mut self,
            min: Option<SslProtocolVersion>,
            max: Option<SslProtocolVersion>,
        ) -> Self {
            self.min_protocol_version = min;
            self.max_protocol_version = max;
            self
        }

        /// Adds PEM-encoded X.509 Certificate Revocation Lists (CRLs) checked against
        /// server certificates.
        pub fn with_crl_pem(mut self, pem: &[u8]) -> Result<Self, Error> {
            let mut found = 0usize;
            for item in CertificateRevocationListDer::pem_slice_iter(pem) {
                let crl = item.map_err(|e| Error::tls(Box::new(e)))?;
                self.crls.push(crl);
                found += 1;
            }
            if found == 0 {
                return Err(Error::tls("CRL PEM contained no revocation lists".into()));
            }
            Ok(self)
        }

        /// Reads PEM-encoded CRLs from `path` (`sslcrl`).
        pub fn with_crl_file(self, path: impl AsRef<Path>) -> Result<Self, Error> {
            let pem = std::fs::read(path.as_ref()).map_err(|e| Error::tls(Box::new(e)))?;
            self.with_crl_pem(&pem)
        }

        /// Reads all PEM-encoded CRL files inside `dir` (`sslcrldir`).
        pub fn with_crl_dir(mut self, dir: impl AsRef<Path>) -> Result<Self, Error> {
            let entries = std::fs::read_dir(dir.as_ref()).map_err(|e| Error::tls(Box::new(e)))?;
            for entry in entries {
                let entry = entry.map_err(|e| Error::tls(Box::new(e)))?;
                let path = entry.path();
                if path.is_file() {
                    let bytes = std::fs::read(&path).map_err(|e| Error::tls(Box::new(e)))?;
                    for crl in CertificateRevocationListDer::pem_slice_iter(&bytes).flatten() {
                        self.crls.push(crl);
                    }
                }
            }
            Ok(self)
        }

        /// Writes TLS traffic secrets to `path` in NSS `SSLKEYLOGFILE` format (`sslkeylogfile`).
        pub fn with_key_log_file(mut self, path: impl AsRef<Path>) -> Result<Self, Error> {
            self.key_log = Some(Arc::new(FileKeyLog::open(path.as_ref())?));
            Ok(self)
        }

        /// Adds the operating system's trusted root certificates.
        pub fn with_system_roots(mut self) -> Self {
            let certs = rustls_native_certs::load_native_certs().certs;
            let (_, ignored) = self.roots.add_parsable_certificates(certs);
            if ignored > 0 {
                log::warn!("ignored {ignored} unparsable system root certificates");
            }
            self
        }

        /// Adds all X.509 certificates from a PEM-encoded CA bundle (for example an AWS
        /// RDS, GCP Cloud SQL, or private CA bundle).
        pub fn with_ca_pem(mut self, pem: &[u8]) -> Result<Self, Error> {
            let mut parsed = Vec::new();
            for item in CertificateDer::pem_slice_iter(pem) {
                let cert = item.map_err(|e| Error::tls(Box::new(e)))?;
                parsed.push(cert);
            }
            if parsed.is_empty() {
                return Err(Error::tls(
                    "CA PEM bundle contained no certificates".into(),
                ));
            }
            let (added, ignored) = self.roots.add_parsable_certificates(parsed);
            if added == 0 {
                return Err(Error::tls(
                    "no valid CA certificates found in PEM bundle".into(),
                ));
            }
            if ignored > 0 {
                log::warn!("ignored {ignored} unparsable certificates in CA PEM bundle");
            }
            Ok(self)
        }

        /// Reads a PEM-encoded CA bundle from `path` and adds its certificates.
        pub fn with_ca_file(self, path: impl AsRef<Path>) -> Result<Self, Error> {
            let pem = std::fs::read(path.as_ref()).map_err(|e| Error::tls(Box::new(e)))?;
            self.with_ca_pem(&pem)
        }

        /// Configures mutual TLS (mTLS) client authentication using a PEM-encoded
        /// certificate chain and private key (PKCS#8, PKCS#1 RSA, or SEC1 EC).
        pub fn with_client_cert_pem(
            mut self,
            cert_chain_pem: &[u8],
            key_pem: &[u8],
        ) -> Result<Self, Error> {
            let mut chain = Vec::new();
            for item in CertificateDer::pem_slice_iter(cert_chain_pem) {
                let cert = item.map_err(|e| Error::tls(Box::new(e)))?;
                chain.push(cert);
            }
            if chain.is_empty() {
                return Err(Error::tls(
                    "client certificate PEM contained no certificates".into(),
                ));
            }
            let key = PrivateKeyDer::from_pem_slice(key_pem)
                .map_err(|e| Error::tls(Box::new(e)))?;
            self.client_auth = Some((chain, key));
            Ok(self)
        }

        /// Reads a PEM-encoded mTLS client certificate chain and private key from files.
        pub fn with_client_cert_files(
            self,
            cert_path: impl AsRef<Path>,
            key_path: impl AsRef<Path>,
        ) -> Result<Self, Error> {
            let cert_pem =
                std::fs::read(cert_path.as_ref()).map_err(|e| Error::tls(Box::new(e)))?;
            let key_pem = std::fs::read(key_path.as_ref()).map_err(|e| Error::tls(Box::new(e)))?;
            self.with_client_cert_pem(&cert_pem, &key_pem)
        }

        /// Finalizes and builds the [`RustlsConnector`].
        pub fn build(self) -> Result<RustlsConnector, Error> {
            let min_ver = self
                .min_protocol_version
                .unwrap_or(SslProtocolVersion::TlsV1_2);
            let max_ver = self
                .max_protocol_version
                .unwrap_or(SslProtocolVersion::TlsV1_3);
            if min_ver > max_ver {
                return Err(Error::tls(
                    "ssl_min_protocol_version cannot be greater than ssl_max_protocol_version"
                        .into(),
                ));
            }
            let mut versions: Vec<&'static SupportedProtocolVersion> = Vec::with_capacity(2);
            if min_ver <= SslProtocolVersion::TlsV1_2 && SslProtocolVersion::TlsV1_2 <= max_ver {
                versions.push(&rustls::version::TLS12);
            }
            if min_ver <= SslProtocolVersion::TlsV1_3 && SslProtocolVersion::TlsV1_3 <= max_ver {
                versions.push(&rustls::version::TLS13);
            }
            if versions.is_empty() {
                return Err(Error::tls(
                    "requested TLS protocol version range is not supported by rustls (only TLSv1.2 and TLSv1.3 are supported)"
                        .into(),
                ));
            }

            let provider = default_crypto_provider();
            let roots = Arc::new(self.roots);

            let mut verifier_builder = WebPkiServerVerifier::builder_with_provider(
                Arc::clone(&roots),
                Arc::clone(&provider),
            );
            if !self.crls.is_empty() {
                verifier_builder = verifier_builder.with_crls(self.crls);
            }
            let full_verifier: Arc<dyn ServerCertVerifier> = verifier_builder
                .build()
                .map_err(|e| Error::tls(Box::new(e)))?;

            let ca_only_verifier: Arc<dyn ServerCertVerifier> =
                Arc::new(VerifyCaServerVerifier(Arc::clone(&full_verifier)));

            let enable_sni = self.enable_sni;
            let key_log = self.key_log;
            let build_config = |verifier: Arc<dyn ServerCertVerifier>,
                                client_auth: Option<(
                Vec<CertificateDer<'static>>,
                PrivateKeyDer<'static>,
            )>|
             -> Result<ClientConfig, Error> {
                let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
                    .with_protocol_versions(&versions)
                    .map_err(|e| Error::tls(Box::new(e)))?
                    .dangerous()
                    .with_custom_certificate_verifier(verifier);

                let mut cfg = match client_auth {
                    Some((chain, key)) => builder
                        .with_client_auth_cert(chain, key)
                        .map_err(|e| Error::tls(Box::new(e)))?,
                    None => builder.with_no_client_auth(),
                };
                cfg.alpn_protocols = vec![ALPN_POSTGRESQL.to_vec()];
                cfg.enable_sni = enable_sni;
                if let Some(ref kl) = key_log {
                    cfg.key_log = Arc::clone(kl);
                }
                Ok(cfg)
            };

            let client_auth_clone = self
                .client_auth
                .as_ref()
                .map(|(chain, key)| (chain.clone(), key.clone_key()));
            let full_cfg = build_config(full_verifier, self.client_auth)?;
            let ca_only_cfg = build_config(ca_only_verifier, client_auth_clone)?;

            Ok(RustlsConnector {
                connector: Arc::new(full_cfg).into(),
                ca_only_connector: Some(Arc::new(ca_only_cfg).into()),
            })
        }
    }

    /// Secures connections with rustls.
    ///
    /// rustls verifies the server certificate chain and host name under `sslmode=require`
    /// and `sslmode=verify-full`. Under `sslmode=verify-ca`, connectors built with
    /// [`with_system_roots`](Self::with_system_roots), [`with_ca_pem`](Self::with_ca_pem),
    /// [`with_ca_file`](Self::with_ca_file), or [`builder`](Self::builder) verify the full
    /// CA chain and expiry while skipping only host-name matching.
    #[derive(Clone)]
    pub struct RustlsConnector {
        connector: futures_rustls::TlsConnector,
        ca_only_connector: Option<futures_rustls::TlsConnector>,
    }

    impl fmt::Debug for RustlsConnector {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("RustlsConnector")
                .field("supports_verify_ca", &self.ca_only_connector.is_some())
                .finish_non_exhaustive()
        }
    }

    impl From<RustlsConnector> for Tls {
        fn from(connector: RustlsConnector) -> Tls {
            Tls::Rustls(connector)
        }
    }

    impl RustlsConnector {
        /// Returns a [`RustlsConnectorBuilder`] for configuring CA bundles, system roots,
        /// and mTLS client certificates without hand-rolling `rustls::ClientConfig`.
        pub fn builder() -> RustlsConnectorBuilder {
            RustlsConnectorBuilder::new()
        }

        /// Creates a connector from a custom rustls configuration.
        ///
        /// If the configuration has no ALPN protocols, `postgresql` is added.
        pub fn new(mut config: Arc<ClientConfig>) -> RustlsConnector {
            if config.alpn_protocols.is_empty() {
                Arc::make_mut(&mut config).alpn_protocols = vec![ALPN_POSTGRESQL.to_vec()];
            }
            RustlsConnector {
                connector: config.into(),
                ca_only_connector: None,
            }
        }

        /// Creates a connector trusting the operating system's root certificates.
        pub fn with_system_roots() -> Result<RustlsConnector, Error> {
            Self::builder().with_system_roots().build()
        }

        /// Creates a connector trusting only the certificates in a PEM-encoded CA bundle.
        pub fn with_ca_pem(pem: &[u8]) -> Result<RustlsConnector, Error> {
            Self::builder().with_ca_pem(pem)?.build()
        }

        /// Creates a connector trusting only the certificates in a PEM-encoded CA bundle file.
        pub fn with_ca_file(path: impl AsRef<Path>) -> Result<RustlsConnector, Error> {
            Self::builder().with_ca_file(path)?.build()
        }

        /// Builds a [`RustlsConnector`] from a parsed [`Config`]'s libpq TLS parameters:
        /// `sslrootcert` (file path or `"system"`), `sslcert`, `sslkey`, `sslcertmode`,
        /// `sslsni`, `ssl_min_protocol_version`, `ssl_max_protocol_version`, `sslcrl`,
        /// `sslcrldir`, and `sslkeylogfile`.
        pub fn from_config<C>(config: &Config<C>) -> Result<RustlsConnector, Error> {
            let mut builder = Self::builder()
                .with_sni(config.get_ssl_sni())
                .with_protocol_versions(
                    config.get_ssl_min_protocol_version(),
                    config.get_ssl_max_protocol_version(),
                );

            builder = match config.get_ssl_root_cert() {
                None | Some("system") => builder.with_system_roots(),
                Some(path) => builder.with_ca_file(path)?,
            };

            match config.get_ssl_cert_mode() {
                SslCertMode::Disable => {}
                SslCertMode::Allow => match (config.get_ssl_cert(), config.get_ssl_key()) {
                    (Some(cert), Some(key)) => {
                        builder = builder.with_client_cert_files(cert, key).map_err(|err| {
                            if config.get_ssl_password().is_some() {
                                Error::tls(
                                    format!(
                                        "{err} (note: encrypted PEM private keys via sslpassword require unencrypted PEM or a custom rustls::ClientConfig)"
                                    )
                                    .into(),
                                )
                            } else {
                                err
                            }
                        })?;
                    }
                    (Some(_), None) => {
                        return Err(Error::tls(
                            "sslcert is set without sslkey".into(),
                        ));
                    }
                    (None, Some(_)) => {
                        return Err(Error::tls(
                            "sslkey is set without sslcert".into(),
                        ));
                    }
                    (None, None) => {}
                },
                SslCertMode::Require => match (config.get_ssl_cert(), config.get_ssl_key()) {
                    (Some(cert), Some(key)) => {
                        builder = builder.with_client_cert_files(cert, key).map_err(|err| {
                            if config.get_ssl_password().is_some() {
                                Error::tls(
                                    format!(
                                        "{err} (note: encrypted PEM private keys via sslpassword require unencrypted PEM or a custom rustls::ClientConfig)"
                                    )
                                    .into(),
                                )
                            } else {
                                err
                            }
                        })?;
                    }
                    _ => {
                        return Err(Error::tls(
                            "sslcertmode=require requires both sslcert and sslkey".into(),
                        ));
                    }
                },
            }

            if let Some(crl) = config.get_ssl_crl() {
                builder = builder.with_crl_file(crl)?;
            }
            if let Some(crl_dir) = config.get_ssl_crl_dir() {
                builder = builder.with_crl_dir(crl_dir)?;
            }
            if let Some(keylog) = config.get_ssl_key_log_file() {
                builder = builder.with_key_log_file(keylog)?;
            }

            builder.build()
        }

        pub(super) async fn handshake<R: PgRuntime>(
            &self,
            stream: Transport<R>,
            server_name: &str,
            verify_hostname: bool,
        ) -> Result<Transport<R>, Error> {
            // Accepts both DNS names and IP literals.
            let name = ServerName::try_from(server_name.to_owned())
                .map_err(|e| Error::tls(Box::new(e)))?;
            let Transport::Tcp(tcp) = stream else {
                unreachable!("negotiate returns before TLS on anything but plain TCP")
            };
            let connector = if verify_hostname {
                &self.connector
            } else {
                self.ca_only_connector.as_ref().unwrap_or(&self.connector)
            };
            let tls = connector
                .connect(name, tcp)
                .await
                .map_err(|e| Error::tls(Box::new(e)))?;
            Ok(Transport::TlsTcp(Box::new(tls)))
        }
    }

    /// Builds a root store from whatever parses. System stores can hold a certificate rustls
    /// cannot read, and that should not cost the rest of them.
    pub fn root_store_from(certs: Vec<CertificateDer<'static>>) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        let (_, ignored) = roots.add_parsable_certificates(certs);
        if ignored > 0 {
            log::warn!("ignored {ignored} unparsable root certificates");
        }
        roots
    }

    /// Hashes a DER certificate for `tls-server-end-point` channel binding (RFC
    /// 5929): with the hash from its signature algorithm, SHA-256 when that is MD5
    /// or SHA-1. `None` when the algorithm defines no hash, as with Ed25519.
    pub fn cert_hash(der: &[u8]) -> Option<Vec<u8>> {
        let (_, cert) = X509Certificate::from_der(der).ok()?;
        let algorithm = &cert.signature_algorithm;
        let oid = match SignatureAlgorithm::try_from(algorithm).ok()? {
            SignatureAlgorithm::RSASSA_PSS(params) => params.hash_algorithm_oid().to_id_string(),
            _ => algorithm.algorithm.to_id_string(),
        };
        match oid.as_str() {
            // md5WithRSA, sha1WithRSA, sha256WithRSA, ecdsa-with-SHA1, ecdsa-with-SHA256
            "1.2.840.113549.1.1.4"
            | "1.2.840.113549.1.1.5"
            | "1.2.840.113549.1.1.11"
            | "1.2.840.10045.4.1"
            | "1.2.840.10045.4.3.2"
            // id-sha1, id-sha256, id-md5: the hash inside RSASSA-PSS parameters
            | "1.3.14.3.2.26"
            | "2.16.840.1.101.3.4.2.1"
            | "1.2.840.113549.2.5" => Some(Sha256::digest(der).to_vec()),
            // sha384WithRSA, ecdsa-with-SHA384, id-sha384
            "1.2.840.113549.1.1.12" | "1.2.840.10045.4.3.3" | "2.16.840.1.101.3.4.2.2" => {
                Some(Sha384::digest(der).to_vec())
            }
            // sha512WithRSA, ecdsa-with-SHA512, id-sha512
            "1.2.840.113549.1.1.13" | "1.2.840.10045.4.3.4" | "2.16.840.1.101.3.4.2.3" => {
                Some(Sha512::digest(der).to_vec())
            }
            _ => None,
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn builder_rejects_empty_or_invalid_pem() {
            assert!(RustlsConnector::with_ca_pem(b"").is_err());
            assert!(RustlsConnector::with_ca_pem(b"not a cert").is_err());
            assert!(
                RustlsConnector::builder()
                    .with_client_cert_pem(b"", b"")
                    .is_err()
            );
            assert!(RustlsConnector::with_ca_file("/nonexistent/ca.pem").is_err());
        }

        #[test]
        fn from_config_validates_versions_sni_and_sslcertmode() {
            // Valid TLSv1.3-only + sslsni=0 + sslrootcert=system builds cleanly.
            let cfg: Config =
                "postgresql://localhost?sslmode=verify-full&sslrootcert=system&sslsni=0&ssl_min_protocol_version=TLSv1.3&ssl_max_protocol_version=TLSv1.3"
                    .parse()
                    .unwrap();
            assert!(cfg.rustls_connector().is_ok());

            // Inverted protocol version range rejected.
            let bad_range: Config =
                "ssl_min_protocol_version=TLSv1.3 ssl_max_protocol_version=TLSv1.2"
                    .parse()
                    .unwrap();
            assert!(bad_range.rustls_connector().is_err());

            // TLSv1.1 max rejected by rustls.
            let old_max: Config = "ssl_max_protocol_version=TLSv1.1".parse().unwrap();
            assert!(old_max.rustls_connector().is_err());

            // sslcertmode=require without sslcert/sslkey rejected.
            let req_cert: Config = "sslcertmode=require".parse().unwrap();
            assert!(req_cert.rustls_connector().is_err());

            // sslcert without sslkey rejected under allow.
            let half_cert: Config = "sslcert=/tmp/only_cert.pem".parse().unwrap();
            assert!(half_cert.rustls_connector().is_err());

            // sslcertmode=disable skips unreadable cert/key cleanly.
            let dis_cert: Config =
                "sslcertmode=disable sslcert=/nonexistent.crt sslkey=/nonexistent.key"
                    .parse()
                    .unwrap();
            assert!(dis_cert.rustls_connector().is_ok());
        }
    }
}
