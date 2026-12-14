//! TLS negotiation.

use crate::config::{SslMode, SslNegotiation};
use crate::error::Error;
use crate::runtime::PgRuntime;
use crate::transport::Transport;
use bytes::BytesMut;
use futures_lite::{AsyncReadExt, AsyncWriteExt};
use postgres_protocol::message::frontend;

/// Connect without TLS.
#[derive(Debug, Copy, Clone)]
pub struct NoTls;

/// How to secure a connection. Usually built implicitly from [`NoTls`] or a
/// [`RustlsConnector`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Tls {
    /// No TLS.
    None,
    /// TLS through rustls.
    #[cfg(feature = "rustls")]
    Rustls(RustlsConnector),
}

impl Tls {
    fn can_connect(&self) -> bool {
        !matches!(self, Tls::None)
    }
}

impl From<NoTls> for Tls {
    fn from(_: NoTls) -> Tls {
        Tls::None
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
        SslMode::Prefer if !tls.can_connect() => return Ok(stream),
        SslMode::Require if !tls.can_connect() => {
            return Err(Error::tls(
                "sslmode=require but no TLS connector was provided".into(),
            ));
        }
        SslMode::Prefer if negotiation == SslNegotiation::Direct => {
            return Err(Error::tls(
                "weak sslmode \"prefer\" may not be used with sslnegotiation=direct (use \"require\")"
                    .into(),
            ));
        }
        _ => {}
    }

    // Postgres never offers TLS over a Unix socket, so don't ask.
    if matches!(stream, Transport::Unix(_)) {
        return match mode {
            SslMode::Require => Err(Error::tls(
                "server does not support TLS over Unix sockets".into(),
            )),
            _ => Ok(stream),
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
            return match mode {
                SslMode::Require => Err(Error::tls("server does not support TLS".into())),
                _ => Ok(stream),
            };
        }
    }

    let server_name =
        server_name.ok_or_else(|| Error::tls("no hostname provided for TLS handshake".into()))?;

    match tls {
        #[cfg(feature = "rustls")]
        Tls::Rustls(connector) => connector.handshake(stream, server_name).await,
        _ => {
            let _ = server_name;
            unreachable!("can_connect checked above")
        }
    }
}

#[cfg(feature = "rustls")]
pub use self::rustls_backend::RustlsConnector;
#[cfg(feature = "rustls")]
pub use self::rustls_backend::{cert_hash, root_store_from};

#[cfg(feature = "rustls")]
mod rustls_backend {
    use super::*;
    use rustls::ClientConfig;
    use rustls_pki_types::{CertificateDer, ServerName};
    use sha2::{Digest, Sha256, Sha384, Sha512};
    use std::fmt;
    use std::sync::Arc;
    use x509_parser::certificate::X509Certificate;
    use x509_parser::prelude::FromDer;
    use x509_parser::signature_algorithm::SignatureAlgorithm;

    /// The ALPN protocol PostgreSQL 17 requires for direct TLS negotiation. Older
    /// servers ignore it.
    const ALPN_POSTGRESQL: &[u8] = b"postgresql";

    /// Secures connections with rustls.
    ///
    /// rustls verifies the server certificate and host name unless the
    /// [`ClientConfig`] says otherwise, so `sslmode=require` here is stricter than
    /// libpq's, which normally does not verify.
    #[derive(Clone)]
    pub struct RustlsConnector {
        connector: futures_rustls::TlsConnector,
    }

    impl fmt::Debug for RustlsConnector {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("RustlsConnector").finish_non_exhaustive()
        }
    }

    impl From<RustlsConnector> for Tls {
        fn from(connector: RustlsConnector) -> Tls {
            Tls::Rustls(connector)
        }
    }

    impl RustlsConnector {
        /// Creates a connector from a rustls configuration.
        ///
        /// If the configuration has no ALPN protocols, `postgresql` is added.
        pub fn new(mut config: Arc<ClientConfig>) -> RustlsConnector {
            if config.alpn_protocols.is_empty() {
                Arc::make_mut(&mut config).alpn_protocols = vec![ALPN_POSTGRESQL.to_vec()];
            }
            RustlsConnector {
                connector: config.into(),
            }
        }

        /// Creates a connector trusting the operating system's root certificates.
        pub fn with_system_roots() -> Result<RustlsConnector, Error> {
            let roots = root_store_from(rustls_native_certs::load_native_certs().certs);
            // Intentionally use `ring` to keep the default `rustls` feature free of
            // C/CMake toolchain dependencies (`aws-lc-rs`).
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let config = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| Error::tls(Box::new(e)))?
                .with_root_certificates(roots)
                .with_no_client_auth();
            Ok(RustlsConnector::new(Arc::new(config)))
        }

        pub(super) async fn handshake<R: PgRuntime>(
            &self,
            stream: Transport<R>,
            server_name: &str,
        ) -> Result<Transport<R>, Error> {
            // Accepts both DNS names and IP literals.
            let name = ServerName::try_from(server_name.to_owned())
                .map_err(|e| Error::tls(Box::new(e)))?;
            let Transport::Tcp(tcp) = stream else {
                unreachable!("negotiate returns before TLS on anything but plain TCP")
            };
            let tls = self
                .connector
                .connect(name, tcp)
                .await
                .map_err(|e| Error::tls(Box::new(e)))?;
            Ok(Transport::TlsTcp(Box::new(tls)))
        }
    }

    /// Builds a root store from whatever parses. System stores can hold a certificate rustls
    /// cannot read, and that should not cost the rest of them.
    pub fn root_store_from(certs: Vec<CertificateDer<'static>>) -> rustls::RootCertStore {
        let mut roots = rustls::RootCertStore::empty();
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
}
