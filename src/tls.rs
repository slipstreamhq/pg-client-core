//! TLS negotiation and ergonomic `rustls` connector builders.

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
    use rustls::client::WebPkiServerVerifier;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
    use sha2::{Digest, Sha256, Sha384, Sha512};
    use std::fmt;
    use std::path::Path;
    use std::sync::Arc;
    use x509_parser::certificate::X509Certificate;
    use x509_parser::prelude::FromDer;
    use x509_parser::signature_algorithm::SignatureAlgorithm;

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
    /// (such as AWS RDS / Cloud SQL bundles), mTLS client certificates, and both
    /// `sslmode=verify-full` and `sslmode=verify-ca`.
    pub struct RustlsConnectorBuilder {
        roots: RootCertStore,
        client_auth: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
    }

    impl fmt::Debug for RustlsConnectorBuilder {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("RustlsConnectorBuilder")
                .field("root_count", &self.roots.len())
                .field("has_client_auth", &self.client_auth.is_some())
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
            }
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
            let provider = default_crypto_provider();
            let roots = Arc::new(self.roots);

            let full_verifier: Arc<dyn ServerCertVerifier> =
                WebPkiServerVerifier::builder_with_provider(
                    Arc::clone(&roots),
                    Arc::clone(&provider),
                )
                .build()
                .map_err(|e| Error::tls(Box::new(e)))?;

            let ca_only_verifier: Arc<dyn ServerCertVerifier> =
                Arc::new(VerifyCaServerVerifier(Arc::clone(&full_verifier)));

            let build_config = |verifier: Arc<dyn ServerCertVerifier>,
                                client_auth: Option<(
                Vec<CertificateDer<'static>>,
                PrivateKeyDer<'static>,
            )>|
             -> Result<ClientConfig, Error> {
                let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
                    .with_safe_default_protocol_versions()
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
    }
}
