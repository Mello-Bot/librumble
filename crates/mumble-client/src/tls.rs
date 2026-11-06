//! TLS transport (PORTING.md §8), wrapping STEP_2's framing before the handshake driver (STEP_3)
//! runs over it (§6.1 point 1: "TCP connect + TLS handshake" happens before `Version`/`Authenticate`).
//!
//! Mumble's trust model leaves the *trust* decision to the application layer, not the transport:
//! `libmumble/src/TLS.cpp::verifyCallback` unconditionally accepts any peer certificate chain, since
//! Mumble servers commonly run self-signed certs and clients are expected to pin the leaf
//! certificate's fingerprint themselves on first connect (§8). `rustls`'s default verifier would
//! reject exactly those servers, so this module installs a custom `ServerCertVerifier` that skips
//! chain-of-trust validation while still cryptographically verifying the handshake signature itself
//! (i.e. that the server actually holds the private key for the certificate it presented) — only the
//! "is this cert trustworthy" question is skipped, not "did the server prove it owns this cert".
//! `peer_certificates` exposes the chain so a caller can implement fingerprint pinning on top,
//! mirroring the fork's `Connection::peerCert()` (§8).

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

#[derive(Debug)]
struct AcceptAnyServerCert {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// Builds a `rustls::ClientConfig` with the accept-any-certificate verifier above and no TLS client
/// certificate (Mumble's own client-identity certificate, when the user has one, is a separate
/// application-level concept from `Cert`/`Key` — §3.1 — not TLS client-cert authentication).
pub fn client_config() -> ClientConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs supports rustls's default protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert { provider }))
        .with_no_client_auth()
}

/// Performs the TLS handshake over an already-TCP-connected stream. Generic over the transport for
/// the same reason as `tcp::read_frame`/`handshake::perform_handshake` (DEV-6/DEV-8): testable without
/// real sockets, and exactly what a `tokio::net::TcpStream` satisfies unchanged.
pub async fn connect<IO: AsyncRead + AsyncWrite + Unpin>(
    stream: IO,
    server_name: ServerName<'static>,
) -> std::io::Result<TlsStream<IO>> {
    TlsConnector::from(Arc::new(client_config())).connect(server_name, stream).await
}

/// The peer's certificate chain as presented during the handshake (leaf first), for the caller to
/// implement fingerprint pinning — see the module docs and §8.
pub fn peer_certificates<IO>(stream: &TlsStream<IO>) -> Option<&[CertificateDer<'static>]> {
    stream.get_ref().1.peer_certificates()
}

#[cfg(test)]
mod tests {
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{server::WebPkiClientVerifier, ServerConfig};
    use tokio_rustls::TlsAcceptor;

    use super::*;
    use crate::{handshake, tcp};

    // A static self-signed cert/key pair (ECDSA P-256), generated once via the `openssl` CLI purely
    // as an offline test fixture — not a runtime dependency. Deliberately self-signed and untrusted
    // by any root store, since that's exactly the case §8's accept-any-certificate verifier exists to
    // handle (a real `rustls` default verifier would reject a handshake against this cert).
    const TEST_CERT_DER: &[u8] = include_bytes!("../tests/fixtures/self_signed_cert.der");
    const TEST_KEY_DER: &[u8] = include_bytes!("../tests/fixtures/self_signed_key.der");

    fn test_server_config() -> ServerConfig {
        let cert = CertificateDer::from(TEST_CERT_DER.to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TEST_KEY_DER.to_vec()));
        ServerConfig::builder()
            .with_client_cert_verifier(WebPkiClientVerifier::no_client_auth())
            .with_single_cert(vec![cert], key)
            .expect("test fixture cert/key must be valid")
    }

    #[tokio::test]
    async fn connect_succeeds_against_a_self_signed_certificate() {
        let (client_io, server_io) = tokio::io::duplex(8192);

        let server = tokio::spawn(async move {
            let acceptor = TlsAcceptor::from(Arc::new(test_server_config()));
            acceptor.accept(server_io).await.unwrap()
        });

        let server_name = ServerName::try_from("librumble-test.invalid").unwrap();
        let client_tls = connect(client_io, server_name).await.unwrap();
        server.await.unwrap();

        let chain = peer_certificates(&client_tls).expect("server must have presented a certificate");
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0].as_ref(), TEST_CERT_DER);
    }

    #[tokio::test]
    async fn handshake_runs_over_a_tls_stream() {
        // Re-runs STEP_3's handshake state machine (§6.1) over a TLS-wrapped connection, proving
        // `handshake::perform_handshake`'s `AsyncRead + AsyncWrite` bound is satisfied by
        // `tokio_rustls::client::TlsStream` unchanged, per PORTING.md §12 step 4's acceptance note.
        let (client_io, server_io) = tokio::io::duplex(8192);

        let server = tokio::spawn(async move {
            let acceptor = TlsAcceptor::from(Arc::new(test_server_config()));
            let mut server_tls = acceptor.accept(server_io).await.unwrap();

            let version = tcp::read_frame(&mut server_tls).await.unwrap();
            assert_eq!(version.type_id, tcp::MessageType::Version as u16);
            let auth = tcp::read_frame(&mut server_tls).await.unwrap();
            assert_eq!(auth.type_id, tcp::MessageType::Authenticate as u16);

            crate::message::write_message(
                &mut server_tls,
                tcp::MessageType::ServerSync,
                &mumble_proto::tcp::ServerSync { session: Some(42), ..Default::default() },
            )
            .await
            .unwrap();
        });

        let server_name = ServerName::try_from("librumble-test.invalid").unwrap();
        let mut client_tls = connect(client_io, server_name).await.unwrap();

        let outcome = handshake::perform_handshake(
            &mut client_tls,
            &handshake::ClientInfo::default(),
            &handshake::Credentials { username: "librumble-test".into(), password: None, tokens: vec![] },
        )
        .await
        .unwrap();

        server.await.unwrap();
        assert_eq!(outcome.session, 42);
    }
}
