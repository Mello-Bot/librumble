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
//!
//! A registered Mumble user is recognised by the TLS client certificate it presents:
//! [`client_config_with_client_auth`] builds a config carrying one, and [`connect_with_config`]
//! connects with a config shared between connections.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WantsClientCert;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, ConfigBuilder, DigitallySignedStruct, Error as TlsError, SignatureScheme};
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

/// The shared base of both config builders: aws-lc-rs provider, default protocol versions and the
/// accept-any-certificate verifier; only the client-authentication choice is left open.
fn config_builder() -> ConfigBuilder<ClientConfig, WantsClientCert> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs supports rustls's default protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert { provider }))
}

/// Builds a `rustls::ClientConfig` with the accept-any-certificate verifier above and no TLS client
/// certificate. Use [`client_config_with_client_auth`] to present a registered identity.
pub fn client_config() -> ClientConfig {
    config_builder().with_no_client_auth()
}

/// Builds a `rustls::ClientConfig` like [`client_config`] that also presents a TLS client certificate,
/// which is how a Mumble server recognises a registered user.
///
/// `cert_chain` is the leaf certificate first. `key` may be PKCS#1, PKCS#8 or SEC1 (the aws-lc-rs
/// provider is always used); its `Debug` output does not print the key. The library stores no key
/// material beyond what the returned config holds, so a process builds one config per identity, wraps it
/// in an `Arc` and passes it to [`connect_with_config`] for every connection.
///
/// # Key material
///
/// The key is moved into rustls, which parses it into the provider's own signing key and then drops the
/// DER bytes without zeroing them (`rustls-pki-types` offers a `Zeroize` implementation for the key type
/// but no zeroing on drop). This crate keeps no copy and cannot zero what it no longer owns, so that
/// freed DER copy is a known residual. A caller that must limit the lifetime of its own copy (the
/// bytes it parsed the key from) zeroes that source buffer itself.
///
/// # Errors
///
/// The `rustls::Error` the provider reports when the key cannot be parsed or does not match the
/// certificate.
pub fn client_config_with_client_auth(
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<ClientConfig, TlsError> {
    config_builder().with_client_auth_cert(cert_chain, key)
}

/// Performs the TLS handshake over an already-TCP-connected stream. Generic over the transport for
/// the same reason as `tcp::read_frame`/`handshake::perform_handshake` (DEV-6/DEV-8): testable without
/// real sockets, and exactly what a `tokio::net::TcpStream` satisfies unchanged.
pub async fn connect<IO: AsyncRead + AsyncWrite + Unpin>(
    stream: IO,
    server_name: ServerName<'static>,
) -> std::io::Result<TlsStream<IO>> {
    connect_with_config(stream, server_name, Arc::new(client_config())).await
}

/// Like [`connect`], with a caller-built config (see [`client_config_with_client_auth`]), shared between
/// connections through the `Arc`.
pub async fn connect_with_config<IO: AsyncRead + AsyncWrite + Unpin>(
    stream: IO,
    server_name: ServerName<'static>,
    config: Arc<ClientConfig>,
) -> std::io::Result<TlsStream<IO>> {
    TlsConnector::from(config).connect(server_name, stream).await
}

/// The peer's certificate chain as presented during the handshake (leaf first), for the caller to
/// implement fingerprint pinning — see the module docs and §8.
pub fn peer_certificates<IO>(stream: &TlsStream<IO>) -> Option<&[CertificateDer<'static>]> {
    stream.get_ref().1.peer_certificates()
}

#[cfg(test)]
mod tests {
    use rustls::pki_types::{PrivatePkcs1KeyDer, PrivatePkcs8KeyDer};
    use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
    use rustls::{server::WebPkiClientVerifier, DistinguishedName, ServerConfig};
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

    // An RSA 2048 key in PKCS#1 form (the layout of a "traditional OpenSSL" PEM) and its self-signed
    // certificate, subject `CN=example.org`; non-secret test material. Generated once with:
    //   openssl genrsa -traditional -out rsa.pem 2048
    //   openssl req -new -x509 -key rsa.pem -subj "/CN=example.org" -days 36500 -outform DER -out client_rsa_cert.der
    //   openssl rsa -in rsa.pem -traditional -outform DER -out client_rsa_pkcs1_key.der
    const RSA_CERT_DER: &[u8] = include_bytes!("../tests/fixtures/client_rsa_cert.der");
    const RSA_KEY_PKCS1_DER: &[u8] = include_bytes!("../tests/fixtures/client_rsa_pkcs1_key.der");

    /// Requires a client certificate and accepts any, like a Mumble server (the certificate only identifies).
    #[derive(Debug)]
    struct AcceptAnyClientCert {
        provider: Arc<CryptoProvider>,
    }

    impl ClientCertVerifier for AcceptAnyClientCert {
        fn root_hint_subjects(&self) -> &[DistinguishedName] {
            &[]
        }

        fn verify_client_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _now: UnixTime,
        ) -> Result<ClientCertVerified, TlsError> {
            Ok(ClientCertVerified::assertion())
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

    fn client_auth_server_config() -> ServerConfig {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let cert = CertificateDer::from(TEST_CERT_DER.to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TEST_KEY_DER.to_vec()));
        ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(Arc::new(AcceptAnyClientCert { provider }))
            .with_single_cert(vec![cert], key)
            .expect("test fixture cert/key must be valid")
    }

    /// Connects `config` to a server that requires a client certificate and returns the certificate
    /// chain the server saw.
    async fn presented_client_chain(config: ClientConfig) -> Vec<CertificateDer<'static>> {
        let (client_io, server_io) = tokio::io::duplex(8192);
        let server = tokio::spawn(async move {
            let acceptor = TlsAcceptor::from(Arc::new(client_auth_server_config()));
            let tls = acceptor.accept(server_io).await.unwrap();
            tls.get_ref().1.peer_certificates().map(<[_]>::to_vec).unwrap_or_default()
        });
        let server_name = ServerName::try_from("librumble-test.invalid").unwrap();
        let _client = connect_with_config(client_io, server_name, Arc::new(config)).await.unwrap();
        server.await.unwrap()
    }

    #[tokio::test]
    async fn client_certificate_is_presented_to_a_server_that_requires_it() {
        // ECDSA, PKCS#8 (rumble's identity format).
        let ecdsa_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TEST_KEY_DER.to_vec()));
        let config =
            client_config_with_client_auth(vec![CertificateDer::from(TEST_CERT_DER.to_vec())], ecdsa_key).unwrap();
        let seen = presented_client_chain(config).await;
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].as_ref(), TEST_CERT_DER);

        // RSA, PKCS#1 (a "traditional OpenSSL" PEM key).
        let rsa_key = PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(RSA_KEY_PKCS1_DER.to_vec()));
        let config =
            client_config_with_client_auth(vec![CertificateDer::from(RSA_CERT_DER.to_vec())], rsa_key).unwrap();
        let seen = presented_client_chain(config).await;
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].as_ref(), RSA_CERT_DER);
    }

    #[tokio::test]
    async fn a_server_that_requires_a_client_certificate_rejects_a_config_without_one() {
        let (client_io, server_io) = tokio::io::duplex(8192);
        let server = tokio::spawn(async move {
            TlsAcceptor::from(Arc::new(client_auth_server_config())).accept(server_io).await.is_err()
        });
        let server_name = ServerName::try_from("librumble-test.invalid").unwrap();
        // The client side may complete before it learns of the rejection; the server side must fail.
        let _ = connect(client_io, server_name).await;
        assert!(server.await.unwrap());
    }

    #[test]
    fn a_key_that_does_not_parse_is_an_error() {
        let key = PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(vec![1, 2, 3]));
        let result = client_config_with_client_auth(vec![CertificateDer::from(RSA_CERT_DER.to_vec())], key);
        assert!(result.is_err());
    }

    #[test]
    fn a_mismatching_key_is_an_error() {
        // RSA certificate with the ECDSA key.
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TEST_KEY_DER.to_vec()));
        let result = client_config_with_client_auth(vec![CertificateDer::from(RSA_CERT_DER.to_vec())], key);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn connect_with_config_accepts_a_shared_config() {
        let config = Arc::new(client_config());
        for _ in 0..2 {
            let (client_io, server_io) = tokio::io::duplex(8192);
            let server = tokio::spawn(async move {
                TlsAcceptor::from(Arc::new(test_server_config())).accept(server_io).await.unwrap()
            });
            let server_name = ServerName::try_from("librumble-test.invalid").unwrap();
            let tls = connect_with_config(client_io, server_name, Arc::clone(&config)).await.unwrap();
            server.await.unwrap();
            assert_eq!(peer_certificates(&tls).map(<[_]>::len), Some(1));
        }
        assert_eq!(Arc::strong_count(&config), 1);
    }

    // ---- the buffered reader, writer and split over a real TLS stream ----------------------------

    type ServerTls = tokio_rustls::server::TlsStream<tokio::io::DuplexStream>;
    type ClientConnection = crate::connection::Connection<TlsStream<tokio::io::DuplexStream>>;

    /// A TLS pair over a duplex of `capacity` bytes with the Mumble handshake completed on top of it.
    async fn tls_connection(capacity: usize) -> (ClientConnection, ServerTls) {
        let (client_io, server_io) = tokio::io::duplex(capacity);
        let server = tokio::spawn(async move {
            let mut server_tls = TlsAcceptor::from(Arc::new(test_server_config())).accept(server_io).await.unwrap();
            tcp::read_frame(&mut server_tls).await.unwrap();
            tcp::read_frame(&mut server_tls).await.unwrap();
            crate::message::write_message(
                &mut server_tls,
                tcp::MessageType::ServerSync,
                &mumble_proto::tcp::ServerSync { session: Some(42), ..Default::default() },
            )
            .await
            .unwrap();
            server_tls
        });
        let server_name = ServerName::try_from("librumble-test.invalid").unwrap();
        let client_tls = connect(client_io, server_name).await.unwrap();
        let (connection, outcome) = crate::connection::Connection::from_stream(
            client_tls,
            &handshake::ClientInfo::default(),
            &handshake::Credentials { username: "librumble-test".into(), password: None, tokens: vec![] },
        )
        .await
        .unwrap();
        assert_eq!(outcome.session, 42);
        (connection, server.await.unwrap())
    }

    fn big_channel_state(len: usize) -> mumble_proto::tcp::ChannelState {
        mumble_proto::tcp::ChannelState { channel_id: Some(1), name: Some("c".repeat(len)), ..Default::default() }
    }

    #[tokio::test]
    async fn abrupt_tcp_close_without_close_notify_is_reported_as_closed() {
        use crate::connection::Event;

        let (mut connection, server_tls) = tls_connection(8192).await;
        // What a server's `abort()` looks like: the transport disappears without a `close_notify`.
        let (transport, _tls_state) = server_tls.into_inner();
        drop(transport);

        // rustls reports `UnexpectedEof` for it; the connection maps it to `Closed`.
        let event = tokio::time::timeout(std::time::Duration::from_secs(5), connection.next_event())
            .await
            .expect("the close must be noticed")
            .unwrap();
        assert_eq!(event, Event::Closed);
    }

    #[tokio::test]
    async fn abrupt_close_between_two_frames_closes_after_delivering_the_first() {
        use crate::connection::Event;
        use tokio::io::AsyncWriteExt;

        let (mut connection, mut server_tls) = tls_connection(8192).await;
        crate::message::write_message(&mut server_tls, tcp::MessageType::ChannelState, &big_channel_state(10))
            .await
            .unwrap();
        server_tls.flush().await.unwrap();
        drop(server_tls.into_inner().0);

        assert!(matches!(connection.next_event().await.unwrap(), Event::Message(_)));
        assert_eq!(connection.next_event().await.unwrap(), Event::Closed);
    }

    #[tokio::test]
    async fn split_halves_work_concurrently_over_tls() {
        use crate::connection::Event;
        use crate::ping::PingStats;
        use tokio::io::AsyncWriteExt;

        // Frames of 50 000 bytes span several 16 KiB TLS records in each direction, over a transport
        // small enough that neither side can finish writing before the other reads.
        const LEN: usize = 50_000;
        let (connection, server_tls) = tls_connection(4096).await;
        let (mut reader, mut writer) = connection.into_split();
        let (mut server_read, mut server_write) = tokio::io::split(server_tls);

        let client_reader = tokio::spawn(async move {
            match reader.next_event().await.unwrap() {
                Event::Message(message) => *message,
                Event::Closed => panic!("closed early"),
            }
        });
        let client_writer = tokio::spawn(async move {
            // A message without a text limit, so the size is not subject to the server's text limits.
            let long = mumble_proto::tcp::PluginDataTransmission { data: Some(vec![7; LEN]), ..Default::default() };
            writer.send_raw(tcp::MessageType::PluginDataTransmission, &long).await.unwrap();
            writer.send_ping(9, &PingStats::default()).await.unwrap();
            writer
        });
        let server_reader = tokio::spawn(async move {
            let text = crate::message::read_message(&mut server_read).await.unwrap();
            let ping = crate::message::read_message(&mut server_read).await.unwrap();
            (text, ping)
        });
        let server_writer = tokio::spawn(async move {
            crate::message::write_message(&mut server_write, tcp::MessageType::ChannelState, &big_channel_state(LEN))
                .await
                .unwrap();
            server_write.flush().await.unwrap();
            server_write
        });

        let timeout = std::time::Duration::from_secs(10);
        match tokio::time::timeout(timeout, client_reader).await.unwrap().unwrap() {
            crate::message::Message::ChannelState(state) => assert_eq!(state.name.map(|n| n.len()), Some(LEN)),
            other => panic!("expected ChannelState, got {other:?}"),
        }
        let (text, ping) = tokio::time::timeout(timeout, server_reader).await.unwrap().unwrap();
        match text {
            crate::message::Message::PluginDataTransmission(data) => assert_eq!(data.data.map(|d| d.len()), Some(LEN)),
            other => panic!("expected PluginDataTransmission, got {other:?}"),
        }
        assert!(matches!(ping, crate::message::Message::Ping(p) if p.timestamp == Some(9)));
        let _writer = client_writer.await.unwrap();
        let _server_write = server_writer.await.unwrap();
    }

    #[tokio::test]
    async fn shutdown_writes_the_pending_tail_then_close_notify() {
        use std::future::Future;
        use std::task::{Context, Waker};
        use tokio::io::AsyncReadExt;

        // A transport of 1 KiB and a 300 KB message: the send cannot finish while the server is not reading.
        let (mut connection, mut server_tls) = tls_connection(1024).await;
        let long = mumble_proto::tcp::PluginDataTransmission { data: Some(vec![9; 300_000]), ..Default::default() };
        {
            let mut send = std::pin::pin!(connection.send_raw(tcp::MessageType::PluginDataTransmission, &long));
            let mut cx = Context::from_waker(Waker::noop());
            for _ in 0..8 {
                assert!(send.as_mut().poll(&mut cx).is_pending(), "the send must be stuck behind the server");
            }
        }
        assert!(connection.pending_len() > 0, "the cancelled send leaves a tail");

        let server = async {
            let message = crate::message::read_message(&mut server_tls).await.unwrap();
            let mut byte = [0u8; 1];
            let after = server_tls.read(&mut byte).await;
            (message, after)
        };
        let (shutdown, (message, after)) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::join!(connection.shutdown(), server)
        })
        .await
        .unwrap();
        shutdown.unwrap();

        match message {
            crate::message::Message::PluginDataTransmission(received) => {
                assert_eq!(received.data.map(|d| d.len()), Some(300_000));
            }
            other => panic!("expected PluginDataTransmission, got {other:?}"),
        }
        // A `close_notify` is a clean end of stream, not `UnexpectedEof`.
        assert_eq!(after.unwrap(), 0);
        assert_eq!(connection.pending_len(), 0);
    }
}
