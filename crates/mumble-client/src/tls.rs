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
//! # Verifying the server
//!
//! [`client_config`] accepts any certificate, because the official client's trust decision is the application's.
//! This module offers the parts of that decision, and keeps no store and no policy:
//!
//! - [`CertificatePin`]: the SHA-256 of the leaf certificate, with its algorithm, in a text form
//!   (`sha256:<hex>`) an application can store;
//! - [`pin_server_certificate`]: a config that accepts only a certificate with one of the given pins, and fails
//!   the TLS handshake, before any Mumble message is sent, when none matches;
//! - [`pin_or_pkix_server_certificate`]: the official client's rule, "valid, or pinned": a certificate whose
//!   chain validates against roots the application supplies is accepted without a pin, so a public server that
//!   renews its certificate needs no new pin; a self-signed one falls back to the pins;
//! - [`refuse_server_certificate`]: a config that refuses every certificate, so that a client with no pin and no
//!   roots can show the presented one to a person before anything is sent;
//! - [`peer_pin`] and [`CertificatePinMismatch`]: the pin of the certificate the server presented, read after a
//!   handshake of an accept-any config or taken from a refusal ([`pin_mismatch`],
//!   [`ConnectError::pin_mismatch`](crate::connect::ConnectError::pin_mismatch)).
//!
//! Trust on first use, the model of SSH host keys, is these parts in this order. A client with a user shows
//! the pin and asks; a client without one, such as a bot, applies its own policy:
//!
//! ```no_run
//! use std::sync::Arc;
//! use mumble_client::connect::{connect_host, Timeouts};
//! use mumble_client::tls::{self, CertificatePin, PinAlgorithm};
//!
//! # async fn run(stored: Option<String>) -> Result<(), Box<dyn std::error::Error>> {
//! let timeouts = Timeouts::default();
//! let (stream, _address) = match stored {
//!     // A server seen before: only the certificate recorded for it is accepted.
//!     Some(text) => {
//!         let pin: CertificatePin = text.parse()?;
//!         let mut config = tls::client_config();
//!         tls::pin_server_certificate(&mut config, vec![pin])?;
//!         match connect_host("mumble.example.org", 64738, Arc::new(config), &timeouts).await {
//!             Ok(connected) => connected,
//!             Err(error) => {
//!                 if let Some(mismatch) = error.pin_mismatch() {
//!                     // The certificate changed: stop, and show or log what the server presented.
//!                     eprintln!("presented {}", mismatch.presented_pin(PinAlgorithm::Sha256));
//!                 }
//!                 return Err(error.into());
//!             }
//!         }
//!     }
//!     // A first use: accept whatever is presented, but record it before the password is sent.
//!     None => {
//!         let connected =
//!             connect_host("mumble.example.org", 64738, Arc::new(tls::client_config()), &timeouts).await?;
//!         if let Some(pin) = tls::peer_pin(&connected.0, PinAlgorithm::Sha256) {
//!             let _text_to_store = pin.to_string(); // `sha256:...`
//!             // Persist it here; then continue with `Connection::establish` on `connected.0`.
//!         }
//!         connected
//!     }
//! };
//! # drop(stream);
//! # Ok(())
//! # }
//! ```
//!
//! A pin identifies one certificate: when the server renews it, the pin has to be replaced (several pins
//! allow a planned change), unless the application uses [`pin_or_pkix_server_certificate`] and the new one
//! validates.
//!
//! A registered Mumble user is recognised by the TLS client certificate it presents:
//! [`client_config_with_client_auth`] builds a config carrying one, and [`connect_with_config`]
//! connects with a config shared between connections.

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{VerifierBuilderError, WantsClientCert, WebPkiServerVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, ConfigBuilder, DigitallySignedStruct, Error as TlsError, OtherError, RootCertStore,
    SignatureScheme,
};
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
        verify_tls12(&self.provider, message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13(&self.provider, message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// The handshake-signature check both server verifiers share, so neither is weaker than the other: the
/// signature must verify under the certificate's key with the provider's algorithms.
fn verify_tls12(
    provider: &CryptoProvider,
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, TlsError> {
    rustls::crypto::verify_tls12_signature(message, cert, dss, &provider.signature_verification_algorithms)
}

/// As [`verify_tls12`], for TLS 1.3.
fn verify_tls13(
    provider: &CryptoProvider,
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, TlsError> {
    rustls::crypto::verify_tls13_signature(message, cert, dss, &provider.signature_verification_algorithms)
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
/// the same reason as `tcp::read_frame`/`Connection::from_stream` (DEV-6/DEV-8): testable without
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

// ---------------------------------------------------------------------------------------------
// Certificate pins (ADR-0058 D-2, D-3, D-4)
// ---------------------------------------------------------------------------------------------

/// The hash a [`CertificatePin`] is computed with: the one place that names it (RFC 7696). A closed set,
/// chosen by the application; the server has no say in it.
///
/// SHA-1, which the official client stores, is deliberately absent (collision attacks, NIST SP 800-131A).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PinAlgorithm {
    /// SHA-256 (FIPS 180-4).
    Sha256,
}

impl PinAlgorithm {
    /// The name used in the text form of a pin: `sha256`.
    pub const fn name(self) -> &'static str {
        match self {
            PinAlgorithm::Sha256 => "sha256",
        }
    }

    /// The digest length in bytes: 32.
    pub const fn digest_len(self) -> usize {
        match self {
            PinAlgorithm::Sha256 => 32,
        }
    }

    /// The algorithm a text-form prefix names (ASCII case-insensitive), `None` for an unknown name.
    fn from_name(name: &str) -> Option<Self> {
        [PinAlgorithm::Sha256].into_iter().find(|algorithm| algorithm.name().eq_ignore_ascii_case(name))
    }

    /// The digest of `data`: the only place that names the implementation.
    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            PinAlgorithm::Sha256 => aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data).as_ref().to_vec(),
        }
    }
}

impl fmt::Display for PinAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A pin of a server certificate: the digest of its DER encoding (the leaf, the first certificate of
/// [`peer_certificates`]), with the algorithm that made it.
///
/// The text form is `sha256:` and the lower-case hex digest, written by [`Display`](fmt::Display) and read by
/// [`FromStr`]: the algorithm travels with the value, so a stored pin keeps its meaning when another algorithm
/// is added. Not secret: [`Debug`](fmt::Debug) prints the text form.
///
/// A pin identifies a certificate, not a key: a renewed certificate has a different pin even with the same
/// key. An application that wants renewals to pass without a new pin uses
/// [`pin_or_pkix_server_certificate`].
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct CertificatePin {
    algorithm: PinAlgorithm,
    digest: Box<[u8]>,
}

impl CertificatePin {
    /// The pin of `certificate` (the leaf of [`peer_certificates`], for a first use).
    pub fn of(certificate: &CertificateDer<'_>, algorithm: PinAlgorithm) -> Self {
        Self { algorithm, digest: algorithm.digest(certificate.as_ref()).into_boxed_slice() }
    }

    /// A pin from a stored digest.
    ///
    /// # Errors
    ///
    /// [`PinParseError::WrongLength`] when `digest` is not [`PinAlgorithm::digest_len`] bytes long.
    pub fn from_digest(algorithm: PinAlgorithm, digest: &[u8]) -> Result<Self, PinParseError> {
        if digest.len() != algorithm.digest_len() {
            return Err(PinParseError::WrongLength {
                algorithm,
                expected: algorithm.digest_len(),
                found: digest.len(),
            });
        }
        Ok(Self { algorithm, digest: digest.into() })
    }

    /// The algorithm that made the digest.
    pub fn algorithm(&self) -> PinAlgorithm {
        self.algorithm
    }

    /// The digest bytes.
    pub fn digest(&self) -> &[u8] {
        &self.digest
    }

    /// Whether `certificate` has this pin. The digests are of public data, so the comparison is not
    /// constant-time.
    pub fn matches(&self, certificate: &CertificateDer<'_>) -> bool {
        *self.digest == *self.algorithm.digest(certificate.as_ref())
    }
}

impl fmt::Display for CertificatePin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:", self.algorithm)?;
        self.digest.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl fmt::Debug for CertificatePin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("CertificatePin").field(&format_args!("{self}")).finish()
    }
}

impl FromStr for CertificatePin {
    type Err = PinParseError;

    /// Reads `<algorithm>:<hex digest>`. After a known algorithm name the digest may be in lower or upper case,
    /// either as plain hexadecimal digits or as bytes of two digits joined by single `:` (the form a certificate
    /// viewer shows), so a fingerprint can be pasted after typing `sha256:`. Any other placement of `:` is
    /// [`PinParseError::InvalidHex`]. Surrounding white space is ignored. A bare digest, with no algorithm, is
    /// refused: a pin that does not say what it hashes is not a pin.
    ///
    /// # Errors
    ///
    /// [`PinParseError`]; an unknown algorithm is an error, never "no pin".
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        let (name, digest) = text.split_once(':').unwrap_or((text, ""));
        let Some(algorithm) = PinAlgorithm::from_name(name) else {
            // A digest, optionally with `:` between its bytes, is not an algorithm name that is unknown.
            let bare = !text.is_empty() && text.chars().all(|c| c.is_ascii_hexdigit() || c == ':');
            return Err(if bare || name.is_empty() {
                PinParseError::MissingAlgorithm
            } else {
                PinParseError::UnknownAlgorithm(name.to_owned())
            });
        };
        let hex_byte = |pair: &str| {
            let valid = pair.len() == 2 && pair.bytes().all(|c| c.is_ascii_hexdigit());
            // `from_str_radix` accepts exactly the two hexadecimal digits checked above.
            u8::from_str_radix(pair, 16).ok().filter(|_| valid).ok_or(PinParseError::InvalidHex)
        };
        let bytes: Vec<u8> = if digest.contains(':') {
            digest.split(':').map(hex_byte).collect::<Result<_, _>>()?
        } else if digest.len() % 2 == 0 && digest.is_ascii() {
            // Chunks of an ASCII string of even length are two bytes each.
            digest
                .as_bytes()
                .chunks_exact(2)
                .map(|pair| hex_byte(std::str::from_utf8(pair).unwrap_or("")))
                .collect::<Result<_, _>>()?
        } else {
            return Err(PinParseError::InvalidHex);
        };
        Self::from_digest(algorithm, &bytes)
    }
}

/// Why a pin could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PinParseError {
    /// No `<algorithm>:` prefix, including a bare digest such as `AB:CD:...` or 64 hex digits.
    MissingAlgorithm,
    /// A prefix that names no [`PinAlgorithm`].
    UnknownAlgorithm(String),
    /// The digest is not hexadecimal.
    InvalidHex,
    /// The digest has the wrong length for its algorithm.
    WrongLength {
        /// The algorithm the pin names.
        algorithm: PinAlgorithm,
        /// The digest length it needs, in bytes.
        expected: usize,
        /// The length that was given, in bytes.
        found: usize,
    },
}

impl fmt::Display for PinParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PinParseError::MissingAlgorithm => f.write_str("the pin has no algorithm prefix such as `sha256:`"),
            PinParseError::UnknownAlgorithm(name) => write!(f, "unknown pin algorithm {name:?}"),
            PinParseError::InvalidHex => f.write_str("the pin digest is not hexadecimal"),
            PinParseError::WrongLength { algorithm, expected, found } => {
                write!(f, "a {algorithm} digest is {expected} bytes long, not {found}")
            }
        }
    }
}

impl std::error::Error for PinParseError {}

/// The pin of the leaf certificate the server presented in the handshake of `stream`, `None` when it
/// presented none: the first-use step of trust on first use, taken after TLS and before the Mumble handshake
/// (so before the password is sent).
pub fn peer_pin<IO>(stream: &TlsStream<IO>, algorithm: PinAlgorithm) -> Option<CertificatePin> {
    peer_certificates(stream)?.first().map(|leaf| CertificatePin::of(leaf, algorithm))
}

// ---------------------------------------------------------------------------------------------
// Pinning the server certificate (ADR-0058 D-1)
// ---------------------------------------------------------------------------------------------

/// [`pin_server_certificate`] was given no pin: a pinned config with nothing to match would refuse every
/// server, or, worse, be mistaken for a config that checks something.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoPins;

impl fmt::Display for NoPins {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("no certificate pin was given")
    }
}

impl std::error::Error for NoPins {}

/// The refusal of a pinned config: the leaf certificate the server presented matched no pin (and, for a config
/// made by [`pin_or_pkix_server_certificate`], did not validate either), or the config was made by
/// [`refuse_server_certificate`], which trusts nothing. It travels
/// inside the TLS error ([`pin_mismatch`], [`ConnectError::pin_mismatch`](crate::connect::ConnectError::pin_mismatch)),
/// so an application can show the presented certificate and its pin (a prompt of a client with a user) or
/// record them (a bot) with no second connection.
///
/// Nothing of the Mumble protocol has been sent when this is returned: the TLS handshake ends with an alert
/// before the `Version` and `Authenticate` messages, so no password leaves the client, and no client
/// certificate has been presented.
#[derive(Debug, Clone)]
pub struct CertificatePinMismatch {
    presented: CertificateDer<'static>,
    expected: Arc<[CertificatePin]>,
    pkix: Option<TlsError>,
}

impl CertificatePinMismatch {
    /// The DER of the leaf certificate the server presented.
    pub fn presented_certificate(&self) -> &CertificateDer<'static> {
        &self.presented
    }

    /// The pin of the presented certificate with `algorithm`, in the form to store.
    pub fn presented_pin(&self, algorithm: PinAlgorithm) -> CertificatePin {
        CertificatePin::of(&self.presented, algorithm)
    }

    /// The pins the config was given; empty for a config made by [`refuse_server_certificate`].
    pub fn expected(&self) -> &[CertificatePin] {
        &self.expected
    }

    /// Why the chain did not validate, for a config made by [`pin_or_pkix_server_certificate`]; `None` for one
    /// made by [`pin_server_certificate`], which does not validate chains.
    pub fn pkix_error(&self) -> Option<&TlsError> {
        self.pkix.as_ref()
    }
}

impl fmt::Display for CertificatePinMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.expected.is_empty() && self.pkix.is_none() {
            return f.write_str("the server certificate was refused because no certificate is trusted yet");
        }
        write!(f, "the server certificate matches none of the {} pinned certificates", self.expected.len())?;
        match &self.pkix {
            Some(reason) => write!(f, " and does not validate: {reason}"),
            None => Ok(()),
        }
    }
}

impl std::error::Error for CertificatePinMismatch {}

/// The pin mismatch inside the error of [`connect`] or [`connect_with_config`], if that is why the TLS
/// handshake failed.
pub fn pin_mismatch(error: &std::io::Error) -> Option<&CertificatePinMismatch> {
    let tls_error = error.get_ref()?.downcast_ref::<TlsError>()?;
    match tls_error {
        TlsError::InvalidCertificate(CertificateError::Other(other)) => {
            other.0.downcast_ref::<CertificatePinMismatch>()
        }
        _ => None,
    }
}

/// Accepts a server whose leaf certificate matches one of its pins or, when `pkix` is set, whose chain
/// validates; the handshake signature is still verified with the provider, as without pins.
///
/// # Security
///
/// A matching pin is accepted before, and without, PKIX validation: no expiry, no server name and no chain
/// check apply to it. Only the handshake signature is still verified, so the server must hold the key of the
/// pinned certificate. A pin is therefore a person's decision about one certificate: pass as accepting pins only
/// certificates a person accepted without a valid chain, or a first-use decision. Do not pass the pin of a
/// certificate that was accepted because its chain validated: it would keep the certificate accepted after it
/// expires, is revoked or is issued for another name. A consumer that remembers such a pin classifies the
/// certificate with it (compares it with the presented one) instead.
#[derive(Debug)]
struct PinnedServerCert {
    provider: Arc<CryptoProvider>,
    pins: Arc<[CertificatePin]>,
    pkix: Option<Arc<WebPkiServerVerifier>>,
}

impl PinnedServerCert {
    fn allows(&self, certificate: &CertificateDer<'_>) -> bool {
        // One digest per algorithm in use, however many pins share it.
        let mut digests: Vec<(PinAlgorithm, Vec<u8>)> = Vec::new();
        self.pins.iter().any(|pin| {
            let algorithm = pin.algorithm();
            let position = match digests.iter().position(|(known, _)| *known == algorithm) {
                Some(position) => position,
                None => {
                    digests.push((algorithm, algorithm.digest(certificate.as_ref())));
                    digests.len() - 1
                }
            };
            *pin.digest() == *digests[position].1
        })
    }
}

impl ServerCertVerifier for PinnedServerCert {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        if self.allows(end_entity) {
            return Ok(ServerCertVerified::assertion());
        }
        // Not pinned: the chain may still validate for this server name (RFC 5280, RFC 6125), as the official
        // client accepts a certificate that passes validation.
        let pkix = match &self.pkix {
            Some(pkix) => match pkix.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now) {
                Ok(verified) => return Ok(verified),
                Err(reason) => Some(reason),
            },
            None => None,
        };
        let mismatch = CertificatePinMismatch {
            presented: end_entity.clone().into_owned(),
            expected: Arc::clone(&self.pins),
            pkix,
        };
        Err(TlsError::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(mismatch)))))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12(&self.provider, message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13(&self.provider, message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// Makes `config` accept a server only when its leaf certificate matches one of `pins` (several pins allow a
/// planned change of certificate). The TLS handshake signature is still verified with `config`'s crypto
/// provider, as without pins, so a server must also hold the key of the certificate it presents. Works on a
/// config with or without a client certificate ([`client_config`], [`client_config_with_client_auth`]).
///
/// Replaces whatever server verifier `config` had, including one the caller installed; a second call
/// replaces the first. A session ticket stored by a connection made with another verifier is not resumed
/// (rustls ties resumption to the verifier), so a pinned config never skips the pin check.
///
/// # Security
///
/// A pin that matches is accepted before, and without, PKIX validation: no expiry, no server name and no chain
/// check apply to it. Only the handshake signature is still verified, so the server must hold the key of the
/// pinned certificate. A pin is therefore a person's decision about one certificate: pass as accepting pins only
/// certificates a person accepted without a valid chain, or a first-use decision. Do not pass the pin of a
/// certificate that was accepted because its chain validated: it would keep the certificate accepted after it
/// expires, is revoked or is issued for another name. A consumer that remembers such a pin classifies the
/// certificate with it (compares it with the presented one) instead.
///
/// # Errors
///
/// [`NoPins`] when `pins` is empty; `config` is left as it was.
pub fn pin_server_certificate(config: &mut ClientConfig, pins: Vec<CertificatePin>) -> Result<(), NoPins> {
    if pins.is_empty() {
        return Err(NoPins);
    }
    let provider = Arc::clone(config.crypto_provider());
    config.dangerous().set_certificate_verifier(Arc::new(PinnedServerCert { provider, pins: pins.into(), pkix: None }));
    Ok(())
}

/// Makes `config` refuse every server certificate, and report the presented one in the refusal: the TLS handshake
/// fails with a [`CertificatePinMismatch`] whose [`expected`](CertificatePinMismatch::expected) is empty and whose
/// [`pkix_error`](CertificatePinMismatch::pkix_error) is `None`. A client that knows no pin for a server and has no
/// roots uses it to show the certificate to a person before anything is sent: no Mumble message, no password and
/// no client certificate leave the client, unlike a first use with [`client_config`]'s accept-any verifier, which
/// completes the handshake. After the person accepts, the next attempt passes the presented pin to
/// [`pin_server_certificate`].
///
/// Replaces whatever server verifier `config` had, as [`pin_server_certificate`] does; the handshake signature
/// check of the other configs is never reached, since every certificate is refused first.
pub fn refuse_server_certificate(config: &mut ClientConfig) {
    let provider = Arc::clone(config.crypto_provider());
    config.dangerous().set_certificate_verifier(Arc::new(PinnedServerCert {
        provider,
        pins: Arc::from(Vec::<CertificatePin>::new()),
        pkix: None,
    }));
}

/// "PKIX valid, or pinned", the official client's rule: makes `config` accept a server whose leaf certificate
/// matches one of `pins`, **or** whose certificate chain validates against `roots` for the server name
/// (RFC 5280 path validation, RFC 6125 name check, with the time and any stapled OCSP response, as rustls's
/// `WebPkiServerVerifier` does). A server with a public certificate then needs no pin and keeps working when
/// the certificate is renewed; a server with a self-signed certificate, or reached by an address the
/// certificate does not name, falls back to the pins. `pins` may be empty: the config then accepts what
/// validates and nothing else.
///
/// The roots are the application's (for example `webpki-roots` or the system's certificates): this crate
/// adds no root store. Like [`pin_server_certificate`], it replaces the config's server verifier, verifies the
/// handshake signature with the config's provider, and fails the handshake with a
/// [`CertificatePinMismatch`] (carrying [`pkix_error`](CertificatePinMismatch::pkix_error)) when neither holds.
///
/// # Security
///
/// The pins keep their meaning in this config: a pin that matches is accepted before, and without, PKIX
/// validation; no expiry, no server name and no chain check apply to it. Only the handshake signature is still
/// verified, so the server must hold the key of the pinned certificate. A pin is therefore a person's decision
/// about one certificate: pass as accepting pins only certificates a person accepted without a valid chain, or a
/// first-use decision. Do not pass the pin of a certificate that was accepted because its chain validated: it
/// would keep the certificate accepted after it expires, is revoked or is issued for another name. A consumer that
/// remembers such a pin classifies the certificate with it (compares it with the presented one) instead.
///
/// # Errors
///
/// The error of rustls's verifier builder, for example when `roots` is empty; `config` is left as it was.
pub fn pin_or_pkix_server_certificate(
    config: &mut ClientConfig,
    pins: Vec<CertificatePin>,
    roots: Arc<RootCertStore>,
) -> Result<(), VerifierBuilderError> {
    let provider = Arc::clone(config.crypto_provider());
    let pkix = WebPkiServerVerifier::builder_with_provider(roots, Arc::clone(&provider)).build()?;
    config.dangerous().set_certificate_verifier(Arc::new(PinnedServerCert {
        provider,
        pins: pins.into(),
        pkix: Some(pkix),
    }));
    Ok(())
}

#[cfg(test)]
mod tests {
    use rustls::pki_types::{PrivatePkcs1KeyDer, PrivatePkcs8KeyDer};
    use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
    use rustls::{DistinguishedName, ServerConfig};
    use tokio_rustls::TlsAcceptor;

    use super::*;
    use crate::{handshake, tcp};

    use crate::test_support::{test_server_config, TEST_CERT_DER, TEST_KEY_DER};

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
        // `Connection::from_stream`'s `AsyncRead + AsyncWrite` bound is satisfied by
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
        let client_tls = connect(client_io, server_name).await.unwrap();

        let (_connection, outcome) = crate::connection::Connection::from_stream(
            client_tls,
            &handshake::ClientInfo::default(),
            &handshake::Credentials::new("librumble-test"),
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

    // ---- certificate pins ---------------------------------------------------------------------------

    /// FIPS 180-4 example: SHA-256("abc").
    const SHA256_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn abc_pin() -> CertificatePin {
        CertificatePin::of(&CertificateDer::from(b"abc".to_vec()), PinAlgorithm::Sha256)
    }

    #[test]
    fn sha256_matches_the_fips_vector() {
        assert_eq!(abc_pin().to_string(), format!("sha256:{SHA256_ABC}"));
        assert_eq!(PinAlgorithm::Sha256.digest(b"").len(), PinAlgorithm::Sha256.digest_len());
        assert!(abc_pin().matches(&CertificateDer::from(b"abc".to_vec())));
        assert!(!abc_pin().matches(&CertificateDer::from(b"abd".to_vec())));
    }

    #[test]
    fn pin_text_round_trip() {
        let pin = abc_pin();
        let text = pin.to_string();
        assert_eq!(text, format!("sha256:{SHA256_ABC}"));
        assert_eq!(text.parse::<CertificatePin>().unwrap(), pin);
        // Upper case, and `:` between bytes, as a certificate viewer shows a fingerprint.
        assert_eq!(format!("sha256:{}", SHA256_ABC.to_uppercase()).parse::<CertificatePin>().unwrap(), pin);
        let colons: Vec<String> =
            SHA256_ABC.as_bytes().chunks(2).map(|b| String::from_utf8_lossy(b).into_owned()).collect();
        assert_eq!(format!("sha256:{}", colons.join(":")).parse::<CertificatePin>().unwrap(), pin);
        assert_eq!(format!("  SHA256:{SHA256_ABC}\n").parse::<CertificatePin>().unwrap(), pin);
        assert_eq!(format!("{pin:?}"), format!("CertificatePin(sha256:{SHA256_ABC})"));
        assert_eq!(pin.algorithm(), PinAlgorithm::Sha256);
        assert_eq!(pin.digest().len(), 32);
    }

    #[test]
    fn pin_parse_errors() {
        let parse = |text: &str| text.parse::<CertificatePin>();
        assert_eq!(parse(&format!("sha1:{}", &SHA256_ABC[..40])), Err(PinParseError::UnknownAlgorithm("sha1".into())));
        assert_eq!(parse(&format!("md5:{}", &SHA256_ABC[..32])), Err(PinParseError::UnknownAlgorithm("md5".into())));
        // A bare digest says nothing about what it hashes, with or without separators.
        assert_eq!(parse(SHA256_ABC), Err(PinParseError::MissingAlgorithm));
        assert_eq!(parse("AB:CD:EF"), Err(PinParseError::MissingAlgorithm));
        assert_eq!(parse(""), Err(PinParseError::MissingAlgorithm));
        assert_eq!(parse(&format!(":{SHA256_ABC}")), Err(PinParseError::MissingAlgorithm));
        assert_eq!(
            parse("sha256"),
            Err(PinParseError::WrongLength { algorithm: PinAlgorithm::Sha256, expected: 32, found: 0 })
        );
        assert_eq!(
            parse(&format!("sha256:{}", &SHA256_ABC[..63])),
            Err(PinParseError::InvalidHex),
            "an odd number of digits"
        );
        assert_eq!(parse(&format!("sha256:{}zz", &SHA256_ABC[..62])), Err(PinParseError::InvalidHex));
        let short = &SHA256_ABC[..62];
        assert_eq!(
            parse(&format!("sha256:{short}")),
            Err(PinParseError::WrongLength { algorithm: PinAlgorithm::Sha256, expected: 32, found: 31 })
        );
        assert_eq!(
            parse(&format!("sha256:{SHA256_ABC}00")),
            Err(PinParseError::WrongLength { algorithm: PinAlgorithm::Sha256, expected: 32, found: 33 })
        );
        assert!(PinParseError::InvalidHex.to_string().contains("hexadecimal"));
    }

    #[test]
    fn pin_parse_rejects_misplaced_colons() {
        let parse = |text: &str| text.parse::<CertificatePin>();
        let colons: String =
            SHA256_ABC.as_bytes().chunks(2).map(|p| std::str::from_utf8(p).unwrap()).collect::<Vec<_>>().join(":");
        let expected = parse(&format!("sha256:{SHA256_ABC}")).unwrap();
        assert_eq!(parse(&format!("sha256:{colons}")), Ok(expected));
        let nibble_colon = format!("sha256:{}:0", &SHA256_ABC[..63]);
        for bad in [
            nibble_colon,
            format!("sha256::::{SHA256_ABC}:::"),
            format!("sha256:{colons}:"),
            format!("sha256::{colons}"),
            format!("sha256:{}::{}", &colons[..2], &colons[3..]),
            format!("sha256:{}:{}", &SHA256_ABC[..3], &colons[4..]),
        ] {
            assert_eq!(parse(&bad), Err(PinParseError::InvalidHex), "{bad}");
        }
    }

    #[test]
    fn from_digest_checks_the_length() {
        assert_eq!(CertificatePin::from_digest(PinAlgorithm::Sha256, abc_pin().digest()).unwrap(), abc_pin());
        assert_eq!(
            CertificatePin::from_digest(PinAlgorithm::Sha256, &[0; 20]),
            Err(PinParseError::WrongLength { algorithm: PinAlgorithm::Sha256, expected: 32, found: 20 })
        );
    }

    #[tokio::test]
    async fn the_pin_of_the_presented_leaf_is_read_after_the_handshake() {
        let (client_io, server_io) = tokio::io::duplex(8192);
        let server =
            tokio::spawn(
                async move { TlsAcceptor::from(Arc::new(test_server_config())).accept(server_io).await.unwrap() },
            );
        let stream = connect(client_io, ServerName::try_from("librumble-test.invalid").unwrap()).await.unwrap();
        let pin = peer_pin(&stream, PinAlgorithm::Sha256).unwrap();
        assert_eq!(pin, CertificatePin::of(&CertificateDer::from(TEST_CERT_DER.to_vec()), PinAlgorithm::Sha256));
        assert!(pin.matches(&CertificateDer::from(TEST_CERT_DER.to_vec())));
        drop(server.await.unwrap());
    }

    // ---- pinning the server certificate -------------------------------------------------------------

    fn test_cert() -> CertificateDer<'static> {
        CertificateDer::from(TEST_CERT_DER.to_vec())
    }

    fn right_pin() -> CertificatePin {
        CertificatePin::of(&test_cert(), PinAlgorithm::Sha256)
    }

    fn wrong_pin() -> CertificatePin {
        abc_pin()
    }

    fn pinned(pins: Vec<CertificatePin>) -> ClientConfig {
        let mut config = client_config();
        pin_server_certificate(&mut config, pins).unwrap();
        config
    }

    /// Connects `config` to an in-process server with `server_config`, returning the client's result and
    /// whether the server's handshake completed.
    async fn connect_to(
        config: ClientConfig,
        server_config: ServerConfig,
    ) -> (std::io::Result<TlsStream<tokio::io::DuplexStream>>, bool) {
        let (client_io, server_io) = tokio::io::duplex(8192);
        let server =
            tokio::spawn(async move { TlsAcceptor::from(Arc::new(server_config)).accept(server_io).await.is_ok() });
        let server_name = ServerName::try_from("librumble-test.invalid").unwrap();
        let client = connect_with_config(client_io, server_name, Arc::new(config)).await;
        (client, server.await.unwrap())
    }

    #[tokio::test]
    async fn pinned_config_connects_to_the_pinned_server() {
        let (client, server_done) = connect_to(pinned(vec![right_pin()]), test_server_config()).await;
        assert!(server_done);
        assert_eq!(peer_certificates(&client.unwrap()).map(<[_]>::len), Some(1));
    }

    #[tokio::test]
    async fn a_wrong_pin_fails_the_tls_handshake_before_any_message() {
        let (client, server_done) = connect_to(pinned(vec![wrong_pin()]), test_server_config()).await;
        let error = client.expect_err("a certificate that matches no pin is refused");
        assert!(!server_done, "the server's handshake does not complete, so no Mumble frame can follow");
        let mismatch = pin_mismatch(&error).expect("the refusal carries the mismatch");
        assert_eq!(mismatch.presented_certificate().as_ref(), TEST_CERT_DER);
        assert_eq!(mismatch.presented_pin(PinAlgorithm::Sha256), right_pin());
        assert_eq!(mismatch.expected(), [wrong_pin()]);
        assert!(mismatch.to_string().contains("1 pinned"));
    }

    #[tokio::test]
    async fn an_error_that_is_not_a_pin_mismatch_is_not_reported_as_one() {
        let (client_io, server_io) = tokio::io::duplex(8192);
        drop(server_io); // nothing to handshake with
        let server_name = ServerName::try_from("librumble-test.invalid").unwrap();
        let error = connect_with_config(client_io, server_name, Arc::new(pinned(vec![right_pin()]))).await.unwrap_err();
        assert!(pin_mismatch(&error).is_none());
        assert!(pin_mismatch(&std::io::Error::other("plain")).is_none());
    }

    #[tokio::test]
    async fn any_of_several_pins_is_enough() {
        let (client, _) = connect_to(pinned(vec![wrong_pin(), right_pin()]), test_server_config()).await;
        client.unwrap();
        let (client, _) = connect_to(pinned(vec![right_pin(), wrong_pin()]), test_server_config()).await;
        client.unwrap();
    }

    #[tokio::test]
    async fn a_refusing_config_refuses_the_server_and_reports_its_certificate() {
        let mut config = client_config();
        refuse_server_certificate(&mut config);
        let (client, server_done) = connect_to(config, test_server_config()).await;
        let error = client.expect_err("every certificate is refused");
        assert!(!server_done, "the server's handshake does not complete, so no Mumble frame can follow");
        let mismatch = pin_mismatch(&error).expect("the refusal carries the presented certificate");
        assert_eq!(mismatch.presented_certificate().as_ref(), TEST_CERT_DER);
        assert_eq!(mismatch.presented_pin(PinAlgorithm::Sha256), right_pin());
        assert!(mismatch.expected().is_empty());
        assert!(mismatch.pkix_error().is_none());
        assert_eq!(mismatch.to_string(), "the server certificate was refused because no certificate is trusted yet");
        // The presented pin is what the next attempt pins.
        let (client, _) =
            connect_to(pinned(vec![mismatch.presented_pin(PinAlgorithm::Sha256)]), test_server_config()).await;
        client.unwrap();
    }

    #[tokio::test]
    async fn a_refusing_config_replaces_a_pinned_verifier() {
        let mut config = pinned(vec![right_pin()]);
        refuse_server_certificate(&mut config);
        let (client, _) = connect_to(config, test_server_config()).await;
        assert!(pin_mismatch(&client.unwrap_err()).is_some_and(|mismatch| mismatch.expected().is_empty()));
    }

    #[tokio::test]
    async fn pins_work_with_a_client_certificate() {
        let key = || PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TEST_KEY_DER.to_vec()));
        let with_pins = |pins| {
            let mut config = client_config_with_client_auth(vec![test_cert()], key()).unwrap();
            pin_server_certificate(&mut config, pins).unwrap();
            config
        };
        let (client, server_done) = connect_to(with_pins(vec![right_pin()]), client_auth_server_config()).await;
        client.unwrap();
        assert!(server_done, "the server saw the client certificate");
        let (client, server_done) = connect_to(with_pins(vec![wrong_pin()]), client_auth_server_config()).await;
        assert!(pin_mismatch(&client.unwrap_err()).is_some());
        assert!(!server_done);
    }

    #[tokio::test]
    async fn no_pins_is_refused_and_leaves_the_config_alone() {
        let mut config = client_config();
        assert_eq!(pin_server_certificate(&mut config, vec![]), Err(NoPins));
        assert!(NoPins.to_string().contains("no certificate pin"));
        // Still the accept-any verifier it was.
        connect_to(config, test_server_config()).await.0.unwrap();
        // And a config that was pinned stays pinned after a refused second call.
        let mut config = pinned(vec![wrong_pin()]);
        assert_eq!(pin_server_certificate(&mut config, vec![]), Err(NoPins));
        assert!(connect_to(config, test_server_config()).await.0.is_err());
    }

    #[tokio::test]
    async fn pinning_replaces_the_verifier() {
        let mut config = pinned(vec![right_pin()]);
        pin_server_certificate(&mut config, vec![wrong_pin()]).unwrap();
        assert!(connect_to(config, test_server_config()).await.0.is_err(), "the old pin is gone");
        let mut config = pinned(vec![wrong_pin()]);
        pin_server_certificate(&mut config, vec![right_pin()]).unwrap();
        connect_to(config, test_server_config()).await.0.unwrap();
    }

    #[tokio::test]
    async fn a_stored_ticket_does_not_skip_the_pin() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // The server sends TLS 1.3 tickets after the handshake; the client stores one when it reads.
        let server_config = Arc::new(test_server_config());
        let session = |config: Arc<ClientConfig>| {
            let server_config = Arc::clone(&server_config);
            async move {
                let (client_io, server_io) = tokio::io::duplex(8192);
                let server = tokio::spawn(async move {
                    let mut tls = TlsAcceptor::from(server_config).accept(server_io).await.unwrap();
                    tls.write_all(b"x").await.unwrap();
                    tls.flush().await.unwrap();
                    tls
                });
                let server_name = ServerName::try_from("librumble-test.invalid").unwrap();
                let client = connect_with_config(client_io, server_name, config).await;
                let outcome = match client {
                    Ok(mut tls) => {
                        let mut byte = [0u8; 1];
                        tls.read_exact(&mut byte).await.unwrap();
                        Ok(tls.get_ref().1.handshake_kind())
                    }
                    Err(error) => Err(error),
                };
                drop(server.await);
                outcome
            }
        };
        let open = Arc::new(client_config());
        assert_eq!(session(Arc::clone(&open)).await.unwrap(), Some(rustls::HandshakeKind::Full));
        assert_eq!(
            session(Arc::clone(&open)).await.unwrap(),
            Some(rustls::HandshakeKind::Resumed),
            "the accept-any config resumes, so the ticket is really stored"
        );
        // A copy of that config shares its ticket store; with a wrong pin it must still refuse the server.
        let mut wrong = (*open).clone();
        pin_server_certificate(&mut wrong, vec![wrong_pin()]).unwrap();
        let error = session(Arc::new(wrong)).await.expect_err("a ticket must not stand in for the pin");
        assert!(pin_mismatch(&error).is_some());
    }

    /// A server that presents the pinned certificate but signs with another key.
    #[derive(Debug)]
    struct ImpostorResolver(Arc<rustls::sign::CertifiedKey>);

    impl rustls::server::ResolvesServerCert for ImpostorResolver {
        fn resolve(&self, _client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(Arc::clone(&self.0))
        }
    }

    #[tokio::test]
    async fn a_pin_does_not_replace_the_proof_of_the_key() {
        let other_key = PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(RSA_KEY_PKCS1_DER.to_vec()));
        let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&other_key).unwrap();
        let impostor = ImpostorResolver(Arc::new(rustls::sign::CertifiedKey::new(vec![test_cert()], signing_key)));
        let server_config = || {
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(ImpostorResolver(Arc::clone(&impostor.0))))
        };
        // The certificate is the pinned one, but the server cannot sign for it: refused, by a signature
        // error and not as a pin mismatch.
        let (client, server_done) = connect_to(pinned(vec![right_pin()]), server_config()).await;
        let error = client.expect_err("the handshake signature does not verify");
        assert!(pin_mismatch(&error).is_none());
        assert!(!server_done);
        // The accept-any config has the same check.
        assert!(connect_to(client_config(), server_config()).await.0.is_err());
    }

    #[test]
    fn a_verifier_without_pins_accepts_nothing() {
        // `pin_server_certificate` refuses an empty list; `refuse_server_certificate` builds this verifier on purpose.
        let verifier = PinnedServerCert {
            provider: Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
            pins: Arc::from(Vec::<CertificatePin>::new()),
            pkix: None,
        };
        let name = ServerName::try_from("librumble-test.invalid").unwrap();
        let verdict = verifier.verify_server_cert(&test_cert(), &[], &name, &[], UnixTime::now());
        assert!(verdict.is_err());
    }

    // ---- PKIX valid, or pinned ----------------------------------------------------------------------

    // A test CA and a leaf for `librumble-test.invalid`, long-lived, made with the `openssl` CLI (see the work
    // log for the commands); non-secret test material.
    const CA_CERT_DER: &[u8] = include_bytes!("../tests/fixtures/ca_cert.der");
    const PKIX_LEAF_CERT_DER: &[u8] = include_bytes!("../tests/fixtures/pkix_leaf_cert.der");
    const PKIX_LEAF_KEY_DER: &[u8] = include_bytes!("../tests/fixtures/pkix_leaf_key.der");

    fn ca_roots() -> Arc<RootCertStore> {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(CA_CERT_DER.to_vec())).unwrap();
        Arc::new(roots)
    }

    fn pkix_server_config() -> ServerConfig {
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(PKIX_LEAF_KEY_DER.to_vec()));
        ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(PKIX_LEAF_CERT_DER.to_vec())], key)
            .expect("test fixture cert/key must be valid")
    }

    fn pkix_or_pinned(pins: Vec<CertificatePin>) -> ClientConfig {
        let mut config = client_config();
        pin_or_pkix_server_certificate(&mut config, pins, ca_roots()).unwrap();
        config
    }

    /// As `connect_to`, for the server name `name`.
    async fn connect_named(
        name: &'static str,
        config: ClientConfig,
        server_config: ServerConfig,
    ) -> std::io::Result<TlsStream<tokio::io::DuplexStream>> {
        let (client_io, server_io) = tokio::io::duplex(8192);
        let server = tokio::spawn(async move { TlsAcceptor::from(Arc::new(server_config)).accept(server_io).await });
        let client = connect_with_config(client_io, ServerName::try_from(name).unwrap(), Arc::new(config)).await;
        drop(server.await);
        client
    }

    #[tokio::test]
    async fn pkix_or_pin_accepts_a_valid_chain() {
        // No pin at all: the chain validates against the application's roots for the server name.
        let client = connect_named("librumble-test.invalid", pkix_or_pinned(vec![]), pkix_server_config()).await;
        client.unwrap();
        // A pin that does not match changes nothing for a valid chain.
        let client =
            connect_named("librumble-test.invalid", pkix_or_pinned(vec![wrong_pin()]), pkix_server_config()).await;
        client.unwrap();
    }

    #[tokio::test]
    async fn pkix_or_pin_falls_back_to_the_pin() {
        // The self-signed test certificate has no anchor and no name: validation fails, the pins decide.
        let refused = connect_named("librumble-test.invalid", pkix_or_pinned(vec![wrong_pin()]), test_server_config())
            .await
            .unwrap_err();
        let mismatch = pin_mismatch(&refused).expect("neither valid nor pinned");
        assert!(mismatch.pkix_error().is_some(), "the reason validation failed is carried");
        assert!(mismatch.to_string().contains("does not validate"), "{mismatch}");
        assert_eq!(mismatch.presented_pin(PinAlgorithm::Sha256), right_pin());
        connect_named("librumble-test.invalid", pkix_or_pinned(vec![right_pin()]), test_server_config()).await.unwrap();
        // No pin and no validity: refused, with the pin to record.
        let refused =
            connect_named("librumble-test.invalid", pkix_or_pinned(vec![]), test_server_config()).await.unwrap_err();
        assert_eq!(pin_mismatch(&refused).unwrap().presented_pin(PinAlgorithm::Sha256), right_pin());
    }

    #[tokio::test]
    async fn pkix_or_pin_checks_the_name() {
        // A valid chain for another name is not valid for this one.
        let refused = connect_named("other.invalid", pkix_or_pinned(vec![]), pkix_server_config()).await.unwrap_err();
        assert!(pin_mismatch(&refused).unwrap().pkix_error().is_some());
        // The pin of that certificate still admits it under any name.
        let pin = CertificatePin::of(&CertificateDer::from(PKIX_LEAF_CERT_DER.to_vec()), PinAlgorithm::Sha256);
        connect_named("other.invalid", pkix_or_pinned(vec![pin]), pkix_server_config()).await.unwrap();
    }

    #[tokio::test]
    async fn pkix_or_pin_without_roots_is_an_error_and_leaves_the_config_alone() {
        let mut config = pinned(vec![wrong_pin()]);
        let result = pin_or_pkix_server_certificate(&mut config, vec![right_pin()], Arc::new(RootCertStore::empty()));
        assert!(result.is_err());
        // Still the pin-only config it was: the wrong pin refuses.
        assert!(connect_to(config, test_server_config()).await.0.is_err());
    }

    #[tokio::test]
    async fn pin_only_configs_do_not_validate_chains() {
        // A valid chain that is not pinned is refused by a pin-only config: no PKIX without the roots.
        let refused =
            connect_named("librumble-test.invalid", pinned(vec![wrong_pin()]), pkix_server_config()).await.unwrap_err();
        assert!(pin_mismatch(&refused).unwrap().pkix_error().is_none());
    }

    // A self-signed leaf for `librumble-test.invalid` whose validity ended on 2020-01-02, non-secret. Made with the
    // `openssl` CLI (`openssl ca -selfsign` with `-startdate`/`-enddate`, as the leaf of the PKIX fixtures):
    //   openssl ecparam -name prime256v1 -genkey -noout -out k.pem
    //   openssl pkcs8 -topk8 -nocrypt -in k.pem -outform DER -out expired_leaf_key.der
    //   openssl req -new -key k.pem -subj "/CN=librumble-test.invalid" -out l.csr
    //   openssl ca -batch -config ca.cnf -selfsign -keyfile k.pem -in l.csr -startdate 20200101000000Z \
    //     -enddate 20200102000000Z -extfile ext.cnf -notext -out l.pem   # ext.cnf as for pkix_leaf_cert.der
    //   openssl x509 -in l.pem -outform DER -out expired_leaf_cert.der
    const EXPIRED_LEAF_CERT_DER: &[u8] = include_bytes!("../tests/fixtures/expired_leaf_cert.der");
    const EXPIRED_LEAF_KEY_DER: &[u8] = include_bytes!("../tests/fixtures/expired_leaf_key.der");

    fn expired_server_config() -> ServerConfig {
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(EXPIRED_LEAF_KEY_DER.to_vec()));
        ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(EXPIRED_LEAF_CERT_DER.to_vec())], key)
            .expect("test fixture cert/key must be valid")
    }

    fn expired_pin() -> CertificatePin {
        CertificatePin::of(&CertificateDer::from(EXPIRED_LEAF_CERT_DER.to_vec()), PinAlgorithm::Sha256)
    }

    #[tokio::test]
    async fn a_matching_pin_is_accepted_without_pkix_checks_of_expiry() {
        // The certificate expired in 2020 and names this server: only the pin lets it in.
        let name = "librumble-test.invalid";
        let refused = connect_named(name, pkix_or_pinned(vec![]), expired_server_config()).await.unwrap_err();
        assert!(pin_mismatch(&refused).unwrap().pkix_error().is_some(), "validation rejects the expired leaf");
        // Pin-only and PKIX-or-pin configs both accept it once it is pinned.
        connect_named(name, pinned(vec![expired_pin()]), expired_server_config()).await.unwrap();
        connect_named(name, pkix_or_pinned(vec![expired_pin()]), expired_server_config()).await.unwrap();
    }

    #[tokio::test]
    async fn a_matching_pin_is_accepted_without_pkix_checks_of_the_name() {
        // The chain is valid for `librumble-test.invalid` only; under another name the pin alone admits it, in
        // both kinds of config.
        let pin = CertificatePin::of(&CertificateDer::from(PKIX_LEAF_CERT_DER.to_vec()), PinAlgorithm::Sha256);
        connect_named("other.invalid", pinned(vec![pin.clone()]), pkix_server_config()).await.unwrap();
        connect_named("other.invalid", pkix_or_pinned(vec![pin]), pkix_server_config()).await.unwrap();
    }

    #[tokio::test]
    async fn a_matching_pin_is_still_refused_when_the_key_is_not_proven() {
        // The expired certificate is pinned in both kinds of config, but the server presents it with another
        // key: refused by the handshake signature, not as a pin mismatch. Same check as
        // `a_pin_does_not_replace_the_proof_of_the_key`, on the PKIX-or-pin verifier too.
        let other_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(PKIX_LEAF_KEY_DER.to_vec()));
        let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&other_key).unwrap();
        let certified = Arc::new(rustls::sign::CertifiedKey::new(
            vec![CertificateDer::from(EXPIRED_LEAF_CERT_DER.to_vec())],
            signing_key,
        ));
        for config in [pinned(vec![expired_pin()]), pkix_or_pinned(vec![expired_pin()])] {
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let server_config = ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(ImpostorResolver(Arc::clone(&certified))));
            let refused = connect_named("librumble-test.invalid", config, server_config).await.unwrap_err();
            assert!(pin_mismatch(&refused).is_none(), "{refused}");
        }
    }

    #[tokio::test]
    async fn connect_address_reports_the_mismatch() {
        use crate::connect::{connect_address, ConnectError, ConnectStage, Timeouts};

        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            TlsAcceptor::from(Arc::new(test_server_config())).accept(stream).await.is_ok()
        });
        let error = connect_address(
            address,
            ServerName::try_from("librumble-test.invalid").unwrap(),
            Arc::new(pinned(vec![wrong_pin()])),
            &Timeouts::default(),
            || {},
        )
        .await
        .map(|_| ())
        .unwrap_err();
        assert!(matches!(error, ConnectError::Tls(_)));
        assert_eq!(error.stage(), Some(ConnectStage::TlsHandshake));
        assert_eq!(error.pin_mismatch().unwrap().presented_pin(PinAlgorithm::Sha256), right_pin());
        assert!(!server.await.unwrap());
        // Other errors carry none.
        assert!(ConnectError::NoAddress.pin_mismatch().is_none());
    }

    /// Trust on first use for a client with no user (a bot): the first certificate of a server is accepted
    /// and recorded without interaction, later connections are pinned to it, a changed certificate is refused
    /// with the pin of what was presented.
    #[tokio::test]
    async fn trust_on_first_use_without_interaction() {
        // First use: accept anything, then read the pin before sending any Mumble message.
        let (client_io, server_io) = tokio::io::duplex(8192);
        let server =
            tokio::spawn(
                async move { TlsAcceptor::from(Arc::new(test_server_config())).accept(server_io).await.unwrap() },
            );
        let name = || ServerName::try_from("librumble-test.invalid").unwrap();
        let stream = connect(client_io, name()).await.unwrap();
        let recorded = peer_pin(&stream, PinAlgorithm::Sha256).unwrap().to_string(); // what the application stores
        drop((stream, server.await.unwrap()));

        // Later: the stored text becomes the pin; the same certificate is accepted.
        let stored: CertificatePin = recorded.parse().unwrap();
        connect_to(pinned(vec![stored.clone()]), test_server_config()).await.0.unwrap();

        // The server now presents another certificate: refused, and the refusal carries its pin.
        let other = CertificateDer::from(RSA_CERT_DER.to_vec());
        let other_server = || {
            // An RSA certificate needs its own key; reuse the client-auth fixture pair as a server identity.
            let key = PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(RSA_KEY_PKCS1_DER.to_vec()));
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![CertificateDer::from(RSA_CERT_DER.to_vec())], key)
                .unwrap()
        };
        let (client, _) = connect_to(pinned(vec![stored]), other_server()).await;
        let error = client.unwrap_err();
        let mismatch = pin_mismatch(&error).unwrap();
        assert_eq!(mismatch.presented_pin(PinAlgorithm::Sha256), CertificatePin::of(&other, PinAlgorithm::Sha256));
        assert_ne!(mismatch.presented_pin(PinAlgorithm::Sha256).to_string(), recorded);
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
            &handshake::Credentials::new("librumble-test"),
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
