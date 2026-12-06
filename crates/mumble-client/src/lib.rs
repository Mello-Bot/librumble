pub use mumble_proto;

pub mod codec;
pub mod connect;
pub mod connection;
pub mod handshake;
mod lenient;
pub mod limits;
pub mod message;
pub mod ping;
pub mod tcp;
#[cfg(feature = "rustls")]
pub mod tls;
pub mod transport;
pub mod udp;
pub mod voice;
pub mod voice_crypto;

/// Shared test fixtures used by more than one module's own `#[cfg(test)]` block: the throwaway
/// `ClientInfo`/`Credentials` pair that drives a handshake, and (with `rustls`) a TLS server with a
/// self-signed certificate — kept in one place so the copies don't silently drift apart.
#[cfg(test)]
pub(crate) mod test_support {
    use crate::handshake::{ClientInfo, Credentials};

    pub(crate) fn client_info() -> ClientInfo {
        ClientInfo {
            release: "librumble-test".into(),
            os: "Linux".into(),
            os_version: "6.0".into(),
            ..Default::default()
        }
    }

    pub(crate) fn credentials() -> Credentials {
        Credentials { username: "alice".into(), password: None, tokens: vec![] }
    }

    #[cfg(feature = "rustls")]
    pub(crate) use self::tls_server::*;

    #[cfg(feature = "rustls")]
    mod tls_server {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use rustls::server::WebPkiClientVerifier;
        use rustls::ServerConfig;

        // A static self-signed cert/key pair (ECDSA P-256), generated once via the `openssl` CLI purely
        // as an offline test fixture — not a runtime dependency. Deliberately self-signed and untrusted
        // by any root store, since that's exactly the case §8's accept-any-certificate verifier exists to
        // handle (a real `rustls` default verifier would reject a handshake against this cert).
        pub(crate) const TEST_CERT_DER: &[u8] = include_bytes!("../tests/fixtures/self_signed_cert.der");
        pub(crate) const TEST_KEY_DER: &[u8] = include_bytes!("../tests/fixtures/self_signed_key.der");

        /// A TLS server config presenting the self-signed test certificate, without client authentication.
        pub(crate) fn test_server_config() -> ServerConfig {
            let cert = CertificateDer::from(TEST_CERT_DER.to_vec());
            let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TEST_KEY_DER.to_vec()));
            ServerConfig::builder()
                .with_client_cert_verifier(WebPkiClientVerifier::no_client_auth())
                .with_single_cert(vec![cert], key)
                .expect("test fixture cert/key must be valid")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mumble_proto_types_are_importable() {
        let _ = mumble_proto::tcp::Version::default();
    }
}
