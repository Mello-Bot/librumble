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
pub mod udp;
pub mod voice;
pub mod voice_crypto;

/// Shared test fixtures used by more than one module's own `#[cfg(test)]` block (currently
/// `handshake` and `connection`, both of which need an identical throwaway `ClientInfo`/`Credentials`
/// pair to drive the handshake in a test) — kept in one place so the two don't silently drift apart.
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mumble_proto_types_are_importable() {
        let _ = mumble_proto::tcp::Version::default();
    }
}
