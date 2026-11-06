//! Real-server compatibility check against a real Mumble 1.5 test server (see `porting/COMPAT_TESTING.md`, phase 1
//! of the "plan for the actual test client" section).
//!
//! Connects over TLS (STEP_4) and drives the connection through the STEP_8 `connection::Connection`
//! API (which runs the STEP_3 handshake internally), prints what the server sent back, briefly drains
//! a few `next_event()` items to exercise the ongoing event stream, then disconnects. Deliberately
//! read-only and minimal: this must never modify any user/channel state observable to other clients on
//! the server, per `COMPAT_TESTING.md`'s "Constraints" section — it sends exactly `Version` and
//! `Authenticate` (both required just to complete the handshake) plus keepalive `Ping`s, and never
//! writes anything else, before dropping the connection.
//!
//! Not a `#[test]` — needs network access to a real external server and a human judging the output, so
//! it never runs under `cargo test --workspace`. Re-run manually as the library evolves (per the user's
//! standing instruction to keep this client maintained, not a one-off).
//!
//! Connection details are read from environment variables, never hard-coded into source:
//!   `MUMBLE_TEST_HOST`      (required; no default host)
//!   `MUMBLE_TEST_PORT`      (default: `64738`)
//!   `MUMBLE_TEST_USERNAME`  (default: `librumble-test` — deliberately distinct from other test
//!                           clients' identities, to avoid session collisions if both happen to run
//!                           at once)
//!   `MUMBLE_TEST_PASSWORD`  (required — the server password; never commit it)
//!
//! Run with: `MUMBLE_TEST_HOST=... MUMBLE_TEST_PASSWORD=... cargo run -p mumble-client --example live_compat`

use std::error::Error;
use std::time::Duration;

use mumble_client::connection::{Connection, Event};
use mumble_client::ping::PingStats;
use mumble_client::{handshake, tls};
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let host =
        std::env::var("MUMBLE_TEST_HOST").map_err(|_| "MUMBLE_TEST_HOST must be set to the test server's hostname")?;
    let port: u16 = std::env::var("MUMBLE_TEST_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(64738);
    let username = std::env::var("MUMBLE_TEST_USERNAME").unwrap_or_else(|_| "librumble-test".to_string());
    let password = std::env::var("MUMBLE_TEST_PASSWORD")
        .map_err(|_| "MUMBLE_TEST_PASSWORD must be set to the test server's password")?;

    println!("connecting to {host}:{port} as {username:?} ...");
    let tcp = TcpStream::connect((host.as_str(), port)).await?;
    tcp.set_nodelay(true)?;

    println!("TLS handshake (accept-any-certificate verifier, PORTING.md §8) ...");
    let server_name = ServerName::try_from(host.clone())?;
    let stream = tls::connect(tcp, server_name).await?;

    match tls::peer_certificates(&stream) {
        Some(chain) if !chain.is_empty() => {
            println!(
                "server presented {} certificate(s); leaf is {} bytes (DER)",
                chain.len(),
                chain[0].as_ref().len()
            );
        }
        _ => println!("server presented no certificate"),
    }

    // `version_v2` deliberately comes from `ClientInfo::default()` (-> `handshake::PROTOCOL_VERSION`),
    // not a hand-rolled value: it must report Mumble *protocol* compatibility, not this crate's own
    // `0.1.0` package version -- see `PROTOCOL_VERSION`'s docs for why conflating the two would make a
    // real server think it's talking to a genuinely ancient, pre-protobuf client.
    let client_info = handshake::ClientInfo {
        release: "librumble-test/0.1.0".to_string(),
        os: std::env::consts::OS.to_string(),
        os_version: std::env::consts::ARCH.to_string(),
        ..Default::default()
    };
    let credentials = handshake::Credentials { username, password: Some(password), tokens: vec![] };

    println!("sending Version + Authenticate via connection::Connection, waiting for ServerSync ...");
    let (mut connection, outcome) =
        tokio::time::timeout(Duration::from_secs(15), Connection::from_stream(stream, &client_info, &credentials))
            .await??;

    println!("handshake complete:");
    println!("  session:        {}", outcome.session);
    println!("  max_bandwidth:  {:?}", outcome.max_bandwidth);
    println!("  welcome_text:   {:?}", outcome.welcome_text);
    println!("  permissions:    {:?}", outcome.permissions);
    println!("  crypt_setup:    {}", outcome.crypt_setup.is_some());
    println!("  channel_states: {} seen before ServerSync", outcome.channel_states.len());
    println!("  user_states:    {} seen before ServerSync", outcome.user_states.len());

    println!("sending one keepalive Ping, then draining a few ongoing events (read-only, STEP_8) ...");
    connection.send_ping(0, &PingStats::default()).await?;

    for _ in 0..5 {
        match tokio::time::timeout(Duration::from_secs(3), connection.next_event()).await {
            Ok(Ok(Event::Message(message))) => println!("  event: {message:?}"),
            Ok(Ok(Event::Closed)) => {
                println!("  server closed the connection");
                break;
            }
            Ok(Err(e)) => {
                println!("  event stream error: {e}");
                break;
            }
            Err(_) => {
                println!("  no further events within the timeout window, stopping here");
                break;
            }
        }
    }

    println!("read-only check complete -- no user/channel state was modified. Disconnecting.");
    drop(connection);

    Ok(())
}
