//! Real-server check of the WP-L02 changes against a Murmur 1.5 server (`porting/WP-L02.md`).
//!
//! Two librumble connections to the same server: client A logs in unregistered announcing
//! [`ClientType::Bot`], client B logs in unregistered as `Regular`. The check covers:
//!
//! 1. `client_type`: a legacy UDP ping reports the user count, which leaves out bots.
//! 2. Voice tunnelled over TCP, A to B and B to A, in plaintext (`encode_tunnel_audio_frame_into`,
//!    `decode_tunnel_packet`).
//! 3. The 1024-byte packet cap at 510 kb/s stereo.
//! 4. Lenient decoding: invalid UTF-8 in a text message, a user comment and a channel name; known fields
//!    with a foreign wire type and an unknown group, which the server is expected to strip.
//!
//! Not a `#[test]`: it needs a running server, so it never runs under `cargo test`. Connection details come
//! from environment variables; nothing is hard-coded:
//!   `MUMBLE_TEST_HOST`                 (required)
//!   `MUMBLE_TEST_PORT`                 (default `64738`; TCP and UDP)
//!   `MUMBLE_L02_SUPERUSER_PASSWORD`    (optional; see below)
//!
//! Run with: `MUMBLE_TEST_HOST=... MUMBLE_L02_SUPERUSER_PASSWORD=... cargo run -p mumble-client --example l02_check`
//!
//! Both clients are unregistered: Murmur does not relay voice sent by `SuperUser`. The channel-name check needs
//! a `SuperUser` connection and runs only if `MUMBLE_L02_SUPERUSER_PASSWORD` is set (a throw-away value);
//! otherwise it is reported as `SKIP`, which is neither a pass nor a failure.
//!
//! The process exits with a failure status if any check fails.

use std::error::Error;
use std::time::Duration;

use bytes::BytesMut;
use mumble_client::codec::{Bitrate, Encoder, Preset, SAMPLE_RATE};
use mumble_client::connection::{ClientType, Connection, ConnectionOptions, Event};
use mumble_client::handshake::{ClientInfo, Credentials, HandshakeOutcome};
use mumble_client::limits::OutgoingMessage;
use mumble_client::message::Message;
use mumble_client::tcp::MessageType;
use mumble_client::tls;
use mumble_client::voice::{VoiceEvent, VoiceSession, MAX_UDP_PACKET_SIZE};
use rustls::pki_types::ServerName;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::client::TlsStream;

type Conn = Connection<TlsStream<TcpStream>>;
type Res<T> = Result<T, Box<dyn Error>>;

const STEP: Duration = Duration::from_secs(10);
const FRAMES: u64 = 50;
/// 20 ms at 48 kHz, per channel.
const FRAME_SAMPLES: usize = SAMPLE_RATE as usize / 50;

/// A message whose body is the given bytes, so a frame can carry content a typed message cannot express
/// (invalid UTF-8, foreign wire types, groups).
#[derive(Debug)]
struct RawPayload(Vec<u8>);

impl prost::Message for RawPayload {
    fn encode_raw(&self, buf: &mut impl bytes::BufMut) {
        buf.put_slice(&self.0);
    }
    fn merge_field(
        &mut self,
        _tag: u32,
        _wire_type: prost::encoding::WireType,
        _buf: &mut impl bytes::Buf,
        _ctx: prost::encoding::DecodeContext,
    ) -> Result<(), prost::DecodeError> {
        unreachable!("RawPayload is only ever encoded")
    }
    fn encoded_len(&self) -> usize {
        self.0.len()
    }
    fn clear(&mut self) {
        self.0.clear();
    }
}

impl OutgoingMessage for RawPayload {}

/// Collects the outcome of every check and prints one line per check.
#[derive(Default)]
struct Report {
    failed: Vec<String>,
    passed: usize,
    skipped: usize,
}

impl Report {
    fn check(&mut self, name: &str, ok: bool, evidence: impl std::fmt::Display) {
        println!("[{}] {name}: {evidence}", if ok { "PASS" } else { "FAIL" });
        if ok {
            self.passed += 1;
        } else {
            self.failed.push(name.to_string());
        }
    }
}

impl Report {
    /// A step that was not run; it is neither a pass nor a failure.
    fn skip(&mut self, name: &str, reason: &str) {
        println!("[SKIP] {name}: {reason}");
        self.skipped += 1;
    }
}

struct Target {
    host: String,
    port: u16,
}

fn varint(value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    prost::encoding::encode_varint(value, &mut out);
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ")
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

async fn connect(
    target: &Target,
    username: &str,
    password: Option<String>,
    client_type: ClientType,
) -> Res<(Conn, HandshakeOutcome)> {
    let tcp = TcpStream::connect((target.host.as_str(), target.port)).await?;
    tcp.set_nodelay(true)?;
    let stream = tls::connect(tcp, ServerName::try_from(target.host.clone())?).await?;
    let info = ClientInfo {
        release: "librumble-l02-check".to_string(),
        os: std::env::consts::OS.to_string(),
        os_version: std::env::consts::ARCH.to_string(),
        ..Default::default()
    };
    let credentials = match password {
        Some(password) => Credentials::new(username).with_password(password),
        None => Credentials::new(username),
    };
    let options = ConnectionOptions::default().with_client_type(client_type);
    let connected =
        tokio::time::timeout(STEP, Connection::from_stream_with_options(stream, &info, &credentials, options))
            .await??;
    Ok(connected)
}

fn voice_session(outcome: &HandshakeOutcome, channels: u8, bitrate: Bitrate) -> Res<VoiceSession> {
    let layout =
        if channels == 2 { mumble_client::codec::Channels::Stereo } else { mumble_client::codec::Channels::Mono };
    let mut encoder = Encoder::new(layout, SAMPLE_RATE, Preset::Audio)?;
    encoder.set_bitrate(bitrate)?;
    let crypt = outcome.crypt_setup.as_ref().ok_or("handshake produced no CryptSetup")?;
    Ok(VoiceSession::new(crypt, outcome.server_version.as_ref(), encoder)?)
}

/// A legacy UDP ping; returns the user count the server reports.
async fn udp_ping_user_count(target: &Target) -> Res<u32> {
    let address = tokio::net::lookup_host((target.host.as_str(), target.port))
        .await?
        .next()
        .ok_or("the server name resolves to no address")?;
    // The unspecified address of the server's family, so a loopback, a LAN or an IPv6 server all work.
    let local = if address.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let socket = UdpSocket::bind(local).await?;
    socket.connect(address).await?;
    let mut request = vec![0u8; 4];
    request.extend_from_slice(&0x1122_3344_5566_7788u64.to_be_bytes());
    socket.send(&request).await?;
    let mut reply = [0u8; 64];
    let n = tokio::time::timeout(STEP, socket.recv(&mut reply)).await??;
    if n < 24 || reply[4..12] != request[4..12] {
        return Err(format!("unexpected ping reply of {n} bytes: {}", hex(&reply[..n])).into());
    }
    Ok(u32::from_be_bytes([reply[12], reply[13], reply[14], reply[15]]))
}

/// Reads events until `select` returns a value or the timeout ends.
async fn wait_for<T>(conn: &mut Conn, mut select: impl FnMut(&Message) -> Option<T>) -> Res<T> {
    let deadline = tokio::time::Instant::now() + STEP;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(left, conn.next_event()).await {
            Err(_) => return Err("timed out waiting for an event".into()),
            Ok(Err(e)) => return Err(format!("event stream error: {e}").into()),
            Ok(Ok(Event::Closed)) => return Err("server closed the connection".into()),
            Ok(Ok(Event::Message(m))) => {
                if let Some(v) = select(&m) {
                    return Ok(v);
                }
            }
        }
    }
}

/// Reads every event until the connection is quiet for `quiet`.
async fn drain(conn: &mut Conn, quiet: Duration) -> Res<()> {
    loop {
        match tokio::time::timeout(quiet, conn.next_event()).await {
            Err(_) => return Ok(()),
            Ok(Err(e)) => return Err(format!("event stream error: {e}").into()),
            Ok(Ok(Event::Closed)) => return Err("server closed the connection".into()),
            Ok(Ok(Event::Message(_))) => {}
        }
    }
}

/// A sends `frames` tunnelled frames plus a terminator, B receives them; returns the payload sizes and the
/// decoded `(sender, frame_number, pcm_len, is_terminator)` of what B received.
async fn tunnel(
    sender: &mut Conn,
    sender_voice: &mut VoiceSession,
    receiver: &mut Conn,
    receiver_voice: &mut VoiceSession,
    channels: usize,
) -> Res<(Vec<usize>, Vec<(u32, u64, usize, bool)>)> {
    // A low-amplitude tone; the content does not matter, only that it encodes and decodes.
    let pcm: Vec<i16> =
        (0..FRAME_SAMPLES * channels).map(|i| (((i / channels) as f32 * 0.05).sin() * 8000.0) as i16).collect();
    let silence = vec![0i16; FRAME_SAMPLES * channels];

    let send = async {
        let mut sizes = Vec::new();
        let mut out = BytesMut::new();
        for n in 0..=FRAMES {
            let last = n == FRAMES;
            out.clear();
            sender_voice.encode_tunnel_audio_frame_into(if last { &silence } else { &pcm }, 0, n, last, &mut out)?;
            sizes.push(out.len());
            sender.send_udp_tunnel(&out).await?;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Ok::<_, Box<dyn Error>>(sizes)
    };
    let receive = async {
        let mut got = Vec::new();
        while got.len() < FRAMES as usize + 1 {
            let payload = wait_for(receiver, |m| match m {
                Message::UdpTunnel(b) => Some(b.clone()),
                _ => None,
            })
            .await?;
            match receiver_voice.decode_tunnel_packet(&payload)? {
                VoiceEvent::Audio { sender_session, frame_number, pcm, is_terminator, .. } => {
                    got.push((sender_session, frame_number, pcm.len(), is_terminator));
                }
                other => return Err(format!("unexpected voice event {other:?}").into()),
            }
        }
        Ok::<_, Box<dyn Error>>(got)
    };
    let (sizes, got) = tokio::join!(send, receive);
    Ok((sizes?, got?))
}

/// Reads one raw TCP frame: `(type, payload)`.
async fn read_raw_frame(stream: &mut TlsStream<TcpStream>) -> Res<(u16, Vec<u8>)> {
    let mut header = [0u8; 6];
    tokio::time::timeout(STEP, stream.read_exact(&mut header)).await??;
    let kind = u16::from_be_bytes([header[0], header[1]]);
    let len = u32::from_be_bytes([header[2], header[3], header[4], header[5]]) as usize;
    let mut payload = vec![0u8; len];
    tokio::time::timeout(STEP, stream.read_exact(&mut payload)).await??;
    Ok((kind, payload))
}

/// Reads raw frames until one of type `kind` arrives.
async fn raw_frame_of_type(stream: &mut TlsStream<TcpStream>, kind: MessageType) -> Res<Vec<u8>> {
    loop {
        let (got, payload) = read_raw_frame(stream).await?;
        if got == u16::from(kind) {
            return Ok(payload);
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Res<()> {
    let host = std::env::var("MUMBLE_TEST_HOST").map_err(|_| "MUMBLE_TEST_HOST must be set")?;
    let port: u16 = std::env::var("MUMBLE_TEST_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(64738);
    let target = Target { host, port };
    let mut report = Report::default();

    // B first, so the user counts below include a regular client.
    let (mut b, b_outcome) = connect(&target, "l02-regular", None, ClientType::Regular).await?;
    let (mut a, a_outcome) = connect(&target, "l02-bot", None, ClientType::Bot).await?;
    let version = a_outcome.server_version.clone();
    println!("server version message: {version:?}");
    println!("A session {}, B session {}", a_outcome.session, b_outcome.session);

    // 1. client_type.
    let with_bot = udp_ping_user_count(&target).await?;
    report.check("client_type: users reported with A as Bot and B as Regular", with_bot == 1, format!("{with_bot}"));
    a.shutdown().await.ok();
    drop(a);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (a_regular, _) = connect(&target, "l02-bot", None, ClientType::Regular).await?;
    let with_regular = udp_ping_user_count(&target).await?;
    report.check(
        "client_type: users reported with A as Regular and B as Regular",
        with_regular == 2,
        format!("{with_regular}"),
    );
    drop(a_regular);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (mut a, a_outcome) = connect(&target, "l02-bot", None, ClientType::Bot).await?;
    let a_session = a_outcome.session;
    let b_session = b_outcome.session;
    drain(&mut a, Duration::from_millis(500)).await?;
    drain(&mut b, Duration::from_millis(500)).await?;

    // 2. Tunnel A -> B.
    let mut a_voice = voice_session(&a_outcome, 1, Bitrate::Bits(40_000))?;
    let mut b_voice = voice_session(&b_outcome, 1, Bitrate::Bits(40_000))?;
    let (sizes, got) = tunnel(&mut a, &mut a_voice, &mut b, &mut b_voice, 1).await?;
    let ok = got.len() == FRAMES as usize + 1
        && got.iter().all(|g| g.0 == a_session && g.2 == FRAME_SAMPLES)
        && got.windows(2).all(|w| w[0].1 < w[1].1)
        && got.last().is_some_and(|g| g.3)
        && got[..FRAMES as usize].iter().all(|g| !g.3);
    report.check(
        "tunnel A -> B (mono)",
        ok,
        format!(
            "{} frames, sender {}, frame numbers {}..={}, terminator on last: {}, pcm per frame {}, payload sizes {}..={}",
            got.len(),
            got[0].0,
            got[0].1,
            got[got.len() - 1].1,
            got[got.len() - 1].3,
            got[0].2,
            sizes.iter().min().unwrap_or(&0),
            sizes.iter().max().unwrap_or(&0)
        ),
    );

    // 3. Tunnel B -> A.
    let (sizes, got) = tunnel(&mut b, &mut b_voice, &mut a, &mut a_voice, 1).await?;
    let ok = got.len() == FRAMES as usize + 1
        && got.iter().all(|g| g.0 == b_session && g.2 == FRAME_SAMPLES)
        && got.windows(2).all(|w| w[0].1 < w[1].1)
        && got.last().is_some_and(|g| g.3);
    report.check(
        "tunnel B -> A (mono)",
        ok,
        format!(
            "{} frames, sender {}, frame numbers {}..={}, payload sizes {}..={}",
            got.len(),
            got[0].0,
            got[0].1,
            got[got.len() - 1].1,
            sizes.iter().min().unwrap_or(&0),
            sizes.iter().max().unwrap_or(&0)
        ),
    );

    // 4. Size cap: stereo at 510 kb/s with loud noise.
    let mut a_loud = voice_session(&a_outcome, 2, Bitrate::Bits(510_000))?;
    let mut b_stereo = voice_session(&b_outcome, 2, Bitrate::Bits(40_000))?;
    let (sizes, got) = loud_tunnel(&mut a, &mut a_loud, &mut b, &mut b_stereo).await?;
    let max = sizes.iter().copied().max().unwrap_or(0);
    report.check(
        "size cap: 510 kb/s stereo, every payload within MAX_UDP_PACKET_SIZE and all frames received",
        max <= MAX_UDP_PACKET_SIZE && got == FRAMES as usize,
        format!("largest payload {max} bytes (cap {MAX_UDP_PACKET_SIZE}), {got}/{FRAMES} frames received"),
    );
    drain(&mut b, Duration::from_millis(500)).await?;

    // 5. Leniency through Murmur, counted on B.
    let base = b.repaired_decodes();
    let invalid_text = text_message(b"h\xff\xfe", &[]);
    a.send_raw(MessageType::TextMessage, &RawPayload(invalid_text.clone())).await?;
    let text = wait_for(&mut b, |m| match m {
        Message::TextMessage(t) => Some(t.message.clone()),
        _ => None,
    })
    .await?;
    let repaired = b.repaired_decodes() - base;
    report.check(
        "invalid UTF-8 text message through Murmur",
        text == "h\u{FFFD}\u{FFFD}" && repaired == 1,
        format!("B received {text:?}, repaired_decodes +{repaired}"),
    );

    let base = b.repaired_decodes();
    let foreign = text_message(b"ok", &[0x28, 0x07, 0x4b, 0x08, 0x07, 0x4c]);
    a.send_raw(MessageType::TextMessage, &RawPayload(foreign)).await?;
    let text = wait_for(&mut b, |m| match m {
        Message::TextMessage(t) => Some(t.message.clone()),
        _ => None,
    })
    .await?;
    let repaired = b.repaired_decodes() - base;
    report.check(
        "foreign wire type and unknown group: B decodes without repair",
        text == "ok" && repaired == 0,
        format!("B received {text:?}, repaired_decodes +{repaired}"),
    );

    // A's own comment.
    let mut comment = Vec::new();
    comment.extend([0x08]);
    comment.extend(varint(u64::from(a_session)));
    comment.extend([0x72, 0x03, b'h', 0xff, 0xfe]);
    let base = b.repaired_decodes();
    a.send_raw(MessageType::UserState, &RawPayload(comment)).await?;
    let outcome = wait_for(&mut b, |m| match m {
        Message::UserState(u) if u.session == Some(a_session) && u.comment.is_some() => Some(u.comment.clone()),
        _ => None,
    })
    .await;
    let repaired = b.repaired_decodes() - base;
    match outcome {
        Ok(c) => report.check(
            "invalid UTF-8 user comment through Murmur",
            c.as_deref() == Some("h\u{FFFD}\u{FFFD}") && repaired == 1,
            format!("B received comment {c:?}, repaired_decodes +{repaired}"),
        ),
        Err(e) => report.check("invalid UTF-8 user comment through Murmur", false, format!("{e}")),
    }

    // A `SuperUser` connection (C) creates a temporary channel in the root channel and renames it with
    // invalid UTF-8; B watches. Creating channels is not allowed to unregistered users.
    match std::env::var("MUMBLE_L02_SUPERUSER_PASSWORD") {
        Err(_) => report.skip("invalid UTF-8 channel name through Murmur", "MUMBLE_L02_SUPERUSER_PASSWORD is not set"),
        Ok(password) => {
            let (mut c, _) = connect(&target, "SuperUser", Some(password), ClientType::Regular).await?;
            drain(&mut c, Duration::from_millis(500)).await?;
            drain(&mut b, Duration::from_millis(500)).await?;
            let mut create = vec![0x10];
            create.extend(varint(0));
            create.extend([0x1a, 0x03]);
            create.extend(b"tmp");
            create.extend([0x40, 0x01]);
            c.send_raw(MessageType::ChannelState, &RawPayload(create)).await?;
            let channel_id = wait_for(&mut b, |m| match m {
                Message::ChannelState(s) if s.name.as_deref() == Some("tmp") => s.channel_id,
                _ => None,
            })
            .await?;
            let mut rename = vec![0x08];
            rename.extend(varint(u64::from(channel_id)));
            rename.extend([0x1a, 0x03, b't', 0xff, 0xfe]);
            let base = b.repaired_decodes();
            c.send_raw(MessageType::ChannelState, &RawPayload(rename)).await?;
            let renamed = wait_for(&mut b, |m| match m {
                Message::ChannelState(s) if s.channel_id == Some(channel_id) && s.name.is_some() => {
                    Some(s.name.clone())
                }
                _ => None,
            })
            .await;
            let repaired = b.repaired_decodes() - base;
            match renamed {
                Ok(name) => report.check(
                    "invalid UTF-8 channel name through Murmur",
                    name.as_deref() == Some("t\u{FFFD}\u{FFFD}") && repaired == 1,
                    format!("B received name {name:?}, repaired_decodes +{repaired}"),
                ),
                Err(_) => {
                    // Murmur validates channel names, so the rename may be refused instead of relayed.
                    let denied = wait_for(&mut c, |m| match m {
                        Message::PermissionDenied(d) => Some(format!("{d:?}")),
                        _ => None,
                    })
                    .await;
                    report.check(
                        "invalid UTF-8 channel name through Murmur: refused by the server, never relayed",
                        denied.is_ok(),
                        format!("nothing reached B; the sender got {denied:?}"),
                    );
                }
            }
            drop(c);
            drain(&mut b, Duration::from_millis(500)).await?;
        }
    }

    // B stayed connected: a ping still works.
    let alive = b.send_ping(1, &Default::default()).await.is_ok()
        && wait_for(&mut b, |m| matches!(m, Message::Ping(_)).then_some(())).await.is_ok();
    report.check("B connected throughout", alive, "Ping answered");

    // 6. The raw bytes B receives. B's connection is replaced by its raw TLS stream.
    let mut raw_b = b.into_inner();
    a.send_raw(MessageType::TextMessage, &RawPayload(invalid_text)).await?;
    let raw_invalid = raw_frame_of_type(&mut raw_b, MessageType::TextMessage).await?;
    println!("raw TextMessage B receives for the invalid-UTF-8 message: {}", hex(&raw_invalid));
    let forwarded = contains(&raw_invalid, &[0x68, 0xff, 0xfe]);
    report.check(
        "Murmur forwards invalid UTF-8 text bytes verbatim",
        forwarded,
        if forwarded { "yes (raw payload contains 68 ff fe)" } else { "no (the server re-encodes the text)" },
    );

    let foreign = text_message(b"ok", &[0x28, 0x07, 0x4b, 0x08, 0x07, 0x4c]);
    println!("raw TextMessage A sends with foreign fields:     {}", hex(&foreign));
    a.send_raw(MessageType::TextMessage, &RawPayload(foreign)).await?;
    let raw_foreign = raw_frame_of_type(&mut raw_b, MessageType::TextMessage).await?;
    println!("raw TextMessage B receives:                      {}", hex(&raw_foreign));
    let stripped = !contains(&raw_foreign, &[0x28, 0x07]) && !contains(&raw_foreign, &[0x4b, 0x08, 0x07, 0x4c]);
    report.check(
        "Murmur strips the foreign wire type and the unknown group (DiscardUnknownFields)",
        stripped,
        if stripped { "neither 28 07 nor 4b 08 07 4c is in the raw payload" } else { "a foreign field was forwarded" },
    );

    println!("\n{} passed, {} failed, {} skipped", report.passed, report.failed.len(), report.skipped);
    if report.failed.is_empty() {
        Ok(())
    } else {
        Err(format!("failed checks: {}", report.failed.join("; ")).into())
    }
}

/// A `TextMessage` to the root channel (field 3 = 0) with `message` (field 5) followed by `tail` bytes.
fn text_message(message: &[u8], tail: &[u8]) -> Vec<u8> {
    let mut out = vec![0x18, 0x00, 0x2a];
    out.extend(varint(message.len() as u64));
    out.extend(message);
    out.extend(tail);
    out
}

/// Tunnels `FRAMES` loud-noise stereo frames and returns the payload sizes and the number of frames B got.
async fn loud_tunnel(
    sender: &mut Conn,
    sender_voice: &mut VoiceSession,
    receiver: &mut Conn,
    receiver_voice: &mut VoiceSession,
) -> Res<(Vec<usize>, usize)> {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut noise = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 48) as u16 as i16
    };
    let frames: Vec<Vec<i16>> = (0..FRAMES).map(|_| (0..FRAME_SAMPLES * 2).map(|_| noise()).collect()).collect();

    let send = async {
        let mut sizes = Vec::new();
        let mut out = BytesMut::new();
        for (n, pcm) in frames.iter().enumerate() {
            out.clear();
            sender_voice.encode_tunnel_audio_frame_into(pcm, 0, n as u64, false, &mut out)?;
            sizes.push(out.len());
            sender.send_udp_tunnel(&out).await?;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Ok::<_, Box<dyn Error>>(sizes)
    };
    let receive = async {
        let mut count = 0usize;
        while count < FRAMES as usize {
            let payload = match wait_for(receiver, |m| match m {
                Message::UdpTunnel(b) => Some(b.clone()),
                _ => None,
            })
            .await
            {
                Ok(p) => p,
                // Frames the server dropped never arrive; stop at the first gap in time.
                Err(_) => break,
            };
            if let VoiceEvent::Audio { .. } = receiver_voice.decode_tunnel_packet(&payload)? {
                count += 1;
            }
        }
        Ok::<_, Box<dyn Error>>(count)
    };
    let (sizes, count) = tokio::join!(send, receive);
    Ok((sizes?, count?))
}
