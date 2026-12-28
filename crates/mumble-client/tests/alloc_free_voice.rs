//! Counts the Rust heap allocations of the voice hot path (WP-L04, plan §5.2).
//!
//! This integration test is its own binary, so its counting `#[global_allocator]` affects nothing
//! else, and it sees only the public API, which is what the consumers call. The counter is per
//! thread (libtest runs tests in parallel threads) and armed only inside [`count`]; the measured
//! closures never print, since printing allocates.
//!
//! What the count cannot see: libopus allocates (if at all) through C `malloc`, which a Rust global
//! allocator never sees. The proof covers the Rust heap.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use mumble_client::codec::{self, Encoder};
use mumble_client::message::SecretCryptSetup;
use mumble_client::mumble_proto;
use mumble_client::udp;
use mumble_client::voice::{VoiceSession, VoiceSessionError};
use mumble_client::voice_crypto::VoiceCryptState;

// ---------------------------------------------------------------------------------------------
// The counting allocator
// ---------------------------------------------------------------------------------------------

struct Counting;

thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
    static COUNT: Cell<u64> = const { Cell::new(0) };
}

fn note_allocation() {
    // `try_with`: during thread teardown the slots may be gone; nothing is measured then.
    let armed = ARMED.try_with(Cell::get).unwrap_or(false);
    if armed {
        let _ = COUNT.try_with(|count| count.set(count.get() + 1));
    }
}

// SAFETY: every method delegates to `System` unchanged; the bookkeeping touches only `const`
// thread-locals of `Cell`s, which neither allocate nor have destructors.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note_allocation();
        // SAFETY: forwarded with the caller's guarantees.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note_allocation();
        // SAFETY: forwarded with the caller's guarantees.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note_allocation();
        // SAFETY: forwarded with the caller's guarantees.
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: forwarded with the caller's guarantees.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// Runs `f` with the counter armed and returns the number of allocations it made on this thread,
/// with its result.
fn count<R>(f: impl FnOnce() -> R) -> (u64, R) {
    COUNT.with(|c| c.set(0));
    ARMED.with(|a| a.set(true));
    let result = f();
    ARMED.with(|a| a.set(false));
    (COUNT.with(Cell::get), result)
}

// ---------------------------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------------------------

const KEY: [u8; 16] = [0x42; 16];
const FRAME_20MS: usize = (codec::SAMPLE_RATE as usize / 1000) * 20;

fn nonce(epoch: u8) -> [u8; 16] {
    // Epoch byte not 0, as in the crate's own tests (a zero epoch collides with the empty history).
    let mut n = [0u8; 16];
    n[1] = epoch;
    n
}

fn modern() -> mumble_proto::tcp::Version {
    mumble_proto::tcp::Version { version_v2: Some((1u64 << 48) | (5u64 << 32) | (735u64 << 16)), ..Default::default() }
}

#[cfg(feature = "legacy-udp")]
fn ancient() -> mumble_proto::tcp::Version {
    mumble_proto::tcp::Version { version_v2: Some((1u64 << 48) | (2u64 << 32) | (3u64 << 16)), ..Default::default() }
}

/// A client session and the server's side of its crypto: `server` encrypts what the session
/// decrypts (as a server relaying voice), and decrypts what the session encrypts.
struct Rig {
    session: VoiceSession,
    server: VoiceCryptState,
}

fn rig(version: Option<&mumble_proto::tcp::Version>, encoder: Encoder) -> Rig {
    let setup = SecretCryptSetup::from(mumble_proto::tcp::CryptSetup {
        key: Some(KEY.to_vec()),
        client_nonce: Some(nonce(1).to_vec()),
        server_nonce: Some(nonce(2).to_vec()),
    });
    let session = VoiceSession::new(&setup, version, encoder).unwrap();
    let server = VoiceCryptState::new(&KEY, nonce(2), nonce(1));
    Rig { session, server }
}

fn mono_encoder() -> Encoder {
    Encoder::new(codec::Channels::Mono, codec::SAMPLE_RATE, codec::Preset::Voip).unwrap()
}

fn sine(samples: usize, step: f32) -> Vec<i16> {
    (0..samples).map(|i| ((i as f32 * step).sin() * 8000.0) as i16).collect()
}

/// A real Opus packet of 20 ms mono.
fn opus_packet(step: f32) -> Vec<u8> {
    let mut encoder = mono_encoder();
    let mut out = vec![0u8; 960];
    let len = encoder.encode_i16(&sine(FRAME_20MS, step), &mut out).unwrap();
    out.truncate(len);
    out
}

/// The plaintext of an `Audio` as the server relays it.
fn relayed_audio(sender_session: u32, frame_number: u64, opus: &[u8], positional: &[f32]) -> Vec<u8> {
    let audio = mumble_proto::udp::Audio {
        header: Some(mumble_proto::udp::audio::Header::Context(0)),
        sender_session,
        frame_number,
        opus_data: opus.to_vec(),
        positional_data: positional.to_vec(),
        ..Default::default()
    };
    udp::encode(&udp::UdpMessage::Audio(audio)).to_vec()
}

fn ping_plaintext(timestamp: u64) -> Vec<u8> {
    udp::encode(&udp::UdpMessage::Ping(mumble_proto::udp::Ping { timestamp, ..Default::default() })).to_vec()
}

/// A legacy Opus voice packet (plaintext): type/target byte, session, sequence, Opus header + payload.
#[cfg(feature = "legacy-udp")]
fn legacy_opus(sender_session: u64, frame_number: u64, opus: &[u8]) -> Vec<u8> {
    let mut payload = vec![(udp::legacy::LegacyType::VoiceOpus as u8) << 5];
    let mut writer = udp::legacy::VarintWriter::new();
    writer.write_u64(sender_session);
    writer.write_u64(frame_number);
    writer.write_u64(opus.len() as u64);
    payload.extend_from_slice(&writer.into_inner());
    payload.extend_from_slice(opus);
    payload
}

#[cfg(feature = "legacy-udp")]
fn legacy_celt(sender_session: u64, frame_number: u64) -> Vec<u8> {
    let mut payload = vec![(udp::legacy::LegacyType::VoiceCeltAlpha as u8) << 5];
    let mut writer = udp::legacy::VarintWriter::new();
    writer.write_u64(sender_session);
    writer.write_u64(frame_number);
    payload.extend_from_slice(&writer.into_inner());
    payload.extend_from_slice(&[0x03, 1, 2, 3]);
    payload
}

/// The malformed corpus (plan §5.2, review R4-04/R4-10): plaintexts that authenticate (or arrive
/// through the tunnel) but do not parse, one per error class, each with the number of allocations
/// `decode_packet` made for it on the base code (`base`, including the plaintext `Vec` of the
/// decryption; one less through the tunnel). After WP-L04 every one of them costs 0.
struct Malformed {
    name: &'static str,
    plaintext: Vec<u8>,
    base: u64,
}

/// `n` nested start-groups of field 9, then `inner`, then the `n` matching end-groups.
fn nested_groups(n: usize, inner: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend(std::iter::repeat_n(0x4B, n)); // field 9, wire type 3 (start group)
    v.extend_from_slice(inner);
    v.extend(std::iter::repeat_n(0x4C, n)); // field 9, wire type 4 (end group)
    v
}

fn malformed_corpus() -> Vec<Malformed> {
    let audio = |rest: &[u8]| [&[0u8][..], rest].concat();
    let ping = |rest: &[u8]| [&[1u8][..], rest].concat();
    vec![
        // Key-level errors: prost returns its boxed error without a field push (R1 + 1).
        Malformed { name: "key with wire type 7", plaintext: audio(&[0x07]), base: 2 },
        Malformed { name: "key with wire type 6", plaintext: audio(&[0x0E]), base: 2 },
        Malformed { name: "field number 0", plaintext: audio(&[0x00]), base: 2 },
        Malformed { name: "key varint of 11 bytes", plaintext: audio(&[0x80; 11]), base: 2 },
        Malformed { name: "stray end-group at top level", plaintext: audio(&[0x4C]), base: 2 },
        Malformed { name: "unterminated group", plaintext: audio(&[0x4B, 0x08, 0x01]), base: 2 },
        Malformed { name: "mismatched end-group", plaintext: audio(&[0x4B, 0x54]), base: 2 },
        Malformed {
            name: "field inside the 100th group",
            plaintext: audio(&nested_groups(100, &[0x08, 0x01])),
            base: 2,
        },
        Malformed { name: "101 nested groups", plaintext: audio(&nested_groups(101, &[])), base: 2 },
        // Field-level errors: the error is pushed with the field name (R1 + 2).
        Malformed { name: "opus_data with wire type 0", plaintext: audio(&[0x28, 0x01]), base: 3 },
        Malformed { name: "opus_data longer than the rest", plaintext: audio(&[0x2A, 0x10, 0x01]), base: 3 },
        Malformed { name: "truncated frame_number varint", plaintext: audio(&[0x20, 0x80]), base: 3 },
        Malformed { name: "target with wire type 2", plaintext: audio(&[0x0A, 0x00]), base: 3 },
        Malformed { name: "packed positional data of 3 bytes", plaintext: audio(&[0x32, 0x03, 1, 2, 3]), base: 3 },
        Malformed { name: "volume_adjustment truncated", plaintext: audio(&[0x3D, 0x00, 0x00]), base: 3 },
        // Fields before the error allocate too: opus_data (R2 + R3), then a bad key (+ 1).
        Malformed { name: "opus_data then a bad key", plaintext: audio(&[0x2A, 0x02, 0xAA, 0xBB, 0x07]), base: 4 },
        // A ping-type byte is decoded twice (carve-out, then dispatch).
        Malformed { name: "ping with a bad key", plaintext: ping(&[0x07]), base: 3 },
        Malformed { name: "ping with a truncated timestamp", plaintext: ping(&[0x08, 0x80]), base: 5 },
        // No prost call at all.
        Malformed { name: "unknown type byte", plaintext: vec![5, 0x08, 0x01], base: 1 },
    ]
}

// ---------------------------------------------------------------------------------------------
// The allocating API: measured on the base code first (T1, the "base" in each name, recorded in
// `porting/WP-L04.md`), now pinned at one allocation per packet for the owned result, and none
// for a packet that yields no owned data (ping, rejection, malformed input)
// ---------------------------------------------------------------------------------------------

/// Asserts that every one of `rounds` calls of `f` makes exactly `expected` allocations.
fn assert_each(name: &str, rounds: usize, expected: u64, mut f: impl FnMut(usize)) {
    for i in 0..rounds {
        let (n, ()) = count(|| f(i));
        assert_eq!(n, expected, "{name}: call {i} made {n} allocations, expected {expected}");
    }
}

#[test]
fn baseline_counts_of_the_allocating_api() {
    const ROUNDS: usize = 50;

    // Send.
    let mut rig = rig(Some(&modern()), mono_encoder());
    let pcm = sine(FRAME_20MS, 0.05);
    for i in 0..10 {
        rig.session.encode_audio_frame(&pcm, 0, i, false).unwrap();
    }
    assert_each("encode_audio_frame (base: 3)", ROUNDS, 1, |i| {
        let packet = rig.session.encode_audio_frame(&pcm, 0, i as u64, i % 7 == 6).unwrap();
        drop(packet);
    });
    rig.session.set_position(Some([1.0, 2.0, 3.0]));
    assert_each("encode_audio_frame, with a position that changes", ROUNDS, 1, |i| {
        rig.session.set_position(Some([i as f32, 2.0, 3.0]));
        drop(rig.session.encode_audio_frame(&pcm, 0, i as u64, false).unwrap());
    });
    rig.session.set_position(None);
    assert_each("encode_ping (base: 2)", ROUNDS, 1, |i| drop(rig.session.encode_ping(i as u64).unwrap()));

    // Receive: one sender, warm decoder.
    let opus = opus_packet(0.07);
    let mut frame = 0u64;
    let mut next_audio = |rig: &mut Rig, positional: &[f32]| {
        frame += 1;
        rig.server.encrypt(&relayed_audio(7, frame, &opus, positional)).unwrap()
    };
    for _ in 0..5 {
        let p = next_audio(&mut rig, &[]);
        rig.session.decode_packet(&p).unwrap();
    }
    let packets: Vec<_> = (0..ROUNDS).map(|_| next_audio(&mut rig, &[])).collect();
    assert_each("decode_packet, audio (base: 4)", ROUNDS, 1, |i| drop(rig.session.decode_packet(&packets[i]).unwrap()));
    let packets: Vec<_> = (0..ROUNDS).map(|_| next_audio(&mut rig, &[1.0, 2.0, 3.0])).collect();
    assert_each("decode_packet, positional audio (base: 5)", ROUNDS, 1, |i| {
        drop(rig.session.decode_packet(&packets[i]).unwrap())
    });
    let packets: Vec<_> = (0..ROUNDS).map(|_| next_audio(&mut rig, &[])).collect();
    assert_each("decode_packet_raw, audio (base: 3)", ROUNDS, 1, |i| {
        drop(rig.session.decode_packet_raw(&packets[i]).unwrap())
    });
    let packets: Vec<_> = (0..ROUNDS).map(|i| rig.server.encrypt(&ping_plaintext(i as u64)).unwrap()).collect();
    assert_each("decode_packet, ping (base: 1)", ROUNDS, 0, |i| drop(rig.session.decode_packet(&packets[i]).unwrap()));

    // Rejected packets.
    let mut tampered: Vec<_> = (0..ROUNDS).map(|_| next_audio(&mut rig, &[])).collect();
    for p in &mut tampered {
        let last = p.len() - 1;
        p[last] ^= 1;
    }
    assert_each("decode_packet, tag failure (base: 1)", ROUNDS, 0, |i| {
        assert!(matches!(rig.session.decode_packet(&tampered[i]), Err(VoiceSessionError::Decrypt(_))));
    });
    let replay = next_audio(&mut rig, &[]);
    rig.session.decode_packet(&replay).unwrap();
    assert_each("decode_packet, duplicate", ROUNDS, 0, |_| assert!(rig.session.decode_packet(&replay).is_err()));
    assert_each("decode_packet, too short", ROUNDS, 0, |_| assert!(rig.session.decode_packet(&[1, 2]).is_err()));

    // Authenticated but malformed, and the same as tunnel payloads.
    for m in malformed_corpus() {
        let packets: Vec<_> = (0..ROUNDS).map(|_| rig.server.encrypt(&m.plaintext).unwrap()).collect();
        let udp_name = format!("{} over UDP (base: {})", m.name, m.base);
        assert_each(&udp_name, ROUNDS, 0, |i| {
            assert!(matches!(rig.session.decode_packet(&packets[i]), Err(VoiceSessionError::UnrecognizedPacket)));
        });
        // The tunnel has no decryption (no R1).
        let tunnel_name = format!("{} through the tunnel (base: {})", m.name, m.base - 1);
        assert_each(&tunnel_name, ROUNDS, 0, |_| {
            assert!(rig.session.decode_tunnel_packet(&m.plaintext).is_err());
        });
    }

    // Tunnel.
    let payload = relayed_audio(7, 1, &opus, &[]);
    assert_each("decode_tunnel_packet_raw, audio (base: 2)", ROUNDS, 1, |_| {
        drop(rig.session.decode_tunnel_packet_raw(&payload).unwrap())
    });
    assert_each("decode_tunnel_packet, audio (base: 3)", ROUNDS, 1, |_| {
        drop(rig.session.decode_tunnel_packet(&payload).unwrap())
    });

    // The crypto layer alone.
    let (mut a, mut b) =
        (VoiceCryptState::new(&KEY, nonce(1), nonce(3)), VoiceCryptState::new(&KEY, nonce(3), nonce(1)));
    let plaintext = relayed_audio(7, 1, &opus, &[]);
    let packets: Vec<_> = (0..ROUNDS).map(|_| a.encrypt(&plaintext).unwrap()).collect();
    assert_each("VoiceCryptState::encrypt (base: 1)", ROUNDS, 1, |_| drop(a.encrypt(&plaintext).unwrap()));
    assert_each("VoiceCryptState::decrypt (base: 1)", ROUNDS, 1, |i| drop(b.decrypt(&packets[i]).unwrap()));
}

#[cfg(feature = "legacy-udp")]
#[test]
fn baseline_counts_of_the_legacy_decoders() {
    const ROUNDS: usize = 50;
    let mut rig = rig(Some(&ancient()), mono_encoder());
    let opus = opus_packet(0.07);
    let mut frame = 0u64;
    let mut next = |rig: &mut Rig| {
        frame += 1;
        rig.server.encrypt(&legacy_opus(7, frame, &opus)).unwrap()
    };
    for _ in 0..5 {
        let p = next(&mut rig);
        rig.session.decode_packet(&p).unwrap();
    }
    let packets: Vec<_> = (0..ROUNDS).map(|_| next(&mut rig)).collect();
    assert_each("legacy decode_packet, Opus (base: 4)", ROUNDS, 1, |i| {
        drop(rig.session.decode_packet(&packets[i]).unwrap())
    });
    let packets: Vec<_> = (0..ROUNDS).map(|_| next(&mut rig)).collect();
    assert_each("legacy decode_packet_raw, Opus (base: 3)", ROUNDS, 1, |i| {
        drop(rig.session.decode_packet_raw(&packets[i]).unwrap())
    });
    let packets: Vec<_> = (0..ROUNDS).map(|i| rig.server.encrypt(&legacy_celt(7, i as u64)).unwrap()).collect();
    assert_each("legacy decode_packet, CELT (base: 1)", ROUNDS, 0, |i| {
        drop(rig.session.decode_packet(&packets[i]).unwrap())
    });
}

// ---------------------------------------------------------------------------------------------
// Steady state: the new API allocates nothing
// ---------------------------------------------------------------------------------------------

#[test]
fn crypto_into_allocates_nothing() {
    let mut a = VoiceCryptState::new(&KEY, nonce(1), nonce(3));
    let mut b = VoiceCryptState::new(&KEY, nonce(3), nonce(1));
    let mut wire = bytes::BytesMut::with_capacity(mumble_client::voice_crypto::MAX_PACKET_LEN);
    let mut plain = bytes::BytesMut::with_capacity(mumble_client::voice_crypto::MAX_PLAINTEXT_LEN);
    let plaintexts: Vec<Vec<u8>> = (1..=50).map(|i| vec![i as u8 | 1; i * 20]).collect();
    for round in 0..1_000 {
        let plaintext = &plaintexts[round % plaintexts.len()];
        let (n, ()) = count(|| {
            wire.clear();
            a.encrypt_into(plaintext, &mut wire).unwrap();
            plain.clear();
            b.decrypt_into(&wire, &mut plain).unwrap();
        });
        assert_eq!(n, 0, "round {round}");
        assert_eq!(&plain[..], &plaintext[..]);
    }
    // Rejected packets: a replay, a tampered one, a too-short one.
    let (n, ()) = count(|| {
        plain.clear();
        assert!(b.decrypt_into(&wire, &mut plain).is_err());
        let last = wire.len() - 1;
        wire.clear();
        a.encrypt_into(&plaintexts[3], &mut wire).unwrap();
        wire[last.min(10)] ^= 1;
        assert!(b.decrypt_into(&wire, &mut plain).is_err());
        assert!(b.decrypt_into(&[1, 2], &mut plain).is_err());
    });
    assert_eq!(n, 0);

    // An oversize datagram is refused before any buffer grows.
    let oversize = vec![0x55u8; mumble_client::voice_crypto::MAX_DATAGRAM_LEN + 1];
    let (n, ()) = count(|| {
        plain.clear();
        assert_eq!(b.decrypt_into(&oversize, &mut plain), Err(mumble_client::voice_crypto::DecryptError::TooLong));
    });
    assert_eq!(n, 0, "an oversize datagram allocated");
}

/// A sending session with `channels` channels at `bitrate`, constant bitrate, and `PCM` of loud
/// noise (the largest packets).
fn sender(channels: u8, bitrate: i32) -> (Rig, Vec<i16>) {
    let preset = if channels == 2 { codec::Preset::Audio } else { codec::Preset::Voip };
    let mut encoder = Encoder::new(
        if channels == 2 { codec::Channels::Stereo } else { codec::Channels::Mono },
        codec::SAMPLE_RATE,
        preset,
    )
    .unwrap();
    encoder.set_bitrate(codec::Bitrate::Bits(bitrate)).unwrap();
    encoder.set_vbr(codec::Vbr::Off).unwrap();
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let pcm = (0..FRAME_20MS * channels as usize)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 48) as u16 as i16
        })
        .collect();
    (rig(Some(&modern()), encoder), pcm)
}

const WARM_UP: usize = 50;
const MEASURED: usize = 1_000;

#[test]
fn udp_send_allocates_nothing() {
    for (channels, bitrate) in [(1u8, 40_000), (2, 510_000)] {
        let (mut rig, pcm) = sender(channels, bitrate);
        let mut out = bytes::BytesMut::new();
        for i in 0..WARM_UP + MEASURED {
            let (n, ()) = count(|| {
                out.clear();
                // Every second packet carries a position, so the largest packet does too.
                rig.session.set_position((i % 2 == 0).then_some([i as f32, 1.0, 2.0]));
                rig.session.encode_audio_frame_into(&pcm, 0, i as u64, i % 10 == 9, &mut out).unwrap();
            });
            if i >= WARM_UP {
                assert_eq!(n, 0, "{channels} ch, {bitrate} b/s, packet {i}");
            }
            // Every datagram is valid for the server.
            assert!(out.len() <= mumble_client::voice::MAX_UDP_PACKET_SIZE);
            let plaintext = rig.server.decrypt(&out).unwrap();
            assert!(matches!(udp::decode(&plaintext), Ok(udp::UdpMessage::Audio(a)) if a.frame_number == i as u64));
        }
    }
}

#[test]
fn udp_ping_send_allocates_nothing() {
    let (mut rig, _) = sender(1, 40_000);
    let mut out = bytes::BytesMut::new();
    for i in 0..WARM_UP + MEASURED {
        let (n, ()) = count(|| {
            out.clear();
            rig.session.encode_ping_into(i as u64, &mut out).unwrap();
        });
        if i >= WARM_UP {
            assert_eq!(n, 0, "ping {i}");
        }
    }
}

/// The receive stream of the steady-state tests: three senders interleaved (one of them sending
/// positional audio, one sending stereo Opus), a ping every 7 packets, then the packets encrypted
/// by the server and delivered with reordering: late, lost and duplicate packets.
fn receive_stream(server: &mut VoiceCryptState, packets: usize) -> Vec<Vec<u8>> {
    let mono = opus_packet(0.07);
    let stereo = {
        let mut encoder = Encoder::new(codec::Channels::Stereo, codec::SAMPLE_RATE, codec::Preset::Audio).unwrap();
        let pcm: Vec<i16> = sine(FRAME_20MS, 0.03).iter().flat_map(|&s| [s, s / 3]).collect();
        let mut out = vec![0u8; 960];
        let len = encoder.encode_i16(&pcm, &mut out).unwrap();
        out.truncate(len);
        out
    };
    let mut sent: Vec<Vec<u8>> = (0..packets)
        .map(|i| {
            let frame = (i / 3) as u64;
            let plaintext = match (i % 7, i % 3) {
                (6, _) => ping_plaintext(i as u64),
                (_, 0) => relayed_audio(11, frame, &mono, &[]),
                (_, 1) => relayed_audio(12, frame, &stereo, &[]),
                _ => relayed_audio(13, frame, &mono, &[0.5, 1.5, -2.5]),
            };
            server.encrypt(&plaintext).unwrap()
        })
        .collect();
    // Reordering: every 10th pair swapped (late), every 25th dropped (lost), every 40th repeated.
    for i in (5..sent.len() - 1).step_by(10) {
        sent.swap(i, i + 1);
    }
    let mut stream = Vec::new();
    for (i, packet) in sent.into_iter().enumerate() {
        if i % 25 == 24 {
            continue;
        }
        if i % 40 == 39 {
            stream.push(packet.clone());
        }
        stream.push(packet);
    }
    stream
}

#[test]
fn udp_receive_allocates_nothing() {
    for stereo in [false, true] {
        let mut rig = rig(Some(&modern()), mono_encoder());
        let channels = if stereo { 2 } else { 1 };
        if stereo {
            rig.session.set_decode_channels(mumble_client::codec::Channels::Stereo);
        }
        let stream = receive_stream(&mut rig.server, WARM_UP + MEASURED);
        let mut pcm = Vec::with_capacity(mumble_client::voice::MAX_FRAME_SAMPLES_PER_CHANNEL * channels);
        let (mut audio, mut pings, mut rejected) = (0, 0, 0);
        for (i, packet) in stream.iter().enumerate() {
            let (n, result) = count(|| {
                pcm.clear();
                rig.session.decode_packet_into(packet, &mut pcm)
            });
            match result {
                Ok(mumble_client::voice::DecodedVoice::Audio { pcm_len, .. }) => {
                    audio += 1;
                    assert_eq!(pcm_len, FRAME_20MS * channels);
                }
                Ok(mumble_client::voice::DecodedVoice::Ping { .. }) => pings += 1,
                #[cfg(feature = "legacy-udp")]
                Ok(other) => panic!("unexpected {other:?}"),
                Err(_) => rejected += 1,
            }
            if i >= WARM_UP {
                assert_eq!(n, 0, "stereo {stereo}, packet {i}");
            }
        }
        let crypt = rig.session.crypt_state();
        assert!(audio > 800 && pings > 100 && rejected > 0, "audio {audio}, pings {pings}, rejected {rejected}");
        assert!(crypt.late() > 0 && crypt.lost() > 0);
    }
}

#[test]
fn raw_receive_allocates_nothing() {
    let mut rig = rig(Some(&modern()), mono_encoder());
    let stream = receive_stream(&mut rig.server, WARM_UP + MEASURED);
    let mut bytes_seen = 0;
    for (i, packet) in stream.iter().enumerate() {
        let (n, len) = count(|| match rig.session.decode_packet_raw_ref(packet) {
            Ok(mumble_client::voice::RawVoiceEventRef::Audio { opus_data, .. }) => opus_data.len(),
            _ => 0,
        });
        bytes_seen += len;
        if i >= WARM_UP {
            assert_eq!(n, 0, "packet {i}");
        }
    }
    assert!(bytes_seen > 0);
}

#[test]
fn tunnel_paths_allocate_nothing() {
    let (mut sender, pcm_in) = sender(1, 40_000);
    let mut receiver = rig(Some(&modern()), mono_encoder()).session;
    let mut payload = bytes::BytesMut::new();
    let mut pcm = Vec::with_capacity(mumble_client::voice::MAX_FRAME_SAMPLES_PER_CHANNEL);
    for i in 0..WARM_UP + MEASURED {
        let (n, ()) = count(|| {
            payload.clear();
            sender.session.encode_tunnel_audio_frame_into(&pcm_in, 0, i as u64, false, &mut payload).unwrap();
            pcm.clear();
            receiver.decode_tunnel_packet_into(&payload, &mut pcm).unwrap();
            let raw = receiver.decode_tunnel_packet_raw_ref(&payload).unwrap();
            assert!(matches!(raw, mumble_client::voice::RawVoiceEventRef::Audio { .. }));
        });
        assert_eq!(pcm.len(), FRAME_20MS);
        if i >= WARM_UP {
            assert_eq!(n, 0, "frame {i}");
        }
    }
}

#[test]
fn rejected_and_malformed_packets_allocate_nothing() {
    let mut rig = rig(Some(&modern()), mono_encoder());
    let opus = opus_packet(0.07);
    let mut pcm = Vec::with_capacity(mumble_client::voice::MAX_FRAME_SAMPLES_PER_CHANNEL);
    let good = rig.server.encrypt(&relayed_audio(7, 1, &opus, &[])).unwrap();
    rig.session.decode_packet_into(&good, &mut pcm).unwrap();

    pcm.clear();

    // Too short, duplicate, tag failure, too far out of order (nonce-rejected).
    let mut tampered = rig.server.encrypt(&relayed_audio(7, 2, &opus, &[])).unwrap();
    tampered[10] ^= 1;
    let far = (0..200).map(|_| rig.server.encrypt(&relayed_audio(7, 3, &opus, &[])).unwrap()).last().unwrap();
    let good_before = rig.session.crypt_state().good();
    for packet in [&[1u8, 2][..], &good, &tampered, &far] {
        let (n, ()) = count(|| {
            assert!(rig.session.decode_packet_into(packet, &mut pcm).is_err());
            assert!(rig.session.decode_packet_raw_ref(packet).is_err());
        });
        assert_eq!(n, 0);
    }
    assert_eq!(rig.session.crypt_state().good(), good_before);

    // The malformed corpus, authenticated over UDP and as tunnel payloads.
    for m in malformed_corpus() {
        let packets: Vec<_> = (0..2).map(|_| rig.server.encrypt(&m.plaintext).unwrap()).collect();
        let (n, ()) = count(|| {
            assert!(rig.session.decode_packet_into(&packets[0], &mut pcm).is_err());
            assert!(rig.session.decode_packet_raw_ref(&packets[1]).is_err());
            assert!(rig.session.decode_tunnel_packet_into(&m.plaintext, &mut pcm).is_err());
            assert!(rig.session.decode_tunnel_packet_raw_ref(&m.plaintext).is_err());
        });
        assert_eq!(n, 0, "{}", m.name);
    }
    assert!(pcm.is_empty());
}

#[cfg(feature = "legacy-udp")]
#[test]
fn legacy_receive_allocates_nothing() {
    let mut rig = rig(Some(&ancient()), mono_encoder());
    let opus = opus_packet(0.07);
    let mut pcm = Vec::with_capacity(mumble_client::voice::MAX_FRAME_SAMPLES_PER_CHANNEL);
    for i in 0..WARM_UP + MEASURED {
        let plaintext = if i % 5 == 4 { legacy_celt(8, i as u64) } else { legacy_opus(8, i as u64, &opus) };
        let packet = rig.server.encrypt(&plaintext).unwrap();
        let packet2 = rig.server.encrypt(&plaintext).unwrap();
        let (n, ()) = count(|| {
            pcm.clear();
            rig.session.decode_packet_into(&packet, &mut pcm).unwrap();
            rig.session.decode_packet_raw_ref(&packet2).unwrap();
        });
        if i >= WARM_UP {
            assert_eq!(n, 0, "packet {i}");
        }
    }
}

#[test]
fn a_new_sender_costs_at_most_one() {
    let mut rig = rig(Some(&modern()), mono_encoder());
    let opus = opus_packet(0.07);
    let mut pcm = Vec::with_capacity(mumble_client::voice::MAX_FRAME_SAMPLES_PER_CHANNEL);
    let mut frame = 0;
    let mut deliver = |rig: &mut Rig, sender: u32| {
        frame += 1;
        let packet = rig.server.encrypt(&relayed_audio(sender, frame, &opus, &[])).unwrap();
        count(|| {
            pcm.clear();
            rig.session.decode_packet_into(&packet, &mut pcm).unwrap();
        })
        .0
    };
    for sender in 1..=3 {
        for _ in 0..5 {
            deliver(&mut rig, sender);
        }
    }
    for new in 4..=8 {
        let first = deliver(&mut rig, new);
        // The decoder map's growth (hashbrown grows only at some sizes); the decoder itself is
        // created by libopus in C, outside this count.
        assert!(first <= 1, "first packet of sender {new}: {first}");
        for round in 0..20 {
            for sender in 1..=new {
                assert_eq!(deliver(&mut rig, sender), 0, "sender {sender}, round {round}, after {new} appeared");
            }
        }
    }
}

/// Delivers one audio packet of `sender` and returns the allocations it cost.
fn deliver_from(rig: &mut Rig, pcm: &mut Vec<i16>, opus: &[u8], sender: u32, frame: u64) -> u64 {
    let packet = rig.server.encrypt(&relayed_audio(sender, frame, opus, &[])).unwrap();
    count(|| {
        pcm.clear();
        rig.session.decode_packet_into(&packet, pcm).unwrap();
    })
    .0
}

#[test]
fn a_new_sender_beyond_the_cap_costs_at_most_one() {
    let mut rig = rig(Some(&modern()), mono_encoder());
    rig.session.set_max_decoders(std::num::NonZeroUsize::new(3).unwrap());
    let opus = opus_packet(0.07);
    let mut pcm = Vec::with_capacity(mumble_client::voice::MAX_FRAME_SAMPLES_PER_CHANNEL);
    let mut frame = 0;
    for sender in 1..=3 {
        for _ in 0..5 {
            frame += 1;
            deliver_from(&mut rig, &mut pcm, &opus, sender, frame);
        }
    }
    for new in 4..=8 {
        frame += 1;
        let first = deliver_from(&mut rig, &mut pcm, &opus, new, frame);
        assert!(first <= 1, "first packet of sender {new}: {first}");
        assert_eq!(rig.session.decoder_count(), 3);
        // The senders still held decode without allocating.
        for sender in new - 2..=new {
            frame += 1;
            assert_eq!(deliver_from(&mut rig, &mut pcm, &opus, sender, frame), 0, "sender {sender}");
        }
    }
}

#[test]
fn churn_at_a_large_cap_allocates_nothing() {
    // A cap above hashbrown's group width, where a `remove` can leave a tombstone: without the room the
    // session reserves, the table would reallocate under this churn.
    const CAP: usize = 256;
    let mut rig = rig(Some(&modern()), mono_encoder());
    rig.session.set_max_decoders(std::num::NonZeroUsize::new(CAP).unwrap());
    let opus = opus_packet(0.07);
    let mut pcm = Vec::with_capacity(mumble_client::voice::MAX_FRAME_SAMPLES_PER_CHANNEL);
    let mut frame = 0;
    for sender in 1..=CAP as u32 {
        frame += 1;
        deliver_from(&mut rig, &mut pcm, &opus, sender, frame);
    }
    assert_eq!(rig.session.decoder_count(), CAP);
    let mut allocations = 0;
    for sender in CAP as u32 + 1..=CAP as u32 + 100_000 {
        frame += 1;
        allocations += deliver_from(&mut rig, &mut pcm, &opus, sender, frame);
    }
    assert_eq!(rig.session.decoder_count(), CAP);
    assert_eq!(allocations, 0, "a new sender at the cap allocates nothing in Rust");
}
