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
    let setup = mumble_proto::tcp::CryptSetup {
        key: Some(KEY.to_vec()),
        client_nonce: Some(nonce(1).to_vec()),
        server_nonce: Some(nonce(2).to_vec()),
    };
    let session = VoiceSession::new(&setup, version, encoder).unwrap();
    let server = VoiceCryptState::new(&KEY, nonce(2), nonce(1));
    Rig { session, server }
}

fn mono_encoder() -> Encoder {
    Encoder::new(1, codec::SAMPLE_RATE, codec::Preset::Voip).unwrap()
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
/// decryption) and makes after this work package (`after`).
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
// Baseline (T1): the allocating API as it is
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
    assert_each("decode_packet, audio", ROUNDS, 4, |i| drop(rig.session.decode_packet(&packets[i]).unwrap()));
    let packets: Vec<_> = (0..ROUNDS).map(|_| next_audio(&mut rig, &[1.0, 2.0, 3.0])).collect();
    assert_each("decode_packet, positional audio", ROUNDS, 5, |i| {
        drop(rig.session.decode_packet(&packets[i]).unwrap())
    });
    let packets: Vec<_> = (0..ROUNDS).map(|_| next_audio(&mut rig, &[])).collect();
    assert_each("decode_packet_raw, audio", ROUNDS, 3, |i| drop(rig.session.decode_packet_raw(&packets[i]).unwrap()));
    let packets: Vec<_> = (0..ROUNDS).map(|i| rig.server.encrypt(&ping_plaintext(i as u64)).unwrap()).collect();
    assert_each("decode_packet, ping", ROUNDS, 1, |i| drop(rig.session.decode_packet(&packets[i]).unwrap()));

    // Rejected packets.
    let mut tampered: Vec<_> = (0..ROUNDS).map(|_| next_audio(&mut rig, &[])).collect();
    for p in &mut tampered {
        let last = p.len() - 1;
        p[last] ^= 1;
    }
    assert_each("decode_packet, tag failure", ROUNDS, 1, |i| {
        assert!(matches!(rig.session.decode_packet(&tampered[i]), Err(VoiceSessionError::Decrypt(_))));
    });
    let replay = next_audio(&mut rig, &[]);
    rig.session.decode_packet(&replay).unwrap();
    assert_each("decode_packet, duplicate", ROUNDS, 0, |_| assert!(rig.session.decode_packet(&replay).is_err()));
    assert_each("decode_packet, too short", ROUNDS, 0, |_| assert!(rig.session.decode_packet(&[1, 2]).is_err()));

    // Authenticated but malformed, and the same as tunnel payloads.
    for m in malformed_corpus() {
        let packets: Vec<_> = (0..ROUNDS).map(|_| rig.server.encrypt(&m.plaintext).unwrap()).collect();
        assert_each(m.name, ROUNDS, m.base, |i| {
            assert!(matches!(rig.session.decode_packet(&packets[i]), Err(VoiceSessionError::UnrecognizedPacket)));
        });
        // The tunnel has no decryption (no R1).
        assert_each(m.name, ROUNDS, m.base - 1, |_| {
            assert!(rig.session.decode_tunnel_packet(&m.plaintext).is_err());
        });
    }

    // Tunnel.
    let payload = relayed_audio(7, 1, &opus, &[]);
    assert_each("decode_tunnel_packet_raw, audio", ROUNDS, 2, |_| {
        drop(rig.session.decode_tunnel_packet_raw(&payload).unwrap())
    });
    assert_each("decode_tunnel_packet, audio", ROUNDS, 3, |_| {
        drop(rig.session.decode_tunnel_packet(&payload).unwrap())
    });

    // The crypto layer alone.
    let (mut a, mut b) =
        (VoiceCryptState::new(&KEY, nonce(1), nonce(3)), VoiceCryptState::new(&KEY, nonce(3), nonce(1)));
    let plaintext = relayed_audio(7, 1, &opus, &[]);
    let packets: Vec<_> = (0..ROUNDS).map(|_| a.encrypt(&plaintext).unwrap()).collect();
    assert_each("VoiceCryptState::encrypt", ROUNDS, 1, |_| drop(a.encrypt(&plaintext).unwrap()));
    assert_each("VoiceCryptState::decrypt", ROUNDS, 1, |i| drop(b.decrypt(&packets[i]).unwrap()));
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
    assert_each("legacy decode_packet, Opus", ROUNDS, 4, |i| drop(rig.session.decode_packet(&packets[i]).unwrap()));
    let packets: Vec<_> = (0..ROUNDS).map(|_| next(&mut rig)).collect();
    assert_each("legacy decode_packet_raw, Opus", ROUNDS, 3, |i| {
        drop(rig.session.decode_packet_raw(&packets[i]).unwrap())
    });
    let packets: Vec<_> = (0..ROUNDS).map(|i| rig.server.encrypt(&legacy_celt(7, i as u64)).unwrap()).collect();
    assert_each("legacy decode_packet, CELT", ROUNDS, 1, |i| drop(rig.session.decode_packet(&packets[i]).unwrap()));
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
}

/// A sending session with `channels` channels at `bitrate`, constant bitrate, and `PCM` of loud
/// noise (the largest packets).
fn sender(channels: u8, bitrate: i32) -> (Rig, Vec<i16>) {
    let preset = if channels == 2 { codec::Preset::Audio } else { codec::Preset::Voip };
    let mut encoder = Encoder::new(channels, codec::SAMPLE_RATE, preset).unwrap();
    encoder.set_bitrate(codec::Bitrate::Bits(bitrate)).unwrap();
    encoder.toggle_vbr(false).unwrap();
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
