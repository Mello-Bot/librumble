//! Informational micro-benchmark of the UDP voice path (WP-L04, plan §5.3). Not a gate, not a test.
//!
//! ```sh
//! cargo run --release -p mumble-client --example l04_bench
//! ```
//!
//! Prints nanoseconds per packet (median of 5 runs of 100 000 packets) for the encode, decode and raw
//! decode of one 20 ms mono frame at 40 kb/s, plus the Opus encode and decode alone for scale: first
//! the allocating API (on the base code of WP-L04 the original implementation, afterwards the
//! wrappers with one allocation per packet), then the `_into`/`_ref` API with reused buffers.

use std::hint::black_box;
use std::time::Instant;

use bytes::BytesMut;
use mumble_client::codec::{self, Bitrate, Decoder, Encoder, Preset};
use mumble_client::message::SecretCryptSetup;
use mumble_client::mumble_proto;
use mumble_client::udp;
use mumble_client::voice::{VoiceSession, MAX_FRAME_SAMPLES_PER_CHANNEL};
use mumble_client::voice_crypto::VoiceCryptState;

const PACKETS: usize = 100_000;
const RUNS: usize = 5;
const FRAME_20MS: usize = (codec::SAMPLE_RATE as usize / 1000) * 20;
const KEY: [u8; 16] = [0x42; 16];

fn nonce(epoch: u8) -> [u8; 16] {
    let mut n = [0u8; 16];
    n[1] = epoch;
    n
}

fn encoder() -> Encoder {
    let mut encoder = Encoder::new(codec::Channels::Mono, codec::SAMPLE_RATE, Preset::Voip).unwrap();
    encoder.set_bitrate(Bitrate::Bits(40_000)).unwrap();
    encoder
}

/// A client session and the server's side of its crypto.
fn rig() -> (VoiceSession, VoiceCryptState) {
    let setup = SecretCryptSetup::from(mumble_proto::tcp::CryptSetup {
        key: Some(KEY.to_vec()),
        client_nonce: Some(nonce(1).to_vec()),
        server_nonce: Some(nonce(2).to_vec()),
    });
    let version = mumble_proto::tcp::Version {
        version_v2: Some((1u64 << 48) | (5u64 << 32) | (735u64 << 16)),
        ..Default::default()
    };
    let session = VoiceSession::new(&setup, Some(&version), encoder()).unwrap();
    (session, VoiceCryptState::new(&KEY, nonce(2), nonce(1)))
}

fn pcm() -> Vec<i16> {
    (0..FRAME_20MS).map(|i| ((i as f32 * 0.05).sin() * 8000.0) as i16).collect()
}

fn opus_packet() -> Vec<u8> {
    let mut out = vec![0u8; 960];
    let len = encoder().encode_i16(&pcm(), &mut out).unwrap();
    out.truncate(len);
    out
}

/// `PACKETS` encrypted audio packets from sender 7, as the server relays them.
fn relayed(server: &mut VoiceCryptState, opus: &[u8]) -> Vec<Vec<u8>> {
    (0..PACKETS as u64)
        .map(|frame_number| {
            let audio = mumble_proto::udp::Audio {
                header: Some(mumble_proto::udp::audio::Header::Context(0)),
                sender_session: 7,
                frame_number,
                opus_data: opus.to_vec(),
                ..Default::default()
            };
            server.encrypt(&udp::encode(&udp::UdpMessage::Audio(audio))).unwrap()
        })
        .collect()
}

/// Median over `RUNS` of the time per packet; `setup` runs outside the timed part.
fn measure<S>(mut setup: impl FnMut() -> S, mut run: impl FnMut(&mut S, usize)) -> f64 {
    let mut times: Vec<f64> = (0..RUNS)
        .map(|_| {
            let mut state = setup();
            let start = Instant::now();
            for i in 0..PACKETS {
                run(&mut state, i);
            }
            start.elapsed().as_nanos() as f64 / PACKETS as f64
        })
        .collect();
    times.sort_by(f64::total_cmp);
    times[RUNS / 2]
}

fn row(name: &str, ns: f64) {
    println!("{name:<44} {ns:>9.0} ns/packet");
}

fn main() {
    let pcm = pcm();
    let opus = opus_packet();
    println!("{PACKETS} packets x {RUNS} runs, median; 20 ms mono, 40 kb/s, Opus payload {} bytes", opus.len());

    // For scale: the codec alone.
    row(
        "opus encode alone",
        measure(
            || (encoder(), vec![0u8; 960]),
            |(e, out), _| {
                black_box(e.encode_i16(black_box(&pcm), out).unwrap());
            },
        ),
    );
    row(
        "opus decode alone",
        measure(
            || (Decoder::new(codec::Channels::Mono, codec::SAMPLE_RATE).unwrap(), vec![0i16; 5760]),
            |(d, out), _| {
                black_box(d.decode_i16(black_box(&opus), out, false).unwrap());
            },
        ),
    );

    // The allocating API.
    row(
        "encode_audio_frame",
        measure(
            || rig().0,
            |s, i| {
                black_box(s.encode_audio_frame(&pcm, 0, i as u64, false).unwrap());
            },
        ),
    );
    row(
        "decode_packet",
        measure(
            || {
                let (s, mut server) = rig();
                let packets = relayed(&mut server, &opus);
                (s, packets)
            },
            |(s, packets), i| {
                black_box(s.decode_packet(&packets[i]).unwrap());
            },
        ),
    );
    row(
        "decode_packet_raw",
        measure(
            || {
                let (s, mut server) = rig();
                let packets = relayed(&mut server, &opus);
                (s, packets)
            },
            |(s, packets), i| {
                black_box(s.decode_packet_raw(&packets[i]).unwrap());
            },
        ),
    );

    // The allocation-free API, with buffers reused across packets.
    row(
        "encode_audio_frame_into",
        measure(
            || (rig().0, BytesMut::with_capacity(1024)),
            |(s, out), i| {
                out.clear();
                s.encode_audio_frame_into(&pcm, 0, i as u64, false, out).unwrap();
                black_box(&out);
            },
        ),
    );
    row(
        "decode_packet_into",
        measure(
            || {
                let (s, mut server) = rig();
                let packets = relayed(&mut server, &opus);
                (s, packets, Vec::with_capacity(MAX_FRAME_SAMPLES_PER_CHANNEL))
            },
            |(s, packets, out), i| {
                out.clear();
                black_box(s.decode_packet_into(&packets[i], out).unwrap());
            },
        ),
    );
    row(
        "decode_packet_raw_ref",
        measure(
            || {
                let (s, mut server) = rig();
                let packets = relayed(&mut server, &opus);
                (s, packets)
            },
            |(s, packets), i| {
                black_box(s.decode_packet_raw_ref(&packets[i]).unwrap());
            },
        ),
    );
}
