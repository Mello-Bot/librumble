//! A borrowing, allocation-free parser of the two `MumbleUDP.proto` messages (WP-L04, ADR-0051
//! D-3/D-6): [`decode_audio_ref`] returns the Opus payload as a slice of the input, and neither it
//! nor [`decode_ping`] allocates, on success or on error.
//!
//! prost decodes a `bytes` field of `&[u8]` input only into an owned `Vec<u8>` through a temporary
//! `Bytes`, and every prost decode error is a boxed `DecodeError`. This parser accepts **exactly**
//! the inputs prost 0.14's generated `Audio::decode` / `Ping::decode` accept, with equal field
//! values; the differential tests below compare it with prost on generated and mutated inputs. The
//! rules, each taken from the prost code those decoders run:
//!
//! - **Varint:** at most 10 bytes, the 10th below `0x02`; one that runs past the end is an error.
//! - **Key:** a key above `u32::MAX`, wire types 6 and 7, and field number 0 are errors.
//! - **Known fields:** the wire type must match; `uint32` keeps the low 32 bits of the varint;
//!   `bool` is "varint ≠ 0"; `float` is 4 little-endian bytes; a length must fit the rest. The last
//!   occurrence of a scalar (and of the `target`/`context` oneof) wins.
//! - **`positional_data`** (repeated float): unpacked (wire type 5, one value) and packed
//!   (length-delimited, the length a multiple of 4; length 0 is no value). Values are counted and
//!   only the first three are stored.
//! - **Unknown fields** are skipped with a depth budget: 100 at top level, one less inside every
//!   enclosing group. Skipping any field with budget 0 is an error; an end-group tag is consumed
//!   without a budget check and must match its start group; a stray end-group and an unterminated
//!   group are errors. So 100 nested empty groups are accepted and any field inside the 100th level
//!   is rejected. (`lenient::scan_group` is stricter on purpose and is not this rule.)

use mumble_proto::udp::{audio, Ping};

/// prost's `RECURSION_LIMIT` (the crate does not enable prost's `no-recursion-limit`).
const RECURSION_LIMIT: u32 = 100;

/// A protobuf `Audio` whose `opus_data` borrows the input.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct AudioRef<'a> {
    /// `target` or `context`, whichever came last.
    pub(crate) header: Option<audio::Header>,
    pub(crate) sender_session: u32,
    pub(crate) frame_number: u64,
    /// The last `opus_data` of the message, borrowed.
    pub(crate) opus_data: &'a [u8],
    /// The first `positional_data` values of the message, and how many it carries.
    positional: [f32; 3],
    positional_values: usize,
    pub(crate) volume_adjustment: f32,
    pub(crate) is_terminator: bool,
}

impl AudioRef<'_> {
    /// The `positional_data`, if it is a position: exactly three values.
    pub(crate) fn position(&self) -> Option<[f32; 3]> {
        (self.positional_values == self.positional.len()).then_some(self.positional)
    }

    fn push_positional(&mut self, value: [u8; 4]) {
        if let Some(slot) = self.positional.get_mut(self.positional_values) {
            *slot = f32::from_le_bytes(value);
        }
        self.positional_values += 1;
    }
}

/// The input is not a valid protobuf message of the expected type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Malformed;

// Wire types.
const VARINT: u8 = 0;
const SIXTY_FOUR_BIT: u8 = 1;
const LENGTH_DELIMITED: u8 = 2;
const START_GROUP: u8 = 3;
const END_GROUP: u8 = 4;
const THIRTY_TWO_BIT: u8 = 5;

/// A cursor over the input.
struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    fn varint(&mut self) -> Result<u64, Malformed> {
        let mut value = 0u64;
        for (count, &byte) in self.buf.iter().take(10).enumerate() {
            value |= u64::from(byte & 0x7F) << (count * 7);
            if byte < 0x80 {
                if count == 9 && byte >= 0x02 {
                    return Err(Malformed);
                }
                self.buf = &self.buf[count + 1..];
                return Ok(value);
            }
        }
        Err(Malformed)
    }

    /// A field key: `(field number, wire type)`.
    fn key(&mut self) -> Result<(u32, u8), Malformed> {
        let key = self.varint()?;
        if key > u64::from(u32::MAX) {
            return Err(Malformed);
        }
        let wire_type = (key & 0x07) as u8;
        if wire_type > THIRTY_TWO_BIT {
            return Err(Malformed);
        }
        let tag = key as u32 >> 3;
        if tag == 0 {
            return Err(Malformed);
        }
        Ok((tag, wire_type))
    }

    fn take(&mut self, len: u64) -> Result<&'a [u8], Malformed> {
        if len > self.buf.len() as u64 {
            return Err(Malformed);
        }
        let (head, tail) = self.buf.split_at(len as usize);
        self.buf = tail;
        Ok(head)
    }

    fn length_delimited(&mut self) -> Result<&'a [u8], Malformed> {
        let len = self.varint()?;
        self.take(len)
    }

    fn fixed32(&mut self) -> Result<[u8; 4], Malformed> {
        let bytes = self.take(4)?;
        Ok([bytes[0], bytes[1], bytes[2], bytes[3]])
    }

    /// Skips an unknown field of `wire_type` with `budget` levels of group nesting left.
    fn skip(&mut self, tag: u32, wire_type: u8, budget: u32) -> Result<(), Malformed> {
        if budget == 0 {
            return Err(Malformed);
        }
        match wire_type {
            VARINT => self.varint().map(drop),
            SIXTY_FOUR_BIT => self.take(8).map(drop),
            LENGTH_DELIMITED => self.length_delimited().map(drop),
            THIRTY_TWO_BIT => self.take(4).map(drop),
            START_GROUP => loop {
                let (inner_tag, inner_wire_type) = self.key()?;
                if inner_wire_type == END_GROUP {
                    return if inner_tag == tag { Ok(()) } else { Err(Malformed) };
                }
                // Bounded: `budget` decreases by one per level and stops the recursion at 0.
                self.skip(inner_tag, inner_wire_type, budget - 1)?;
            },
            _ => Err(Malformed), // END_GROUP without a start group
        }
    }
}

fn expect(wire_type: u8, expected: u8) -> Result<(), Malformed> {
    if wire_type == expected {
        Ok(())
    } else {
        Err(Malformed)
    }
}

/// Decodes the protobuf `Audio` in `payload` (without the UDP type byte). Accepts exactly the
/// inputs `mumble_proto::udp::Audio::decode` accepts, with equal field values; never allocates.
pub(crate) fn decode_audio_ref(payload: &[u8]) -> Result<AudioRef<'_>, Malformed> {
    let mut audio = AudioRef {
        header: None,
        sender_session: 0,
        frame_number: 0,
        opus_data: &[],
        positional: [0.0; 3],
        positional_values: 0,
        volume_adjustment: 0.0,
        is_terminator: false,
    };
    let mut reader = Reader { buf: payload };
    while !reader.is_empty() {
        let (tag, wire_type) = reader.key()?;
        match tag {
            1 => {
                expect(wire_type, VARINT)?;
                audio.header = Some(audio::Header::Target(reader.varint()? as u32));
            }
            2 => {
                expect(wire_type, VARINT)?;
                audio.header = Some(audio::Header::Context(reader.varint()? as u32));
            }
            3 => {
                expect(wire_type, VARINT)?;
                audio.sender_session = reader.varint()? as u32;
            }
            4 => {
                expect(wire_type, VARINT)?;
                audio.frame_number = reader.varint()?;
            }
            5 => {
                expect(wire_type, LENGTH_DELIMITED)?;
                audio.opus_data = reader.length_delimited()?;
            }
            6 => {
                if wire_type == LENGTH_DELIMITED {
                    let packed = reader.length_delimited()?;
                    if packed.len() % 4 != 0 {
                        return Err(Malformed);
                    }
                    for value in packed.chunks_exact(4) {
                        audio.push_positional([value[0], value[1], value[2], value[3]]);
                    }
                } else {
                    expect(wire_type, THIRTY_TWO_BIT)?;
                    audio.push_positional(reader.fixed32()?);
                }
            }
            7 => {
                expect(wire_type, THIRTY_TWO_BIT)?;
                audio.volume_adjustment = f32::from_le_bytes(reader.fixed32()?);
            }
            16 => {
                expect(wire_type, VARINT)?;
                audio.is_terminator = reader.varint()? != 0;
            }
            _ => reader.skip(tag, wire_type, RECURSION_LIMIT)?,
        }
    }
    Ok(audio)
}

/// Decodes the protobuf `Ping` in `payload` (without the UDP type byte). Accepts exactly the
/// inputs `mumble_proto::udp::Ping::decode` accepts, with equal field values; never allocates.
pub(crate) fn decode_ping(payload: &[u8]) -> Result<Ping, Malformed> {
    let mut ping = Ping::default();
    let mut reader = Reader { buf: payload };
    while !reader.is_empty() {
        let (tag, wire_type) = reader.key()?;
        if (1..=6).contains(&tag) {
            expect(wire_type, VARINT)?;
            let value = reader.varint()?;
            match tag {
                1 => ping.timestamp = value,
                2 => ping.request_extended_information = value != 0,
                3 => ping.server_version_v2 = value,
                4 => ping.user_count = value as u32,
                5 => ping.max_user_count = value as u32,
                _ => ping.max_bandwidth_per_user = value as u32,
            }
        } else {
            reader.skip(tag, wire_type, RECURSION_LIMIT)?;
        }
    }
    Ok(ping)
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message as _;

    /// xorshift64, fixed seed: the generated inputs are the same on every run.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }

        fn bytes(&mut self, len: usize) -> Vec<u8> {
            (0..len).map(|_| self.next() as u8).collect()
        }

        /// Between 0 and `max - 1` random bytes.
        fn random_bytes(&mut self, max: u64) -> Vec<u8> {
            let len = self.below(max) as usize;
            self.bytes(len)
        }

        /// A varint-ish value: small, 32-bit or full 64-bit.
        fn value(&mut self) -> u64 {
            match self.below(4) {
                0 => self.below(128),
                1 => self.below(1 << 14),
                2 => self.next() & 0xFFFF_FFFF,
                _ => self.next(),
            }
        }
    }

    fn generated_audio(rng: &mut Rng) -> mumble_proto::udp::Audio {
        let opus_len = match rng.below(4) {
            0 => 0,
            1 => 960,
            _ => rng.below(200) as usize,
        };
        mumble_proto::udp::Audio {
            header: match rng.below(3) {
                0 => None,
                1 => Some(audio::Header::Target(rng.value() as u32)),
                _ => Some(audio::Header::Context(rng.value() as u32)),
            },
            sender_session: rng.value() as u32,
            frame_number: rng.value(),
            opus_data: rng.bytes(opus_len),
            positional_data: (0..rng.below(4)).map(|_| f32::from_bits(rng.next() as u32)).collect(),
            volume_adjustment: if rng.below(2) == 0 { 0.0 } else { f32::from_bits(rng.next() as u32) },
            is_terminator: rng.below(2) == 0,
        }
    }

    fn generated_ping(rng: &mut Rng) -> Ping {
        Ping {
            timestamp: rng.value(),
            request_extended_information: rng.below(2) == 0,
            server_version_v2: rng.value(),
            user_count: rng.value() as u32,
            max_user_count: rng.value() as u32,
            max_bandwidth_per_user: rng.value() as u32,
        }
    }

    /// `decode_audio_ref` and prost agree on `input`: both reject it, or both accept it with equal
    /// fields (floats by bits). Returns whether it was accepted.
    fn audio_agrees(input: &[u8]) -> bool {
        let ours = decode_audio_ref(input);
        let prost = mumble_proto::udp::Audio::decode(input);
        match (ours, prost) {
            (Err(Malformed), Err(_)) => false,
            (Ok(a), Ok(p)) => {
                assert_eq!(a.header, p.header, "header of {input:02x?}");
                assert_eq!(a.sender_session, p.sender_session, "sender_session of {input:02x?}");
                assert_eq!(a.frame_number, p.frame_number, "frame_number of {input:02x?}");
                assert_eq!(a.opus_data, p.opus_data.as_slice(), "opus_data of {input:02x?}");
                assert_eq!(a.positional_values, p.positional_data.len(), "positional_data of {input:02x?}");
                let bits = |values: &[f32]| values.iter().map(|value| value.to_bits()).collect::<Vec<_>>();
                let position = (p.positional_data.len() == 3).then(|| bits(&p.positional_data));
                assert_eq!(a.position().map(|p| bits(&p)), position, "position of {input:02x?}");
                assert_eq!(
                    a.volume_adjustment.to_bits(),
                    p.volume_adjustment.to_bits(),
                    "volume_adjustment of {input:02x?}"
                );
                assert_eq!(a.is_terminator, p.is_terminator, "is_terminator of {input:02x?}");
                true
            }
            (ours, prost) => panic!("disagreement on {input:02x?}: ours {ours:?}, prost {prost:?}"),
        }
    }

    fn ping_agrees(input: &[u8]) -> bool {
        match (decode_ping(input), Ping::decode(input)) {
            (Err(Malformed), Err(_)) => false,
            (Ok(a), Ok(p)) => {
                assert_eq!(a, p, "{input:02x?}");
                true
            }
            (ours, prost) => panic!("disagreement on {input:02x?}: ours {ours:?}, prost {prost:?}"),
        }
    }

    fn varint(value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        prost::encoding::encode_varint(value, &mut out);
        out
    }

    fn key(tag: u32, wire_type: u8) -> Vec<u8> {
        varint(u64::from(tag) << 3 | u64::from(wire_type))
    }

    /// One mutation of a valid encoding, from the classes of plan §5.1.
    fn mutate(rng: &mut Rng, valid: &[u8], known_tags: &[u32]) -> Vec<u8> {
        let mut v = valid.to_vec();
        let at = |rng: &mut Rng, v: &Vec<u8>| rng.below(v.len() as u64 + 1) as usize;
        match rng.below(12) {
            // Bit flips.
            0 => {
                for _ in 0..=rng.below(3) {
                    if !v.is_empty() {
                        let i = rng.below(v.len() as u64) as usize;
                        v[i] ^= 1 << rng.below(8);
                    }
                }
            }
            // Truncation.
            1 => v.truncate(at(rng, &v)),
            // A varint of 10 or 11 bytes (valid or not) inserted, or a key made of one.
            2 => {
                let i = at(rng, &v);
                let len = 10 + rng.below(2) as usize;
                let mut long = vec![0x80 | rng.next() as u8; len - 1];
                long.push(rng.below(4) as u8);
                v.splice(i..i, long);
            }
            // A known field with a random wire type (often the wrong one).
            3 => {
                let tag = known_tags[rng.below(known_tags.len() as u64) as usize];
                let mut field = key(tag, rng.below(8) as u8);
                field.extend(rng.random_bytes(6));
                let i = at(rng, &v);
                v.splice(i..i, field);
            }
            // A duplicated field: a copy of a random slice appended (often a whole field).
            4 => {
                if !v.is_empty() {
                    let a = rng.below(v.len() as u64) as usize;
                    let b = a + rng.below((v.len() - a) as u64 + 1) as usize;
                    let copy = v[a..b].to_vec();
                    v.extend(copy);
                }
            }
            // Packed positional data of every length 0..=9.
            5 => {
                let len = rng.below(10) as usize;
                let mut field = key(6, LENGTH_DELIMITED);
                field.extend(varint(len as u64));
                field.extend(rng.bytes(len));
                let i = if rng.below(2) == 0 { v.len() } else { at(rng, &v) };
                v.splice(i..i, field);
            }
            // Unbalanced or nested groups of an unknown field.
            6 => {
                let depth = rng.below(4) as usize;
                let mut field = Vec::new();
                for _ in 0..depth {
                    field.extend(key(9 + rng.below(2) as u32, START_GROUP));
                }
                if rng.below(2) == 0 {
                    field.extend(key(1, VARINT));
                    field.push(1);
                }
                for _ in 0..depth.saturating_sub(rng.below(2) as usize) {
                    field.extend(key(9 + rng.below(2) as u32, END_GROUP));
                }
                let i = if rng.below(2) == 0 { v.len() } else { at(rng, &v) };
                v.splice(i..i, field);
            }
            // Field number 0, wire types 6 and 7.
            7 => {
                let field = match rng.below(3) {
                    0 => vec![rng.below(8) as u8],
                    1 => key(1 + rng.below(20) as u32, 6),
                    _ => key(1 + rng.below(20) as u32, 7),
                };
                let i = at(rng, &v);
                v.splice(i..i, field);
            }
            // A length-delimited unknown field with a wrong length.
            8 => {
                let mut field = key(20 + rng.below(100) as u32, LENGTH_DELIMITED);
                field.extend(varint(rng.below(20)));
                field.extend(rng.random_bytes(10));
                v.extend(field);
            }
            // A random suffix.
            9 => v.extend(rng.random_bytes(8)),
            // A large field number (above 2^28, key of 5 bytes) or a key above u32::MAX.
            10 => {
                let field = if rng.below(2) == 0 {
                    let mut f = key((1 << 29) - 1 - rng.below(4) as u32, VARINT);
                    f.push(0);
                    f
                } else {
                    varint((1 << 32) + rng.below(1 << 20))
                };
                let i = at(rng, &v);
                v.splice(i..i, field);
            }
            // Unpacked positional data, possibly truncated.
            _ => {
                let mut field = key(6, THIRTY_TWO_BIT);
                field.extend(rng.random_bytes(6));
                v.extend(field);
            }
        }
        v
    }

    #[test]
    fn audio_ref_round_trips_generated_messages() {
        let mut rng = Rng(0x5EED_A0D1_0000_0001);
        for _ in 0..2_000 {
            let audio = generated_audio(&mut rng);
            let encoded = audio.encode_to_vec();
            assert!(audio_agrees(&encoded));
            let ours = decode_audio_ref(&encoded).unwrap();
            assert_eq!(ours.opus_data, audio.opus_data.as_slice());
        }
    }

    fn run_mutations(cases: u64, seed: u64) -> (u64, u64) {
        let mut rng = Rng(seed);
        let (mut accepted, mut rejected) = (0, 0);
        for _ in 0..cases {
            let valid = generated_audio(&mut rng).encode_to_vec();
            let mut input = mutate(&mut rng, &valid, &[1, 2, 3, 4, 5, 6, 7, 16]);
            if rng.below(4) == 0 {
                input = mutate(&mut rng, &input, &[1, 2, 3, 4, 5, 6, 7, 16]);
            }
            if audio_agrees(&input) {
                accepted += 1;
            } else {
                rejected += 1;
            }
        }
        (accepted, rejected)
    }

    #[test]
    fn audio_ref_agrees_with_prost_on_mutated_input() {
        let (accepted, rejected) = run_mutations(20_000, 0x5EED_A0D1_0000_0002);
        // Both outcomes are exercised in quantity.
        assert!(accepted > 2_000 && rejected > 2_000, "accepted {accepted}, rejected {rejected}");
    }

    /// The long run of plan §5.1 (T3): `cargo test --release -p mumble-client --lib
    /// audio_ref_agrees_with_prost_a_million_times -- --ignored --nocapture`.
    #[test]
    #[ignore = "long run, once per change of the parser"]
    fn audio_ref_agrees_with_prost_a_million_times() {
        let (accepted, rejected) = run_mutations(1_000_000, 0x5EED_A0D1_0000_0003);
        println!("1 000 000 mutated inputs: {accepted} accepted, {rejected} rejected, all in agreement with prost");
    }

    fn nested(levels: usize, inner: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        for level in 0..levels {
            v.extend(key(9 + level as u32 % 3, START_GROUP));
        }
        v.extend_from_slice(inner);
        for level in (0..levels).rev() {
            v.extend(key(9 + level as u32 % 3, END_GROUP));
        }
        v
    }

    /// The fixed boundary cases of the depth budget (review R4-03), each compared with prost and
    /// with the expected outcome, for a check `$agrees` (`audio_agrees` or `ping_agrees`) and a
    /// prefix of valid known fields.
    fn group_depth_boundary(agrees: fn(&[u8]) -> bool, prefix: &[u8]) {
        let with = |body: Vec<u8>| [prefix, &body].concat();
        let varint_field = [key(20, VARINT), vec![1]].concat();
        let fixed32_field = [key(20, THIRTY_TWO_BIT), vec![1, 2, 3, 4]].concat();
        let fixed64_field = [key(20, SIXTY_FOUR_BIT), vec![1; 8]].concat();
        let empty_bytes_field = [key(20, LENGTH_DELIMITED), vec![0]].concat();
        let group_101 = [key(21, START_GROUP), key(21, END_GROUP)].concat();

        assert!(agrees(&with(nested(1, &[]))));
        assert!(agrees(&with(nested(99, &[]))));
        assert!(agrees(&with(nested(99, &varint_field))));
        assert!(agrees(&with(nested(100, &[]))));
        for inner in [&varint_field, &fixed32_field, &fixed64_field, &empty_bytes_field, &group_101] {
            assert!(!agrees(&with(nested(100, inner))), "a field inside the 100th level is rejected");
        }
        assert!(!agrees(&with(nested(101, &[]))));
        // A mismatched end-group at levels 1, 50 and 100.
        for level in [1usize, 50, 100] {
            let mut v = nested(level, &[]);
            let end = v.len() - level * key(9, END_GROUP).len(); // first end-group (innermost)
            v[end] ^= 0x08 << 1; // a different field number
            assert!(!agrees(&with(v)), "mismatched end-group at level {level}");
        }
        // A stray end-group at top level.
        assert!(!agrees(&with(key(9, END_GROUP))));
        // An unterminated group at levels 1 and 100.
        for level in [1usize, 100] {
            let mut v = nested(level, &[]);
            v.truncate(v.len() - key(9, END_GROUP).len());
            assert!(!agrees(&with(v)), "unterminated group at level {level}");
        }
    }

    #[test]
    fn audio_ref_group_depth_boundary() {
        group_depth_boundary(audio_agrees, &[]);
        let valid = mumble_proto::udp::Audio {
            header: Some(audio::Header::Context(1)),
            sender_session: 3,
            frame_number: 4,
            opus_data: vec![1, 2, 3],
            ..Default::default()
        }
        .encode_to_vec();
        group_depth_boundary(audio_agrees, &valid);
    }

    #[test]
    fn ping_ref_agrees_with_prost() {
        let mut rng = Rng(0x5EED_9196_0000_0001);
        for _ in 0..2_000 {
            let ping = generated_ping(&mut rng);
            let encoded = ping.encode_to_vec();
            assert!(ping_agrees(&encoded));
        }
        let (mut accepted, mut rejected) = (0, 0);
        for _ in 0..20_000 {
            let valid = generated_ping(&mut rng).encode_to_vec();
            let input = mutate(&mut rng, &valid, &[1, 2, 3, 4, 5, 6]);
            if ping_agrees(&input) {
                accepted += 1;
            } else {
                rejected += 1;
            }
        }
        assert!(accepted > 2_000 && rejected > 2_000, "accepted {accepted}, rejected {rejected}");
        group_depth_boundary(ping_agrees, &[]);
        group_depth_boundary(ping_agrees, &Ping { timestamp: 9, ..Default::default() }.encode_to_vec());
    }

    #[test]
    fn varint_boundaries_agree_with_prost() {
        // A 10-byte varint with the last byte 0, 1 (accepted) and 2 (rejected); 11 bytes; truncated.
        for last in 0..4u8 {
            let mut v = key(4, VARINT);
            v.extend([0xFF; 9]);
            v.push(last);
            assert_eq!(audio_agrees(&v), last < 2);
        }
        let mut eleven = key(4, VARINT);
        eleven.extend([0x80; 10]);
        eleven.push(0);
        assert!(!audio_agrees(&eleven));
        assert!(!audio_agrees(&[0x20, 0x80]));
        // `uint32` fields keep the low 32 bits of a 64-bit varint.
        let mut big = key(3, VARINT);
        big.extend(varint(0x1234_5678_9ABC_DEF0));
        assert!(audio_agrees(&big));
        assert_eq!(decode_audio_ref(&big).unwrap().sender_session, 0x9ABC_DEF0);
        // The last header and the last opus_data win.
        let mut last = [key(1, VARINT), vec![5], key(2, VARINT), vec![6]].concat();
        last.extend([key(5, LENGTH_DELIMITED), vec![1, 0xAA], key(5, LENGTH_DELIMITED), vec![1, 0xBB]].concat());
        assert!(audio_agrees(&last));
        let parsed = decode_audio_ref(&last).unwrap();
        assert_eq!(parsed.header, Some(audio::Header::Context(6)));
        assert_eq!(parsed.opus_data, &[0xBB]);
        // Empty input is a default message.
        assert!(audio_agrees(&[]));
        assert!(ping_agrees(&[]));
    }

    #[test]
    fn packed_positional_data_of_every_length() {
        for len in 0..=12usize {
            let mut v = key(6, LENGTH_DELIMITED);
            v.extend(varint(len as u64));
            v.extend(vec![0x3F; len]);
            assert_eq!(audio_agrees(&v), len % 4 == 0, "packed length {len} at the end");
            v.extend([0x18, 0x01]); // followed by sender_session = 1
            assert_eq!(audio_agrees(&v), len % 4 == 0, "packed length {len} before another field");
        }
    }
}
