//! The legacy, pre-1.5 varint wire format (PORTING.md §5.2): `PacketDataStream`'s variable-length
//! integer encoding, the legacy voice/ping type tag (top 3 bits of a payload's first byte), the
//! fixed-layout legacy `Ping` packet, and legacy voice packet framing. Gated by the `legacy-udp`
//! feature (§3.1: "gates `PacketDataStream`/legacy voice+ping support").
//!
//! **Scope decision (§5.2/§12 step 5):** legacy voice audio is structurally parsed but not decoded for
//! CELT/Speex — confirmed dead codecs, `mumble/src/mumble/*.cpp` never actually invokes a CELT/Speex
//! decoder even though the fork/upstream still parse their frame boundaries for wire-compatibility.
//! Opus (legacy-framed) payloads are extracted in full, since Opus is this port's one actually
//! supported codec (§9).
//!
//! Both "⚠️ TO VERIFY" points PORTING.md §5.2 flags for this step were resolved by reading
//! `libmumble`'s actual source directly (not just the master doc's summary) rather than left open —
//! see the doc comments on `VarintReader::read_f32` and `LegacyPing` below, and STEP_5.md's notes.

use bytes::Bytes;

// ---------------------------------------------------------------------------------------------
// PacketDataStream-equivalent varint codec (§5.2)
// ---------------------------------------------------------------------------------------------

/// Why a [`VarintReader`] read failed.
///
/// Upstream reports both reasons through the one validity flag of its stream; they are told apart here because a
/// caller can act on the difference (a short buffer may be a truncated datagram, a ninth marker never is).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum VarintError {
    /// The buffer ended inside the field.
    UnexpectedEof,
    /// The value nests the `0xF8` negation marker more than 8 times (upstream refuses a ninth,
    /// `PacketDataStream.h:247`).
    TooManyNegationMarkers,
}

impl std::fmt::Display for VarintError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VarintError::UnexpectedEof => write!(f, "unexpected end of buffer while decoding a PacketDataStream field"),
            VarintError::TooManyNegationMarkers => {
                write!(f, "a PacketDataStream varint nests more than {MAX_NEGATION_MARKERS} negation markers")
            }
        }
    }
}

impl std::error::Error for VarintError {}

/// Appends `value`'s `PacketDataStream` varint encoding to `out` (`libmumble/include/mumble/
/// PacketDataStream.hpp:44-98`).
///
/// Faithfully reproduces a real quirk of the original format: a single encoder handles both plain
/// unsigned magnitudes and a "this looks like a small negative `int64_t`" shortcut — any `value` with
/// bit 63 set whose bitwise NOT is `< 2^32` gets compressed via the negative-number encoding (1 byte
/// for the `-4..=-1` shortcase, else a marker byte + the varint encoding of `!value`), **even if the
/// caller's field is logically unsigned**. This isn't a bug to "fix" in the Rust port — every real
/// `PacketDataStream` writer produces exactly this, so wire compatibility depends on reproducing it.
fn write_varint(value: u64, out: &mut Vec<u8>) {
    let mut tmp = value;

    if (tmp & 0x8000_0000_0000_0000) != 0 && !tmp < 0x1_0000_0000 {
        tmp = !tmp;
        if tmp <= 0x3 {
            out.push(0xFC | tmp as u8);
            return;
        }
        out.push(0xF8);
    }

    if tmp < 0x80 {
        out.push(tmp as u8);
    } else if tmp < 0x4000 {
        out.push((tmp >> 8) as u8 | 0x80);
        out.push((tmp & 0xFF) as u8);
    } else if tmp < 0x20_0000 {
        out.push((tmp >> 16) as u8 | 0xC0);
        out.push(((tmp >> 8) & 0xFF) as u8);
        out.push((tmp & 0xFF) as u8);
    } else if tmp < 0x1000_0000 {
        out.push((tmp >> 24) as u8 | 0xE0);
        out.push(((tmp >> 16) & 0xFF) as u8);
        out.push(((tmp >> 8) & 0xFF) as u8);
        out.push((tmp & 0xFF) as u8);
    } else if tmp < 0x1_0000_0000 {
        out.push(0xF0);
        out.extend_from_slice(&(tmp as u32).to_be_bytes());
    } else {
        out.push(0xF4);
        out.extend_from_slice(&tmp.to_be_bytes());
    }
}

/// How many `0xF8` negation markers a varint may nest: upstream refuses a ninth (`PacketDataStream.h:247`,
/// `recursionLevel >= 8`).
const MAX_NEGATION_MARKERS: u32 = 8;

/// A cursor over a byte slice, reading `PacketDataStream`-encoded fields (§5.2). The counterpart to
/// `VarintWriter` below.
#[derive(Debug, Clone)]
pub struct VarintReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> VarintReader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    fn next_byte(&mut self) -> Result<u64, VarintError> {
        let b = *self.buf.get(self.pos).ok_or(VarintError::UnexpectedEof)?;
        self.pos += 1;
        Ok(b as u64)
    }

    /// Reads one raw (non-varint) byte. Used for fixed-width fields embedded alongside varint-encoded
    /// ones, e.g. legacy voice frame TOC bytes (§5.2).
    pub fn read_raw_u8(&mut self) -> Result<u8, VarintError> {
        self.next_byte().map(|b| b as u8)
    }

    /// Reads `len` raw bytes verbatim (no varint decoding).
    pub fn read_raw_bytes(&mut self, len: usize) -> Result<&'a [u8], VarintError> {
        if len > self.remaining() {
            return Err(VarintError::UnexpectedEof);
        }
        let start = self.pos;
        self.pos += len;
        Ok(&self.buf[start..start + len])
    }

    /// Reads one `PacketDataStream`-encoded varint (`operator>>(uint64_t&)`,
    /// `PacketDataStream.hpp:100-136`), including the negative-number markers `0xF8`/`0xFC..=0xFF` —
    /// see `write_varint`'s doc comment for why those exist even for logically-unsigned fields.
    ///
    /// A `0xF8` marker negates the varint that follows it, and that varint may start with another
    /// marker. Upstream refuses a ninth nested marker (`PacketDataStream.h:247`, `recursionLevel >=
    /// 8`); so does this reader, which decodes the markers in a loop, so the stack use does not depend on
    /// the input.
    ///
    /// # Errors
    ///
    /// [`VarintError::UnexpectedEof`] when the buffer ends inside the value,
    /// [`VarintError::TooManyNegationMarkers`] when the value nests the negation marker more than 8 times.
    pub fn read_u64(&mut self) -> Result<u64, VarintError> {
        let mut markers = 0u32;
        loop {
            let first = self.next_byte()?;
            if first & 0xFC != 0xF8 {
                let value = self.read_plain(first)?;
                // Each marker negates once, which is upstream's `~decode_next_int(level + 1)` unrolled.
                return Ok(if markers % 2 == 1 { !value } else { value });
            }
            if markers == MAX_NEGATION_MARKERS {
                return Err(VarintError::TooManyNegationMarkers);
            }
            markers += 1;
        }
    }

    /// Decodes the varint whose first byte is `first` and that is not a `0xF8` negation marker.
    fn read_plain(&mut self, first: u64) -> Result<u64, VarintError> {
        let tmp = first;
        Ok(if (tmp & 0x80) == 0x00 {
            tmp & 0x7F
        } else if (tmp & 0xC0) == 0x80 {
            (tmp & 0x3F) << 8 | self.next_byte()?
        } else if (tmp & 0xF0) == 0xF0 {
            match tmp & 0xFC {
                0xF0 => {
                    self.next_byte()? << 24 | self.next_byte()? << 16 | self.next_byte()? << 8 | self.next_byte()?
                }
                0xF4 => {
                    self.next_byte()? << 56
                        | self.next_byte()? << 48
                        | self.next_byte()? << 40
                        | self.next_byte()? << 32
                        | self.next_byte()? << 24
                        | self.next_byte()? << 16
                        | self.next_byte()? << 8
                        | self.next_byte()?
                }
                // 0xF8 is consumed by `read_u64`; only the 0xFC -1..=-4 shortcase is left.
                _ => !(tmp & 0x03),
            }
        } else if (tmp & 0xF0) == 0xE0 {
            (tmp & 0x0F) << 24 | self.next_byte()? << 16 | self.next_byte()? << 8 | self.next_byte()?
        } else {
            // (tmp & 0xE0) == 0xC0 -- the only remaining case; the branches above exactly partition
            // the full 0..=255 byte range (top-bit patterns 0 / 10 / 1111 / 1110 / 110).
            (tmp & 0x1F) << 16 | self.next_byte()? << 8 | self.next_byte()?
        })
    }

    pub fn read_i64(&mut self) -> Result<i64, VarintError> {
        Ok(self.read_u64()? as i64)
    }

    /// Matches `operator>>(bool&)`: reads via the `u32`-mapped path (truncating), not a raw `u64 != 0`
    /// check.
    pub fn read_bool(&mut self) -> Result<bool, VarintError> {
        Ok(self.read_u32()? != 0)
    }

    pub fn read_u32(&mut self) -> Result<u32, VarintError> {
        Ok(self.read_u64()? as u32)
    }

    pub fn read_u16(&mut self) -> Result<u16, VarintError> {
        Ok(self.read_u64()? as u16)
    }

    pub fn read_u8(&mut self) -> Result<u8, VarintError> {
        Ok(self.read_u64()? as u8)
    }

    pub fn read_i32(&mut self) -> Result<i32, VarintError> {
        Ok(self.read_u64()? as u32 as i32)
    }

    pub fn read_i16(&mut self) -> Result<i16, VarintError> {
        Ok(self.read_u64()? as u16 as i16)
    }

    pub fn read_i8(&mut self) -> Result<i8, VarintError> {
        Ok(self.read_u64()? as u8 as i8)
    }

    /// Raw host-memory-order bytes (`operator>>(float&)`, `PacketDataStream.hpp:199-211`) — **not**
    /// varint-encoded and, confirmed by direct inspection of the source, not byte-order-normalized
    /// either (a plain `reinterpret_cast`-style union read, no `Endian::toHost()` call). Since every
    /// realistic Mumble deployment runs little-endian hardware, this hardcodes little-endian as the
    /// actual wire-compatible behavior — this resolves PORTING.md §5.2's "⚠️ TO VERIFY" on this exact
    /// point (see STEP_5.md's notes).
    pub fn read_f32(&mut self) -> Result<f32, VarintError> {
        Ok(f32::from_le_bytes(self.read_raw_array::<4>()?))
    }

    /// Reads `N` raw bytes as an array, or fails without moving when fewer remain.
    fn read_raw_array<const N: usize>(&mut self) -> Result<[u8; N], VarintError> {
        let (bytes, _) =
            self.buf.get(self.pos..).and_then(<[u8]>::split_first_chunk::<N>).ok_or(VarintError::UnexpectedEof)?;
        self.pos += N;
        Ok(*bytes)
    }

    /// Varint-compressed via the same `u64` path as any other integer (`operator<<(double)`/
    /// `operator>>(double&)`, `:166-182`, reusing the `u64` path through a union) — unlike `f32`
    /// above, this *is* endian-normalized by `read_u64`/`write_varint`.
    pub fn read_f64(&mut self) -> Result<f64, VarintError> {
        Ok(f64::from_bits(self.read_u64()?))
    }

    /// A length-prefixed byte buffer (`operator>>(Buf&)`, `:219-232`). Matches the fork's read-side
    /// length type exactly: the prefix is read via the `u32`-truncating path (`uint32_t size; *this >>
    /// size;`), even though `VarintWriter::write_buf` encodes the length as a full-width `u64` on the
    /// write side (`operator<<(BufViewConst)`, `:213-217`) — a real, if practically unreachable except
    /// for multi-gigabyte buffers, asymmetry in the original C++.
    pub fn read_buf(&mut self) -> Result<&'a [u8], VarintError> {
        let len = self.read_u32()? as usize;
        self.read_raw_bytes(len)
    }
}

/// A `Vec<u8>`-backed writer for `PacketDataStream`-encoded fields. Unlike the fork's writer (which
/// wraps a fixed-capacity buffer and can fail/truncate on overflow, `PacketDataStream.hpp:280-300`),
/// this always succeeds — a deliberate simplification enabled by writing into an owned, growable
/// `Vec` instead of a caller-supplied fixed-size span.
#[derive(Debug, Default)]
pub struct VarintWriter {
    buf: Vec<u8>,
}

impl VarintWriter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn into_inner(self) -> Vec<u8> {
        self.buf
    }

    pub fn write_u64(&mut self, value: u64) {
        write_varint(value, &mut self.buf);
    }

    pub fn write_i64(&mut self, value: i64) {
        write_varint(value as u64, &mut self.buf);
    }

    pub fn write_bool(&mut self, value: bool) {
        self.write_u32(value as u32);
    }

    pub fn write_u32(&mut self, value: u32) {
        self.write_u64(value as u64);
    }

    pub fn write_u16(&mut self, value: u16) {
        self.write_u64(value as u64);
    }

    pub fn write_u8(&mut self, value: u8) {
        self.write_u64(value as u64);
    }

    pub fn write_i32(&mut self, value: i32) {
        self.write_i64(value as i64);
    }

    pub fn write_i16(&mut self, value: i16) {
        self.write_i64(value as i64);
    }

    pub fn write_i8(&mut self, value: i8) {
        self.write_i64(value as i64);
    }

    /// Raw little-endian bytes — see `VarintReader::read_f32`'s doc comment.
    pub fn write_f32(&mut self, value: f32) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub fn write_f64(&mut self, value: f64) {
        self.write_u64(value.to_bits());
    }

    pub fn write_buf(&mut self, bytes: &[u8]) {
        self.write_u64(bytes.len() as u64);
        self.buf.extend_from_slice(bytes);
    }
}

// ---------------------------------------------------------------------------------------------
// Legacy voice/ping type tag (§5.1's `legacy::udp::Type`)
// ---------------------------------------------------------------------------------------------

/// The legacy voice/ping codec tag occupying the top 3 bits of a legacy UDP payload's first byte.
///
/// Exhaustive on purpose: the legacy type tag is a closed set of the protocol; a new one needs the consumer to
/// act, so the compiler shows every `match` that needs a new arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum LegacyType {
    VoiceCeltAlpha = 0,
    Ping = 1,
    VoiceSpeex = 2,
    VoiceCeltBeta = 3,
    VoiceOpus = 4,
}

/// A top-3-bits value outside the known 0..=4 range (values 5..=7 are unused/reserved).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnknownLegacyType(pub u8);

impl TryFrom<u8> for LegacyType {
    type Error = UnknownLegacyType;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(LegacyType::VoiceCeltAlpha),
            1 => Ok(LegacyType::Ping),
            2 => Ok(LegacyType::VoiceSpeex),
            3 => Ok(LegacyType::VoiceCeltBeta),
            4 => Ok(LegacyType::VoiceOpus),
            other => Err(UnknownLegacyType(other)),
        }
    }
}

/// Extracts the type tag from a legacy payload's first byte: `(byte >> 5) & 0x7`.
pub fn legacy_type(first_byte: u8) -> Result<LegacyType, UnknownLegacyType> {
    LegacyType::try_from((first_byte >> 5) & 0x7)
}

/// The `target`/`context` value packed into a legacy voice packet's low 5 bits of byte 0 — mirrors the
/// protobuf `Audio.target`/`Audio.context` split (§4.3).
pub fn legacy_target_or_context(first_byte: u8) -> u8 {
    first_byte & 0x1F
}

// ---------------------------------------------------------------------------------------------
// Fixed-layout legacy Ping (§5.2)
// ---------------------------------------------------------------------------------------------

/// The fixed-layout legacy ping packet. **Not** varint-encoded — a raw struct:
/// `versionBlob: u32, timestamp: u64, sessions: u32, maxSessions: u32, maxBandwidth: u32` (§5.2).
///
/// PORTING.md's own inline transcription of this struct says "20 bytes, packed"; direct inspection of
/// `libmumble/include/mumble/Message.hpp:30-36` shows `4 + 8 + 4 + 4 + 4 = 24` bytes, matching
/// `isPlainPing`'s own `data.size() != 24` check exactly — the "20" is a transcription slip in the
/// master doc. Not corrected there (this repo cannot edit that read-only file); flagged here and in
/// STEP_5.md for whoever has write access to it.
///
/// Byte order: `libmumble/src/Peer.cpp:364`'s `*reinterpret_cast<Ping*>(packet.data())` applies no
/// byte-swap at all — like `VarintReader::read_f32`'s float field, this is raw host-memory order,
/// unconverted. Hardcoded little-endian here for the same reason (every realistic Mumble deployment
/// runs little-endian hardware) — resolves PORTING.md §5.2's other "⚠️ TO VERIFY" point.
///
/// Exhaustive on purpose: a new kind of legacy ping needs the consumer to act, so the compiler shows every
/// `match` that needs a new arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyPing {
    /// The 12-byte short form accepted by `isPlainPing` (`versionBlob` + `timestamp` only; `sessions`/
    /// `maxSessions`/`maxBandwidth` are simply absent from a 12-byte packet, not zero-filled).
    Short { version_blob: u32, timestamp: u64 },
    /// The full 24-byte form.
    Full { version_blob: u32, timestamp: u64, sessions: u32, max_sessions: u32, max_bandwidth: u32 },
}

/// Parses a legacy ping packet, mirroring `legacy::udp::isPlainPing` (`Message.hpp:38-46`) plus the
/// unconditional `reinterpret_cast<Ping*>` that follows it at the one call site (`Peer.cpp:362-364`):
/// `None` for any size other than 12 or 24 bytes, or if `versionBlob` is non-zero (a non-zero first 4
/// bytes means this buffer isn't a legacy ping at all — e.g. it could be legacy voice data that
/// happens to be exactly 12 or 24 bytes long).
pub fn parse_legacy_ping(data: &[u8]) -> Option<LegacyPing> {
    if data.len() != 12 && data.len() != 24 {
        return None;
    }

    // The size check above guarantees every chunk is there; `split_first_chunk` makes that a fact of the types
    // instead of a promise about indexes.
    let (version_blob, rest) = data.split_first_chunk::<4>()?;
    let version_blob = u32::from_le_bytes(*version_blob);
    if version_blob != 0 {
        return None;
    }
    let (timestamp, rest) = rest.split_first_chunk::<8>()?;
    let timestamp = u64::from_le_bytes(*timestamp);

    if rest.is_empty() {
        return Some(LegacyPing::Short { version_blob, timestamp });
    }

    let (sessions, rest) = rest.split_first_chunk::<4>()?;
    let (max_sessions, rest) = rest.split_first_chunk::<4>()?;
    let (max_bandwidth, _) = rest.split_first_chunk::<4>()?;
    Some(LegacyPing::Full {
        version_blob,
        timestamp,
        sessions: u32::from_le_bytes(*sessions),
        max_sessions: u32::from_le_bytes(*max_sessions),
        max_bandwidth: u32::from_le_bytes(*max_bandwidth),
    })
}

/// Encodes a legacy ping packet back to its wire bytes (little-endian, matching `parse_legacy_ping`).
pub fn encode_legacy_ping(ping: &LegacyPing) -> Vec<u8> {
    match *ping {
        LegacyPing::Short { version_blob, timestamp } => {
            let mut out = Vec::with_capacity(12);
            out.extend_from_slice(&version_blob.to_le_bytes());
            out.extend_from_slice(&timestamp.to_le_bytes());
            out
        }
        LegacyPing::Full { version_blob, timestamp, sessions, max_sessions, max_bandwidth } => {
            let mut out = Vec::with_capacity(24);
            out.extend_from_slice(&version_blob.to_le_bytes());
            out.extend_from_slice(&timestamp.to_le_bytes());
            out.extend_from_slice(&sessions.to_le_bytes());
            out.extend_from_slice(&max_sessions.to_le_bytes());
            out.extend_from_slice(&max_bandwidth.to_le_bytes());
            out
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Legacy voice packet framing ("confirmed from upstream", §5.2)
// ---------------------------------------------------------------------------------------------

/// The four legacy voice codecs (`LegacyType` minus `Ping`).
///
/// Exhaustive on purpose: a new codec needs the consumer to act, so the compiler shows every `match` that needs a
/// new arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyVoiceCodec {
    CeltAlpha,
    Speex,
    CeltBeta,
    Opus,
}

impl LegacyVoiceCodec {
    fn from_type(tag: LegacyType) -> Option<Self> {
        match tag {
            LegacyType::VoiceCeltAlpha => Some(LegacyVoiceCodec::CeltAlpha),
            LegacyType::VoiceSpeex => Some(LegacyVoiceCodec::Speex),
            LegacyType::VoiceCeltBeta => Some(LegacyVoiceCodec::CeltBeta),
            LegacyType::VoiceOpus => Some(LegacyVoiceCodec::Opus),
            LegacyType::Ping => None,
        }
    }
}

/// A legacy voice packet's common header, present before the codec-specific frame data.
///
/// Per `mumble/src/MumbleProtocol.cpp::UDPDecoder<role>::decodeAudio_legacy`: `senderSession`/
/// `frameNumber` are only present in the **client role** (i.e. packets a client receives, relayed by
/// the server) — a client *sending* voice to the server omits them, since the server already knows the
/// sender from the connection itself. This port is client-only in scope (§1), so only the
/// client-receiving-role layout (with these two fields) is implemented; see STEP_5.md's notes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LegacyVoiceHeader {
    pub codec: LegacyVoiceCodec,
    pub target_or_context: u8,
    pub sender_session: u64,
    pub frame_number: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LegacyVoiceError {
    Empty,
    UnknownType(UnknownLegacyType),
    /// The type tag was valid but named `Ping`, not one of the four voice codecs.
    NotVoice,
    Varint(VarintError),
}

impl From<VarintError> for LegacyVoiceError {
    fn from(e: VarintError) -> Self {
        LegacyVoiceError::Varint(e)
    }
}

/// Parses a legacy voice packet's header: the type/target-or-context byte, then a varint
/// `senderSession` and a varint `frameNumber`. Returns the header plus a `VarintReader` positioned at
/// the start of the codec-specific frame data, ready for `skip_celt_or_speex_frames` or
/// `parse_opus_frame` depending on `LegacyVoiceHeader::codec`.
pub fn parse_legacy_voice_header(data: &[u8]) -> Result<(LegacyVoiceHeader, VarintReader<'_>), LegacyVoiceError> {
    let &first_byte = data.first().ok_or(LegacyVoiceError::Empty)?;
    let tag = legacy_type(first_byte).map_err(LegacyVoiceError::UnknownType)?;
    let codec = LegacyVoiceCodec::from_type(tag).ok_or(LegacyVoiceError::NotVoice)?;
    let target_or_context = legacy_target_or_context(first_byte);

    let mut reader = VarintReader::new(&data[1..]);
    let sender_session = reader.read_u64()?;
    let frame_number = reader.read_u64()?;

    Ok((LegacyVoiceHeader { codec, target_or_context, sender_session, frame_number }, reader))
}

/// Walks a CELT/Speex TOC-chained frame sequence far enough to locate frame boundaries, **discarding**
/// frame contents — matches upstream's own "parse but never decode" behavior for these two dead
/// codecs (§5.2's scope decision; confirmed no decoder invocation exists for either in
/// `mumble/src/mumble/*.cpp`). Each frame: a 1-byte TOC (low 7 bits = frame length, high bit = "more
/// frames follow"); a length-0 frame ends the sequence even if the continuation bit happens to be set.
/// Returns the number of frames walked.
pub fn skip_celt_or_speex_frames(reader: &mut VarintReader<'_>) -> Result<usize, VarintError> {
    let mut frame_count = 0;
    loop {
        let toc = reader.read_raw_u8()?;
        let len = (toc & 0x7F) as usize;
        reader.read_raw_bytes(len)?;
        frame_count += 1;

        if len == 0 || (toc & 0x80) == 0 {
            break;
        }
    }
    Ok(frame_count)
}

/// Parses a legacy-framed Opus payload: a single `PacketDataStream` varint whose low 13 bits
/// (`0x1FFF`) are the payload size and bit 14 (`0x2000`) is the end-of-transmission flag, followed by
/// exactly that many bytes of Opus data — a single frame per packet, no TOC chain (unlike
/// CELT/Speex above).
pub fn parse_opus_frame<'a>(reader: &mut VarintReader<'a>) -> Result<(Bytes, bool), VarintError> {
    let (payload, is_last_frame) = parse_opus_frame_ref(reader)?;
    Ok((Bytes::copy_from_slice(payload), is_last_frame))
}

/// [`parse_opus_frame`] with the payload borrowed from the reader's buffer instead of copied.
pub(crate) fn parse_opus_frame_ref<'a>(reader: &mut VarintReader<'a>) -> Result<(&'a [u8], bool), VarintError> {
    let header = reader.read_u64()?;
    let size = (header & 0x1FFF) as usize;
    let is_last_frame = (header & 0x2000) != 0;
    let payload = reader.read_raw_bytes(size)?;
    Ok((payload, is_last_frame))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip_u64(value: u64) {
        let mut writer = VarintWriter::new();
        writer.write_u64(value);
        let bytes = writer.into_inner();

        let mut reader = VarintReader::new(&bytes);
        assert_eq!(reader.read_u64().unwrap(), value, "round-trip failed for {value:#x}");
        assert_eq!(reader.remaining(), 0, "leftover bytes after reading {value:#x}");
    }

    fn round_trip_i64(value: i64) {
        let mut writer = VarintWriter::new();
        writer.write_i64(value);
        let bytes = writer.into_inner();

        let mut reader = VarintReader::new(&bytes);
        assert_eq!(reader.read_i64().unwrap(), value, "round-trip failed for {value}");
        assert_eq!(reader.remaining(), 0, "leftover bytes after reading {value}");
    }

    #[test]
    fn a_long_chain_of_negation_markers_is_an_error_not_a_stack_overflow() {
        // A recursive decoder needs a frame per marker; on a 64 KiB stack a million of them abort the process.
        let mut bytes = vec![0xF8u8; 1_000_000];
        bytes.push(0x00);
        let outcome = std::thread::Builder::new()
            .stack_size(64 * 1024)
            .spawn(move || VarintReader::new(&bytes).read_u64())
            .unwrap()
            .join()
            .unwrap();
        assert_eq!(outcome, Err(VarintError::TooManyNegationMarkers));
    }

    #[test]
    fn a_ninth_negation_marker_is_too_many_markers() {
        let mut bytes = vec![0xF8u8; 9];
        bytes.push(0x05);
        assert_eq!(VarintReader::new(&bytes).read_u64(), Err(VarintError::TooManyNegationMarkers));
        // The header parser reports it as such, not as a short buffer.
        let mut datagram = vec![(LegacyType::VoiceOpus as u8) << 5];
        datagram.extend_from_slice(&bytes);
        assert!(matches!(
            parse_legacy_voice_header(&datagram),
            Err(LegacyVoiceError::Varint(VarintError::TooManyNegationMarkers))
        ));
    }

    #[test]
    fn a_short_buffer_is_unexpected_eof() {
        assert_eq!(VarintReader::new(&[]).read_u64(), Err(VarintError::UnexpectedEof));
        // Eight markers and then nothing: the markers are within the limit, the buffer is what ends.
        assert_eq!(VarintReader::new(&[0xF8; 8]).read_u64(), Err(VarintError::UnexpectedEof));
        assert_eq!(VarintReader::new(&[0x81]).read_u64(), Err(VarintError::UnexpectedEof));
        let datagram = [(LegacyType::VoiceOpus as u8) << 5];
        assert!(matches!(
            parse_legacy_voice_header(&datagram),
            Err(LegacyVoiceError::Varint(VarintError::UnexpectedEof))
        ));
    }

    #[test]
    fn negation_markers_follow_upstream() {
        let read = |bytes: &[u8]| VarintReader::new(bytes).read_u64();
        assert_eq!(read(&[0xF8, 0x05]), Ok(!5u64));
        assert_eq!(read(&[0xF8, 0xF8, 0x05]), Ok(5));
        assert_eq!(read(&[0xF8, 0xF8, 0xF8, 0x05]), Ok(!5u64));
        let nested = |markers: usize, tail: &[u8]| {
            let mut bytes = vec![0xF8u8; markers];
            bytes.extend_from_slice(tail);
            VarintReader::new(&bytes).read_u64()
        };
        // Up to 8 nested markers (`recursionLevel < 8`), a ninth is refused.
        assert_eq!(nested(8, &[0x05]), Ok(5));
        assert_eq!(nested(7, &[0x05]), Ok(!5u64));
        assert_eq!(nested(9, &[0x05]), Err(VarintError::TooManyNegationMarkers));
        assert_eq!(nested(9, &[]), Err(VarintError::TooManyNegationMarkers));
        // The marker negates every kind of value that follows, the `0xFC` short case included.
        assert_eq!(read(&[0xFC]), Ok(u64::MAX));
        assert_eq!(read(&[0xF8, 0xFC]), Ok(0));
        assert_eq!(read(&[0xFD]), Ok(!1u64));
        assert_eq!(read(&[0xF8, 0xFD]), Ok(1));
        assert_eq!(read(&[0xF8, 0x80, 0x10]), Ok(!0x10u64));
        // A marker with nothing behind it is the end of the buffer.
        assert_eq!(read(&[0xF8]), Err(VarintError::UnexpectedEof));
        assert_eq!(read(&[]), Err(VarintError::UnexpectedEof));
    }

    /// The parser as it was written with indexing and `unwrap`, as the oracle of the total version.
    fn reference_parse_legacy_ping(data: &[u8]) -> Option<LegacyPing> {
        if data.len() != 12 && data.len() != 24 {
            return None;
        }
        let version_blob = u32::from_le_bytes(data[0..4].try_into().unwrap());
        if version_blob != 0 {
            return None;
        }
        let timestamp = u64::from_le_bytes(data[4..12].try_into().unwrap());
        if data.len() == 12 {
            return Some(LegacyPing::Short { version_blob, timestamp });
        }
        let sessions = u32::from_le_bytes(data[12..16].try_into().unwrap());
        let max_sessions = u32::from_le_bytes(data[16..20].try_into().unwrap());
        let max_bandwidth = u32::from_le_bytes(data[20..24].try_into().unwrap());
        Some(LegacyPing::Full { version_blob, timestamp, sessions, max_sessions, max_bandwidth })
    }

    #[test]
    fn legacy_ping_parse_is_total() {
        // Every length from 0 to 40, with an all-zero buffer, a buffer of a recognisable pattern whose first
        // four bytes are zeroed (a ping), and the same unzeroed (not a ping).
        for len in 0..=40usize {
            let zeros = vec![0u8; len];
            let mut ping_like: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(37).wrapping_add(1)).collect();
            let unzeroed = ping_like.clone();
            ping_like.iter_mut().take(4).for_each(|b| *b = 0);
            for data in [&zeros, &ping_like, &unzeroed] {
                assert_eq!(parse_legacy_ping(data), reference_parse_legacy_ping(data), "length {len}");
            }
            let expected_ping = len == 12 || len == 24;
            assert_eq!(parse_legacy_ping(&zeros).is_some(), expected_ping, "length {len}");
            assert_eq!(parse_legacy_ping(&ping_like).is_some(), expected_ping, "length {len}");
        }
        match parse_legacy_ping(&[0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0]) {
            Some(LegacyPing::Full { timestamp: 9, sessions: 1, max_sessions: 2, max_bandwidth: 3, .. }) => {}
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn f32_reads_are_total() {
        let bytes = 1.5f32.to_le_bytes();
        let mut reader = VarintReader::new(&bytes);
        assert_eq!(reader.read_f32(), Ok(1.5));
        assert_eq!(reader.remaining(), 0);
        assert_eq!(reader.read_f32(), Err(VarintError::UnexpectedEof));
        // A short read fails and consumes nothing.
        let mut reader = VarintReader::new(&bytes[..3]);
        assert_eq!(reader.read_f32(), Err(VarintError::UnexpectedEof));
        assert_eq!(reader.remaining(), 3);
    }

    #[test]
    fn varint_round_trips_every_positive_length_boundary() {
        for value in [
            0u64,
            0x7F,
            0x80,
            0x3FFF,
            0x4000,
            0x1F_FFFF,
            0x20_0000,
            0x0FFF_FFFF,
            0x1000_0000,
            0xFFFF_FFFF,
            0x1_0000_0000,
            u64::MAX,
        ] {
            round_trip_u64(value);
        }
    }

    #[test]
    fn varint_round_trips_negative_values_including_the_shortcase() {
        for value in [-1i64, -2, -3, -4, -5, -1000, -0x1_0000_0000, i64::MIN, i64::MAX, 0] {
            round_trip_i64(value);
        }
    }

    #[test]
    fn varint_negative_shortcase_matches_hand_computed_bytes() {
        // libmumble/include/mumble/PacketDataStream.hpp:47-56: -1..=-4 encode as a single byte
        // 0xFC | (~v).
        let mut writer = VarintWriter::new();
        writer.write_i64(-1);
        assert_eq!(writer.into_inner(), vec![0xFC]);

        let mut writer = VarintWriter::new();
        writer.write_i64(-4);
        assert_eq!(writer.into_inner(), vec![0xFF]);
    }

    #[test]
    fn read_u64_reports_unexpected_eof_on_truncated_input() {
        // A 2-byte-marker prefix (0x80) with no second byte present.
        let mut reader = VarintReader::new(&[0x80]);
        assert_eq!(reader.read_u64(), Err(VarintError::UnexpectedEof));
    }

    #[test]
    fn bool_round_trips() {
        for value in [true, false] {
            let mut writer = VarintWriter::new();
            writer.write_bool(value);
            let bytes = writer.into_inner();
            let mut reader = VarintReader::new(&bytes);
            assert_eq!(reader.read_bool().unwrap(), value);
        }
    }

    #[test]
    fn f32_round_trips_as_little_endian_raw_bytes() {
        let mut writer = VarintWriter::new();
        writer.write_f32(1.5);
        let bytes = writer.into_inner();
        assert_eq!(bytes, 1.5f32.to_le_bytes());

        let mut reader = VarintReader::new(&bytes);
        assert_eq!(reader.read_f32().unwrap(), 1.5);
    }

    #[test]
    fn f64_round_trips_through_the_varint_path() {
        let mut writer = VarintWriter::new();
        writer.write_f64(3.5);
        let bytes = writer.into_inner();
        let mut reader = VarintReader::new(&bytes);
        assert_eq!(reader.read_f64().unwrap(), 3.5);
    }

    #[test]
    fn buf_round_trips() {
        let mut writer = VarintWriter::new();
        writer.write_buf(b"hello");
        let bytes = writer.into_inner();
        let mut reader = VarintReader::new(&bytes);
        assert_eq!(reader.read_buf().unwrap(), b"hello".as_slice());
    }

    #[test]
    fn legacy_type_extracts_top_three_bits_and_rejects_reserved_values() {
        assert_eq!(legacy_type(0b0010_0000), Ok(LegacyType::Ping));
        assert_eq!(legacy_type(0b1000_0000), Ok(LegacyType::VoiceOpus));
        assert_eq!(legacy_type(0b1010_0000), Err(UnknownLegacyType(5)));
    }

    #[test]
    fn legacy_target_or_context_extracts_low_five_bits() {
        assert_eq!(legacy_target_or_context(0b0010_1101), 0b0000_1101);
    }

    #[test]
    fn parse_legacy_ping_accepts_short_and_full_forms() {
        let short = encode_legacy_ping(&LegacyPing::Short { version_blob: 0, timestamp: 123 });
        assert_eq!(short.len(), 12);
        assert_eq!(parse_legacy_ping(&short), Some(LegacyPing::Short { version_blob: 0, timestamp: 123 }));

        let full =
            LegacyPing::Full { version_blob: 0, timestamp: 123, sessions: 4, max_sessions: 100, max_bandwidth: 72000 };
        let encoded = encode_legacy_ping(&full);
        assert_eq!(encoded.len(), 24);
        assert_eq!(parse_legacy_ping(&encoded), Some(full));
    }

    #[test]
    fn parse_legacy_ping_rejects_wrong_size_and_nonzero_version_blob() {
        assert_eq!(parse_legacy_ping(&[0u8; 13]), None);
        let mut nonzero = encode_legacy_ping(&LegacyPing::Short { version_blob: 0, timestamp: 0 });
        nonzero[0] = 1;
        assert_eq!(parse_legacy_ping(&nonzero), None);
    }

    #[test]
    fn parses_a_celt_voice_packet_and_skips_its_frames() {
        let mut payload = vec![(LegacyType::VoiceCeltAlpha as u8) << 5 | 0x03]; // target/context = 3
        let mut writer = VarintWriter::new();
        writer.write_u64(7); // senderSession
        writer.write_u64(42); // frameNumber
        payload.extend_from_slice(&writer.into_inner());
        payload.push(0x80 | 2); // continuation frame, length 2
        payload.extend_from_slice(&[0xAA, 0xBB]);
        payload.push(0x00); // terminating frame, length 0

        let (header, mut reader) = parse_legacy_voice_header(&payload).unwrap();
        assert_eq!(header.codec, LegacyVoiceCodec::CeltAlpha);
        assert_eq!(header.target_or_context, 3);
        assert_eq!(header.sender_session, 7);
        assert_eq!(header.frame_number, 42);

        let frame_count = skip_celt_or_speex_frames(&mut reader).unwrap();
        assert_eq!(frame_count, 2);
        assert_eq!(reader.remaining(), 0);
    }

    #[test]
    fn parses_a_legacy_opus_voice_packet() {
        let mut payload = vec![(LegacyType::VoiceOpus as u8) << 5];
        let mut writer = VarintWriter::new();
        writer.write_u64(9); // senderSession
        writer.write_u64(1); // frameNumber
        payload.extend_from_slice(&writer.into_inner());

        let opus_payload = [1u8, 2, 3, 4, 5];
        let mut opus_writer = VarintWriter::new();
        opus_writer.write_u64((opus_payload.len() as u64) | 0x2000); // size + end-of-transmission flag
        payload.extend_from_slice(&opus_writer.into_inner());
        payload.extend_from_slice(&opus_payload);

        let (header, mut reader) = parse_legacy_voice_header(&payload).unwrap();
        assert_eq!(header.codec, LegacyVoiceCodec::Opus);

        let (parsed_payload, is_last_frame) = parse_opus_frame(&mut reader).unwrap();
        assert_eq!(parsed_payload.as_ref(), &opus_payload);
        assert!(is_last_frame);
        assert_eq!(reader.remaining(), 0);
    }

    #[test]
    fn parse_legacy_voice_header_rejects_a_ping_tagged_payload() {
        let payload = [(LegacyType::Ping as u8) << 5];
        assert_eq!(parse_legacy_voice_header(&payload).unwrap_err(), LegacyVoiceError::NotVoice);
    }

    #[test]
    fn parse_opus_frame_ref_agrees_with_parse_opus_frame() {
        // Opus headers: sizes 0, 5, 0x1FFF; with and without the end flag; a header above 13 bits
        // (bits beyond the size and flag are ignored); a 9-byte varint header.
        let mut vectors = Vec::new();
        for (header, len) in [(0u64, 0usize), (5, 5), (5 | 0x2000, 5), (0x1FFF, 0x1FFF), (0xFFFF_0004, 4), (1 << 40, 0)]
        {
            let mut writer = VarintWriter::new();
            writer.write_u64(header);
            let mut bytes = writer.into_inner();
            bytes.extend((0..len).map(|i| i as u8));
            bytes.extend_from_slice(&[0xEE, 0xEE]); // trailing bytes after the frame
            vectors.push(bytes);
        }
        for vector in &vectors {
            for end in 0..=vector.len() {
                let input = &vector[..end];
                let owned = parse_opus_frame(&mut VarintReader::new(input));
                let mut reader = VarintReader::new(input);
                let borrowed = parse_opus_frame_ref(&mut reader);
                match (owned, borrowed) {
                    (Ok((payload, last)), Ok((slice, last_ref))) => {
                        assert_eq!(payload.as_ref(), slice);
                        assert_eq!(last, last_ref);
                    }
                    (Err(a), Err(b)) if a == b => {}
                    (owned, borrowed) => panic!("disagreement on {input:02x?}: {owned:?} vs {borrowed:?}"),
                }
            }
        }
    }
}
