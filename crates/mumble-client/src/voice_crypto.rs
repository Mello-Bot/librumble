//! The outer OCB2 nonce-management/resync/history/wire-framing layer (PORTING.md §7.5) that sits
//! above `mumble_crypto::CryptOcb2`'s pure primitive. This is protocol/session state, not a crypto
//! primitive (§7.6), so it lives here rather than in `mumble-crypto`.
//!
//! **Confirmed byte-for-byte equivalent to upstream's real implementation**
//! (`mumble/src/crypto/CryptStateOCB2.cpp::{encrypt,decrypt}`) despite living in `libmumble`'s
//! `examples/ExampleServer/User.{hpp,cpp}` — not a toy simplification, the actual protocol (§7.5).
//! This module is a from-scratch Rust port of that exact logic, read directly from source (not just
//! PORTING.md's summary) given how intricate the reorder/loss/resync branching is.
//!
//! ## Buffers
//! [`VoiceCryptState::encrypt`] and [`VoiceCryptState::decrypt`] return a fresh `Vec` per packet.
//! [`VoiceCryptState::encrypt_into`] and [`VoiceCryptState::decrypt_into`] append to a caller's
//! `BytesMut` with the same output and bookkeeping and allocate nothing once it has room (WP-L04).
//! Neither path copies key or nonce material out of the state. OCB2 writes the plaintext before it
//! can check the tag; on a failed check the bytes written are zeroed, so a reused buffer never holds
//! unauthenticated plaintext. Rejected packets (too short, out of the nonce window, replayed)
//! allocate nothing in either path.
//!
//! ## On-wire UDP voice packet layout (§7.5)
//! ```text
//! byte 0:    nonce low byte (the sender's current encrypt-nonce/IV, low byte only)
//! bytes 1-3: tag[0..3]      (first 3 of the full 16-byte OCB2 tag -- truncated, a deliberate
//!                            4-byte-total-overhead trade-off, not a bug)
//! bytes 4..: OCB2-encrypted payload (protobuf Audio/Ping, or legacy voice/ping payload, §5)
//! ```

use bytes::{BufMut, BytesMut};
use mumble_crypto::{CryptOcb2, KEY_SIZE, NONCE_SIZE, TAG_SIZE};

/// Wire framing overhead: 1 nonce byte + 3 truncated tag bytes.
pub const WIRE_HEADER_LEN: usize = 4;
/// `Mumble::Protocol::MAX_UDP_PACKET_SIZE` (`mumble/src/mumble/ServerHandler.cpp:229`) minus
/// [`WIRE_HEADER_LEN`] (`libmumble/examples/ExampleServer/User.cpp:179`).
pub const MAX_PLAINTEXT_LEN: usize = 1020;
/// The largest datagram **this client sends**: the protocol's max UDP voice packet size, header included
/// (`MAX_UDP_PACKET_SIZE`, 1024). What it accepts is [`MAX_DATAGRAM_LEN`].
pub const MAX_PACKET_LEN: usize = MAX_PLAINTEXT_LEN + WIRE_HEADER_LEN;
/// The largest datagram **this client accepts** before decryption: [`MAX_PACKET_LEN`] plus [`WIRE_HEADER_LEN`], 1028
/// bytes, the most a conforming Murmur sends (1024 bytes of plaintext and the 4-byte OCB2 header,
/// `murmur/Server.cpp:1096-1133`). A longer one is [`DecryptError::TooLong`].
///
/// The official client discards a datagram above 1024 bytes (`ServerHandler.cpp:236-247`), which also drops the
/// 1025 to 1028 byte datagrams Murmur itself sends; this limit is the deliberate, looser bound.
pub const MAX_DATAGRAM_LEN: usize = MAX_PACKET_LEN + WIRE_HEADER_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncryptError {
    /// `plaintext.len() > MAX_PLAINTEXT_LEN` (`User.cpp:179`).
    PlaintextTooLarge,
    /// An empty plaintext produces an empty encrypted view, which the fork rejects outright
    /// (`User.cpp:193-196`).
    EmptyPlaintext,
}

impl std::fmt::Display for EncryptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EncryptError::PlaintextTooLarge => write!(f, "plaintext exceeds {MAX_PLAINTEXT_LEN} bytes"),
            EncryptError::EmptyPlaintext => write!(f, "plaintext must not be empty"),
        }
    }
}

impl std::error::Error for EncryptError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecryptError {
    /// Fewer than [`WIRE_HEADER_LEN`] bytes (`User.cpp:78-80`).
    TooShort,
    /// Rejected: an unrecognized nonce-byte relationship (too far out of order to classify), an
    /// exact duplicate (per the decrypt-history check), or the OCB2 primitive's own authentication
    /// failure (tag mismatch or counter-cryptanalysis reject, §7.4). The fork does not distinguish
    /// any of these cases either (all paths `return {}`) — a caller must treat this as "drop the
    /// packet," never inspect further to decide otherwise.
    Rejected,
    /// More than [`MAX_DATAGRAM_LEN`] bytes: refused before any decryption work, with no change to the counters, the
    /// nonce or the history. Like [`DecryptError::TooShort`] it says nothing about the keys, so it is neither a
    /// failure nor a success for [`ResyncRule`](crate::voice::ResyncRule).
    TooLong,
}

impl std::fmt::Display for DecryptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DecryptError::TooShort => write!(f, "packet shorter than the {WIRE_HEADER_LEN}-byte wire header"),
            DecryptError::Rejected => write!(f, "packet rejected (out of order, duplicate, or authentication failure)"),
            DecryptError::TooLong => write!(f, "packet longer than the {MAX_DATAGRAM_LEN}-byte datagram limit"),
        }
    }
}

impl std::error::Error for DecryptError {}

/// Ripple-increments `bytes` as a little-endian multi-byte counter, starting at index 0: increment
/// the first byte; if it wrapped to 0, carry into the next byte; and so on
/// (`for (auto &byte : nonce) if (++byte) break;`).
fn ripple_increment(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        *b = b.wrapping_add(1);
        if *b != 0 {
            break;
        }
    }
}

/// Ripple-decrements `bytes` the same way, in reverse: decrement the first byte; if its value
/// *before* decrementing was already 0 (i.e. it just wrapped to 0xFF), borrow from the next byte
/// (`for (...) if (nonce[i]--) break;` -- `nonce[i]--` is a post-decrement, so the check is against
/// the pre-decrement value).
fn ripple_decrement(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        let before = *b;
        *b = b.wrapping_sub(1);
        if before != 0 {
            break;
        }
    }
}

/// One direction's (encrypt-only or decrypt-only) OCB2 session state: the primitive, its running
/// 16-byte nonce, and — for the decrypt direction — the reorder/loss/duplicate bookkeeping. Mirrors
/// the fork's `User` class's crypto-relevant fields (`m_encrypt`/`m_decrypt`, `m_encryptNonce`/
/// `m_decryptNonce`, `m_decryptHistory`, `m_good`/`m_late`/`m_lost`) — scoped down to just the
/// crypto/nonce concern, not `User`'s broader session state (channel membership etc., out of scope
/// here).
///
/// `ZeroizeOnDrop`: `encrypt`/`decrypt` are skipped (not `zeroize::Zeroize` themselves — their own
/// `Aes128` round-key schedule already self-zeroizes on drop via `mumble-crypto`'s `aes` `"zeroize"`
/// feature, see `CryptOcb2`'s doc); the running nonces and replay-history buffer are actual key/IV
/// material that was relying on plain `Drop` (freed, not zeroed) until now.
#[derive(zeroize::ZeroizeOnDrop)]
pub struct VoiceCryptState {
    #[zeroize(skip)]
    encrypt: CryptOcb2,
    #[zeroize(skip)]
    decrypt: CryptOcb2,
    encrypt_nonce: [u8; NONCE_SIZE],
    decrypt_nonce: [u8; NONCE_SIZE],
    /// Indexed by the nonce low byte; stores the epoch low byte (`nonce[1]`) last seen at that
    /// position, for replay detection (`m_decryptHistory`, a 256-entry `array<uint8_t,256>`).
    decrypt_history: [u8; 256],
    good: u32,
    late: u32,
    lost: u32,
    /// §6.1 point 4's server-initiated "decrypt-IV resync" `CryptSetup` shape, applied via
    /// `apply_decrypt_iv_resync`. STEP_6's notes said the fork's own `User` class (this port's
    /// primary reference) has no such counter, since the fork example never implements the
    /// resync-request flow at all -- but *upstream's real* `CryptState` does track it
    /// (`mumble/src/crypto/CryptState.h:21`, bumped at the exact call site,
    /// `mumble/src/mumble/Messages.cpp:1088`), so it belongs here once that flow is actually wired up
    /// (`voice::VoiceSession`, added once a concrete downstream caller needed the full voice path).
    resync: u32,
}

/// Prints the four counters of the TCP `Ping` and nothing else: never the key schedule, the nonces or the
/// replay history.
impl std::fmt::Debug for VoiceCryptState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VoiceCryptState")
            .field("good", &self.good)
            .field("late", &self.late)
            .field("lost", &self.lost)
            .field("resync", &self.resync)
            .finish_non_exhaustive()
    }
}

impl VoiceCryptState {
    /// `key` is shared by both directions (`CryptSetup.key`, §6.1 point 4); `encrypt_nonce`/
    /// `decrypt_nonce` are the initial per-direction nonces (`CryptSetup.client_nonce`/
    /// `server_nonce`, exchanged during the handshake).
    pub fn new(key: &[u8; KEY_SIZE], encrypt_nonce: [u8; NONCE_SIZE], decrypt_nonce: [u8; NONCE_SIZE]) -> Self {
        Self {
            encrypt: CryptOcb2::new(key),
            decrypt: CryptOcb2::new(key),
            encrypt_nonce,
            decrypt_nonce,
            decrypt_history: [0; 256],
            good: 0,
            late: 0,
            lost: 0,
            resync: 0,
        }
    }

    /// Wire-visible connection-quality telemetry (§4.3/§6.1 point 6's `good`/`late`/`lost`/`resync`
    /// `Ping`/`UserStats` fields) -- this per-packet bookkeeping is not cosmetic.
    pub fn good(&self) -> u32 {
        self.good
    }
    pub fn late(&self) -> u32 {
        self.late
    }
    pub fn lost(&self) -> u32 {
        self.lost
    }
    pub fn resync(&self) -> u32 {
        self.resync
    }

    /// This side's current encrypt IV (the full running 16-byte encrypt nonce) -- needed to build the
    /// client-initiated `CryptSetup` reply upstream sends when it receives an unrecognized `CryptSetup`
    /// shape from the server (`mumble/src/mumble/Messages.cpp:1096-1098`: `mpcs.set_client_nonce(csCrypt->
    /// getEncryptIV())`), i.e. `voice::build_decrypt_iv_reply`.
    pub fn encrypt_iv(&self) -> [u8; NONCE_SIZE] {
        self.encrypt_nonce
    }

    /// Applies §6.1 point 4's server-initiated "decrypt-IV resync" shape: wholesale-replaces the
    /// running decrypt nonce with `server_nonce` and bumps `resync`. Mirrors upstream's
    /// `CryptStateOCB2::setDecryptIV` (`mumble/src/crypto/CryptStateOCB2.cpp:86-91`) exactly -- a raw
    /// copy, confirmed to touch no other state (`decrypt_history`, `good`/`late`/`lost` are all left
    /// alone; upstream's implementation is a plain `memcpy`, nothing else).
    pub fn apply_decrypt_iv_resync(&mut self, server_nonce: &[u8; NONCE_SIZE]) {
        self.decrypt_nonce = *server_nonce;
        // Upstream's counter is unsigned and wraps; a connection does not live long enough to get there, but
        // it must not panic in a debug build if it did.
        self.resync = self.resync.wrapping_add(1);
    }

    /// Encrypts `plaintext` and returns the full on-wire packet (nonce byte + truncated tag +
    /// ciphertext), ready to send. Always advances the encrypt nonce by exactly one, ripple-carried
    /// across all 16 bytes (`User.cpp:183-187`) -- unconditional, unlike the decrypt side's
    /// reorder-aware reconstruction.
    ///
    /// Allocates the returned `Vec`; [`Self::encrypt_into`] appends to a reused buffer instead.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, EncryptError> {
        check_plaintext(plaintext)?;
        // Encrypted in place at its final wire offset rather than into a separate ciphertext buffer
        // that then gets copied in -- one allocation for every outgoing voice packet.
        let mut packet = vec![0u8; WIRE_HEADER_LEN + plaintext.len()];
        self.encrypt_to_slice(plaintext, &mut packet)?;
        Ok(packet)
    }

    /// Appends the wire packet for `plaintext` (nonce byte, 3 tag bytes, ciphertext) to `out`: the
    /// bytes [`Self::encrypt`] returns. Advances the encrypt nonce by one on success only.
    ///
    /// Allocates nothing when `out` has room for `WIRE_HEADER_LEN + plaintext.len()` more bytes
    /// (at most [`MAX_PACKET_LEN`]): a caller that `clear()`s one buffer after sending each packet
    /// allocates only until the buffer has grown once. A caller that splits packets off the buffer
    /// and still holds an earlier one pays a growth.
    ///
    /// # Errors
    ///
    /// As [`Self::encrypt`]; on error `out` and the state are unchanged.
    pub fn encrypt_into(&mut self, plaintext: &[u8], out: &mut BytesMut) -> Result<(), EncryptError> {
        check_plaintext(plaintext)?;
        let n = WIRE_HEADER_LEN + plaintext.len();
        let start = out.len();
        out.reserve(n);
        out.put_bytes(0, n);
        self.encrypt_to_slice(plaintext, &mut out[start..])
    }

    /// The encrypt core: writes the wire packet of `plaintext` into `out`, which must be exactly
    /// `WIRE_HEADER_LEN + plaintext.len()` bytes long. Size checks run before the nonce moves.
    pub(crate) fn encrypt_to_slice(&mut self, plaintext: &[u8], out: &mut [u8]) -> Result<(), EncryptError> {
        check_plaintext(plaintext)?;
        // Invariant of this crate, not of the input: every caller sizes `out` from the plaintext it passes
        // (`encrypt` allocates the packet, `encrypt_into` and the session's encoders reserve it), so a
        // violation is a bug here, not something a caller or a peer can cause.
        assert_eq!(out.len(), WIRE_HEADER_LEN + plaintext.len(), "encrypt_to_slice: wrong output length");

        ripple_increment(&mut self.encrypt_nonce);

        let mut tag = [0u8; TAG_SIZE];
        self.encrypt.encrypt(&self.encrypt_nonce, plaintext, &mut out[WIRE_HEADER_LEN..], &mut tag);

        out[0] = self.encrypt_nonce[0];
        out[1..WIRE_HEADER_LEN].copy_from_slice(&tag[..3]);
        Ok(())
    }

    /// Decrypts an on-wire packet, reconstructing the full 16-byte nonce from the received low byte
    /// plus locally tracked state, classifying it as in-order/late/lost/duplicate/unrecognized along
    /// the way (`User.cpp:76-174`), and updating `good`/`late`/`lost` and the replay-detection
    /// history on success.
    ///
    /// Allocates the returned `Vec` (not for a packet the nonce rules reject);
    /// [`Self::decrypt_into`] appends to a reused buffer instead.
    pub fn decrypt(&mut self, packet: &[u8]) -> Result<Vec<u8>, DecryptError> {
        let mut plaintext = Vec::new();
        let target = &mut plaintext;
        self.decrypt_with(packet, move |n| {
            target.resize(n, 0);
            target.as_mut_slice()
        })?;
        Ok(plaintext)
    }

    /// Appends the plaintext of `packet` to `out`, with exactly the nonce, history and counter
    /// bookkeeping of [`Self::decrypt`].
    ///
    /// Allocates nothing when `out` has room for `packet.len() - WIRE_HEADER_LEN` more bytes (see
    /// [`Self::encrypt_into`] for the reuse pattern). The bytes appended are plaintext: the buffer
    /// is the caller's to clear.
    ///
    /// # Errors
    ///
    /// As [`Self::decrypt`]; on error `out` keeps its previous length and the state is unchanged.
    /// OCB2 writes the plaintext before it can check the tag: on an authentication failure the
    /// bytes written are zeroed before `out` is truncated, so no unauthenticated plaintext stays in
    /// the buffer's spare capacity.
    pub fn decrypt_into(&mut self, packet: &[u8], out: &mut BytesMut) -> Result<(), DecryptError> {
        let start = out.len();
        let target = &mut *out;
        let result = self.decrypt_with(packet, move |n| {
            target.reserve(n);
            target.put_bytes(0, n);
            &mut target[start..]
        });
        if result.is_err() {
            out.truncate(start);
        }
        result.map(|_| ())
    }

    /// The decrypt core. `out` is called once, with the ciphertext length `n`, only after the
    /// packet passed the length, nonce and history checks, and must return a slice of exactly `n`
    /// bytes, into which the plaintext is written. Returns `n`.
    ///
    /// On an authentication failure the slice is zeroed again before the error is returned, so a
    /// reused buffer never holds unauthenticated plaintext. The state is restored on every error
    /// path, as in the base implementation.
    pub(crate) fn decrypt_with<'b>(
        &mut self,
        packet: &[u8],
        out: impl FnOnce(usize) -> &'b mut [u8],
    ) -> Result<usize, DecryptError> {
        // Refused before anything else: no nonce, history or counter changes, and no buffer grows.
        if packet.len() > MAX_DATAGRAM_LEN {
            return Err(DecryptError::TooLong);
        }
        // The header is the nonce byte and the 3-byte truncated tag (§7.5): a fixed-size tag, so OCB2
        // always authenticates it (DEV-33, STEP_6.md).
        let Some((&[nonce_byte, ref tag @ ..], ciphertext)) = packet.split_first_chunk::<WIRE_HEADER_LEN>() else {
            return Err(DecryptError::TooShort);
        };

        let prev_nonce = self.decrypt_nonce;
        let mut restore = false;
        let mut late_delta: i32 = 0;
        let mut lost_delta: i32 = 0;

        if self.decrypt_nonce[0].wrapping_add(1) == nonce_byte {
            // The expected in-order case. (`nonce_byte == self.decrypt_nonce[0]` is impossible here
            // since `x+1 != x (mod 256)` always -- the fork's corresponding `else return {}` branch
            // is unreachable dead code, not replicated.)
            if nonce_byte > self.decrypt_nonce[0] {
                self.decrypt_nonce[0] = nonce_byte;
            } else {
                self.decrypt_nonce[0] = nonce_byte;
                ripple_increment(&mut self.decrypt_nonce[1..]);
            }
        } else {
            let mut diff = nonce_byte as i32 - self.decrypt_nonce[0] as i32;
            if diff > 128 {
                diff -= 256;
            } else if diff < -128 {
                diff += 256;
            }

            if nonce_byte < self.decrypt_nonce[0] && diff > -30 && diff < 0 {
                // Late packet, no wraparound: don't permanently move the running nonce forward.
                late_delta = 1;
                lost_delta = -1;
                self.decrypt_nonce[0] = nonce_byte;
                restore = true;
            } else if nonce_byte > self.decrypt_nonce[0] && diff > -30 && diff < 0 {
                // Late packet, but byte 0 already wrapped since it was sent: also walk the epoch
                // back by one to match where the sender's counter actually was.
                late_delta = 1;
                lost_delta = -1;
                self.decrypt_nonce[0] = nonce_byte;
                ripple_decrement(&mut self.decrypt_nonce[1..]);
                restore = true;
            } else if nonce_byte > self.decrypt_nonce[0] && diff > 0 {
                // Some packets were lost; permanently advance.
                lost_delta = nonce_byte as i32 - self.decrypt_nonce[0] as i32 - 1;
                self.decrypt_nonce[0] = nonce_byte;
            } else if nonce_byte < self.decrypt_nonce[0] && diff > 0 {
                // Lost packets, and wrapped around.
                lost_delta = 256 - self.decrypt_nonce[0] as i32 + nonce_byte as i32 - 1;
                self.decrypt_nonce[0] = nonce_byte;
                ripple_increment(&mut self.decrypt_nonce[1..]);
            } else {
                return Err(DecryptError::Rejected);
            }

            // Duplicate-suppression via history, checked (and only checked) for the out-of-order
            // paths above -- reject before even attempting the AES/OCB decrypt.
            if self.decrypt_history[self.decrypt_nonce[0] as usize] == self.decrypt_nonce[1] {
                self.decrypt_nonce = prev_nonce;
                return Err(DecryptError::Rejected);
            }
        }

        let plaintext = out(ciphertext.len());
        // Invariant of this crate, not of the input: the callers (`decrypt`, `decrypt_into` and the session's
        // plaintext buffer) size the slice from the `n` they are given, which is `ciphertext.len()`.
        assert_eq!(plaintext.len(), ciphertext.len(), "decrypt_with: wrong output length");
        if self.decrypt.decrypt(&self.decrypt_nonce, ciphertext, plaintext, tag).is_err() {
            // `CryptOcb2::decrypt` already zeroes `plaintext` on an error; kept so this layer does
            // not depend on it.
            plaintext.fill(0);
            self.decrypt_nonce = prev_nonce;
            return Err(DecryptError::Rejected);
        }

        self.decrypt_history[self.decrypt_nonce[0] as usize] = self.decrypt_nonce[1];

        if restore {
            self.decrypt_nonce = prev_nonce;
        }

        // `good` wraps like upstream's unsigned `good++` (`CryptStateOCB2.cpp:209`), it does not saturate:
        // `transport::TransportPolicy` reads it as a counter that only rises and takes a smaller value for a
        // restart, so a saturated counter would look frozen.
        self.good = self.good.wrapping_add(1);
        self.late = apply_delta(self.late, late_delta);
        self.lost = apply_delta(self.lost, lost_delta);

        Ok(ciphertext.len())
    }
}

/// Upstream's update of `late` and `lost` (`CryptStateOCB2.cpp:210-221`): a positive delta is added (wrapping at
/// `u32::MAX`, as upstream's unsigned `+=`); a negative one, which undoes the loss counted for a packet that
/// arrived late after all, is subtracted only when the counter is strictly greater than its magnitude, and
/// otherwise the counter is left as it is. The counter never goes below zero, and, as upstream's code (not its
/// comment) does, it keeps a value that equals the delta's magnitude.
fn apply_delta(counter: u32, delta: i32) -> u32 {
    let magnitude = delta.unsigned_abs();
    if delta >= 0 {
        counter.wrapping_add(magnitude)
    } else if counter > magnitude {
        counter - magnitude
    } else {
        counter
    }
}

/// The size rules of [`VoiceCryptState::encrypt`], checked before anything is written or moved.
fn check_plaintext(plaintext: &[u8]) -> Result<(), EncryptError> {
    if plaintext.len() > MAX_PLAINTEXT_LEN {
        return Err(EncryptError::PlaintextTooLarge);
    }
    if plaintext.is_empty() {
        return Err(EncryptError::EmptyPlaintext);
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    // Epoch byte (index 1) starts at 1, not 0. This isn't just arbitrary test setup: with a
    // zero-initialized `decrypt_history` array, an epoch byte of 0 is indistinguishable from "this
    // nonce-low-byte position has never been visited," so the very first out-of-order packet to hit
    // any given low byte within the first lap (before any epoch increment) would collide with
    // `decrypt_history`'s zero-initialized default and be spuriously rejected as a duplicate -- a
    // real, non-obvious property of the *actual* algorithm (confirmed against
    // `libmumble/examples/ExampleServer/User.cpp:147`, not something this port introduced or should
    // "fix"), not something these tests are set up to exercise. Starting the epoch at a nonzero value
    // sidesteps it so these tests can isolate the property they actually target; see STEP_6.md's
    // notes.
    fn pair() -> (VoiceCryptState, VoiceCryptState) {
        let key = [0x77; KEY_SIZE];
        let mut a_to_b_nonce = [0x00; NONCE_SIZE];
        a_to_b_nonce[1] = 1;
        let mut b_to_a_nonce = [0x00; NONCE_SIZE];
        b_to_a_nonce[1] = 1;

        // `a` encrypts with the nonce `b` decrypts with, and vice versa -- mirroring how a real
        // client/server pair share one key but track independent per-direction nonce state.
        let a = VoiceCryptState::new(&key, a_to_b_nonce, b_to_a_nonce);
        let b = VoiceCryptState::new(&key, b_to_a_nonce, a_to_b_nonce);
        (a, b)
    }

    // -----------------------------------------------------------------------------------------
    // Test oracle: the base implementation (librumble `7416705`), copied verbatim with `self`
    // renamed to `state`. Never edit these bodies: they are what the new code is proven equal to.
    // -----------------------------------------------------------------------------------------

    pub(crate) fn reference_encrypt(state: &mut VoiceCryptState, plaintext: &[u8]) -> Result<Vec<u8>, EncryptError> {
        if plaintext.len() > MAX_PLAINTEXT_LEN {
            return Err(EncryptError::PlaintextTooLarge);
        }
        if plaintext.is_empty() {
            return Err(EncryptError::EmptyPlaintext);
        }

        ripple_increment(&mut state.encrypt_nonce);

        let mut packet = vec![0u8; WIRE_HEADER_LEN + plaintext.len()];
        let mut tag = [0u8; TAG_SIZE];
        state.encrypt.encrypt(&state.encrypt_nonce, plaintext, &mut packet[WIRE_HEADER_LEN..], &mut tag);

        packet[0] = state.encrypt_nonce[0];
        packet[1..WIRE_HEADER_LEN].copy_from_slice(&tag[..3]);
        Ok(packet)
    }

    pub(crate) fn reference_decrypt(state: &mut VoiceCryptState, packet: &[u8]) -> Result<Vec<u8>, DecryptError> {
        // The header is the nonce byte and the 3-byte truncated tag (§7.5): a fixed-size tag, so OCB2
        // always authenticates it (DEV-33, STEP_6.md).
        let Some((&[nonce_byte, ref tag @ ..], ciphertext)) = packet.split_first_chunk::<WIRE_HEADER_LEN>() else {
            return Err(DecryptError::TooShort);
        };

        let prev_nonce = state.decrypt_nonce;
        let mut restore = false;
        let mut late_delta: i32 = 0;
        let mut lost_delta: i32 = 0;

        if state.decrypt_nonce[0].wrapping_add(1) == nonce_byte {
            if nonce_byte > state.decrypt_nonce[0] {
                state.decrypt_nonce[0] = nonce_byte;
            } else {
                state.decrypt_nonce[0] = nonce_byte;
                ripple_increment(&mut state.decrypt_nonce[1..]);
            }
        } else {
            let mut diff = nonce_byte as i32 - state.decrypt_nonce[0] as i32;
            if diff > 128 {
                diff -= 256;
            } else if diff < -128 {
                diff += 256;
            }

            if nonce_byte < state.decrypt_nonce[0] && diff > -30 && diff < 0 {
                late_delta = 1;
                lost_delta = -1;
                state.decrypt_nonce[0] = nonce_byte;
                restore = true;
            } else if nonce_byte > state.decrypt_nonce[0] && diff > -30 && diff < 0 {
                late_delta = 1;
                lost_delta = -1;
                state.decrypt_nonce[0] = nonce_byte;
                ripple_decrement(&mut state.decrypt_nonce[1..]);
                restore = true;
            } else if nonce_byte > state.decrypt_nonce[0] && diff > 0 {
                lost_delta = nonce_byte as i32 - state.decrypt_nonce[0] as i32 - 1;
                state.decrypt_nonce[0] = nonce_byte;
            } else if nonce_byte < state.decrypt_nonce[0] && diff > 0 {
                lost_delta = 256 - state.decrypt_nonce[0] as i32 + nonce_byte as i32 - 1;
                state.decrypt_nonce[0] = nonce_byte;
                ripple_increment(&mut state.decrypt_nonce[1..]);
            } else {
                return Err(DecryptError::Rejected);
            }

            if state.decrypt_history[state.decrypt_nonce[0] as usize] == state.decrypt_nonce[1] {
                state.decrypt_nonce = prev_nonce;
                return Err(DecryptError::Rejected);
            }
        }

        let mut plaintext = vec![0u8; ciphertext.len()];
        if state.decrypt.decrypt(&state.decrypt_nonce, ciphertext, &mut plaintext, tag).is_err() {
            state.decrypt_nonce = prev_nonce;
            return Err(DecryptError::Rejected);
        }

        state.decrypt_history[state.decrypt_nonce[0] as usize] = state.decrypt_nonce[1];

        if restore {
            state.decrypt_nonce = prev_nonce;
        }

        // The one edit of the base body: upstream's update rule for the counters (`CryptStateOCB2.cpp:209-221`),
        // written out here and not shared with the code under test.
        state.good = state.good.wrapping_add(1);
        for (counter, delta) in [(&mut state.late, late_delta), (&mut state.lost, lost_delta)] {
            if delta >= 0 {
                *counter = counter.wrapping_add(delta as u32);
            } else if *counter > delta.unsigned_abs() {
                *counter -= delta.unsigned_abs();
            }
        }

        Ok(plaintext)
    }

    /// Encrypts like [`VoiceCryptState::encrypt`] without its size limit, as a peer that ignores the
    /// protocol maximum would (decryption has no upper bound).
    pub(crate) fn encrypt_oversize(state: &mut VoiceCryptState, plaintext: &[u8]) -> Vec<u8> {
        ripple_increment(&mut state.encrypt_nonce);
        let mut packet = vec![0u8; WIRE_HEADER_LEN + plaintext.len()];
        let mut tag = [0u8; TAG_SIZE];
        state.encrypt.encrypt(&state.encrypt_nonce, plaintext, &mut packet[WIRE_HEADER_LEN..], &mut tag);
        packet[0] = state.encrypt_nonce[0];
        packet[1..WIRE_HEADER_LEN].copy_from_slice(&tag[..3]);
        packet
    }

    /// Everything a decrypt can change, for comparing twin states.
    fn observable(state: &VoiceCryptState) -> ([u8; NONCE_SIZE], [u8; NONCE_SIZE], [u8; 256], [u32; 4]) {
        (
            state.encrypt_nonce,
            state.decrypt_nonce,
            state.decrypt_history,
            [state.good, state.late, state.lost, state.resync],
        )
    }

    /// Plaintext of `len` bytes that never trips OCB2's counter-cryptanalysis bit flip (no all-zero
    /// block), varying with `seed`.
    fn plaintext_of(len: usize, seed: usize) -> Vec<u8> {
        (0..len).map(|i| ((i * 31 + seed * 7) % 251) as u8 | 1).collect()
    }

    /// The delivery scenarios of the tests below, as an index sequence into a run of sent packets:
    /// in order, a gap (lost), late (reordered), a duplicate, a replayed late packet, a wrap of the
    /// nonce byte, and a far-out-of-order packet (rejected).
    fn delivery_order() -> Vec<usize> {
        let mut order: Vec<usize> = (0..10).collect();
        order.extend([12, 11, 11, 10, 13, 13, 40, 14, 15]);
        order.extend(16..100);
        order.extend(101..300); // 100 is never delivered

        order.extend([299, 250, 301, 300, 302]);
        order
    }

    #[test]
    fn reference_copies_equal_the_public_functions() {
        let (mut sender, mut receiver) = pair();
        let (mut twin_sender, mut twin_receiver) = pair();
        let mut sent = Vec::new();
        for i in 0..310 {
            let plaintext = plaintext_of(1 + (i * 37) % MAX_PLAINTEXT_LEN, i);
            let packet = sender.encrypt(&plaintext).unwrap();
            assert_eq!(reference_encrypt(&mut twin_sender, &plaintext).unwrap(), packet);
            assert_eq!(observable(&sender), observable(&twin_sender));
            sent.push(packet);
        }
        for &i in &delivery_order() {
            assert_eq!(receiver.decrypt(&sent[i]), reference_decrypt(&mut twin_receiver, &sent[i]), "packet {i}");
            assert_eq!(observable(&receiver), observable(&twin_receiver), "packet {i}");
        }
        assert!(receiver.late() > 0 && receiver.lost() > 0, "the scenario covers late and lost packets");
        let mut tampered = sender.encrypt(&[5u8; 10]).unwrap();
        assert_eq!(reference_encrypt(&mut twin_sender, &[5u8; 10]).unwrap(), tampered);
        tampered[6] ^= 1;
        assert_eq!(receiver.decrypt(&tampered), reference_decrypt(&mut twin_receiver, &tampered));
        assert_eq!(receiver.decrypt(&[1, 2]), reference_decrypt(&mut twin_receiver, &[1, 2]));
        assert_eq!(observable(&receiver), observable(&twin_receiver));
        assert_eq!(sender.encrypt(&[]), reference_encrypt(&mut twin_sender, &[]));
        let too_large = [1u8; MAX_PLAINTEXT_LEN + 1];
        assert_eq!(sender.encrypt(&too_large), reference_encrypt(&mut twin_sender, &too_large));
        assert_eq!(observable(&sender), observable(&twin_sender));
    }

    #[test]
    fn encrypt_into_matches_reference() {
        let (mut sender, _) = pair();
        let (mut twin, _) = pair();
        let mut out = BytesMut::new();
        for i in 0..300 {
            let plaintext = plaintext_of(1 + (i * 7) % MAX_PLAINTEXT_LEN, i);
            out.clear();
            sender.encrypt_into(&plaintext, &mut out).unwrap();
            assert_eq!(out.as_ref(), reference_encrypt(&mut twin, &plaintext).unwrap().as_slice(), "packet {i}");
            assert_eq!(sender.encrypt_iv(), twin.encrypt_iv());
            // The allocating wrapper too.
            assert_eq!(sender.encrypt(&plaintext).unwrap(), reference_encrypt(&mut twin, &plaintext).unwrap());
        }
        let mut full = BytesMut::new();
        sender.encrypt_into(&[3u8; MAX_PLAINTEXT_LEN], &mut full).unwrap();
        assert_eq!(full.as_ref(), reference_encrypt(&mut twin, &[3u8; MAX_PLAINTEXT_LEN]).unwrap().as_slice());
    }

    #[test]
    fn decrypt_into_matches_reference() {
        let (mut sender, mut receiver) = pair();
        let (_, mut twin) = pair();
        let mut sent: Vec<Vec<u8>> = (0..310).map(|i| sender.encrypt(&plaintext_of(1 + i % 97, i)).unwrap()).collect();
        let mut tampered = sent[305].clone();
        tampered[5] ^= 0x10;
        sent.push(tampered);
        sent.push(vec![1, 2, 3]);
        let mut order = delivery_order();
        order.extend([310, 311, 303, 304]);
        let mut out = BytesMut::from(&b"prefix"[..]);
        for &i in &order {
            let expected = reference_decrypt(&mut twin, &sent[i]);
            let result = receiver.decrypt_into(&sent[i], &mut out);
            match expected {
                Ok(plaintext) => {
                    assert_eq!(result, Ok(()), "packet {i}");
                    assert_eq!(&out[6..], plaintext.as_slice(), "packet {i}");
                }
                Err(e) => {
                    assert_eq!(result, Err(e), "packet {i}");
                    assert_eq!(out.len(), 6, "packet {i}");
                }
            }
            assert_eq!(&out[..6], b"prefix");
            assert_eq!(observable(&receiver), observable(&twin), "packet {i}");
            out.truncate(6);
        }
        assert!(receiver.late() > 0 && receiver.lost() > 0);
    }

    #[test]
    fn encrypt_into_appends_and_errors_leave_out_and_nonce_unchanged() {
        let (mut sender, mut receiver) = pair();
        let mut out = BytesMut::from(&b"head"[..]);
        let iv = sender.encrypt_iv();
        assert_eq!(sender.encrypt_into(&[], &mut out), Err(EncryptError::EmptyPlaintext));
        assert_eq!(sender.encrypt_into(&[1u8; MAX_PLAINTEXT_LEN + 1], &mut out), Err(EncryptError::PlaintextTooLarge));
        assert_eq!(out.as_ref(), b"head");
        assert_eq!(sender.encrypt_iv(), iv);

        sender.encrypt_into(&[7u8; 20], &mut out).unwrap();
        assert_eq!(&out[..4], b"head");
        assert_eq!(out.len(), 4 + WIRE_HEADER_LEN + 20);
        assert_eq!(receiver.decrypt(&out[4..]).unwrap(), vec![7u8; 20]);
    }

    #[test]
    fn decrypt_failure_zeroes_what_it_wrote() {
        let (mut sender, mut receiver) = pair();
        let mut packet = sender.encrypt(&[0x5A; 64]).unwrap();
        let last = packet.len() - 1;
        packet[last] ^= 1;

        // The slice core: the output is written by OCB2, then wiped when the tag does not match.
        let mut buffer = [0xAAu8; 64];
        let result = receiver.decrypt_with(&packet, |n| &mut buffer[..n]);
        assert_eq!(result, Err(DecryptError::Rejected));
        assert!(buffer.iter().all(|&b| b == 0), "unauthenticated plaintext left in the buffer");

        // The `BytesMut` wrapper (the same core, then a truncate): the length is restored.
        let mut out = BytesMut::from(&b"keep"[..]);
        assert_eq!(receiver.decrypt_into(&packet, &mut out), Err(DecryptError::Rejected));
        assert_eq!(out.as_ref(), b"keep");
        assert_eq!(receiver.good(), 0);

        // A rejected packet never asks for a buffer at all.
        let mut asked = false;
        assert_eq!(
            receiver.decrypt_with(&[1, 2], |_| {
                asked = true;
                &mut []
            }),
            Err(DecryptError::TooShort)
        );
        assert!(!asked);
    }

    #[test]
    fn in_order_packets_all_decrypt_and_count_as_good() {
        let (mut sender, mut receiver) = pair();

        for i in 0..5u8 {
            // Deliberately never all-zero: an all-zero-except-last-byte block in the "second-to-last
            // full block" position would trigger encrypt's counter-cryptanalysis "flip a bit"
            // mitigation (§7.4 point 2), which *deliberately* corrupts 1 bit as an accepted trade-off
            // -- see `mumble_crypto`'s own dedicated test for that property. This test is about
            // ordinary in-order bookkeeping, not that edge case, so it avoids triggering it.
            let plaintext = vec![i + 1; 40];
            let packet = sender.encrypt(&plaintext).unwrap();
            let decrypted = receiver.decrypt(&packet).unwrap();
            assert_eq!(decrypted, plaintext);
        }

        assert_eq!(receiver.good(), 5);
        assert_eq!(receiver.late(), 0);
        assert_eq!(receiver.lost(), 0);
    }

    #[test]
    fn a_lost_packet_is_counted_and_does_not_break_the_stream() {
        let (mut sender, mut receiver) = pair();

        let _dropped = sender.encrypt(&[1u8; 20]).unwrap(); // never delivered to receiver
        let delivered = sender.encrypt(&[2u8; 20]).unwrap();

        let decrypted = receiver.decrypt(&delivered).unwrap();
        assert_eq!(decrypted, vec![2u8; 20]);
        assert_eq!(receiver.good(), 1);
        assert_eq!(receiver.lost(), 1);
    }

    #[test]
    fn an_out_of_order_but_recent_packet_is_accepted_as_late_and_does_not_move_state_forward() {
        let (mut sender, mut receiver) = pair();

        let first = sender.encrypt(&[1u8; 10]).unwrap();
        let second = sender.encrypt(&[2u8; 10]).unwrap();

        // Deliver second before first (reordered).
        receiver.decrypt(&second).unwrap();
        let decrypted_first = receiver.decrypt(&first).unwrap();

        assert_eq!(decrypted_first, vec![1u8; 10]);
        assert_eq!(receiver.good(), 2);
        assert_eq!(receiver.late(), 1);
        // `lost` was optimistically counted as 1 when `second` arrived out of turn. Upstream walks it back
        // for `first` only when the counter is strictly greater than 1 (`CryptStateOCB2.cpp:210-221`), so
        // it stays 1: the same value the official client reports.
        assert_eq!(receiver.lost(), 1);
    }

    #[test]
    fn a_late_packet_never_takes_lost_below_zero() {
        let (mut sender, mut receiver) = pair();
        let p1 = sender.encrypt(&[1u8; 10]).unwrap();
        let p2 = sender.encrypt(&[2u8; 10]).unwrap();
        let _p3 = sender.encrypt(&[3u8; 10]).unwrap();

        receiver.decrypt(&p1).unwrap();
        // The server tells the receiver the sender is at p3 (nothing was counted as lost for p2), then the
        // delayed p2 arrives: a late packet whose "lost" count to undo is not there.
        receiver.apply_decrypt_iv_resync(&sender.encrypt_iv());
        receiver.decrypt(&p2).unwrap();
        assert_eq!(receiver.late(), 1);
        assert_eq!(receiver.lost(), 0, "a counter is never taken below zero (it was u32::MAX)");
    }

    #[test]
    fn lost_follows_upstream_for_late_packets() {
        // Upstream subtracts only from a counter strictly greater than the delta (`CryptStateOCB2.cpp:210-221`):
        // p3 first counts p1 and p2 as lost (2); p1 undoes one (1); p2 finds `1 > 1` false and leaves it.
        let (mut sender, mut receiver) = pair();
        let p1 = sender.encrypt(&[1u8; 10]).unwrap();
        let p2 = sender.encrypt(&[2u8; 10]).unwrap();
        let p3 = sender.encrypt(&[3u8; 10]).unwrap();

        receiver.decrypt(&p3).unwrap();
        assert_eq!((receiver.lost(), receiver.late()), (2, 0));
        receiver.decrypt(&p1).unwrap();
        assert_eq!((receiver.lost(), receiver.late()), (1, 1));
        receiver.decrypt(&p2).unwrap();
        assert_eq!((receiver.lost(), receiver.late()), (1, 2));
        assert_eq!(receiver.good(), 3);
    }

    #[test]
    fn the_counter_update_follows_upstream_for_every_delta() {
        assert_eq!(apply_delta(5, 3), 8);
        assert_eq!(apply_delta(5, 0), 5);
        assert_eq!(apply_delta(u32::MAX, 1), 0, "a positive delta wraps like upstream's unsigned +=");
        assert_eq!(apply_delta(5, -1), 4);
        assert_eq!(apply_delta(2, -1), 1);
        assert_eq!(apply_delta(1, -1), 1, "not strictly greater: unchanged");
        assert_eq!(apply_delta(0, -1), 0);
        assert_eq!(apply_delta(3, -3), 3);
        assert_eq!(apply_delta(2, -3), 2);
        assert_eq!(apply_delta(0, i32::MIN), 0, "the magnitude of i32::MIN does not overflow");
    }

    #[test]
    fn good_and_resync_wrap_like_upstream() {
        let (mut sender, mut receiver) = pair();
        receiver.good = u32::MAX;
        receiver.resync = u32::MAX;
        let packet = sender.encrypt(&[1u8; 10]).unwrap();
        receiver.decrypt(&packet).unwrap();
        assert_eq!(receiver.good(), 0);
        receiver.apply_decrypt_iv_resync(&sender.encrypt_iv());
        assert_eq!(receiver.resync(), 0);
    }

    /// What a `Debug` output of a secret-holding type must not contain: the bytes of the test key and nonces in
    /// decimal or hex, any array, or the name of a secret field.
    pub(crate) fn assert_no_secret(shown: &str) {
        for needle in ["171", "205", "ab", "cd", "AB", "CD", "[", "key", "nonce", "history", "Nonce", "Key"] {
            assert!(!shown.contains(needle), "{needle:?} in {shown}");
        }
    }

    #[test]
    fn debug_redacts_key_material() {
        let mut state = VoiceCryptState::new(&[0xAB; KEY_SIZE], [0xCD; NONCE_SIZE], [0xCD; NONCE_SIZE]);
        let shown = format!("{state:?}");
        assert_eq!(shown, "VoiceCryptState { good: 0, late: 0, lost: 0, resync: 0, .. }");
        assert_no_secret(&shown);
        state.apply_decrypt_iv_resync(&[0xCD; NONCE_SIZE]);
        assert_eq!(format!("{state:?}"), "VoiceCryptState { good: 0, late: 0, lost: 0, resync: 1, .. }");
        assert_no_secret(&format!("{state:#?}"));
    }

    #[test]
    fn an_exact_duplicate_packet_is_rejected() {
        let (mut sender, mut receiver) = pair();

        let packet = sender.encrypt(&[9u8; 10]).unwrap();
        receiver.decrypt(&packet).unwrap();

        assert_eq!(receiver.decrypt(&packet), Err(DecryptError::Rejected));
        assert_eq!(receiver.good(), 1);
    }

    #[test]
    fn a_replayed_late_packet_is_rejected_by_the_history_check() {
        let (mut sender, mut receiver) = pair();

        let first = sender.encrypt(&[1u8; 10]).unwrap();
        let second = sender.encrypt(&[2u8; 10]).unwrap();

        receiver.decrypt(&second).unwrap();
        receiver.decrypt(&first).unwrap(); // accepted as late

        // Replaying the same "late" packet again must be rejected by decrypt_history, not silently
        // reprocessed.
        assert_eq!(receiver.decrypt(&first), Err(DecryptError::Rejected));
    }

    #[test]
    fn a_tampered_packet_is_rejected_and_does_not_advance_state() {
        let (mut sender, mut receiver) = pair();

        let mut packet = sender.encrypt(&[5u8; 10]).unwrap();
        let last = packet.len() - 1;
        packet[last] ^= 1;

        assert_eq!(receiver.decrypt(&packet), Err(DecryptError::Rejected));
        assert_eq!(receiver.good(), 0);

        // A legitimate next packet must still decrypt fine afterward -- the rejected attempt must
        // not have corrupted the receiver's nonce state.
        let next = sender.encrypt(&[6u8; 10]).unwrap();
        assert!(receiver.decrypt(&next).is_ok());
    }

    #[test]
    fn a_packet_with_a_tampered_wire_tag_is_rejected() {
        let (mut sender, mut receiver) = pair();

        for i in 1..4 {
            let mut packet = sender.encrypt(&[7u8; 10]).unwrap();
            packet[i] ^= 1;
            assert_eq!(receiver.decrypt(&packet), Err(DecryptError::Rejected), "tag byte {i}");
        }
        assert_eq!(receiver.good(), 0);
    }

    #[test]
    fn a_datagram_above_the_limit_is_too_long_and_changes_nothing() {
        let (mut sender, mut receiver) = pair();
        // A packet that authenticates, so the only thing standing between it and success is the length.
        let packet = sender.encrypt(&[7u8; MAX_PLAINTEXT_LEN]).unwrap();
        assert_eq!(packet.len(), MAX_PACKET_LEN);
        let before = (receiver.good(), receiver.late(), receiver.lost(), receiver.resync());

        let mut oversize = packet.clone();
        oversize.resize(MAX_DATAGRAM_LEN + 1, 0);
        assert_eq!(receiver.decrypt(&oversize), Err(DecryptError::TooLong));
        let mut out = bytes::BytesMut::new();
        assert_eq!(receiver.decrypt_into(&oversize, &mut out), Err(DecryptError::TooLong));
        assert!(out.is_empty());
        assert_eq!((receiver.good(), receiver.late(), receiver.lost(), receiver.resync()), before);

        // The refusal left the nonce and the history alone: the genuine packet still decrypts, in order.
        assert_eq!(receiver.decrypt(&packet).unwrap(), vec![7u8; MAX_PLAINTEXT_LEN]);
        assert_eq!(receiver.good(), before.0 + 1);
        assert_eq!(receiver.lost(), before.2);
    }

    #[test]
    fn the_datagram_limit_is_inclusive() {
        let (_, mut receiver) = pair();
        let mut at_limit = vec![0u8; MAX_DATAGRAM_LEN];
        at_limit[0] = 1;
        // Not authentic, but past the length check: `Rejected`, not `TooLong`.
        assert_eq!(receiver.decrypt(&at_limit), Err(DecryptError::Rejected));
        at_limit.push(0);
        assert_eq!(receiver.decrypt(&at_limit), Err(DecryptError::TooLong));
        assert_eq!(MAX_DATAGRAM_LEN, 1028);
    }

    #[test]
    fn decrypt_rejects_a_too_short_packet() {
        let (_, mut receiver) = pair();
        assert_eq!(receiver.decrypt(&[1, 2, 3]), Err(DecryptError::TooShort));
    }

    #[test]
    fn encrypt_rejects_oversized_and_empty_plaintext() {
        let (mut sender, _) = pair();
        assert_eq!(sender.encrypt(&vec![0u8; MAX_PLAINTEXT_LEN + 1]), Err(EncryptError::PlaintextTooLarge));
        assert_eq!(sender.encrypt(&[]), Err(EncryptError::EmptyPlaintext));
        assert!(sender.encrypt(&vec![0u8; MAX_PLAINTEXT_LEN]).is_ok());
    }

    #[test]
    fn nonce_byte_wraparound_ripples_into_the_epoch() {
        let (mut sender, mut receiver) = pair();

        for i in 0..256u32 {
            let packet = sender.encrypt(&[(i % 256) as u8; 8]).unwrap();
            receiver.decrypt(&packet).unwrap();
        }

        assert_eq!(receiver.good(), 256);
        assert_eq!(receiver.lost(), 0);
    }

    #[test]
    fn apply_decrypt_iv_resync_replaces_the_decrypt_nonce_and_bumps_resync_only() {
        let (mut sender, mut receiver) = pair();

        // Establish a real in-order stream first, so `good`/`late`/`lost` are non-zero -- the resync
        // must not touch them (upstream's `setDecryptIV` is a plain nonce memcpy, nothing else).
        for i in 0..3u8 {
            let packet = sender.encrypt(&[i + 1; 8]).unwrap();
            receiver.decrypt(&packet).unwrap();
        }
        let (good_before, late_before, lost_before) = (receiver.good(), receiver.late(), receiver.lost());
        assert_eq!(receiver.resync(), 0);

        // The server "tells" the receiver to resync its decrypt IV to the sender's current encrypt IV
        // -- exactly what a real server-initiated `CryptSetup { server_nonce }` resync conveys.
        let new_iv = sender.encrypt_iv();
        receiver.apply_decrypt_iv_resync(&new_iv);

        assert_eq!(receiver.resync(), 1);
        assert_eq!(receiver.good(), good_before);
        assert_eq!(receiver.late(), late_before);
        assert_eq!(receiver.lost(), lost_before);

        // And the stream keeps working afterward: the next packet the sender emits decrypts fine.
        let next = sender.encrypt(&[9u8; 8]).unwrap();
        assert_eq!(receiver.decrypt(&next).unwrap(), vec![9u8; 8]);
    }
}
