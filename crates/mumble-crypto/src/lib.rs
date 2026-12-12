//! `CryptOCB2` (PORTING.md §7): Mumble's specific pre-RFC-7253 OCB2 AEAD variant, built from a raw
//! AES-128 block cipher used only as OCB's pseudorandom permutation (never as a standalone
//! multi-block cipher mode). **Not** the standardized OCB3/RFC 7253 that generic `aead`-family crates
//! implement — no mainstream crate implements this specific variant, so it is reimplemented here
//! byte-for-byte against `libmumble/src/CryptOCB2.cpp` (read directly, not just PORTING.md's
//! summary, given §7's own "highest-risk porting target in the whole codebase" framing).
//!
//! This crate is the *pure primitive* only (§7.6): key/nonce-independent AES setup, the OCB2
//! block/tag algorithm (§7.1-7.4), and the two counter-cryptanalysis mitigations (§7.4) that are
//! mandatory for wire compatibility and security, not optional hardening. The outer nonce-management/
//! resync/history/wire-framing layer (§7.5) is protocol/session state, not a crypto primitive — it
//! belongs in, and is implemented by, `mumble-client` (STEP_6.md).

use aes::cipher::{Array, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use aes::Aes128;
use subtle::ConstantTimeEq;

pub const BLOCK_SIZE: usize = 16;
pub const KEY_SIZE: usize = 16;
pub const NONCE_SIZE: usize = 16;
pub const TAG_SIZE: usize = 16;
/// The shortest tag [`CryptOcb2::decrypt`] verifies: the 3 bytes of the wire format (§7.5). A
/// shorter prefix would authenticate too little to be worth checking.
pub const MIN_TAG_SIZE: usize = 3;

/// OCB2's GF(2¹²⁸) reduction polynomial constant (`libmumble/src/CryptOCB2.cpp:380,390`).
const REDUCTION_POLY: u8 = 0x87;

type Block = [u8; BLOCK_SIZE];

/// Decryption failed: either the authentication tag didn't match, or the counter-cryptanalysis
/// mitigation (§7.4 point 1) rejected the packet. `CryptOCB2::decrypt` in the fork does not
/// distinguish these two cases either (both return the same "failure" sentinel) — this is the AEAD
/// authentication check; a caller must treat this as "reject the packet," full stop, never inspect
/// *why* to decide otherwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticationFailed;

impl std::fmt::Display for AuthenticationFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "OCB2 authentication failed")
    }
}

impl std::error::Error for AuthenticationFailed {}

/// GF(2¹²⁸) "double": treat `block` as one big-endian 128-bit integer, shift left by 1 bit, and if a
/// 1 bit was shifted out of the very top, XOR `REDUCTION_POLY` into the lowest byte of the result.
/// Verified against `libmumble/src/CryptOCB2.cpp:373-381`'s sub-block-split implementation — the
/// split is a pure vectorization detail (PORTING.md §7.1); this is the same operation on a plain
/// `[u8; 16]`.
fn double_block(block: Block) -> Block {
    let carry = block[0] >> 7;
    let mut out = [0u8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE - 1 {
        out[i] = (block[i] << 1) | (block[i + 1] >> 7);
    }
    out[BLOCK_SIZE - 1] = (block[BLOCK_SIZE - 1] << 1) ^ (carry * REDUCTION_POLY);
    out
}

/// `s2(x) = double(x)` (`CryptOCB2.cpp:373-381`).
fn s2(block: &mut Block) {
    *block = double_block(*block);
}

/// `s3(x) = x XOR double(x)` — a second, structurally similar but distinct doubling step used only
/// for the tag (`CryptOCB2.cpp:383-391`).
fn s3(block: &mut Block) {
    let doubled = double_block(*block);
    for i in 0..BLOCK_SIZE {
        block[i] ^= doubled[i];
    }
}

fn xor_block(a: &Block, b: &Block) -> Block {
    let mut out = [0u8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        out[i] = a[i] ^ b[i];
    }
    out
}

/// Generates `N` cryptographically random bytes via the OS CSPRNG (`libmumble/src/CryptOCB2.cpp:70-79,
/// 99-108`'s `genKey`/`genNonce`, both OpenSSL-CSPRNG-backed with no Mumble-specific derivation).
fn gen_random_block() -> Result<[u8; BLOCK_SIZE], getrandom::Error> {
    let mut bytes = [0u8; BLOCK_SIZE];
    getrandom::fill(&mut bytes)?;
    Ok(bytes)
}

/// Generates a random 16-byte key.
pub fn gen_key() -> Result<[u8; KEY_SIZE], getrandom::Error> {
    gen_random_block()
}

/// Generates a random 16-byte nonce.
pub fn gen_nonce() -> Result<[u8; NONCE_SIZE], getrandom::Error> {
    gen_random_block()
}

/// The pure OCB2-AES128 primitive (`CryptOCB2` in the fork). Stateless per call beyond the fixed
/// AES-128 key schedule set up once in [`CryptOcb2::new`] — nonce management, resync, and wire
/// framing all live one layer up, in `mumble-client` (§7.5, §7.6).
///
/// `cipher`'s round-key schedule is zeroized on drop via `aes`'s own `"zeroize"` feature (enabled in
/// this crate's `Cargo.toml`) rather than a hand-rolled `Drop`/`Zeroize` impl here — it was relying on
/// plain `Drop` (freed, not zeroed, memory) despite holding key material.
pub struct CryptOcb2 {
    cipher: Aes128,
}

/// Prints no field: the round keys derive from the voice key.
impl std::fmt::Debug for CryptOcb2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CryptOcb2").finish_non_exhaustive()
    }
}

impl CryptOcb2 {
    /// Sets up the fixed-key AES-128 state (`CryptOCB2::setKey`, `CryptOCB2.cpp:81-91`). No
    /// OCB-specific subkeys are precomputed — `delta` is derived fresh per message from the nonce
    /// (§7.3 point 1).
    pub fn new(key: &[u8; KEY_SIZE]) -> Self {
        Self { cipher: Aes128::new(&Array::from(*key)) }
    }

    fn encrypt_block(&self, block: Block) -> Block {
        let mut array = Array::from(block);
        self.cipher.encrypt_block(&mut array);
        array.into()
    }

    fn decrypt_block(&self, block: Block) -> Block {
        let mut array = Array::from(block);
        self.cipher.decrypt_block(&mut array);
        array.into()
    }

    /// The final-block pad shared by `encrypt` and `decrypt` (`CryptOCB2.cpp:279-282` and `:171-174`):
    /// the trailing partial block's bit-length, XORed with `delta` and forward-AES-encrypted (always
    /// forward, even on the decrypt side).
    fn compute_pad(&self, delta: &Block, remainder_len: usize) -> Block {
        let mut len_block = [0u8; BLOCK_SIZE];
        len_block[8..16].copy_from_slice(&((remainder_len as u64) * 8).to_be_bytes());
        self.encrypt_block(xor_block(&len_block, delta))
    }

    /// Encrypts `plaintext` into `out` (must be exactly the same length) using OCB2 with `nonce`,
    /// writing the full 16-byte authentication tag into `tag_out`. Truncating the tag to the 3-byte
    /// wire format (§7.5) is the caller's job, not this primitive's.
    ///
    /// Mirrors `CryptOCB2::encrypt` (`CryptOCB2.cpp:207-308`), including the mandatory
    /// counter-cryptanalysis "flip a bit" mitigation for all-but-the-last-byte-zero second-to-last
    /// blocks (§7.4 point 2) — this changes the bytes actually produced on the wire and must not be
    /// dropped or "fixed."
    ///
    /// # Panics
    /// If `out.len() != plaintext.len()`.
    pub fn encrypt(&self, nonce: &[u8; NONCE_SIZE], plaintext: &[u8], out: &mut [u8], tag_out: &mut [u8; TAG_SIZE]) {
        assert_eq!(out.len(), plaintext.len(), "mumble-crypto: out must be exactly as long as plaintext");

        let mut delta = self.encrypt_block(*nonce);
        let mut checksum = [0u8; BLOCK_SIZE];
        let mut offset = 0;

        while plaintext.len() - offset > BLOCK_SIZE {
            s2(&mut delta);

            let mut block = [0u8; BLOCK_SIZE];
            block.copy_from_slice(&plaintext[offset..offset + BLOCK_SIZE]);

            // Counter-cryptanalysis (§7.4 point 2): only relevant for the *last* full block before
            // the final partial-or-empty block, hence checking how much would remain afterward.
            let flip_a_bit =
                plaintext.len() - offset - BLOCK_SIZE <= BLOCK_SIZE && block[..BLOCK_SIZE - 1].iter().all(|&b| b == 0);

            let flip_bit_if_needed = |b: &mut Block| {
                if flip_a_bit {
                    b[0] ^= 1;
                }
            };

            let mut tmp = xor_block(&delta, &block);
            flip_bit_if_needed(&mut tmp);
            tmp = self.encrypt_block(tmp);
            let cipher_block = xor_block(&delta, &tmp);
            out[offset..offset + BLOCK_SIZE].copy_from_slice(&cipher_block);

            let mut plaintext_contribution = block;
            flip_bit_if_needed(&mut plaintext_contribution);
            checksum = xor_block(&checksum, &plaintext_contribution);

            offset += BLOCK_SIZE;
        }

        let remainder = &plaintext[offset..];
        s2(&mut delta);

        let pad = self.compute_pad(&delta, remainder.len());

        // checksum accumulates [plaintext(0..len), pad(len..16)] regardless of direction (see
        // STEP_6.md's derivation of why encrypt's and decrypt's differently-ordered C++ byte copies
        // are provably the same quantity).
        let mut checksum_block = pad;
        checksum_block[..remainder.len()].copy_from_slice(remainder);
        checksum = xor_block(&checksum, &checksum_block);

        for i in 0..remainder.len() {
            out[offset + i] = pad[i] ^ remainder[i];
        }

        s3(&mut delta);
        *tag_out = self.encrypt_block(xor_block(&delta, &checksum));
    }

    /// Decrypts `ciphertext` into `out` (must be exactly the same length), verifying `tag` — the
    /// first `N` bytes of the full 16-byte tag (§7.5 truncates the wire tag to 3 bytes, so `N` is 3
    /// on the wire and [`TAG_SIZE`] for a full tag). `N` is checked at build time to lie in
    /// [`MIN_TAG_SIZE`]`..=`[`TAG_SIZE`], so the tag is always computed and compared (DEV-33,
    /// STEP_6.md). The check runs at monomorphization: `cargo build` and `cargo test` report it,
    /// `cargo check`, `cargo clippy` and rust-analyzer do not.
    ///
    /// ```compile_fail
    /// # use mumble_crypto::{CryptOcb2, KEY_SIZE, NONCE_SIZE};
    /// let ocb = CryptOcb2::new(&[0; KEY_SIZE]);
    /// // An empty tag would decrypt without authenticating: rejected at build time.
    /// let _ = ocb.decrypt(&[0; NONCE_SIZE], &[], &mut [], &[0u8; 0]);
    /// ```
    ///
    /// ```compile_fail
    /// # use mumble_crypto::{CryptOcb2, KEY_SIZE, NONCE_SIZE};
    /// let ocb = CryptOcb2::new(&[0; KEY_SIZE]);
    /// // A tag longer than the 16 bytes OCB2 computes: rejected at build time.
    /// let _ = ocb.decrypt(&[0; NONCE_SIZE], &[], &mut [], &[0u8; 17]);
    /// ```
    ///
    /// Mirrors `CryptOCB2::decrypt` (`CryptOCB2.cpp:122-205`), including the mandatory
    /// counter-cryptanalysis final-block-collision mitigation (§7.4 point 1). Tag and
    /// counter-cryptanalysis comparisons are both constant-time (`subtle::ConstantTimeEq`) — the
    /// fork's `std::equal` is not, and DEV-21 (STEP_6.md) extends the fix PORTING.md §7.6 explicitly
    /// asks for on the tag to this comparison too, since both compare secret-key-derived material
    /// against attacker-controlled input in a decrypt path.
    ///
    /// # Errors
    /// [`AuthenticationFailed`] when the tag does not match or the counter-cryptanalysis check
    /// rejects the packet. OCB2 writes plaintext before it can check the tag, so on an error `out`
    /// is filled with zeros: it never holds unauthenticated plaintext.
    ///
    /// # Panics
    /// If `out.len() != ciphertext.len()`.
    pub fn decrypt<const N: usize>(
        &self,
        nonce: &[u8; NONCE_SIZE],
        ciphertext: &[u8],
        out: &mut [u8],
        tag: &[u8; N],
    ) -> Result<(), AuthenticationFailed> {
        const {
            assert!(
                N >= MIN_TAG_SIZE && N <= TAG_SIZE,
                "mumble-crypto: a tag is between MIN_TAG_SIZE and TAG_SIZE bytes long"
            );
        }
        assert_eq!(out.len(), ciphertext.len(), "mumble-crypto: out must be exactly as long as ciphertext");

        let mut delta = self.encrypt_block(*nonce); // always forward AES, even when decrypting.
        let mut checksum = [0u8; BLOCK_SIZE];
        let mut offset = 0;

        while ciphertext.len() - offset > BLOCK_SIZE {
            s2(&mut delta);

            let mut block = [0u8; BLOCK_SIZE];
            block.copy_from_slice(&ciphertext[offset..offset + BLOCK_SIZE]);

            let tmp = self.decrypt_block(xor_block(&delta, &block)); // the one place decrypt uses inverse-AES.
            let plain_block = xor_block(&delta, &tmp);

            out[offset..offset + BLOCK_SIZE].copy_from_slice(&plain_block);
            checksum = xor_block(&checksum, &plain_block);

            offset += BLOCK_SIZE;
        }

        let remainder = &ciphertext[offset..];
        s2(&mut delta);

        let pad = self.compute_pad(&delta, remainder.len());

        let mut final_block = pad;
        for i in 0..remainder.len() {
            final_block[i] = remainder[i] ^ pad[i];
        }
        checksum = xor_block(&checksum, &final_block);

        // Counter-cryptanalysis (§7.4 point 1): reject if the reconstructed final block collides
        // with `delta` -- the exact condition a forged packet in the described attack would need.
        if bool::from(final_block.ct_eq(&delta)) {
            out.fill(0); // the full blocks are already written.
            return Err(AuthenticationFailed);
        }

        out[offset..].copy_from_slice(&final_block[..remainder.len()]);

        s3(&mut delta);
        let computed_tag = self.encrypt_block(xor_block(&delta, &checksum));

        if bool::from(computed_tag[..N].ct_eq(tag)) {
            Ok(())
        } else {
            out.fill(0);
            Err(AuthenticationFailed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cipher() -> CryptOcb2 {
        CryptOcb2::new(&[0x42; KEY_SIZE])
    }

    fn round_trip(plaintext: &[u8]) {
        let ocb = cipher();
        let nonce = [0x11; NONCE_SIZE];

        let mut ciphertext = vec![0u8; plaintext.len()];
        let mut tag = [0u8; TAG_SIZE];
        ocb.encrypt(&nonce, plaintext, &mut ciphertext, &mut tag);

        let mut decrypted = vec![0u8; plaintext.len()];
        ocb.decrypt(&nonce, &ciphertext, &mut decrypted, &tag).unwrap();

        assert_eq!(decrypted, plaintext, "round-trip failed for a {}-byte message", plaintext.len());
    }

    #[test]
    fn debug_prints_no_key_material() {
        let ocb = CryptOcb2::new(&[0xAB; KEY_SIZE]);
        assert_eq!(format!("{ocb:?}"), "CryptOcb2 { .. }");
    }

    #[test]
    fn round_trips_across_block_boundaries() {
        for len in [0usize, 1, 15, 16, 17, 31, 32, 33, 100, 1020] {
            round_trip(&vec![0xABu8; len].iter().enumerate().map(|(i, _)| i as u8).collect::<Vec<_>>());
        }
    }

    #[test]
    fn ciphertext_differs_from_plaintext_and_is_length_preserving() {
        let plaintext = b"hello mumble voice packet".to_vec();
        let ocb = cipher();
        let nonce = [0x22; NONCE_SIZE];

        let mut ciphertext = vec![0u8; plaintext.len()];
        let mut tag = [0u8; TAG_SIZE];
        ocb.encrypt(&nonce, &plaintext, &mut ciphertext, &mut tag);

        assert_eq!(ciphertext.len(), plaintext.len());
        assert_ne!(ciphertext, plaintext);
    }

    #[test]
    fn flip_a_bit_mitigation_deliberately_corrupts_one_bit_of_digital_silence() {
        // §7.4 point 2: for the second-to-last full block, if all bytes except the last are zero
        // ("digital silence"), the mitigation flips bit 0 of byte 0 of that block *before*
        // AES-encrypting it -- and there is no corresponding "undo" on the decrypt side (confirmed by
        // reading `CryptOCB2.cpp`'s `decrypt()` directly: it has no flip-related logic at all). This
        // is a deliberate, accepted 1-bit lossy trade-off to break the forgery attack, not a bug: a
        // round trip through a triggering block does NOT reproduce the original bytes exactly, and a
        // correct port must reproduce that exact discrepancy, not "fix" it away.
        let ocb = cipher();
        let nonce = [0x99; NONCE_SIZE];

        // 40 bytes = two full 16-byte blocks + an 8-byte final block. The second full block
        // (bytes 16..32) is "the last full block before the final partial block" -- exactly the
        // condition checked -- and is all-zero, triggering the mitigation.
        let plaintext = vec![0u8; 40];

        let mut ciphertext = vec![0u8; plaintext.len()];
        let mut tag = [0u8; TAG_SIZE];
        ocb.encrypt(&nonce, &plaintext, &mut ciphertext, &mut tag);

        let mut decrypted = vec![0u8; plaintext.len()];
        ocb.decrypt(&nonce, &ciphertext, &mut decrypted, &tag).unwrap();

        // Authentication still succeeds (the mitigation adjusts checksum consistently), but the
        // recovered bytes differ from the original by exactly bit 0 of byte 16.
        assert_ne!(
            decrypted, plaintext,
            "the mitigation should have flipped a bit -- if this now matches, either \
            the mitigation stopped triggering or stopped being lossy, both worth investigating"
        );
        let mut expected = plaintext.clone();
        expected[16] ^= 1;
        assert_eq!(decrypted, expected);

        // A block that doesn't look like digital silence (not all-zero) must round-trip exactly.
        let mut ciphertext2 = vec![0u8; plaintext.len()];
        let mut tag2 = [0u8; TAG_SIZE];
        let non_silent = vec![7u8; 40];
        ocb.encrypt(&nonce, &non_silent, &mut ciphertext2, &mut tag2);
        let mut decrypted2 = vec![0u8; non_silent.len()];
        ocb.decrypt(&nonce, &ciphertext2, &mut decrypted2, &tag2).unwrap();
        assert_eq!(decrypted2, non_silent);
    }

    #[test]
    fn different_nonces_produce_different_ciphertext() {
        let plaintext = b"same plaintext, different nonce".to_vec();
        let ocb = cipher();

        let mut a = vec![0u8; plaintext.len()];
        let mut tag_a = [0u8; TAG_SIZE];
        ocb.encrypt(&[0x01; NONCE_SIZE], &plaintext, &mut a, &mut tag_a);

        let mut b = vec![0u8; plaintext.len()];
        let mut tag_b = [0u8; TAG_SIZE];
        ocb.encrypt(&[0x02; NONCE_SIZE], &plaintext, &mut b, &mut tag_b);

        assert_ne!(a, b);
        assert_ne!(tag_a, tag_b);
    }

    #[test]
    fn decrypt_rejects_a_tampered_ciphertext_byte() {
        let ocb = cipher();
        let nonce = [0x33; NONCE_SIZE];
        let plaintext = b"twenty-six byte message!!".to_vec();

        let mut ciphertext = vec![0u8; plaintext.len()];
        let mut tag = [0u8; TAG_SIZE];
        ocb.encrypt(&nonce, &plaintext, &mut ciphertext, &mut tag);

        ciphertext[0] ^= 1;

        let mut out = vec![0u8; plaintext.len()];
        assert_eq!(ocb.decrypt(&nonce, &ciphertext, &mut out, &tag), Err(AuthenticationFailed));
    }

    #[test]
    fn decrypt_rejects_a_tampered_tag() {
        let ocb = cipher();
        let nonce = [0x44; NONCE_SIZE];
        let plaintext = b"another test message".to_vec();

        let mut ciphertext = vec![0u8; plaintext.len()];
        let mut tag = [0u8; TAG_SIZE];
        ocb.encrypt(&nonce, &plaintext, &mut ciphertext, &mut tag);

        tag[0] ^= 1;

        let mut out = vec![0u8; plaintext.len()];
        assert_eq!(ocb.decrypt(&nonce, &ciphertext, &mut out, &tag), Err(AuthenticationFailed));
    }

    #[test]
    fn decrypt_rejects_a_tampered_wire_tag_and_clears_the_output() {
        let ocb = cipher();
        let nonce = [0x45; NONCE_SIZE];
        // Longer than one block, so full blocks are written before the tag is checked.
        let plaintext = b"a voice payload longer than one OCB2 block".to_vec();

        let mut ciphertext = vec![0u8; plaintext.len()];
        let mut tag = [0u8; TAG_SIZE];
        ocb.encrypt(&nonce, &plaintext, &mut ciphertext, &mut tag);

        let mut wire_tag = [tag[0], tag[1], tag[2]];
        wire_tag[2] ^= 1;

        let mut out = vec![0xAA; plaintext.len()];
        assert_eq!(ocb.decrypt(&nonce, &ciphertext, &mut out, &wire_tag), Err(AuthenticationFailed));
        assert!(out.iter().all(|&b| b == 0), "no unauthenticated plaintext is left in out");
    }

    #[test]
    fn decrypt_accepts_the_shortest_and_the_full_tag() {
        let ocb = cipher();
        let nonce = [0x46; NONCE_SIZE];
        let plaintext = b"bounds of the tag length".to_vec();

        let mut ciphertext = vec![0u8; plaintext.len()];
        let mut tag = [0u8; TAG_SIZE];
        ocb.encrypt(&nonce, &plaintext, &mut ciphertext, &mut tag);

        let mut out = vec![0u8; plaintext.len()];
        let shortest: &[u8; MIN_TAG_SIZE] = tag.first_chunk().unwrap(); // MIN_TAG_SIZE <= TAG_SIZE.
        assert_eq!(ocb.decrypt(&nonce, &ciphertext, &mut out, shortest), Ok(()));
        assert_eq!(out, plaintext);
        assert_eq!(ocb.decrypt(&nonce, &ciphertext, &mut out, &tag), Ok(()));
        assert_eq!(out, plaintext);
    }

    #[test]
    fn decrypt_rejects_the_wrong_nonce() {
        let ocb = cipher();
        let plaintext = b"yet another test message".to_vec();

        let mut ciphertext = vec![0u8; plaintext.len()];
        let mut tag = [0u8; TAG_SIZE];
        ocb.encrypt(&[0x55; NONCE_SIZE], &plaintext, &mut ciphertext, &mut tag);

        let mut out = vec![0u8; plaintext.len()];
        assert_eq!(ocb.decrypt(&[0x56; NONCE_SIZE], &ciphertext, &mut out, &tag), Err(AuthenticationFailed));
    }

    #[test]
    fn decrypt_accepts_a_truncated_wire_tag() {
        // §7.5: only the first 3 bytes of the full 16-byte tag are ever transmitted on the wire.
        let ocb = cipher();
        let nonce = [0x66; NONCE_SIZE];
        let plaintext = b"voice payload".to_vec();

        let mut ciphertext = vec![0u8; plaintext.len()];
        let mut tag = [0u8; TAG_SIZE];
        ocb.encrypt(&nonce, &plaintext, &mut ciphertext, &mut tag);

        let mut out = vec![0u8; plaintext.len()];
        let wire_tag: [u8; MIN_TAG_SIZE] = [tag[0], tag[1], tag[2]];
        assert!(ocb.decrypt(&nonce, &ciphertext, &mut out, &wire_tag).is_ok());
        assert_eq!(out, plaintext);
    }

    #[test]
    fn gen_key_and_gen_nonce_produce_the_right_size_and_are_not_trivially_constant() {
        let a = gen_key().unwrap();
        let b = gen_key().unwrap();
        assert_eq!(a.len(), KEY_SIZE);
        assert_ne!(a, b, "two consecutive CSPRNG draws collided -- broken RNG");

        let nonce = gen_nonce().unwrap();
        assert_eq!(nonce.len(), NONCE_SIZE);
    }

    #[test]
    fn double_block_matches_a_hand_computed_example() {
        // 0x80 as the very first bit set means the top bit of the whole 128-bit value is 1: after
        // shifting left by one, that overflow bit must XOR 0x87 into the last byte.
        let mut block = [0u8; BLOCK_SIZE];
        block[0] = 0x80;
        s2(&mut block);

        let mut expected = [0u8; BLOCK_SIZE];
        expected[BLOCK_SIZE - 1] = 0x87;
        assert_eq!(block, expected);
    }

    #[test]
    fn s3_xors_the_double_into_the_original() {
        let original = [0x11u8; BLOCK_SIZE];
        let mut block = original;
        s3(&mut block);

        let doubled = double_block(original);
        let mut expected = original;
        for i in 0..BLOCK_SIZE {
            expected[i] ^= doubled[i];
        }
        assert_eq!(block, expected);
    }
}
