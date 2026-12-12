//! Opus codec wrapping (PORTING.md §9), built on the `opus` crate (0.4, over
//! `opusic-sys`, which vendors and statically links libopus 1.6.1). Binding errors are converted to [`OpusError`] at this module's boundary.
//!
//! **Deviates from PORTING.md's tentatively-named `audiopus`.** §9 itself flags Opus-CTL coverage as
//! "not yet confirmed" and tells whoever executes this step to check before committing to a crate —
//! checking found `audiopus` (0.2.0 stable / 0.3.0-rc.0, both from 2021, no release since) has no
//! accessible path to `OPUS_GET_IN_DTX` on its `Decoder` at all (the ctl-passthrough method is private
//! there, unlike on its `Encoder`), which the fork's `Opus::inDTX()` needs on *both* encoder and
//! decoder. `opus` (SpaceManiac/opus-rs, actively maintained, last released 2026-01-03) wraps the same
//! underlying `audiopus_sys` → libopus FFI layer and covers every CTL/packet-introspection function the
//! fork's `Opus`/`Opus::Encoder`/`Opus::Decoder` surface needs, symmetrically on both encoder and
//! decoder — see STEP_7.md for the full comparison.
//!
//! Per §10's own guidance ("wrap `audiopus::{Encoder, Decoder}` in `mumble-client` types that match
//! whatever the finalized public API needs, rather than trying to mirror the fork's exact method
//! names"), this introduces independent `Encoder`/`Decoder`/`Preset`/`Bitrate` types rather than
//! re-exporting `opus`'s types directly, so a future codec-crate swap wouldn't be a public API break.
//! `Audio.opus_data`'s `Vec<u8>`/`&[u8]` shape (STEP_5, `mumble_proto::udp::Audio`) already matches
//! `encode`/`decode`'s byte buffers directly — no separate protobuf-specific bridging function is
//! needed; a caller passes `audio.opus_data.as_slice()` into `decode_float`/`decode_i16` directly, and
//! builds `Audio { opus_data: encoded, .. }` from what `encode_float`/`encode_i16` produce.

/// The only sample rate the current Mumble protocol's Opus usage assumes (`Opus::init`'s default,
/// `libmumble/include/mumble/Opus.hpp:55,87`).
pub const SAMPLE_RATE: u32 = 48_000;

/// Mirrors `Opus::Encoder::Preset` (`Opus.hpp:74`), minus the fork's `Unknown` sentinel: `opus::
/// Application::from_raw` already models "the underlying CTL returned something unrecognized" as an
/// `Err`, which is a cleaner fit for `preset()`'s getter than storing a fake enum variant for it.
///
/// Exhaustive on purpose: a new preset needs the consumer to act, so the compiler shows every `match` that needs
/// a new arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Preset {
    Voip,
    Audio,
    LowDelay,
}

impl Preset {
    fn to_application(self) -> opus::Application {
        match self {
            Preset::Voip => opus::Application::Voip,
            Preset::Audio => opus::Application::Audio,
            Preset::LowDelay => opus::Application::LowDelay,
        }
    }

    fn from_application(application: opus::Application) -> Self {
        match application {
            opus::Application::Voip => Preset::Voip,
            opus::Application::Audio => Preset::Audio,
            opus::Application::LowDelay => Preset::LowDelay,
        }
    }
}

/// Mirrors `Encoder::setBitrate(uint32_t)`'s three cases (`Opus.cpp:241-252`: `0` → auto, `UINT32_MAX`
/// → max, else a literal value) as a proper enum instead of two overloaded sentinel values — an
/// idiomatic-Rust improvement §10 explicitly invites ("this is a redesign, not a translation").
///
/// Exhaustive on purpose: a new way to set the bitrate needs the consumer to act, so the compiler shows every
/// `match` that needs a new arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bitrate {
    Bits(i32),
    Max,
    Auto,
}

impl Bitrate {
    fn to_opus(self) -> opus::Bitrate {
        match self {
            Bitrate::Bits(bits) => opus::Bitrate::Bits(bits),
            Bitrate::Max => opus::Bitrate::Max,
            Bitrate::Auto => opus::Bitrate::Auto,
        }
    }

    fn from_opus(bitrate: opus::Bitrate) -> Self {
        match bitrate {
            opus::Bitrate::Bits(bits) => Bitrate::Bits(bits),
            opus::Bitrate::Max => Bitrate::Max,
            opus::Bitrate::Auto => Bitrate::Auto,
        }
    }
}

/// Failure category of a libopus call, mirroring libopus's error codes without exposing the
/// binding crate's own types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OpusErrorKind {
    /// One or more invalid or out-of-range arguments.
    BadArg,
    /// The output buffer is too small.
    BufferTooSmall,
    /// libopus detected an internal error.
    InternalError,
    /// The compressed data is corrupted.
    InvalidPacket,
    /// Invalid or unsupported request.
    Unimplemented,
    /// The encoder or decoder state is invalid.
    InvalidState,
    /// A memory allocation failed.
    AllocFail,
    /// Any other failure.
    Unknown,
}

impl OpusErrorKind {
    fn description(self) -> &'static str {
        match self {
            Self::BadArg => "invalid argument",
            Self::BufferTooSmall => "buffer too small",
            Self::InternalError => "internal error",
            Self::InvalidPacket => "corrupted stream",
            Self::Unimplemented => "request not implemented",
            Self::InvalidState => "invalid state",
            Self::AllocFail => "memory allocation failed",
            Self::Unknown => "unknown error",
        }
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub enum OpusError {
    /// `channels` was neither 1 (mono) nor 2 (stereo).
    InvalidChannelCount(u8),
    /// A libopus call failed: the name of the libopus function and the failure category.
    Codec { function: &'static str, kind: OpusErrorKind },
}

impl std::fmt::Display for OpusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpusError::InvalidChannelCount(n) => write!(f, "invalid channel count {n} (must be 1 or 2)"),
            OpusError::Codec { function, kind } => write!(f, "{function}: {}", kind.description()),
        }
    }
}

impl std::error::Error for OpusError {}

/// Converts the binding crate's error at the module boundary, so swapping the binding never changes
/// the public error type.
fn from_binding_error(e: opus::Error) -> OpusError {
    let kind = match e.code() {
        opus::ErrorCode::BadArg => OpusErrorKind::BadArg,
        opus::ErrorCode::BufferTooSmall => OpusErrorKind::BufferTooSmall,
        opus::ErrorCode::InternalError => OpusErrorKind::InternalError,
        opus::ErrorCode::InvalidPacket => OpusErrorKind::InvalidPacket,
        opus::ErrorCode::Unimplemented => OpusErrorKind::Unimplemented,
        opus::ErrorCode::InvalidState => OpusErrorKind::InvalidState,
        opus::ErrorCode::AllocFail => OpusErrorKind::AllocFail,
        opus::ErrorCode::Unknown => OpusErrorKind::Unknown,
    };
    OpusError::Codec { function: e.function(), kind }
}

/// Private adapter applying [`from_binding_error`] to a binding result.
trait CodecResult<T> {
    fn codec(self) -> Result<T, OpusError>;
}

impl<T> CodecResult<T> for Result<T, opus::Error> {
    fn codec(self) -> Result<T, OpusError> {
        self.map_err(from_binding_error)
    }
}

fn channels_from_u8(channels: u8) -> Result<opus::Channels, OpusError> {
    match channels {
        1 => Ok(opus::Channels::Mono),
        2 => Ok(opus::Channels::Stereo),
        other => Err(OpusError::InvalidChannelCount(other)),
    }
}

/// Wraps `opus::Encoder` (`Opus::Encoder`, `Opus.hpp:72-109`).
pub struct Encoder {
    inner: opus::Encoder,
    channels: u8,
    /// The configuration as set through this type, reapplied when `set_preset` rebuilds the encoder. libopus
    /// reports the *effective* bitrate for `Bitrate::Auto` and `Bitrate::Max`, so it cannot be read back.
    sample_rate: u32,
    configured_bitrate: Bitrate,
    vbr: bool,
    phase_inversion: bool,
    /// The bitrate the last rebuild applied, to tell `Auto` from the fixed value libopus reports for it.
    #[cfg(test)]
    applied_on_rebuild: Option<Bitrate>,
}

impl std::fmt::Debug for Encoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Encoder").field("channels", &self.channels).finish_non_exhaustive()
    }
}

impl Encoder {
    pub fn new(channels: u8, sample_rate: u32, preset: Preset) -> Result<Self, OpusError> {
        let opus_channels = channels_from_u8(channels)?;
        let inner = opus::Encoder::new(sample_rate, opus_channels, preset.to_application()).codec()?;
        // libopus starts with automatic bitrate, VBR on and phase inversion enabled.
        Ok(Self {
            inner,
            channels,
            sample_rate,
            configured_bitrate: Bitrate::Auto,
            vbr: true,
            phase_inversion: true,
            #[cfg(test)]
            applied_on_rebuild: None,
        })
    }

    pub fn channels(&self) -> u8 {
        self.channels
    }

    pub fn sample_rate(&mut self) -> Result<u32, OpusError> {
        self.inner.get_sample_rate().codec()
    }

    pub fn reset(&mut self) -> Result<(), OpusError> {
        self.inner.reset_state().codec()
    }

    /// Encodes one frame of `f32` PCM (`channels()`-interleaved) into `output`, returning the number
    /// of bytes written.
    pub fn encode_float(&mut self, input: &[f32], output: &mut [u8]) -> Result<usize, OpusError> {
        self.inner.encode_float(input, output).codec()
    }

    /// Encodes one frame of `i16` PCM (`channels()`-interleaved) into `output`, returning the number
    /// of bytes written.
    pub fn encode_i16(&mut self, input: &[i16], output: &mut [u8]) -> Result<usize, OpusError> {
        self.inner.encode(input, output).codec()
    }

    pub fn preset(&mut self) -> Result<Preset, OpusError> {
        Ok(Preset::from_application(self.inner.get_application().codec()?))
    }

    /// Reconfigures this encoder's application/preset. **Always rebuilds the underlying
    /// `opus::Encoder` from scratch** (unless `preset` already matches the live one — see below)
    /// rather than calling `opus_encoder_ctl(OPUS_SET_APPLICATION_REQUEST)` on the live one — bugfix,
    /// confirmed against real libopus source (`opus_encoder.c`'s handler for that request): it rejects
    /// any change to `application` once the encoder has processed its first frame (`!st->first &&
    /// st->application != value` → `OPUS_BAD_ARG`), so a live mid-call preset switch would *always*
    /// fail once actually transmitting — there was never a real code path this could succeed through,
    /// despite the CTL nominally being able to target a live encoder. `channels`/[`SAMPLE_RATE`] are
    /// fixed for this encoder's whole life either way. The configuration set through this type (the sample rate
    /// given to [`Encoder::new`], the bitrate as last passed to `set_bitrate`, VBR and phase inversion) is
    /// reapplied to the new encoder, so a caller doesn't need to set it again after calling this, regardless of call
    /// order. The *configured* bitrate is reapplied, not the effective one libopus reports: `Bitrate::Auto` and
    /// `Bitrate::Max` stay what they were.
    ///
    /// Bugfix (efficiency): guarded by a no-op check on the *current* preset — `rumble`'s
    /// `VoicePath::update_options` calls this on every voice-settings change, including edits to
    /// unrelated fields (VAD threshold, bitrate, AGC gain), so without this guard an unrelated
    /// keystroke would rebuild the encoder from scratch for no reason.
    pub fn set_preset(&mut self, preset: Preset) -> Result<(), OpusError> {
        if self.preset()? == preset {
            return Ok(());
        }
        let opus_channels = channels_from_u8(self.channels)?;
        let mut rebuilt = opus::Encoder::new(self.sample_rate, opus_channels, preset.to_application()).codec()?;
        rebuilt.set_bitrate(self.configured_bitrate.to_opus()).codec()?;
        rebuilt.set_vbr(self.vbr).codec()?;
        rebuilt.set_phase_inversion_disabled(!self.phase_inversion).codec()?;
        self.inner = rebuilt;
        #[cfg(test)]
        {
            self.applied_on_rebuild = Some(self.configured_bitrate);
        }
        Ok(())
    }

    pub fn bitrate(&mut self) -> Result<Bitrate, OpusError> {
        Ok(Bitrate::from_opus(self.inner.get_bitrate().codec()?))
    }

    pub fn set_bitrate(&mut self, bitrate: Bitrate) -> Result<(), OpusError> {
        self.inner.set_bitrate(bitrate.to_opus()).codec()?;
        self.configured_bitrate = bitrate;
        Ok(())
    }

    pub fn uses_vbr(&mut self) -> Result<bool, OpusError> {
        self.inner.get_vbr().codec()
    }

    pub fn toggle_vbr(&mut self, enable: bool) -> Result<(), OpusError> {
        self.inner.set_vbr(enable).codec()?;
        self.vbr = enable;
        Ok(())
    }

    /// Whether the encoder is currently emitting a discontinuous-transmission (comfort-noise) frame,
    /// i.e. genuine silence (`OPUS_GET_IN_DTX`, `Opus::inDTX()`).
    pub fn in_dtx(&mut self) -> Result<bool, OpusError> {
        self.inner.get_in_dtx().codec()
    }

    /// Mirrors `Opus::usesPhaseInversion()`/`togglePhaseInversion()`: the underlying CTL is phrased
    /// negatively (`PHASE_INVERSION_DISABLED`), the fork negates it to a positive-sense API, and this
    /// does the same.
    pub fn uses_phase_inversion(&mut self) -> Result<bool, OpusError> {
        Ok(!self.inner.get_phase_inversion_disabled().codec()?)
    }

    pub fn toggle_phase_inversion(&mut self, enable: bool) -> Result<(), OpusError> {
        self.inner.set_phase_inversion_disabled(!enable).codec()?;
        self.phase_inversion = enable;
        Ok(())
    }
}

/// Wraps `opus::Decoder` (`Opus::Decoder`, `Opus.hpp:42-70`).
pub struct Decoder {
    inner: opus::Decoder,
    channels: u8,
}

impl std::fmt::Debug for Decoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Decoder").field("channels", &self.channels).finish_non_exhaustive()
    }
}

impl Decoder {
    pub fn new(channels: u8, sample_rate: u32) -> Result<Self, OpusError> {
        let opus_channels = channels_from_u8(channels)?;
        let inner = opus::Decoder::new(sample_rate, opus_channels).codec()?;
        Ok(Self { inner, channels })
    }

    pub fn channels(&self) -> u8 {
        self.channels
    }

    pub fn sample_rate(&mut self) -> Result<u32, OpusError> {
        self.inner.get_sample_rate().codec()
    }

    pub fn reset(&mut self) -> Result<(), OpusError> {
        self.inner.reset_state().codec()
    }

    /// Decodes one Opus packet into `f32` PCM (`channels()`-interleaved), returning the number of
    /// samples written *per channel*. Pass an empty `packet` to indicate packet loss (Opus's own PLC).
    pub fn decode_float(&mut self, packet: &[u8], output: &mut [f32], fec: bool) -> Result<usize, OpusError> {
        self.inner.decode_float(packet, output, fec).codec()
    }

    /// Decodes one Opus packet into `i16` PCM (`channels()`-interleaved), returning the number of
    /// samples written *per channel*. Pass an empty `packet` to indicate packet loss (Opus's own PLC).
    pub fn decode_i16(&mut self, packet: &[u8], output: &mut [i16], fec: bool) -> Result<usize, OpusError> {
        self.inner.decode(packet, output, fec).codec()
    }

    /// The number of samples per channel encoded in `packet` (`Opus::Decoder::packetSamples`).
    pub fn packet_samples(&self, packet: &[u8]) -> Result<usize, OpusError> {
        self.inner.get_nb_samples(packet).codec()
    }

    /// Whether the last-decoded packet was a discontinuous-transmission (comfort-noise) frame
    /// (`OPUS_GET_IN_DTX`, `Opus::inDTX()`).
    pub fn in_dtx(&mut self) -> Result<bool, OpusError> {
        self.inner.get_in_dtx().codec()
    }

    /// See `Encoder::uses_phase_inversion`'s doc comment.
    pub fn uses_phase_inversion(&mut self) -> Result<bool, OpusError> {
        Ok(!self.inner.get_phase_inversion_disabled().codec()?)
    }

    pub fn toggle_phase_inversion(&mut self, enable: bool) -> Result<(), OpusError> {
        self.inner.set_phase_inversion_disabled(!enable).codec()
    }
}

/// Static packet-introspection helpers that read frame metadata directly out of an encoded Opus
/// packet's TOC byte, without needing a decoder instance (`Opus::packetChannels`/`packetFrames`/
/// `packetSamples`/`packetSamplesPerFrame`, `Opus.hpp:36-39`).
pub fn packet_channels(packet: &[u8]) -> Result<u8, OpusError> {
    Ok(match opus::packet::get_nb_channels(packet).codec()? {
        opus::Channels::Mono => 1,
        opus::Channels::Stereo => 2,
    })
}

pub fn packet_frames(packet: &[u8]) -> Result<u32, OpusError> {
    Ok(opus::packet::get_nb_frames(packet).codec()? as u32)
}

pub fn packet_samples(packet: &[u8], sample_rate: u32) -> Result<u32, OpusError> {
    Ok(opus::packet::get_nb_samples(packet, sample_rate).codec()? as u32)
}

pub fn packet_samples_per_frame(packet: &[u8], sample_rate: u32) -> Result<u32, OpusError> {
    Ok(opus::packet::get_samples_per_frame(packet, sample_rate).codec()? as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FRAME_SAMPLES: usize = (SAMPLE_RATE as usize / 1000) * 20; // a 20ms frame, Mumble's default.

    fn sine_wave(channels: u8, samples_per_channel: usize) -> Vec<f32> {
        (0..samples_per_channel * channels as usize)
            .map(|i| {
                let sample_index = i / channels as usize;
                (sample_index as f32 * 0.1).sin() * 0.5
            })
            .collect()
    }

    #[test]
    fn set_preset_keeps_the_configuration() {
        // (a) CBR and phase inversion off survive the rebuild (libopus is queried).
        let mut encoder = Encoder::new(1, SAMPLE_RATE, Preset::Voip).unwrap();
        encoder.set_bitrate(Bitrate::Bits(24_000)).unwrap();
        encoder.toggle_vbr(false).unwrap();
        encoder.toggle_phase_inversion(false).unwrap();
        encoder.set_preset(Preset::Audio).unwrap();
        assert_eq!(encoder.preset().unwrap(), Preset::Audio);
        assert_eq!(encoder.bitrate().unwrap(), Bitrate::Bits(24_000));
        assert!(!encoder.uses_vbr().unwrap());
        assert!(!encoder.uses_phase_inversion().unwrap());

        // (b) The sample rate it was built with survives: a 20 ms frame at 16 kHz is 320 samples.
        let mut narrow = Encoder::new(1, 16_000, Preset::Voip).unwrap();
        narrow.set_preset(Preset::Audio).unwrap();
        assert_eq!(narrow.sample_rate().unwrap(), 16_000);
        let mut packet = vec![0u8; 4000];
        assert!(narrow.encode_float(&sine_wave(1, 320), &mut packet).unwrap() > 0);

        // (c) `Auto` and `Max` stay what they were, not the fixed value libopus reports for them.
        let mut auto = Encoder::new(1, SAMPLE_RATE, Preset::Voip).unwrap();
        auto.set_preset(Preset::Audio).unwrap();
        assert_eq!(auto.applied_on_rebuild, Some(Bitrate::Auto));
        auto.set_bitrate(Bitrate::Max).unwrap();
        auto.set_preset(Preset::LowDelay).unwrap();
        assert_eq!(auto.applied_on_rebuild, Some(Bitrate::Max));
    }

    #[test]
    fn debug_prints_the_channel_count_only() {
        let encoder = Encoder::new(2, SAMPLE_RATE, Preset::Voip).unwrap();
        let decoder = Decoder::new(1, SAMPLE_RATE).unwrap();
        assert_eq!(format!("{encoder:?}"), "Encoder { channels: 2, .. }");
        assert_eq!(format!("{decoder:?}"), "Decoder { channels: 1, .. }");
    }

    #[test]
    fn encode_then_decode_round_trips_a_mono_frame() {
        let mut encoder = Encoder::new(1, SAMPLE_RATE, Preset::Voip).unwrap();
        let mut decoder = Decoder::new(1, SAMPLE_RATE).unwrap();

        let pcm_in = sine_wave(1, FRAME_SAMPLES);
        let mut packet = vec![0u8; 4000];
        let packet_len = encoder.encode_float(&pcm_in, &mut packet).unwrap();
        assert!(packet_len > 0 && packet_len < packet.len());

        let mut pcm_out = vec![0f32; FRAME_SAMPLES];
        let decoded_samples = decoder.decode_float(&packet[..packet_len], &mut pcm_out, false).unwrap();
        assert_eq!(decoded_samples, FRAME_SAMPLES);
    }

    #[test]
    fn encode_then_decode_round_trips_a_stereo_i16_frame() {
        let mut encoder = Encoder::new(2, SAMPLE_RATE, Preset::Audio).unwrap();
        let mut decoder = Decoder::new(2, SAMPLE_RATE).unwrap();

        let pcm_in: Vec<i16> = sine_wave(2, FRAME_SAMPLES).iter().map(|&s| (s * i16::MAX as f32) as i16).collect();
        let mut packet = vec![0u8; 4000];
        let packet_len = encoder.encode_i16(&pcm_in, &mut packet).unwrap();

        let mut pcm_out = vec![0i16; FRAME_SAMPLES * 2];
        let decoded_samples = decoder.decode_i16(&packet[..packet_len], &mut pcm_out, false).unwrap();
        assert_eq!(decoded_samples, FRAME_SAMPLES);
    }

    #[test]
    fn decoding_an_empty_packet_invokes_packet_loss_concealment() {
        let mut decoder = Decoder::new(1, SAMPLE_RATE).unwrap();
        let mut pcm_out = vec![0f32; FRAME_SAMPLES];
        let decoded_samples = decoder.decode_float(&[], &mut pcm_out, false).unwrap();
        assert_eq!(decoded_samples, FRAME_SAMPLES);
    }

    #[test]
    fn new_rejects_an_invalid_channel_count() {
        assert!(matches!(Encoder::new(3, SAMPLE_RATE, Preset::Voip), Err(OpusError::InvalidChannelCount(3))));
        assert!(matches!(Decoder::new(0, SAMPLE_RATE), Err(OpusError::InvalidChannelCount(0))));
    }

    #[test]
    fn preset_round_trips_through_the_encoder() {
        let mut encoder = Encoder::new(1, SAMPLE_RATE, Preset::LowDelay).unwrap();
        assert_eq!(encoder.preset().unwrap(), Preset::LowDelay);

        encoder.set_preset(Preset::Audio).unwrap();
        assert_eq!(encoder.preset().unwrap(), Preset::Audio);
    }

    /// Bugfix regression test: real libopus rejects `OPUS_SET_APPLICATION_REQUEST` once the encoder
    /// has processed its first frame (`opus_encoder.c`'s `!st->first && st->application != value` ->
    /// `OPUS_BAD_ARG`) — `preset_round_trips_through_the_encoder` above never encodes anything first,
    /// so it never exercised this. `set_preset` must succeed here too, exactly matching the live
    /// "switch quality preset mid-call" case this was actually crashing on.
    #[test]
    fn preset_can_be_changed_after_a_frame_has_already_been_encoded() {
        let mut encoder = Encoder::new(1, SAMPLE_RATE, Preset::LowDelay).unwrap();
        let pcm = sine_wave(1, FRAME_SAMPLES);
        let mut packet = vec![0u8; 4000];
        encoder.encode_float(&pcm, &mut packet).unwrap();

        encoder.set_preset(Preset::Audio).unwrap();
        assert_eq!(encoder.preset().unwrap(), Preset::Audio);

        // The rebuilt encoder must still actually work.
        let packet_len = encoder.encode_float(&pcm, &mut packet).unwrap();
        assert!(packet_len > 0);
    }

    /// `set_preset` rebuilds the underlying encoder from scratch (see its own doc) — the caller's
    /// previously-set bitrate must survive that rebuild rather than reverting to libopus's own default.
    #[test]
    fn changing_preset_preserves_the_current_bitrate() {
        let mut encoder = Encoder::new(1, SAMPLE_RATE, Preset::Voip).unwrap();
        encoder.set_bitrate(Bitrate::Bits(24_000)).unwrap();

        encoder.set_preset(Preset::LowDelay).unwrap();

        assert_eq!(encoder.bitrate().unwrap(), Bitrate::Bits(24_000));
    }

    /// Bugfix (efficiency): `set_preset` skips the rebuild entirely when `preset` already matches the
    /// live encoder (`rumble`'s `VoicePath::update_options` calls this on every voice-settings change,
    /// not just an actual preset switch) — this can't observe the rebuild being skipped directly, but
    /// confirms the no-op path is still a genuine no-op: idempotent, and doesn't disturb other state.
    #[test]
    fn setting_the_same_preset_again_is_a_harmless_no_op() {
        let mut encoder = Encoder::new(1, SAMPLE_RATE, Preset::Audio).unwrap();
        encoder.set_bitrate(Bitrate::Bits(48_000)).unwrap();

        encoder.set_preset(Preset::Audio).unwrap();

        assert_eq!(encoder.preset().unwrap(), Preset::Audio);
        assert_eq!(encoder.bitrate().unwrap(), Bitrate::Bits(48_000));
    }

    #[test]
    fn bitrate_round_trips_through_the_encoder() {
        let mut encoder = Encoder::new(1, SAMPLE_RATE, Preset::Voip).unwrap();

        encoder.set_bitrate(Bitrate::Bits(32_000)).unwrap();
        assert_eq!(encoder.bitrate().unwrap(), Bitrate::Bits(32_000));

        // Setting `Max` is a write-only sentinel: libopus resolves it to a concrete bits/second
        // figure internally and returns *that* on read-back, not the sentinel itself -- confirmed
        // empirically, not a bug in this wrapper.
        encoder.set_bitrate(Bitrate::Max).unwrap();
        assert!(matches!(encoder.bitrate().unwrap(), Bitrate::Bits(bits) if bits > 32_000));
    }

    #[test]
    fn vbr_toggle_round_trips_through_the_encoder() {
        let mut encoder = Encoder::new(1, SAMPLE_RATE, Preset::Voip).unwrap();

        encoder.toggle_vbr(true).unwrap();
        assert!(encoder.uses_vbr().unwrap());

        encoder.toggle_vbr(false).unwrap();
        assert!(!encoder.uses_vbr().unwrap());
    }

    #[test]
    fn phase_inversion_toggle_round_trips_on_both_encoder_and_decoder() {
        let mut encoder = Encoder::new(2, SAMPLE_RATE, Preset::Voip).unwrap();
        encoder.toggle_phase_inversion(false).unwrap();
        assert!(!encoder.uses_phase_inversion().unwrap());
        encoder.toggle_phase_inversion(true).unwrap();
        assert!(encoder.uses_phase_inversion().unwrap());

        let mut decoder = Decoder::new(2, SAMPLE_RATE).unwrap();
        decoder.toggle_phase_inversion(false).unwrap();
        assert!(!decoder.uses_phase_inversion().unwrap());
    }

    #[test]
    fn packet_introspection_matches_the_encoded_frame() {
        let mut encoder = Encoder::new(1, SAMPLE_RATE, Preset::Voip).unwrap();
        let pcm_in = sine_wave(1, FRAME_SAMPLES);
        let mut packet = vec![0u8; 4000];
        let packet_len = encoder.encode_float(&pcm_in, &mut packet).unwrap();
        let packet = &packet[..packet_len];

        assert_eq!(packet_channels(packet).unwrap(), 1);
        assert_eq!(packet_samples(packet, SAMPLE_RATE).unwrap() as usize, FRAME_SAMPLES);
        assert!(packet_frames(packet).unwrap() >= 1);
        assert!(packet_samples_per_frame(packet, SAMPLE_RATE).unwrap() > 0);
    }

    #[test]
    fn decoder_packet_samples_matches_the_encoded_frame() {
        let mut encoder = Encoder::new(1, SAMPLE_RATE, Preset::Voip).unwrap();
        let decoder = Decoder::new(1, SAMPLE_RATE).unwrap();
        let pcm_in = sine_wave(1, FRAME_SAMPLES);
        let mut packet = vec![0u8; 4000];
        let packet_len = encoder.encode_float(&pcm_in, &mut packet).unwrap();

        assert_eq!(decoder.packet_samples(&packet[..packet_len]).unwrap(), FRAME_SAMPLES);
    }

    #[test]
    fn decode_into_a_too_small_buffer_reports_buffer_too_small() {
        // libopus shrinks an encoded packet to fit a small output buffer instead of failing, so the
        // observable `BufferTooSmall` case is a decode target shorter than the packet's frame.
        let mut encoder = Encoder::new(1, SAMPLE_RATE, Preset::Voip).unwrap();
        let mut decoder = Decoder::new(1, SAMPLE_RATE).unwrap();
        let mut packet = vec![0u8; 4000];
        let len = encoder.encode_float(&sine_wave(1, FRAME_SAMPLES), &mut packet).unwrap();

        let mut pcm_out = vec![0f32; 10];
        let err = decoder.decode_float(&packet[..len], &mut pcm_out, false).unwrap_err();
        assert!(matches!(err, OpusError::Codec { kind: OpusErrorKind::BufferTooSmall, .. }), "{err:?}");
        assert!(err.to_string().contains("buffer too small"));
    }

    #[test]
    fn encode_into_an_empty_buffer_reports_bad_arg() {
        let mut encoder = Encoder::new(1, SAMPLE_RATE, Preset::Voip).unwrap();
        let err = encoder.encode_float(&sine_wave(1, FRAME_SAMPLES), &mut []).unwrap_err();
        assert!(matches!(err, OpusError::Codec { kind: OpusErrorKind::BadArg, .. }), "{err:?}");
    }
}
