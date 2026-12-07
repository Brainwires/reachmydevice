//! Software H.264 backend (`openh264`), the Phase-1 codec (ADR-0007).
//!
//! Encode: BGRA → I420 (via `yuvutils-rs`) → openh264 → Annex-B.
//! Decode: Annex-B → openh264 → RGBA8.
//!
//! openh264 builds from source (no system codec library). The encoder takes its
//! dimensions from the frame at `encode` time and re-inits internally when they
//! change; bitrate, however, is fixed at construction, so runtime bitrate
//! changes rebuild the encoder (see [`OpenH264Encoder::maybe_reconfigure`]).

use crate::{DecodedFrame, Decoder, EncodedFrame, Encoder, EncoderConfig};
use bytes::Bytes;
use openh264::OpenH264API;
use openh264::encoder::{
    BitRate, Complexity, Encoder as OhEncoder, EncoderConfig as OhEncoderConfig, FrameRate,
    IntraFramePeriod, RateControlMode, UsageType,
};
use openh264::formats::{YUVSlices, YUVSource};
use std::time::{Duration, Instant};
use yuvutils_rs::{
    YuvChromaSubsampling, YuvConversionMode, YuvPlanarImageMut, YuvRange, YuvStandardMatrix,
    bgra_to_yuv420,
};

/// Rebuild the encoder only when the bitrate target moves more than this
/// fraction, so gradual GCC nudges don't thrash (each rebuild forces a keyframe).
/// GCC oscillates continuously, so this must be generous.
const BITRATE_REBUILD_THRESHOLD: f32 = 0.35;

/// Minimum wall-clock gap between encoder rebuilds. Bounds the rebuild rate no
/// matter how fast GCC swings, so we never re-create the encoder (and emit a
/// costly keyframe) every frame — the churn behind the openh264 warning flood.
const REBUILD_MIN_INTERVAL: Duration = Duration::from_secs(4);

/// Build an openh264 encoder for `cfg`. Width/height come from the frames later;
/// bitrate/fps/GOP are set here.
fn build_encoder(cfg: &EncoderConfig) -> anyhow::Result<OhEncoder> {
    let oh_cfg = OhEncoderConfig::new()
        .bitrate(BitRate::from_bps(cfg.bitrate_bps))
        .max_frame_rate(FrameRate::from_hz(cfg.fps as f32))
        // Screen content + real-time tuning for a desktop stream.
        .usage_type(UsageType::ScreenContentRealTime)
        .rate_control_mode(RateControlMode::Bitrate)
        .complexity(Complexity::Low)
        // Quiet openh264's own stderr logging (e.g. the harmless "AdaptiveQuant
        // not supported for screen content" ParamValidation warnings on init).
        .debug(false)
        // Periodic IDR every ~2s bounds recovery time after loss/join, on top of
        // on-demand keyframes (PLI / viewer join).
        .intra_frame_period(IntraFramePeriod::from_num_frames(cfg.fps.max(1) * 2));
    OhEncoder::with_api_config(OpenH264API::from_source(), oh_cfg)
        .map_err(|e| anyhow::anyhow!("openh264 encoder init: {e}"))
}

/// Software H.264 encoder.
pub struct OpenH264Encoder {
    encoder: OhEncoder,
    cfg: EncoderConfig,
    /// Bitrate requested by [`Encoder::set_target_bitrate`], applied lazily.
    pending_bitrate_bps: u32,
    /// When the encoder was last (re)built, to rate-limit rebuilds.
    last_rebuild: Instant,
}

impl OpenH264Encoder {
    pub fn new(cfg: EncoderConfig) -> anyhow::Result<Self> {
        Ok(Self {
            encoder: build_encoder(&cfg)?,
            pending_bitrate_bps: cfg.bitrate_bps,
            cfg,
            last_rebuild: Instant::now(),
        })
    }

    /// Rebuild the encoder if the pending bitrate has drifted past the threshold
    /// *and* enough time has passed since the last rebuild. openh264 0.9 exposes
    /// no runtime bitrate setter (its `set_option`/`raw_api` is private), so a
    /// rebuild is the only way to retarget — but it drops encoder state and forces
    /// a keyframe, so we do it sparingly rather than chasing every GCC swing.
    fn maybe_reconfigure(&mut self) -> anyhow::Result<()> {
        let cur = self.cfg.bitrate_bps.max(1) as f32;
        let delta = (self.pending_bitrate_bps as f32 - cur).abs() / cur;
        if delta > BITRATE_REBUILD_THRESHOLD && self.last_rebuild.elapsed() >= REBUILD_MIN_INTERVAL
        {
            self.cfg.bitrate_bps = self.pending_bitrate_bps;
            self.encoder = build_encoder(&self.cfg)?;
            self.last_rebuild = Instant::now();
            tracing::debug!(
                bitrate_bps = self.cfg.bitrate_bps,
                "encoder rebuilt for new bitrate"
            );
        }
        Ok(())
    }
}

impl Encoder for OpenH264Encoder {
    fn encode(
        &mut self,
        bgra: &[u8],
        width: u32,
        height: u32,
        stride: u32,
        capture_ts_micros: u64,
        force_keyframe: bool,
    ) -> anyhow::Result<Option<EncodedFrame>> {
        // The capture backend fits the encode size to the display's aspect ratio,
        // which can differ from the initial config and changes on a display switch.
        // openh264 takes its dimensions from the frames, so rebuild the encoder when
        // the frame size moves (openh264 can't change resolution mid-stream).
        if width != self.cfg.width || height != self.cfg.height {
            self.cfg.width = width;
            self.cfg.height = height;
            self.encoder = build_encoder(&self.cfg)?;
            self.last_rebuild = Instant::now();
            tracing::debug!(width, height, "encoder rebuilt for new frame size");
        }
        self.maybe_reconfigure()?;
        if force_keyframe {
            self.encoder.force_intra_frame();
        }

        // BGRA -> I420. openh264 wants planar 4:2:0.
        let mut img = YuvPlanarImageMut::<u8>::alloc(width, height, YuvChromaSubsampling::Yuv420);
        bgra_to_yuv420(
            &mut img,
            bgra,
            stride,
            YuvRange::Limited,
            YuvStandardMatrix::Bt601,
            // `Balanced` is the default (always available; `Fast` needs a feature)
            // and is still a very fast SIMD path.
            YuvConversionMode::Balanced,
        )
        .map_err(|e| anyhow::anyhow!("bgra->i420: {e:?}"))?;

        let yuv = YUVSlices::new(
            (
                img.y_plane.borrow(),
                img.u_plane.borrow(),
                img.v_plane.borrow(),
            ),
            (width as usize, height as usize),
            (
                img.y_stride as usize,
                img.u_stride as usize,
                img.v_stride as usize,
            ),
        );

        let bitstream = self
            .encoder
            .encode(&yuv)
            .map_err(|e| anyhow::anyhow!("openh264 encode: {e}"))?;
        let data = bitstream.to_vec();
        if data.is_empty() {
            // Rate control skipped this frame.
            return Ok(None);
        }
        let is_keyframe = crate::contains_idr(&data);
        Ok(Some(EncodedFrame {
            data: Bytes::from(data),
            is_keyframe,
            capture_ts_micros,
        }))
    }

    fn set_target_bitrate(&mut self, bps: u32) {
        self.pending_bitrate_bps = bps;
    }
}

/// Software H.264 decoder.
///
/// The input comes from the paired host over the DTLS-authenticated data path,
/// but a compromised host is in the threat model (A6), and OpenH264 is C: the
/// decoder is fed only what RMD's own encoder can produce. Before each access
/// unit reaches OpenH264:
///
/// - NAL units of type 14 (prefix), 15 (subset SPS) and 20 (SVC slice extension)
///   are dropped. RMD's encoder never emits SVC/MVC; these are the trigger shape of
///   the open OpenH264 2.7.0 decoder bugs (cisco/openh264 #4080, SVC B-slice heap
///   overflow / UAF).
/// - A changed SPS (the host switched display or resolution) recreates the decoder
///   first, so a dimension change never reaches a decoder holding buffers sized
///   for the old stream (cisco/openh264 #3925, `NeedErrorCon` out-of-bounds read
///   on an SPS dimension change). The fresh decoder picks the new SPS up from the
///   same access unit; the host sends an IDR with every SPS, so nothing is lost.
///
/// Decoding is single-threaded (OpenH264's default; #4079 concerns its threaded
/// decoder).
pub struct OpenH264Decoder {
    decoder: openh264::decoder::Decoder,
    /// Payload of the sequence parameter set in effect (NAL type 7, header byte
    /// included), to detect a mid-stream SPS change.
    active_sps: Option<Vec<u8>>,
}

/// NAL unit types the decoder never sees (SVC/MVC extensions RMD never sends).
const DROPPED_NAL_TYPES: [u8; 3] = [14, 15, 20];
/// Sequence parameter set.
const NAL_SPS: u8 = 7;

/// Iterate the NAL units of an Annex-B byte stream as `(start, end)` byte ranges
/// of the whole stream, each range covering the start code *and* the NAL unit
/// that follows it (so the ranges concatenate back to the input).
fn annexb_nal_ranges(annexb: &[u8]) -> Vec<(usize, usize)> {
    // Positions of every start code (3- or 4-byte), with the length of each.
    let mut starts: Vec<(usize, usize)> = Vec::new();
    let mut i = 0;
    while i + 3 <= annexb.len() {
        if annexb[i] == 0 && annexb[i + 1] == 0 {
            if annexb[i + 2] == 1 {
                starts.push((i, 3));
                i += 3;
                continue;
            }
            if i + 4 <= annexb.len() && annexb[i + 2] == 0 && annexb[i + 3] == 1 {
                starts.push((i, 4));
                i += 4;
                continue;
            }
        }
        i += 1;
    }
    let mut ranges = Vec::with_capacity(starts.len());
    for (k, (pos, _len)) in starts.iter().enumerate() {
        let end = starts.get(k + 1).map(|(p, _)| *p).unwrap_or(annexb.len());
        ranges.push((*pos, end));
    }
    ranges
}

/// The NAL unit type of the unit in `range` of `annexb` (the low five bits of the
/// byte after the start code), or `None` for an empty unit.
fn nal_type(annexb: &[u8], range: (usize, usize)) -> Option<u8> {
    let unit = &annexb[range.0..range.1];
    let header = if unit.starts_with(&[0, 0, 0, 1]) {
        unit.get(4)
    } else {
        unit.get(3)
    };
    header.map(|h| h & 0x1F)
}

/// `annexb` without the NAL units of [`DROPPED_NAL_TYPES`]. Borrows the input
/// when nothing is dropped (the normal case).
fn drop_svc_nal_units(annexb: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    let ranges = annexb_nal_ranges(annexb);
    let dropped =
        |r: &(usize, usize)| nal_type(annexb, *r).is_some_and(|t| DROPPED_NAL_TYPES.contains(&t));
    if !ranges.iter().any(dropped) {
        return std::borrow::Cow::Borrowed(annexb);
    }
    let mut out = Vec::with_capacity(annexb.len());
    for r in ranges.iter().filter(|r| !dropped(r)) {
        out.extend_from_slice(&annexb[r.0..r.1]);
    }
    std::borrow::Cow::Owned(out)
}

/// The first SPS NAL unit (header byte and payload, no start code) in `annexb`.
fn sequence_parameter_set(annexb: &[u8]) -> Option<&[u8]> {
    annexb_nal_ranges(annexb)
        .into_iter()
        .find(|r| nal_type(annexb, *r) == Some(NAL_SPS))
        .map(|(start, end)| {
            let unit = &annexb[start..end];
            if unit.starts_with(&[0, 0, 0, 1]) {
                &unit[4..]
            } else {
                &unit[3..]
            }
        })
}

impl OpenH264Decoder {
    pub fn new() -> anyhow::Result<Self> {
        Ok(Self {
            decoder: Self::fresh_decoder()?,
            active_sps: None,
        })
    }

    fn fresh_decoder() -> anyhow::Result<openh264::decoder::Decoder> {
        openh264::decoder::Decoder::new().map_err(|e| anyhow::anyhow!("openh264 decoder init: {e}"))
    }

    /// Recreate the decoder when `annexb` carries an SPS that differs from the
    /// one in effect. Returns whether it did (tests).
    fn reset_on_sps_change(&mut self, annexb: &[u8]) -> anyhow::Result<bool> {
        let Some(sps) = sequence_parameter_set(annexb) else {
            return Ok(false);
        };
        match self.active_sps.as_deref() {
            Some(active) if active == sps => Ok(false),
            Some(_) => {
                tracing::info!("h264: sequence parameter set changed; recreating the decoder");
                self.decoder = Self::fresh_decoder()?;
                self.active_sps = Some(sps.to_vec());
                Ok(true)
            }
            None => {
                self.active_sps = Some(sps.to_vec());
                Ok(false)
            }
        }
    }
}

impl Decoder for OpenH264Decoder {
    fn decode(&mut self, annexb: &[u8]) -> anyhow::Result<Option<DecodedFrame>> {
        let annexb = drop_svc_nal_units(annexb);
        self.reset_on_sps_change(&annexb)?;
        match self
            .decoder
            .decode(&annexb)
            .map_err(|e| anyhow::anyhow!("openh264 decode: {e}"))?
        {
            Some(yuv) => {
                let (w, h) = yuv.dimensions();
                let mut rgba = vec![0u8; w * h * 4];
                yuv.write_rgba8(&mut rgba);
                Ok(Some(DecodedFrame {
                    width: w as u32,
                    height: h as u32,
                    data: Bytes::from(rgba),
                }))
            }
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Encode a synthetic BGRA frame and decode it back, verifying the pipeline
    /// (openh264 build + yuvutils conversion + Annex-B roundtrip) works end to end.
    #[test]
    fn encode_then_decode_roundtrip() {
        let (w, h) = (128u32, 96u32);
        let stride = w * 4;
        // A simple gradient so it isn't a trivial flat frame.
        let mut bgra = vec![0u8; (stride * h) as usize];
        for y in 0..h {
            for x in 0..w {
                let i = ((y * stride) + x * 4) as usize;
                bgra[i] = (x % 256) as u8; // B
                bgra[i + 1] = (y % 256) as u8; // G
                bgra[i + 2] = ((x + y) % 256) as u8; // R
                bgra[i + 3] = 255; // A
            }
        }

        let mut enc = OpenH264Encoder::new(EncoderConfig {
            width: w,
            height: h,
            fps: 30,
            bitrate_bps: 2_000_000,
        })
        .expect("encoder");
        let mut dec = OpenH264Decoder::new().expect("decoder");

        // First frame forced to a keyframe so the decoder can start.
        let encoded = enc
            .encode(&bgra, w, h, stride, 1234, true)
            .expect("encode")
            .expect("some output");
        assert!(
            encoded.is_keyframe,
            "first forced frame should be a keyframe"
        );
        assert_eq!(encoded.capture_ts_micros, 1234);

        let decoded = dec.decode(&encoded.data).expect("decode");
        // openh264 may need the full access unit before emitting; a keyframe should decode.
        if let Some(frame) = decoded {
            assert_eq!(frame.width, w);
            assert_eq!(frame.height, h);
            assert_eq!(frame.data.len(), (w * h * 4) as usize);
        }
    }

    /// The SVC/MVC NAL unit types RMD never sends are removed before OpenH264 sees
    /// them (cisco/openh264 #4080's trigger shape); everything else passes through
    /// untouched, with both start-code lengths.
    #[test]
    fn svc_nal_units_are_dropped_before_the_decoder() {
        let mut au = Vec::new();
        au.extend_from_slice(&[0, 0, 0, 1, 0x67, 0x42, 0xe0, 0x1f]); // SPS (7)
        au.extend_from_slice(&[0, 0, 1, 0x68, 0xce, 0x3c, 0x80]); // PPS (8), 3-byte start
        au.extend_from_slice(&[0, 0, 0, 1, 0x6e, 0xaa, 0xbb]); // prefix NAL (14)
        au.extend_from_slice(&[0, 0, 0, 1, 0x6f, 0xcc]); // subset SPS (15)
        au.extend_from_slice(&[0, 0, 1, 0x74, 0xdd, 0xee]); // SVC slice (20)
        au.extend_from_slice(&[0, 0, 0, 1, 0x65, 0x88, 0x84, 0x00]); // IDR (5)
        let filtered = drop_svc_nal_units(&au);
        let mut expected = Vec::new();
        expected.extend_from_slice(&[0, 0, 0, 1, 0x67, 0x42, 0xe0, 0x1f]);
        expected.extend_from_slice(&[0, 0, 1, 0x68, 0xce, 0x3c, 0x80]);
        expected.extend_from_slice(&[0, 0, 0, 1, 0x65, 0x88, 0x84, 0x00]);
        assert_eq!(filtered.as_ref(), expected.as_slice());
        let types: Vec<u8> = annexb_nal_ranges(&filtered)
            .into_iter()
            .filter_map(|r| nal_type(&filtered, r))
            .collect();
        assert_eq!(types, vec![7, 8, 5]);

        // Nothing to drop: the input is borrowed, not copied.
        let clean = drop_svc_nal_units(&expected);
        assert!(matches!(clean, std::borrow::Cow::Borrowed(_)));
        // Garbage without a start code is passed through unchanged.
        assert_eq!(drop_svc_nal_units(&[1, 2, 3]).as_ref(), &[1, 2, 3]);
        assert_eq!(drop_svc_nal_units(&[]).as_ref(), &[] as &[u8]);
    }

    /// A changed SPS (the host switched display / resolution) recreates the
    /// decoder instead of feeding the new dimensions to one holding buffers of the
    /// old ones (cisco/openh264 #3925). The same SPS again, or an access unit
    /// without one, leaves it alone.
    #[test]
    fn sps_change_recreates_the_decoder() {
        let mut dec = OpenH264Decoder::new().expect("decoder");
        let sps_a = [0u8, 0, 0, 1, 0x67, 0x42, 0xe0, 0x1f, 0x8c, 0x8d, 0x40];
        let sps_b = [0u8, 0, 0, 1, 0x67, 0x42, 0xe0, 0x1f, 0x8c, 0x8d, 0x41];
        let idr_only = [0u8, 0, 0, 1, 0x65, 0x88];
        assert!(
            !dec.reset_on_sps_change(&sps_a).unwrap(),
            "first SPS: adopted"
        );
        assert!(
            !dec.reset_on_sps_change(&sps_a).unwrap(),
            "same SPS: no reset"
        );
        assert!(
            !dec.reset_on_sps_change(&idr_only).unwrap(),
            "no SPS: no reset"
        );
        assert!(
            dec.reset_on_sps_change(&sps_b).unwrap(),
            "changed SPS: reset"
        );
        assert_eq!(dec.active_sps.as_deref(), Some(&sps_b[4..]));
        assert!(!dec.reset_on_sps_change(&sps_b).unwrap());
    }
}
