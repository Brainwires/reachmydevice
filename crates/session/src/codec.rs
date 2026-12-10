//! Thin codec adapter over `rtci-video`, `rtci-audio`, and `rtci-capture`.
//!
//! All video/audio codecs and SIMD crop/zoom scaling live in the upstream `rtci-*`
//! crates (`rtci-video`, `rtci-audio`, `rtci-capture`); this module only adapts
//! ReachMyDevice's BGRA capture input / RGBA viewer output and keeps OpenH264's
//! H.264 decoder hardening (dropping SVC/MVC NAL types 14/15/20 and resetting on
//! mid-stream SPS changes).

use std::borrow::Cow;
use std::time::{Duration, Instant};

use bytes::Bytes;
use openh264::OpenH264API;
use rtci_video::codec::openh264::{H264Decoder, H264Encoder};
use rtci_video::decoder::VideoDecoder as _;
use rtci_video::encoder::VideoEncoder as _;
use rtci_video::picture::I420;
use yuv::{
    BufferStoreMut, YuvConversionMode, YuvPlanarImage, YuvPlanarImageMut, YuvRange,
    YuvStandardMatrix, bgra_to_yuv420, yuv420_to_rgba,
};

pub use rtci_capture::{CropRect, Scaler};

/// Audio sample rate (Hz).
#[cfg(feature = "audio")]
pub const AUDIO_SAMPLE_RATE: u32 = rtci_audio::SAMPLE_RATE;
/// Channel count (mono keeps bandwidth and complexity down for v1).
#[cfg(feature = "audio")]
pub const AUDIO_CHANNELS: u16 = 1;
/// Samples per channel in one 20 ms frame at 48 kHz.
#[cfg(feature = "audio")]
pub const AUDIO_FRAME_SAMPLES: usize = rtci_audio::FRAME_20MS;

/// Rebuild the encoder only when the bitrate target moves more than this fraction.
const BITRATE_REBUILD_THRESHOLD: f32 = 0.35;
/// Minimum wall-clock gap between H.264 encoder rebuilds.
const REBUILD_MIN_INTERVAL: Duration = Duration::from_secs(4);
/// NAL unit types the decoder never sees (SVC/MVC extensions RMD never sends;
/// cisco/openh264 #4080).
const DROPPED_NAL_TYPES: [u8; 3] = [14, 15, 20];
/// Sequence parameter set NAL type (cisco/openh264 #3925).
const NAL_SPS: u8 = 7;

/// Video codecs ReachMyDevice can negotiate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum VideoCodec {
    #[default]
    H264,
    Av1,
}

impl VideoCodec {
    /// Whether this codec can be decoded natively (H.264 yes; AV1 is browser-only).
    pub fn is_natively_decodable(self) -> bool {
        matches!(self, VideoCodec::H264)
    }

    /// Short wire/label token.
    pub fn as_str(self) -> &'static str {
        match self {
            VideoCodec::H264 => "h264",
            VideoCodec::Av1 => "av1",
        }
    }
}

/// Encoder settings.
#[derive(Clone, Copy, Debug)]
pub struct EncoderConfig {
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub bitrate_bps: u32,
}

impl Default for EncoderConfig {
    fn default() -> Self {
        Self {
            width: 1920,
            height: 1080,
            fps: 30,
            bitrate_bps: 8_000_000,
        }
    }
}

/// One encoded video access unit.
#[derive(Clone)]
pub struct EncodedFrame {
    pub data: Bytes,
    pub is_keyframe: bool,
    pub capture_ts_micros: u64,
}

impl std::fmt::Debug for EncodedFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncodedFrame")
            .field("bytes", &self.data.len())
            .field("is_keyframe", &self.is_keyframe)
            .field("capture_ts_micros", &self.capture_ts_micros)
            .finish()
    }
}

/// A decoded frame as tightly-packed RGBA8 (`data.len() == width * height * 4`).
pub struct DecodedFrame {
    pub width: u32,
    pub height: u32,
    pub data: Bytes,
}

impl std::fmt::Debug for DecodedFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecodedFrame")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("bytes", &self.data.len())
            .finish()
    }
}

/// A thread-affine video encoder taking BGRA capture frames.
pub trait Encoder {
    fn encode(
        &mut self,
        bgra: &[u8],
        width: u32,
        height: u32,
        stride: u32,
        capture_ts_micros: u64,
        force_keyframe: bool,
    ) -> anyhow::Result<Option<EncodedFrame>>;

    fn set_target_bitrate(&mut self, bps: u32);
}

/// A thread-affine video decoder returning RGBA8 frames.
pub trait Decoder {
    fn decode(&mut self, annexb: &[u8]) -> anyhow::Result<Option<DecodedFrame>>;
}

/// Construct an encoder for `codec` backed by `rtci-video`.
pub fn new_encoder(codec: VideoCodec, config: EncoderConfig) -> anyhow::Result<Box<dyn Encoder>> {
    match codec {
        VideoCodec::H264 => Ok(Box::new(H264ScreenEncoder::new(config)?)),
        #[cfg(feature = "av1")]
        VideoCodec::Av1 => Ok(Box::new(Av1ScreenEncoder::new(config)?)),
        #[cfg(not(feature = "av1"))]
        VideoCodec::Av1 => {
            anyhow::bail!("AV1 encode requires building with `--features av1`")
        }
    }
}

/// Construct a decoder for `codec` backed by `rtci-video`.
pub fn new_decoder(codec: VideoCodec) -> anyhow::Result<Box<dyn Decoder>> {
    match codec {
        VideoCodec::H264 => Ok(Box::new(HardenedH264Decoder::new()?)),
        VideoCodec::Av1 => anyhow::bail!("AV1 decode is browser-only; native viewers use H.264"),
    }
}

fn bgra_to_i420_buf(
    bgra: &[u8],
    width: u32,
    height: u32,
    stride: u32,
    y_buf: &mut Vec<u8>,
    u_buf: &mut Vec<u8>,
    v_buf: &mut Vec<u8>,
) -> anyhow::Result<(usize, usize)> {
    let w = width as usize;
    let h = height as usize;
    let cw = w.div_ceil(2);
    let ch = h.div_ceil(2);
    y_buf.resize(w * h, 0);
    u_buf.resize(cw * ch, 0);
    v_buf.resize(cw * ch, 0);
    let mut img = YuvPlanarImageMut {
        y_plane: BufferStoreMut::Borrowed(y_buf.as_mut_slice()),
        y_stride: width,
        u_plane: BufferStoreMut::Borrowed(u_buf.as_mut_slice()),
        u_stride: cw as u32,
        v_plane: BufferStoreMut::Borrowed(v_buf.as_mut_slice()),
        v_stride: cw as u32,
        width,
        height,
    };
    bgra_to_yuv420(
        &mut img,
        bgra,
        stride,
        YuvRange::Limited,
        YuvStandardMatrix::Bt601,
        YuvConversionMode::Balanced,
    )
    .map_err(|e| anyhow::anyhow!("bgra->i420: {e:?}"))?;
    Ok((w, cw))
}

struct H264ScreenEncoder {
    encoder: H264Encoder,
    cfg: EncoderConfig,
    pending_bitrate_bps: u32,
    last_rebuild: Instant,
    y_buf: Vec<u8>,
    u_buf: Vec<u8>,
    v_buf: Vec<u8>,
}

impl H264ScreenEncoder {
    fn build(cfg: &EncoderConfig) -> anyhow::Result<H264Encoder> {
        H264Encoder::with_api_screen_content(
            OpenH264API::from_source(),
            cfg.width,
            cfg.height,
            cfg.fps,
            cfg.bitrate_bps,
        )
        .map_err(|e| anyhow::anyhow!("openh264 encoder init: {e}"))
    }

    fn new(cfg: EncoderConfig) -> anyhow::Result<Self> {
        Ok(Self {
            encoder: Self::build(&cfg)?,
            pending_bitrate_bps: cfg.bitrate_bps,
            cfg,
            last_rebuild: Instant::now(),
            y_buf: Vec::new(),
            u_buf: Vec::new(),
            v_buf: Vec::new(),
        })
    }

    fn maybe_reconfigure(&mut self) -> anyhow::Result<()> {
        let cur = self.cfg.bitrate_bps.max(1) as f32;
        let delta = (self.pending_bitrate_bps as f32 - cur).abs() / cur;
        if delta > BITRATE_REBUILD_THRESHOLD && self.last_rebuild.elapsed() >= REBUILD_MIN_INTERVAL
        {
            self.cfg.bitrate_bps = self.pending_bitrate_bps;
            self.encoder = Self::build(&self.cfg)?;
            self.last_rebuild = Instant::now();
            tracing::debug!(
                bitrate_bps = self.cfg.bitrate_bps,
                "encoder rebuilt for new bitrate"
            );
        }
        Ok(())
    }
}

impl Encoder for H264ScreenEncoder {
    fn encode(
        &mut self,
        bgra: &[u8],
        width: u32,
        height: u32,
        stride: u32,
        capture_ts_micros: u64,
        force_keyframe: bool,
    ) -> anyhow::Result<Option<EncodedFrame>> {
        if width != self.cfg.width || height != self.cfg.height {
            self.cfg.width = width;
            self.cfg.height = height;
            self.encoder = Self::build(&self.cfg)?;
            self.last_rebuild = Instant::now();
            tracing::debug!(width, height, "encoder rebuilt for new frame size");
        }
        self.maybe_reconfigure()?;

        let (y_stride, uv_stride) = bgra_to_i420_buf(
            bgra,
            width,
            height,
            stride,
            &mut self.y_buf,
            &mut self.u_buf,
            &mut self.v_buf,
        )?;
        let pic = I420 {
            width,
            height,
            y: &self.y_buf,
            u: &self.u_buf,
            v: &self.v_buf,
            y_stride,
            uv_stride,
        };
        match self
            .encoder
            .encode(&pic, force_keyframe)
            .map_err(|e| anyhow::anyhow!("openh264 encode: {e}"))?
        {
            Some(encoded) if !encoded.data.is_empty() => Ok(Some(EncodedFrame {
                data: Bytes::from(encoded.data),
                is_keyframe: encoded.keyframe,
                capture_ts_micros,
            })),
            _ => Ok(None),
        }
    }

    fn set_target_bitrate(&mut self, bps: u32) {
        self.pending_bitrate_bps = bps;
    }
}

#[cfg(feature = "av1")]
struct Av1ScreenEncoder {
    encoder: rtci_video::codec::av1::Av1Encoder,
    cfg: EncoderConfig,
    dims: (u32, u32),
    pending_bitrate_bps: u32,
    ts_by_index: std::collections::HashMap<u64, u64>,
    next_index: u64,
    y_buf: Vec<u8>,
    u_buf: Vec<u8>,
    v_buf: Vec<u8>,
}

#[cfg(feature = "av1")]
impl Av1ScreenEncoder {
    fn workers() -> usize {
        std::thread::available_parallelism()
            .map(|n| n.get().clamp(1, 4))
            .unwrap_or(1)
    }

    fn build(
        cfg: &EncoderConfig,
        width: u32,
        height: u32,
    ) -> anyhow::Result<rtci_video::codec::av1::Av1Encoder> {
        rtci_video::codec::av1::Av1Encoder::with_threads(
            width,
            height,
            cfg.fps,
            cfg.bitrate_bps,
            10,
            Self::workers(),
        )
        .map_err(|e| anyhow::anyhow!("rav1e init: {e}"))
    }

    fn new(cfg: EncoderConfig) -> anyhow::Result<Self> {
        let dims = (cfg.width.max(2), cfg.height.max(2));
        Ok(Self {
            encoder: Self::build(&cfg, dims.0, dims.1)?,
            pending_bitrate_bps: cfg.bitrate_bps,
            cfg,
            dims,
            ts_by_index: std::collections::HashMap::new(),
            next_index: 0,
            y_buf: Vec::new(),
            u_buf: Vec::new(),
            v_buf: Vec::new(),
        })
    }

    fn maybe_reconfigure(&mut self, width: u32, height: u32) -> anyhow::Result<()> {
        let cur = self.cfg.bitrate_bps.max(1) as f32;
        let drift = (self.pending_bitrate_bps as f32 - cur).abs() / cur;
        if drift > 0.20 || self.dims != (width, height) {
            self.cfg.bitrate_bps = self.pending_bitrate_bps;
            self.dims = (width, height);
            self.encoder = Self::build(&self.cfg, width, height)?;
            self.ts_by_index.clear();
            self.next_index = 0;
        }
        Ok(())
    }
}

#[cfg(feature = "av1")]
impl Encoder for Av1ScreenEncoder {
    fn encode(
        &mut self,
        bgra: &[u8],
        width: u32,
        height: u32,
        stride: u32,
        capture_ts_micros: u64,
        force_keyframe: bool,
    ) -> anyhow::Result<Option<EncodedFrame>> {
        self.maybe_reconfigure(width, height)?;
        let (y_stride, uv_stride) = bgra_to_i420_buf(
            bgra,
            width,
            height,
            stride,
            &mut self.y_buf,
            &mut self.u_buf,
            &mut self.v_buf,
        )?;
        let idx = self.next_index;
        self.next_index += 1;
        self.ts_by_index.insert(idx, capture_ts_micros);
        let pic = I420 {
            width,
            height,
            y: &self.y_buf,
            u: &self.u_buf,
            v: &self.v_buf,
            y_stride,
            uv_stride,
        };
        match self
            .encoder
            .encode(&pic, force_keyframe)
            .map_err(|e| anyhow::anyhow!("rav1e encode: {e}"))?
        {
            Some(encoded) => {
                let ts = self
                    .ts_by_index
                    .remove(&encoded.source_index)
                    .unwrap_or(capture_ts_micros);
                Ok(Some(EncodedFrame {
                    data: Bytes::from(encoded.data),
                    is_keyframe: encoded.keyframe,
                    capture_ts_micros: ts,
                }))
            }
            None => Ok(None),
        }
    }

    fn set_target_bitrate(&mut self, bps: u32) {
        self.pending_bitrate_bps = bps;
    }
}

fn annexb_nal_ranges(annexb: &[u8]) -> Vec<(usize, usize)> {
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
    for (k, (pos, _)) in starts.iter().enumerate() {
        let end = starts.get(k + 1).map(|(p, _)| *p).unwrap_or(annexb.len());
        ranges.push((*pos, end));
    }
    ranges
}

fn nal_type(annexb: &[u8], range: (usize, usize)) -> Option<u8> {
    let unit = &annexb[range.0..range.1];
    let header = if unit.starts_with(&[0, 0, 0, 1]) {
        unit.get(4)
    } else {
        unit.get(3)
    };
    header.map(|h| h & 0x1F)
}

fn drop_svc_nal_units(annexb: &[u8]) -> Cow<'_, [u8]> {
    let ranges = annexb_nal_ranges(annexb);
    let dropped =
        |r: &(usize, usize)| nal_type(annexb, *r).is_some_and(|t| DROPPED_NAL_TYPES.contains(&t));
    if !ranges.iter().any(dropped) {
        return Cow::Borrowed(annexb);
    }
    let mut out = Vec::with_capacity(annexb.len());
    for r in ranges.iter().filter(|r| !dropped(r)) {
        out.extend_from_slice(&annexb[r.0..r.1]);
    }
    Cow::Owned(out)
}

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

struct HardenedH264Decoder {
    decoder: H264Decoder,
    active_sps: Option<Vec<u8>>,
}

impl HardenedH264Decoder {
    fn fresh() -> anyhow::Result<H264Decoder> {
        H264Decoder::with_api(OpenH264API::from_source())
            .map_err(|e| anyhow::anyhow!("openh264 decoder init: {e}"))
    }

    fn new() -> anyhow::Result<Self> {
        Ok(Self {
            decoder: Self::fresh()?,
            active_sps: None,
        })
    }

    fn reset_on_sps_change(&mut self, annexb: &[u8]) -> anyhow::Result<bool> {
        let Some(sps) = sequence_parameter_set(annexb) else {
            return Ok(false);
        };
        match self.active_sps.as_deref() {
            Some(active) if active == sps => Ok(false),
            Some(_) => {
                tracing::info!("h264: sequence parameter set changed; recreating the decoder");
                self.decoder = Self::fresh()?;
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

impl Decoder for HardenedH264Decoder {
    fn decode(&mut self, annexb: &[u8]) -> anyhow::Result<Option<DecodedFrame>> {
        let annexb = drop_svc_nal_units(annexb);
        self.reset_on_sps_change(&annexb)?;
        if self
            .decoder
            .decode_bytes(&annexb)
            .map_err(|e| anyhow::anyhow!("openh264 decode: {e}"))?
            .is_some()
            && let Some(pic) = self.decoder.picture()
        {
            let mut rgba = vec![0u8; pic.width as usize * pic.height as usize * 4];
            let planar = YuvPlanarImage {
                y_plane: pic.y,
                y_stride: pic.y_stride as u32,
                u_plane: pic.u,
                u_stride: pic.uv_stride as u32,
                v_plane: pic.v,
                v_stride: pic.uv_stride as u32,
                width: pic.width,
                height: pic.height,
            };
            yuv420_to_rgba(
                &planar,
                &mut rgba,
                pic.width * 4,
                YuvRange::Limited,
                YuvStandardMatrix::Bt601,
            )
            .map_err(|e| anyhow::anyhow!("i420->rgba: {e:?}"))?;
            return Ok(Some(DecodedFrame {
                width: pic.width,
                height: pic.height,
                data: Bytes::from(rgba),
            }));
        }
        Ok(None)
    }
}

/// Pure-Rust Opus encoder backed by `rtci-audio` (mono 48 kHz, 20 ms frames).
#[cfg(feature = "audio")]
pub struct AudioEncoder {
    inner: rtci_audio::opus::OpusEncoder,
    pcm_f32: Vec<f32>,
}

#[cfg(feature = "audio")]
impl AudioEncoder {
    pub fn new(bitrate_bps: i32) -> anyhow::Result<Self> {
        let mut inner = rtci_audio::opus::OpusEncoder::new()
            .map_err(|e| anyhow::anyhow!("create opus encoder: {e}"))?;
        if bitrate_bps > 0 {
            inner.apply_limits(rtci_audio::opus::OpusSendLimits {
                max_average_bitrate: Some(bitrate_bps as u32),
                max_playback_rate: None,
            });
        }
        Ok(Self {
            inner,
            pcm_f32: Vec::with_capacity(AUDIO_FRAME_SAMPLES),
        })
    }

    pub fn encode(&mut self, pcm: &[i16]) -> anyhow::Result<Vec<u8>> {
        anyhow::ensure!(
            pcm.len() == AUDIO_FRAME_SAMPLES,
            "opus frame must be {AUDIO_FRAME_SAMPLES} samples, got {}",
            pcm.len()
        );
        self.pcm_f32.clear();
        self.pcm_f32.extend(pcm.iter().map(|&s| s as f32 / 32768.0));
        let pkt = self
            .inner
            .encode(&self.pcm_f32)
            .map_err(|e| anyhow::anyhow!("opus encode: {e}"))?;
        Ok(pkt.to_vec())
    }
}

/// Pure-Rust Opus decoder backed by `rtci-audio` (mono 48 kHz).
#[cfg(feature = "audio")]
pub struct AudioDecoder {
    inner: rtci_audio::opus::OpusDecoder,
}

#[cfg(feature = "audio")]
impl AudioDecoder {
    pub fn new() -> anyhow::Result<Self> {
        let inner = rtci_audio::opus::OpusDecoder::new()
            .map_err(|e| anyhow::anyhow!("create opus decoder: {e}"))?;
        Ok(Self { inner })
    }

    pub fn decode(&mut self, packet: Option<&[u8]>, _fec: bool) -> anyhow::Result<Vec<i16>> {
        let Some(bytes) = packet else {
            return Ok(vec![0i16; AUDIO_FRAME_SAMPLES]);
        };
        let pcm = self
            .inner
            .decode(bytes)
            .map_err(|e| anyhow::anyhow!("opus decode: {e}"))?;
        Ok(pcm
            .iter()
            .map(|&s| (s.clamp(-1.0, 1.0) * 32767.0) as i16)
            .collect())
    }
}

#[cfg(feature = "audio")]
impl Default for AudioDecoder {
    fn default() -> Self {
        Self::new().expect("opus decoder init")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_then_decode_roundtrip() {
        let (w, h) = (128u32, 96u32);
        let stride = w * 4;
        let mut bgra = vec![0u8; (stride * h) as usize];
        for y in 0..h {
            for x in 0..w {
                let i = ((y * stride) + x * 4) as usize;
                bgra[i] = (x % 256) as u8;
                bgra[i + 1] = (y % 256) as u8;
                bgra[i + 2] = ((x + y) % 256) as u8;
                bgra[i + 3] = 255;
            }
        }
        let mut enc = new_encoder(
            VideoCodec::H264,
            EncoderConfig {
                width: w,
                height: h,
                fps: 30,
                bitrate_bps: 2_000_000,
            },
        )
        .expect("encoder");
        let mut dec = new_decoder(VideoCodec::H264).expect("decoder");
        let encoded = enc
            .encode(&bgra, w, h, stride, 1234, true)
            .expect("encode")
            .expect("some output");
        assert!(encoded.is_keyframe);
        assert_eq!(encoded.capture_ts_micros, 1234);
        if let Some(frame) = dec.decode(&encoded.data).expect("decode") {
            assert_eq!(frame.width, w);
            assert_eq!(frame.height, h);
            assert_eq!(frame.data.len(), (w * h * 4) as usize);
        }
    }

    #[test]
    fn svc_nal_units_are_dropped_before_the_decoder() {
        let mut au = Vec::new();
        au.extend_from_slice(&[0, 0, 0, 1, 0x67, 0x42, 0xe0, 0x1f]);
        au.extend_from_slice(&[0, 0, 1, 0x68, 0xce, 0x3c, 0x80]);
        au.extend_from_slice(&[0, 0, 0, 1, 0x6e, 0xaa, 0xbb]);
        au.extend_from_slice(&[0, 0, 0, 1, 0x6f, 0xcc]);
        au.extend_from_slice(&[0, 0, 1, 0x74, 0xdd, 0xee]);
        au.extend_from_slice(&[0, 0, 0, 1, 0x65, 0x88, 0x84, 0x00]);
        let filtered = drop_svc_nal_units(&au);
        let types: Vec<u8> = annexb_nal_ranges(&filtered)
            .into_iter()
            .filter_map(|r| nal_type(&filtered, r))
            .collect();
        assert_eq!(types, vec![7, 8, 5]);
        assert!(matches!(drop_svc_nal_units(&filtered), Cow::Borrowed(_)));
    }

    #[test]
    fn sps_change_recreates_the_decoder() {
        let mut dec = HardenedH264Decoder::new().expect("decoder");
        let sps_a = [0u8, 0, 0, 1, 0x67, 0x42, 0xe0, 0x1f, 0x8c, 0x8d, 0x40];
        let sps_b = [0u8, 0, 0, 1, 0x67, 0x42, 0xe0, 0x1f, 0x8c, 0x8d, 0x41];
        let idr_only = [0u8, 0, 0, 1, 0x65, 0x88];
        assert!(!dec.reset_on_sps_change(&sps_a).unwrap());
        assert!(!dec.reset_on_sps_change(&sps_a).unwrap());
        assert!(!dec.reset_on_sps_change(&idr_only).unwrap());
        assert!(dec.reset_on_sps_change(&sps_b).unwrap());
        assert_eq!(dec.active_sps.as_deref(), Some(&sps_b[4..]));
        assert!(!dec.reset_on_sps_change(&sps_b).unwrap());
    }
}
