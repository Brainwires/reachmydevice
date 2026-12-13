//! Host-side crisp zoomed-viewport tile engine.
//!
//! When a viewer locally zooms into a sub-region of the screen (without using
//! server-side `SetZoom` cropping), H.264's 4:2:0 chroma subsampling and
//! quantization make fine text and UI edges soft. The viewer sends a
//! [`proto::ViewportHint`] describing the visible normalized sub-region and its
//! desired physical pixel cap. Once the pixels inside that region settle, this
//! module crops directly from the raw BGRA capture frame (zero chroma
//! subsampling), optionally downscales to the viewer's physical pixel cap,
//! encodes a fast lossless 24-bit RGB PNG, and chunks it into `<= 16 KiB`
//! [`proto::ViewportTile`] envelopes for the control data channel.
//!
//! Whenever the cropped pixels change again (scrolling, typing, video), an
//! immediate clear (`total_chunks = 0`) is emitted so the viewer hides the
//! stale overlay and shows live H.264 motion without flicker or lag.

use std::time::{Duration, Instant};

use rmd_protocol as proto;
use rtci_capture::{CropRect, Frame, Scaler};

/// Maximum PNG payload bytes per [`proto::ViewportTile`] DataChannel message.
/// Matches `filexfer::CHUNK` to stay well under SCTP `maxMessageSize` and
/// prevent control/input head-of-line blocking.
pub const TILE_CHUNK_BYTES: usize = 16 * 1024;

/// Maximum encoded PNG size sent as a crisp tile. Crops that compress poorly
/// (noisy photos or video playback) exceed this and are skipped so H.264
/// handles them instead. Terminal/code/UI crops are typically 15–80 KiB.
pub const MAX_PNG_BYTES: usize = 512 * 1024;

/// How long pixels inside the zoomed viewport must remain unchanged before
/// encoding and sending a crisp tile.
pub const SETTLE_DURATION: Duration = Duration::from_millis(180);

/// Minimum spacing between settled tile sends (rate-limits to ~4 tiles/sec).
pub const MIN_SEND_INTERVAL: Duration = Duration::from_millis(250);

/// Bounds on the viewer-requested physical pixel cap.
pub const MIN_TILE_DIM: u32 = 64;
pub const MAX_TILE_DIM: u32 = 1600;

/// Minimum normalized width/height for an active zoomed hint.
const MIN_NORM_EXTENT: f64 = 0.01;
/// Hints covering `>= 95%` in both axes are treated as unzoomed (disabled).
const UNZOOMED_EXTENT: f64 = 0.95;

/// Sanitized, active normalized viewport hint.
#[derive(Clone, Copy, Debug, PartialEq)]
struct ActiveHint {
    x: f64,
    y: f64,
    w: f64,
    h: f64,
    cap_w: u32,
    cap_h: u32,
    seq: u64,
}

impl ActiveHint {
    fn from_proto(h: &proto::ViewportHint) -> Option<Self> {
        if !h.x.is_finite() || !h.y.is_finite() || !h.w.is_finite() || !h.h.is_finite() {
            return None;
        }
        if h.w <= 0.0 || h.h <= 0.0 {
            return None;
        }
        let w = h.w.clamp(0.0, 1.0);
        let h_clamped = h.h.clamp(0.0, 1.0);
        if w <= MIN_NORM_EXTENT
            || h_clamped <= MIN_NORM_EXTENT
            || (w >= UNZOOMED_EXTENT && h_clamped >= UNZOOMED_EXTENT)
        {
            return None;
        }
        let x = h.x.clamp(0.0, 1.0 - w);
        let y = h.y.clamp(0.0, 1.0 - h_clamped);
        let cap_w = if h.max_width == 0 {
            MAX_TILE_DIM
        } else {
            h.max_width.clamp(MIN_TILE_DIM, MAX_TILE_DIM)
        };
        let cap_h = if h.max_height == 0 {
            MAX_TILE_DIM
        } else {
            h.max_height.clamp(MIN_TILE_DIM, MAX_TILE_DIM)
        };
        Some(Self {
            x,
            y,
            w,
            h: h_clamped,
            cap_w,
            cap_h,
            seq: h.seq,
        })
    }
}

/// Whole-pixel crop bounds on a capture frame plus the exact corresponding
/// normalized rectangle.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SnappedRect {
    pub px: u32,
    pub py: u32,
    pub pw: u32,
    pub ph: u32,
    pub norm_x: f64,
    pub norm_y: f64,
    pub norm_w: f64,
    pub norm_h: f64,
}

/// Snap a normalized rect `[x, y, w, h]` onto whole source pixels of a
/// `frame_w × frame_h` frame, returning both pixel coordinates and the exact
/// snapped normalized coordinates so the viewer aligns the tile with zero
/// sub-pixel drift.
pub fn snap_to_pixels(
    x: f64,
    y: f64,
    w: f64,
    h: f64,
    frame_w: u32,
    frame_h: u32,
) -> Option<SnappedRect> {
    if frame_w == 0 || frame_h == 0 {
        return None;
    }
    let fw = frame_w as f64;
    let fh = frame_h as f64;
    let x0 = (x * fw).floor().clamp(0.0, (frame_w - 1) as f64) as u32;
    let y0 = (y * fh).floor().clamp(0.0, (frame_h - 1) as f64) as u32;
    let x1 = ((x + w) * fw).ceil().clamp((x0 + 1) as f64, fw) as u32;
    let y1 = ((y + h) * fh).ceil().clamp((y0 + 1) as f64, fh) as u32;
    let pw = x1 - x0;
    let ph = y1 - y0;
    Some(SnappedRect {
        px: x0,
        py: y0,
        pw,
        ph,
        norm_x: x0 as f64 / fw,
        norm_y: y0 as f64 / fh,
        norm_w: pw as f64 / fw,
        norm_h: ph as f64 / fh,
    })
}

/// Compute a fast 64-bit FNV-1a hash of the BGRA pixels inside `rect`.
/// Returns `None` if the frame buffer is smaller than `rect` requires.
pub fn hash_crop_bgra(frame: &Frame, rect: SnappedRect) -> Option<u64> {
    let stride = frame.bytes_per_row as usize;
    let row_bytes = (rect.pw as usize).checked_mul(4)?;
    let x_off = (rect.px as usize).checked_mul(4)?;
    if x_off.checked_add(row_bytes)? > stride {
        return None;
    }
    let last_row_end = (rect.py as usize + rect.ph as usize - 1)
        .checked_mul(stride)?
        .checked_add(x_off + row_bytes)?;
    if last_row_end > frame.data.len() {
        return None;
    }
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    // Mix geometry into the hash so a different crop size with uniform pixels
    // never collides with an earlier tile.
    for v in [
        rect.px,
        rect.py,
        rect.pw,
        rect.ph,
        frame.width,
        frame.height,
    ] {
        for b in v.to_le_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    let data = frame.data.as_ref();
    for row in rect.py..(rect.py + rect.ph) {
        let start = row as usize * stride + x_off;
        for &b in &data[start..start + row_bytes] {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    Some(h)
}

/// Pure, single-threaded state machine that produces [`proto::ViewportTile`]
/// envelopes (clear signals and chunked lossless PNGs) from raw BGRA capture
/// frames and the viewer's current [`proto::ViewportHint`].
pub struct ViewportRefiner {
    scaler: Scaler,
    rgb_buf: Vec<u8>,
    png_buf: Vec<u8>,
    last_hint_seq: Option<u64>,
    last_sent_hash: Option<u64>,
    pending_hash: Option<u64>,
    dirty_since: Option<Instant>,
    last_send_at: Option<Instant>,
    tile_visible: bool,
    next_tile_id: u32,
}

impl Default for ViewportRefiner {
    fn default() -> Self {
        Self::new()
    }
}

impl ViewportRefiner {
    pub fn new() -> Self {
        Self {
            scaler: Scaler::new(),
            rgb_buf: Vec::new(),
            png_buf: Vec::new(),
            last_hint_seq: None,
            last_sent_hash: None,
            pending_hash: None,
            dirty_since: None,
            last_send_at: None,
            tile_visible: false,
            next_tile_id: 1,
        }
    }

    /// Clear all per-session tracking (e.g. when the viewer disconnects or is
    /// unauthorized).
    pub fn reset(&mut self) {
        self.last_hint_seq = None;
        self.last_sent_hash = None;
        self.pending_hash = None;
        self.dirty_since = None;
        self.last_send_at = None;
        self.tile_visible = false;
    }

    fn alloc_tile_id(&mut self) -> u32 {
        let id = self.next_tile_id;
        self.next_tile_id = self.next_tile_id.wrapping_add(1).max(1);
        id
    }

    /// Emit a clear message if a tile is currently visible on the viewer, and
    /// drop pending dirty state.
    fn clear_if_visible(&mut self, seq: u64) -> Vec<proto::Envelope> {
        self.dirty_since = None;
        self.pending_hash = None;
        self.last_sent_hash = None;
        if self.tile_visible {
            self.tile_visible = false;
            let tile_id = self.alloc_tile_id();
            vec![proto::viewport_tile_clear(seq, tile_id)]
        } else {
            Vec::new()
        }
    }

    /// Process a freshly captured BGRA `frame`. Returns any `ViewportTile`
    /// envelopes to send (an immediate clear on motion, an immediate crisp tile
    /// for a newly arrived `ViewportHint`, or a settled crisp tile if the crop
    /// itself has been stable for `>= SETTLE_DURATION` while frames continue to
    /// arrive from activity outside the crop).
    pub fn on_frame(
        &mut self,
        frame: &Frame,
        hint: Option<&proto::ViewportHint>,
        zoom_is_full: bool,
        now: Instant,
    ) -> Vec<proto::Envelope> {
        let Some(active) = hint
            .filter(|_| zoom_is_full)
            .and_then(ActiveHint::from_proto)
        else {
            let seq = hint.map(|h| h.seq).or(self.last_hint_seq).unwrap_or(0);
            self.last_hint_seq = hint.map(|h| h.seq);
            return self.clear_if_visible(seq);
        };
        let Some(snapped) = snap_to_pixels(
            active.x,
            active.y,
            active.w,
            active.h,
            frame.width,
            frame.height,
        ) else {
            return Vec::new();
        };
        let Some(hash) = hash_crop_bgra(frame, snapped) else {
            return Vec::new();
        };

        // A new ViewportHint from the viewer (already debounced after pinch/pan):
        // emit immediately from this frame.
        if self.last_hint_seq != Some(active.seq) {
            return self.emit_tile(frame, active, snapped, hash, now);
        }

        // Same hint seq: check whether pixels inside the crop changed.
        if Some(hash) != self.last_sent_hash {
            let mut out = Vec::new();
            if self.tile_visible {
                self.tile_visible = false;
                let tile_id = self.alloc_tile_id();
                out.push(proto::viewport_tile_clear(active.seq, tile_id));
            }
            if self.pending_hash != Some(hash) {
                self.pending_hash = Some(hash);
                self.dirty_since = Some(now);
            } else if self.can_emit_settled(now) {
                // Capture kept delivering frames (e.g. motion outside the crop),
                // while the pixels inside the crop have been unchanged for >= 180 ms.
                out.extend(self.emit_tile(frame, active, snapped, hash, now));
            }
            return out;
        }

        // Pixels match the last sent hash. If a tile is still visible, cancel any
        // transient dirty state; if we had cleared it (e.g. cursor blinked and
        // reverted before settle), let the settle timer restore the crisp tile.
        if self.tile_visible {
            self.dirty_since = None;
            self.pending_hash = None;
            Vec::new()
        } else if self.dirty_since.is_some() && self.can_emit_settled(now) {
            self.emit_tile(frame, active, snapped, hash, now)
        } else {
            Vec::new()
        }
    }

    /// Process an idle / poll tick (no new captured frame arrived). Handles new
    /// hints on a static screen immediately and emits settled tiles once
    /// `dirty_since` has aged past [`SETTLE_DURATION`] (subject to
    /// [`MIN_SEND_INTERVAL`]).
    pub fn on_idle(
        &mut self,
        last_frame: Option<&Frame>,
        hint: Option<&proto::ViewportHint>,
        zoom_is_full: bool,
        now: Instant,
    ) -> Vec<proto::Envelope> {
        let Some(active) = hint
            .filter(|_| zoom_is_full)
            .and_then(ActiveHint::from_proto)
        else {
            let seq = hint.map(|h| h.seq).or(self.last_hint_seq).unwrap_or(0);
            self.last_hint_seq = hint.map(|h| h.seq);
            return self.clear_if_visible(seq);
        };
        let Some(frame) = last_frame else {
            return Vec::new();
        };
        let Some(snapped) = snap_to_pixels(
            active.x,
            active.y,
            active.w,
            active.h,
            frame.width,
            frame.height,
        ) else {
            return Vec::new();
        };
        let Some(hash) = hash_crop_bgra(frame, snapped) else {
            return Vec::new();
        };

        // New ViewportHint on a static screen → emit immediately from `last_frame`.
        if self.last_hint_seq != Some(active.seq) {
            return self.emit_tile(frame, active, snapped, hash, now);
        }

        // Pixels changed earlier and have now settled.
        if self.dirty_since.is_some() && self.can_emit_settled(now) {
            return self.emit_tile(frame, active, snapped, hash, now);
        }

        Vec::new()
    }

    fn can_emit_settled(&self, now: Instant) -> bool {
        let settled = self
            .dirty_since
            .is_some_and(|since| now.saturating_duration_since(since) >= SETTLE_DURATION);
        let rate_ok = self
            .last_send_at
            .is_none_or(|last| now.saturating_duration_since(last) >= MIN_SEND_INTERVAL);
        settled && rate_ok
    }

    fn emit_tile(
        &mut self,
        frame: &Frame,
        hint: ActiveHint,
        snapped: SnappedRect,
        hash: u64,
        now: Instant,
    ) -> Vec<proto::Envelope> {
        self.last_hint_seq = Some(hint.seq);
        self.dirty_since = None;
        self.pending_hash = None;

        let Some((out_w, out_h)) = self.encode_crop_png(frame, snapped, hint.cap_w, hint.cap_h)
        else {
            return Vec::new();
        };

        // Record the hash even if skipped for size so we don't re-encode the
        // same incompressible static frame every tick.
        self.last_sent_hash = Some(hash);
        self.last_send_at = Some(now);

        if self.png_buf.len() > MAX_PNG_BYTES {
            tracing::debug!(
                bytes = self.png_buf.len(),
                width = out_w,
                height = out_h,
                "viewport tile exceeded size cap; skipping (letting H.264 handle noisy content)"
            );
            return Vec::new();
        }

        let tile_id = self.alloc_tile_id();
        let total_chunks = self.png_buf.len().div_ceil(TILE_CHUNK_BYTES) as u32;
        self.tile_visible = true;
        tracing::debug!(
            tile_id,
            seq = hint.seq,
            width = out_w,
            height = out_h,
            bytes = self.png_buf.len(),
            chunks = total_chunks,
            "viewport tile encoded"
        );

        self.png_buf
            .chunks(TILE_CHUNK_BYTES)
            .enumerate()
            .map(|(idx, chunk)| {
                proto::viewport_tile(
                    snapped.norm_x,
                    snapped.norm_y,
                    snapped.norm_w,
                    snapped.norm_h,
                    out_w,
                    out_h,
                    hint.seq,
                    tile_id,
                    idx as u32,
                    total_chunks,
                    chunk.to_vec(),
                )
            })
            .collect()
    }

    /// Crop `(snapped)` from `frame`, proportionally downscale if larger than
    /// `(cap_w, cap_h)`, convert BGRA → 24-bit RGB, and encode fast lossless
    /// PNG into `self.png_buf`.
    fn encode_crop_png(
        &mut self,
        frame: &Frame,
        snapped: SnappedRect,
        cap_w: u32,
        cap_h: u32,
    ) -> Option<(u32, u32)> {
        let needs_scale = snapped.pw > cap_w || snapped.ph > cap_h;
        let (out_w, out_h) = if needs_scale {
            let scale = f64::min(
                cap_w as f64 / snapped.pw as f64,
                cap_h as f64 / snapped.ph as f64,
            );
            let ow = ((snapped.pw as f64 * scale).round() as u32).clamp(1, cap_w);
            let oh = ((snapped.ph as f64 * scale).round() as u32).clamp(1, cap_h);
            let crop = CropRect {
                x: snapped.norm_x,
                y: snapped.norm_y,
                w: snapped.norm_w,
                h: snapped.norm_h,
            };
            let bgra = self.scaler.crop_scale(
                &frame.data,
                frame.width,
                frame.height,
                frame.bytes_per_row,
                crop,
                ow,
                oh,
            )?;
            bgra_region_to_rgb(bgra, ow * 4, 0, 0, ow, oh, &mut self.rgb_buf)?;
            (ow, oh)
        } else {
            bgra_region_to_rgb(
                &frame.data,
                frame.bytes_per_row,
                snapped.px,
                snapped.py,
                snapped.pw,
                snapped.ph,
                &mut self.rgb_buf,
            )?;
            (snapped.pw, snapped.ph)
        };

        self.png_buf.clear();
        let mut enc = png::Encoder::new(&mut self.png_buf, out_w, out_h);
        enc.set_color(png::ColorType::Rgb);
        enc.set_depth(png::BitDepth::Eight);
        enc.set_compression(png::Compression::Fast);
        enc.set_filter(png::Filter::Sub);
        let mut writer = enc.write_header().ok()?;
        writer.write_image_data(&self.rgb_buf).ok()?;
        writer.finish().ok()?;
        Some((out_w, out_h))
    }
}

/// Convert a BGRA sub-rectangle `(px, py, pw, ph)` into tightly-packed 24-bit
/// RGB bytes (R, G, B order) in `dst`.
fn bgra_region_to_rgb(
    bgra: &[u8],
    stride: u32,
    px: u32,
    py: u32,
    pw: u32,
    ph: u32,
    dst: &mut Vec<u8>,
) -> Option<()> {
    let stride = stride as usize;
    let x_off = (px as usize).checked_mul(4)?;
    let row_bgra = (pw as usize).checked_mul(4)?;
    if x_off.checked_add(row_bgra)? > stride {
        return None;
    }
    let last_end = (py as usize + ph as usize - 1)
        .checked_mul(stride)?
        .checked_add(x_off + row_bgra)?;
    if last_end > bgra.len() {
        return None;
    }

    dst.clear();
    dst.reserve((pw as usize) * (ph as usize) * 3);
    for row in py..(py + ph) {
        let start = row as usize * stride + x_off;
        for px_bytes in bgra[start..start + row_bgra].chunks_exact(4) {
            // BGRA -> RGB
            dst.push(px_bytes[2]);
            dst.push(px_bytes[1]);
            dst.push(px_bytes[0]);
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use rmd_protocol::pb::envelope::Payload;
    use rtci_capture::PixelFormat;

    fn solid_bgra_frame(w: u32, h: u32, b: u8, g: u8, r: u8) -> Frame {
        let mut data = vec![0u8; (w * h * 4) as usize];
        for px in data.chunks_exact_mut(4) {
            px[0] = b;
            px[1] = g;
            px[2] = r;
            px[3] = 255;
        }
        Frame {
            width: w,
            height: h,
            bytes_per_row: w * 4,
            format: PixelFormat::Bgra,
            data: Bytes::from(data),
            capture_ts_micros: 0,
        }
    }

    fn patterned_bgra_frame(w: u32, h: u32, seed: u8) -> Frame {
        let mut data = vec![0u8; (w * h * 4) as usize];
        for y in 0..h {
            for x in 0..w {
                let i = ((y * w + x) * 4) as usize;
                // Crisp UI-like stripes/blocks (compresses cleanly like text/code).
                let stripe = ((x / 8) ^ (y / 8)) & 1;
                data[i] = if stripe == 0 {
                    20
                } else {
                    220u8.wrapping_add(seed)
                };
                data[i + 1] = if stripe == 0 { 30 } else { 200 };
                data[i + 2] = if stripe == 0 { 40 } else { 180 };
                data[i + 3] = 255;
            }
        }
        Frame {
            width: w,
            height: h,
            bytes_per_row: w * 4,
            format: PixelFormat::Bgra,
            data: Bytes::from(data),
            capture_ts_micros: 0,
        }
    }

    fn hint(
        x: f64,
        y: f64,
        w: f64,
        h: f64,
        max_w: u32,
        max_h: u32,
        seq: u64,
    ) -> proto::ViewportHint {
        proto::ViewportHint {
            x,
            y,
            w,
            h,
            max_width: max_w,
            max_height: max_h,
            seq,
        }
    }

    fn reassemble_png(envs: &[proto::Envelope]) -> (proto::ViewportTile, Vec<u8>) {
        assert!(!envs.is_empty(), "expected at least one tile chunk");
        let mut first = None;
        let mut png = Vec::new();
        for (i, env) in envs.iter().enumerate() {
            match env.payload.as_ref().unwrap() {
                Payload::ViewportTile(t) => {
                    assert_eq!(t.chunk_index, i as u32);
                    assert_eq!(t.total_chunks, envs.len() as u32);
                    assert!(t.data.len() <= TILE_CHUNK_BYTES);
                    if first.is_none() {
                        first = Some(t.clone());
                    }
                    png.extend_from_slice(&t.data);
                }
                other => panic!("unexpected payload: {other:?}"),
            }
        }
        (first.unwrap(), png)
    }

    #[test]
    fn snap_to_pixels_aligns_to_exact_pixel_boundaries() {
        let s = snap_to_pixels(0.1001, 0.2501, 0.3002, 0.2003, 1920, 1080).unwrap();
        assert_eq!(s.px, 192); // floor(0.1001 * 1920 = 192.192)
        assert_eq!(s.py, 270); // floor(0.2501 * 1080 = 270.108)
        assert!((s.norm_x - s.px as f64 / 1920.0).abs() < 1e-12);
        assert!((s.norm_y - s.py as f64 / 1080.0).abs() < 1e-12);
        assert!((s.norm_w - s.pw as f64 / 1920.0).abs() < 1e-12);
        assert!((s.norm_h - s.ph as f64 / 1080.0).abs() < 1e-12);
        assert!(s.px + s.pw <= 1920);
        assert!(s.py + s.ph <= 1080);
    }

    #[test]
    fn unzoomed_and_degenerate_hints_are_inactive() {
        assert!(ActiveHint::from_proto(&hint(0.0, 0.0, 0.0, 0.0, 1000, 1000, 1)).is_none());
        assert!(ActiveHint::from_proto(&hint(0.0, 0.0, 1.0, 1.0, 1000, 1000, 1)).is_none());
        assert!(ActiveHint::from_proto(&hint(0.0, 0.0, 0.96, 0.96, 1000, 1000, 1)).is_none());
        assert!(ActiveHint::from_proto(&hint(f64::NAN, 0.0, 0.5, 0.5, 1000, 1000, 1)).is_none());
        // Narrow in one axis (e.g. 0.96 x 0.40) IS zoomed.
        assert!(ActiveHint::from_proto(&hint(0.0, 0.2, 0.96, 0.40, 1000, 1000, 1)).is_some());
    }

    #[test]
    fn new_hint_emits_lossless_png_with_exact_rgb_pixels() {
        let mut r = ViewportRefiner::new();
        let frame = solid_bgra_frame(200, 100, 0x11, 0x22, 0x33); // B=11, G=22, R=33
        let h = hint(0.25, 0.50, 0.50, 0.50, 1600, 1600, 1);
        let t0 = Instant::now();

        let envs = r.on_idle(Some(&frame), Some(&h), true, t0);
        let (meta, png_bytes) = reassemble_png(&envs);
        assert_eq!(meta.width, 100);
        assert_eq!(meta.height, 50);
        assert_eq!(meta.seq, 1);
        assert!((meta.x - 0.25).abs() < 1e-9);
        assert!((meta.y - 0.50).abs() < 1e-9);
        assert!((meta.w - 0.50).abs() < 1e-9);
        assert!((meta.h - 0.50).abs() < 1e-9);

        // Decode PNG and verify exact lossless RGB color (no 4:2:0 loss!).
        let decoder = png::Decoder::new(std::io::Cursor::new(&png_bytes));
        let mut reader = decoder.read_info().unwrap();
        let mut decoded = vec![0; reader.output_buffer_size().unwrap()];
        let info = reader.next_frame(&mut decoded).unwrap();
        assert_eq!((info.width, info.height), (100, 50));
        assert_eq!(info.color_type, png::ColorType::Rgb);
        assert_eq!(&decoded[0..3], &[0x33, 0x22, 0x11]); // R, G, B
    }

    #[test]
    fn motion_clears_immediately_then_re_emits_after_settle_and_rate_limit() {
        let mut r = ViewportRefiner::new();
        let f1 = patterned_bgra_frame(400, 300, 0);
        let f2 = patterned_bgra_frame(400, 300, 17);
        let h = hint(0.1, 0.1, 0.5, 0.5, 1600, 1600, 5);
        let t0 = Instant::now();

        // Initial hint emits immediately.
        let out = r.on_frame(&f1, Some(&h), true, t0);
        assert!(!out.is_empty());

        // 50 ms later: pixels change → immediate CLEAR (total_chunks == 0).
        let t1 = t0 + Duration::from_millis(50);
        let out = r.on_frame(&f2, Some(&h), true, t1);
        assert_eq!(out.len(), 1);
        match out[0].payload.as_ref().unwrap() {
            Payload::ViewportTile(t) => {
                assert_eq!(t.total_chunks, 0, "expected CLEAR on motion");
                assert_eq!(t.seq, 5);
            }
            other => panic!("unexpected payload: {other:?}"),
        }

        // 150 ms after change (< 180 ms settle): nothing yet.
        let t2 = t1 + Duration::from_millis(150);
        assert!(r.on_idle(Some(&f2), Some(&h), true, t2).is_empty());

        // 185 ms after change (235 ms after t0, < 250 ms min send interval): rate-limited.
        let t3 = t1 + Duration::from_millis(185);
        assert!(r.on_idle(Some(&f2), Some(&h), true, t3).is_empty());

        // 210 ms after change (260 ms after t0, >= 250 ms min send interval): emits crisp tile!
        let t4 = t1 + Duration::from_millis(210);
        let out = r.on_idle(Some(&f2), Some(&h), true, t4);
        let (meta, _) = reassemble_png(&out);
        assert_eq!(meta.seq, 5);

        // Subsequent idle tick with no further change emits nothing.
        assert!(
            r.on_idle(Some(&f2), Some(&h), true, t4 + Duration::from_secs(1))
                .is_empty()
        );
    }

    #[test]
    fn downscales_proportionally_to_viewer_cap() {
        let mut r = ViewportRefiner::new();
        let frame = patterned_bgra_frame(1600, 800, 1);
        // Crop is 800x400 (2:1), viewer requests max 200x200 → scales to 200x100.
        let h = hint(0.0, 0.0, 0.5, 0.5, 200, 200, 3);
        let out = r.on_idle(Some(&frame), Some(&h), true, Instant::now());
        let (meta, _) = reassemble_png(&out);
        assert_eq!((meta.width, meta.height), (200, 100));
    }

    #[test]
    fn server_zoom_suppresses_and_clears_active_tile() {
        let mut r = ViewportRefiner::new();
        let frame = patterned_bgra_frame(400, 300, 2);
        let h = hint(0.1, 0.1, 0.4, 0.4, 1600, 1600, 9);
        let t0 = Instant::now();

        let out = r.on_frame(&frame, Some(&h), true, t0);
        assert!(!out.is_empty());

        // Server-side SetZoom becomes non-full → emits CLEAR and stays inactive.
        let out = r.on_frame(&frame, Some(&h), false, t0 + Duration::from_millis(10));
        assert_eq!(out.len(), 1);
        assert!(matches!(
            out[0].payload.as_ref().unwrap(),
            Payload::ViewportTile(t) if t.total_chunks == 0
        ));
        assert!(
            r.on_idle(Some(&frame), Some(&h), false, t0 + Duration::from_secs(1))
                .is_empty()
        );
    }

    #[test]
    fn incompressible_noisy_crop_exceeding_cap_is_skipped() {
        let mut r = ViewportRefiner::new();
        // 1000x800 pseudo-random BGRA noise (~2.4 MB RGB) cannot compress under 512 KiB.
        let (w, h) = (1000u32, 800u32);
        let mut data = vec![0u8; (w * h * 4) as usize];
        let mut s: u64 = 0x1234_5678_9abc_def0;
        for b in data.iter_mut() {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            *b = s as u8;
        }
        let frame = Frame {
            width: w,
            height: h,
            bytes_per_row: w * 4,
            format: PixelFormat::Bgra,
            data: Bytes::from(data),
            capture_ts_micros: 0,
        };
        let vh = hint(0.0, 0.0, 0.90, 0.90, 1600, 1600, 1);
        let out = r.on_idle(Some(&frame), Some(&vh), true, Instant::now());
        assert!(out.is_empty(), "noisy >512 KiB PNG must be skipped");
    }
}
