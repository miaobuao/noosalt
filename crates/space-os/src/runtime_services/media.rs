//! Unsalted content digest (`ContentDigest`) and stateless zero-decompression raster media
//! inspection, metadata stripping, and bounded FS reading primitives.
//!
//! Security properties:
//! - `ContentDigest::Blake3` uses standard unsalted `blake3::hash(raw_bytes)`, physically
//!   distinct in the type system from domain-separated kernel `ContentHash`.
//! - Pure raster allowlist (`image/webp`, static `image/png` with explicit `acTL` APNG rejection,
//!   `image/jpeg`, `image/gif`); hard-rejects `image/svg+xml` and all non-raster formats.
//! - Four-dimensional bomb guard (`max_bytes`, `max_width`, `max_height`, `max_frames`,
//!   `max_total_pixels`) enforced purely from bounded header/chunk traversal with zero pixel
//!   decompression and overflow-checked arithmetic.
//! - Privacy metadata stripping removes EXIF, XMP, and text/comment chunks while preserving
//!   GIF animation looping extensions (`NETSCAPE2.0` / `ANIMEXTS1.0`) and valid color profiles.

use std::fmt;

use base64::Engine;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use space_fs::{FsError, FsNodeKind, FsPath};

use super::error::{ClientError, ClientErrorCode};
use super::process::ProcessManager;

/// Standard unsalted content digest (`blake3:<64-lowercase-hex>`).
///
/// Kept physically distinct from domain-separated kernel `ContentHash` so media integrity
/// references never mix salted internal hashes with standard unsalted BLAKE3 digests.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ContentDigest {
    Blake3([u8; 32]),
}

impl ContentDigest {
    pub const PREFIX_BLAKE3: &'static str = "blake3:";

    pub fn blake3_hash(bytes: &[u8]) -> Self {
        Self::Blake3(*blake3::hash(bytes).as_bytes())
    }

    pub const fn alg_name(self) -> &'static str {
        match self {
            Self::Blake3(_) => "blake3",
        }
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        match self {
            Self::Blake3(bytes) => bytes,
        }
    }

    pub fn hex_digest(self) -> String {
        hex::encode(self.as_bytes())
    }

    pub fn to_canonical_string(self) -> String {
        format!("{}:{}", self.alg_name(), self.hex_digest())
    }

    pub fn parse(raw: &str) -> Result<Self, MediaError> {
        let Some(hex_part) = raw.strip_prefix(Self::PREFIX_BLAKE3) else {
            return Err(MediaError::InvalidDigest);
        };
        if hex_part.len() != 64
            || !hex_part
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(MediaError::InvalidDigest);
        }
        let decoded = hex::decode(hex_part).map_err(|_| MediaError::InvalidDigest)?;
        let bytes: [u8; 32] = decoded.try_into().map_err(|_| MediaError::InvalidDigest)?;
        Ok(Self::Blake3(bytes))
    }
}

impl fmt::Display for ContentDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_canonical_string())
    }
}

impl Serialize for ContentDigest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_canonical_string())
    }
}

impl<'de> Deserialize<'de> for ContentDigest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(|_| {
            serde::de::Error::custom(
                "invalid content digest (expected 'blake3:<64-lowercase-hex>')",
            )
        })
    }
}

/// Authoritative raster image MIME types accepted by safe media primitives.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub enum SafeRasterMime {
    #[serde(rename = "image/webp")]
    Webp,
    #[serde(rename = "image/png")]
    Png,
    #[serde(rename = "image/jpeg")]
    Jpeg,
    #[serde(rename = "image/gif")]
    Gif,
}

impl SafeRasterMime {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Webp => "image/webp",
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::Gif => "image/gif",
        }
    }

    pub const fn extension(self) -> &'static str {
        match self {
            Self::Webp => "webp",
            Self::Png => "png",
            Self::Jpeg => "jpg",
            Self::Gif => "gif",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "image/webp" => Some(Self::Webp),
            "image/png" => Some(Self::Png),
            "image/jpeg" => Some(Self::Jpeg),
            "image/gif" => Some(Self::Gif),
            _ => None,
        }
    }
}

impl fmt::Display for SafeRasterMime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Four-dimensional resource limits for safe raster image validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct SafeImageBounds {
    pub max_bytes: u64,
    pub max_width: u32,
    pub max_height: u32,
    pub max_frames: u32,
    #[serde(alias = "maxPixels")]
    pub max_total_pixels: u64,
}

impl Default for SafeImageBounds {
    fn default() -> Self {
        Self::AVATAR_DEFAULT
    }
}

impl SafeImageBounds {
    /// Strict icon limits (app & Space raster icons: PNG, JPEG, WebP, GIF):
    /// <= 256 KiB, 1..=512 px per side, <= 120 frames, <= 32M total pixels.
    pub const ICON_DEFAULT: Self = Self {
        max_bytes: 256 * 1024,
        max_width: 512,
        max_height: 512,
        max_frames: 120,
        max_total_pixels: 33_554_432,
    };

    /// Strict avatar limits: <= 512 KiB, 1..=512 px per side, <= 120 frames, <= 32M total pixels.
    pub const AVATAR_DEFAULT: Self = Self {
        max_bytes: 512 * 1024,
        max_width: 512,
        max_height: 512,
        max_frames: 120,
        max_total_pixels: 33_554_432,
    };

    /// General inline image attachment limits: <= 16 MiB, <= 8192 px per side, <= 240 frames.
    pub const ATTACHMENT_DEFAULT: Self = Self {
        max_bytes: 16 * 1024 * 1024,
        max_width: 8192,
        max_height: 8192,
        max_frames: 240,
        max_total_pixels: 134_217_728,
    };

    /// Absolute hard ceiling enforced even when callers request custom bounds.
    pub const HARD_MAX: Self = Self {
        max_bytes: 32 * 1024 * 1024,
        max_width: 16_384,
        max_height: 16_384,
        max_frames: 300,
        max_total_pixels: 268_435_456,
    };

    /// Clamps caller-supplied bounds against [`Self::HARD_MAX`] so untrusted callers cannot disable
    /// kernel memory or pixel-budget caps.
    pub const fn clamped(self) -> Self {
        const fn min_u64(a: u64, b: u64) -> u64 {
            if a < b { a } else { b }
        }
        const fn min_u32(a: u32, b: u32) -> u32 {
            if a < b { a } else { b }
        }
        Self {
            max_bytes: min_u64(self.max_bytes, Self::HARD_MAX.max_bytes),
            max_width: min_u32(self.max_width, Self::HARD_MAX.max_width),
            max_height: min_u32(self.max_height, Self::HARD_MAX.max_height),
            max_frames: min_u32(self.max_frames, Self::HARD_MAX.max_frames),
            max_total_pixels: min_u64(self.max_total_pixels, Self::HARD_MAX.max_total_pixels),
        }
    }

    pub const fn validate_dimensions(
        self,
        size_bytes: u64,
        width: u32,
        height: u32,
        frames: u32,
    ) -> Result<(), MediaError> {
        if size_bytes == 0 || size_bytes > self.max_bytes {
            return Err(MediaError::ByteLimitExceeded);
        }
        if width == 0 || height == 0 || width > self.max_width || height > self.max_height {
            return Err(MediaError::DimensionLimitExceeded);
        }
        if frames == 0 || frames > self.max_frames {
            return Err(MediaError::FrameLimitExceeded);
        }
        let Some(frame_pixels) = (width as u64).checked_mul(height as u64) else {
            return Err(MediaError::PixelBudgetExceeded);
        };
        let Some(total_pixels) = frame_pixels.checked_mul(frames as u64) else {
            return Err(MediaError::PixelBudgetExceeded);
        };
        if total_pixels > self.max_total_pixels {
            return Err(MediaError::PixelBudgetExceeded);
        }
        Ok(())
    }
}

/// Structured media validation failure taxonomy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MediaError {
    InvalidDigest,
    UnsupportedFormat,
    UnsupportedAnimatedPng,
    MalformedContainer,
    ByteLimitExceeded,
    DimensionLimitExceeded,
    FrameLimitExceeded,
    PixelBudgetExceeded,
}

impl fmt::Display for MediaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDigest => f.write_str("invalid content digest"),
            Self::UnsupportedFormat => {
                f.write_str("unsupported media format (allowed: webp, static png, jpeg, gif)")
            }
            Self::UnsupportedAnimatedPng => {
                f.write_str("animated PNG (APNG acTL) is not allowed; use animated WebP or GIF")
            }
            Self::MalformedContainer => f.write_str("malformed raster image container"),
            Self::ByteLimitExceeded => f.write_str("image exceeds byte size limit"),
            Self::DimensionLimitExceeded => f.write_str("image exceeds width/height limit"),
            Self::FrameLimitExceeded => f.write_str("animated image exceeds frame count limit"),
            Self::PixelBudgetExceeded => {
                f.write_str("image exceeds cumulative width*height*frames pixel budget")
            }
        }
    }
}

impl From<MediaError> for ClientError {
    fn from(err: MediaError) -> Self {
        ClientError::invalid_input(err.to_string())
    }
}

/// Allocation-free parsed raster image header metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ParsedRasterHeader {
    pub mime: SafeRasterMime,
    pub width: u32,
    pub height: u32,
    pub frames: u32,
    pub animated: bool,
}

/// Authoritative metadata returned by `inspect_raster`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SafeRasterMeta {
    pub mime: SafeRasterMime,
    pub digest: ContentDigest,
    pub width: u32,
    pub height: u32,
    pub size_bytes: u64,
    pub frames: u32,
    pub animated: bool,
}

/// Validated (and optionally sanitized) raster image payload with authoritative metadata.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SafeRasterImage {
    #[serde(skip_serializing)]
    pub bytes: Vec<u8>,
    pub mime: SafeRasterMime,
    pub digest: ContentDigest,
    pub width: u32,
    pub height: u32,
    pub size_bytes: u64,
    pub frames: u32,
    pub animated: bool,
    pub creator_user_hex: Option<String>,
}

const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
const MAX_CONTAINER_CHUNKS: usize = 65_536;

fn read_u16_be(bytes: &[u8], offset: usize) -> Option<u16> {
    let b0 = *bytes.get(offset)?;
    let b1 = *bytes.get(offset.checked_add(1)?)?;
    Some(u16::from_be_bytes([b0, b1]))
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let b0 = *bytes.get(offset)?;
    let b1 = *bytes.get(offset.checked_add(1)?)?;
    Some(u16::from_le_bytes([b0, b1]))
}

fn read_u24_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let b0 = *bytes.get(offset)?;
    let b1 = *bytes.get(offset.checked_add(1)?)?;
    let b2 = *bytes.get(offset.checked_add(2)?)?;
    Some(u32::from(b0) | (u32::from(b1) << 8) | (u32::from(b2) << 16))
}

fn read_u32_be(bytes: &[u8], offset: usize) -> Option<u32> {
    let b0 = *bytes.get(offset)?;
    let b1 = *bytes.get(offset.checked_add(1)?)?;
    let b2 = *bytes.get(offset.checked_add(2)?)?;
    let b3 = *bytes.get(offset.checked_add(3)?)?;
    Some(u32::from_be_bytes([b0, b1, b2, b3]))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let b0 = *bytes.get(offset)?;
    let b1 = *bytes.get(offset.checked_add(1)?)?;
    let b2 = *bytes.get(offset.checked_add(2)?)?;
    let b3 = *bytes.get(offset.checked_add(3)?)?;
    Some(u32::from_le_bytes([b0, b1, b2, b3]))
}

fn read_fourcc(bytes: &[u8], offset: usize) -> Option<[u8; 4]> {
    let b0 = *bytes.get(offset)?;
    let b1 = *bytes.get(offset.checked_add(1)?)?;
    let b2 = *bytes.get(offset.checked_add(2)?)?;
    let b3 = *bytes.get(offset.checked_add(3)?)?;
    Some([b0, b1, b2, b3])
}

/// Zero-allocation PNG header parser. Strictly rejects APNG (`acTL`) chunks and malformed layouts.
pub fn parse_png_header(bytes: &[u8]) -> Result<ParsedRasterHeader, MediaError> {
    if bytes.len() < PNG_SIG.len() || &bytes[..8] != PNG_SIG {
        return Err(MediaError::UnsupportedFormat);
    }
    let mut pos: usize = 8;
    let mut width: u32 = 0;
    let mut height: u32 = 0;
    let mut seen_ihdr = false;
    let mut seen_idat = false;
    let mut seen_iend = false;
    let mut chunks = 0usize;

    while pos < bytes.len() {
        chunks = chunks.saturating_add(1);
        if chunks > MAX_CONTAINER_CHUNKS {
            return Err(MediaError::MalformedContainer);
        }
        let Some(chunk_len_u32) = read_u32_be(bytes, pos) else {
            return Err(MediaError::MalformedContainer);
        };
        let Some(chunk_type) = read_fourcc(bytes, pos.checked_add(4).unwrap_or(bytes.len())) else {
            return Err(MediaError::MalformedContainer);
        };
        let Ok(chunk_len) = usize::try_from(chunk_len_u32) else {
            return Err(MediaError::MalformedContainer);
        };
        let Some(data_start) = pos.checked_add(8) else {
            return Err(MediaError::MalformedContainer);
        };
        let Some(data_end) = data_start.checked_add(chunk_len) else {
            return Err(MediaError::MalformedContainer);
        };
        let Some(next_pos) = data_end.checked_add(4) else {
            return Err(MediaError::MalformedContainer);
        };
        if next_pos > bytes.len() {
            return Err(MediaError::MalformedContainer);
        }

        if !seen_ihdr {
            if &chunk_type != b"IHDR" || chunk_len != 13 {
                return Err(MediaError::MalformedContainer);
            }
            let Some(w) = read_u32_be(bytes, data_start) else {
                return Err(MediaError::MalformedContainer);
            };
            let Some(h) = read_u32_be(bytes, data_start.checked_add(4).unwrap_or(bytes.len()))
            else {
                return Err(MediaError::MalformedContainer);
            };
            if w == 0 || h == 0 {
                return Err(MediaError::DimensionLimitExceeded);
            }
            width = w;
            height = h;
            seen_ihdr = true;
        } else if &chunk_type == b"IHDR" {
            return Err(MediaError::MalformedContainer);
        }

        if &chunk_type == b"acTL" {
            return Err(MediaError::UnsupportedAnimatedPng);
        }
        if &chunk_type == b"IDAT" {
            seen_idat = true;
        }
        pos = next_pos;
        if &chunk_type == b"IEND" {
            if chunk_len != 0 {
                return Err(MediaError::MalformedContainer);
            }
            seen_iend = true;
            break;
        }
    }

    if !seen_ihdr || !seen_idat || !seen_iend {
        return Err(MediaError::MalformedContainer);
    }

    Ok(ParsedRasterHeader {
        mime: SafeRasterMime::Png,
        width,
        height,
        frames: 1,
        animated: false,
    })
}

fn is_jpeg_sof_marker(marker: u8) -> bool {
    matches!(
        marker,
        0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF
    )
}

/// Zero-allocation JPEG header parser. Skips `APP1` segments cleanly so EXIF thumbnails never
/// spoof primary image dimensions.
pub fn parse_jpeg_header(bytes: &[u8]) -> Result<ParsedRasterHeader, MediaError> {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return Err(MediaError::UnsupportedFormat);
    }
    let mut pos: usize = 2;
    let mut width: u32 = 0;
    let mut height: u32 = 0;
    let mut seen_sof = false;
    let mut seen_sos = false;
    let mut segments = 0usize;

    let mut in_marker_prefix = false;
    while pos < bytes.len() {
        segments = segments.saturating_add(1);
        if segments > MAX_CONTAINER_CHUNKS {
            return Err(MediaError::MalformedContainer);
        }
        let b = bytes[pos];
        pos = pos.saturating_add(1);
        if !in_marker_prefix {
            if b != 0xFF {
                return Err(MediaError::MalformedContainer);
            }
            in_marker_prefix = true;
            continue;
        }
        if b == 0xFF {
            continue;
        }
        in_marker_prefix = false;
        let marker = b;

        if marker == 0x00 {
            return Err(MediaError::MalformedContainer);
        }
        if marker == 0xD9 {
            break;
        }
        if marker == 0x01 || (0xD0..=0xD8).contains(&marker) {
            continue;
        }
        let Some(seg_len_u16) = read_u16_be(bytes, pos) else {
            return Err(MediaError::MalformedContainer);
        };
        let seg_len = usize::from(seg_len_u16);
        if seg_len < 2 {
            return Err(MediaError::MalformedContainer);
        }
        let Some(next_pos) = pos.checked_add(seg_len) else {
            return Err(MediaError::MalformedContainer);
        };
        if next_pos > bytes.len() {
            return Err(MediaError::MalformedContainer);
        }

        if is_jpeg_sof_marker(marker) {
            if seg_len < 7 {
                return Err(MediaError::MalformedContainer);
            }
            let Some(h) = read_u16_be(bytes, pos.checked_add(3).unwrap_or(bytes.len())) else {
                return Err(MediaError::MalformedContainer);
            };
            let Some(w) = read_u16_be(bytes, pos.checked_add(5).unwrap_or(bytes.len())) else {
                return Err(MediaError::MalformedContainer);
            };
            if w == 0 || h == 0 {
                return Err(MediaError::DimensionLimitExceeded);
            }
            width = u32::from(w);
            height = u32::from(h);
            seen_sof = true;
        } else if marker == 0xDA {
            seen_sos = true;
            break;
        }

        pos = next_pos;
    }

    if !seen_sof || !seen_sos || width == 0 || height == 0 {
        return Err(MediaError::MalformedContainer);
    }

    Ok(ParsedRasterHeader {
        mime: SafeRasterMime::Jpeg,
        width,
        height,
        frames: 1,
        animated: false,
    })
}

fn skip_gif_subblocks(bytes: &[u8], mut pos: usize) -> Result<usize, MediaError> {
    let mut subblocks = 0usize;
    loop {
        subblocks = subblocks.saturating_add(1);
        if subblocks > MAX_CONTAINER_CHUNKS {
            return Err(MediaError::MalformedContainer);
        }
        let Some(&sub_len) = bytes.get(pos) else {
            return Err(MediaError::MalformedContainer);
        };
        pos = pos.checked_add(1).ok_or(MediaError::MalformedContainer)?;
        if sub_len == 0 {
            return Ok(pos);
        }
        pos = pos
            .checked_add(usize::from(sub_len))
            .ok_or(MediaError::MalformedContainer)?;
        if pos > bytes.len() {
            return Err(MediaError::MalformedContainer);
        }
    }
}

/// Zero-allocation GIF87a/GIF89a header and frame counter with fail-fast frame cap.
pub fn parse_gif_header(bytes: &[u8], max_frames: u32) -> Result<ParsedRasterHeader, MediaError> {
    if bytes.len() < 13 || (&bytes[..6] != b"GIF87a" && &bytes[..6] != b"GIF89a") {
        return Err(MediaError::UnsupportedFormat);
    }
    if max_frames == 0 {
        return Err(MediaError::FrameLimitExceeded);
    }
    let Some(lsd_w) = read_u16_le(bytes, 6) else {
        return Err(MediaError::MalformedContainer);
    };
    let Some(lsd_h) = read_u16_le(bytes, 8) else {
        return Err(MediaError::MalformedContainer);
    };
    let packed = bytes[10];
    let mut pos: usize = 13;
    if (packed & 0x80) != 0 {
        let gct_entries = 1usize << (usize::from(packed & 0x07) + 1);
        let Some(gct_bytes) = gct_entries.checked_mul(3) else {
            return Err(MediaError::MalformedContainer);
        };
        let Some(after_gct) = pos.checked_add(gct_bytes) else {
            return Err(MediaError::MalformedContainer);
        };
        if after_gct > bytes.len() {
            return Err(MediaError::MalformedContainer);
        }
        pos = after_gct;
    }

    let mut max_w = u32::from(lsd_w);
    let mut max_h = u32::from(lsd_h);
    let mut frames: u32 = 0;
    let mut seen_trailer = false;
    let mut in_subblocks = false;
    let mut steps = 0usize;

    while pos < bytes.len() {
        steps = steps.saturating_add(1);
        if steps > MAX_CONTAINER_CHUNKS {
            return Err(MediaError::MalformedContainer);
        }
        if in_subblocks {
            let sub_len = bytes[pos];
            pos = pos.checked_add(1).ok_or(MediaError::MalformedContainer)?;
            if sub_len == 0 {
                in_subblocks = false;
            } else {
                pos = pos
                    .checked_add(usize::from(sub_len))
                    .ok_or(MediaError::MalformedContainer)?;
                if pos > bytes.len() {
                    return Err(MediaError::MalformedContainer);
                }
            }
            continue;
        }
        match bytes[pos] {
            0x3B => {
                seen_trailer = true;
                break;
            }
            0x2C => {
                let Some(desc_end) = pos.checked_add(10) else {
                    return Err(MediaError::MalformedContainer);
                };
                if desc_end > bytes.len() {
                    return Err(MediaError::MalformedContainer);
                }
                let Some(left) = read_u16_le(bytes, pos + 1) else {
                    return Err(MediaError::MalformedContainer);
                };
                let Some(top) = read_u16_le(bytes, pos + 3) else {
                    return Err(MediaError::MalformedContainer);
                };
                let Some(fw) = read_u16_le(bytes, pos + 5) else {
                    return Err(MediaError::MalformedContainer);
                };
                let Some(fh) = read_u16_le(bytes, pos + 7) else {
                    return Err(MediaError::MalformedContainer);
                };
                let img_packed = bytes[pos + 9];
                if fw == 0 || fh == 0 {
                    return Err(MediaError::DimensionLimitExceeded);
                }
                let frame_right = u32::from(left)
                    .checked_add(u32::from(fw))
                    .ok_or(MediaError::DimensionLimitExceeded)?;
                let frame_bottom = u32::from(top)
                    .checked_add(u32::from(fh))
                    .ok_or(MediaError::DimensionLimitExceeded)?;
                if frame_right > max_w {
                    max_w = frame_right;
                }
                if frame_bottom > max_h {
                    max_h = frame_bottom;
                }

                frames = frames
                    .checked_add(1)
                    .ok_or(MediaError::FrameLimitExceeded)?;
                if frames > max_frames {
                    return Err(MediaError::FrameLimitExceeded);
                }

                pos = desc_end;
                if (img_packed & 0x80) != 0 {
                    let lct_entries = 1usize << (usize::from(img_packed & 0x07) + 1);
                    let Some(lct_bytes) = lct_entries.checked_mul(3) else {
                        return Err(MediaError::MalformedContainer);
                    };
                    let Some(after_lct) = pos.checked_add(lct_bytes) else {
                        return Err(MediaError::MalformedContainer);
                    };
                    if after_lct > bytes.len() {
                        return Err(MediaError::MalformedContainer);
                    }
                    pos = after_lct;
                }
                // 1-byte LZW minimum code size + image data sub-blocks.
                pos = pos.checked_add(1).ok_or(MediaError::MalformedContainer)?;
                if pos > bytes.len() {
                    return Err(MediaError::MalformedContainer);
                }
                in_subblocks = true;
            }
            0x21 => {
                let Some(after_ext_hdr) = pos.checked_add(2) else {
                    return Err(MediaError::MalformedContainer);
                };
                if after_ext_hdr > bytes.len() {
                    return Err(MediaError::MalformedContainer);
                }
                pos = after_ext_hdr;
                in_subblocks = true;
            }
            _ => return Err(MediaError::MalformedContainer),
        }
    }

    if in_subblocks || !seen_trailer || frames == 0 || max_w == 0 || max_h == 0 {
        return Err(MediaError::MalformedContainer);
    }

    Ok(ParsedRasterHeader {
        mime: SafeRasterMime::Gif,
        width: max_w,
        height: max_h,
        frames,
        animated: frames > 1,
    })
}

/// Zero-allocation WebP (`VP8 `, `VP8L`, `VP8X` + `ANMF`) header and frame counter.
pub fn parse_webp_header(bytes: &[u8], max_frames: u32) -> Result<ParsedRasterHeader, MediaError> {
    if bytes.len() < 12 || &bytes[..4] != b"RIFF" || &bytes[8..12] != b"WEBP" {
        return Err(MediaError::UnsupportedFormat);
    }
    if max_frames == 0 {
        return Err(MediaError::FrameLimitExceeded);
    }
    let Some(riff_size_u32) = read_u32_le(bytes, 4) else {
        return Err(MediaError::MalformedContainer);
    };
    if riff_size_u32 < 4 {
        return Err(MediaError::MalformedContainer);
    }
    let Ok(riff_size) = usize::try_from(riff_size_u32) else {
        return Err(MediaError::MalformedContainer);
    };
    let Some(riff_end) = 8usize.checked_add(riff_size) else {
        return Err(MediaError::MalformedContainer);
    };
    if riff_end > bytes.len() {
        return Err(MediaError::MalformedContainer);
    }

    let mut pos: usize = 12;
    let mut canvas_w: u32 = 0;
    let mut canvas_h: u32 = 0;
    let mut max_frame_w: u32 = 0;
    let mut max_frame_h: u32 = 0;
    let mut has_vp8x = false;
    let mut has_anim_flag = false;
    let mut has_static_image = false;
    let mut anmf_frames: u32 = 0;
    let mut chunks = 0usize;

    while pos < riff_end {
        chunks = chunks.saturating_add(1);
        if chunks > MAX_CONTAINER_CHUNKS {
            return Err(MediaError::MalformedContainer);
        }
        let Some(fourcc) = read_fourcc(bytes, pos) else {
            return Err(MediaError::MalformedContainer);
        };
        let Some(chunk_size_u32) = read_u32_le(bytes, pos.checked_add(4).unwrap_or(riff_end))
        else {
            return Err(MediaError::MalformedContainer);
        };
        let Ok(chunk_size) = usize::try_from(chunk_size_u32) else {
            return Err(MediaError::MalformedContainer);
        };
        let Some(payload_start) = pos.checked_add(8) else {
            return Err(MediaError::MalformedContainer);
        };
        let Some(payload_end) = payload_start.checked_add(chunk_size) else {
            return Err(MediaError::MalformedContainer);
        };
        let padded_size = chunk_size
            .checked_add(chunk_size & 1)
            .ok_or(MediaError::MalformedContainer)?;
        let Some(next_pos) = payload_start.checked_add(padded_size) else {
            return Err(MediaError::MalformedContainer);
        };
        if payload_end > riff_end || next_pos > riff_end {
            return Err(MediaError::MalformedContainer);
        }

        match &fourcc {
            b"VP8 " => {
                if chunk_size < 10 {
                    return Err(MediaError::MalformedContainer);
                }
                // Keyframe bit (bit 0 == 0) + 3-byte VP8 frame start code 0x9D 0x01 0x2A.
                let tag0 = bytes[payload_start];
                if (tag0 & 0x01) != 0
                    || bytes[payload_start + 3] != 0x9D
                    || bytes[payload_start + 4] != 0x01
                    || bytes[payload_start + 5] != 0x2A
                {
                    return Err(MediaError::MalformedContainer);
                }
                let Some(raw_w) = read_u16_le(bytes, payload_start + 6) else {
                    return Err(MediaError::MalformedContainer);
                };
                let Some(raw_h) = read_u16_le(bytes, payload_start + 8) else {
                    return Err(MediaError::MalformedContainer);
                };
                let w = u32::from(raw_w & 0x3FFF);
                let h = u32::from(raw_h & 0x3FFF);
                if w == 0 || h == 0 {
                    return Err(MediaError::DimensionLimitExceeded);
                }
                if !has_vp8x {
                    canvas_w = w;
                    canvas_h = h;
                } else {
                    max_frame_w = max_frame_w.max(w);
                    max_frame_h = max_frame_h.max(h);
                }
                has_static_image = true;
            }
            b"VP8L" => {
                if chunk_size < 5 || bytes[payload_start] != 0x2F {
                    return Err(MediaError::MalformedContainer);
                }
                let Some(bits) = read_u32_le(bytes, payload_start + 1) else {
                    return Err(MediaError::MalformedContainer);
                };
                let w = (bits & 0x3FFF).saturating_add(1);
                let h = ((bits >> 14) & 0x3FFF).saturating_add(1);
                if !has_vp8x {
                    canvas_w = w;
                    canvas_h = h;
                } else {
                    max_frame_w = max_frame_w.max(w);
                    max_frame_h = max_frame_h.max(h);
                }
                has_static_image = true;
            }
            b"VP8X" => {
                if has_vp8x || chunk_size != 10 {
                    return Err(MediaError::MalformedContainer);
                }
                let flags = bytes[payload_start];
                has_anim_flag = (flags & 0x02) != 0;
                let Some(w_minus_1) = read_u24_le(bytes, payload_start + 4) else {
                    return Err(MediaError::MalformedContainer);
                };
                let Some(h_minus_1) = read_u24_le(bytes, payload_start + 7) else {
                    return Err(MediaError::MalformedContainer);
                };
                canvas_w = w_minus_1
                    .checked_add(1)
                    .ok_or(MediaError::DimensionLimitExceeded)?;
                canvas_h = h_minus_1
                    .checked_add(1)
                    .ok_or(MediaError::DimensionLimitExceeded)?;
                has_vp8x = true;
            }
            b"ANMF" => {
                if chunk_size < 16 {
                    return Err(MediaError::MalformedContainer);
                }
                let Some(fx_half) = read_u24_le(bytes, payload_start) else {
                    return Err(MediaError::MalformedContainer);
                };
                let Some(fy_half) = read_u24_le(bytes, payload_start + 3) else {
                    return Err(MediaError::MalformedContainer);
                };
                let Some(fw_minus_1) = read_u24_le(bytes, payload_start + 6) else {
                    return Err(MediaError::MalformedContainer);
                };
                let Some(fh_minus_1) = read_u24_le(bytes, payload_start + 9) else {
                    return Err(MediaError::MalformedContainer);
                };
                let fx = fx_half
                    .checked_mul(2)
                    .ok_or(MediaError::DimensionLimitExceeded)?;
                let fy = fy_half
                    .checked_mul(2)
                    .ok_or(MediaError::DimensionLimitExceeded)?;
                let fw = fw_minus_1
                    .checked_add(1)
                    .ok_or(MediaError::DimensionLimitExceeded)?;
                let fh = fh_minus_1
                    .checked_add(1)
                    .ok_or(MediaError::DimensionLimitExceeded)?;
                let right = fx
                    .checked_add(fw)
                    .ok_or(MediaError::DimensionLimitExceeded)?;
                let bottom = fy
                    .checked_add(fh)
                    .ok_or(MediaError::DimensionLimitExceeded)?;
                max_frame_w = max_frame_w.max(right);
                max_frame_h = max_frame_h.max(bottom);

                anmf_frames = anmf_frames
                    .checked_add(1)
                    .ok_or(MediaError::FrameLimitExceeded)?;
                if anmf_frames > max_frames {
                    return Err(MediaError::FrameLimitExceeded);
                }
            }
            _ => {}
        }

        pos = next_pos;
    }

    if canvas_w == 0 || canvas_h == 0 {
        return Err(MediaError::MalformedContainer);
    }
    if has_anim_flag && anmf_frames == 0 {
        return Err(MediaError::MalformedContainer);
    }
    if !has_static_image && anmf_frames == 0 {
        return Err(MediaError::MalformedContainer);
    }

    let (frames, animated) = if anmf_frames > 0 {
        (anmf_frames, anmf_frames > 1)
    } else {
        (1, false)
    };
    let width = canvas_w.max(max_frame_w);
    let height = canvas_h.max(max_frame_h);

    Ok(ParsedRasterHeader {
        mime: SafeRasterMime::Webp,
        width,
        height,
        frames,
        animated,
    })
}

/// Pure allocation-free authoritative magic-byte format detection.
///
/// Unconditionally rejects SVG (`<svg`, `<?xml`) and every non-raster signature before any
/// container parser is invoked.
pub fn detect_raster_magic(bytes: &[u8]) -> Result<SafeRasterMime, MediaError> {
    if bytes.len() >= 8 && &bytes[..8] == PNG_SIG {
        Ok(SafeRasterMime::Png)
    } else if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
        Ok(SafeRasterMime::Jpeg)
    } else if bytes.len() >= 6 && (&bytes[..6] == b"GIF87a" || &bytes[..6] == b"GIF89a") {
        Ok(SafeRasterMime::Gif)
    } else if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Ok(SafeRasterMime::Webp)
    } else {
        Err(MediaError::UnsupportedFormat)
    }
}

/// Pure allocation-free authoritative magic sniff + header parse + 4D limit validation.
pub fn inspect_raster_header(
    bytes: &[u8],
    bounds: SafeImageBounds,
) -> Result<ParsedRasterHeader, MediaError> {
    let bounds = bounds.clamped();
    let size_bytes = u64::try_from(bytes.len()).map_err(|_| MediaError::ByteLimitExceeded)?;
    if size_bytes == 0 || size_bytes > bounds.max_bytes {
        return Err(MediaError::ByteLimitExceeded);
    }
    let header = match detect_raster_magic(bytes)? {
        SafeRasterMime::Png => parse_png_header(bytes)?,
        SafeRasterMime::Jpeg => parse_jpeg_header(bytes)?,
        SafeRasterMime::Gif => parse_gif_header(bytes, bounds.max_frames)?,
        SafeRasterMime::Webp => parse_webp_header(bytes, bounds.max_frames)?,
    };

    bounds.validate_dimensions(size_bytes, header.width, header.height, header.frames)?;
    Ok(header)
}

/// Validates a raster image against `bounds` and computes its authoritative unsalted BLAKE3 digest.
pub fn inspect_raster(bytes: &[u8], bounds: SafeImageBounds) -> Result<SafeRasterMeta, MediaError> {
    let header = inspect_raster_header(bytes, bounds)?;
    let size_bytes = u64::try_from(bytes.len()).map_err(|_| MediaError::ByteLimitExceeded)?;
    Ok(SafeRasterMeta {
        mime: header.mime,
        digest: ContentDigest::blake3_hash(bytes),
        width: header.width,
        height: header.height,
        size_bytes,
        frames: header.frames,
        animated: header.animated,
    })
}

fn sanitize_png_bytes(bytes: &[u8]) -> Result<Vec<u8>, MediaError> {
    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(PNG_SIG);
    let mut pos: usize = 8;
    let mut chunks = 0usize;

    while pos < bytes.len() {
        chunks = chunks.saturating_add(1);
        if chunks > MAX_CONTAINER_CHUNKS {
            return Err(MediaError::MalformedContainer);
        }
        let chunk_len_u32 = read_u32_be(bytes, pos).ok_or(MediaError::MalformedContainer)?;
        let chunk_type = read_fourcc(
            bytes,
            pos.checked_add(4).ok_or(MediaError::MalformedContainer)?,
        )
        .ok_or(MediaError::MalformedContainer)?;
        let chunk_len =
            usize::try_from(chunk_len_u32).map_err(|_| MediaError::MalformedContainer)?;
        let next_pos = pos
            .checked_add(8)
            .and_then(|v| v.checked_add(chunk_len))
            .and_then(|v| v.checked_add(4))
            .ok_or(MediaError::MalformedContainer)?;
        if next_pos > bytes.len() {
            return Err(MediaError::MalformedContainer);
        }

        if &chunk_type == b"acTL" {
            return Err(MediaError::UnsupportedAnimatedPng);
        }

        let is_ancillary = (chunk_type[0] & 0x20) != 0;
        let keep = matches!(
            &chunk_type,
            b"IHDR"
                | b"PLTE"
                | b"IDAT"
                | b"IEND"
                | b"tRNS"
                | b"gAMA"
                | b"cHRM"
                | b"sRGB"
                | b"iCCP"
                | b"pHYs"
                | b"bKGD"
                | b"sBIT"
        );
        if keep {
            out.extend_from_slice(&bytes[pos..next_pos]);
        } else if !is_ancillary {
            // Reject unknown critical PNG chunk fail-closed.
            return Err(MediaError::MalformedContainer);
        }

        pos = next_pos;
        if &chunk_type == b"IEND" {
            break;
        }
    }
    Ok(out)
}

fn sanitize_jpeg_bytes(bytes: &[u8]) -> Result<Vec<u8>, MediaError> {
    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&[0xFF, 0xD8]);
    let mut pos: usize = 2;
    let mut segments = 0usize;

    while pos < bytes.len() {
        segments = segments.saturating_add(1);
        if segments > MAX_CONTAINER_CHUNKS {
            return Err(MediaError::MalformedContainer);
        }
        if bytes[pos] != 0xFF {
            return Err(MediaError::MalformedContainer);
        }
        while pos < bytes.len() && bytes[pos] == 0xFF {
            pos = pos.saturating_add(1);
        }
        let marker = *bytes.get(pos).ok_or(MediaError::MalformedContainer)?;
        pos = pos.saturating_add(1);

        if marker == 0x00 {
            return Err(MediaError::MalformedContainer);
        }
        if marker == 0xD9 {
            out.extend_from_slice(&[0xFF, 0xD9]);
            break;
        }
        if marker == 0x01 || (0xD0..=0xD8).contains(&marker) {
            out.extend_from_slice(&[0xFF, marker]);
            continue;
        }
        let seg_len = usize::from(read_u16_be(bytes, pos).ok_or(MediaError::MalformedContainer)?);
        if seg_len < 2 {
            return Err(MediaError::MalformedContainer);
        }
        let next_pos = pos
            .checked_add(seg_len)
            .ok_or(MediaError::MalformedContainer)?;
        if next_pos > bytes.len() {
            return Err(MediaError::MalformedContainer);
        }

        if marker == 0xDA {
            // Copy SOS header + entire entropy scan through EOI verbatim.
            out.extend_from_slice(&[0xFF, marker]);
            out.extend_from_slice(&bytes[pos..]);
            break;
        }

        let payload = &bytes[pos + 2..next_pos];
        let keep = match marker {
            0xFE => false, // COM (comment)
            0xE0 => true,  // APP0 (JFIF)
            0xE2 => payload.starts_with(b"ICC_PROFILE\0"),
            0xEE => payload.starts_with(b"Adobe"),
            0xE1..=0xEF => false, // APP1 (EXIF/XMP), APP13 (IPTC), other APP metadata
            _ => true,
        };
        if keep {
            out.extend_from_slice(&[0xFF, marker]);
            out.extend_from_slice(&bytes[pos..next_pos]);
        }

        pos = next_pos;
    }

    Ok(out)
}

fn sanitize_gif_bytes(bytes: &[u8]) -> Result<Vec<u8>, MediaError> {
    if bytes.len() < 13 {
        return Err(MediaError::MalformedContainer);
    }
    let packed = bytes[10];
    let mut pos: usize = 13;
    if (packed & 0x80) != 0 {
        let gct_bytes = (1usize << (usize::from(packed & 0x07) + 1))
            .checked_mul(3)
            .ok_or(MediaError::MalformedContainer)?;
        pos = pos
            .checked_add(gct_bytes)
            .ok_or(MediaError::MalformedContainer)?;
        if pos > bytes.len() {
            return Err(MediaError::MalformedContainer);
        }
    }

    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&bytes[..pos]);
    let mut blocks = 0usize;

    while pos < bytes.len() {
        blocks = blocks.saturating_add(1);
        if blocks > MAX_CONTAINER_CHUNKS {
            return Err(MediaError::MalformedContainer);
        }
        match bytes[pos] {
            0x3B => {
                out.push(0x3B);
                break;
            }
            0x2C => {
                let block_start = pos;
                let desc_end = pos.checked_add(10).ok_or(MediaError::MalformedContainer)?;
                if desc_end > bytes.len() {
                    return Err(MediaError::MalformedContainer);
                }
                let img_packed = bytes[pos + 9];
                pos = desc_end;
                if (img_packed & 0x80) != 0 {
                    let lct_bytes = (1usize << (usize::from(img_packed & 0x07) + 1))
                        .checked_mul(3)
                        .ok_or(MediaError::MalformedContainer)?;
                    pos = pos
                        .checked_add(lct_bytes)
                        .ok_or(MediaError::MalformedContainer)?;
                    if pos > bytes.len() {
                        return Err(MediaError::MalformedContainer);
                    }
                }
                pos = pos.checked_add(1).ok_or(MediaError::MalformedContainer)?;
                if pos > bytes.len() {
                    return Err(MediaError::MalformedContainer);
                }
                pos = skip_gif_subblocks(bytes, pos)?;
                out.extend_from_slice(&bytes[block_start..pos]);
            }
            0x21 => {
                let block_start = pos;
                let label = *bytes.get(pos + 1).ok_or(MediaError::MalformedContainer)?;
                let sub_start = pos.checked_add(2).ok_or(MediaError::MalformedContainer)?;
                let block_end = skip_gif_subblocks(bytes, sub_start)?;
                let keep = match label {
                    // Graphic Control Extension (frame delay & transparency).
                    0xF9 => true,
                    // Application Extension: preserve ONLY animation loop controls, strip XMP & others.
                    0xFF => {
                        let first_len = bytes.get(sub_start).copied().unwrap_or(0);
                        if first_len == 11
                            && let Some(app_id) = bytes.get(sub_start + 1..sub_start + 12)
                        {
                            app_id == b"NETSCAPE2.0" || app_id == b"ANIMEXTS1.0"
                        } else {
                            false
                        }
                    }
                    // Strip Comment Extension (0xFE), Plain Text Extension (0x01), and unknown extensions.
                    _ => false,
                };
                if keep {
                    out.extend_from_slice(&bytes[block_start..block_end]);
                }
                pos = block_end;
            }
            _ => return Err(MediaError::MalformedContainer),
        }
    }

    Ok(out)
}

fn sanitize_webp_bytes(bytes: &[u8]) -> Result<Vec<u8>, MediaError> {
    let riff_size = usize::try_from(read_u32_le(bytes, 4).ok_or(MediaError::MalformedContainer)?)
        .map_err(|_| MediaError::MalformedContainer)?;
    let riff_end = 8usize
        .checked_add(riff_size)
        .ok_or(MediaError::MalformedContainer)?;
    if riff_end > bytes.len() {
        return Err(MediaError::MalformedContainer);
    }

    let mut out = Vec::with_capacity(riff_end);
    out.extend_from_slice(b"RIFF\x00\x00\x00\x00WEBP");

    let mut pos: usize = 12;
    let mut chunks = 0usize;

    while pos < riff_end {
        chunks = chunks.saturating_add(1);
        if chunks > MAX_CONTAINER_CHUNKS {
            return Err(MediaError::MalformedContainer);
        }
        let fourcc = read_fourcc(bytes, pos).ok_or(MediaError::MalformedContainer)?;
        let chunk_size_u32 = read_u32_le(
            bytes,
            pos.checked_add(4).ok_or(MediaError::MalformedContainer)?,
        )
        .ok_or(MediaError::MalformedContainer)?;
        let chunk_size =
            usize::try_from(chunk_size_u32).map_err(|_| MediaError::MalformedContainer)?;
        let payload_start = pos.checked_add(8).ok_or(MediaError::MalformedContainer)?;
        let padded_size = chunk_size
            .checked_add(chunk_size & 1)
            .ok_or(MediaError::MalformedContainer)?;
        let next_pos = payload_start
            .checked_add(padded_size)
            .ok_or(MediaError::MalformedContainer)?;
        if next_pos > riff_end {
            return Err(MediaError::MalformedContainer);
        }

        if &fourcc == b"EXIF" || &fourcc == b"XMP " {
            pos = next_pos;
            continue;
        }

        if &fourcc == b"VP8X" && chunk_size == 10 {
            out.extend_from_slice(&fourcc);
            out.extend_from_slice(&chunk_size_u32.to_le_bytes());
            let mut vp8x_payload = [0u8; 10];
            vp8x_payload.copy_from_slice(&bytes[payload_start..payload_start + 10]);
            // Clear EXIF (bit 3 = 0x08) and XMP (bit 2 = 0x04) metadata flags.
            vp8x_payload[0] &= !(0x08 | 0x04);
            out.extend_from_slice(&vp8x_payload);
        } else {
            out.extend_from_slice(&bytes[pos..next_pos]);
        }

        pos = next_pos;
    }

    let new_riff_size =
        u32::try_from(out.len().saturating_sub(8)).map_err(|_| MediaError::ByteLimitExceeded)?;
    out[4..8].copy_from_slice(&new_riff_size.to_le_bytes());
    Ok(out)
}

/// Validates a raster image against `bounds`, strips privacy metadata (`EXIF`, `XMP`, comments,
/// PNG text chunks) while preserving animation loops, and returns the sanitized bytes with
/// authoritative MIME type and unsalted BLAKE3 digest.
pub fn sanitize_raster(
    bytes: &[u8],
    bounds: SafeImageBounds,
) -> Result<SafeRasterImage, MediaError> {
    let bounds = bounds.clamped();
    let initial = inspect_raster_header(bytes, bounds)?;
    let safe_bytes = match initial.mime {
        SafeRasterMime::Png => sanitize_png_bytes(bytes)?,
        SafeRasterMime::Jpeg => sanitize_jpeg_bytes(bytes)?,
        SafeRasterMime::Gif => sanitize_gif_bytes(bytes)?,
        SafeRasterMime::Webp => sanitize_webp_bytes(bytes)?,
    };
    let verified = inspect_raster(&safe_bytes, bounds)?;
    Ok(SafeRasterImage {
        bytes: safe_bytes,
        mime: verified.mime,
        digest: verified.digest,
        width: verified.width,
        height: verified.height,
        size_bytes: verified.size_bytes,
        frames: verified.frames,
        animated: verified.animated,
        creator_user_hex: None,
    })
}

/// Stateless, path-agnostic safe image reader: reads `raw_path` strictly through `caller_pid`'s
/// normal FS namespace permissions, enforces byte limit before full read, validates all four
/// bomb-defense dimensions (rejecting SVG and APNG `acTL`), and returns authoritative sniffed
/// MIME + unsalted `ContentDigest::Blake3`.
pub async fn read_safe_image(
    pm: &ProcessManager,
    caller_pid: u64,
    raw_path: &str,
    bounds: SafeImageBounds,
) -> Result<SafeRasterImage, ClientError> {
    let bounds = bounds.clamped();
    let caller = pm
        .process(caller_pid)
        .map_err(|e| ClientError::from_fs("media.readSafeImage pid", &e))?;
    let fs_path = FsPath::parse(raw_path)
        .map_err(|e| ClientError::from_fs("media.readSafeImage path", &e))?;
    let st = caller
        .namespace
        .stat(&fs_path)
        .await
        .map_err(|e| ClientError::from_fs("media.readSafeImage stat", &e))?;
    if st.kind == FsNodeKind::Directory {
        return Err(ClientError::new(
            ClientErrorCode::IsADirectory,
            "cannot read a directory as a raster image",
        ));
    }
    if st.kind != FsNodeKind::File {
        return Err(ClientError::invalid_input(
            "target FS node is not a regular file",
        ));
    }
    if st.size == 0 || st.size > bounds.max_bytes {
        return Err(MediaError::ByteLimitExceeded.into());
    }
    let read_cap = bounds.max_bytes.saturating_add(1);
    let chunk = caller
        .namespace
        .read_range(&fs_path, 0, read_cap)
        .await
        .map_err(|e| ClientError::from_fs("media.readSafeImage read", &e))?;
    let eof = chunk.eof();
    let bytes = chunk.into_data();
    let actual_len = u64::try_from(bytes.len()).map_err(|_| MediaError::ByteLimitExceeded)?;
    if !eof || actual_len == 0 || actual_len > bounds.max_bytes {
        return Err(MediaError::ByteLimitExceeded.into());
    }
    let meta = inspect_raster(&bytes, bounds)?;
    Ok(SafeRasterImage {
        bytes,
        mime: meta.mime,
        digest: meta.digest,
        width: meta.width,
        height: meta.height,
        size_bytes: meta.size_bytes,
        frames: meta.frames,
        animated: meta.animated,
        creator_user_hex: st.creator_user_hex,
    })
}

fn skip_svg_prolog(mut s: &str) -> &str {
    s = s.strip_prefix('\u{feff}').unwrap_or(s);
    loop {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix("<?") {
            let Some(end) = rest.find("?>") else {
                return s;
            };
            s = &rest[end + 2..];
            continue;
        }
        if let Some(rest) = s.strip_prefix("<!--") {
            let Some(end) = rest.find("-->") else {
                return s;
            };
            s = &rest[end + 3..];
            continue;
        }
        let lower_head: String = s.chars().take(9).collect::<String>().to_ascii_lowercase();
        if lower_head.starts_with("<!doctype") {
            let Some(end) = s.find('>') else {
                return s;
            };
            s = &s[end + 1..];
            continue;
        }
        return s;
    }
}

const FORBIDDEN_SVG_ELEMENTS: &[&str] = &[
    "script",
    "foreignobject",
    "animate",
    "animatemotion",
    "animatetransform",
    "animatecolor",
    "set",
    "iframe",
    "object",
    "embed",
    "applet",
    "frame",
    "frameset",
    "meta",
    "link",
    "base",
    "audio",
    "video",
    "handler",
    "listener",
];

fn validate_xml_entities(text: &str) -> Result<(), FsError> {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            let start = i + 1;
            if start >= bytes.len() || bytes[start] == b'#' {
                return Err(FsError::InvalidInput(
                    "SVG icon cannot contain numeric XML character references".into(),
                ));
            }
            let Some(semi_rel) = bytes[start..].iter().position(|&b| b == b';') else {
                return Err(FsError::InvalidInput(
                    "SVG icon contains malformed XML entity reference".into(),
                ));
            };
            let entity = &text[start..start + semi_rel];
            if !matches!(entity, "amp" | "lt" | "gt" | "quot" | "apos") {
                return Err(FsError::InvalidInput(format!(
                    "SVG icon contains unsupported XML entity '&{entity};'"
                )));
            }
            i = start + semi_rel + 1;
        } else {
            i += 1;
        }
    }
    Ok(())
}

fn validate_safe_url(raw: &str, fragment_only: bool) -> Result<(), FsError> {
    let compact: String = raw
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && !c.is_ascii_control())
        .collect::<String>()
        .to_ascii_lowercase();
    let trimmed = compact.trim_matches(['"', '\'']);
    if trimmed.is_empty() {
        return Err(FsError::InvalidInput("SVG icon contains empty URL".into()));
    }
    if trimmed.starts_with('#') {
        return Ok(());
    }
    if fragment_only {
        return Err(FsError::InvalidInput(
            "SVG <use> element may only reference local #fragment identifiers".into(),
        ));
    }
    if trimmed.starts_with("data:image/png;")
        || trimmed.starts_with("data:image/jpeg;")
        || trimmed.starts_with("data:image/webp;")
        || trimmed.starts_with("data:image/gif;")
    {
        return Ok(());
    }
    Err(FsError::InvalidInput(
        "SVG icon contains unsupported external, script, or data:image/svg URL".into(),
    ))
}

fn strip_css_comments(raw: &str) -> Result<String, FsError> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find("/*") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("*/") else {
            return Err(FsError::InvalidInput(
                "SVG icon contains unclosed CSS comment".into(),
            ));
        };
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

fn validate_url_functions(lower: &str) -> Result<(), FsError> {
    let bytes = lower.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"url")
            && (i == 0
                || (!bytes[i - 1].is_ascii_alphanumeric()
                    && bytes[i - 1] != b'-'
                    && bytes[i - 1] != b'_'))
        {
            let after_url = &lower[i + 3..];
            let trimmed_ws = after_url.trim_start();
            if let Some(inside) = trimmed_ws.strip_prefix('(') {
                let Some(close) = inside.find(')') else {
                    return Err(FsError::InvalidInput(
                        "SVG icon contains unclosed url() reference".into(),
                    ));
                };
                validate_safe_url(&inside[..close], false)?;
                i += 3;
                continue;
            }
        }
        i += 1;
    }
    Ok(())
}

fn validate_safe_css(raw: &str) -> Result<(), FsError> {
    if raw.contains('\\') {
        return Err(FsError::InvalidInput(
            "SVG icon CSS cannot contain backslash escapes".into(),
        ));
    }
    let no_comments = strip_css_comments(raw)?;
    let lower = no_comments.to_ascii_lowercase();
    let compact: String = lower
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && !c.is_ascii_control())
        .collect();
    if lower.contains("@import")
        || compact.contains("@import")
        || compact.contains("javascript:")
        || compact.contains("vbscript:")
        || compact.contains("data:image/svg")
        || compact.contains("data:text/")
        || compact.contains("data:application/")
        || compact.contains("expression(")
        || compact.contains("-moz-binding")
    {
        return Err(FsError::InvalidInput(
            "SVG icon CSS contains disallowed @import or script directive".into(),
        ));
    }
    validate_url_functions(&lower)
}

fn validate_attr_value_refs(raw: &str) -> Result<(), FsError> {
    let lower = raw.to_ascii_lowercase();
    let compact: String = lower
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && !c.is_ascii_control())
        .collect();
    if compact.contains("javascript:")
        || compact.contains("vbscript:")
        || compact.contains("data:image/svg")
        || compact.contains("data:text/")
        || compact.contains("data:application/")
    {
        return Err(FsError::InvalidInput(
            "SVG icon attribute contains unsafe script or data:image/svg URL".into(),
        ));
    }
    validate_url_functions(&lower)
}

fn local_xml_name(name: &str) -> &str {
    name.rsplit_once(':')
        .map(|(_, local)| local)
        .unwrap_or(name)
}

/// Strictly validates an SVG document as a static, self-contained icon:
/// - rejects oversized payloads, NUL bytes, non-UTF-8, XML entities outside the 5 predefined XML
///   entities, and CDATA
/// - parses XML tags and attribute boundaries properly so quoted attribute adjacency (`"onload=`)
///   or slash separators (`<svg/onload=`) cannot bypass event-handler blocking
/// - blocks `<script>`, `<foreignObject>`, `<animate*>`, `<set>`, external/data `<use>`,
///   `<style>@import`, CSS escapes, and unsafe URL schemes including `data:image/svg`.
pub fn validate_safe_svg(bytes: &[u8]) -> Result<(), FsError> {
    if bytes.is_empty() || (bytes.len() as u64) > SafeImageBounds::ICON_DEFAULT.max_bytes {
        return Err(FsError::InvalidInput(
            "SVG icon must be non-empty and within icon byte budget".into(),
        ));
    }
    if bytes.contains(&0) {
        return Err(FsError::InvalidInput(
            "SVG icon cannot contain NUL bytes".into(),
        ));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| FsError::InvalidInput("SVG icon must be valid UTF-8".into()))?;
    validate_xml_entities(text)?;
    let lower_full = text.to_ascii_lowercase();
    if lower_full.contains("<script")
        || lower_full.contains("<foreignobject")
        || lower_full.contains("javascript:")
    {
        return Err(FsError::InvalidInput(
            "SVG icon contains disallowed script or javascript: sequence".into(),
        ));
    }

    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let bytes = text.as_bytes();
    let mut i = 0;
    let mut saw_root_svg = false;
    let mut root_closed = false;
    let mut in_style = false;
    let mut style_buf = String::new();

    while i < bytes.len() {
        if bytes[i] != b'<' {
            let next_lt = bytes[i..]
                .iter()
                .position(|&b| b == b'<')
                .map(|off| i + off)
                .unwrap_or(bytes.len());
            if in_style {
                style_buf.push_str(&text[i..next_lt]);
            }
            i = next_lt;
            continue;
        }

        if text[i..].starts_with("<!--") {
            let Some(end_rel) = text[i + 4..].find("-->") else {
                return Err(FsError::InvalidInput(
                    "SVG icon contains unclosed XML comment".into(),
                ));
            };
            i = i + 4 + end_rel + 3;
            continue;
        }

        if text[i..].starts_with("<?") {
            let Some(end_rel) = text[i + 2..].find("?>") else {
                return Err(FsError::InvalidInput(
                    "SVG icon contains unclosed processing instruction".into(),
                ));
            };
            let pi_body = text[i + 2..i + 2 + end_rel].trim();
            let pi_target = pi_body
                .split(|c: char| c.is_ascii_whitespace())
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if pi_target != "xml" {
                return Err(FsError::InvalidInput(format!(
                    "SVG icon contains unsupported processing instruction '<?{pi_target}'"
                )));
            }
            i = i + 2 + end_rel + 2;
            continue;
        }

        if text[i..].starts_with("<!") {
            let Some(end_rel) = text[i + 2..].find('>') else {
                return Err(FsError::InvalidInput(
                    "SVG icon contains unclosed declaration".into(),
                ));
            };
            let decl = &text[i + 2..i + 2 + end_rel];
            let decl_lower = decl.to_ascii_lowercase();
            if decl_lower.starts_with("[cdata[")
                || decl_lower.contains("entity")
                || decl.contains('[')
                || !decl_lower.trim_start().starts_with("doctype")
                || decl_lower.contains("system")
                || decl_lower.contains("public")
            {
                return Err(FsError::InvalidInput(
                    "SVG icon contains disallowed DTD, entity, or CDATA declaration".into(),
                ));
            }
            i = i + 2 + end_rel + 1;
            continue;
        }

        if text[i..].starts_with("</") {
            let Some(end_rel) = text[i + 2..].find('>') else {
                return Err(FsError::InvalidInput(
                    "SVG icon contains unclosed closing tag".into(),
                ));
            };
            let close_name = text[i + 2..i + 2 + end_rel].trim().to_ascii_lowercase();
            let local = local_xml_name(&close_name);
            if local == "style" && in_style {
                validate_safe_css(&style_buf)?;
                style_buf.clear();
                in_style = false;
            }
            if local == "svg" {
                root_closed = true;
            }
            i = i + 2 + end_rel + 1;
            continue;
        }

        i += 1;
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && !matches!(bytes[i], b'>' | b'/' | b'<' | b'"' | b'\'' | b'=')
        {
            i += 1;
        }
        if i == name_start {
            return Err(FsError::InvalidInput(
                "SVG icon contains malformed element tag".into(),
            ));
        }
        let tag_lower = text[name_start..i].to_ascii_lowercase();
        let tag_local = local_xml_name(&tag_lower);

        if !saw_root_svg {
            if tag_local != "svg" {
                return Err(FsError::InvalidInput(
                    "SVG icon root element must be <svg>".into(),
                ));
            }
            saw_root_svg = true;
        }
        if FORBIDDEN_SVG_ELEMENTS.contains(&tag_local) {
            return Err(FsError::InvalidInput(format!(
                "SVG icon contains disallowed element <{tag_local}>"
            )));
        }

        let mut self_closing = false;
        loop {
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= bytes.len() {
                return Err(FsError::InvalidInput(
                    "SVG icon contains unclosed start tag".into(),
                ));
            }
            if bytes[i] == b'>' {
                i += 1;
                break;
            }
            if bytes[i] == b'/' {
                if bytes.get(i + 1) == Some(&b'>') {
                    self_closing = true;
                    i += 2;
                    break;
                }
                i += 1;
                continue;
            }

            let attr_start = i;
            while i < bytes.len()
                && !bytes[i].is_ascii_whitespace()
                && !matches!(bytes[i], b'=' | b'/' | b'>' | b'<' | b'"' | b'\'')
            {
                i += 1;
            }
            if i == attr_start {
                return Err(FsError::InvalidInput(
                    "SVG icon contains malformed attribute".into(),
                ));
            }
            let attr_lower = text[attr_start..i].to_ascii_lowercase();
            let attr_local = local_xml_name(&attr_lower);

            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let attr_val = if i < bytes.len() && bytes[i] == b'=' {
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i >= bytes.len() {
                    return Err(FsError::InvalidInput(
                        "SVG icon attribute missing value".into(),
                    ));
                }
                if matches!(bytes[i], b'"' | b'\'') {
                    let quote = bytes[i];
                    i += 1;
                    let val_start = i;
                    while i < bytes.len() && bytes[i] != quote {
                        if bytes[i] == b'<' {
                            return Err(FsError::InvalidInput(
                                "SVG icon attribute value cannot contain '<'".into(),
                            ));
                        }
                        i += 1;
                    }
                    if i >= bytes.len() {
                        return Err(FsError::InvalidInput(
                            "SVG icon contains unclosed attribute quote".into(),
                        ));
                    }
                    let v = &text[val_start..i];
                    i += 1;
                    v
                } else {
                    let val_start = i;
                    while i < bytes.len()
                        && !bytes[i].is_ascii_whitespace()
                        && !matches!(bytes[i], b'>' | b'/' | b'<')
                    {
                        i += 1;
                    }
                    &text[val_start..i]
                }
            } else {
                ""
            };

            if attr_lower.starts_with("on") || attr_local.starts_with("on") {
                return Err(FsError::InvalidInput(format!(
                    "SVG icon cannot contain inline event handler '{attr_lower}'"
                )));
            }
            if attr_local == "style" {
                validate_safe_css(attr_val)?;
            } else if matches!(attr_local, "href" | "src" | "action" | "formaction") {
                validate_safe_url(attr_val, tag_local == "use")?;
            } else {
                validate_attr_value_refs(attr_val)?;
            }
        }

        if tag_local == "svg" && self_closing {
            root_closed = true;
        }
        if tag_local == "style" && !self_closing {
            in_style = true;
            style_buf.clear();
        }
    }

    if in_style {
        return Err(FsError::InvalidInput(
            "SVG icon contains unclosed <style> tag".into(),
        ));
    }
    if !saw_root_svg {
        return Err(FsError::InvalidInput(
            "SVG icon root element must be <svg>".into(),
        ));
    }
    if !root_closed {
        return Err(FsError::InvalidInput(
            "SVG icon is missing closing <svg> tag".into(),
        ));
    }
    Ok(())
}

/// Authoritatively detects, sanitizes, and returns `(canonical_extension, mime, sanitized_bytes)`
/// for an icon (`svg`, `png`, `jpg`, `webp`, or `gif`).
pub fn validate_and_sanitize_icon(
    file_name: &str,
    bytes: &[u8],
) -> Result<(&'static str, &'static str, Vec<u8>), FsError> {
    if bytes.is_empty() {
        return Err(FsError::InvalidInput("icon cannot be empty".into()));
    }
    if let Ok(sanitized) = sanitize_raster(bytes, SafeImageBounds::ICON_DEFAULT) {
        return Ok((
            sanitized.mime.extension(),
            sanitized.mime.as_str(),
            sanitized.bytes,
        ));
    }
    let ext = super::content_type::normalize_extension(file_name);
    let looks_like_svg = ext == ".svg"
        || std::str::from_utf8(bytes)
            .ok()
            .is_some_and(|s| skip_svg_prolog(s).to_ascii_lowercase().starts_with("<svg"));
    if !looks_like_svg {
        return Err(FsError::InvalidInput(
            "icon must be a valid SVG, PNG, JPEG, WebP, or GIF image".into(),
        ));
    }
    validate_safe_svg(bytes)?;
    Ok(("svg", "image/svg+xml", bytes.to_vec()))
}

/// Authoritatively detects, sanitizes, and encodes an icon (`svg`, `png`, `jpg`, `webp`, or `gif`)
/// into `(canonical_extension, isolated_data_url)`.
pub fn validate_and_encode_icon(
    file_name: &str,
    bytes: &[u8],
) -> Result<(&'static str, String), FsError> {
    let (ext, mime, sanitized) = validate_and_sanitize_icon(file_name, bytes)?;
    let b64 = base64::engine::general_purpose::STANDARD.encode(&sanitized);
    Ok((ext, format!("data:{mime};base64,{b64}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn png_chunk(chunk_type: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&u32::try_from(data.len()).unwrap().to_be_bytes());
        out.extend_from_slice(chunk_type);
        out.extend_from_slice(data);
        // CRC placeholder (zero-decompression header parser validates chunk framing).
        out.extend_from_slice(&[0u8; 4]);
        out
    }

    fn make_png(width: u32, height: u32, extra_chunks: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
        let mut out = PNG_SIG.to_vec();
        let mut ihdr = [0u8; 13];
        ihdr[0..4].copy_from_slice(&width.to_be_bytes());
        ihdr[4..8].copy_from_slice(&height.to_be_bytes());
        ihdr[8] = 8; // bit depth
        ihdr[9] = 6; // RGBA
        out.extend_from_slice(&png_chunk(b"IHDR", &ihdr));
        for (ty, data) in extra_chunks {
            out.extend_from_slice(&png_chunk(ty, data));
        }
        out.extend_from_slice(&png_chunk(
            b"IDAT",
            &[0x78, 0x9C, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01],
        ));
        out.extend_from_slice(&png_chunk(b"IEND", &[]));
        out
    }

    fn make_jpeg(width: u16, height: u16, include_exif_thumbnail_and_comment: bool) -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8];
        // APP0 JFIF
        out.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x07, b'J', b'F', b'I', b'F', 0x00]);
        if include_exif_thumbnail_and_comment {
            // APP1 EXIF containing an embedded bogus 4096x4096 SOF0 marker inside EXIF payload!
            let mut exif_payload = b"Exif\0\0GPS_SECRET_COORD".to_vec();
            exif_payload.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x10, 0x00, 0x10, 0x00]);
            let exif_len = u16::try_from(exif_payload.len() + 2).unwrap();
            out.extend_from_slice(&[0xFF, 0xE1]);
            out.extend_from_slice(&exif_len.to_be_bytes());
            out.extend_from_slice(&exif_payload);
            // COM comment
            let comment = b"PRIVATE_CAMERA_SERIAL";
            let com_len = u16::try_from(comment.len() + 2).unwrap();
            out.extend_from_slice(&[0xFF, 0xFE]);
            out.extend_from_slice(&com_len.to_be_bytes());
            out.extend_from_slice(comment);
        }
        // Real primary SOF0
        out.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x0B, 0x08]);
        out.extend_from_slice(&height.to_be_bytes());
        out.extend_from_slice(&width.to_be_bytes());
        out.extend_from_slice(&[0x01, 0x01, 0x11, 0x00]);
        // SOS + dummy entropy + EOI
        out.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]);
        out.extend_from_slice(&[0xAA, 0xBB, 0xFF, 0xD9]);
        out
    }

    fn make_gif(width: u16, height: u16, frames: u32, with_loop_and_privacy_ext: bool) -> Vec<u8> {
        let mut out = b"GIF89a".to_vec();
        out.extend_from_slice(&width.to_le_bytes());
        out.extend_from_slice(&height.to_le_bytes());
        out.extend_from_slice(&[0x00, 0x00, 0x00]); // no GCT
        if with_loop_and_privacy_ext {
            // NETSCAPE2.0 loop extension (must be preserved)
            out.extend_from_slice(&[0x21, 0xFF, 0x0B]);
            out.extend_from_slice(b"NETSCAPE2.0");
            out.extend_from_slice(&[0x03, 0x01, 0x00, 0x00, 0x00]);
            // XMP DataXMP extension (must be stripped)
            out.extend_from_slice(&[0x21, 0xFF, 0x0B]);
            out.extend_from_slice(b"XMP DataXMP");
            out.extend_from_slice(&[0x05, b'X', b'M', b'P', b'!', b'!', 0x00]);
            // Comment extension (must be stripped)
            out.extend_from_slice(&[0x21, 0xFE, 0x06]);
            out.extend_from_slice(b"SECRET");
            out.push(0x00);
        }
        for _ in 0..frames {
            // Graphic Control Extension (must be preserved)
            out.extend_from_slice(&[0x21, 0xF9, 0x04, 0x00, 0x0A, 0x00, 0x00, 0x00]);
            // Image descriptor
            out.push(0x2C);
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&width.to_le_bytes());
            out.extend_from_slice(&height.to_le_bytes());
            out.push(0x00); // no LCT
            out.push(0x02); // LZW min code size
            out.extend_from_slice(&[0x02, 0x4C, 0x01, 0x00]); // sub-block + terminator
        }
        out.push(0x3B);
        out
    }

    fn webp_chunk(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(fourcc);
        out.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_le_bytes());
        out.extend_from_slice(payload);
        if payload.len() % 2 == 1 {
            out.push(0);
        }
        out
    }

    fn make_webp_animated(width: u32, height: u32, frames: u32, with_exif_xmp: bool) -> Vec<u8> {
        let mut body = b"WEBP".to_vec();
        let mut vp8x = [0u8; 10];
        vp8x[0] = 0x02 | if with_exif_xmp { 0x08 | 0x04 } else { 0 };
        let wm1 = width - 1;
        let hm1 = height - 1;
        vp8x[4..7].copy_from_slice(&wm1.to_le_bytes()[..3]);
        vp8x[7..10].copy_from_slice(&hm1.to_le_bytes()[..3]);
        body.extend_from_slice(&webp_chunk(b"VP8X", &vp8x));
        body.extend_from_slice(&webp_chunk(b"ANIM", &[0u8; 6]));
        for _ in 0..frames {
            let mut anmf = [0u8; 20];
            anmf[6..9].copy_from_slice(&wm1.to_le_bytes()[..3]);
            anmf[9..12].copy_from_slice(&hm1.to_le_bytes()[..3]);
            body.extend_from_slice(&webp_chunk(b"ANMF", &anmf));
        }
        if with_exif_xmp {
            body.extend_from_slice(&webp_chunk(b"EXIF", b"SECRET_GPS_EXIF"));
            body.extend_from_slice(&webp_chunk(b"XMP ", b"<x:xmpmeta>SECRET</x:xmpmeta>"));
        }
        let mut out = b"RIFF".to_vec();
        out.extend_from_slice(&u32::try_from(body.len()).unwrap().to_le_bytes());
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn content_digest_uses_unsalted_blake3_and_strict_canonical_parsing() {
        let raw = b"hello-avatar-bytes";
        let digest = ContentDigest::blake3_hash(raw);
        let expected_hex = hex::encode(blake3::hash(raw).as_bytes());
        assert_eq!(
            digest.to_canonical_string(),
            format!("blake3:{expected_hex}")
        );
        assert_eq!(
            ContentDigest::parse(&digest.to_canonical_string()).expect("parse"),
            digest
        );
        // Must differ from domain-separated kernel ContentHash!
        let kernel_hash = peer_fabric::derive_content_hash(raw);
        assert_ne!(digest.as_bytes(), kernel_hash.as_bytes());

        // Reject uppercase hex, wrong prefix, wrong length.
        assert_eq!(
            ContentDigest::parse(&format!("blake3:{}", expected_hex.to_ascii_uppercase())),
            Err(MediaError::InvalidDigest)
        );
        assert_eq!(
            ContentDigest::parse(&format!("sha256:{expected_hex}")),
            Err(MediaError::InvalidDigest)
        );
        assert_eq!(
            ContentDigest::parse("blake3:deadbeef"),
            Err(MediaError::InvalidDigest)
        );
    }

    #[test]
    fn rejects_svg_and_apng_actl_unconditionally() {
        let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>";
        assert_eq!(
            inspect_raster(svg, SafeImageBounds::AVATAR_DEFAULT),
            Err(MediaError::UnsupportedFormat)
        );
        assert_eq!(
            sanitize_raster(svg, SafeImageBounds::AVATAR_DEFAULT),
            Err(MediaError::UnsupportedFormat)
        );

        let apng = make_png(64, 64, &[(b"acTL", &[0, 0, 0, 2, 0, 0, 0, 0])]);
        assert_eq!(
            inspect_raster(&apng, SafeImageBounds::AVATAR_DEFAULT),
            Err(MediaError::UnsupportedAnimatedPng)
        );
        assert_eq!(
            sanitize_raster(&apng, SafeImageBounds::AVATAR_DEFAULT),
            Err(MediaError::UnsupportedAnimatedPng)
        );
    }

    #[test]
    fn enforces_4d_pixel_budget_and_frame_caps() {
        // 512x512 * 120 = 31,457,280 <= 33,554,432 (allowed)
        let ok_gif = make_gif(512, 512, 120, false);
        let ok_meta = inspect_raster(&ok_gif, SafeImageBounds::AVATAR_DEFAULT).expect("120f ok");
        assert_eq!(ok_meta.frames, 120);
        assert!(ok_meta.animated);

        // 121 frames exceeds avatar frame cap (120)
        let too_many_frames = make_gif(64, 64, 121, false);
        assert_eq!(
            inspect_raster(&too_many_frames, SafeImageBounds::AVATAR_DEFAULT),
            Err(MediaError::FrameLimitExceeded)
        );

        // Exceeds total pixel budget under custom cap while within per-frame dimensions & frame cap
        let tight = SafeImageBounds {
            max_bytes: 512 * 1024,
            max_width: 512,
            max_height: 512,
            max_frames: 120,
            max_total_pixels: 100_000,
        };
        let bomb_webp = make_webp_animated(200, 200, 3, false); // 200*200*3 = 120,000 > 100,000
        assert_eq!(
            inspect_raster(&bomb_webp, tight),
            Err(MediaError::PixelBudgetExceeded)
        );
    }

    #[test]
    fn sanitizes_privacy_metadata_across_png_jpeg_gif_webp_while_preserving_gif_loop() {
        // PNG: strips eXIf and tEXt
        let dirty_png = make_png(
            128,
            128,
            &[(b"eXIf", b"GPS_LAT_LON"), (b"tEXt", b"Author\0Secret")],
        );
        let clean_png = sanitize_raster(&dirty_png, SafeImageBounds::AVATAR_DEFAULT).expect("png");
        assert_eq!(clean_png.mime, SafeRasterMime::Png);
        assert_eq!(
            (clean_png.width, clean_png.height, clean_png.frames),
            (128, 128, 1)
        );
        assert!(!clean_png.bytes.windows(11).any(|w| w == b"GPS_LAT_LON"));
        assert!(!clean_png.bytes.windows(6).any(|w| w == b"Secret"));

        // JPEG: ignores EXIF thumbnail SOF and strips APP1 + COM
        let dirty_jpeg = make_jpeg(256, 256, true);
        let clean_jpeg =
            sanitize_raster(&dirty_jpeg, SafeImageBounds::AVATAR_DEFAULT).expect("jpg");
        assert_eq!(clean_jpeg.mime, SafeRasterMime::Jpeg);
        assert_eq!((clean_jpeg.width, clean_jpeg.height), (256, 256));
        assert!(
            !clean_jpeg
                .bytes
                .windows(16)
                .any(|w| w == b"GPS_SECRET_COORD")
        );
        assert!(!clean_jpeg.bytes.windows(13).any(|w| w == b"CAMERA_SERIAL"));

        // GIF: preserves NETSCAPE2.0 loop, strips XMP DataXMP and Comment
        let dirty_gif = make_gif(96, 96, 4, true);
        let clean_gif = sanitize_raster(&dirty_gif, SafeImageBounds::AVATAR_DEFAULT).expect("gif");
        assert_eq!(clean_gif.mime, SafeRasterMime::Gif);
        assert_eq!(
            (clean_gif.width, clean_gif.height, clean_gif.frames),
            (96, 96, 4)
        );
        assert!(clean_gif.animated);
        assert!(clean_gif.bytes.windows(11).any(|w| w == b"NETSCAPE2.0"));
        assert!(!clean_gif.bytes.windows(11).any(|w| w == b"XMP DataXMP"));
        assert!(!clean_gif.bytes.windows(6).any(|w| w == b"SECRET"));

        // WebP: strips EXIF & XMP chunks and clears VP8X flags (0x08 | 0x04), updates RIFF size
        let dirty_webp = make_webp_animated(128, 128, 3, true);
        let clean_webp =
            sanitize_raster(&dirty_webp, SafeImageBounds::AVATAR_DEFAULT).expect("webp");
        assert_eq!(clean_webp.mime, SafeRasterMime::Webp);
        assert_eq!(
            (clean_webp.width, clean_webp.height, clean_webp.frames),
            (128, 128, 3)
        );
        assert!(clean_webp.animated);
        assert!(!clean_webp.bytes.windows(4).any(|w| w == b"EXIF"));
        assert!(!clean_webp.bytes.windows(4).any(|w| w == b"XMP "));
        assert_eq!(clean_webp.bytes[20] & (0x08 | 0x04), 0);
        let riff_len = u32::from_le_bytes(clean_webp.bytes[4..8].try_into().unwrap()) as usize;
        assert_eq!(riff_len + 8, clean_webp.bytes.len());
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn validates_magic_bytes_and_sanitizes_svg_strictly() {
        const MINIMAL_PNG: &[u8] = &[
            137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 2, 0, 0, 0, 2,
            8, 2, 0, 0, 0, 253, 212, 154, 115, 0, 0, 0, 22, 73, 68, 65, 84, 120, 156, 99, 52, 116,
            189, 196, 192, 192, 192, 196, 192, 192, 192, 192, 192, 0, 0, 14, 233, 1, 76, 112, 3,
            202, 214, 0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130,
        ];
        const MINIMAL_WEBP: &[u8] = &[
            82, 73, 70, 70, 30, 0, 0, 0, 87, 69, 66, 80, 86, 80, 56, 76, 17, 0, 0, 0, 47, 1, 64, 0,
            0, 7, 208, 162, 198, 84, 186, 255, 129, 136, 232, 127, 0, 0,
        ];
        const MINIMAL_GIF: &[u8] = &[
            71, 73, 70, 56, 55, 97, 2, 0, 2, 0, 129, 0, 0, 0, 255, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            44, 0, 0, 0, 0, 2, 0, 2, 0, 0, 8, 6, 0, 1, 8, 4, 16, 16, 0, 59,
        ];

        let safe_svg = br##"<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 24 24">
  <defs><linearGradient id="g"><stop offset="0" stop-color="#3145D2"/></linearGradient></defs>
  <rect width="24" height="24" fill="url(#g)" />
</svg>"##;
        let (ext, svg_url) = validate_and_encode_icon("distro.svg", safe_svg).unwrap();
        assert_eq!(ext, "svg");
        assert!(svg_url.starts_with("data:image/svg+xml;base64,"));

        let (png_ext, png_url) = validate_and_encode_icon("logo.jpg", MINIMAL_PNG).unwrap();
        assert_eq!(png_ext, "png");
        assert!(png_url.starts_with("data:image/png;base64,"));

        let (webp_ext, webp_url) = validate_and_encode_icon("badge.webp", MINIMAL_WEBP).unwrap();
        assert_eq!(webp_ext, "webp");
        assert!(webp_url.starts_with("data:image/webp;base64,"));

        let (gif_ext, gif_url) = validate_and_encode_icon("anim.gif", MINIMAL_GIF).unwrap();
        assert_eq!(gif_ext, "gif");
        assert!(gif_url.starts_with("data:image/gif;base64,"));

        assert!(validate_and_encode_icon("empty.png", &[]).is_err());
        assert!(validate_and_encode_icon("junk.bin", b"not an image").is_err());

        let adversarial_svgs: &[&[u8]] = &[
            br#"<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>"#,
            br#"<svg onload="alert(1)" viewBox="0 0 1 1"/>"#,
            br#"<svg><a href="https://evil.example/x"><rect/></a></svg>"#,
            br#"<svg><foreignObject><body/></foreignObject></svg>"#,
            br#"<svg id="x"onload="alert(1)"/>"#,
            br#"<svg id='x'onload='alert(1)'/>"#,
            br#"<svg/onload="alert(1)"/>"#,
            br#"<svg xmlns:s="http://www.w3.org/2000/svg"><s:script>alert(1)</s:script></svg>"#,
            br#"<svg><animate attributeName="href" to="javascript:alert(1)"/></svg>"#,
            br#"<svg><set attributeName="onbegin" to="alert(1)"/></svg>"#,
            br#"<svg><a href="&#106;avascript:alert(1)"><rect/></a></svg>"#,
            br#"<svg><title>&custom;</title></svg>"#,
            br#"<svg><image href="data:image/svg+xml;base64,PHN2Zy8+"/></svg>"#,
            br#"<svg><use href="https://evil.example/sprite.svg#x"/></svg>"#,
            br#"<svg><use xlink:href="data:image/svg+xml,<svg id='x'/>"/></svg>"#,
            br#"<svg><use href="local.svg#x"/></svg>"#,
            br#"<svg><style>@import url("https://evil.example/a.css");</style></svg>"#,
            br#"<svg><style>/*c*/@import "x.css";</style></svg>"#,
            br#"<svg><style>@\69mport "x.css";</style></svg>"#,
            br#"<svg style="background:url(data:image/svg+xml;base64,PHN2Zy8+)"/>"#,
            br#"<svg><style><![CDATA[@import url(https://evil.example);]]></style></svg>"#,
        ];
        for payload in adversarial_svgs {
            assert!(
                validate_and_encode_icon("evil.svg", payload).is_err(),
                "adversarial SVG must be rejected: {}",
                String::from_utf8_lossy(payload)
            );
        }

        let safe_with_use = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16">
  <title>A &amp; B &lt;C&gt; &quot;D&quot; &apos;E&apos;</title>
  <defs><circle id="dot" cx="8" cy="8" r="4"/></defs>
  <use href="#dot"/>
</svg>"##;
        assert!(validate_and_encode_icon("safe.svg", safe_with_use).is_ok());
    }
}
