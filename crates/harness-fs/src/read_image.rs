//! Model-facing `read_image` tool over [`FileSystem::read_bytes`] with signature sniffing,
//! pure-`std` PNG/JPEG/WebP/GIF header dimension validation, deployment limit enforcement,
//! and structured five-field error reporting.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/fs/tool-fs/src/read-image.ts:22-57` (`IMAGE_EXTENSIONS`,
//!     `PNG_SIGNATURE`, `JPEG_SIGNATURE`, `sniffImageMediaType`)
//!   - `upstream/dsh/packages/fs/tool-fs/src/read-image.ts:76-104` (`ImageReadValue`,
//!     `imageMediaTypeForPath`)
//!   - `upstream/dsh/packages/fs/tool-fs/src/read-image.ts:116-140` (`assertImageCapableRoute`,
//!     `assertDeploymentAccepts`)
//!   - `upstream/dsh/packages/fs/tool-fs/src/read-image.ts:159-179` (`formatImageReadOutput`)
//!   - `upstream/dsh/packages/fs/tool-fs/src/read-image.ts:196-245` (`saveFailure`,
//!     `saveFailureDetail`)
//!   - `upstream/dsh/packages/fs/tool-fs/src/read-image.ts:258-365` (`applyReadImageTool`,
//!     pre-read gates, bounded `readBytes`, `fs/observed` emission, `presentCall`)
//!   - `upstream/dsh/packages/fs/tool-fs/src/image-error.ts:14-35` (`IMAGE_INPUT_ERROR_CODES`,
//!     `ImageInputErrorCode`, `ImageInputError`)
//!   - `upstream/dsh/packages/fs/tool-fs/src/read-target.ts:19-53` (`requireRegularReadTarget`,
//!     `resolveRegularReadTarget`)
//!   - `upstream/dsh/packages/attachment/attachment/src/types.ts:7-34,76-84` (`ImageMediaType`,
//!     `ImageAttachmentRef`, `ImageAttachmentLimits`)
//!   - `upstream/dsh/packages/attachment/attachment/src/error.ts:5-31` (`IMAGE_ADMISSION_ERROR_CODES`,
//!     `ATTACHMENT_ERROR_CODES`, `AttachmentError`)
//!   - `upstream/dsh/packages/attachment/attachment-local/src/index.ts:34-46`
//!     (`DEFAULT_MAX_IMAGE_BYTES`, `DEFAULT_MAX_MESSAGE_IMAGE_BYTES`,
//!     `DEFAULT_MAX_IMAGE_PIXELS`, `DEFAULT_MAX_IMAGE_DIMENSION`)
//!   - `upstream/dsh/packages/attachment/attachment-local/src/image.ts:127-146`
//!     (`detectImage` pixel and per-side dimension checks)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` (`declared_caps = [Cap::Fs]` on `read_image`,
//!     deny-by-default under `CapabilityGate`, Invariant #2)
//!   - `upstream/blood-guide/effects.txt:5-23` (all file reads go exclusively through the
//!     injected [`FileSystem`] seam via bounded `read_bytes`; zero ambient I/O in `harness-core`,
//!     Invariant #3)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums [`ImageMediaType`],
//!     [`ImageRouteCapability`], [`ImageReadErrorCode`])
//!   - `docs/blood-design.md` §1, §2, §7 & `AGENTS.md` §6 (structured five-field [`ImageReadError`])
//! - **Own design (`own-design`)**:
//!   - Pure-`std` header/container parsers (PNG/JPEG/WebP/GIF) validate format signatures,
//!     container completeness, and intrinsic dimensions without third-party image decoders
//!     (`sharp`/libvips pixel re-encoding and automatic downscaling are deferred to a future
//!     `harness-attachment` crate; [`ImageAttachmentSink`] provides the pluggable seam).
//!   - Pure-`std` FIPS 180-4 SHA-256 produces canonical `sha256:<64-hex>` attachment IDs when
//!     no external [`ImageAttachmentSink`] is mounted.
//!   - [`ImageRouteCapability`] models the LLM image-modality gate without coupling `harness-fs`
//!     to Cordis runtime services.

use std::fmt;
use std::sync::Arc;

use harness_caps::Cap;
use harness_core::{ToolDefinition, ToolErrorInfo, ToolExecutionSuccess, ToolFailure};
use harness_types::{ErrorCode, HarnessError};

use crate::tools::{json_escape, parse_args, require_regular_read_target, required_str, FsToolContext};
use crate::types::{FsError, FsErrorCode, FsObservation};

/// All `ImageInputError` wire codes classified before attachment storage
/// (`upstream/dsh/packages/fs/tool-fs/src/image-error.ts:14-17`).
pub const IMAGE_INPUT_ERROR_CODES: [&str; 2] = [
    "MODEL_DOES_NOT_SUPPORT_IMAGES",
    "IMAGE_UNSUPPORTED_FORMAT",
];

/// PNG 8-byte file signature (`upstream/dsh/packages/fs/tool-fs/src/read-image.ts:30`).
pub const PNG_SIGNATURE: [u8; 8] = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

/// JPEG 3-byte SOI+marker prefix (`upstream/dsh/packages/fs/tool-fs/src/read-image.ts:31`).
pub const JPEG_SIGNATURE: [u8; 3] = [0xff, 0xd8, 0xff];

/// Default maximum encoded bytes for one submitted image (50 MiB)
/// (`upstream/dsh/packages/attachment/attachment-local/src/index.ts:34`).
pub const DEFAULT_MAX_IMAGE_BYTES: usize = 50 * 1024 * 1024;

/// Default maximum aggregate image bytes per message (200 MiB)
/// (`upstream/dsh/packages/attachment/attachment-local/src/index.ts:38`).
pub const DEFAULT_MAX_MESSAGE_IMAGE_BYTES: usize = 200 * 1024 * 1024;

/// Default maximum intrinsic decoded pixels (`width * height`) for one image
/// (`upstream/dsh/packages/attachment/attachment-local/src/index.ts:40`).
pub const DEFAULT_MAX_IMAGE_PIXELS: u64 = 64_000_000;

/// Default maximum per-side pixel dimension (`width` and `height` independently)
/// (`upstream/dsh/packages/attachment/attachment-local/src/index.ts:46`).
pub const DEFAULT_MAX_IMAGE_DIMENSION: u32 = 65_535;

/// Raster image media types accepted by `read_image`
/// (`upstream/dsh/packages/attachment/attachment/src/types.ts:7`,
/// `upstream/dsh/packages/fs/tool-fs/src/read-image.ts:22-28`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ImageMediaType {
    Png,
    Jpeg,
    Webp,
    Gif,
}

impl ImageMediaType {
    /// All four supported image media types in canonical DSH order.
    pub const ALL: [ImageMediaType; 4] = [Self::Png, Self::Jpeg, Self::Webp, Self::Gif];

    /// Canonical MIME type wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::Webp => "image/webp",
            Self::Gif => "image/gif",
        }
    }
}

impl fmt::Display for ImageMediaType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Intrinsic image dimensions in pixels (`upstream/dsh/packages/fs/tool-fs/src/read-image.ts:87-95`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ImageDimensions {
    pub width: u32,
    pub height: u32,
}

/// Deployment limits enforced by `read_image`
/// (`upstream/dsh/packages/attachment/attachment/src/types.ts:76-84`,
/// `upstream/dsh/packages/attachment/attachment-local/src/index.ts:34-46`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageLimits {
    /// Inclusive byte cap for one submitted image.
    pub max_image_bytes: usize,
    /// Inclusive per-message aggregate byte cap (applied alongside `max_image_bytes`).
    pub max_message_image_bytes: usize,
    /// Maximum decoded pixel count (`width * height`).
    pub max_image_pixels: u64,
    /// Maximum per-side pixel dimension (`width` and `height` independently).
    pub max_image_dimension: u32,
    /// Accepted media types for this deployment.
    pub media_types: Vec<ImageMediaType>,
}

impl Default for ImageLimits {
    fn default() -> Self {
        Self {
            max_image_bytes: DEFAULT_MAX_IMAGE_BYTES,
            max_message_image_bytes: DEFAULT_MAX_MESSAGE_IMAGE_BYTES,
            max_image_pixels: DEFAULT_MAX_IMAGE_PIXELS,
            max_image_dimension: DEFAULT_MAX_IMAGE_DIMENSION,
            media_types: ImageMediaType::ALL.to_vec(),
        }
    }
}

impl ImageLimits {
    /// Effective single-read byte cap: `min(max_image_bytes, max_message_image_bytes)`
    /// (`upstream/dsh/packages/fs/tool-fs/src/read-image.ts:315`).
    pub fn effective_byte_cap(&self) -> usize {
        self.max_image_bytes.min(self.max_message_image_bytes)
    }

    /// Returns `true` when this deployment accepts `media_type`.
    pub fn accepts(&self, media_type: ImageMediaType) -> bool {
        self.media_types.contains(&media_type)
    }

    /// Override `max_image_bytes`.
    pub fn with_max_image_bytes(mut self, max_image_bytes: usize) -> Self {
        self.max_image_bytes = max_image_bytes;
        self
    }

    /// Override `max_message_image_bytes`.
    pub fn with_max_message_image_bytes(mut self, max_message_image_bytes: usize) -> Self {
        self.max_message_image_bytes = max_message_image_bytes;
        self
    }

    /// Override `max_image_pixels`.
    pub fn with_max_image_pixels(mut self, max_image_pixels: u64) -> Self {
        self.max_image_pixels = max_image_pixels;
        self
    }

    /// Override `max_image_dimension`.
    pub fn with_max_image_dimension(mut self, max_image_dimension: u32) -> Self {
        self.max_image_dimension = max_image_dimension;
        self
    }

    /// Override accepted media types.
    pub fn with_media_types(mut self, media_types: impl Into<Vec<ImageMediaType>>) -> Self {
        self.media_types = media_types.into();
        self
    }
}

/// Calling route's image-input capability gate
/// (`upstream/dsh/packages/fs/tool-fs/src/read-image.ts:116-132`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageRouteCapability {
    /// Resolved model explicitly declares image input modality.
    Supported,
    /// Resolved model does not declare image input (`MODEL_DOES_NOT_SUPPORT_IMAGES`).
    Unsupported { model: String },
    /// Route or LLM service could not be resolved (`TOOL_CONTEXT_UNAVAILABLE`).
    Unavailable,
}

/// Input passed to an optional [`ImageAttachmentSink`].
#[derive(Debug, Clone, Copy)]
pub struct ImageAttachmentSaveInput<'a> {
    pub data: &'a [u8],
    pub media_type: ImageMediaType,
    pub dimensions: ImageDimensions,
    pub name: Option<&'a str>,
}

/// Optional durable attachment-store seam for `read_image`
/// (`upstream/dsh/packages/fs/tool-fs/src/read-image.ts:327-334`).
pub trait ImageAttachmentSink: Send + Sync {
    /// Persist (and optionally normalize/downscale) validated image bytes, returning durable
    /// metadata or a structured [`ImageReadError`].
    fn save_image(
        &self,
        input: ImageAttachmentSaveInput<'_>,
    ) -> Result<ImageReadMetadata, ImageReadError>;
}

/// Committed image metadata matching DSH `ImageReadValue['image']` / `ImageAttachmentRef`
/// (`upstream/dsh/packages/fs/tool-fs/src/read-image.ts:76-96`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageReadMetadata {
    /// Content-addressed opaque attachment identifier (`sha256:<64-hex>`).
    pub attachment_id: String,
    /// Verified media type of the image.
    pub media_type: ImageMediaType,
    /// Encoded byte size of the image.
    pub bytes: usize,
    /// Intrinsic width in pixels.
    pub width: u32,
    /// Intrinsic height in pixels.
    pub height: u32,
    /// Optional basename stripped of local directory components.
    pub name: Option<String>,
    /// Pre-normalization dimensions, present only when storage reduced the image.
    pub original_dimensions: Option<ImageDimensions>,
}

/// Structured outcome returned by [`execute_read_image`]
/// (`upstream/dsh/packages/fs/tool-fs/src/read-image.ts:76-96,159-179`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageReadOutcome {
    /// Canonical absolute path in the filesystem provider's execution world.
    pub path: String,
    /// Committed image metadata.
    pub image: ImageReadMetadata,
    /// Model-facing XML envelope rendered by [`format_image_read_output`].
    pub rendered: String,
}

/// Pure call-card presentation matching `presentCall`
/// (`upstream/dsh/packages/fs/tool-fs/src/read-image.ts:355-363`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadImageCallView {
    pub card: &'static str,
    pub title: String,
    pub kind: &'static str,
    pub path: String,
}

/// Machine-routable error codes for `read_image` covering `ImageInputError`
/// (`image-error.ts:14-17`), `AttachmentError` (`attachment/src/error.ts:5-31`),
/// `FsError`, `ToolContextUnavailableError`, and `ToolArgsError`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ImageReadErrorCode {
    InvalidArgs,
    ToolContextUnavailable,
    ModelDoesNotSupportImages,
    ImageUnsupportedFormat,
    ImageDimensionTooLarge,
    ImageTooManyPixels,
    ImageTooLarge,
    ImagesTooLarge,
    UnsupportedImageType,
    InvalidImage,
    ImageTypeMismatch,
    AttachmentWriteFailed,
    Fs(FsErrorCode),
}

impl ImageReadErrorCode {
    /// Exact uppercase wire string matching DSH error codes.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidArgs => "INVALID_INPUT",
            Self::ToolContextUnavailable => "TOOL_CONTEXT_UNAVAILABLE",
            Self::ModelDoesNotSupportImages => "MODEL_DOES_NOT_SUPPORT_IMAGES",
            Self::ImageUnsupportedFormat => "IMAGE_UNSUPPORTED_FORMAT",
            Self::ImageDimensionTooLarge => "IMAGE_DIMENSION_TOO_LARGE",
            Self::ImageTooManyPixels => "IMAGE_TOO_MANY_PIXELS",
            Self::ImageTooLarge => "IMAGE_TOO_LARGE",
            Self::ImagesTooLarge => "IMAGES_TOO_LARGE",
            Self::UnsupportedImageType => "UNSUPPORTED_IMAGE_TYPE",
            Self::InvalidImage => "INVALID_IMAGE",
            Self::ImageTypeMismatch => "IMAGE_TYPE_MISMATCH",
            Self::AttachmentWriteFailed => "ATTACHMENT_WRITE_FAILED",
            Self::Fs(code) => code.as_str(),
        }
    }

    /// DSH error class name reported in `ToolErrorInfo::name`.
    pub const fn error_name(self) -> &'static str {
        match self {
            Self::InvalidArgs => "ToolArgsError",
            Self::ToolContextUnavailable => "ToolContextUnavailableError",
            Self::ModelDoesNotSupportImages | Self::ImageUnsupportedFormat => "ImageInputError",
            Self::ImageDimensionTooLarge
            | Self::ImageTooManyPixels
            | Self::ImageTooLarge
            | Self::ImagesTooLarge
            | Self::UnsupportedImageType
            | Self::InvalidImage
            | Self::ImageTypeMismatch
            | Self::AttachmentWriteFailed => "AttachmentError",
            Self::Fs(_) => "FsError",
        }
    }

    /// Map onto the workspace [`ErrorCode`] registry.
    pub const fn to_harness_error_code(self) -> ErrorCode {
        match self {
            Self::InvalidArgs
            | Self::ImageUnsupportedFormat
            | Self::ImageDimensionTooLarge
            | Self::ImageTooManyPixels
            | Self::ImageTooLarge
            | Self::ImagesTooLarge
            | Self::UnsupportedImageType
            | Self::InvalidImage
            | Self::ImageTypeMismatch => ErrorCode::InvalidInput,
            Self::ToolContextUnavailable | Self::ModelDoesNotSupportImages => {
                ErrorCode::InvalidState
            }
            Self::AttachmentWriteFailed => ErrorCode::IoError,
            Self::Fs(code) => code.to_harness_error_code(),
        }
    }
}

impl fmt::Display for ImageReadErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured five-field failure returned by `read_image` (AGENTS §6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageReadError {
    /// Stable machine-routable failure code.
    pub code: ImageReadErrorCode,
    /// DSH-compatible model-facing diagnostic message.
    pub message: String,
    /// What precondition or format was expected.
    pub expected: String,
    /// What was actually observed.
    pub found: String,
    /// Crate/module symbol and DSH source provenance.
    pub location: String,
    /// Actionable remediation hint for agents/callers.
    pub fix_hint: String,
    /// Optional sanitized underlying cause description.
    pub cause: Option<String>,
}

impl ImageReadError {
    /// Construct a fully structured [`ImageReadError`].
    pub fn new(
        code: ImageReadErrorCode,
        message: impl Into<String>,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: impl Into<String>,
        fix_hint: impl Into<String>,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            expected: expected.into(),
            found: found.into(),
            location: location.into(),
            fix_hint: fix_hint.into(),
            cause: None,
        }
    }

    /// Attach a sanitized underlying cause string.
    pub fn with_cause(mut self, cause: impl Into<String>) -> Self {
        self.cause = Some(cause.into());
        self
    }

    /// Lift an [`FsError`] into an [`ImageReadError`], preserving all five structured fields.
    pub fn from_fs_error(err: FsError) -> Self {
        Self {
            code: ImageReadErrorCode::Fs(err.code),
            message: err.message,
            expected: err.expected,
            found: err.found,
            location: err.location,
            fix_hint: err.fix_hint,
            cause: err.cause,
        }
    }

    /// Project into the workspace [`HarnessError`].
    pub fn to_harness_error(&self) -> HarnessError {
        HarnessError::new(
            self.code.to_harness_error_code(),
            self.expected.clone(),
            format!("[{}] {}: {}", self.code, self.message, self.found),
            self.location.clone(),
            self.fix_hint.clone(),
        )
    }

    /// Project into a [`ToolFailure`] preserving DSH `ToolErrorInfo` (`name` + `code`).
    pub fn to_tool_failure(&self) -> ToolFailure {
        let mut info = ToolErrorInfo::new(self.code.error_name(), self.code.as_str());
        if let Some(ref cause) = self.cause {
            info = info.with_reason(cause.clone());
        }
        ToolFailure::with_info(self.message.clone(), info)
    }
}

impl fmt::Display for ImageReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {} (expected: {}; found: {}; at: {}; hint: {})",
            self.code, self.message, self.expected, self.found, self.location, self.fix_hint
        )
    }
}

impl std::error::Error for ImageReadError {}

/// Dependency bundle for [`execute_read_image`] and [`read_image_tool`].
#[derive(Clone)]
pub struct ReadImageContext {
    /// Underlying filesystem tool context (`FileSystem`, optional policy, owner, session cwd).
    pub fs_ctx: FsToolContext,
    /// Deployment image limits (byte caps, pixel/dimension bounds, accepted media types).
    pub limits: ImageLimits,
    /// Calling model route's image-input capability (`assertImageCapableRoute`).
    pub route_capability: ImageRouteCapability,
    /// Whether an attachment store is mounted (false reproduces `read-image.ts:302-305`).
    pub attachment_service_available: bool,
    /// Optional pluggable attachment store sink for persistence / downscaling.
    pub attachment_sink: Option<Arc<dyn ImageAttachmentSink>>,
}

impl ReadImageContext {
    /// Construct a context backed by `fs_ctx` with DSH default [`ImageLimits`] and an
    /// image-capable route.
    pub fn new(fs_ctx: FsToolContext) -> Self {
        Self {
            fs_ctx,
            limits: ImageLimits::default(),
            route_capability: ImageRouteCapability::Supported,
            attachment_service_available: true,
            attachment_sink: None,
        }
    }

    /// Override [`ImageLimits`].
    pub fn with_limits(mut self, limits: ImageLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Override [`ImageRouteCapability`].
    pub fn with_route_capability(mut self, capability: ImageRouteCapability) -> Self {
        self.route_capability = capability;
        self
    }

    /// Mark whether an attachment service is mounted.
    pub fn with_attachment_service_available(mut self, available: bool) -> Self {
        self.attachment_service_available = available;
        self
    }

    /// Attach a custom [`ImageAttachmentSink`].
    pub fn with_attachment_sink(mut self, sink: Arc<dyn ImageAttachmentSink>) -> Self {
        self.attachment_sink = Some(sink);
        self
    }
}

/// Extract the path extension matching Node `path.extname` semantics (including `".hidden" -> ""`
/// and `"foo." -> "."`; verified against `read-image.spec.ts:413-424`).
pub fn path_extname(file_path: &str) -> &str {
    let base = path_basename(file_path);
    if base.is_empty() || base == "." || base == ".." {
        return "";
    }
    match base.rfind('.') {
        Some(0) | None => "",
        Some(dot) => &base[dot..],
    }
}

/// Extract the final path component matching Node `path.basename`.
pub fn path_basename(file_path: &str) -> &str {
    let trimmed = file_path.trim_end_matches(['/', '\\']);
    if trimmed.is_empty() {
        return "";
    }
    match trimmed.rfind(['/', '\\']) {
        Some(idx) => &trimmed[idx + 1..],
        None => trimmed,
    }
}

/// Map a model-supplied path to its declared image media type by extension (case-insensitive)
/// (`upstream/dsh/packages/fs/tool-fs/src/read-image.ts:22-28,102-104`).
pub fn image_media_type_for_path(file_path: &str) -> Option<ImageMediaType> {
    let ext = path_extname(file_path).to_ascii_lowercase();
    match ext.as_str() {
        ".png" => Some(ImageMediaType::Png),
        ".jpg" | ".jpeg" => Some(ImageMediaType::Jpeg),
        ".webp" => Some(ImageMediaType::Webp),
        ".gif" => Some(ImageMediaType::Gif),
        _ => None,
    }
}

/// Identify the media type declared by a supported image file signature
/// (`upstream/dsh/packages/fs/tool-fs/src/read-image.ts:30-57`).
pub fn sniff_image_media_type(data: &[u8]) -> Option<ImageMediaType> {
    if data.starts_with(&PNG_SIGNATURE) {
        return Some(ImageMediaType::Png);
    }
    if data.starts_with(&JPEG_SIGNATURE) {
        return Some(ImageMediaType::Jpeg);
    }
    if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        return Some(ImageMediaType::Gif);
    }
    if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        return Some(ImageMediaType::Webp);
    }
    None
}

/// Pure-`std` header and container completeness parser for PNG, JPEG, WebP, and GIF.
///
/// Returns `None` for truncated, corrupt, or zero-dimension payloads.
pub fn parse_image_dimensions(
    media_type: ImageMediaType,
    data: &[u8],
) -> Option<ImageDimensions> {
    match media_type {
        ImageMediaType::Png => parse_png_dimensions(data),
        ImageMediaType::Jpeg => parse_jpeg_dimensions(data),
        ImageMediaType::Webp => parse_webp_dimensions(data),
        ImageMediaType::Gif => parse_gif_dimensions(data),
    }
}

fn parse_png_dimensions(data: &[u8]) -> Option<ImageDimensions> {
    // 8-byte signature + 4-byte len + 4-byte "IHDR" + 13-byte IHDR + 4-byte CRC = 33 bytes minimum.
    if data.len() < 33 || !data.starts_with(&PNG_SIGNATURE) {
        return None;
    }
    let ihdr_len = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);
    if ihdr_len != 13 || &data[12..16] != b"IHDR" {
        return None;
    }
    let width = u32::from_be_bytes([data[16], data[17], data[18], data[19]]);
    let height = u32::from_be_bytes([data[20], data[21], data[22], data[23]]);
    if width == 0 || height == 0 {
        return None;
    }
    let bit_depth = data[24];
    let color_type = data[25];
    let compression = data[26];
    let filter = data[27];
    let interlace = data[28];
    if !matches!(bit_depth, 1 | 2 | 4 | 8 | 16)
        || !matches!(color_type, 0 | 2 | 3 | 4 | 6)
        || compression != 0
        || filter != 0
        || interlace > 1
    {
        return None;
    }

    // Walk chunk framing to catch truncated files lacking a complete IEND chunk.
    let mut pos = 8usize;
    let mut saw_iend = false;
    while pos.checked_add(12).is_some_and(|end| end <= data.len()) {
        let len = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]])
            as usize;
        let chunk_type = &data[pos + 4..pos + 8];
        let next = pos.checked_add(12)?.checked_add(len)?;
        if next > data.len() {
            return None;
        }
        if chunk_type == b"IEND" {
            if len != 0 {
                return None;
            }
            saw_iend = true;
            break;
        }
        pos = next;
    }
    if saw_iend {
        Some(ImageDimensions { width, height })
    } else {
        None
    }
}

fn parse_gif_dimensions(data: &[u8]) -> Option<ImageDimensions> {
    // 6-byte header + 7-byte Logical Screen Descriptor + at least 1-byte trailer (0x3B).
    if data.len() < 14 || !(data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a")) {
        return None;
    }
    let width = u16::from_le_bytes([data[6], data[7]]) as u32;
    let height = u16::from_le_bytes([data[8], data[9]]) as u32;
    if width == 0 || height == 0 {
        return None;
    }
    let packed = data[10];
    let gct_bytes = if (packed & 0x80) != 0 {
        3usize * (1usize << ((packed & 0x07) + 1))
    } else {
        0
    };
    if 13usize.checked_add(gct_bytes)? >= data.len() {
        return None;
    }
    // Complete GIF streams terminate with the 0x3B trailer byte.
    if data.last() != Some(&0x3b) {
        return None;
    }
    Some(ImageDimensions { width, height })
}

fn parse_webp_dimensions(data: &[u8]) -> Option<ImageDimensions> {
    if data.len() < 20 || &data[0..4] != b"RIFF" || &data[8..12] != b"WEBP" {
        return None;
    }
    let riff_size = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as usize;
    if riff_size < 12 || 8usize.checked_add(riff_size)? > data.len() {
        return None;
    }
    let fourcc = &data[12..16];
    let chunk_size = u32::from_le_bytes([data[16], data[17], data[18], data[19]]) as usize;
    if 20usize.checked_add(chunk_size)? > data.len() {
        return None;
    }

    let (width, height) = match fourcc {
        b"VP8 " => {
            if chunk_size < 10 || data.len() < 30 {
                return None;
            }
            // Keyframe bit (bit 0 of frame tag) must be 0, followed by VP8 start code 9D 01 2A.
            if (data[20] & 0x01) != 0 || &data[23..26] != &[0x9d, 0x01, 0x2a] {
                return None;
            }
            let w = (u16::from_le_bytes([data[26], data[27]]) & 0x3fff) as u32;
            let h = (u16::from_le_bytes([data[28], data[29]]) & 0x3fff) as u32;
            (w, h)
        }
        b"VP8L" => {
            if chunk_size < 5 || data.len() < 25 || data[20] != 0x2f {
                return None;
            }
            let bits = u32::from_le_bytes([data[21], data[22], data[23], data[24]]);
            let w = (bits & 0x3fff) + 1;
            let h = ((bits >> 14) & 0x3fff) + 1;
            (w, h)
        }
        b"VP8X" => {
            if chunk_size < 10 || data.len() < 30 {
                return None;
            }
            let w = 1
                + (data[24] as u32
                    | ((data[25] as u32) << 8)
                    | ((data[26] as u32) << 16));
            let h = 1
                + (data[27] as u32
                    | ((data[28] as u32) << 8)
                    | ((data[29] as u32) << 16));
            (w, h)
        }
        _ => return None,
    };

    if width == 0 || height == 0 {
        return None;
    }
    Some(ImageDimensions { width, height })
}

fn parse_jpeg_dimensions(data: &[u8]) -> Option<ImageDimensions> {
    if data.len() < 4 || !data.starts_with(&JPEG_SIGNATURE) {
        return None;
    }
    let mut pos = 2usize;
    let mut dims: Option<ImageDimensions> = None;
    let mut saw_eoi = false;

    while pos < data.len() {
        if data[pos] != 0xff {
            return None;
        }
        while pos < data.len() && data[pos] == 0xff {
            pos += 1;
        }
        if pos >= data.len() {
            return None;
        }
        let marker = data[pos];
        pos += 1;

        match marker {
            // EOI (End of Image)
            0xd9 => {
                saw_eoi = true;
                break;
            }
            // Standalone markers with no payload length
            0x00 | 0x01 | 0xd0..=0xd8 => continue,
            _ => {
                if pos.checked_add(2)? > data.len() {
                    return None;
                }
                let seg_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
                if seg_len < 2 || pos.checked_add(seg_len)? > data.len() {
                    return None;
                }

                // SOF markers (baseline, extended, progressive, lossless, differential, arithmetic)
                if matches!(
                    marker,
                    0xc0..=0xc3 | 0xc5..=0xc7 | 0xc9..=0xcb | 0xcd..=0xcf
                ) {
                    if seg_len < 7 {
                        return None;
                    }
                    let height = u16::from_be_bytes([data[pos + 3], data[pos + 4]]) as u32;
                    let width = u16::from_be_bytes([data[pos + 5], data[pos + 6]]) as u32;
                    if width == 0 || height == 0 {
                        return None;
                    }
                    dims = Some(ImageDimensions { width, height });
                }

                pos += seg_len;

                // SOS (Start of Scan): skip byte-stuffed entropy data until next real marker.
                if marker == 0xda {
                    let mut found_marker = false;
                    while pos < data.len() {
                        if data[pos] == 0xff {
                            let mut next = pos + 1;
                            while next < data.len() && data[next] == 0xff {
                                next += 1;
                            }
                            if next >= data.len() {
                                return None;
                            }
                            let m = data[next];
                            if m == 0x00 || (0xd0..=0xd7).contains(&m) {
                                pos = next + 1;
                                continue;
                            }
                            // Rewind to the 0xFF prefix so the outer loop handles `m`.
                            pos = next - 1;
                            found_marker = true;
                            break;
                        }
                        pos += 1;
                    }
                    if !found_marker {
                        return None;
                    }
                }
            }
        }
    }

    if saw_eoi {
        dims
    } else {
        None
    }
}

/// Format an image read as the model-facing envelope beside its image block
/// (`upstream/dsh/packages/fs/tool-fs/src/read-image.ts:159-179`).
pub fn format_image_read_output(display_path: &str, image: &ImageReadMetadata) -> String {
    let mut scaled = String::new();
    if let Some(orig) = image.original_dimensions {
        if image.width > 0 && image.height > 0 {
            let x = format!("{:.2}", orig.width as f64 / image.width as f64);
            let y = format!("{:.2}", orig.height as f64 / image.height as f64);
            let advice = if x == y {
                format!("multiply coordinates by {x}")
            } else {
                format!("multiply x coordinates by {x} and y coordinates by {y}")
            };
            scaled = format!(
                " (downscaled from {}x{} px; {advice} to locate features in the original file)",
                orig.width, orig.height
            );
        }
    }
    format!(
        "<path>{display_path}</path>\n<type>image</type>\n<content>\n{} image, {}x{} px, {} bytes{scaled}\n</content>",
        image.media_type, image.width, image.height, image.bytes
    )
}

/// Pure call-card projection matching `presentCall`
/// (`upstream/dsh/packages/fs/tool-fs/src/read-image.ts:355-363`).
pub fn present_read_image_call(file_path: &str) -> ReadImageCallView {
    ReadImageCallView {
        card: "generic",
        title: format!("Read image {file_path}"),
        kind: "read",
        path: file_path.to_owned(),
    }
}

/// Pure-`std` FIPS 180-4 SHA-256 content-addressed identifier (`sha256:<64-hex>`).
pub fn sha256_attachment_id(data: &[u8]) -> String {
    let digest = sha256(data);
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn assert_deployment_accepts(
    limits: &ImageLimits,
    media_type: ImageMediaType,
    display_path: &str,
) -> Result<(), ImageReadError> {
    if !limits.accepts(media_type) {
        return Err(ImageReadError::new(
            ImageReadErrorCode::ImageUnsupportedFormat,
            format!(
                "cannot read \"{display_path}\": {media_type} images are not accepted by this deployment"
            ),
            format!("one of {:?}", limits.media_types),
            media_type.as_str(),
            "harness-fs::read_image::assert_deployment_accepts (dsh tool-fs/src/read-image.ts:135-139)",
            "convert the image to an accepted format or update deployment image limits",
        ));
    }
    Ok(())
}

fn assert_image_capable_route(
    route: &ImageRouteCapability,
    requested_path: &str,
) -> Result<(), ImageReadError> {
    match route {
        ImageRouteCapability::Supported => Ok(()),
        ImageRouteCapability::Unavailable => Err(ImageReadError::new(
            ImageReadErrorCode::ToolContextUnavailable,
            format!(
                "cannot read \"{requested_path}\" as an image: the current model route could not be resolved"
            ),
            "resolved provider/model route and llm service",
            "route unavailable",
            "harness-fs::read_image::assert_image_capable_route (dsh tool-fs/src/read-image.ts:121-123)",
            "ensure an active agent route and llm service are configured",
        )),
        ImageRouteCapability::Unsupported { model } => Err(ImageReadError::new(
            ImageReadErrorCode::ModelDoesNotSupportImages,
            format!(
                "cannot read \"{requested_path}\" as an image: model \"{model}\" does not declare image input; switch to an image-capable model to read images"
            ),
            "model declaring `image` input modality",
            format!("model \"{model}\" without image input"),
            "harness-fs::read_image::assert_image_capable_route (dsh tool-fs/src/read-image.ts:125-131)",
            "switch to a model that declares image input before calling read_image",
        )),
    }
}

/// Enrich a storage-level failure with the target path and DSH model-facing remedy
/// (`upstream/dsh/packages/fs/tool-fs/src/read-image.ts:196-245`).
fn wrap_save_failure(
    err: ImageReadError,
    limits: &ImageLimits,
    display_path: &str,
    extension: &str,
    media_type: ImageMediaType,
    sniffed: bool,
) -> ImageReadError {
    let detail = match err.code {
        ImageReadErrorCode::ImageDimensionTooLarge => Some(format!(
            "at least one image side exceeds the {}px limit; downscale the image and read the smaller copy",
            limits.max_image_dimension
        )),
        ImageReadErrorCode::ImageTooManyPixels => Some(format!(
            "the image exceeds the {}-pixel decoded-size limit; downscale the image and read the smaller copy",
            limits.max_image_pixels
        )),
        ImageReadErrorCode::ImageTooLarge | ImageReadErrorCode::ImagesTooLarge => Some(
            "the image cannot be stored within the deployment's byte limits; downscale the image and read the smaller copy"
                .to_owned(),
        ),
        ImageReadErrorCode::UnsupportedImageType => {
            Some(format!("{media_type} images are not accepted by this deployment"))
        }
        ImageReadErrorCode::InvalidImage => Some(
            "the bytes do not decode as a supported PNG/JPEG/WebP/GIF image; the file may be truncated or corrupt"
                .to_owned(),
        ),
        ImageReadErrorCode::ImageTypeMismatch => Some(if sniffed {
            format!(
                "the file signature claims {media_type}, but the bytes decode as a different image format; the file may be corrupt"
            )
        } else {
            format!(
                "the {extension} extension declares {media_type}, but the bytes use a different image format; rename the file to match its actual format if it is PNG/JPEG/WebP/GIF, or convert it to one of those formats"
            )
        }),
        ImageReadErrorCode::AttachmentWriteFailed
            if err.message.to_ascii_lowercase().contains("16-bit png") =>
        {
            Some(
                "the 16-bit PNG could not be converted to the normalized 8-bit sRGB form; convert it to an 8-bit PNG/JPEG/WebP and retry"
                    .to_owned(),
            )
        }
        _ => None,
    };

    match detail {
        Some(detail) => ImageReadError::new(
            err.code,
            format!("cannot read \"{display_path}\": {detail}"),
            err.expected,
            err.found,
            err.location,
            err.fix_hint,
        )
        .with_cause(err.message),
        None => err,
    }
}

/// Execute `read_image` directly against [`ReadImageContext`]
/// (`upstream/dsh/packages/fs/tool-fs/src/read-image.ts:287-352`).
pub fn execute_read_image(
    ctx: &ReadImageContext,
    file_path: &str,
) -> Result<ImageReadOutcome, ImageReadError> {
    if file_path.trim().is_empty() {
        return Err(ImageReadError::new(
            ImageReadErrorCode::InvalidArgs,
            "file_path must be a non-empty string",
            "non-empty file_path string",
            format!("{file_path:?}"),
            "harness-fs::read_image::execute_read_image (dsh tool-fs/src/read-image.ts:288)",
            "provide a non-empty path to a PNG/JPEG/WebP/GIF file",
        ));
    }

    // Pre-read gates run before any filesystem I/O (read-image.ts:290-308).
    let extension = path_extname(file_path).to_ascii_lowercase();
    let declared = image_media_type_for_path(file_path);
    if declared.is_none() && !extension.is_empty() {
        return Err(ImageReadError::new(
            ImageReadErrorCode::ImageUnsupportedFormat,
            format!(
                "cannot read \"{file_path}\": the {extension} extension does not declare a supported image format; read_image accepts PNG/JPEG/WebP/GIF files, including extension-less files in those formats"
            ),
            "extension .png/.jpg/.jpeg/.webp/.gif or extension-less image",
            format!("extension \"{extension}\""),
            "harness-fs::read_image::execute_read_image (dsh tool-fs/src/read-image.ts:296-301)",
            "pass a PNG/JPEG/WebP/GIF file or read text files with the `read` tool",
        ));
    }

    if !ctx.attachment_service_available {
        return Err(ImageReadError::new(
            ImageReadErrorCode::ToolContextUnavailable,
            format!("cannot read \"{file_path}\" as an image: no attachment service is mounted"),
            "mounted attachment store service",
            "attachment service unavailable",
            "harness-fs::read_image::execute_read_image (dsh tool-fs/src/read-image.ts:302-305)",
            "mount an attachment service before invoking read_image",
        ));
    }

    if let Some(mt) = declared {
        assert_deployment_accepts(&ctx.limits, mt, file_path)?;
    }
    assert_image_capable_route(&ctx.route_capability, file_path)?;

    // Resolve and require regular file (`read-image.ts:310-311`, `read-target.ts:19-53`).
    let resolve_opts = ctx.fs_ctx.resolve_options();
    let target = ctx
        .fs_ctx
        .fs
        .resolve(file_path, &resolve_opts)
        .map_err(ImageReadError::from_fs_error)?;
    let stat = ctx
        .fs_ctx
        .fs
        .stat(&target, None)
        .map_err(ImageReadError::from_fs_error)?;
    let info = require_regular_read_target(&ctx.fs_ctx, &target, stat)
        .map_err(ImageReadError::from_fs_error)?;

    // Bounded raw-byte read via seam (`read-image.ts:313-316`).
    let byte_cap = ctx.limits.effective_byte_cap();
    let data = ctx
        .fs_ctx
        .fs
        .read_bytes(&target, byte_cap, None)
        .map_err(ImageReadError::from_fs_error)?;

    let sniffed_type = sniff_image_media_type(&data);
    let (media_type, sniffed) = match declared {
        Some(decl) => (decl, false),
        None => match sniffed_type {
            Some(mt) => (mt, true),
            None => {
                return Err(ImageReadError::new(
                    ImageReadErrorCode::ImageUnsupportedFormat,
                    format!(
                        "cannot read \"{}\": the file content is not a supported image format; read_image accepts PNG/JPEG/WebP/GIF",
                        target.display_path
                    ),
                    "PNG, JPEG, WebP, or GIF magic signature",
                    format!("{} bytes with unrecognized signature", data.len()),
                    "harness-fs::read_image::execute_read_image (dsh tool-fs/src/read-image.ts:317-323)",
                    "pass a valid PNG/JPEG/WebP/GIF image or use `read` for text files",
                ));
            }
        },
    };

    if sniffed {
        assert_deployment_accepts(&ctx.limits, media_type, &target.display_path)?;
    }

    // Format mismatch: extension declared one format while bytes carry another supported image signature.
    if !sniffed {
        if let Some(actual) = sniffed_type {
            if actual != media_type {
                return Err(ImageReadError::new(
                    ImageReadErrorCode::ImageTypeMismatch,
                    format!(
                        "cannot read \"{}\": the {extension} extension declares {media_type}, but the bytes use a different image format; rename the file to match its actual format if it is PNG/JPEG/WebP/GIF, or convert it to one of those formats",
                        target.display_path
                    ),
                    media_type.as_str(),
                    actual.as_str(),
                    "harness-fs::read_image::execute_read_image (dsh tool-fs/src/read-image.ts:219-222)",
                    "rename the file to match its actual image format or convert it",
                ));
            }
        }
    }

    // Pure-std container & dimension parsing (catches truncated/corrupt files).
    let dimensions = parse_image_dimensions(media_type, &data).ok_or_else(|| {
        ImageReadError::new(
            ImageReadErrorCode::InvalidImage,
            format!(
                "cannot read \"{}\": the bytes do not decode as a supported PNG/JPEG/WebP/GIF image; the file may be truncated or corrupt",
                target.display_path
            ),
            format!("valid complete {media_type} header and container"),
            format!("{} bytes failed {media_type} header/structure validation", data.len()),
            "harness-fs::read_image::execute_read_image (dsh tool-fs/src/read-image.ts:217-218, attachment-local/src/image.ts:141-145)",
            "verify the image file is complete and not truncated or corrupted",
        )
    })?;

    // Decoded-pixel limit check (`attachment-local/src/image.ts:135-137`, `read-image.ts:209-210`).
    let pixels = (dimensions.width as u64).saturating_mul(dimensions.height as u64);
    if pixels > ctx.limits.max_image_pixels {
        return Err(ImageReadError::new(
            ImageReadErrorCode::ImageTooManyPixels,
            format!(
                "cannot read \"{}\": the image exceeds the {}-pixel decoded-size limit; downscale the image and read the smaller copy",
                target.display_path, ctx.limits.max_image_pixels
            ),
            format!("<= {} pixels", ctx.limits.max_image_pixels),
            format!("{}x{} ({pixels} pixels)", dimensions.width, dimensions.height),
            "harness-fs::read_image::execute_read_image (dsh tool-fs/src/read-image.ts:209-210, attachment-local/src/image.ts:135-137)",
            "downscale the image so width * height fits within max_image_pixels",
        ));
    }

    // Per-side dimension limit check (`attachment-local/src/image.ts:138-140`, `read-image.ts:207-208`).
    if dimensions.width > ctx.limits.max_image_dimension
        || dimensions.height > ctx.limits.max_image_dimension
    {
        return Err(ImageReadError::new(
            ImageReadErrorCode::ImageDimensionTooLarge,
            format!(
                "cannot read \"{}\": at least one image side exceeds the {}px limit; downscale the image and read the smaller copy",
                target.display_path, ctx.limits.max_image_dimension
            ),
            format!("width and height <= {}px", ctx.limits.max_image_dimension),
            format!("{}x{} px", dimensions.width, dimensions.height),
            "harness-fs::read_image::execute_read_image (dsh tool-fs/src/read-image.ts:207-208, attachment-local/src/image.ts:138-140)",
            "downscale the image so both dimensions fit within max_image_dimension",
        ));
    }

    let base_name = path_basename(&target.display_path);
    let name = (!base_name.is_empty()).then(|| base_name.to_owned());

    let image = match ctx.attachment_sink.as_ref() {
        Some(sink) => sink
            .save_image(ImageAttachmentSaveInput {
                data: &data,
                media_type,
                dimensions,
                name: name.as_deref(),
            })
            .map_err(|err| {
                wrap_save_failure(
                    err,
                    &ctx.limits,
                    &target.display_path,
                    &extension,
                    media_type,
                    sniffed,
                )
            })?,
        None => ImageReadMetadata {
            attachment_id: sha256_attachment_id(&data),
            media_type,
            bytes: data.len(),
            width: dimensions.width,
            height: dimensions.height,
            name,
            original_dimensions: None,
        },
    };

    ctx.fs_ctx.emit_observed(
        &target,
        FsObservation::Present {
            version: info.version,
        },
    );

    let path = ctx.fs_ctx.fs.process_path(&target);
    let rendered = format_image_read_output(&path, &image);
    Ok(ImageReadOutcome {
        path,
        image,
        rendered,
    })
}

/// Construct the model-facing `read_image` [`ToolDefinition`] (`declared_caps = [Cap::Fs]`)
/// (`upstream/dsh/packages/fs/tool-fs/src/read-image.ts:258-365`).
pub fn read_image_tool(ctx: ReadImageContext) -> ToolDefinition {
    ToolDefinition::new(
        "read_image",
        "Read a PNG/JPEG/WebP/GIF file and return the image itself. Large images are downscaled automatically; do not install image libraries or create thumbnails to inspect an image (requires Cap::Fs).",
        move |req| {
            let args = parse_args(req)?;
            let file_path = required_str(&args, "file_path")?;
            let outcome =
                execute_read_image(&ctx, file_path).map_err(|err| err.to_tool_failure())?;
            let value = format_read_image_value_json(&outcome);
            Ok(ToolExecutionSuccess::new(value, vec![outcome.rendered]))
        },
    )
    .with_declared_caps([Cap::Fs])
}

fn format_read_image_value_json(outcome: &ImageReadOutcome) -> String {
    let img = &outcome.image;
    let mut img_fields = format!(
        "{{\"attachmentId\":{},\"mediaType\":{},\"bytes\":{},\"width\":{},\"height\":{}",
        json_escape(&img.attachment_id),
        json_escape(img.media_type.as_str()),
        img.bytes,
        img.width,
        img.height,
    );
    if let Some(ref name) = img.name {
        img_fields.push_str(&format!(",\"name\":{}", json_escape(name)));
    }
    if let Some(orig) = img.original_dimensions {
        img_fields.push_str(&format!(
            ",\"originalDimensions\":{{\"width\":{},\"height\":{}}}",
            orig.width, orig.height
        ));
    }
    img_fields.push('}');
    format!(
        "{{\"path\":{},\"image\":{img_fields}}}",
        json_escape(&outcome.path)
    )
}
