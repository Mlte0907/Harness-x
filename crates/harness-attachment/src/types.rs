//! Durable attachment vocabulary and request-image shapes.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/attachment/attachment/src/types.ts:1-173`
//!     (`ImageMediaType`, `ImageAttachmentRef`, `FileAttachmentRef`, `EncodedFileAttachment`,
//!     `SaveFileAttachment`, `ImageAttachmentLimits`, `EncodedImageAttachment`,
//!     `PromptContentPart`, `AttachmentAdmissionPart`, `AdmittedPromptContentPart`,
//!     `SaveImageAttachment`, `StoredImageAttachment`, `ImageRequestTarget`,
//!     `RequestImageAttachment`)
//!   - `upstream/dsh/packages/attachment/attachment/src/index.ts:75` (`SERVICE_NAME`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums `ImageMediaType`,
//!     `ImageSampleDepth`, `ImageColorSpace`, `PromptContentPart`, `AttachmentAdmissionPart`,
//!     `AdmittedPromptContentPart`)
//!   - `AGENTS.md` §6 (manual `Debug` redacts raw bytes, base64 payloads, display names, and text
//!     to byte lengths)

use std::fmt;

use crate::brand::{AttachmentId, ImageVariantId};

/// Cordis service registration name (`index.ts:75`).
pub const SERVICE_NAME: &str = "attachments";

/// Maximum UTF-8 byte length for optional display names (DoS cap).
pub const MAX_NAME_BYTES: usize = 4 * 1024;

/// Maximum prompt/batch items processed in one admission call (DoS cap).
pub const MAX_BATCH_PARTS: usize = 1024;

/// Maximum base64 input byte length accepted by pure admission decoders (DoS cap, 64 MiB).
pub const MAX_BASE64_INPUT_BYTES: usize = 64 * 1024 * 1024;

/// All version-one raster image media types (`types.ts:8`).
pub const ALL_IMAGE_MEDIA_TYPES: [ImageMediaType; 4] = [
    ImageMediaType::Png,
    ImageMediaType::Jpeg,
    ImageMediaType::Webp,
    ImageMediaType::Gif,
];

/// Raster image formats accepted by the version-one attachment path (`types.ts:8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ImageMediaType {
    /// `image/png`
    Png,
    /// `image/jpeg`
    Jpeg,
    /// `image/webp`
    Webp,
    /// `image/gif`
    Gif,
}

impl ImageMediaType {
    /// Wire MIME string (`types.ts:8`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::Webp => "image/webp",
            Self::Gif => "image/gif",
        }
    }

    /// Parse a wire MIME string into a closed [`ImageMediaType`].
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "image/png" => Some(Self::Png),
            "image/jpeg" => Some(Self::Jpeg),
            "image/webp" => Some(Self::Webp),
            "image/gif" => Some(Self::Gif),
            _ => None,
        }
    }
}

impl fmt::Display for ImageMediaType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Integer width and height pair (`types.ts:22,29-32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ImageDimensions {
    /// Width in pixels.
    pub width: u64,
    /// Height in pixels.
    pub height: u64,
}

/// Durable, serializable reference to one immutable normalized image (`types.ts:11-33`).
#[derive(Clone, PartialEq, Eq)]
pub struct ImageAttachmentRef {
    /// Opaque storage identifier; never a filesystem path or bearer URL.
    pub attachment_id: AttachmentId,
    /// Media type verified from the stored bytes.
    pub media_type: ImageMediaType,
    /// Exact encoded byte length.
    pub bytes: u64,
    /// Intrinsic encoded width in pixels.
    pub width: u64,
    /// Intrinsic encoded height in pixels.
    pub height: u64,
    /// Logical dimensions of the full image with origin at top-left, when coordinate mapping applies.
    pub coordinate_space: Option<ImageDimensions>,
    /// Optional display name stripped of local path information.
    pub name: Option<String>,
    /// Orientation-applied input dimensions before normalization scaling, when reduced.
    pub original_dimensions: Option<ImageDimensions>,
}

impl fmt::Debug for ImageAttachmentRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImageAttachmentRef")
            .field("attachment_id", &self.attachment_id)
            .field("media_type", &self.media_type)
            .field("bytes", &self.bytes)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("coordinate_space", &self.coordinate_space)
            .field("name_bytes", &self.name.as_ref().map(String::len))
            .field("original_dimensions", &self.original_dimensions)
            .finish()
    }
}

/// Durable, serializable reference to one verbatim stored file (`types.ts:40-47`).
#[derive(Clone, PartialEq, Eq)]
pub struct FileAttachmentRef {
    /// Opaque content-addressed storage identifier; never a filesystem path or bearer URL.
    pub attachment_id: AttachmentId,
    /// Sanitized display filename, also the stored object's leaf name.
    pub name: String,
    /// Exact byte length.
    pub bytes: u64,
}

impl fmt::Debug for FileAttachmentRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileAttachmentRef")
            .field("attachment_id", &self.attachment_id)
            .field("name_bytes", &self.name.len())
            .field("bytes", &self.bytes)
            .finish()
    }
}

/// Base64-encoded file upload accompanying one wire request (`types.ts:50-55`).
#[derive(Clone, PartialEq, Eq)]
pub struct EncodedFileAttachment {
    /// Canonical base64 encoding of the file bytes.
    pub data: String,
    /// Optional display name; never interpreted as a path.
    pub name: Option<String>,
}

impl fmt::Debug for EncodedFileAttachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncodedFileAttachment")
            .field("data_bytes", &self.data.len())
            .field("name_bytes", &self.name.as_ref().map(String::len))
            .finish()
    }
}

/// Request to durably commit one file verbatim (`types.ts:58-62`).
#[derive(Clone, PartialEq, Eq)]
pub struct SaveFileAttachment {
    /// Exact file bytes.
    pub data: Vec<u8>,
    /// Optional browser/provider display name; never interpreted as a path.
    pub name: Option<String>,
}

impl fmt::Debug for SaveFileAttachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SaveFileAttachment")
            .field("data_bytes", &self.data.len())
            .field("name_bytes", &self.name.as_ref().map(String::len))
            .finish()
    }
}

/// Deployment-resolved limits used by upload admission and request buffering (`types.ts:75-83`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageAttachmentLimits {
    /// Maximum encoded byte length per image.
    pub max_image_bytes: u64,
    /// Maximum number of images per message.
    pub max_images_per_message: usize,
    /// Maximum aggregate encoded byte length across all images in one message.
    pub max_message_image_bytes: u64,
    /// Maximum total pixel count (`width * height`) per image.
    pub max_image_pixels: u64,
    /// Maximum intrinsic width and maximum intrinsic height in pixels for one image.
    pub max_image_dimension: u64,
    /// Accepted raster image media types.
    pub media_types: Vec<ImageMediaType>,
}

impl ImageAttachmentLimits {
    /// Whether `media_type` is accepted by these deployment limits (`index.ts:102`).
    pub fn allows_media_type(&self, media_type: ImageMediaType) -> bool {
        self.media_types.contains(&media_type)
    }
}

/// Base64-encoded image upload accompanying one wire request (`types.ts:86-93`).
#[derive(Clone, PartialEq, Eq)]
pub struct EncodedImageAttachment {
    /// Declared media type, verified against decoded bytes during admission.
    pub media_type: ImageMediaType,
    /// Canonical base64 encoding of the image bytes.
    pub data: String,
    /// Optional display name; never interpreted as a path.
    pub name: Option<String>,
}

impl fmt::Debug for EncodedImageAttachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncodedImageAttachment")
            .field("media_type", &self.media_type)
            .field("data_bytes", &self.data.len())
            .field("name_bytes", &self.name.as_ref().map(String::len))
            .finish()
    }
}

/// Browser-submitted prompt content accepted by Host prompt endpoints (`types.ts:102-109`).
#[derive(Clone, PartialEq, Eq)]
pub enum PromptContentPart {
    /// Plain text part.
    Text {
        /// Prompt text.
        text: String,
    },
    /// Base64-encoded image upload awaiting admission.
    Image {
        /// Declared media type.
        media_type: ImageMediaType,
        /// Canonical base64 image payload.
        data: String,
        /// Optional display name.
        name: Option<String>,
    },
}

impl fmt::Debug for PromptContentPart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text { text } => f
                .debug_struct("PromptContentPart::Text")
                .field("text_bytes", &text.len())
                .finish(),
            Self::Image {
                media_type,
                data,
                name,
            } => f
                .debug_struct("PromptContentPart::Image")
                .field("media_type", media_type)
                .field("data_bytes", &data.len())
                .field("name_bytes", &name.as_ref().map(String::len))
                .finish(),
        }
    }
}

/// Host prompt content whose upload receipts are resolved (`types.ts:117-120`).
#[derive(Clone, PartialEq, Eq)]
pub enum AttachmentAdmissionPart {
    /// Plain text part.
    Text {
        /// Prompt text.
        text: String,
    },
    /// Base64-encoded image awaiting admission.
    EncodedImage {
        /// Declared media type.
        media_type: ImageMediaType,
        /// Canonical base64 payload.
        data: String,
        /// Optional display name.
        name: Option<String>,
    },
    /// Durable verbatim file reference passing through unchanged.
    File {
        /// Durable file reference.
        attachment: FileAttachmentRef,
    },
    /// Previously staged image carrying the original upload byte count.
    StoredImage {
        /// Durable normalized image reference.
        attachment: ImageAttachmentRef,
        /// Byte length of the staged upload counted toward message limits.
        encoded_bytes: u64,
    },
}

impl From<PromptContentPart> for AttachmentAdmissionPart {
    fn from(part: PromptContentPart) -> Self {
        match part {
            PromptContentPart::Text { text } => Self::Text { text },
            PromptContentPart::Image {
                media_type,
                data,
                name,
            } => Self::EncodedImage {
                media_type,
                data,
                name,
            },
        }
    }
}

impl fmt::Debug for AttachmentAdmissionPart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text { text } => f
                .debug_struct("AttachmentAdmissionPart::Text")
                .field("text_bytes", &text.len())
                .finish(),
            Self::EncodedImage {
                media_type,
                data,
                name,
            } => f
                .debug_struct("AttachmentAdmissionPart::EncodedImage")
                .field("media_type", media_type)
                .field("data_bytes", &data.len())
                .field("name_bytes", &name.as_ref().map(String::len))
                .finish(),
            Self::File { attachment } => f
                .debug_struct("AttachmentAdmissionPart::File")
                .field("attachment", attachment)
                .finish(),
            Self::StoredImage {
                attachment,
                encoded_bytes,
            } => f
                .debug_struct("AttachmentAdmissionPart::StoredImage")
                .field("attachment", attachment)
                .field("encoded_bytes", encoded_bytes)
                .finish(),
        }
    }
}

/// Host-admitted prompt content with every attachment represented by its durable reference
/// (`types.ts:123-126`).
#[derive(Clone, PartialEq, Eq)]
pub enum AdmittedPromptContentPart {
    /// Plain text part.
    Text {
        /// Prompt text.
        text: String,
    },
    /// Durable image attachment reference.
    Image {
        /// Durable normalized image reference.
        attachment: ImageAttachmentRef,
    },
    /// Durable file attachment reference.
    File {
        /// Durable verbatim file reference.
        attachment: FileAttachmentRef,
    },
}

impl fmt::Debug for AdmittedPromptContentPart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text { text } => f
                .debug_struct("AdmittedPromptContentPart::Text")
                .field("text_bytes", &text.len())
                .finish(),
            Self::Image { attachment } => f
                .debug_struct("AdmittedPromptContentPart::Image")
                .field("attachment", attachment)
                .finish(),
            Self::File { attachment } => f
                .debug_struct("AdmittedPromptContentPart::File")
                .field("attachment", attachment)
                .finish(),
        }
    }
}

/// Request to validate and durably commit one image (`types.ts:129-135`).
#[derive(Clone, PartialEq, Eq)]
pub struct SaveImageAttachment {
    /// Decoded image bytes.
    pub data: Vec<u8>,
    /// Caller-declared media type, checked against decoded bytes.
    pub media_type: ImageMediaType,
    /// Optional browser/provider display name; never interpreted as a path.
    pub name: Option<String>,
}

impl fmt::Debug for SaveImageAttachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SaveImageAttachment")
            .field("data_bytes", &self.data.len())
            .field("media_type", &self.media_type)
            .field("name_bytes", &self.name.as_ref().map(String::len))
            .finish()
    }
}

/// Stored image bytes returned after reference and digest verification (`types.ts:138-141`).
#[derive(Clone, PartialEq, Eq)]
pub struct StoredImageAttachment {
    /// Verified normalized attachment reference.
    pub reference: ImageAttachmentRef,
    /// Verified image bytes.
    pub data: Vec<u8>,
}

impl fmt::Debug for StoredImageAttachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredImageAttachment")
            .field("reference", &self.reference)
            .field("data_bytes", &self.data.len())
            .finish()
    }
}

/// Deterministic request-image target selected by one exact model route for one attachment
/// (`types.ts:144-153`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ImageRequestTarget {
    /// Maximum request width in pixels.
    pub width: u64,
    /// Maximum request height in pixels.
    pub height: u64,
    /// Hard encoded-byte limit before base64 expansion or Files API upload.
    pub max_image_bytes: u64,
    /// Preferred encoded-byte target, no greater than `max_image_bytes`.
    pub image_target_bytes: u64,
}

/// Provider-compatible sample depth proven after request encoding (`types.ts:168`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ImageSampleDepth {
    /// Unsigned 8-bit integer per channel (`"uchar"`).
    Uchar,
}

impl ImageSampleDepth {
    /// Wire string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Uchar => "uchar",
        }
    }
}

/// Provider-compatible color space proven after request encoding (`types.ts:170`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ImageColorSpace {
    /// Standard RGB (`"srgb"`).
    Srgb,
}

impl ImageColorSpace {
    /// Wire string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Srgb => "srgb",
        }
    }
}

/// Cached request version derived from one provider-independent normalized attachment
/// (`types.ts:156-173`).
#[derive(Clone, PartialEq, Eq)]
pub struct RequestImageAttachment {
    /// Cache and upload-index key over attachment id, policy, and fixed encoder parameters.
    pub variant_id: ImageVariantId,
    /// Durable normalized attachment from which this request version was derived.
    pub attachment: ImageAttachmentRef,
    /// Encoded request bytes.
    pub data: Vec<u8>,
    /// Encoded request media type.
    pub media_type: ImageMediaType,
    /// Exact encoded byte length.
    pub bytes: u64,
    /// Encoded request width in pixels.
    pub width: u64,
    /// Encoded request height in pixels.
    pub height: u64,
    /// Provider-compatible sample depth.
    pub depth: ImageSampleDepth,
    /// Provider-compatible color space.
    pub space: ImageColorSpace,
    /// Whether the encoded request version retains an alpha channel.
    pub has_alpha: bool,
}

impl fmt::Debug for RequestImageAttachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestImageAttachment")
            .field("variant_id", &self.variant_id)
            .field("attachment", &self.attachment)
            .field("data_bytes", &self.data.len())
            .field("media_type", &self.media_type)
            .field("bytes", &self.bytes)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("depth", &self.depth)
            .field("space", &self.space)
            .field("has_alpha", &self.has_alpha)
            .finish()
    }
}
