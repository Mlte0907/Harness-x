//! Closed attachment error codes, classification predicates, and structured five-field error type.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/attachment/attachment/src/error.ts:1-86`
//!     (`IMAGE_ADMISSION_ERROR_CODES`, `ATTACHMENT_ERROR_CODES`, `ImageAdmissionErrorCode`,
//!     `AttachmentErrorCode`, `AttachmentError`, `isAttachmentError`, `isImageAdmissionError`)
//!   - Tests mirrored: `upstream/dsh/packages/attachment/attachment/tests/index.spec.ts:207-241`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums making unknown codes unrepresentable)
//!   - `AGENTS.md` §6 (structured machine-readable five-field errors; raw bytes, base64 payloads,
//!     filenames, and host paths are never echoed verbatim)

use std::fmt;

/// Stable error class name (`error.ts:56`).
pub const ATTACHMENT_ERROR_NAME: &str = "AttachmentError";

/// All closed caller-correctable image admission wire codes (`error.ts:5-15`).
pub const IMAGE_ADMISSION_ERROR_CODES: [&str; 9] = [
    "TOO_MANY_IMAGES",
    "IMAGES_TOO_LARGE",
    "UNSUPPORTED_IMAGE_TYPE",
    "INVALID_IMAGE_BASE64",
    "INVALID_IMAGE",
    "IMAGE_TYPE_MISMATCH",
    "IMAGE_TOO_LARGE",
    "IMAGE_TOO_MANY_PIXELS",
    "IMAGE_DIMENSION_TOO_LARGE",
];

/// All closed attachment wire error codes (`error.ts:20-31`).
pub const ATTACHMENT_ERROR_CODES: [&str; 18] = [
    "TOO_MANY_IMAGES",
    "IMAGES_TOO_LARGE",
    "UNSUPPORTED_IMAGE_TYPE",
    "INVALID_IMAGE_BASE64",
    "INVALID_IMAGE",
    "IMAGE_TYPE_MISMATCH",
    "IMAGE_TOO_LARGE",
    "IMAGE_TOO_MANY_PIXELS",
    "IMAGE_DIMENSION_TOO_LARGE",
    "INVALID_FILE_BASE64",
    "INVALID_ATTACHMENT_REF",
    "ATTACHMENT_CORRUPT",
    "ATTACHMENT_WRITE_FAILED",
    "ATTACHMENT_NOT_FOUND",
    "ATTACHMENT_READ_FAILED",
    "ATTACHMENT_PROJECTION_UNSUPPORTED",
    "IMAGE_REQUEST_TOO_LARGE",
    "ATTACHMENT_FILES_UNSUPPORTED",
];

/// Caller-correctable attachment failure codes raised while admitting image input (`error.ts:18`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ImageAdmissionErrorCode {
    /// Image batch exceeds `maxImagesPerMessage`.
    TooManyImages,
    /// Image batch aggregate byte length exceeds `maxMessageImageBytes`.
    ImagesTooLarge,
    /// Declared image media type is not accepted by deployment limits.
    UnsupportedImageType,
    /// Image upload payload is empty or not canonical base64.
    InvalidImageBase64,
    /// Image bytes or dimensions are invalid.
    InvalidImage,
    /// Decoded image format does not match the declared media type.
    ImageTypeMismatch,
    /// Single image exceeds `maxImageBytes`.
    ImageTooLarge,
    /// Single image exceeds `maxImagePixels`.
    ImageTooManyPixels,
    /// Single image exceeds `maxImageDimension`.
    ImageDimensionTooLarge,
}

impl ImageAdmissionErrorCode {
    /// Wire string representation (`error.ts:5-15`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TooManyImages => "TOO_MANY_IMAGES",
            Self::ImagesTooLarge => "IMAGES_TOO_LARGE",
            Self::UnsupportedImageType => "UNSUPPORTED_IMAGE_TYPE",
            Self::InvalidImageBase64 => "INVALID_IMAGE_BASE64",
            Self::InvalidImage => "INVALID_IMAGE",
            Self::ImageTypeMismatch => "IMAGE_TYPE_MISMATCH",
            Self::ImageTooLarge => "IMAGE_TOO_LARGE",
            Self::ImageTooManyPixels => "IMAGE_TOO_MANY_PIXELS",
            Self::ImageDimensionTooLarge => "IMAGE_DIMENSION_TOO_LARGE",
        }
    }

    /// Parse a wire image admission error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "TOO_MANY_IMAGES" => Some(Self::TooManyImages),
            "IMAGES_TOO_LARGE" => Some(Self::ImagesTooLarge),
            "UNSUPPORTED_IMAGE_TYPE" => Some(Self::UnsupportedImageType),
            "INVALID_IMAGE_BASE64" => Some(Self::InvalidImageBase64),
            "INVALID_IMAGE" => Some(Self::InvalidImage),
            "IMAGE_TYPE_MISMATCH" => Some(Self::ImageTypeMismatch),
            "IMAGE_TOO_LARGE" => Some(Self::ImageTooLarge),
            "IMAGE_TOO_MANY_PIXELS" => Some(Self::ImageTooManyPixels),
            "IMAGE_DIMENSION_TOO_LARGE" => Some(Self::ImageDimensionTooLarge),
            _ => None,
        }
    }

    /// Widen into [`AttachmentErrorCode`].
    pub const fn into_attachment_code(self) -> AttachmentErrorCode {
        match self {
            Self::TooManyImages => AttachmentErrorCode::TooManyImages,
            Self::ImagesTooLarge => AttachmentErrorCode::ImagesTooLarge,
            Self::UnsupportedImageType => AttachmentErrorCode::UnsupportedImageType,
            Self::InvalidImageBase64 => AttachmentErrorCode::InvalidImageBase64,
            Self::InvalidImage => AttachmentErrorCode::InvalidImage,
            Self::ImageTypeMismatch => AttachmentErrorCode::ImageTypeMismatch,
            Self::ImageTooLarge => AttachmentErrorCode::ImageTooLarge,
            Self::ImageTooManyPixels => AttachmentErrorCode::ImageTooManyPixels,
            Self::ImageDimensionTooLarge => AttachmentErrorCode::ImageDimensionTooLarge,
        }
    }
}

impl From<ImageAdmissionErrorCode> for AttachmentErrorCode {
    fn from(code: ImageAdmissionErrorCode) -> Self {
        code.into_attachment_code()
    }
}

impl fmt::Display for ImageAdmissionErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Stable attachment failure codes used for protocol error routing (`error.ts:34`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AttachmentErrorCode {
    /// Image batch exceeds `maxImagesPerMessage`.
    TooManyImages,
    /// Image batch aggregate byte length exceeds `maxMessageImageBytes`.
    ImagesTooLarge,
    /// Declared image media type is not accepted by deployment limits.
    UnsupportedImageType,
    /// Image upload payload is empty or not canonical base64.
    InvalidImageBase64,
    /// Image bytes or dimensions are invalid.
    InvalidImage,
    /// Decoded image format does not match the declared media type.
    ImageTypeMismatch,
    /// Single image exceeds `maxImageBytes`.
    ImageTooLarge,
    /// Single image exceeds `maxImagePixels`.
    ImageTooManyPixels,
    /// Single image exceeds `maxImageDimension`.
    ImageDimensionTooLarge,
    /// File upload payload is not canonical base64.
    InvalidFileBase64,
    /// Attachment reference or branded identifier is malformed.
    InvalidAttachmentRef,
    /// Stored attachment object failed integrity verification.
    AttachmentCorrupt,
    /// Attachment backend failed to persist bytes.
    AttachmentWriteFailed,
    /// Attachment object was not found in the backend.
    AttachmentNotFound,
    /// Attachment backend failed to read bytes.
    AttachmentReadFailed,
    /// Mounted attachment backend does not support model-request image projection.
    AttachmentProjectionUnsupported,
    /// Derived model-request image exceeded the hard byte limit.
    ImageRequestTooLarge,
    /// Mounted attachment backend does not support verbatim file storage.
    AttachmentFilesUnsupported,
}

impl AttachmentErrorCode {
    /// Wire string representation (`error.ts:20-31`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TooManyImages => "TOO_MANY_IMAGES",
            Self::ImagesTooLarge => "IMAGES_TOO_LARGE",
            Self::UnsupportedImageType => "UNSUPPORTED_IMAGE_TYPE",
            Self::InvalidImageBase64 => "INVALID_IMAGE_BASE64",
            Self::InvalidImage => "INVALID_IMAGE",
            Self::ImageTypeMismatch => "IMAGE_TYPE_MISMATCH",
            Self::ImageTooLarge => "IMAGE_TOO_LARGE",
            Self::ImageTooManyPixels => "IMAGE_TOO_MANY_PIXELS",
            Self::ImageDimensionTooLarge => "IMAGE_DIMENSION_TOO_LARGE",
            Self::InvalidFileBase64 => "INVALID_FILE_BASE64",
            Self::InvalidAttachmentRef => "INVALID_ATTACHMENT_REF",
            Self::AttachmentCorrupt => "ATTACHMENT_CORRUPT",
            Self::AttachmentWriteFailed => "ATTACHMENT_WRITE_FAILED",
            Self::AttachmentNotFound => "ATTACHMENT_NOT_FOUND",
            Self::AttachmentReadFailed => "ATTACHMENT_READ_FAILED",
            Self::AttachmentProjectionUnsupported => "ATTACHMENT_PROJECTION_UNSUPPORTED",
            Self::ImageRequestTooLarge => "IMAGE_REQUEST_TOO_LARGE",
            Self::AttachmentFilesUnsupported => "ATTACHMENT_FILES_UNSUPPORTED",
        }
    }

    /// Parse a wire attachment error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "TOO_MANY_IMAGES" => Some(Self::TooManyImages),
            "IMAGES_TOO_LARGE" => Some(Self::ImagesTooLarge),
            "UNSUPPORTED_IMAGE_TYPE" => Some(Self::UnsupportedImageType),
            "INVALID_IMAGE_BASE64" => Some(Self::InvalidImageBase64),
            "INVALID_IMAGE" => Some(Self::InvalidImage),
            "IMAGE_TYPE_MISMATCH" => Some(Self::ImageTypeMismatch),
            "IMAGE_TOO_LARGE" => Some(Self::ImageTooLarge),
            "IMAGE_TOO_MANY_PIXELS" => Some(Self::ImageTooManyPixels),
            "IMAGE_DIMENSION_TOO_LARGE" => Some(Self::ImageDimensionTooLarge),
            "INVALID_FILE_BASE64" => Some(Self::InvalidFileBase64),
            "INVALID_ATTACHMENT_REF" => Some(Self::InvalidAttachmentRef),
            "ATTACHMENT_CORRUPT" => Some(Self::AttachmentCorrupt),
            "ATTACHMENT_WRITE_FAILED" => Some(Self::AttachmentWriteFailed),
            "ATTACHMENT_NOT_FOUND" => Some(Self::AttachmentNotFound),
            "ATTACHMENT_READ_FAILED" => Some(Self::AttachmentReadFailed),
            "ATTACHMENT_PROJECTION_UNSUPPORTED" => Some(Self::AttachmentProjectionUnsupported),
            "IMAGE_REQUEST_TOO_LARGE" => Some(Self::ImageRequestTooLarge),
            "ATTACHMENT_FILES_UNSUPPORTED" => Some(Self::AttachmentFilesUnsupported),
            _ => None,
        }
    }

    /// Narrow into [`ImageAdmissionErrorCode`] when this code is caller-correctable image admission.
    pub const fn as_image_admission_code(self) -> Option<ImageAdmissionErrorCode> {
        match self {
            Self::TooManyImages => Some(ImageAdmissionErrorCode::TooManyImages),
            Self::ImagesTooLarge => Some(ImageAdmissionErrorCode::ImagesTooLarge),
            Self::UnsupportedImageType => Some(ImageAdmissionErrorCode::UnsupportedImageType),
            Self::InvalidImageBase64 => Some(ImageAdmissionErrorCode::InvalidImageBase64),
            Self::InvalidImage => Some(ImageAdmissionErrorCode::InvalidImage),
            Self::ImageTypeMismatch => Some(ImageAdmissionErrorCode::ImageTypeMismatch),
            Self::ImageTooLarge => Some(ImageAdmissionErrorCode::ImageTooLarge),
            Self::ImageTooManyPixels => Some(ImageAdmissionErrorCode::ImageTooManyPixels),
            Self::ImageDimensionTooLarge => Some(ImageAdmissionErrorCode::ImageDimensionTooLarge),
            Self::InvalidFileBase64
            | Self::InvalidAttachmentRef
            | Self::AttachmentCorrupt
            | Self::AttachmentWriteFailed
            | Self::AttachmentNotFound
            | Self::AttachmentReadFailed
            | Self::AttachmentProjectionUnsupported
            | Self::ImageRequestTooLarge
            | Self::AttachmentFilesUnsupported => None,
        }
    }

    /// Whether this code is a caller-correctable image admission failure (`error.ts:79-86`).
    pub const fn is_image_admission(self) -> bool {
        self.as_image_admission_code().is_some()
    }
}

impl fmt::Display for AttachmentErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Identify recognized attachment error codes by wire string (`error.ts:67-72`).
pub fn is_attachment_error_code(code: &str) -> bool {
    AttachmentErrorCode::parse(code).is_some()
}

/// Distinguish caller-correctable image admission error codes by wire string (`error.ts:79-86`).
pub fn is_image_admission_error_code(code: &str) -> bool {
    ImageAdmissionErrorCode::parse(code).is_some()
}

/// Structured attachment failure (`error.ts:46-60`, `AGENTS.md` §6).
///
/// Raw attachment bytes, base64 payloads, filenames, and host paths are never echoed verbatim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentError {
    /// Stable machine-routing failure code.
    pub code: AttachmentErrorCode,
    /// Concise human- and agent-readable failure description without raw bytes or host paths.
    pub message: String,
    /// Expected precondition or input shape.
    pub expected: String,
    /// Observed invalid state or redacted summary.
    pub found: String,
    /// Module/function location with upstream provenance.
    pub location: &'static str,
    /// Actionable remediation hint.
    pub fix_hint: &'static str,
}

impl AttachmentError {
    /// Construct a structured five-field attachment error.
    pub fn new(
        code: AttachmentErrorCode,
        message: impl Into<String>,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: &'static str,
        fix_hint: &'static str,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            expected: expected.into(),
            found: found.into(),
            location,
            fix_hint,
        }
    }

    /// Stable error class name matching DSH `AttachmentError.name` (`error.ts:56`).
    pub const fn name(&self) -> &'static str {
        ATTACHMENT_ERROR_NAME
    }

    /// Whether this failure is caller-correctable image admission (`error.ts:79-86`).
    pub const fn is_image_admission(&self) -> bool {
        self.code.is_image_admission()
    }
}

impl fmt::Display for AttachmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}[{}]: {} (expected {}, found {} at {}; hint: {})",
            ATTACHMENT_ERROR_NAME,
            self.code,
            self.message,
            self.expected,
            self.found,
            self.location,
            self.fix_hint
        )
    }
}

impl std::error::Error for AttachmentError {}
