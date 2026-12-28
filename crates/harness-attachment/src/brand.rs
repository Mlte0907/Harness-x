//! Branded nominal identifiers for immutable attachments and request-image variants.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/attachment/attachment/src/brand.ts:1-27`
//!     (`AttachmentId`, `ImageVariantId`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (nominal types preventing cross-ID confusion)
//!   - `AGENTS.md` §6 (manual `Debug` redacts opaque identifiers to byte lengths; construction
//!     enforces non-empty and bounded-length invariants fail-closed)

use std::fmt;
use std::str::FromStr;

use crate::error::{AttachmentError, AttachmentErrorCode};

/// Maximum accepted UTF-8 byte length for an [`AttachmentId`] (DoS cap).
pub const MAX_ATTACHMENT_ID_BYTES: usize = 512;

/// Maximum accepted UTF-8 byte length for an [`ImageVariantId`] (DoS cap).
pub const MAX_IMAGE_VARIANT_ID_BYTES: usize = 512;

macro_rules! define_attachment_brand {
    (
        $(#[$meta:meta])*
        pub struct $name:ident;
        max_bytes = $max:ident;
        location = $loc:literal;
    ) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            /// Construct a validated branded identifier, rejecting empty or oversized values.
            pub fn new(raw: impl Into<String>) -> Result<Self, AttachmentError> {
                let value = raw.into();
                if value.is_empty() {
                    return Err(AttachmentError::new(
                        AttachmentErrorCode::InvalidAttachmentRef,
                        concat!(stringify!($name), " must be non-empty."),
                        concat!("non-empty ", stringify!($name), " (1..=", stringify!($max), " bytes)"),
                        "0 bytes",
                        $loc,
                        concat!("supply a non-empty opaque ", stringify!($name)),
                    ));
                }
                if value.len() > $max {
                    return Err(AttachmentError::new(
                        AttachmentErrorCode::InvalidAttachmentRef,
                        concat!(stringify!($name), " exceeds maximum byte length."),
                        format!("at most {} bytes", $max),
                        format!("{} bytes", value.len()),
                        $loc,
                        concat!("use a bounded opaque ", stringify!($name)),
                    ));
                }
                Ok(Self(value))
            }

            /// Borrow the underlying opaque identifier string.
            pub fn as_str(&self) -> &str {
                &self.0
            }

            /// Consume the branded wrapper and return the owned `String`.
            pub fn into_inner(self) -> String {
                self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "(<{} bytes>)"), self.0.len())
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl FromStr for $name {
            type Err = AttachmentError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::new(s)
            }
        }

        impl TryFrom<String> for $name {
            type Error = AttachmentError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::new(value)
            }
        }

        impl TryFrom<&str> for $name {
            type Error = AttachmentError;

            fn try_from(value: &str) -> Result<Self, Self::Error> {
                Self::new(value)
            }
        }
    };
}

define_attachment_brand! {
    /// Opaque content-addressed identifier for one immutable attachment object (`brand.ts:6-15`).
    pub struct AttachmentId;
    max_bytes = MAX_ATTACHMENT_ID_BYTES;
    location = "harness-attachment::brand::AttachmentId::new (brand.ts:13)";
}

define_attachment_brand! {
    /// Opaque deterministic identity for one request-image transformation (`brand.ts:18-27`).
    pub struct ImageVariantId;
    max_bytes = MAX_IMAGE_VARIANT_ID_BYTES;
    location = "harness-attachment::brand::ImageVariantId::new (brand.ts:25)";
}
