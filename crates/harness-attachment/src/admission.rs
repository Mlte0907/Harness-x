//! Wire-form canonical base64 admission, batch policy checks, and backend seam orchestration.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/attachment/attachment/src/admission.ts:1-74`
//!     (`decodeCanonicalBase64`, `admitEncodedImages`, `admitEncodedFile`)
//!   - `upstream/dsh/packages/attachment/attachment/src/index.ts:52-293`
//!     (`assertMessageImages`, `AttachmentStore.validateImageBatch`, `saveImages`,
//!     `admitPromptContent`, `admitEncodedFile`, default unsupported methods)
//!   - Tests mirrored:
//!     - `upstream/dsh/packages/attachment/attachment/tests/admission.spec.ts:1-194`
//!     - `upstream/dsh/packages/attachment/attachment/tests/index.spec.ts:1-241`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (pure `std`, storage backend injected via
//!     [`AttachmentBackend`] trait with zero ambient FS/Net/Process/Env/Clock I/O)
//!   - `upstream/blood-guide/traps.txt:19-28` (checked arithmetic, canonical RFC 4648 base64
//!     validation rejecting non-zero padding bits, DoS caps on batch/name/payload size)

use crate::error::{AttachmentError, AttachmentErrorCode};
use crate::types::{
    AdmittedPromptContentPart, AttachmentAdmissionPart, EncodedFileAttachment,
    EncodedImageAttachment, FileAttachmentRef, ImageAttachmentLimits, ImageAttachmentRef,
    ImageRequestTarget, RequestImageAttachment, SaveFileAttachment, SaveImageAttachment,
    StoredImageAttachment, MAX_BASE64_INPUT_BYTES, MAX_BATCH_PARTS, MAX_NAME_BYTES,
};

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Decode a single standard base64 character into its 6-bit value.
const fn decode_base64_char(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Encode bytes to canonical standard RFC 4648 base64 (`=`-padded).
pub fn encode_canonical_base64(bytes: &[u8]) -> Result<String, AttachmentError> {
    let groups = bytes.len().div_ceil(3);
    let out_len = groups.checked_mul(4).ok_or_else(|| {
        AttachmentError::new(
            AttachmentErrorCode::InvalidFileBase64,
            "Base64 output length overflowed.",
            format!("encoded length <= {MAX_BASE64_INPUT_BYTES} bytes"),
            format!("{} raw bytes", bytes.len()),
            "harness-attachment::admission::encode_canonical_base64",
            "provide a smaller byte slice",
        )
    })?;
    if out_len > MAX_BASE64_INPUT_BYTES {
        return Err(AttachmentError::new(
            AttachmentErrorCode::InvalidFileBase64,
            "Base64 output exceeds maximum payload cap.",
            format!("encoded length <= {MAX_BASE64_INPUT_BYTES} bytes"),
            format!("{out_len} encoded bytes"),
            "harness-attachment::admission::encode_canonical_base64",
            "reduce payload size within the configured cap",
        ));
    }

    let mut out = Vec::with_capacity(out_len);
    let mut chunks = bytes.chunks_exact(3);
    for chunk in &mut chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(BASE64_ALPHABET[((n >> 18) & 0x3f) as usize]);
        out.push(BASE64_ALPHABET[((n >> 12) & 0x3f) as usize]);
        out.push(BASE64_ALPHABET[((n >> 6) & 0x3f) as usize]);
        out.push(BASE64_ALPHABET[(n & 0x3f) as usize]);
    }
    match chunks.remainder() {
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(BASE64_ALPHABET[((n >> 18) & 0x3f) as usize]);
            out.push(BASE64_ALPHABET[((n >> 12) & 0x3f) as usize]);
            out.push(b'=');
            out.push(b'=');
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(BASE64_ALPHABET[((n >> 18) & 0x3f) as usize]);
            out.push(BASE64_ALPHABET[((n >> 12) & 0x3f) as usize]);
            out.push(BASE64_ALPHABET[((n >> 6) & 0x3f) as usize]);
            out.push(b'=');
        }
        _ => {}
    }

    // All bytes pushed are ASCII from BASE64_ALPHABET or '='.
    String::from_utf8(out).map_err(|_| {
        AttachmentError::new(
            AttachmentErrorCode::InvalidFileBase64,
            "Base64 encoder produced non-UTF-8 output.",
            "ASCII base64 string",
            "invalid UTF-8",
            "harness-attachment::admission::encode_canonical_base64",
            "report encoder invariant violation",
        )
    })
}

/// Strictly decode canonical RFC 4648 base64, rejecting non-canonical forms (`admission.ts:15-23`).
fn decode_canonical_base64(
    data: &str,
    allow_empty: bool,
    code: AttachmentErrorCode,
    location: &'static str,
) -> Result<Vec<u8>, AttachmentError> {
    let invalid_msg = match code {
        AttachmentErrorCode::InvalidImageBase64 => "Image upload is not canonical base64.",
        _ => "File upload is not canonical base64.",
    };
    let make_err = |expected: &'static str, found: String| {
        AttachmentError::new(
            code,
            invalid_msg,
            expected,
            found,
            location,
            "supply canonical RFC 4648 standard base64 without whitespace or stray padding bits",
        )
    };

    if data.len() > MAX_BASE64_INPUT_BYTES {
        return Err(make_err(
            "canonical base64 within maximum payload cap",
            format!("{} bytes (exceeds {MAX_BASE64_INPUT_BYTES})", data.len()),
        ));
    }

    if data.is_empty() {
        if allow_empty {
            return Ok(Vec::new());
        }
        return Err(make_err(
            "non-empty canonical base64",
            "0 bytes".to_owned(),
        ));
    }

    let bytes = data.as_bytes();
    if bytes.len() % 4 != 0 {
        return Err(make_err(
            "canonical base64 length divisible by 4",
            format!("{} bytes", bytes.len()),
        ));
    }

    let num_quads = bytes.len() / 4;
    let last_quad = &bytes[bytes.len() - 4..];
    let pad = if last_quad[2] == b'=' && last_quad[3] == b'=' {
        2
    } else if last_quad[3] == b'=' {
        1
    } else {
        0
    };
    let out_len = num_quads
        .checked_mul(3)
        .and_then(|v| v.checked_sub(pad))
        .ok_or_else(|| make_err("bounded decoded byte length", format!("{} bytes", bytes.len())))?;

    let mut out = Vec::with_capacity(out_len);
    for (quad_idx, quad) in bytes.chunks_exact(4).enumerate() {
        let is_last = quad_idx + 1 == num_quads;
        if !is_last || pad == 0 {
            let (Some(a), Some(b), Some(c), Some(d)) = (
                decode_base64_char(quad[0]),
                decode_base64_char(quad[1]),
                decode_base64_char(quad[2]),
                decode_base64_char(quad[3]),
            ) else {
                return Err(make_err(
                    "canonical base64 characters [A-Za-z0-9+/]",
                    format!("invalid character in quad {quad_idx}"),
                ));
            };
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        } else if pad == 1 {
            let (Some(a), Some(b), Some(c)) = (
                decode_base64_char(quad[0]),
                decode_base64_char(quad[1]),
                decode_base64_char(quad[2]),
            ) else {
                return Err(make_err(
                    "canonical padded base64 final quad",
                    format!("invalid character in final quad {quad_idx}"),
                ));
            };
            // Canonicality: bottom 2 bits of `c` must be zero so re-encoding matches verbatim.
            if (c & 0x03) != 0 {
                return Err(make_err(
                    "canonical base64 with zeroed trailing padding bits",
                    "non-zero trailing padding bits".to_owned(),
                ));
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        } else {
            let (Some(a), Some(b)) = (decode_base64_char(quad[0]), decode_base64_char(quad[1]))
            else {
                return Err(make_err(
                    "canonical double-padded base64 final quad",
                    format!("invalid character in final quad {quad_idx}"),
                ));
            };
            // Canonicality: bottom 4 bits of `b` must be zero so re-encoding matches verbatim.
            if (b & 0x0f) != 0 {
                return Err(make_err(
                    "canonical base64 with zeroed trailing padding bits",
                    "non-zero trailing padding bits".to_owned(),
                ));
            }
            out.push((a << 2) | (b >> 4));
        }
    }

    Ok(out)
}

/// Decode one canonical base64 image payload, rejecting empty or non-canonical forms
/// (`admission.ts:25-27`).
pub fn decode_canonical_image_base64(data: &str) -> Result<Vec<u8>, AttachmentError> {
    decode_canonical_base64(
        data,
        false,
        AttachmentErrorCode::InvalidImageBase64,
        "harness-attachment::admission::decode_canonical_image_base64 (admission.ts:25)",
    )
}

/// Decode one canonical base64 file payload, accepting empty `""` as zero bytes
/// (`admission.ts:69`).
pub fn decode_canonical_file_base64(data: &str) -> Result<Vec<u8>, AttachmentError> {
    decode_canonical_base64(
        data,
        true,
        AttachmentErrorCode::InvalidFileBase64,
        "harness-attachment::admission::decode_canonical_file_base64 (admission.ts:69)",
    )
}

/// Estimate decoded byte length of a base64 string without allocating, matching
/// `Buffer.byteLength(str, 'base64')` used during pre-admission stored+encoded checks
/// (`index.ts:144`).
fn estimate_base64_decoded_bytes(data: &str) -> u64 {
    let mut valid_chars: u64 = 0;
    for &b in data.as_bytes() {
        if decode_base64_char(b).is_some() {
            valid_chars = valid_chars.saturating_add(1);
        }
    }
    (valid_chars / 4)
        .saturating_mul(3)
        .saturating_add(match valid_chars % 4 {
            2 => 1,
            3 => 2,
            _ => 0,
        })
}

fn validate_optional_name(name: Option<&str>, location: &'static str) -> Result<(), AttachmentError> {
    if let Some(n) = name {
        if n.len() > MAX_NAME_BYTES {
            return Err(AttachmentError::new(
                AttachmentErrorCode::InvalidAttachmentRef,
                "Attachment display name exceeds maximum byte length.",
                format!("at most {MAX_NAME_BYTES} bytes"),
                format!("{} bytes", n.len()),
                location,
                "provide a shorter display name",
            ));
        }
    }
    Ok(())
}

/// Refuse one message whose images exceed configured count or aggregate byte limits
/// (`index.ts:64-72`).
pub fn assert_message_images(
    limits: &ImageAttachmentLimits,
    count: usize,
    bytes: u64,
) -> Result<(), AttachmentError> {
    if count > limits.max_images_per_message {
        return Err(AttachmentError::new(
            AttachmentErrorCode::TooManyImages,
            "Image batch exceeds the configured image-count limit.",
            format!("at most {} images per message", limits.max_images_per_message),
            format!("{count} images"),
            "harness-attachment::admission::assert_message_images (index.ts:65)",
            "reduce the number of images in the message",
        ));
    }
    if bytes > limits.max_message_image_bytes {
        return Err(AttachmentError::new(
            AttachmentErrorCode::ImagesTooLarge,
            "Image batch exceeds the configured aggregate image-byte limit.",
            format!("at most {} aggregate image bytes", limits.max_message_image_bytes),
            format!("{bytes} bytes"),
            "harness-attachment::admission::assert_message_images (index.ts:68)",
            "reduce image sizes or split uploads across messages",
        ));
    }
    Ok(())
}

/// Validate batch-level count, aggregate byte length, and deployment media types before any
/// per-image validation or write (`index.ts:98-107`).
pub fn validate_image_batch(
    limits: &ImageAttachmentLimits,
    inputs: &[SaveImageAttachment],
) -> Result<(), AttachmentError> {
    if inputs.len() > MAX_BATCH_PARTS {
        return Err(AttachmentError::new(
            AttachmentErrorCode::TooManyImages,
            "Image batch exceeds maximum structural batch cap.",
            format!("at most {MAX_BATCH_PARTS} images"),
            format!("{} images", inputs.len()),
            "harness-attachment::admission::validate_image_batch (index.ts:98)",
            "split the batch into smaller requests",
        ));
    }

    let mut total_bytes: u64 = 0;
    for input in inputs {
        let len_u64 = u64::try_from(input.data.len()).unwrap_or(u64::MAX);
        total_bytes = total_bytes.checked_add(len_u64).ok_or_else(|| {
            AttachmentError::new(
                AttachmentErrorCode::ImagesTooLarge,
                "Image batch aggregate byte length overflowed.",
                format!("at most {} aggregate image bytes", limits.max_message_image_bytes),
                "u64 overflow",
                "harness-attachment::admission::validate_image_batch (index.ts:100)",
                "reduce aggregate image bytes",
            )
        })?;
    }

    assert_message_images(limits, inputs.len(), total_bytes)?;

    for input in inputs {
        validate_optional_name(
            input.name.as_deref(),
            "harness-attachment::admission::validate_image_batch",
        )?;
        if !limits.allows_media_type(input.media_type) {
            return Err(AttachmentError::new(
                AttachmentErrorCode::UnsupportedImageType,
                format!(
                    "Image type {} is not accepted by this deployment.",
                    input.media_type.as_str()
                ),
                "media type accepted by ImageAttachmentLimits.media_types",
                input.media_type.as_str(),
                "harness-attachment::admission::validate_image_batch (index.ts:102)",
                "convert the image to an allowed media type",
            ));
        }
    }

    Ok(())
}

/// Decode one wire image batch into store inputs while enforcing canonical base64 on every member
/// (`admission.ts:30-52`).
pub fn prepare_encoded_images(
    images: &[EncodedImageAttachment],
) -> Result<Vec<SaveImageAttachment>, AttachmentError> {
    if images.len() > MAX_BATCH_PARTS {
        return Err(AttachmentError::new(
            AttachmentErrorCode::TooManyImages,
            "Encoded image batch exceeds maximum structural batch cap.",
            format!("at most {MAX_BATCH_PARTS} images"),
            format!("{} images", images.len()),
            "harness-attachment::admission::prepare_encoded_images (admission.ts:47)",
            "split the batch into smaller requests",
        ));
    }

    let mut out = Vec::with_capacity(images.len());
    for image in images {
        validate_optional_name(
            image.name.as_deref(),
            "harness-attachment::admission::prepare_encoded_images",
        )?;
        let data = decode_canonical_image_base64(&image.data)?;
        out.push(SaveImageAttachment {
            data,
            media_type: image.media_type,
            name: image.name.clone(),
        });
    }
    Ok(out)
}

/// Decode one wire file upload into a store input while enforcing canonical base64
/// (`admission.ts:65-74`).
pub fn prepare_encoded_file(
    file: &EncodedFileAttachment,
) -> Result<SaveFileAttachment, AttachmentError> {
    validate_optional_name(
        file.name.as_deref(),
        "harness-attachment::admission::prepare_encoded_file",
    )?;
    let data = decode_canonical_file_base64(&file.data)?;
    Ok(SaveFileAttachment {
        data,
        name: file.name.clone(),
    })
}

/// Caller-injected attachment storage seam mirroring DSH `AttachmentStore` (`index.ts:75-290`).
///
/// Pure logic delegates persistence and raster verification through this trait with zero ambient
/// I/O. Backends that do not support verbatim files or request projection inherit the exact
/// upstream fail-closed rejections (`ATTACHMENT_FILES_UNSUPPORTED` /
/// `ATTACHMENT_PROJECTION_UNSUPPORTED`).
pub trait AttachmentBackend {
    /// Deployment-resolved image policy (`index.ts:80`).
    fn image_limits(&self) -> &ImageAttachmentLimits;

    /// Validate one image without persisting it (`index.ts:88`).
    fn validate_image(&mut self, input: &SaveImageAttachment) -> Result<(), AttachmentError>;

    /// Validate and durably commit one image (`index.ts:189`).
    fn save_image(
        &mut self,
        input: &SaveImageAttachment,
    ) -> Result<ImageAttachmentRef, AttachmentError>;

    /// Read one image and verify its reference and integrity (`index.ts:198`).
    fn read_image(
        &mut self,
        reference: &ImageAttachmentRef,
    ) -> Result<StoredImageAttachment, AttachmentError>;

    /// Locate the provider-owned normalized object in the host filesystem (`index.ts:206-209`).
    fn image_host_path(
        &self,
        _reference: &ImageAttachmentRef,
    ) -> Result<Option<String>, AttachmentError> {
        Ok(None)
    }

    /// Durably commit one file byte-for-byte (`index.ts:220-226`).
    fn save_file(
        &mut self,
        _input: &SaveFileAttachment,
    ) -> Result<FileAttachmentRef, AttachmentError> {
        Err(AttachmentError::new(
            AttachmentErrorCode::AttachmentFilesUnsupported,
            "The mounted attachment provider cannot store verbatim files.",
            "attachment backend supporting verbatim file storage",
            "default unsupported backend",
            "harness-attachment::admission::AttachmentBackend::save_file (index.ts:222)",
            "mount a backend implementing verbatim file storage",
        ))
    }

    /// Locate the verbatim stored file object in the host filesystem (`index.ts:269-272`).
    fn file_host_path(
        &self,
        _reference: &FileAttachmentRef,
    ) -> Result<Option<String>, AttachmentError> {
        Ok(None)
    }

    /// Generate or read one deterministic model-request version (`index.ts:281-291`).
    fn read_image_request(
        &mut self,
        _reference: &ImageAttachmentRef,
        _target: &ImageRequestTarget,
    ) -> Result<RequestImageAttachment, AttachmentError> {
        Err(AttachmentError::new(
            AttachmentErrorCode::AttachmentProjectionUnsupported,
            "The mounted attachment provider cannot derive model-request images.",
            "attachment backend supporting request image projection",
            "default unsupported backend",
            "harness-attachment::admission::AttachmentBackend::read_image_request (index.ts:287)",
            "mount a backend implementing request image projection",
        ))
    }
}

/// Validate and durably commit one ordered image batch (`index.ts:115-122`).
///
/// Validates batch limits and every member before committing any member; failures return no
/// partial references.
pub fn save_images<B: AttachmentBackend + ?Sized>(
    store: &mut B,
    inputs: &[SaveImageAttachment],
) -> Result<Vec<ImageAttachmentRef>, AttachmentError> {
    validate_image_batch(store.image_limits(), inputs)?;
    for input in inputs {
        store.validate_image(input)?;
    }

    let mut refs = Vec::with_capacity(inputs.len());
    for input in inputs {
        refs.push(store.save_image(input)?);
    }
    Ok(refs)
}

/// Admit one wire image batch: enforce canonical base64 on every member, then delegate ordered
/// batch validation and commit to [`save_images`] (`admission.ts:47-52`).
pub fn admit_encoded_images<B: AttachmentBackend + ?Sized>(
    store: &mut B,
    images: &[EncodedImageAttachment],
) -> Result<Vec<ImageAttachmentRef>, AttachmentError> {
    let decoded = prepare_encoded_images(images)?;
    save_images(store, &decoded)
}

/// Admit one wire file upload: enforce canonical base64 (empty is valid zero-byte file), then
/// delegate verbatim commit to [`AttachmentBackend::save_file`] (`admission.ts:65-74`).
pub fn admit_encoded_file<B: AttachmentBackend + ?Sized>(
    store: &mut B,
    file: &EncodedFileAttachment,
) -> Result<FileAttachmentRef, AttachmentError> {
    let decoded = prepare_encoded_file(file)?;
    store.save_file(&decoded)
}

/// Admit one Host prompt and replace each encoded image with its durable reference
/// (`index.ts:135-156`).
///
/// Text, durable file references, and already stored images pass through unchanged. Every image
/// part counts toward `max_images_per_message` and `max_message_image_bytes`; stored images count
/// their staged `encoded_bytes`. Refused content starts no writes, and a prompt without encoded
/// images performs no storage operation.
pub fn admit_prompt_content<B: AttachmentBackend + ?Sized>(
    store: &mut B,
    content: &[AttachmentAdmissionPart],
) -> Result<Vec<AdmittedPromptContentPart>, AttachmentError> {
    if content.len() > MAX_BATCH_PARTS {
        return Err(AttachmentError::new(
            AttachmentErrorCode::TooManyImages,
            "Prompt content exceeds maximum part count cap.",
            format!("at most {MAX_BATCH_PARTS} prompt parts"),
            format!("{} parts", content.len()),
            "harness-attachment::admission::admit_prompt_content (index.ts:135)",
            "split the prompt into fewer parts",
        ));
    }

    let mut encoded: Vec<EncodedImageAttachment> = Vec::new();
    let mut stored_count: usize = 0;
    let mut stored_bytes: u64 = 0;

    for part in content {
        match part {
            AttachmentAdmissionPart::EncodedImage {
                media_type,
                data,
                name,
            } => {
                encoded.push(EncodedImageAttachment {
                    media_type: *media_type,
                    data: data.clone(),
                    name: name.clone(),
                });
            }
            AttachmentAdmissionPart::StoredImage { encoded_bytes, .. } => {
                stored_count = stored_count.checked_add(1).ok_or_else(|| {
                    AttachmentError::new(
                        AttachmentErrorCode::TooManyImages,
                        "Stored image count overflowed.",
                        "bounded image count",
                        "usize overflow",
                        "harness-attachment::admission::admit_prompt_content (index.ts:141)",
                        "reduce images in the prompt",
                    )
                })?;
                stored_bytes = stored_bytes.checked_add(*encoded_bytes).ok_or_else(|| {
                    AttachmentError::new(
                        AttachmentErrorCode::ImagesTooLarge,
                        "Stored image byte total overflowed.",
                        "bounded aggregate image bytes",
                        "u64 overflow",
                        "harness-attachment::admission::admit_prompt_content (index.ts:145)",
                        "reduce aggregate image bytes",
                    )
                })?;
            }
            AttachmentAdmissionPart::Text { .. } | AttachmentAdmissionPart::File { .. } => {}
        }
    }

    if stored_count > 0 {
        let total_count = encoded.len().checked_add(stored_count).ok_or_else(|| {
            AttachmentError::new(
                AttachmentErrorCode::TooManyImages,
                "Combined image count overflowed.",
                "bounded image count",
                "usize overflow",
                "harness-attachment::admission::admit_prompt_content (index.ts:143)",
                "reduce images in the prompt",
            )
        })?;
        let mut total_bytes = stored_bytes;
        for part in &encoded {
            let est = estimate_base64_decoded_bytes(&part.data);
            total_bytes = total_bytes.checked_add(est).ok_or_else(|| {
                AttachmentError::new(
                    AttachmentErrorCode::ImagesTooLarge,
                    "Combined image byte total overflowed.",
                    "bounded aggregate image bytes",
                    "u64 overflow",
                    "harness-attachment::admission::admit_prompt_content (index.ts:144)",
                    "reduce aggregate image bytes",
                )
            })?;
        }
        assert_message_images(store.image_limits(), total_count, total_bytes)?;
    }

    let refs = if encoded.is_empty() {
        Vec::new()
    } else {
        admit_encoded_images(store, &encoded)?
    };

    let mut next_ref = refs.into_iter();
    let mut admitted = Vec::with_capacity(content.len());
    for part in content {
        match part {
            AttachmentAdmissionPart::Text { text } => {
                admitted.push(AdmittedPromptContentPart::Text { text: text.clone() });
            }
            AttachmentAdmissionPart::File { attachment } => {
                admitted.push(AdmittedPromptContentPart::File {
                    attachment: attachment.clone(),
                });
            }
            AttachmentAdmissionPart::StoredImage { attachment, .. } => {
                admitted.push(AdmittedPromptContentPart::Image {
                    attachment: attachment.clone(),
                });
            }
            AttachmentAdmissionPart::EncodedImage { .. } => {
                let attachment = next_ref.next().ok_or_else(|| {
                    AttachmentError::new(
                        AttachmentErrorCode::AttachmentWriteFailed,
                        "Attachment backend returned fewer image references than submitted.",
                        "one reference per encoded image",
                        "short reference list from backend",
                        "harness-attachment::admission::admit_prompt_content (index.ts:154)",
                        "ensure AttachmentBackend::save_image returns one ref per input",
                    )
                })?;
                admitted.push(AdmittedPromptContentPart::Image { attachment });
            }
        }
    }

    Ok(admitted)
}
