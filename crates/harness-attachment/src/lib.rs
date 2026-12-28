//! `harness-attachment` — Pure-`std` DeepSeek attachment vocabulary, branded IDs, structured
//! errors, canonical base64 admission, batch limits, and request-image projection geometry.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/attachment/attachment/src/brand.ts:1-27`
//!     (`AttachmentId`, `ImageVariantId`)
//!   - `upstream/dsh/packages/attachment/attachment/src/error.ts:1-86`
//!     (`IMAGE_ADMISSION_ERROR_CODES`, `ATTACHMENT_ERROR_CODES`, `ImageAdmissionErrorCode`,
//!     `AttachmentErrorCode`, `AttachmentError`, `isAttachmentError`, `isImageAdmissionError`)
//!   - `upstream/dsh/packages/attachment/attachment/src/types.ts:1-173`
//!     (`ImageMediaType`, `ImageAttachmentRef`, `FileAttachmentRef`, `EncodedFileAttachment`,
//!     `SaveFileAttachment`, `ImageAttachmentLimits`, `EncodedImageAttachment`,
//!     `PromptContentPart`, `AttachmentAdmissionPart`, `AdmittedPromptContentPart`,
//!     `SaveImageAttachment`, `StoredImageAttachment`, `ImageRequestTarget`,
//!     `RequestImageAttachment`)
//!   - `upstream/dsh/packages/attachment/attachment/src/admission.ts:1-74`
//!     (`decodeCanonicalBase64`, `admitEncodedImages`, `admitEncodedFile`)
//!   - `upstream/dsh/packages/attachment/attachment/src/request-projection.ts:1-66`
//!     (`ProjectedDimensions`, `requestImageDimensions`, `longEdgeDimensions`)
//!   - `upstream/dsh/packages/attachment/attachment/src/index.ts:1-293`
//!     (`AttachmentStore`, `assertMessageImages`, `validateImageBatch`, `saveImages`,
//!     `admitPromptContent`, default unsupported rejections)
//!   - Tests mirrored:
//!     - `upstream/dsh/packages/attachment/attachment/tests/admission.spec.ts:1-194`
//!     - `upstream/dsh/packages/attachment/attachment/tests/index.spec.ts:1-241`
//!     - `upstream/dsh/packages/attachment/attachment/tests/request-projection.spec.ts:1-59`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`: pure logic declares zero host capabilities)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums `ImageMediaType`,
//!     `ImageAdmissionErrorCode`, `AttachmentErrorCode`, `ImageSampleDepth`, `ImageColorSpace`,
//!     `PromptContentPart`, `AttachmentAdmissionPart`, `AdmittedPromptContentPart`)
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (pure `std`, zero
//!     filesystem/network/process/env/clock/Cordis I/O; storage backend is caller-injected via
//!     [`AttachmentBackend`])
//!   - `upstream/blood-guide/traps.txt:19-28` (strict RFC 4648 base64 canonicality rejecting
//!     stray padding bits, `u128` overflow-free dimension math, checked arithmetic, DoS caps,
//!     zero panics on all public APIs)
//!   - `AGENTS.md` §6 (structured five-field [`AttachmentError`]; raw bytes, base64 payloads,
//!     display names, text, and IDs are redacted from `Debug` and error messages)
//! - **Known Differences & Deferred (`docs/tasks/M2-batch21.yaml`)**:
//!   - `attachment-local` (disk file-store, `sharp` raster normalization/decoding, EXIF handling,
//!     `saveFileStream`/`readFileStream` async streams, and Cordis service wiring) is deferred to
//!     the host-wiring batch.

#![forbid(unsafe_code)]

use harness_caps::Cap;

pub mod admission;
pub mod brand;
pub mod error;
pub mod request_projection;
pub mod types;

pub use admission::{
    admit_encoded_file, admit_encoded_images, admit_prompt_content, assert_message_images,
    decode_canonical_file_base64, decode_canonical_image_base64, encode_canonical_base64,
    prepare_encoded_file, prepare_encoded_images, save_images, validate_image_batch,
    AttachmentBackend,
};
pub use brand::{
    AttachmentId, ImageVariantId, MAX_ATTACHMENT_ID_BYTES, MAX_IMAGE_VARIANT_ID_BYTES,
};
pub use error::{
    is_attachment_error_code, is_image_admission_error_code, AttachmentError, AttachmentErrorCode,
    ImageAdmissionErrorCode, ATTACHMENT_ERROR_CODES, ATTACHMENT_ERROR_NAME,
    IMAGE_ADMISSION_ERROR_CODES,
};
pub use request_projection::{
    long_edge_dimensions, request_image_dimensions, ProjectedDimensions,
};
pub use types::{
    AdmittedPromptContentPart, AttachmentAdmissionPart, EncodedFileAttachment,
    EncodedImageAttachment, FileAttachmentRef, ImageAttachmentLimits, ImageAttachmentRef,
    ImageColorSpace, ImageDimensions, ImageMediaType, ImageRequestTarget, ImageSampleDepth,
    PromptContentPart, RequestImageAttachment, SaveFileAttachment, SaveImageAttachment,
    StoredImageAttachment, ALL_IMAGE_MEDIA_TYPES, MAX_BASE64_INPUT_BYTES, MAX_BATCH_PARTS,
    MAX_NAME_BYTES, SERVICE_NAME,
};

/// `harness-attachment` pure logic declares zero host capabilities
/// (`AGENTS.md` §4 Invariant #2: deny-by-default).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    const PNG_B64: &str = "AAAA"; // canonical base64, 3 bytes

    fn default_limits() -> ImageAttachmentLimits {
        ImageAttachmentLimits {
            max_image_bytes: 4,
            max_images_per_message: 2,
            max_message_image_bytes: 5,
            max_image_pixels: 4,
            max_image_dimension: 2000,
            media_types: vec![ImageMediaType::Png],
        }
    }

    struct RecordingStore {
        limits: ImageAttachmentLimits,
        calls: Vec<String>,
        reject_validation_at: Option<u8>,
        reject_save_at: Option<u8>,
        allow_files: bool,
        last_file: Option<SaveFileAttachment>,
        next_ordinal: u64,
    }

    impl RecordingStore {
        fn new(limits: ImageAttachmentLimits) -> Self {
            Self {
                limits,
                calls: Vec::new(),
                reject_validation_at: None,
                reject_save_at: None,
                allow_files: false,
                last_file: None,
                next_ordinal: 0,
            }
        }
    }

    impl AttachmentBackend for RecordingStore {
        fn image_limits(&self) -> &ImageAttachmentLimits {
            &self.limits
        }

        fn validate_image(&mut self, input: &SaveImageAttachment) -> Result<(), AttachmentError> {
            let value = input.data.first().copied().unwrap_or(0);
            self.calls.push(format!("validate:{value}"));
            if self.reject_validation_at == Some(value) {
                return Err(AttachmentError::new(
                    AttachmentErrorCode::InvalidImage,
                    format!("invalid:{value}"),
                    "valid raster",
                    "rejected by test double",
                    "test::RecordingStore::validate_image",
                    "fix input",
                ));
            }
            Ok(())
        }

        fn save_image(
            &mut self,
            input: &SaveImageAttachment,
        ) -> Result<ImageAttachmentRef, AttachmentError> {
            let value = input.data.first().copied().unwrap_or(0);
            self.calls.push(format!("save:{value}"));
            if self.reject_save_at == Some(value) {
                return Err(AttachmentError::new(
                    AttachmentErrorCode::AttachmentWriteFailed,
                    format!("write:{value}"),
                    "successful write",
                    "simulated write fault",
                    "test::RecordingStore::save_image",
                    "retry write",
                ));
            }
            self.next_ordinal += 1;
            Ok(ImageAttachmentRef {
                attachment_id: AttachmentId::new(format!("att-{}", self.next_ordinal)).unwrap(),
                media_type: input.media_type,
                bytes: input.data.len() as u64,
                width: 1,
                height: 1,
                coordinate_space: None,
                name: input.name.clone(),
                original_dimensions: None,
            })
        }

        fn read_image(
            &mut self,
            _reference: &ImageAttachmentRef,
        ) -> Result<StoredImageAttachment, AttachmentError> {
            Err(AttachmentError::new(
                AttachmentErrorCode::AttachmentNotFound,
                "not used",
                "stored image",
                "stub",
                "test::RecordingStore::read_image",
                "unused",
            ))
        }

        fn save_file(
            &mut self,
            input: &SaveFileAttachment,
        ) -> Result<FileAttachmentRef, AttachmentError> {
            if !self.allow_files {
                return Err(AttachmentError::new(
                    AttachmentErrorCode::AttachmentFilesUnsupported,
                    "The mounted attachment provider cannot store verbatim files.",
                    "file backend",
                    "unsupported",
                    "test::RecordingStore::save_file",
                    "enable file storage",
                ));
            }
            self.last_file = Some(input.clone());
            Ok(FileAttachmentRef {
                attachment_id: AttachmentId::new("file-1").unwrap(),
                name: input.name.clone().unwrap_or_else(|| "file".to_owned()),
                bytes: input.data.len() as u64,
            })
        }
    }

    struct MinimalBackend {
        limits: ImageAttachmentLimits,
    }

    impl AttachmentBackend for MinimalBackend {
        fn image_limits(&self) -> &ImageAttachmentLimits {
            &self.limits
        }
        fn validate_image(&mut self, _input: &SaveImageAttachment) -> Result<(), AttachmentError> {
            Ok(())
        }
        fn save_image(
            &mut self,
            input: &SaveImageAttachment,
        ) -> Result<ImageAttachmentRef, AttachmentError> {
            Ok(ImageAttachmentRef {
                attachment_id: AttachmentId::new("att-min").unwrap(),
                media_type: input.media_type,
                bytes: input.data.len() as u64,
                width: 1,
                height: 1,
                coordinate_space: None,
                name: input.name.clone(),
                original_dimensions: None,
            })
        }
        fn read_image(
            &mut self,
            _reference: &ImageAttachmentRef,
        ) -> Result<StoredImageAttachment, AttachmentError> {
            Err(AttachmentError::new(
                AttachmentErrorCode::AttachmentNotFound,
                "missing",
                "stored image",
                "not found",
                "test::MinimalBackend::read_image",
                "none",
            ))
        }
    }

    fn save_img(value: u8, media_type: ImageMediaType) -> SaveImageAttachment {
        SaveImageAttachment {
            data: vec![value],
            media_type,
            name: Some(format!("{value}.png")),
        }
    }

    #[test]
    fn declared_caps_is_empty_and_service_name_matches_upstream() {
        assert!(declared_caps().is_empty());
        assert_eq!(SERVICE_NAME, "attachments");
    }

    #[test]
    fn error_codes_closed_roundtrip_and_admission_classification() {
        assert_eq!(IMAGE_ADMISSION_ERROR_CODES.len(), 9);
        assert_eq!(ATTACHMENT_ERROR_CODES.len(), 18);

        for code_str in ATTACHMENT_ERROR_CODES {
            let parsed = AttachmentErrorCode::parse(code_str).expect("known attachment code");
            assert_eq!(parsed.as_str(), code_str);
            assert_eq!(parsed.to_string(), code_str);
            assert!(is_attachment_error_code(code_str));
            let expected_admission = IMAGE_ADMISSION_ERROR_CODES.contains(&code_str);
            assert_eq!(parsed.is_image_admission(), expected_admission);
            assert_eq!(is_image_admission_error_code(code_str), expected_admission);
            if expected_admission {
                let adm = ImageAdmissionErrorCode::parse(code_str).expect("admission code");
                assert_eq!(AttachmentErrorCode::from(adm), parsed);
                assert_eq!(parsed.as_image_admission_code(), Some(adm));
            } else {
                assert_eq!(ImageAdmissionErrorCode::parse(code_str), None);
                assert_eq!(parsed.as_image_admission_code(), None);
            }
        }
        assert!(!is_attachment_error_code("OTHER"));
        assert!(!is_image_admission_error_code("ATTACHMENT_CORRUPT"));
        assert!(!is_image_admission_error_code("ATTACHMENT_WRITE_FAILED"));

        let err = AttachmentError::new(
            AttachmentErrorCode::AttachmentWriteFailed,
            "disk failed",
            "successful write",
            "io error",
            "test",
            "retry",
        );
        assert_eq!(err.name(), "AttachmentError");
        assert!(!err.is_image_admission());
        assert!(err.to_string().contains("ATTACHMENT_WRITE_FAILED"));
    }

    #[test]
    fn canonical_base64_and_wire_admission_match_upstream_spec() {
        // Round-trip 0..=8 bytes across all padding shapes
        for len in 0..=8 {
            let raw: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(37)).collect();
            let b64 = encode_canonical_base64(&raw).expect("encode");
            assert_eq!(decode_canonical_file_base64(&b64).expect("file decode"), raw);
            if len > 0 {
                assert_eq!(
                    decode_canonical_image_base64(&b64).expect("image decode"),
                    raw
                );
            }
        }

        // Non-canonical and empty base64 rejected for images before any store call (admission.spec.ts:63-70)
        let mut store = RecordingStore::new(ImageAttachmentLimits {
            max_image_bytes: 100,
            max_images_per_message: 4,
            max_message_image_bytes: 100,
            max_image_pixels: 100,
            max_image_dimension: 100,
            media_types: ALL_IMAGE_MEDIA_TYPES.to_vec(),
        });
        for bad in ["", "AAA", "!!!!", "AB==", "AAB=", "AA\nAA", "AA==AAAA", "😀😀😀😀"] {
            let err = admit_encoded_images(
                &mut store,
                &[EncodedImageAttachment {
                    media_type: ImageMediaType::Png,
                    data: bad.to_owned(),
                    name: None,
                }],
            )
            .expect_err("bad base64");
            assert_eq!(err.code, AttachmentErrorCode::InvalidImageBase64);
        }
        assert!(store.calls.is_empty());

        // Ordered batch delegation (admission.spec.ts:37-55)
        let refs = admit_encoded_images(
            &mut store,
            &[
                EncodedImageAttachment {
                    media_type: ImageMediaType::Png,
                    data: PNG_B64.to_owned(),
                    name: Some("first.png".to_owned()),
                },
                EncodedImageAttachment {
                    media_type: ImageMediaType::Jpeg,
                    data: PNG_B64.to_owned(),
                    name: None,
                },
            ],
        )
        .expect("admit batch");
        assert_eq!(refs.len(), 2);
        assert_eq!(refs[0].attachment_id.as_str(), "att-1");
        assert_eq!(refs[0].name.as_deref(), Some("first.png"));
        assert_eq!(refs[1].attachment_id.as_str(), "att-2");
        assert_eq!(refs[1].name, None);

        // Empty batch succeeds cleanly
        let empty = admit_encoded_images(&mut store, &[]).expect("empty batch");
        assert!(empty.is_empty());

        // File admission: empty payload accepted as 0 bytes, invalid rejected (admission.spec.ts:95-115)
        store.allow_files = true;
        let f_ref = admit_encoded_file(
            &mut store,
            &EncodedFileAttachment {
                data: "AQID".to_owned(),
                name: Some("notes.bin".to_owned()),
            },
        )
        .expect("file ok");
        assert_eq!(f_ref.bytes, 3);
        assert_eq!(store.last_file.as_ref().unwrap().data, vec![1, 2, 3]);

        let empty_file = admit_encoded_file(
            &mut store,
            &EncodedFileAttachment {
                data: String::new(),
                name: None,
            },
        )
        .expect("empty file ok");
        assert_eq!(empty_file.bytes, 0);
        assert!(store.last_file.as_ref().unwrap().name.is_none());

        let bad_file = admit_encoded_file(
            &mut store,
            &EncodedFileAttachment {
                data: "not base64!!".to_owned(),
                name: None,
            },
        )
        .expect_err("bad file");
        assert_eq!(bad_file.code, AttachmentErrorCode::InvalidFileBase64);
    }

    #[test]
    fn save_images_batch_order_and_default_unsupported_methods_match_upstream_spec() {
        // Validates complete batch before saving in input order (index.spec.ts:112-119)
        let mut store = RecordingStore::new(default_limits());
        let refs = save_images(
            &mut store,
            &[
                save_img(1, ImageMediaType::Png),
                save_img(2, ImageMediaType::Png),
            ],
        )
        .expect("save batch");
        assert_eq!(
            store.calls,
            vec!["validate:1", "validate:2", "save:1", "save:2"]
        );
        assert_eq!(refs[0].name.as_deref(), Some("1.png"));
        assert_eq!(refs[1].name.as_deref(), Some("2.png"));

        // Rejects count, aggregate bytes, and unsupported media types before validation (index.spec.ts:121-133)
        let mut store = RecordingStore::new(default_limits());
        assert_eq!(
            save_images(
                &mut store,
                &[
                    save_img(1, ImageMediaType::Png),
                    save_img(2, ImageMediaType::Png),
                    save_img(3, ImageMediaType::Png),
                ]
            )
            .unwrap_err()
            .code,
            AttachmentErrorCode::TooManyImages
        );
        assert_eq!(
            save_images(
                &mut store,
                &[
                    SaveImageAttachment {
                        data: vec![1, 2, 3],
                        media_type: ImageMediaType::Png,
                        name: None,
                    },
                    SaveImageAttachment {
                        data: vec![4, 5, 6],
                        media_type: ImageMediaType::Png,
                        name: None,
                    },
                ]
            )
            .unwrap_err()
            .code,
            AttachmentErrorCode::ImagesTooLarge
        );
        assert_eq!(
            save_images(&mut store, &[save_img(1, ImageMediaType::Jpeg)])
                .unwrap_err()
                .code,
            AttachmentErrorCode::UnsupportedImageType
        );
        assert!(store.calls.is_empty());

        // Validation failure starts no writes (index.spec.ts:135-142)
        let mut store = RecordingStore::new(default_limits());
        store.reject_validation_at = Some(2);
        assert!(save_images(
            &mut store,
            &[
                save_img(1, ImageMediaType::Png),
                save_img(2, ImageMediaType::Png),
            ]
        )
        .is_err());
        assert_eq!(store.calls, vec!["validate:1", "validate:2"]);

        // Write failure returns no partial refs (index.spec.ts:144-151)
        let mut store = RecordingStore::new(default_limits());
        store.reject_save_at = Some(2);
        assert!(save_images(
            &mut store,
            &[
                save_img(1, ImageMediaType::Png),
                save_img(2, ImageMediaType::Png),
            ]
        )
        .is_err());
        assert_eq!(
            store.calls,
            vec!["validate:1", "validate:2", "save:1", "save:2"]
        );

        // Default unsupported methods on MinimalBackend (index.spec.ts:154-193)
        let mut minimal = MinimalBackend {
            limits: default_limits(),
        };
        let img_ref = minimal
            .save_image(&save_img(1, ImageMediaType::Png))
            .expect("save");
        assert_eq!(minimal.image_host_path(&img_ref).unwrap(), None);
        assert_eq!(
            minimal
                .read_image_request(
                    &img_ref,
                    &ImageRequestTarget {
                        width: 1,
                        height: 1,
                        max_image_bytes: 1,
                        image_target_bytes: 1,
                    },
                )
                .unwrap_err()
                .code,
            AttachmentErrorCode::AttachmentProjectionUnsupported
        );
        assert_eq!(
            minimal
                .save_file(&SaveFileAttachment {
                    data: vec![1],
                    name: Some("notes.txt".to_owned()),
                })
                .unwrap_err()
                .code,
            AttachmentErrorCode::AttachmentFilesUnsupported
        );
        let file_ref = FileAttachmentRef {
            attachment_id: AttachmentId::new("file-1").unwrap(),
            name: "notes.txt".to_owned(),
            bytes: 1,
        };
        assert_eq!(minimal.file_host_path(&file_ref).unwrap(), None);
    }

    #[test]
    fn admit_prompt_content_counts_stored_and_encoded_images_in_order() {
        let file_ref = FileAttachmentRef {
            attachment_id: AttachmentId::new("file-1").unwrap(),
            name: "notes.md".to_owned(),
            bytes: 12,
        };
        let stored_ref = ImageAttachmentRef {
            attachment_id: AttachmentId::new("stored-1").unwrap(),
            media_type: ImageMediaType::Png,
            bytes: 8,
            width: 2,
            height: 2,
            coordinate_space: None,
            name: None,
            original_dimensions: None,
        };

        // Text and files pass through without touching image storage (admission.spec.ts:118-129)
        let mut store = RecordingStore::new(default_limits());
        let admitted = admit_prompt_content(
            &mut store,
            &[
                AttachmentAdmissionPart::Text {
                    text: "hello".to_owned(),
                },
                AttachmentAdmissionPart::File {
                    attachment: file_ref.clone(),
                },
            ],
        )
        .expect("passthrough");
        assert!(store.calls.is_empty());
        assert_eq!(admitted.len(), 2);

        // Stored + encoded fills exact budget 4 + 1 = 5; normalized 8 bytes not counted (admission.spec.ts:147-162)
        let admitted = admit_prompt_content(
            &mut store,
            &[
                AttachmentAdmissionPart::StoredImage {
                    attachment: stored_ref.clone(),
                    encoded_bytes: 4,
                },
                AttachmentAdmissionPart::Text {
                    text: "between".to_owned(),
                },
                AttachmentAdmissionPart::EncodedImage {
                    media_type: ImageMediaType::Png,
                    data: "AQ==".to_owned(),
                    name: None,
                },
            ],
        )
        .expect("mixed admit");
        assert_eq!(admitted.len(), 3);
        assert_eq!(store.calls, vec!["validate:1", "save:1"]);

        // Stored images count toward max_images_per_message before any write (admission.spec.ts:164-176)
        let mut tight_count = RecordingStore::new(ImageAttachmentLimits {
            max_images_per_message: 1,
            max_message_image_bytes: 100,
            ..default_limits()
        });
        assert_eq!(
            admit_prompt_content(
                &mut tight_count,
                &[
                    AttachmentAdmissionPart::StoredImage {
                        attachment: stored_ref.clone(),
                        encoded_bytes: 1,
                    },
                    AttachmentAdmissionPart::EncodedImage {
                        media_type: ImageMediaType::Png,
                        data: "AQ==".to_owned(),
                        name: None,
                    },
                ],
            )
            .unwrap_err()
            .code,
            AttachmentErrorCode::TooManyImages
        );
        assert!(tight_count.calls.is_empty());

        // Stored + encoded bytes count toward max_message_image_bytes before any write (admission.spec.ts:178-193)
        let mut tight_bytes = RecordingStore::new(ImageAttachmentLimits {
            max_images_per_message: 4,
            max_message_image_bytes: 5,
            ..default_limits()
        });
        assert_eq!(
            admit_prompt_content(
                &mut tight_bytes,
                &[
                    AttachmentAdmissionPart::StoredImage {
                        attachment: stored_ref.clone(),
                        encoded_bytes: 3,
                    },
                    AttachmentAdmissionPart::StoredImage {
                        attachment: stored_ref.clone(),
                        encoded_bytes: 3,
                    },
                ],
            )
            .unwrap_err()
            .code,
            AttachmentErrorCode::ImagesTooLarge
        );
        assert_eq!(
            admit_prompt_content(
                &mut tight_bytes,
                &[
                    AttachmentAdmissionPart::StoredImage {
                        attachment: stored_ref,
                        encoded_bytes: 3,
                    },
                    AttachmentAdmissionPart::EncodedImage {
                        media_type: ImageMediaType::Png,
                        data: PNG_B64.to_owned(),
                        name: None,
                    },
                ],
            )
            .unwrap_err()
            .code,
            AttachmentErrorCode::ImagesTooLarge
        );
        assert!(tight_bytes.calls.is_empty());
    }

    #[test]
    fn request_projection_matches_all_upstream_spec_vectors_and_boundaries() {
        // 640,000 pixel budget (request-projection.spec.ts:5-23)
        for (w, h, ew, eh) in [
            (4096, 4096, 800, 800),
            (4096, 2048, 1130, 565),
            (3840, 2160, 1066, 600),
            (2160, 3840, 600, 1066),
            (320, 240, 320, 240),
        ] {
            let p = request_image_dimensions(w, h, 640_000, None, None).expect("project");
            assert_eq!(p, ProjectedDimensions { width: ew, height: eh });
            assert!(p.width * p.height <= 640_000);
        }

        // Combined pixels + maxWidth + maxHeight (request-projection.spec.ts:26-41)
        for (w, h, pixels, mw, mh, ew, eh) in [
            (1146, 3657, 4_194_304, 2000, 2000, 627, 2000),
            (3657, 1146, 4_194_304, 2000, 2000, 2000, 627),
            (4000, 800, 4_194_304, 3000, 300, 1500, 300),
            (800, 4000, 4_194_304, 300, 3000, 300, 1500),
            (4000, 4000, 1_000_000, 2000, 2000, 1000, 1000),
            (320, 240, 4_194_304, 2000, 2000, 320, 240),
            (1, 8192, 4_194_304, 2000, 2000, 1, 2000),
        ] {
            let p = request_image_dimensions(w, h, pixels, Some(mw), Some(mh)).expect("fit");
            assert_eq!(p, ProjectedDimensions { width: ew, height: eh });
            assert!(p.width * p.height <= pixels);
            assert!(p.width <= mw);
            assert!(p.height <= mh);
        }

        // Portrait inward rounding (request-projection.spec.ts:43-45)
        assert_eq!(
            request_image_dimensions(2, 4, 5, None, None).unwrap(),
            ProjectedDimensions {
                width: 1,
                height: 2
            }
        );

        // Long-edge dimensions (request-projection.spec.ts:48-59)
        for (w, h, le, ew, eh) in [
            (8000, 40, 4096, 4096, 20),
            (10_000, 100, 4096, 4096, 41),
            (1080, 2400, 1862, 838, 1862),
            (1, 9000, 4096, 1, 4096),
            (320, 240, 320, 320, 240),
            (320, 240, 4096, 320, 240),
        ] {
            assert_eq!(
                long_edge_dimensions(w, h, le).unwrap(),
                ProjectedDimensions { width: ew, height: eh }
            );
        }

        // Zero & extreme u64::MAX boundary checks never panic or overflow
        assert_eq!(
            request_image_dimensions(0, 10, 100, None, None).unwrap_err().code,
            AttachmentErrorCode::InvalidImage
        );
        assert_eq!(
            request_image_dimensions(10, 10, 0, None, None).unwrap_err().code,
            AttachmentErrorCode::ImageTooManyPixels
        );
        assert_eq!(
            request_image_dimensions(10, 10, 100, Some(0), None).unwrap_err().code,
            AttachmentErrorCode::ImageDimensionTooLarge
        );
        assert_eq!(
            long_edge_dimensions(10, 0, 10).unwrap_err().code,
            AttachmentErrorCode::InvalidImage
        );
        assert_eq!(
            long_edge_dimensions(10, 10, 0).unwrap_err().code,
            AttachmentErrorCode::ImageDimensionTooLarge
        );

        let huge = request_image_dimensions(u64::MAX, u64::MAX, 1_000_000, None, None).unwrap();
        assert!(u128::from(huge.width) * u128::from(huge.height) <= 1_000_000);
        let huge_wide = request_image_dimensions(u64::MAX, 1000, 1_000_000, None, None).unwrap();
        assert!(u128::from(huge_wide.width) * u128::from(huge_wide.height) <= 1_000_000);
        assert_eq!(huge_wide, ProjectedDimensions { width: 1_000_000, height: 1 });
        let huge_tall = request_image_dimensions(1000, u64::MAX, 1_000_000, None, None).unwrap();
        assert!(u128::from(huge_tall.width) * u128::from(huge_tall.height) <= 1_000_000);
        assert_eq!(huge_tall, ProjectedDimensions { width: 1, height: 1_000_000 });
        assert_eq!(
            request_image_dimensions(10, 10, 100, None, Some(0)).unwrap_err().code,
            AttachmentErrorCode::ImageDimensionTooLarge
        );
        let huge_le = long_edge_dimensions(u64::MAX, u64::MAX / 2, 4096).unwrap();
        assert_eq!(huge_le.width, 4096);
        assert!(huge_le.height >= 1);
    }

    #[test]
    fn media_type_roundtrip_and_batch_caps() {
        for mt in ALL_IMAGE_MEDIA_TYPES {
            assert_eq!(ImageMediaType::parse(mt.as_str()), Some(mt));
            assert_eq!(mt.to_string(), mt.as_str());
        }
        assert_eq!(ImageMediaType::parse("image/svg+xml"), None);
        assert_eq!(ImageSampleDepth::Uchar.as_str(), "uchar");
        assert_eq!(ImageColorSpace::Srgb.as_str(), "srgb");

        // PromptContentPart -> AttachmentAdmissionPart conversion
        let p_text: AttachmentAdmissionPart = PromptContentPart::Text {
            text: "hi".to_owned(),
        }
        .into();
        assert!(matches!(p_text, AttachmentAdmissionPart::Text { .. }));
        let p_img: AttachmentAdmissionPart = PromptContentPart::Image {
            media_type: ImageMediaType::Gif,
            data: PNG_B64.to_owned(),
            name: None,
        }
        .into();
        assert!(matches!(p_img, AttachmentAdmissionPart::EncodedImage { .. }));

        // Structural MAX_BATCH_PARTS + 1 rejected fail-closed
        let mut store = RecordingStore::new(ImageAttachmentLimits {
            max_image_bytes: u64::MAX,
            max_images_per_message: MAX_BATCH_PARTS + 10,
            max_message_image_bytes: u64::MAX,
            max_image_pixels: u64::MAX,
            max_image_dimension: u64::MAX,
            media_types: ALL_IMAGE_MEDIA_TYPES.to_vec(),
        });
        let too_many_parts: Vec<AttachmentAdmissionPart> = (0..=MAX_BATCH_PARTS)
            .map(|_| AttachmentAdmissionPart::Text {
                text: String::new(),
            })
            .collect();
        assert_eq!(
            admit_prompt_content(&mut store, &too_many_parts)
                .unwrap_err()
                .code,
            AttachmentErrorCode::TooManyImages
        );
        let too_many_encoded: Vec<EncodedImageAttachment> = (0..=MAX_BATCH_PARTS)
            .map(|_| EncodedImageAttachment {
                media_type: ImageMediaType::Png,
                data: PNG_B64.to_owned(),
                name: None,
            })
            .collect();
        assert_eq!(
            prepare_encoded_images(&too_many_encoded).unwrap_err().code,
            AttachmentErrorCode::TooManyImages
        );
    }

    #[test]
    fn boundaries_overflow_dos_caps_and_debug_redaction() {
        // Brand IDs reject empty & oversized
        assert_eq!(
            AttachmentId::new("").unwrap_err().code,
            AttachmentErrorCode::InvalidAttachmentRef
        );
        assert_eq!(
            AttachmentId::new("a".repeat(MAX_ATTACHMENT_ID_BYTES + 1))
                .unwrap_err()
                .code,
            AttachmentErrorCode::InvalidAttachmentRef
        );
        assert_eq!(
            ImageVariantId::new("").unwrap_err().code,
            AttachmentErrorCode::InvalidAttachmentRef
        );

        // Non-ASCII display name accepted within cap, rejected over cap
        let mut store = RecordingStore::new(ImageAttachmentLimits {
            max_image_bytes: 100,
            max_images_per_message: 4,
            max_message_image_bytes: 100,
            max_image_pixels: 100,
            max_image_dimension: 100,
            media_types: ALL_IMAGE_MEDIA_TYPES.to_vec(),
        });
        let ok = admit_encoded_images(
            &mut store,
            &[EncodedImageAttachment {
                media_type: ImageMediaType::Png,
                data: PNG_B64.to_owned(),
                name: Some("截图-中文-😀.png".to_owned()),
            }],
        )
        .expect("unicode name");
        assert_eq!(ok[0].name.as_deref(), Some("截图-中文-😀.png"));

        let oversized_name = "中".repeat(MAX_NAME_BYTES);
        assert_eq!(
            prepare_encoded_file(&EncodedFileAttachment {
                data: String::new(),
                name: Some(oversized_name),
            })
            .unwrap_err()
            .code,
            AttachmentErrorCode::InvalidAttachmentRef
        );

        // Stored bytes u64 overflow caught via checked_add
        let stored_ref = ImageAttachmentRef {
            attachment_id: AttachmentId::new("att-ovf").unwrap(),
            media_type: ImageMediaType::Png,
            bytes: 1,
            width: 1,
            height: 1,
            coordinate_space: None,
            name: None,
            original_dimensions: None,
        };
        assert_eq!(
            admit_prompt_content(
                &mut store,
                &[
                    AttachmentAdmissionPart::StoredImage {
                        attachment: stored_ref.clone(),
                        encoded_bytes: u64::MAX,
                    },
                    AttachmentAdmissionPart::StoredImage {
                        attachment: stored_ref,
                        encoded_bytes: 1,
                    },
                ],
            )
            .unwrap_err()
            .code,
            AttachmentErrorCode::ImagesTooLarge
        );

        // Debug redacts IDs, names, raw bytes, base64 payloads, and prompt text
        let secret_id = AttachmentId::new("SECRET_ATT_ID_99").unwrap();
        let secret_vid = ImageVariantId::new("SECRET_VAR_ID_88").unwrap();
        let secret_img_ref = ImageAttachmentRef {
            attachment_id: secret_id.clone(),
            media_type: ImageMediaType::Png,
            bytes: 3,
            width: 1,
            height: 1,
            coordinate_space: None,
            name: Some("/secret/path/SECRET_NAME_77.png".to_owned()),
            original_dimensions: None,
        };
        let secret_file_ref = FileAttachmentRef {
            attachment_id: secret_id,
            name: "SECRET_FILE_66.pdf".to_owned(),
            bytes: 10,
        };
        let secret_encoded = EncodedImageAttachment {
            media_type: ImageMediaType::Png,
            data: "U0VDUkVUX0JBU0U2NF81NQ==".to_owned(),
            name: Some("SECRET_ENC_NAME_44.png".to_owned()),
        };
        let secret_part = PromptContentPart::Text {
            text: "SECRET_PROMPT_33".to_owned(),
        };
        let secret_req = RequestImageAttachment {
            variant_id: secret_vid,
            attachment: secret_img_ref.clone(),
            data: b"SECRET_RAW_BYTES_22".to_vec(),
            media_type: ImageMediaType::Png,
            bytes: 19,
            width: 1,
            height: 1,
            depth: ImageSampleDepth::Uchar,
            space: ImageColorSpace::Srgb,
            has_alpha: false,
        };

        let all_dbg = format!(
            "{secret_img_ref:?} {secret_file_ref:?} {secret_encoded:?} {secret_part:?} {secret_req:?}"
        );
        for secret in [
            "SECRET_ATT_ID_99",
            "SECRET_VAR_ID_88",
            "SECRET_NAME_77",
            "SECRET_FILE_66",
            "U0VDUkVUX0JBU0U2NF81NQ==",
            "SECRET_ENC_NAME_44",
            "SECRET_PROMPT_33",
            "SECRET_RAW_BYTES_22",
        ] {
            assert!(!all_dbg.contains(secret), "leaked {secret} in Debug: {all_dbg}");
        }
    }
}
