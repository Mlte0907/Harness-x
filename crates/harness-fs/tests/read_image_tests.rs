//! Integration & unit tests for M2-012 (`read_image` tool in `harness-fs`).
//!
//! Uses only local temporary directories; performs zero network I/O. Covers format sniffing,
//! pure-`std` header dimension parsing for PNG/JPEG/WebP/GIF, truncation & corruption rejection,
//! format-mismatch detection, byte/pixel/dimension caps, route/service gates, `fs/observed`
//! tracking, downscale coordinate formatting, and `Cap::Fs` deny-by-default enforcement.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use harness_caps::{Cap, CapabilityGate, Grant};
use harness_core::{MemoryToolSink, ToolExecutionRequest, ToolInput, ToolRegistry, ToolsService};
use harness_fs::{
    execute_read_image, format_image_read_output, image_media_type_for_path,
    parse_image_dimensions, path_extname, present_read_image_call, read_image_tool,
    sha256_attachment_id, sniff_image_media_type, FileSystem, FsErrorCode, FsObservation,
    FsObservationOwner, FsResolveOptions, FsToolContext, ImageAttachmentSaveInput,
    ImageAttachmentSink, ImageDimensions, ImageLimits, ImageMediaType, ImageReadError,
    ImageReadErrorCode, ImageReadMetadata, ImageRouteCapability, LocalFileSystem,
    LocalFileSystemConfig, ObservedStateGate, ReadImageContext, IMAGE_INPUT_ERROR_CODES,
};
use harness_types::{ErrorCode, ToolCallId};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "harness-fs-read-image-{tag}-{}-{seq}-{nanos:x}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Real 1x1 red PNG matching DSH `read-image.spec.ts:47`.
fn png_1x1() -> Vec<u8> {
    decode_b64("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4z8AAAAMBAQDJ/pLvAAAAAElFTkSuQmCC")
}

/// Real 3x3 red PNG matching DSH `read-image.spec.ts:49`.
fn png_3x3() -> Vec<u8> {
    decode_b64("iVBORw0KGgoAAAANSUhEUgAAAAMAAAADCAIAAADZSiLoAAAAEElEQVR4nGP4z8AAQQxYWACPjgj4kWPEuQAAAABJRU5ErkJggg==")
}

/// Real 1x1 GIF89a matching DSH `read-image.spec.ts:51`.
fn gif_1x1() -> Vec<u8> {
    decode_b64("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")
}

/// Minimal valid GIF87a with custom dimensions.
fn gif87a_minimal(width: u16, height: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"GIF87a");
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out.push(0x00); // no global color table
    out.push(0x00); // background color index
    out.push(0x00); // pixel aspect ratio
    out.push(0x3b); // GIF trailer
    out
}

/// Minimal valid baseline JPEG (SOI + APP0 + SOF0 + SOS + entropy byte + EOI).
fn jpeg_minimal(width: u16, height: u16) -> Vec<u8> {
    let mut out = Vec::new();
    // SOI
    out.extend_from_slice(&[0xff, 0xd8]);
    // APP0 (JFIF, length 16)
    out.extend_from_slice(&[
        0xff, 0xe0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00,
        0x01, 0x00, 0x00,
    ]);
    // SOF0 (length 11: 2 len + 1 precision + 2 height + 2 width + 1 components + 3 comp info)
    out.extend_from_slice(&[0xff, 0xc0, 0x00, 0x0b, 0x08]);
    out.extend_from_slice(&height.to_be_bytes());
    out.extend_from_slice(&width.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x01, 0x11, 0x00]);
    // SOS (length 8) + minimal stuffed entropy byte + EOI
    out.extend_from_slice(&[0xff, 0xda, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00]);
    out.extend_from_slice(&[0xff, 0x00, 0x12]);
    // EOI
    out.extend_from_slice(&[0xff, 0xd9]);
    out
}

/// Minimal valid WebP VP8 (lossy) container with custom dimensions.
fn webp_vp8_minimal(width: u16, height: u16) -> Vec<u8> {
    let mut chunk = Vec::new();
    // 3-byte frame tag (bit 0 = 0 => keyframe) + 3-byte start code 9D 01 2A
    chunk.extend_from_slice(&[0x10, 0x00, 0x00, 0x9d, 0x01, 0x2a]);
    chunk.extend_from_slice(&(width & 0x3fff).to_le_bytes());
    chunk.extend_from_slice(&(height & 0x3fff).to_le_bytes());
    let riff_size = (4 + 8 + chunk.len()) as u32;
    let mut out = Vec::new();
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&riff_size.to_le_bytes());
    out.extend_from_slice(b"WEBP");
    out.extend_from_slice(b"VP8 ");
    out.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
    out.extend_from_slice(&chunk);
    out
}

/// Minimal valid WebP VP8L (lossless) container with custom dimensions.
fn webp_vp8l_minimal(width: u32, height: u32) -> Vec<u8> {
    let bits: u32 = ((width - 1) & 0x3fff) | (((height - 1) & 0x3fff) << 14);
    let mut chunk = Vec::new();
    chunk.push(0x2f);
    chunk.extend_from_slice(&bits.to_le_bytes());
    chunk.push(0x00); // padding byte to even chunk size
    let riff_size = (4 + 8 + chunk.len()) as u32;
    let mut out = Vec::new();
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&riff_size.to_le_bytes());
    out.extend_from_slice(b"WEBP");
    out.extend_from_slice(b"VP8L");
    out.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
    out.extend_from_slice(&chunk);
    out
}

/// Minimal valid WebP VP8X (extended) container with custom dimensions.
fn webp_vp8x_minimal(width: u32, height: u32) -> Vec<u8> {
    let w = width - 1;
    let h = height - 1;
    let chunk = [
        0x00u8,
        0x00,
        0x00,
        0x00,
        (w & 0xff) as u8,
        ((w >> 8) & 0xff) as u8,
        ((w >> 16) & 0xff) as u8,
        (h & 0xff) as u8,
        ((h >> 8) & 0xff) as u8,
        ((h >> 16) & 0xff) as u8,
    ];
    let riff_size = (4 + 8 + chunk.len()) as u32;
    let mut out = Vec::new();
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&riff_size.to_le_bytes());
    out.extend_from_slice(b"WEBP");
    out.extend_from_slice(b"VP8X");
    out.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
    out.extend_from_slice(&chunk);
    out
}

fn decode_b64(input: &str) -> Vec<u8> {
    fn val(b: u8) -> u8 {
        match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("invalid base64 char {b}"),
        }
    }
    let bytes: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    assert_eq!(bytes.len() % 4, 0);
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks_exact(4) {
        let a = val(chunk[0]);
        let b = val(chunk[1]);
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2]);
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3]);
                out.push((c << 6) | d);
            }
        }
    }
    out
}

fn make_ctx(dir: &Path) -> (Arc<LocalFileSystem>, Arc<ObservedStateGate>, ReadImageContext) {
    let fs_local = Arc::new(LocalFileSystem::new(LocalFileSystemConfig::new(dir)).unwrap());
    let policy = Arc::new(ObservedStateGate::new());
    let owner = FsObservationOwner::new("session-img").unwrap();
    let fs_ctx = FsToolContext::new(fs_local.clone())
        .with_policy(policy.clone())
        .with_owner(owner);
    let img_ctx = ReadImageContext::new(fs_ctx);
    (fs_local, policy, img_ctx)
}

#[test]
fn extension_mapping_and_signature_sniffing_match_dsh_contract() {
    assert_eq!(
        IMAGE_INPUT_ERROR_CODES,
        ["MODEL_DOES_NOT_SUPPORT_IMAGES", "IMAGE_UNSUPPORTED_FORMAT"]
    );

    assert_eq!(image_media_type_for_path("a.png"), Some(ImageMediaType::Png));
    assert_eq!(
        image_media_type_for_path("a.JPG"),
        Some(ImageMediaType::Jpeg)
    );
    assert_eq!(
        image_media_type_for_path("b.jpeg"),
        Some(ImageMediaType::Jpeg)
    );
    assert_eq!(
        image_media_type_for_path("c.webp"),
        Some(ImageMediaType::Webp)
    );
    assert_eq!(image_media_type_for_path("d.Gif"), Some(ImageMediaType::Gif));
    assert_eq!(image_media_type_for_path("note.txt"), None);
    assert_eq!(image_media_type_for_path("png"), None);
    assert_eq!(path_extname(".hidden"), "");
    assert_eq!(path_extname("foo."), ".");
    assert_eq!(path_extname(".hidden.png"), ".png");

    assert_eq!(
        sniff_image_media_type(&[0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00]),
        Some(ImageMediaType::Png)
    );
    assert_eq!(
        sniff_image_media_type(&[0xff, 0xd8, 0xff, 0xe0]),
        Some(ImageMediaType::Jpeg)
    );
    assert_eq!(sniff_image_media_type(b"GIF87a..."), Some(ImageMediaType::Gif));
    assert_eq!(sniff_image_media_type(b"GIF89a..."), Some(ImageMediaType::Gif));
    assert_eq!(
        sniff_image_media_type(b"RIFF\0\0\0\0WEBPVP8 "),
        Some(ImageMediaType::Webp)
    );

    // Reject incomplete / non-image / non-WebP RIFF bytes
    assert_eq!(sniff_image_media_type(&[]), None);
    assert_eq!(sniff_image_media_type(b"plain text"), None);
    assert_eq!(sniff_image_media_type(&[0x89, 0x50, 0x4e]), None);
    assert_eq!(sniff_image_media_type(&[0xff, 0xd8]), None);
    assert_eq!(sniff_image_media_type(b"GIF90a"), None);
    assert_eq!(sniff_image_media_type(b"RIFF\0\0\0\0WAVE"), None);
    assert_eq!(sniff_image_media_type(b"RIFF\0\0\0"), None);

    // SHA-256 test vector ("abc") matches FIPS 180-4
    assert_eq!(
        sha256_attachment_id(b"abc"),
        "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn reads_all_four_supported_formats_extensionless_and_dotfile_with_dimensions() {
    let tmp = TempDir::new("all-formats");
    let png = png_1x1();
    let jpg = jpeg_minimal(12, 34);
    let gif89 = gif_1x1();
    let gif87 = gif87a_minimal(5, 7);
    let wp_lossy = webp_vp8_minimal(16, 9);
    let wp_lossless = webp_vp8l_minimal(21, 13);
    let wp_ext = webp_vp8x_minimal(100, 50);

    fs::write(tmp.path().join("red.png"), &png).unwrap();
    fs::write(tmp.path().join("photo.JPG"), &jpg).unwrap();
    fs::write(tmp.path().join("anim.gif"), &gif89).unwrap();
    fs::write(tmp.path().join("old.gif"), &gif87).unwrap();
    fs::write(tmp.path().join("lossy.webp"), &wp_lossy).unwrap();
    fs::write(tmp.path().join("lossless.webp"), &wp_lossless).unwrap();
    fs::write(tmp.path().join("ext.webp"), &wp_ext).unwrap();
    fs::write(tmp.path().join("avatar"), &png).unwrap();
    fs::write(tmp.path().join(".hidden"), &png).unwrap();

    let (fs_local, policy, ctx) = make_ctx(tmp.path());

    // PNG
    let res = execute_read_image(&ctx, "red.png").unwrap();
    assert_eq!(res.image.media_type, ImageMediaType::Png);
    assert_eq!((res.image.width, res.image.height), (1, 1));
    assert_eq!(res.image.bytes, png.len());
    assert_eq!(res.image.name.as_deref(), Some("red.png"));
    assert!(res.image.attachment_id.starts_with("sha256:"));
    assert_eq!(res.image.attachment_id.len(), 7 + 64);
    assert_eq!(res.rendered, format_image_read_output(&res.path, &res.image));
    assert!(res.rendered.contains("<type>image</type>"));
    assert!(res
        .rendered
        .contains(&format!("image/png image, 1x1 px, {} bytes", png.len())));
    // Observed state emitted
    let owner = FsObservationOwner::new("session-img").unwrap();
    let target = fs_local.resolve("red.png", &FsResolveOptions::default()).unwrap();
    assert!(matches!(
        policy.get(&owner, &target),
        Some(FsObservation::Present { .. })
    ));

    // JPEG
    let res = execute_read_image(&ctx, "photo.JPG").unwrap();
    assert_eq!(res.image.media_type, ImageMediaType::Jpeg);
    assert_eq!((res.image.width, res.image.height), (12, 34));

    // GIF89a & GIF87a
    let res = execute_read_image(&ctx, "anim.gif").unwrap();
    assert_eq!(res.image.media_type, ImageMediaType::Gif);
    assert_eq!((res.image.width, res.image.height), (1, 1));

    let res = execute_read_image(&ctx, "old.gif").unwrap();
    assert_eq!(res.image.media_type, ImageMediaType::Gif);
    assert_eq!((res.image.width, res.image.height), (5, 7));

    // WebP VP8 / VP8L / VP8X
    let res = execute_read_image(&ctx, "lossy.webp").unwrap();
    assert_eq!(res.image.media_type, ImageMediaType::Webp);
    assert_eq!((res.image.width, res.image.height), (16, 9));

    let res = execute_read_image(&ctx, "lossless.webp").unwrap();
    assert_eq!(res.image.media_type, ImageMediaType::Webp);
    assert_eq!((res.image.width, res.image.height), (21, 13));

    let res = execute_read_image(&ctx, "ext.webp").unwrap();
    assert_eq!(res.image.media_type, ImageMediaType::Webp);
    assert_eq!((res.image.width, res.image.height), (100, 50));

    // Extension-less and dotfile sniffed via magic bytes
    let res = execute_read_image(&ctx, "avatar").unwrap();
    assert_eq!(res.image.media_type, ImageMediaType::Png);
    assert_eq!(res.image.name.as_deref(), Some("avatar"));

    let res = execute_read_image(&ctx, ".hidden").unwrap();
    assert_eq!(res.image.media_type, ImageMediaType::Png);
    assert_eq!(res.image.name.as_deref(), Some(".hidden"));
}

#[test]
fn rejects_truncated_corrupt_mismatched_and_non_image_files_fail_closed() {
    let tmp = TempDir::new("errors");
    let png = png_1x1();
    let jpg = jpeg_minimal(4, 4);
    let wp = webp_vp8_minimal(4, 4);
    let gif = gif_1x1();

    // Truncated samples for all 4 formats
    fs::write(tmp.path().join("trunc_png"), &png[..16]).unwrap();
    fs::write(tmp.path().join("trunc_no_iend.png"), &png[..png.len() - 4]).unwrap();
    fs::write(tmp.path().join("trunc.jpg"), &jpg[..jpg.len() - 2]).unwrap();
    fs::write(tmp.path().join("trunc.webp"), &wp[..wp.len() - 2]).unwrap();
    fs::write(tmp.path().join("trunc.gif"), &gif[..gif.len() - 1]).unwrap();
    // Format mismatch: PNG bytes in .jpg file
    fs::write(tmp.path().join("wrong.jpg"), &png).unwrap();
    // Plain text with and without extension
    fs::write(tmp.path().join("notes.txt"), "hello text").unwrap();
    fs::write(tmp.path().join("notes"), "hello text").unwrap();
    // Directory named like a PNG
    fs::create_dir(tmp.path().join("folder.png")).unwrap();

    let (fs_local, policy, ctx) = make_ctx(tmp.path());

    // Truncated files -> INVALID_IMAGE with structured five fields
    for name in [
        "trunc_png",
        "trunc_no_iend.png",
        "trunc.jpg",
        "trunc.webp",
        "trunc.gif",
    ] {
        let err = execute_read_image(&ctx, name).unwrap_err();
        assert_eq!(
            err.code,
            ImageReadErrorCode::InvalidImage,
            "expected INVALID_IMAGE for {name}, got {err}"
        );
        assert!(err.message.contains("may be truncated or corrupt"));
        assert!(!err.expected.is_empty());
        assert!(!err.found.is_empty());
        assert!(!err.location.is_empty());
        assert!(!err.fix_hint.is_empty());
        assert_eq!(err.code.error_name(), "AttachmentError");
    }

    // Also direct parse_image_dimensions returns None on corrupt bytes
    assert_eq!(parse_image_dimensions(ImageMediaType::Png, b"not a png"), None);
    assert_eq!(parse_image_dimensions(ImageMediaType::Jpeg, b"\xff\xd8\xff\x00"), None);
    assert_eq!(parse_image_dimensions(ImageMediaType::Webp, b"RIFF\x04\0\0\0WEBP"), None);
    assert_eq!(parse_image_dimensions(ImageMediaType::Gif, b"GIF89a\0\0\0\0"), None);

    // Format mismatch -> IMAGE_TYPE_MISMATCH
    let err = execute_read_image(&ctx, "wrong.jpg").unwrap_err();
    assert_eq!(err.code, ImageReadErrorCode::ImageTypeMismatch);
    assert!(err.message.contains("the .jpg extension declares image/jpeg"));
    assert!(err.message.contains("rename the file to match its actual format"));

    // Unsupported extension (.txt) and trailing-dot (foo.) -> IMAGE_UNSUPPORTED_FORMAT before I/O
    let err = execute_read_image(&ctx, "notes.txt").unwrap_err();
    assert_eq!(err.code, ImageReadErrorCode::ImageUnsupportedFormat);
    assert!(err.message.contains("the .txt extension does not declare a supported image format"));
    assert_eq!(err.code.error_name(), "ImageInputError");

    let err = execute_read_image(&ctx, "foo.").unwrap_err();
    assert_eq!(err.code, ImageReadErrorCode::ImageUnsupportedFormat);
    assert!(err.message.contains("the . extension does not declare a supported image format"));

    // Extension-less non-image text -> IMAGE_UNSUPPORTED_FORMAT
    let err = execute_read_image(&ctx, "notes").unwrap_err();
    assert_eq!(err.code, ImageReadErrorCode::ImageUnsupportedFormat);
    assert!(err.message.contains("the file content is not a supported image format"));

    // Missing file -> FS_NOT_FOUND + Absent observation emitted
    let err = execute_read_image(&ctx, "absent.png").unwrap_err();
    assert_eq!(err.code, ImageReadErrorCode::Fs(FsErrorCode::NotFound));
    let owner = FsObservationOwner::new("session-img").unwrap();
    let absent_target = fs_local
        .resolve("absent.png", &FsResolveOptions::default())
        .unwrap();
    assert_eq!(policy.get(&owner, &absent_target), Some(FsObservation::Absent));

    // Directory target -> FS_NOT_REGULAR_FILE
    let err = execute_read_image(&ctx, "folder.png").unwrap_err();
    assert_eq!(err.code, ImageReadErrorCode::Fs(FsErrorCode::NotRegularFile));

    // Empty / whitespace file_path -> INVALID_INPUT
    let err = execute_read_image(&ctx, "   ").unwrap_err();
    assert_eq!(err.code, ImageReadErrorCode::InvalidArgs);
    assert_eq!(err.message, "file_path must be a non-empty string");
}

#[test]
fn enforces_byte_pixel_dimension_media_type_and_route_limits() {
    let tmp = TempDir::new("limits");
    let png1 = png_1x1();
    let png3 = png_3x3();
    fs::write(tmp.path().join("red.png"), &png1).unwrap();
    fs::write(tmp.path().join("red"), &png1).unwrap();
    fs::write(tmp.path().join("big.png"), &png3).unwrap();

    let (_fs_local, _policy, base_ctx) = make_ctx(tmp.path());

    // 1. max_image_bytes exceeded (extension-less capped via seam read_bytes before sniffing)
    let ctx = base_ctx
        .clone()
        .with_limits(ImageLimits::default().with_max_image_bytes(png1.len() - 1));
    let err = execute_read_image(&ctx, "red").unwrap_err();
    assert_eq!(err.code, ImageReadErrorCode::Fs(FsErrorCode::TooLarge));

    // 2. Tighter max_message_image_bytes exceeded
    let ctx = base_ctx
        .clone()
        .with_limits(ImageLimits::default().with_max_message_image_bytes(png1.len() - 1));
    let err = execute_read_image(&ctx, "red.png").unwrap_err();
    assert_eq!(err.code, ImageReadErrorCode::Fs(FsErrorCode::TooLarge));

    // 3. max_image_pixels exceeded (3x3 = 9 > 4)
    let ctx = base_ctx
        .clone()
        .with_limits(ImageLimits::default().with_max_image_pixels(4));
    let err = execute_read_image(&ctx, "big.png").unwrap_err();
    assert_eq!(err.code, ImageReadErrorCode::ImageTooManyPixels);
    assert!(err.message.contains("exceeds the 4-pixel decoded-size limit"));

    // 4. max_image_dimension exceeded (3 > 2)
    let ctx = base_ctx
        .clone()
        .with_limits(ImageLimits::default().with_max_image_dimension(2));
    let err = execute_read_image(&ctx, "big.png").unwrap_err();
    assert_eq!(err.code, ImageReadErrorCode::ImageDimensionTooLarge);
    assert!(err.message.contains("at least one image side exceeds the 2px limit"));

    // 5. Deployment media-type allowlist rejects PNG (both declared and sniffed)
    let ctx = base_ctx
        .clone()
        .with_limits(ImageLimits::default().with_media_types(vec![ImageMediaType::Jpeg]));
    let err_decl = execute_read_image(&ctx, "red.png").unwrap_err();
    assert_eq!(err_decl.code, ImageReadErrorCode::ImageUnsupportedFormat);
    assert!(err_decl
        .message
        .contains("image/png images are not accepted by this deployment"));

    let err_sniff = execute_read_image(&ctx, "red").unwrap_err();
    assert_eq!(err_sniff.code, ImageReadErrorCode::ImageUnsupportedFormat);
    assert!(err_sniff
        .message
        .contains("image/png images are not accepted by this deployment"));

    // 6. Route image-capability gate & missing attachment service
    let ctx = base_ctx
        .clone()
        .with_route_capability(ImageRouteCapability::Unsupported {
            model: "text-only-model".to_owned(),
        });
    let err = execute_read_image(&ctx, "red.png").unwrap_err();
    assert_eq!(err.code, ImageReadErrorCode::ModelDoesNotSupportImages);
    assert!(err.message.contains("does not declare image input"));

    let ctx = base_ctx
        .clone()
        .with_route_capability(ImageRouteCapability::Unavailable);
    let err = execute_read_image(&ctx, "red.png").unwrap_err();
    assert_eq!(err.code, ImageReadErrorCode::ToolContextUnavailable);
    assert!(err.message.contains("route could not be resolved"));

    let ctx = base_ctx.with_attachment_service_available(false);
    let err = execute_read_image(&ctx, "red.png").unwrap_err();
    assert_eq!(err.code, ImageReadErrorCode::ToolContextUnavailable);
    assert!(err.message.contains("no attachment service is mounted"));
}

#[test]
fn formats_downscaled_coordinate_advice_and_wraps_custom_sink_failures() {
    let tmp = TempDir::new("sink");
    fs::write(tmp.path().join("red.png"), png_1x1()).unwrap();
    let (_fs_local, _policy, base_ctx) = make_ctx(tmp.path());

    // Equal x/y scale ratio
    let eq_meta = ImageReadMetadata {
        attachment_id: "sha256:feed".to_owned(),
        media_type: ImageMediaType::Png,
        bytes: 7,
        width: 2,
        height: 1,
        name: None,
        original_dimensions: Some(ImageDimensions {
            width: 4,
            height: 2,
        }),
    };
    let eq_out = format_image_read_output("/img/a.png", &eq_meta);
    assert!(eq_out.contains(
        "image/png image, 2x1 px, 7 bytes (downscaled from 4x2 px; multiply coordinates by 2.00 to locate features in the original file)"
    ));

    // Distinct x/y scale ratios
    let diff_meta = ImageReadMetadata {
        attachment_id: "sha256:feed".to_owned(),
        media_type: ImageMediaType::Jpeg,
        bytes: 9,
        width: 2,
        height: 1,
        name: None,
        original_dimensions: Some(ImageDimensions {
            width: 5,
            height: 2,
        }),
    };
    let diff_out = format_image_read_output("/img/b.jpg", &diff_meta);
    assert!(diff_out.contains(
        "downscaled from 5x2 px; multiply x coordinates by 2.50 and y coordinates by 2.00 to locate features in the original file"
    ));

    // Custom sink returning AttachmentError::ImageTooLarge gets path + DSH remedy
    struct TooLargeSink;
    impl ImageAttachmentSink for TooLargeSink {
        fn save_image(
            &self,
            _input: ImageAttachmentSaveInput<'_>,
        ) -> Result<ImageReadMetadata, ImageReadError> {
            Err(ImageReadError::new(
                ImageReadErrorCode::ImageTooLarge,
                "normalized image exceeds byte cap",
                "<= cap",
                "over cap",
                "test::TooLargeSink",
                "downscale",
            ))
        }
    }

    let ctx = base_ctx.with_attachment_sink(Arc::new(TooLargeSink));
    let err = execute_read_image(&ctx, "red.png").unwrap_err();
    assert_eq!(err.code, ImageReadErrorCode::ImageTooLarge);
    assert!(err
        .message
        .contains("cannot be stored within the deployment's byte limits"));

    // Call card projection matches DSH presentCall
    let view = present_read_image_call("shot.png");
    assert_eq!(view.card, "generic");
    assert_eq!(view.title, "Read image shot.png");
    assert_eq!(view.kind, "read");
    assert_eq!(view.path, "shot.png");
}

#[test]
fn read_image_tool_enforces_cap_fs_deny_by_default_and_executes_when_granted() {
    let tmp = TempDir::new("tool-caps");
    fs::write(tmp.path().join("red.png"), png_1x1()).unwrap();
    let (_fs_local, _policy, ctx) = make_ctx(tmp.path());

    let tool = read_image_tool(ctx);
    assert_eq!(tool.name(), "read_image");
    assert_eq!(tool.declared_caps(), &[Cap::Fs]);

    let sink = Arc::new(MemoryToolSink::new());
    let svc = ToolsService::new(sink);
    let _disp = svc.register(tool).unwrap();

    // 1. Denied without Cap::Fs grant (Blood Invariant #2)
    let deny_gate = CapabilityGate::deny_all("img-denied");
    let req = ToolExecutionRequest::new(
        ToolCallId::new("call-img-deny").unwrap(),
        "read_image",
        ToolInput::Text(r#"{"file_path":"red.png"}"#.to_owned()),
    );
    let err = svc.dispatch(&req, &deny_gate).unwrap_err();
    assert_eq!(err.code, ErrorCode::CapabilityDenied);

    // 2. Allowed with Cap::Fs grant
    let allow_gate = CapabilityGate::from_grants(
        "img-allowed",
        [Grant::new(vec!["harness-fs".to_owned()], [Cap::Fs])],
    );
    let req_ok = ToolExecutionRequest::new(
        ToolCallId::new("call-img-ok").unwrap(),
        "read_image",
        ToolInput::Text(r#"{"file_path":"red.png"}"#.to_owned()),
    );
    let result = svc.dispatch(&req_ok, &allow_gate).unwrap();
    assert!(!result.is_error(), "expected ok result, got {result:?}");
    let success = match result {
        harness_core::ToolExecutionResult::Success(s) => s,
        other => panic!("expected ToolExecutionResult::Success, got {other:?}"),
    };
    assert!(success.value.contains("\"mediaType\":\"image/png\""));
    assert!(success.value.contains("\"width\":1"));
    assert!(success.value.contains("\"height\":1"));
    assert!(success.content[0].contains("<type>image</type>"));
    assert!(success.content[0].contains("image/png image, 1x1 px"));
}
