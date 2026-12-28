//! Pure-`std` whole-file capture classification, Git-rule binary detection, SHA-1 content
//! identity, and capture equality decisions.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/deliverables/workspace-changes/src/capture.ts:1-82`
//!     (`Capture`, `captureFile` classification/cap/SHA-1 rules, `sameCapture`)
//!   - `upstream/dsh/packages/util/text-detection/src/index.ts:8-18`
//!     (`BINARY_PROBE_BYTES = 8000`, `isBinary`)
//!   - Tests mirrored:
//!     `upstream/dsh/packages/deliverables/workspace-changes/tests/capture.spec.ts:1-45`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (zero FS I/O; file
//!     probe bytes are caller-injected)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums `Capture`, `FileProbe`)
//!   - `AGENTS.md` §6 (redacted `Debug` never leaks file bytes or storage paths)

use std::fmt;

use crate::error::WorkspaceChangesError;
use crate::paths::normalize_absolute_path;

/// Leading bytes Git inspects for a NUL byte before treating content as binary
/// (`util/text-detection/src/index.ts:9`).
pub const BINARY_PROBE_BYTES: usize = 8_000;

/// Whether content is binary by Git's rule: a NUL byte among its first [`BINARY_PROBE_BYTES`]
/// bytes (`util/text-detection/src/index.ts:16-18`).
pub fn is_binary_bytes(bytes: &[u8]) -> bool {
    let probe_len = bytes.len().min(BINARY_PROBE_BYTES);
    bytes[..probe_len].contains(&0)
}

/// One captured side of a path (`capture.ts:13-19`).
#[derive(Clone, PartialEq, Eq)]
pub enum Capture {
    /// No file existed at the path.
    Absent,
    /// A regular file exceeded `max_bytes`; its content was not stored.
    Oversized,
    /// A stored copy addressed by the SHA-1 hex digest of its bytes.
    File {
        /// Lowercase 40-char SHA-1 hex digest of the captured bytes.
        digest: String,
        /// Whether the captured bytes are binary by [`is_binary_bytes`].
        binary: bool,
        /// Optional content-addressed storage path (`<store_dir>/<digest>`).
        storage_path: Option<String>,
    },
}

impl Capture {
    /// Whether this capture is a stored binary file (`recorder.ts:421-423`).
    pub const fn is_binary(&self) -> bool {
        matches!(self, Self::File { binary: true, .. })
    }
}

impl fmt::Debug for Capture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Absent => f.write_str("Capture::Absent"),
            Self::Oversized => f.write_str("Capture::Oversized"),
            Self::File {
                digest,
                binary,
                storage_path,
            } => f
                .debug_struct("Capture::File")
                .field("digest_len", &digest.len())
                .field("binary", binary)
                .field("has_storage_path", &storage_path.is_some())
                .finish(),
        }
    }
}

/// Caller-injected probe of one filesystem path (`capture.ts:36-69`).
#[derive(Clone, PartialEq, Eq)]
pub enum FileProbe {
    /// `ENOENT`: no entry at the path.
    Absent,
    /// Entry exists but is not a regular file (e.g. directory, FIFO).
    NotRegularFile,
    /// Regular file whose bytes (up to `max_bytes + 1`) were read by the host.
    RegularFile {
        /// Bytes read from the file.
        bytes: Vec<u8>,
        /// Caller flag indicating the file is known to exceed `max_bytes` even if fewer bytes
        /// were passed.
        exceeded_cap: bool,
    },
}

impl fmt::Debug for FileProbe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Absent => f.write_str("FileProbe::Absent"),
            Self::NotRegularFile => f.write_str("FileProbe::NotRegularFile"),
            Self::RegularFile {
                bytes,
                exceeded_cap,
            } => f
                .debug_struct("FileProbe::RegularFile")
                .field("bytes_len", &bytes.len())
                .field("exceeded_cap", exceeded_cap)
                .finish(),
        }
    }
}

/// Pure-logic capture decision (`capture.ts:36-69`, `capture.spec.ts:14-44`).
///
/// - `Absent` -> `Ok(Some(Capture::Absent))`
/// - `NotRegularFile` -> `Ok(None)` (not tracked)
/// - `RegularFile` with `exceeded_cap || bytes.len() > max_bytes` -> `Ok(Some(Capture::Oversized))`
///   (`max_bytes` is inclusive!)
/// - Otherwise returns `Ok(Some(Capture::File { digest, binary, storage_path }))`.
pub fn classify_capture(
    probe: &FileProbe,
    store_dir: Option<&str>,
    max_bytes: usize,
) -> Result<Option<Capture>, WorkspaceChangesError> {
    match probe {
        FileProbe::Absent => Ok(Some(Capture::Absent)),
        FileProbe::NotRegularFile => Ok(None),
        FileProbe::RegularFile {
            bytes,
            exceeded_cap,
        } => {
            if *exceeded_cap || bytes.len() > max_bytes {
                return Ok(Some(Capture::Oversized));
            }
            let digest = sha1_hex(bytes);
            let binary = is_binary_bytes(bytes);
            let storage_path = match store_dir {
                Some(dir) => {
                    let norm_dir = normalize_absolute_path(dir)?;
                    if norm_dir == "/" {
                        Some(format!("/{digest}"))
                    } else {
                        Some(format!("{norm_dir}/{digest}"))
                    }
                }
                None => None,
            };
            Ok(Some(Capture::File {
                digest,
                binary,
                storage_path,
            }))
        }
    }
}

/// Whether two captures are known to hold the same content (`capture.ts:79-82`,
/// `capture.spec.ts:36-43`).
///
/// Two absent sides match; two stored files match when their SHA-1 digests (and storage paths,
/// when present) match; an oversized side is never known to match anything because its content
/// was not read.
pub fn same_capture(a: &Capture, b: &Capture) -> bool {
    match (a, b) {
        (Capture::Absent, Capture::Absent) => true,
        (
            Capture::File {
                digest: da,
                storage_path: pa,
                ..
            },
            Capture::File {
                digest: db,
                storage_path: pb,
                ..
            },
        ) => {
            if da != db {
                return false;
            }
            match (pa, pb) {
                (Some(sa), Some(sb)) => sa == sb,
                _ => true,
            }
        }
        _ => false,
    }
}

/// Pure-`std` FIPS 180-4 SHA-1 lowercase hex digest matching `node:crypto` `createHash('sha1')`
/// (`capture.ts:62`). Used exclusively for content-addressed deduplication, never for security.
pub fn sha1_hex(data: &[u8]) -> String {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut blocks = data.chunks_exact(64);
    for block in &mut blocks {
        sha1_compress(&mut h0, &mut h1, &mut h2, &mut h3, &mut h4, block);
    }

    let rem = blocks.remainder();
    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let total_tail = if rem.len() < 56 { 64 } else { 128 };
    tail[total_tail - 8..total_tail].copy_from_slice(&bit_len.to_be_bytes());

    sha1_compress(&mut h0, &mut h1, &mut h2, &mut h3, &mut h4, &tail[..64]);
    if total_tail == 128 {
        sha1_compress(&mut h0, &mut h1, &mut h2, &mut h3, &mut h4, &tail[64..128]);
    }

    format!("{h0:08x}{h1:08x}{h2:08x}{h3:08x}{h4:08x}")
}

fn sha1_compress(
    h0: &mut u32,
    h1: &mut u32,
    h2: &mut u32,
    h3: &mut u32,
    h4: &mut u32,
    block: &[u8],
) {
    let mut w = [0u32; 80];
    for (i, chunk) in block.chunks_exact(4).take(16).enumerate() {
        w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }

    let mut a = *h0;
    let mut b = *h1;
    let mut c = *h2;
    let mut d = *h3;
    let mut e = *h4;

    for (i, &wi) in w.iter().enumerate() {
        let (f, k) = match i {
            0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
            20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
            40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
            _ => (b ^ c ^ d, 0xCA62_C1D6),
        };
        let temp = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(wi);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = temp;
    }

    *h0 = h0.wrapping_add(a);
    *h1 = h1.wrapping_add(b);
    *h2 = h2.wrapping_add(c);
    *h3 = h3.wrapping_add(d);
    *h4 = h4.wrapping_add(e);
}
