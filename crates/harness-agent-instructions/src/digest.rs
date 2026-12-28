//! Content identity for workspace instruction duplicate suppression (pure-`std` FIPS 180-4 SHA-1).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/agent-instructions/src/digest.ts:1-28`
//!     (`instructionContentSha1`, `trimmedInstructionDigest`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (pure computation, zero I/O, zero third-party deps)
//!   - `upstream/blood-guide/traps.txt:19-28` (no panics on arbitrary UTF-8 or empty inputs)
//!
//! Note: SHA-1 is used strictly for non-cryptographic content-change and duplicate-suppression
//! identity matching DSH session state (`digest.ts:14-16`), never for authentication or security.

/// Compute the content identity used across instruction loading and session state
/// (`digest.ts:14-16`).
///
/// Returns a 40-character lowercase hexadecimal SHA-1 digest of the exact UTF-8 bytes.
pub fn instruction_content_sha1(content: &str) -> String {
    sha1_hex(content.as_bytes())
}

/// Compute the whitespace-insensitive identity used for per-directory and user-global
/// duplicate suppression (`digest.ts:26-28`).
///
/// Leading and trailing Unicode whitespace and BOM (`U+FEFF`, matching JS `String.prototype.trim`)
/// are trimmed before hashing.
pub fn trimmed_instruction_digest(content: &str) -> String {
    instruction_content_sha1(js_trim(content))
}

/// Trim leading and trailing whitespace matching JavaScript `String.prototype.trim()`
/// (Unicode whitespace plus BOM `U+FEFF`).
pub(crate) fn js_trim(value: &str) -> &str {
    value.trim_matches(|ch: char| ch.is_whitespace() || ch == '\u{FEFF}')
}

/// Pure-`std` FIPS 180-4 SHA-1 returning lowercase hex.
fn sha1_hex(input: &[u8]) -> String {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len: u64 = (input.len() as u64).wrapping_mul(8);

    // Process complete 64-byte blocks directly without copying the full input.
    let mut offset = 0usize;
    while input.len().saturating_sub(offset) >= 64 {
        let mut block = [0u8; 64];
        block.copy_from_slice(&input[offset..offset + 64]);
        compress(&block, &mut h0, &mut h1, &mut h2, &mut h3, &mut h4);
        offset += 64;
    }

    // Final 1 or 2 padded blocks.
    let rem = &input[offset..];
    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;

    let final_len = if rem.len() < 56 { 64 } else { 128 };
    let len_bytes = bit_len.to_be_bytes();
    tail[final_len - 8..final_len].copy_from_slice(&len_bytes);

    let mut block = [0u8; 64];
    block.copy_from_slice(&tail[..64]);
    compress(&block, &mut h0, &mut h1, &mut h2, &mut h3, &mut h4);
    if final_len == 128 {
        block.copy_from_slice(&tail[64..128]);
        compress(&block, &mut h0, &mut h1, &mut h2, &mut h3, &mut h4);
    }

    let mut out = String::with_capacity(40);
    for word in [h0, h1, h2, h3, h4] {
        for byte in word.to_be_bytes() {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

fn compress(
    block: &[u8; 64],
    h0: &mut u32,
    h1: &mut u32,
    h2: &mut u32,
    h3: &mut u32,
    h4: &mut u32,
) {
    let mut w = [0u32; 80];
    for (i, chunk) in block.chunks_exact(4).enumerate() {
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
            40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
            _ => (b ^ c ^ d, 0xCA62_C1D6_u32),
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
