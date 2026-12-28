//! Pure-`std` LSP base-protocol `Content-Length` framing encoder and streaming decoder.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/lsp/lsp-stdio/src/framing.ts:1-116`
//!     (`HEADER_SEPARATOR`, `MAX_HEADER_BYTES`, `encodeMessage`, `MessageDecoder`,
//!     `parseContentLength`)
//!   - `upstream/dsh/packages/lsp/lsp-stdio/src/index.ts:32` (`DEFAULT_MAX_MESSAGE_BYTES`)
//!   - `upstream/dsh/packages/lsp/lsp-stdio/tests/framing.spec.ts:1-82`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt:19-28` (checked arithmetic, DoS caps on header bytes,
//!     message bytes, buffered bytes, and frames per push; zero panics on all public APIs)
//!   - `AGENTS.md` §6 (manual `Debug` redacts buffered protocol bytes; raw header/body text is
//!     never echoed in errors)

use std::fmt;

use crate::error::{LspError, LspErrorCode};
use crate::json::{encode_json, parse_json, LspJson};

/// Header/body separator in the LSP base protocol (`framing.ts:11`).
pub const HEADER_SEPARATOR: &[u8] = b"\r\n\r\n";

/// Cap on the header block so an unterminated stream cannot grow unboundedly (`framing.ts:14`).
pub const MAX_HEADER_BYTES: usize = 1 << 16;

/// Default maximum single framed message size in bytes (`lsp-stdio/src/index.ts:32`).
pub const DEFAULT_MAX_MESSAGE_BYTES: usize = 16_000_000;

/// Hard upper bound accepted for `max_message_bytes` configuration (DoS cap).
pub const MAX_ALLOWED_MESSAGE_BYTES: usize = 64_000_000;

/// Maximum total buffered bytes permitted in [`MessageDecoder`] at once (DoS cap).
pub const MAX_DECODER_BUFFER_BYTES: usize = 64_000_000;

/// Maximum decoded frames returned from a single [`MessageDecoder::push`] call (DoS cap).
pub const MAX_FRAMES_PER_PUSH: usize = 4_096;

/// Encode one JSON-RPC message as a `Content-Length`-framed LSP byte buffer using
/// [`DEFAULT_MAX_MESSAGE_BYTES`] (`framing.ts:21-25`).
pub fn encode_message(message: &LspJson) -> Result<Vec<u8>, LspError> {
    encode_message_with_limit(message, DEFAULT_MAX_MESSAGE_BYTES)
}

/// Encode one JSON-RPC message as a `Content-Length`-framed LSP byte buffer with an explicit
/// body byte cap (`framing.ts:21-25`).
pub fn encode_message_with_limit(
    message: &LspJson,
    max_message_bytes: usize,
) -> Result<Vec<u8>, LspError> {
    let location =
        "harness-lsp::framing::encode_message_with_limit (upstream: lsp-stdio/src/framing.ts:21-25)";
    if max_message_bytes == 0 || max_message_bytes > MAX_ALLOWED_MESSAGE_BYTES {
        return Err(LspError::new(
            LspErrorCode::LspInvalidConfig,
            "max_message_bytes must be within 1..=MAX_ALLOWED_MESSAGE_BYTES",
            format!("1..={MAX_ALLOWED_MESSAGE_BYTES} bytes"),
            format!("{max_message_bytes} bytes"),
            location,
            "configure a positive max_message_bytes within MAX_ALLOWED_MESSAGE_BYTES",
        ));
    }
    let body = encode_json(message, max_message_bytes)?;
    encode_raw_frame(&body, max_message_bytes)
}

/// Frame an already-serialized UTF-8 JSON body with its `Content-Length` header (`framing.ts:21-25`).
pub fn encode_raw_frame(body_utf8: &str, max_message_bytes: usize) -> Result<Vec<u8>, LspError> {
    let location =
        "harness-lsp::framing::encode_raw_frame (upstream: lsp-stdio/src/framing.ts:21-25)";
    if max_message_bytes == 0 || max_message_bytes > MAX_ALLOWED_MESSAGE_BYTES {
        return Err(LspError::new(
            LspErrorCode::LspInvalidConfig,
            "max_message_bytes must be within 1..=MAX_ALLOWED_MESSAGE_BYTES",
            format!("1..={MAX_ALLOWED_MESSAGE_BYTES} bytes"),
            format!("{max_message_bytes} bytes"),
            location,
            "configure a positive max_message_bytes within MAX_ALLOWED_MESSAGE_BYTES",
        ));
    }
    if body_utf8.len() > max_message_bytes {
        return Err(LspError::new(
            LspErrorCode::LspMessageTooLarge,
            format!(
                "LSP message length {} exceeds the {max_message_bytes}-byte limit",
                body_utf8.len()
            ),
            format!("<= {max_message_bytes} bytes"),
            format!("{} bytes", body_utf8.len()),
            location,
            "reduce payload size or increase max_message_bytes",
        ));
    }
    let header = format!("Content-Length: {}\r\n\r\n", body_utf8.len());
    let total = header.len().checked_add(body_utf8.len()).ok_or_else(|| {
        LspError::new(
            LspErrorCode::LspMessageTooLarge,
            "framed LSP message length overflow",
            "frame length fitting in usize",
            "overflow",
            location,
            "reduce payload size",
        )
    })?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(body_utf8.as_bytes());
    Ok(out)
}

/// Streaming decoder for `Content-Length`-framed JSON-RPC over a byte stream (`framing.ts:32-92`).
///
/// Manual `Debug` prints only buffer and limit lengths, never raw wire bytes.
pub struct MessageDecoder {
    buffer: Vec<u8>,
    max_message_bytes: usize,
}

impl fmt::Debug for MessageDecoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessageDecoder")
            .field("buffered_bytes", &self.buffer.len())
            .field("max_message_bytes", &self.max_message_bytes)
            .finish()
    }
}

enum Step {
    NeedMore,
    Ready(LspJson),
}

impl MessageDecoder {
    /// Construct a new decoder rejecting any single body larger than `max_message_bytes`
    /// (`framing.ts:39-41`).
    pub fn new(max_message_bytes: usize) -> Result<Self, LspError> {
        let location =
            "harness-lsp::framing::MessageDecoder::new (upstream: lsp-stdio/src/framing.ts:39-41)";
        if max_message_bytes == 0 || max_message_bytes > MAX_ALLOWED_MESSAGE_BYTES {
            return Err(LspError::new(
                LspErrorCode::LspInvalidConfig,
                "max_message_bytes must be within 1..=MAX_ALLOWED_MESSAGE_BYTES",
                format!("1..={MAX_ALLOWED_MESSAGE_BYTES} bytes"),
                format!("{max_message_bytes} bytes"),
                location,
                "configure a positive max_message_bytes within MAX_ALLOWED_MESSAGE_BYTES",
            ));
        }
        Ok(Self {
            buffer: Vec::new(),
            max_message_bytes,
        })
    }

    /// Configured maximum single message body size in bytes.
    pub const fn max_message_bytes(&self) -> usize {
        self.max_message_bytes
    }

    /// Number of currently buffered undecoded bytes.
    pub fn buffered_bytes(&self) -> usize {
        self.buffer.len()
    }

    /// Append a chunk and return every complete JSON message body in arrival order
    /// (`framing.ts:50-58`).
    ///
    /// On framing or size violation, clears internal state (stream position is irrecoverable,
    /// matching `connection.ts:242`) and returns `LspProtocolError` or `LspMessageTooLarge`.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<LspJson>, LspError> {
        let location =
            "harness-lsp::framing::MessageDecoder::push (upstream: lsp-stdio/src/framing.ts:50-58)";
        if !chunk.is_empty() {
            let next_len = self.buffer.len().checked_add(chunk.len()).ok_or_else(|| {
                self.buffer.clear();
                LspError::new(
                    LspErrorCode::LspMessageTooLarge,
                    "LSP decoder buffer size overflow",
                    format!("<= {MAX_DECODER_BUFFER_BYTES} bytes"),
                    "overflow",
                    location,
                    "bound incoming LSP stdout chunks",
                )
            })?;
            if next_len > MAX_DECODER_BUFFER_BYTES {
                self.buffer.clear();
                return Err(LspError::new(
                    LspErrorCode::LspMessageTooLarge,
                    format!(
                        "LSP decoder buffer length {next_len} exceeds the {MAX_DECODER_BUFFER_BYTES}-byte limit"
                    ),
                    format!("<= {MAX_DECODER_BUFFER_BYTES} bytes"),
                    format!("{next_len} bytes"),
                    location,
                    "bound incoming LSP stdout chunks",
                ));
            }
            self.buffer.extend_from_slice(chunk);
        }

        let mut messages = Vec::new();
        loop {
            match self.next_frame() {
                Ok(Step::NeedMore) => break,
                Ok(Step::Ready(msg)) => {
                    if messages.len() >= MAX_FRAMES_PER_PUSH {
                        self.buffer.clear();
                        return Err(LspError::new(
                            LspErrorCode::LspProtocolError,
                            "decoded frame count exceeded MAX_FRAMES_PER_PUSH in one chunk",
                            format!("<= {MAX_FRAMES_PER_PUSH} frames per push"),
                            format!(">{MAX_FRAMES_PER_PUSH} frames"),
                            location,
                            "deliver smaller chunks to MessageDecoder::push",
                        ));
                    }
                    messages.push(msg);
                }
                Err(err) => {
                    self.buffer.clear();
                    return Err(err);
                }
            }
        }
        Ok(messages)
    }

    fn next_frame(&mut self) -> Result<Step, LspError> {
        let location =
            "harness-lsp::framing::MessageDecoder::next_frame (upstream: lsp-stdio/src/framing.ts:61-91)";
        let Some(separator) = find_header_separator(&self.buffer) else {
            if self.buffer.len() > MAX_HEADER_BYTES {
                return Err(LspError::new(
                    LspErrorCode::LspProtocolError,
                    format!(
                        "LSP header exceeded {MAX_HEADER_BYTES} bytes without a terminator"
                    ),
                    format!("header terminated by \\r\\n\\r\\n within {MAX_HEADER_BYTES} bytes"),
                    format!("{} unterminated bytes", self.buffer.len()),
                    location,
                    "ensure the server terminates LSP headers with \\r\\n\\r\\n",
                ));
            }
            return Ok(Step::NeedMore);
        };

        if separator > MAX_HEADER_BYTES {
            return Err(LspError::new(
                LspErrorCode::LspProtocolError,
                format!("LSP header exceeded {MAX_HEADER_BYTES} bytes"),
                format!("header <= {MAX_HEADER_BYTES} bytes"),
                format!("{separator} header bytes"),
                location,
                "keep LSP frame headers within MAX_HEADER_BYTES",
            ));
        }

        let header_bytes = &self.buffer[..separator];
        if !header_bytes.is_ascii() {
            return Err(LspError::new(
                LspErrorCode::LspProtocolError,
                "LSP header block contained non-ASCII bytes",
                "ASCII LSP header block",
                format!("{separator} bytes with non-ASCII data"),
                location,
                "emit ASCII Content-Length headers per the LSP base protocol",
            ));
        }
        let header_text = std::str::from_utf8(header_bytes).map_err(|_| {
            LspError::new(
                LspErrorCode::LspProtocolError,
                "LSP header block was not valid ASCII",
                "ASCII header block",
                "invalid UTF-8/ASCII",
                location,
                "emit ASCII Content-Length headers",
            )
        })?;

        let content_length = parse_content_length(header_text)?;
        if content_length > self.max_message_bytes {
            return Err(LspError::new(
                LspErrorCode::LspMessageTooLarge,
                format!(
                    "LSP message length {content_length} exceeds the {}-byte limit",
                    self.max_message_bytes
                ),
                format!("Content-Length <= {}", self.max_message_bytes),
                format!("{content_length} bytes"),
                location,
                "increase max_message_bytes or bound server response payloads",
            ));
        }

        let body_start = separator
            .checked_add(HEADER_SEPARATOR.len())
            .ok_or_else(|| {
                LspError::new(
                    LspErrorCode::LspProtocolError,
                    "LSP frame body start offset overflow",
                    "bounded frame offset",
                    "overflow",
                    location,
                    "keep header size bounded",
                )
            })?;
        let body_end = body_start.checked_add(content_length).ok_or_else(|| {
            LspError::new(
                LspErrorCode::LspMessageTooLarge,
                "LSP frame body end offset overflow",
                "bounded Content-Length",
                "overflow",
                location,
                "keep Content-Length bounded",
            )
        })?;

        if self.buffer.len() < body_end {
            return Ok(Step::NeedMore);
        }

        let body_str = std::str::from_utf8(&self.buffer[body_start..body_end]).map_err(|_| {
            LspError::new(
                LspErrorCode::LspProtocolError,
                "LSP message body was not valid UTF-8",
                "UTF-8 encoded JSON body",
                format!("{content_length} non-UTF-8 bytes"),
                location,
                "encode LSP JSON-RPC bodies in UTF-8",
            )
        })?;
        let parsed = parse_json(body_str)?;
        self.buffer.drain(..body_end);
        Ok(Step::Ready(parsed))
    }
}

/// Find the byte index of the first `\r\n\r\n` separator in `buf`.
fn find_header_separator(buf: &[u8]) -> Option<usize> {
    buf.windows(HEADER_SEPARATOR.len())
        .position(|w| w == HEADER_SEPARATOR)
}

/// Parse the `Content-Length` header value (case-insensitive), ignoring unrelated headers and
/// rejecting missing, non-numeric, empty, negative, overflowing, or duplicate `Content-Length`
/// headers (`framing.ts:95-107`).
pub fn parse_content_length(header_text: &str) -> Result<usize, LspError> {
    let location =
        "harness-lsp::framing::parse_content_length (upstream: lsp-stdio/src/framing.ts:95-107)";
    let mut found: Option<usize> = None;
    for line in header_text.split("\r\n") {
        let Some(colon) = line.find(':') else {
            continue;
        };
        let key = line[..colon].trim();
        if !key.eq_ignore_ascii_case("content-length") {
            continue;
        }
        if found.is_some() {
            return Err(LspError::new(
                LspErrorCode::LspProtocolError,
                "duplicate Content-Length header in LSP frame",
                "single Content-Length header",
                "multiple Content-Length headers",
                location,
                "emit exactly one Content-Length header per LSP frame",
            ));
        }
        let raw_val = line[colon + 1..].trim();
        if raw_val.is_empty() || !raw_val.bytes().all(|b| b.is_ascii_digit()) {
            return Err(LspError::new(
                LspErrorCode::LspProtocolError,
                "invalid Content-Length header",
                "non-negative base-10 integer Content-Length",
                format!("malformed header value ({} bytes)", raw_val.len()),
                location,
                "send a non-negative integer Content-Length header",
            ));
        }
        let parsed = raw_val.parse::<usize>().map_err(|_| {
            LspError::new(
                LspErrorCode::LspProtocolError,
                "invalid Content-Length header (integer overflow)",
                "Content-Length fitting in usize",
                format!("overflowing value ({} digits)", raw_val.len()),
                location,
                "send a bounded non-negative integer Content-Length header",
            )
        })?;
        found = Some(parsed);
    }

    found.ok_or_else(|| {
        LspError::new(
            LspErrorCode::LspProtocolError,
            "LSP header block missing Content-Length",
            "Content-Length header line",
            format!("header block without Content-Length ({} bytes)", header_text.len()),
            location,
            "include a Content-Length header in every LSP frame",
        )
    })
}
