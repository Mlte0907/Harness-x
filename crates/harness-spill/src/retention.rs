//! Ordered head/tail retention of text and indivisible images.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/spill/spill-policy/src/retention.ts:1-104`
//!     (`RetainableBlock`, `RetainedContent`, `retainContent`, `fitText`, `textSlice`)
//!   - Tests mirrored:
//!     `upstream/dsh/packages/spill/spill-policy/tests/retention.spec.ts:1-71`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed [`RetainableBlock`] enum)
//!   - `upstream/blood-guide/traps.txt:19-28` (UTF-8 char-boundary safe slicing without splitting
//!     multi-byte scalar values or surrogate pairs, overflow-free `ceil`/`floor` budget split,
//!     underflow-safe reverse cursor, checked/saturating arithmetic)
//!   - `AGENTS.md` §6 (manual `Debug` redacts text content to byte length)

use std::fmt;

use harness_attachment::ImageAttachmentRef;

/// Content whose text can be split and whose images must remain whole (`retention.ts:5`).
#[derive(Clone, PartialEq, Eq)]
pub enum RetainableBlock {
    /// Splittable UTF-8 text block.
    Text(String),
    /// Indivisible normalized image attachment block.
    Image {
        /// Durable normalized image attachment reference.
        attachment: ImageAttachmentRef,
    },
}

impl fmt::Debug for RetainableBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(text) => write!(f, "RetainableBlock::Text(<{} bytes>)", text.len()),
            Self::Image { attachment } => f
                .debug_struct("RetainableBlock::Image")
                .field("attachment", attachment)
                .finish(),
        }
    }
}

/// Retained ends and exact quantities excluded from their original sequence (`retention.ts:8-13`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetainedContent {
    /// Retained prefix blocks in original order.
    pub head: Vec<RetainableBlock>,
    /// Retained suffix blocks in original order.
    pub tail: Vec<RetainableBlock>,
    /// Exact UTF-8 text bytes excluded from `head` and `tail`.
    pub omitted_bytes: u64,
    /// Exact count of whole images excluded from `head` and `tail`.
    pub omitted_images: u64,
}

/// Slice a prefix or suffix of `text` of at most `byte_len` bytes, snapping inward to a valid
/// UTF-8 character boundary so no scalar value is ever split (`retention.ts:16-24`).
fn text_slice(text: &str, byte_len: usize, tail: bool) -> &str {
    let clamped = byte_len.min(text.len());
    if tail {
        let mut cut = text.len() - clamped;
        while cut < text.len() && !text.is_char_boundary(cut) {
            cut += 1;
        }
        &text[cut..]
    } else {
        let mut cut = clamped;
        while cut > 0 && !text.is_char_boundary(cut) {
            cut -= 1;
        }
        &text[..cut]
    }
}

/// Largest contiguous text prefix or suffix fitting a monotonic token estimate
/// (`retention.ts:27-37`).
fn fit_text<'a, F>(text: &'a str, budget: u64, tail: bool, price_text: &F) -> &'a str
where
    F: Fn(&str) -> u64,
{
    let mut low: usize = 0;
    let mut high: usize = text.len();
    while low < high {
        let middle = low + (high - low).div_ceil(2);
        let candidate = text_slice(text, middle, tail);
        if candidate.is_empty() || price_text(candidate) <= budget {
            low = middle;
        } else {
            high = middle - 1;
        }
    }
    text_slice(text, low, tail)
}

fn sum_text_bytes(blocks: &[RetainableBlock]) -> u64 {
    let mut total: u64 = 0;
    for block in blocks {
        if let RetainableBlock::Text(text) = block {
            let len = u64::try_from(text.len()).unwrap_or(u64::MAX);
            total = total.saturating_add(len);
        }
    }
    total
}

fn count_images(blocks: &[RetainableBlock]) -> u64 {
    let mut count: u64 = 0;
    for block in blocks {
        if matches!(block, RetainableBlock::Image { .. }) {
            count = count.saturating_add(1);
        }
    }
    count
}

/// Internal per-index retention engine allowing occurrence-specific image costs.
pub(crate) fn retain_content_indexed<F>(
    content: &[RetainableBlock],
    budget: u64,
    price_at: F,
) -> RetainedContent
where
    F: Fn(usize, &RetainableBlock) -> u64,
{
    if content.is_empty() {
        return RetainedContent {
            head: Vec::new(),
            tail: Vec::new(),
            omitted_bytes: 0,
            omitted_images: 0,
        };
    }

    let mut head: Vec<RetainableBlock> = Vec::new();
    let mut tail: Vec<RetainableBlock> = Vec::new();
    let mut first: usize = 0;
    let mut last: usize = content.len() - 1;
    let mut head_bytes_taken: usize = 0;

    // Exact ceil(budget / 2) without overflow.
    let mut remaining: u64 = (budget / 2) + (budget % 2);
    while first <= last {
        let block = &content[first];
        let cost = price_at(first, block);
        if cost <= remaining {
            head.push(block.clone());
            remaining -= cost;
            first += 1;
            continue;
        }
        if let RetainableBlock::Text(text) = block {
            let kept = fit_text(text, remaining, false, &|s| {
                price_at(first, &RetainableBlock::Text(s.to_owned()))
            });
            head_bytes_taken = kept.len();
            if !kept.is_empty() {
                head.push(RetainableBlock::Text(kept.to_owned()));
            }
        }
        break;
    }

    // Exact floor(budget / 2).
    remaining = budget / 2;
    while last >= first {
        let original = &content[last];
        if last == first {
            if let RetainableBlock::Text(orig_text) = original {
                let slice = orig_text.get(head_bytes_taken..).unwrap_or("");
                let slice_block = RetainableBlock::Text(slice.to_owned());
                let cost = price_at(last, &slice_block);
                if cost <= remaining {
                    if !slice.is_empty() {
                        tail.push(slice_block);
                    }
                } else {
                    let kept = fit_text(slice, remaining, true, &|s| {
                        price_at(last, &RetainableBlock::Text(s.to_owned()))
                    });
                    if !kept.is_empty() {
                        tail.push(RetainableBlock::Text(kept.to_owned()));
                    }
                }
                break;
            }
        }

        let cost = price_at(last, original);
        if cost <= remaining {
            tail.push(original.clone());
            remaining -= cost;
            if last == 0 {
                break;
            }
            last -= 1;
            continue;
        }
        if let RetainableBlock::Text(orig_text) = original {
            let kept = fit_text(orig_text, remaining, true, &|s| {
                price_at(last, &RetainableBlock::Text(s.to_owned()))
            });
            if !kept.is_empty() {
                tail.push(RetainableBlock::Text(kept.to_owned()));
            }
        }
        break;
    }

    tail.reverse();

    let total_bytes = sum_text_bytes(content);
    let kept_bytes = sum_text_bytes(&head).saturating_add(sum_text_bytes(&tail));
    let total_images = count_images(content);
    let kept_images = count_images(&head).saturating_add(count_images(&tail));

    RetainedContent {
        head,
        tail,
        omitted_bytes: total_bytes.saturating_sub(kept_bytes),
        omitted_images: total_images.saturating_sub(kept_images),
    }
}

/// Retain contiguous ends without moving or partially retaining an image (`retention.ts:48-104`).
///
/// Head receives `ceil(budget / 2)` and tail receives `floor(budget / 2)`; unused space at an
/// indivisible image stays unused. Text pricing must be monotonic in retained length.
pub fn retain_content<F>(
    content: &[RetainableBlock],
    budget: u64,
    price: F,
) -> RetainedContent
where
    F: Fn(&RetainableBlock) -> u64,
{
    retain_content_indexed(content, budget, |_, block| price(block))
}
