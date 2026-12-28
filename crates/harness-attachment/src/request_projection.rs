//! Pure request-projection geometry shared by model routes and provider-side request pricing.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/attachment/attachment/src/request-projection.ts:1-66`
//!     (`ProjectedDimensions`, `requestImageDimensions`, `longEdgeDimensions`)
//!   - Tests mirrored:
//!     `upstream/dsh/packages/attachment/attachment/tests/request-projection.spec.ts:1-59`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt:19-28` (zero panics, checked / `u128` overflow-free
//!     arithmetic, fail-closed zero-dimension validation, bounded loop fallback)

use crate::error::{AttachmentError, AttachmentErrorCode};

/// Integer width and height of one projected image (`request-projection.ts:7-10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProjectedDimensions {
    /// Projected width in pixels (`>= 1`).
    pub width: u64,
    /// Projected height in pixels (`>= 1`).
    pub height: u64,
}

/// Exact half-up integer rounding of `(a * b) / denom` without `u64` overflow.
///
/// Matches JS `Math.round(a * b / denom)` for all positive integers, including inputs up to
/// `u64::MAX`.
fn round_ratio_half_up(a: u64, b: u64, denom: u64) -> u64 {
    debug_assert!(denom > 0);
    let num = u128::from(a) * u128::from(b);
    let d = u128::from(denom);
    let q = num / d;
    let r = num % d;
    let rounded = if r >= d - r { q + 1 } else { q };
    u64::try_from(rounded).unwrap_or(u64::MAX)
}

/// Compute aspect-preserving integer dimensions within total-pixel, width, and height limits
/// (`request-projection.ts:19-46`).
///
/// Small images that already fit are returned unchanged (never enlarged).
/// Zero dimensions or zero limits are rejected fail-closed.
pub fn request_image_dimensions(
    width: u64,
    height: u64,
    max_pixels: u64,
    max_width: Option<u64>,
    max_height: Option<u64>,
) -> Result<ProjectedDimensions, AttachmentError> {
    if width == 0 || height == 0 {
        return Err(AttachmentError::new(
            AttachmentErrorCode::InvalidImage,
            "Source image dimensions must be positive integers.",
            "width >= 1 and height >= 1",
            format!("{width}x{height}"),
            "harness-attachment::request_projection::request_image_dimensions (request-projection.ts:19)",
            "supply positive source image width and height",
        ));
    }
    if max_pixels == 0 {
        return Err(AttachmentError::new(
            AttachmentErrorCode::ImageTooManyPixels,
            "Maximum pixel budget must be a positive integer.",
            "max_pixels >= 1",
            "max_pixels = 0",
            "harness-attachment::request_projection::request_image_dimensions (request-projection.ts:22)",
            "configure max_pixels >= 1",
        ));
    }
    if max_width == Some(0) || max_height == Some(0) {
        return Err(AttachmentError::new(
            AttachmentErrorCode::ImageDimensionTooLarge,
            "Maximum width and height limits must be positive integers when specified.",
            "max_width >= 1 and max_height >= 1",
            format!("max_width={max_width:?}, max_height={max_height:?}"),
            "harness-attachment::request_projection::request_image_dimensions (request-projection.ts:23-24)",
            "configure positive max_width and max_height bounds",
        ));
    }

    let source_pixels = u128::from(width) * u128::from(height);
    let max_pixels_128 = u128::from(max_pixels);
    let fits_width = max_width.is_none_or(|mw| width <= mw);
    let fits_height = max_height.is_none_or(|mh| height <= mh);
    if source_pixels <= max_pixels_128 && fits_width && fits_height {
        return Ok(ProjectedDimensions { width, height });
    }

    let wf = width as f64;
    let hf = height as f64;
    let pixel_scale = ((max_pixels as f64) / (wf * hf)).sqrt();
    let width_scale = max_width.map_or(f64::INFINITY, |mw| (mw as f64) / wf);
    let height_scale = max_height.map_or(f64::INFINITY, |mh| (mh as f64) / hf);
    let scale = 1.0_f64.min(pixel_scale).min(width_scale).min(height_scale);

    if !scale.is_finite() || scale <= 0.0 {
        return Ok(ProjectedDimensions {
            width: 1,
            height: 1,
        });
    }

    if width >= height {
        let mut projected_width = ((wf * scale).floor() as u64).max(1).min(width);
        if let Some(mw) = max_width {
            projected_width = projected_width.min(mw);
        }
        let compute_height = |pw: u64| -> u64 {
            let mut ph = round_ratio_half_up(pw, height, width).max(1);
            if let Some(mh) = max_height {
                ph = ph.min(mh);
            }
            ph
        };
        let mut projected_height = compute_height(projected_width);

        // Mirror upstream linear decrement for normal precision ranges (bounded at 16 steps).
        let mut steps = 0u8;
        while u128::from(projected_width) * u128::from(projected_height) > max_pixels_128
            && projected_width > 1
            && steps < 16
        {
            projected_width -= 1;
            projected_height = compute_height(projected_width);
            steps += 1;
        }
        // Fallback binary search when u64 inputs exceed f64 53-bit precision.
        if u128::from(projected_width) * u128::from(projected_height) > max_pixels_128 {
            let mut low = 1u64;
            let mut high = projected_width;
            while low < high {
                let mid = low + (high - low).div_ceil(2);
                let mh = compute_height(mid);
                if u128::from(mid) * u128::from(mh) <= max_pixels_128 {
                    low = mid;
                } else {
                    high = mid - 1;
                }
            }
            projected_width = low;
            projected_height = compute_height(projected_width);
        }
        Ok(ProjectedDimensions {
            width: projected_width,
            height: projected_height,
        })
    } else {
        let mut projected_height = ((hf * scale).floor() as u64).max(1).min(height);
        if let Some(mh) = max_height {
            projected_height = projected_height.min(mh);
        }
        let compute_width = |ph: u64| -> u64 {
            let mut pw = round_ratio_half_up(ph, width, height).max(1);
            if let Some(mw) = max_width {
                pw = pw.min(mw);
            }
            pw
        };
        let mut projected_width = compute_width(projected_height);

        let mut steps = 0u8;
        while u128::from(projected_width) * u128::from(projected_height) > max_pixels_128
            && projected_height > 1
            && steps < 16
        {
            projected_height -= 1;
            projected_width = compute_width(projected_height);
            steps += 1;
        }
        if u128::from(projected_width) * u128::from(projected_height) > max_pixels_128 {
            let mut low = 1u64;
            let mut high = projected_height;
            while low < high {
                let mid = low + (high - low).div_ceil(2);
                let mw = compute_width(mid);
                if u128::from(mw) * u128::from(mid) <= max_pixels_128 {
                    low = mid;
                } else {
                    high = mid - 1;
                }
            }
            projected_height = low;
            projected_width = compute_width(projected_height);
        }
        Ok(ProjectedDimensions {
            width: projected_width,
            height: projected_height,
        })
    }
}

/// Compute aspect-preserving integer dimensions with an exact long edge (`request-projection.ts:56-65`).
///
/// The short edge rounds to the nearest pixel (`>= 1`); a long edge at or above the source
/// returns the source unchanged. Zero inputs are rejected fail-closed.
pub fn long_edge_dimensions(
    width: u64,
    height: u64,
    long_edge: u64,
) -> Result<ProjectedDimensions, AttachmentError> {
    if width == 0 || height == 0 {
        return Err(AttachmentError::new(
            AttachmentErrorCode::InvalidImage,
            "Source image dimensions must be positive integers.",
            "width >= 1 and height >= 1",
            format!("{width}x{height}"),
            "harness-attachment::request_projection::long_edge_dimensions (request-projection.ts:56)",
            "supply positive source image width and height",
        ));
    }
    if long_edge == 0 {
        return Err(AttachmentError::new(
            AttachmentErrorCode::ImageDimensionTooLarge,
            "Target long edge must be a positive integer.",
            "long_edge >= 1",
            "long_edge = 0",
            "harness-attachment::request_projection::long_edge_dimensions (request-projection.ts:59)",
            "supply long_edge >= 1",
        ));
    }
    if long_edge >= width.max(height) {
        return Ok(ProjectedDimensions { width, height });
    }
    if width >= height {
        Ok(ProjectedDimensions {
            width: long_edge,
            height: round_ratio_half_up(long_edge, height, width).max(1),
        })
    } else {
        Ok(ProjectedDimensions {
            width: round_ratio_half_up(long_edge, width, height).max(1),
            height: long_edge,
        })
    }
}
