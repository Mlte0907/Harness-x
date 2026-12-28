//! `harness-document` — Pure-`std` DeepSeek document tool & office-kit pure logic:
//! document families, accepted extensions & conversion/recalculation formats,
//! parameter-name / render / conversion argument validation, `OfficeKitErrorCode` &
//! `OfficeToolErrorCode` vocabularies and mapping, branded converter identities,
//! model-facing render/file content text projections, and PDF/PNG output byte
//! verification.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/document/tool-document/src/formats.ts:10-20`
//!     (`OfficeOperationName`, `OfficeFamily`, `FAMILIES`)
//!   - `upstream/dsh/packages/document/tool-document/src/formats.ts:23-33`
//!     (`CONVERSION_OUTPUTS`, `OUTPUT_FORMATS`, `RECALCULATION_FORMATS`)
//!   - `upstream/dsh/packages/document/tool-document/src/formats.ts:36-60`
//!     (`OfficeRenderArgs`, `OfficeConvertArgs`, `OfficeRecalculateArgs`, `OfficeToolName`)
//!   - `upstream/dsh/packages/document/tool-document/src/formats.ts:70-78`
//!     (`checkParameterNames`)
//!   - `upstream/dsh/packages/document/tool-document/src/formats.ts:85-89`
//!     (`extensionOf`)
//!   - `upstream/dsh/packages/document/tool-document/src/formats.ts:98-110`
//!     (`inputFamily`)
//!   - `upstream/dsh/packages/document/tool-document/src/formats.ts:118-133`
//!     (`checkRenderArguments`)
//!   - `upstream/dsh/packages/document/tool-document/src/formats.ts:141-148`
//!     (`checkConversionArguments`)
//!   - `upstream/dsh/packages/document/tool-document/src/error.ts:27-75`
//!     (`OFFICE_TOOL_ERROR_CODES`, `OfficeToolErrorCode`, `OFFICE_KIT_FAILURE_CODES`,
//!     `OfficeToolError`)
//!   - `upstream/dsh/packages/document/tool-document/src/content.ts:15-104`
//!     (`OfficeRenderedImage`, `OfficeRenderValue`, `OfficeFileFormats`, `OfficeFileValue`,
//!     `fontsLine` :62-64, `location` :66-70, `renderImagesContent` :77-92, `renderFileContent` :99-104)
//!   - `upstream/dsh/packages/document/office-kit/src/types.ts:8,11,36,39,42,45,48,54,166-168`
//!     (`OfficeExtension`, `OfficeKitPriority`, `OfficeImageInputExtension`,
//!     `OfficeDocumentExtension`, `OfficeWorkbookExtension`, `OfficeConversionFormat`,
//!     `OfficeRecalculationFormat`, `DocumentRenderer`, `OfficeKitErrorCode`)
//!   - `upstream/dsh/packages/document/office-kit/src/errors.ts:9-19`
//!     (`OfficeKitError`)
//!   - `upstream/dsh/packages/document/office-kit/src/identity.ts:5-31`
//!     (`OfficeSourceKey`, `OfficeKitGeneration`, `OfficeKitKey`)
//!   - `upstream/dsh/packages/document/office-kit/src/output.ts:6,24,34,47-54,63-69`
//!     (`PNG_SIGNATURE`, `readOutput` size limit check, `readPdf` header/EOF checks,
//!     `readPng` signature check)
//!   - `upstream/dsh/packages/attachment/attachment/src/types.ts:8,30-33`
//!     (`ImageMediaType`, `originalDimensions`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (pure `std`,
//!     zero direct FS/Net/Process/Env/Clock IO; bytes, paths, and counts are caller-injected)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums making invalid states
//!     unrepresentable: [`OfficeFamily`], [`ConvertibleOfficeFamily`],
//!     [`OfficeFileOperation`], [`OfficeKitErrorCode`], [`OfficeToolErrorCode`])
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 byte/count caps, checked
//!     arithmetic, UTF-8 boundary safety, zero panics on public APIs, structured
//!     five-field [`HarnessError`] per `AGENTS.md` §6)
//!   - Paths, worksheet/range names, text bodies, and branded identity strings
//!     never appear verbatim in `Debug` output (byte lengths / entry counts only).
//! - **Known differences** (`docs/tasks/M2-batch30.yaml`):
//!   - OfficeKit engine (`index.ts`), admission queue, Poppler/LibreOffice
//!     subprocesses, output filesystem storage (`outputs.ts`), and Cordis
//!     `tool-document` registration are deferred to the host wiring batch; this
//!     crate implements only their pure vocabularies, validation, branding,
//!     content projection, and byte-level output checks.
//!   - Validation errors keep raw file paths out of [`HarnessError`] fields (reporting
//!     extension / byte lengths instead) so path values cannot leak via `Debug`.
//!   - [`validate_pdf_bytes`] inspects raw tail bytes (last 1024 bytes, stripping
//!     trailing ASCII whitespace `0x20`/`\t`/`\n`/`\r`/`0x0b`/`0x0c` before matching
//!     `%%EOF`) rather than Node `Buffer.toString('ascii')` high-bit masking (`& 0x7f`),
//!     preventing corrupted high bytes from matching `%`/`E`/`O`/`F` while staying
//!     binary-safe on arbitrary compressed PDF streams.
//!   - Branded identity constructors ([`OfficeSourceKey::new`],
//!     [`OfficeKitGeneration::new`], [`OfficeKitKey::new`]) enforce non-empty and
//!     bounded byte lengths at runtime (DSH `brandString` is compile-time-only).

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fmt;

use harness_caps::Cap;
use harness_types::{ErrorCode, HarnessError};

// ---------------------------------------------------------------------------
// Constants & Bar v2 limits
// ---------------------------------------------------------------------------

/// IEEE-754 `Number.MAX_SAFE_INTEGER` (`2^53 - 1`), signed for page/dpi checks.
pub const MAX_SAFE_INTEGER_I64: i64 = (1i64 << 53) - 1;

/// Minimum inclusive raster DPI accepted by render (`formats.ts:129`).
pub const MIN_RENDER_DPI: i64 = 24;
/// Maximum inclusive raster DPI accepted by render (`formats.ts:129`).
pub const MAX_RENDER_DPI: i64 = 600;

/// Exact 8-byte PNG file signature (`office-kit/src/output.ts:6`).
pub const PNG_SIGNATURE: [u8; 8] = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

/// Trailing byte window scanned for `%%EOF` in PDF validation (`office-kit/src/output.ts:50`).
pub const PDF_EOF_TAIL_BYTES: usize = 1024;

// Bar v2 DoS caps
/// Bar v2 cap on UTF-8 bytes accepted in a path or source key string.
pub const MAX_PATH_BYTES: usize = 32_768;
/// Bar v2 cap on UTF-8 bytes accepted in a converter generation, cache key, or attachment id.
pub const MAX_IDENTITY_BYTES: usize = 1_024;
/// Bar v2 cap on UTF-8 bytes accepted in a parameter name.
pub const MAX_PARAM_NAME_BYTES: usize = 128;
/// Bar v2 cap on argument keys inspected by [`check_parameter_names`].
pub const MAX_PARAMETER_KEYS: usize = 64;
/// Bar v2 cap on page numbers accepted in [`OfficeRenderArgs::pages`].
pub const MAX_RENDER_PAGES: usize = 4_096;
/// Bar v2 cap on rendered images accepted by [`render_images_content`].
pub const MAX_RENDER_IMAGES: usize = 4_096;
/// Bar v2 cap on UTF-8 bytes accepted in a worksheet name.
pub const MAX_SHEET_NAME_BYTES: usize = 1_024;
/// Bar v2 cap on UTF-8 bytes accepted in an A1 cell range.
pub const MAX_RANGE_BYTES: usize = 256;
/// Bar v2 cap on substituted font family entries accepted by content projections.
pub const MAX_MISSING_FONTS: usize = 256;
/// Bar v2 cap on UTF-8 bytes accepted in a single font family name.
pub const MAX_FONT_NAME_BYTES: usize = 256;

/// Zero host capabilities: pure logic declares none (Invariant #2).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

fn invalid_input(
    expected: impl Into<String>,
    found: impl Into<String>,
    location: &'static str,
    fix_hint: &'static str,
) -> HarnessError {
    HarnessError::new(ErrorCode::InvalidInput, expected, found, location, fix_hint)
}

fn invalid_id(
    expected: impl Into<String>,
    found: impl Into<String>,
    location: &'static str,
    fix_hint: &'static str,
) -> HarnessError {
    HarnessError::new(ErrorCode::InvalidId, expected, found, location, fix_hint)
}

// ---------------------------------------------------------------------------
// OfficeKit & tool-document vocabularies (`office-kit/src/types.ts`, `formats.ts`)
// ---------------------------------------------------------------------------

/// Operation requested by one Office tool call (`formats.ts:10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OfficeOperationName {
    /// `'render'`
    Render,
    /// `'convert'`
    Convert,
    /// `'recalculate'`
    Recalculate,
}

impl OfficeOperationName {
    /// All operations in upstream declaration order (`formats.ts:10`).
    pub const ALL: [Self; 3] = [Self::Render, Self::Convert, Self::Recalculate];

    /// Stable wire string (`formats.ts:10`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Render => "render",
            Self::Convert => "convert",
            Self::Recalculate => "recalculate",
        }
    }

    /// Parse one wire operation name.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "render" => Some(Self::Render),
            "convert" => Some(Self::Convert),
            "recalculate" => Some(Self::Recalculate),
            _ => None,
        }
    }
}

impl fmt::Display for OfficeOperationName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Document family selected by an input extension (`formats.ts:13`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OfficeFamily {
    /// `'text'`
    Text,
    /// `'spreadsheet'`
    Spreadsheet,
    /// `'presentation'`
    Presentation,
    /// `'pdf'`
    Pdf,
}

impl OfficeFamily {
    /// All four document families in upstream declaration order (`formats.ts:13`).
    pub const ALL: [Self; 4] = [
        Self::Text,
        Self::Spreadsheet,
        Self::Presentation,
        Self::Pdf,
    ];

    /// Stable wire string (`formats.ts:13`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Spreadsheet => "spreadsheet",
            Self::Presentation => "presentation",
            Self::Pdf => "pdf",
        }
    }

    /// Parse one wire document family string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "text" => Some(Self::Text),
            "spreadsheet" => Some(Self::Spreadsheet),
            "presentation" => Some(Self::Presentation),
            "pdf" => Some(Self::Pdf),
            _ => None,
        }
    }

    /// Narrow to [`ConvertibleOfficeFamily`], returning `None` for [`Self::Pdf`].
    pub const fn as_convertible(self) -> Option<ConvertibleOfficeFamily> {
        match self {
            Self::Text => Some(ConvertibleOfficeFamily::Text),
            Self::Spreadsheet => Some(ConvertibleOfficeFamily::Spreadsheet),
            Self::Presentation => Some(ConvertibleOfficeFamily::Presentation),
            Self::Pdf => None,
        }
    }
}

impl fmt::Display for OfficeFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Non-PDF document families accepted by format conversion
/// (`Exclude<OfficeFamily, 'pdf'>`, `formats.ts:23,129`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConvertibleOfficeFamily {
    /// `'text'`
    Text,
    /// `'spreadsheet'`
    Spreadsheet,
    /// `'presentation'`
    Presentation,
}

impl ConvertibleOfficeFamily {
    /// All three convertible families in upstream order (`formats.ts:23-27`).
    pub const ALL: [Self; 3] = [Self::Text, Self::Spreadsheet, Self::Presentation];

    /// Widen to [`OfficeFamily`].
    pub const fn into_family(self) -> OfficeFamily {
        match self {
            Self::Text => OfficeFamily::Text,
            Self::Spreadsheet => OfficeFamily::Spreadsheet,
            Self::Presentation => OfficeFamily::Presentation,
        }
    }

    /// Stable wire string.
    pub const fn as_str(self) -> &'static str {
        self.into_family().as_str()
    }
}

impl fmt::Display for ConvertibleOfficeFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Model-facing Office tool name (`formats.ts:56`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OfficeToolName {
    /// `'document_render'`
    DocumentRender,
    /// `'document_convert'`
    DocumentConvert,
    /// `'document_recalculate'`
    DocumentRecalculate,
}

impl OfficeToolName {
    /// All three Office tool names in upstream order (`formats.ts:56`).
    pub const ALL: [Self; 3] = [
        Self::DocumentRender,
        Self::DocumentConvert,
        Self::DocumentRecalculate,
    ];

    /// Stable wire string (`formats.ts:56`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DocumentRender => "document_render",
            Self::DocumentConvert => "document_convert",
            Self::DocumentRecalculate => "document_recalculate",
        }
    }

    /// Parse one wire Office tool name.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "document_render" => Some(Self::DocumentRender),
            "document_convert" => Some(Self::DocumentConvert),
            "document_recalculate" => Some(Self::DocumentRecalculate),
            _ => None,
        }
    }
}

impl fmt::Display for OfficeToolName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Binary Office and Office Open XML formats (`office-kit/src/types.ts:8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OfficeExtension {
    /// `'doc'`
    Doc,
    /// `'docx'`
    Docx,
    /// `'xls'`
    Xls,
    /// `'xlsx'`
    Xlsx,
    /// `'ppt'`
    Ppt,
    /// `'pptx'`
    Pptx,
}

impl OfficeExtension {
    /// All 6 binary/OOXML Office extensions (`office-kit/src/types.ts:8`).
    pub const ALL: [Self; 6] = [
        Self::Doc,
        Self::Docx,
        Self::Xls,
        Self::Xlsx,
        Self::Ppt,
        Self::Pptx,
    ];

    /// Stable wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Doc => "doc",
            Self::Docx => "docx",
            Self::Xls => "xls",
            Self::Xlsx => "xlsx",
            Self::Ppt => "ppt",
            Self::Pptx => "pptx",
        }
    }

    /// Parse one lowercase extension string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "doc" => Some(Self::Doc),
            "docx" => Some(Self::Docx),
            "xls" => Some(Self::Xls),
            "xlsx" => Some(Self::Xlsx),
            "ppt" => Some(Self::Ppt),
            "pptx" => Some(Self::Pptx),
            _ => None,
        }
    }
}

impl fmt::Display for OfficeExtension {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Office and OpenDocument inputs accepted by format conversion
/// (`office-kit/src/types.ts:38`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OfficeDocumentExtension {
    /// `'doc'`
    Doc,
    /// `'docx'`
    Docx,
    /// `'xls'`
    Xls,
    /// `'xlsx'`
    Xlsx,
    /// `'ppt'`
    Ppt,
    /// `'pptx'`
    Pptx,
    /// `'odt'`
    Odt,
    /// `'ods'`
    Ods,
    /// `'odp'`
    Odp,
}

impl OfficeDocumentExtension {
    /// All 9 convertible Office + OpenDocument extensions (`office-kit/src/types.ts:38`).
    pub const ALL: [Self; 9] = [
        Self::Doc,
        Self::Docx,
        Self::Xls,
        Self::Xlsx,
        Self::Ppt,
        Self::Pptx,
        Self::Odt,
        Self::Ods,
        Self::Odp,
    ];

    /// Stable wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Doc => "doc",
            Self::Docx => "docx",
            Self::Xls => "xls",
            Self::Xlsx => "xlsx",
            Self::Ppt => "ppt",
            Self::Pptx => "pptx",
            Self::Odt => "odt",
            Self::Ods => "ods",
            Self::Odp => "odp",
        }
    }

    /// Parse one lowercase extension string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "doc" => Some(Self::Doc),
            "docx" => Some(Self::Docx),
            "xls" => Some(Self::Xls),
            "xlsx" => Some(Self::Xlsx),
            "ppt" => Some(Self::Ppt),
            "pptx" => Some(Self::Pptx),
            "odt" => Some(Self::Odt),
            "ods" => Some(Self::Ods),
            "odp" => Some(Self::Odp),
            _ => None,
        }
    }
}

impl fmt::Display for OfficeDocumentExtension {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Workbook inputs accepted by recalculation (`office-kit/src/types.ts:41`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OfficeWorkbookExtension {
    /// `'xls'`
    Xls,
    /// `'xlsx'`
    Xlsx,
    /// `'ods'`
    Ods,
}

impl OfficeWorkbookExtension {
    /// All 3 workbook extensions (`office-kit/src/types.ts:41`).
    pub const ALL: [Self; 3] = [Self::Xls, Self::Xlsx, Self::Ods];

    /// Stable wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Xls => "xls",
            Self::Xlsx => "xlsx",
            Self::Ods => "ods",
        }
    }

    /// Parse one lowercase workbook extension string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "xls" => Some(Self::Xls),
            "xlsx" => Some(Self::Xlsx),
            "ods" => Some(Self::Ods),
            _ => None,
        }
    }
}

impl fmt::Display for OfficeWorkbookExtension {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Office, OpenDocument, and PDF inputs accepted by image rendering
/// (`office-kit/src/types.ts:35`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OfficeImageInputExtension {
    /// `'doc'`
    Doc,
    /// `'docx'`
    Docx,
    /// `'xls'`
    Xls,
    /// `'xlsx'`
    Xlsx,
    /// `'ppt'`
    Ppt,
    /// `'pptx'`
    Pptx,
    /// `'odt'`
    Odt,
    /// `'ods'`
    Ods,
    /// `'odp'`
    Odp,
    /// `'pdf'`
    Pdf,
}

impl OfficeImageInputExtension {
    /// All 10 image-rendering input extensions (`office-kit/src/types.ts:35`).
    pub const ALL: [Self; 10] = [
        Self::Doc,
        Self::Docx,
        Self::Xls,
        Self::Xlsx,
        Self::Ppt,
        Self::Pptx,
        Self::Odt,
        Self::Ods,
        Self::Odp,
        Self::Pdf,
    ];

    /// Stable wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Doc => "doc",
            Self::Docx => "docx",
            Self::Xls => "xls",
            Self::Xlsx => "xlsx",
            Self::Ppt => "ppt",
            Self::Pptx => "pptx",
            Self::Odt => "odt",
            Self::Ods => "ods",
            Self::Odp => "odp",
            Self::Pdf => "pdf",
        }
    }

    /// Parse one lowercase image-input extension string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "doc" => Some(Self::Doc),
            "docx" => Some(Self::Docx),
            "xls" => Some(Self::Xls),
            "xlsx" => Some(Self::Xlsx),
            "ppt" => Some(Self::Ppt),
            "pptx" => Some(Self::Pptx),
            "odt" => Some(Self::Odt),
            "ods" => Some(Self::Ods),
            "odp" => Some(Self::Odp),
            "pdf" => Some(Self::Pdf),
            _ => None,
        }
    }
}

impl fmt::Display for OfficeImageInputExtension {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Format-conversion outputs (`office-kit/src/types.ts:44`, `formats.ts:30`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OfficeConversionFormat {
    /// `'pdf'`
    Pdf,
    /// `'docx'`
    Docx,
    /// `'odt'`
    Odt,
    /// `'txt'`
    Txt,
    /// `'xlsx'`
    Xlsx,
    /// `'ods'`
    Ods,
    /// `'csv'`
    Csv,
    /// `'pptx'`
    Pptx,
    /// `'odp'`
    Odp,
}

impl OfficeConversionFormat {
    /// All 9 conversion output formats in upstream `OUTPUT_FORMATS` order (`formats.ts:30`).
    pub const ALL: [Self; 9] = OUTPUT_FORMATS;

    /// Stable wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pdf => "pdf",
            Self::Docx => "docx",
            Self::Odt => "odt",
            Self::Txt => "txt",
            Self::Xlsx => "xlsx",
            Self::Ods => "ods",
            Self::Csv => "csv",
            Self::Pptx => "pptx",
            Self::Odp => "odp",
        }
    }

    /// Parse one wire conversion format string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "pdf" => Some(Self::Pdf),
            "docx" => Some(Self::Docx),
            "odt" => Some(Self::Odt),
            "txt" => Some(Self::Txt),
            "xlsx" => Some(Self::Xlsx),
            "ods" => Some(Self::Ods),
            "csv" => Some(Self::Csv),
            "pptx" => Some(Self::Pptx),
            "odp" => Some(Self::Odp),
            _ => None,
        }
    }
}

impl fmt::Display for OfficeConversionFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Recalculated workbook outputs (`office-kit/src/types.ts:47`, `formats.ts:33`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OfficeRecalculationFormat {
    /// `'xlsx'`
    Xlsx,
    /// `'ods'`
    Ods,
}

impl OfficeRecalculationFormat {
    /// Both recalculation output formats in upstream `RECALCULATION_FORMATS` order (`formats.ts:33`).
    pub const ALL: [Self; 2] = RECALCULATION_FORMATS;

    /// Stable wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Xlsx => "xlsx",
            Self::Ods => "ods",
        }
    }

    /// Parse one wire recalculation format string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "xlsx" => Some(Self::Xlsx),
            "ods" => Some(Self::Ods),
            _ => None,
        }
    }
}

impl fmt::Display for OfficeRecalculationFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Image rendering backend (`office-kit/src/types.ts:53`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DocumentRenderer {
    /// `'libreoffice'`
    LibreOffice,
    /// `'poppler'`
    Poppler,
}

impl DocumentRenderer {
    /// Both rendering backends in upstream declaration order (`office-kit/src/types.ts:53`).
    pub const ALL: [Self; 2] = [Self::LibreOffice, Self::Poppler];

    /// Stable wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LibreOffice => "libreoffice",
            Self::Poppler => "poppler",
        }
    }

    /// Parse one wire renderer string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "libreoffice" => Some(Self::LibreOffice),
            "poppler" => Some(Self::Poppler),
            _ => None,
        }
    }
}

impl fmt::Display for DocumentRenderer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Conversion admission priority (`office-kit/src/types.ts:11`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OfficeKitPriority {
    /// `'foreground'`
    Foreground,
    /// `'background'`
    Background,
}

impl OfficeKitPriority {
    /// Both priorities in upstream order (`office-kit/src/types.ts:11`).
    pub const ALL: [Self; 2] = [Self::Foreground, Self::Background];

    /// Stable wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Foreground => "foreground",
            Self::Background => "background",
        }
    }

    /// Parse one wire priority string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "foreground" => Some(Self::Foreground),
            "background" => Some(Self::Background),
            _ => None,
        }
    }
}

impl fmt::Display for OfficeKitPriority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Stored media type of a rendered image (`content.ts:15`, `attachment/src/types.ts:8`).
///
/// Corresponds to `Exclude<ImageMediaType, 'image/gif'>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OfficeImageMediaType {
    /// `'image/png'`
    ImagePng,
    /// `'image/jpeg'`
    ImageJpeg,
    /// `'image/webp'`
    ImageWebp,
}

impl OfficeImageMediaType {
    /// All 3 allowed rendered image media types.
    pub const ALL: [Self; 3] = [Self::ImagePng, Self::ImageJpeg, Self::ImageWebp];

    /// Stable wire MIME type string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ImagePng => "image/png",
            Self::ImageJpeg => "image/jpeg",
            Self::ImageWebp => "image/webp",
        }
    }

    /// Parse one wire MIME type string (rejects `'image/gif'` and unknown types).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "image/png" => Some(Self::ImagePng),
            "image/jpeg" => Some(Self::ImageJpeg),
            "image/webp" => Some(Self::ImageWebp),
            _ => None,
        }
    }
}

impl fmt::Display for OfficeImageMediaType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

// ---------------------------------------------------------------------------
// Extension/family and conversion tables (`formats.ts:15-33`)
// ---------------------------------------------------------------------------

/// Extension-to-family mapping table (`formats.ts:15-20`).
pub const FAMILIES: [(&str, OfficeFamily); 10] = [
    ("doc", OfficeFamily::Text),
    ("docx", OfficeFamily::Text),
    ("odt", OfficeFamily::Text),
    ("xls", OfficeFamily::Spreadsheet),
    ("xlsx", OfficeFamily::Spreadsheet),
    ("ods", OfficeFamily::Spreadsheet),
    ("ppt", OfficeFamily::Presentation),
    ("pptx", OfficeFamily::Presentation),
    ("odp", OfficeFamily::Presentation),
    ("pdf", OfficeFamily::Pdf),
];

/// Conversion outputs accepted for `text` inputs (`formats.ts:24`).
pub const CONVERSION_OUTPUTS_TEXT: [OfficeConversionFormat; 4] = [
    OfficeConversionFormat::Pdf,
    OfficeConversionFormat::Docx,
    OfficeConversionFormat::Odt,
    OfficeConversionFormat::Txt,
];

/// Conversion outputs accepted for `spreadsheet` inputs (`formats.ts:25`).
pub const CONVERSION_OUTPUTS_SPREADSHEET: [OfficeConversionFormat; 4] = [
    OfficeConversionFormat::Pdf,
    OfficeConversionFormat::Xlsx,
    OfficeConversionFormat::Ods,
    OfficeConversionFormat::Csv,
];

/// Conversion outputs accepted for `presentation` inputs (`formats.ts:26`).
pub const CONVERSION_OUTPUTS_PRESENTATION: [OfficeConversionFormat; 3] = [
    OfficeConversionFormat::Pdf,
    OfficeConversionFormat::Pptx,
    OfficeConversionFormat::Odp,
];

/// Every conversion or recalculation output format (`formats.ts:30`).
pub const OUTPUT_FORMATS: [OfficeConversionFormat; 9] = [
    OfficeConversionFormat::Pdf,
    OfficeConversionFormat::Docx,
    OfficeConversionFormat::Odt,
    OfficeConversionFormat::Txt,
    OfficeConversionFormat::Xlsx,
    OfficeConversionFormat::Ods,
    OfficeConversionFormat::Csv,
    OfficeConversionFormat::Pptx,
    OfficeConversionFormat::Odp,
];

/// Every recalculation output format (`formats.ts:33`).
pub const RECALCULATION_FORMATS: [OfficeRecalculationFormat; 2] = [
    OfficeRecalculationFormat::Xlsx,
    OfficeRecalculationFormat::Ods,
];

/// Look up the [`OfficeFamily`] for a lowercase extension (`formats.ts:15-20`).
pub fn family_for_extension(ext: &str) -> Option<OfficeFamily> {
    match ext {
        "doc" | "docx" | "odt" => Some(OfficeFamily::Text),
        "xls" | "xlsx" | "ods" => Some(OfficeFamily::Spreadsheet),
        "ppt" | "pptx" | "odp" => Some(OfficeFamily::Presentation),
        "pdf" => Some(OfficeFamily::Pdf),
        _ => None,
    }
}

/// Conversion outputs per convertible input family (`formats.ts:23-27`).
pub const fn conversion_outputs(family: ConvertibleOfficeFamily) -> &'static [OfficeConversionFormat] {
    match family {
        ConvertibleOfficeFamily::Text => &CONVERSION_OUTPUTS_TEXT,
        ConvertibleOfficeFamily::Spreadsheet => &CONVERSION_OUTPUTS_SPREADSHEET,
        ConvertibleOfficeFamily::Presentation => &CONVERSION_OUTPUTS_PRESENTATION,
    }
}

// ---------------------------------------------------------------------------
// Error codes & mappings (`office-kit/src/types.ts:165-167`, `errors.ts`, `tool-document/src/error.ts`)
// ---------------------------------------------------------------------------

/// Failures a conversion consumer can present without exposing engine diagnostics
/// (`office-kit/src/types.ts:165-167`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OfficeKitErrorCode {
    /// `'input-too-large'`
    InputTooLarge,
    /// `'output-too-large'`
    OutputTooLarge,
    /// `'invalid-document'`
    InvalidDocument,
    /// `'unsupported-format'`
    UnsupportedFormat,
    /// `'invalid-output'`
    InvalidOutput,
    /// `'timeout'`
    Timeout,
    /// `'unavailable'`
    Unavailable,
    /// `'failed'`
    Failed,
    /// `'busy'`
    Busy,
    /// `'source-changed'`
    SourceChanged,
    /// `'invalid-request'`
    InvalidRequest,
}

impl OfficeKitErrorCode {
    /// All 11 OfficeKit failure codes in upstream declaration order (`office-kit/src/types.ts:165-167`).
    pub const ALL: [Self; 11] = [
        Self::InputTooLarge,
        Self::OutputTooLarge,
        Self::InvalidDocument,
        Self::UnsupportedFormat,
        Self::InvalidOutput,
        Self::Timeout,
        Self::Unavailable,
        Self::Failed,
        Self::Busy,
        Self::SourceChanged,
        Self::InvalidRequest,
    ];

    /// Stable lowercase wire string (`office-kit/src/types.ts:165-167`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InputTooLarge => "input-too-large",
            Self::OutputTooLarge => "output-too-large",
            Self::InvalidDocument => "invalid-document",
            Self::UnsupportedFormat => "unsupported-format",
            Self::InvalidOutput => "invalid-output",
            Self::Timeout => "timeout",
            Self::Unavailable => "unavailable",
            Self::Failed => "failed",
            Self::Busy => "busy",
            Self::SourceChanged => "source-changed",
            Self::InvalidRequest => "invalid-request",
        }
    }

    /// Parse one wire OfficeKit error code.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "input-too-large" => Some(Self::InputTooLarge),
            "output-too-large" => Some(Self::OutputTooLarge),
            "invalid-document" => Some(Self::InvalidDocument),
            "unsupported-format" => Some(Self::UnsupportedFormat),
            "invalid-output" => Some(Self::InvalidOutput),
            "timeout" => Some(Self::Timeout),
            "unavailable" => Some(Self::Unavailable),
            "failed" => Some(Self::Failed),
            "busy" => Some(Self::Busy),
            "source-changed" => Some(Self::SourceChanged),
            "invalid-request" => Some(Self::InvalidRequest),
            _ => None,
        }
    }

    /// Map this OfficeKit failure code to its model-facing [`OfficeToolErrorCode`]
    /// (`tool-document/src/error.ts:47-59`).
    pub const fn to_tool_error_code(self) -> OfficeToolErrorCode {
        match self {
            Self::Unavailable => OfficeToolErrorCode::OfficeUnavailable,
            Self::Busy => OfficeToolErrorCode::OfficeBusy,
            Self::InputTooLarge => OfficeToolErrorCode::OfficeInputTooLarge,
            Self::OutputTooLarge => OfficeToolErrorCode::OfficeOutputTooLarge,
            Self::InvalidDocument => OfficeToolErrorCode::OfficeInvalidDocument,
            Self::UnsupportedFormat => OfficeToolErrorCode::OfficeUnsupportedFormat,
            Self::InvalidRequest => OfficeToolErrorCode::OfficeInvalidRequest,
            Self::InvalidOutput => OfficeToolErrorCode::OfficeInvalidOutput,
            Self::Timeout => OfficeToolErrorCode::OfficeTimeout,
            Self::SourceChanged => OfficeToolErrorCode::OfficeSourceChanged,
            Self::Failed => OfficeToolErrorCode::OfficeConversionFailed,
        }
    }
}

impl fmt::Display for OfficeKitErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Every Office tool failure classified by `tool-document`
/// (`tool-document/src/error.ts:27-44`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OfficeToolErrorCode {
    /// `'OFFICE_UNAVAILABLE'`
    OfficeUnavailable,
    /// `'OFFICE_BUSY'`
    OfficeBusy,
    /// `'OFFICE_INPUT_TOO_LARGE'`
    OfficeInputTooLarge,
    /// `'OFFICE_OUTPUT_TOO_LARGE'`
    OfficeOutputTooLarge,
    /// `'OFFICE_INVALID_DOCUMENT'`
    OfficeInvalidDocument,
    /// `'OFFICE_UNSUPPORTED_FORMAT'`
    OfficeUnsupportedFormat,
    /// `'OFFICE_INVALID_REQUEST'`
    OfficeInvalidRequest,
    /// `'OFFICE_INVALID_OUTPUT'`
    OfficeInvalidOutput,
    /// `'OFFICE_TIMEOUT'`
    OfficeTimeout,
    /// `'OFFICE_SOURCE_CHANGED'`
    OfficeSourceChanged,
    /// `'OFFICE_CONVERSION_FAILED'`
    OfficeConversionFailed,
    /// `'OFFICE_UNSUPPORTED_REMOTE_WORKSPACE'`
    OfficeUnsupportedRemoteWorkspace,
    /// `'MODEL_DOES_NOT_SUPPORT_IMAGES'`
    ModelDoesNotSupportImages,
}

impl OfficeToolErrorCode {
    /// All 13 Office tool failure codes in upstream `OFFICE_TOOL_ERROR_CODES` order
    /// (`tool-document/src/error.ts:27-41`).
    pub const ALL: [Self; 13] = [
        Self::OfficeUnavailable,
        Self::OfficeBusy,
        Self::OfficeInputTooLarge,
        Self::OfficeOutputTooLarge,
        Self::OfficeInvalidDocument,
        Self::OfficeUnsupportedFormat,
        Self::OfficeInvalidRequest,
        Self::OfficeInvalidOutput,
        Self::OfficeTimeout,
        Self::OfficeSourceChanged,
        Self::OfficeConversionFailed,
        Self::OfficeUnsupportedRemoteWorkspace,
        Self::ModelDoesNotSupportImages,
    ];

    /// Stable uppercase wire string (`tool-document/src/error.ts:27-41`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OfficeUnavailable => "OFFICE_UNAVAILABLE",
            Self::OfficeBusy => "OFFICE_BUSY",
            Self::OfficeInputTooLarge => "OFFICE_INPUT_TOO_LARGE",
            Self::OfficeOutputTooLarge => "OFFICE_OUTPUT_TOO_LARGE",
            Self::OfficeInvalidDocument => "OFFICE_INVALID_DOCUMENT",
            Self::OfficeUnsupportedFormat => "OFFICE_UNSUPPORTED_FORMAT",
            Self::OfficeInvalidRequest => "OFFICE_INVALID_REQUEST",
            Self::OfficeInvalidOutput => "OFFICE_INVALID_OUTPUT",
            Self::OfficeTimeout => "OFFICE_TIMEOUT",
            Self::OfficeSourceChanged => "OFFICE_SOURCE_CHANGED",
            Self::OfficeConversionFailed => "OFFICE_CONVERSION_FAILED",
            Self::OfficeUnsupportedRemoteWorkspace => "OFFICE_UNSUPPORTED_REMOTE_WORKSPACE",
            Self::ModelDoesNotSupportImages => "MODEL_DOES_NOT_SUPPORT_IMAGES",
        }
    }

    /// Parse one wire Office tool error code.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "OFFICE_UNAVAILABLE" => Some(Self::OfficeUnavailable),
            "OFFICE_BUSY" => Some(Self::OfficeBusy),
            "OFFICE_INPUT_TOO_LARGE" => Some(Self::OfficeInputTooLarge),
            "OFFICE_OUTPUT_TOO_LARGE" => Some(Self::OfficeOutputTooLarge),
            "OFFICE_INVALID_DOCUMENT" => Some(Self::OfficeInvalidDocument),
            "OFFICE_UNSUPPORTED_FORMAT" => Some(Self::OfficeUnsupportedFormat),
            "OFFICE_INVALID_REQUEST" => Some(Self::OfficeInvalidRequest),
            "OFFICE_INVALID_OUTPUT" => Some(Self::OfficeInvalidOutput),
            "OFFICE_TIMEOUT" => Some(Self::OfficeTimeout),
            "OFFICE_SOURCE_CHANGED" => Some(Self::OfficeSourceChanged),
            "OFFICE_CONVERSION_FAILED" => Some(Self::OfficeConversionFailed),
            "OFFICE_UNSUPPORTED_REMOTE_WORKSPACE" => Some(Self::OfficeUnsupportedRemoteWorkspace),
            "MODEL_DOES_NOT_SUPPORT_IMAGES" => Some(Self::ModelDoesNotSupportImages),
            _ => None,
        }
    }
}

impl fmt::Display for OfficeToolErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Complete mapping table from [`OfficeKitErrorCode`] to [`OfficeToolErrorCode`]
/// (`tool-document/src/error.ts:47-59`).
pub const OFFICE_KIT_FAILURE_CODES: [(OfficeKitErrorCode, OfficeToolErrorCode); 11] = [
    (OfficeKitErrorCode::Unavailable, OfficeToolErrorCode::OfficeUnavailable),
    (OfficeKitErrorCode::Busy, OfficeToolErrorCode::OfficeBusy),
    (OfficeKitErrorCode::InputTooLarge, OfficeToolErrorCode::OfficeInputTooLarge),
    (OfficeKitErrorCode::OutputTooLarge, OfficeToolErrorCode::OfficeOutputTooLarge),
    (OfficeKitErrorCode::InvalidDocument, OfficeToolErrorCode::OfficeInvalidDocument),
    (OfficeKitErrorCode::UnsupportedFormat, OfficeToolErrorCode::OfficeUnsupportedFormat),
    (OfficeKitErrorCode::InvalidRequest, OfficeToolErrorCode::OfficeInvalidRequest),
    (OfficeKitErrorCode::InvalidOutput, OfficeToolErrorCode::OfficeInvalidOutput),
    (OfficeKitErrorCode::Timeout, OfficeToolErrorCode::OfficeTimeout),
    (OfficeKitErrorCode::SourceChanged, OfficeToolErrorCode::OfficeSourceChanged),
    (OfficeKitErrorCode::Failed, OfficeToolErrorCode::OfficeConversionFailed),
];

/// Classified OfficeKit conversion failure (`office-kit/src/errors.ts:9-19`).
///
/// `Debug` redacts `message` to byte length so diagnostic prose never leaks paths.
#[derive(Clone, PartialEq, Eq)]
pub struct OfficeKitError {
    /// Stable wire failure code.
    pub code: OfficeKitErrorCode,
    /// Diagnostic explanation of the failed conversion.
    pub message: String,
    /// Module/function provenance location.
    pub location: &'static str,
    /// Actionable fix hint.
    pub fix_hint: &'static str,
}

impl OfficeKitError {
    /// Construct a classified [`OfficeKitError`].
    pub fn new(
        code: OfficeKitErrorCode,
        message: impl Into<String>,
        location: &'static str,
        fix_hint: &'static str,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            location,
            fix_hint,
        }
    }

    /// Map to an [`OfficeToolError`] preserving the wire code mapping (`tool-document/src/error.ts:47-59`).
    pub fn to_tool_error(&self, message: impl Into<String>) -> OfficeToolError {
        OfficeToolError::new(
            self.code.to_tool_error_code(),
            message,
            self.location,
            self.fix_hint,
        )
    }

    /// Convert to workspace five-field [`HarnessError`] without leaking raw message body.
    pub fn into_harness_error(self) -> HarnessError {
        let err_code = match self.code {
            OfficeKitErrorCode::InvalidRequest
            | OfficeKitErrorCode::InvalidDocument
            | OfficeKitErrorCode::UnsupportedFormat
            | OfficeKitErrorCode::InputTooLarge => ErrorCode::InvalidInput,
            OfficeKitErrorCode::OutputTooLarge | OfficeKitErrorCode::InvalidOutput => {
                ErrorCode::InvalidState
            }
            OfficeKitErrorCode::Unavailable
            | OfficeKitErrorCode::Busy
            | OfficeKitErrorCode::Timeout
            | OfficeKitErrorCode::SourceChanged
            | OfficeKitErrorCode::Failed => ErrorCode::ProcessFailed,
        };
        HarnessError::new(
            err_code,
            "valid bounded converter output",
            format!("office_kit_error={}", self.code.as_str()),
            self.location,
            self.fix_hint,
        )
    }
}

impl fmt::Debug for OfficeKitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OfficeKitError")
            .field("code", &self.code)
            .field("message_len", &self.message.len())
            .field("location", &self.location)
            .finish()
    }
}

impl fmt::Display for OfficeKitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] at {}: {} (hint: {})",
            self.code, self.location, self.message, self.fix_hint
        )
    }
}

impl std::error::Error for OfficeKitError {}

/// Typed Office tool failure (`tool-document/src/error.ts:62-75`).
///
/// `Debug` redacts `message` to byte length so paths do not appear in debug logs.
#[derive(Clone, PartialEq, Eq)]
pub struct OfficeToolError {
    /// Stable uppercase tool error code.
    pub code: OfficeToolErrorCode,
    /// Model-facing refusal naming the operation and safe next step.
    pub message: String,
    /// Module/function provenance location.
    pub location: &'static str,
    /// Actionable fix hint.
    pub fix_hint: &'static str,
}

impl OfficeToolError {
    /// Construct a typed [`OfficeToolError`].
    pub fn new(
        code: OfficeToolErrorCode,
        message: impl Into<String>,
        location: &'static str,
        fix_hint: &'static str,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            location,
            fix_hint,
        }
    }

    /// Convert to workspace five-field [`HarnessError`].
    pub fn into_harness_error(self) -> HarnessError {
        let err_code = match self.code {
            OfficeToolErrorCode::OfficeInvalidRequest
            | OfficeToolErrorCode::OfficeInvalidDocument
            | OfficeToolErrorCode::OfficeUnsupportedFormat
            | OfficeToolErrorCode::OfficeInputTooLarge
            | OfficeToolErrorCode::OfficeUnsupportedRemoteWorkspace
            | OfficeToolErrorCode::ModelDoesNotSupportImages => ErrorCode::InvalidInput,
            OfficeToolErrorCode::OfficeOutputTooLarge
            | OfficeToolErrorCode::OfficeInvalidOutput => ErrorCode::InvalidState,
            OfficeToolErrorCode::OfficeUnavailable
            | OfficeToolErrorCode::OfficeBusy
            | OfficeToolErrorCode::OfficeTimeout
            | OfficeToolErrorCode::OfficeSourceChanged
            | OfficeToolErrorCode::OfficeConversionFailed => ErrorCode::ProcessFailed,
        };
        HarnessError::new(
            err_code,
            "successful office tool operation",
            format!("office_tool_error={}", self.code.as_str()),
            self.location,
            self.fix_hint,
        )
    }
}

impl fmt::Debug for OfficeToolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OfficeToolError")
            .field("code", &self.code)
            .field("message_len", &self.message.len())
            .field("location", &self.location)
            .finish()
    }
}

impl fmt::Display for OfficeToolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] at {}: {} (hint: {})",
            self.code, self.location, self.message, self.fix_hint
        )
    }
}

impl std::error::Error for OfficeToolError {}

// ---------------------------------------------------------------------------
// Branded converter identities (`office-kit/src/identity.ts:4-31`)
// ---------------------------------------------------------------------------

/// Authorized execution scope and canonical source path, encoded by the consumer
/// (`office-kit/src/identity.ts:5-11`).
///
/// `Debug` prints only byte length.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OfficeSourceKey(String);

impl OfficeSourceKey {
    /// Construct a validated non-empty [`OfficeSourceKey`] bounded by [`MAX_PATH_BYTES`].
    pub fn new(key: impl Into<String>) -> Result<Self, HarnessError> {
        let key = key.into();
        if key.is_empty() {
            return Err(invalid_id(
                "non-empty OfficeSourceKey",
                "len=0",
                "harness-document::OfficeSourceKey::new (office-kit/src/identity.ts:11)",
                "supply a non-empty encoded source locator",
            ));
        }
        if key.len() > MAX_PATH_BYTES {
            return Err(invalid_id(
                format!("OfficeSourceKey <= {MAX_PATH_BYTES} bytes"),
                format!("len={}", key.len()),
                "harness-document::OfficeSourceKey::new (office-kit/src/identity.ts:11)",
                "bound source key within MAX_PATH_BYTES",
            ));
        }
        Ok(Self(key))
    }

    /// Borrow the underlying key string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Byte length of the underlying key.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Always `false` because empty keys are rejected at construction.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Consume and return the inner string.
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl fmt::Debug for OfficeSourceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OfficeSourceKey(<{} bytes>)", self.0.len())
    }
}

/// One provider lifetime, including its engine, rendering settings, and font
/// configuration (`office-kit/src/identity.ts:14-22`).
///
/// `Debug` prints only byte length.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OfficeKitGeneration(String);

impl OfficeKitGeneration {
    /// Construct a validated non-empty [`OfficeKitGeneration`] bounded by [`MAX_IDENTITY_BYTES`].
    pub fn new(value: impl Into<String>) -> Result<Self, HarnessError> {
        let value = value.into();
        if value.is_empty() {
            return Err(invalid_id(
                "non-empty OfficeKitGeneration",
                "len=0",
                "harness-document::OfficeKitGeneration::new (office-kit/src/identity.ts:20)",
                "supply a non-empty converter generation identifier",
            ));
        }
        if value.len() > MAX_IDENTITY_BYTES {
            return Err(invalid_id(
                format!("OfficeKitGeneration <= {MAX_IDENTITY_BYTES} bytes"),
                format!("len={}", value.len()),
                "harness-document::OfficeKitGeneration::new (office-kit/src/identity.ts:20)",
                "bound generation identifier within MAX_IDENTITY_BYTES",
            ));
        }
        Ok(Self(value))
    }

    /// Borrow the underlying generation string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Byte length of the underlying generation string.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Always `false` because empty generations are rejected at construction.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Consume and return the inner string.
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl fmt::Debug for OfficeKitGeneration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OfficeKitGeneration(<{} bytes>)", self.0.len())
    }
}

/// Provider generation and source-content digest; consumers must not parse it
/// (`office-kit/src/identity.ts:25-31`).
///
/// `Debug` prints only byte length.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OfficeKitKey(String);

impl OfficeKitKey {
    /// Construct a validated non-empty [`OfficeKitKey`] bounded by [`MAX_IDENTITY_BYTES`].
    pub fn new(value: impl Into<String>) -> Result<Self, HarnessError> {
        let value = value.into();
        if value.is_empty() {
            return Err(invalid_id(
                "non-empty OfficeKitKey",
                "len=0",
                "harness-document::OfficeKitKey::new (office-kit/src/identity.ts:31)",
                "supply a non-empty converter content identity",
            ));
        }
        if value.len() > MAX_IDENTITY_BYTES {
            return Err(invalid_id(
                format!("OfficeKitKey <= {MAX_IDENTITY_BYTES} bytes"),
                format!("len={}", value.len()),
                "harness-document::OfficeKitKey::new (office-kit/src/identity.ts:31)",
                "bound converter key within MAX_IDENTITY_BYTES",
            ));
        }
        Ok(Self(value))
    }

    /// Borrow the underlying key string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Byte length of the underlying key string.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Always `false` because empty keys are rejected at construction.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Consume and return the inner string.
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl fmt::Debug for OfficeKitKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OfficeKitKey(<{} bytes>)", self.0.len())
    }
}

// ---------------------------------------------------------------------------
// Argument structs & validation (`tool-document/src/formats.ts:36-137`)
// ---------------------------------------------------------------------------

/// Arguments for rendering document pages or worksheet areas (`formats.ts:36-44`).
///
/// `Debug` redacts `input`, `sheet`, and `range` to lengths.
#[derive(Clone, PartialEq, Eq)]
pub struct OfficeRenderArgs {
    /// Input document path.
    pub input: String,
    /// Distinct one-based page or slide numbers; rejected for spreadsheets.
    pub pages: Option<Vec<i64>>,
    /// Exact worksheet name; spreadsheets only.
    pub sheet: Option<String>,
    /// A1 range inside `sheet`; requires `sheet`.
    pub range: Option<String>,
    /// Raster DPI from 24 to 600 inclusive.
    pub dpi: Option<i64>,
    /// Optional explicit rendering backend.
    pub renderer: Option<DocumentRenderer>,
}

impl fmt::Debug for OfficeRenderArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OfficeRenderArgs")
            .field("input_len", &self.input.len())
            .field("pages_len", &self.pages.as_ref().map(Vec::len))
            .field("sheet_len", &self.sheet.as_ref().map(String::len))
            .field("range_len", &self.range.as_ref().map(String::len))
            .field("dpi", &self.dpi)
            .field("renderer", &self.renderer)
            .finish()
    }
}

/// Arguments for converting a document (`formats.ts:47-51`).
///
/// `Debug` redacts `input` and `sheet` to lengths.
#[derive(Clone, PartialEq, Eq)]
pub struct OfficeConvertArgs {
    /// Input document path.
    pub input: String,
    /// Target conversion output format.
    pub format: OfficeConversionFormat,
    /// Optional exact worksheet name; CSV output only.
    pub sheet: Option<String>,
}

impl fmt::Debug for OfficeConvertArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OfficeConvertArgs")
            .field("input_len", &self.input.len())
            .field("format", &self.format)
            .field("sheet_len", &self.sheet.as_ref().map(String::len))
            .finish()
    }
}

/// Arguments for recalculating a workbook (`formats.ts:54-57`).
///
/// `Debug` redacts `input` to length.
#[derive(Clone, PartialEq, Eq)]
pub struct OfficeRecalculateArgs {
    /// Input workbook path.
    pub input: String,
    /// Target recalculation output format.
    pub format: OfficeRecalculationFormat,
}

impl fmt::Debug for OfficeRecalculateArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OfficeRecalculateArgs")
            .field("input_len", &self.input.len())
            .field("format", &self.format)
            .finish()
    }
}

/// Declared parameter names for every Office tool (`formats.ts:63`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredToolParameters {
    /// Parameter names accepted by `document_render`.
    pub document_render: Vec<String>,
    /// Parameter names accepted by `document_convert`.
    pub document_convert: Vec<String>,
    /// Parameter names accepted by `document_recalculate`.
    pub document_recalculate: Vec<String>,
}

impl DeclaredToolParameters {
    /// Borrow the declared parameter names for `tool`.
    pub fn for_tool(&self, tool: OfficeToolName) -> &[String] {
        match tool {
            OfficeToolName::DocumentRender => &self.document_render,
            OfficeToolName::DocumentConvert => &self.document_convert,
            OfficeToolName::DocumentRecalculate => &self.document_recalculate,
        }
    }
}

/// Refuse argument keys the called tool does not declare (`formats.ts:62-69`).
///
/// If an undeclared key is accepted by other Office tools, the error names
/// those owners joined with `" or "`; otherwise it states that `tool` does not
/// accept the key. Enforces [`MAX_PARAMETER_KEYS`] and [`MAX_PARAM_NAME_BYTES`].
pub fn check_parameter_names(
    tool: OfficeToolName,
    arg_keys: &[&str],
    declared: &DeclaredToolParameters,
) -> Result<(), HarnessError> {
    let location = "harness-document::check_parameter_names (formats.ts:70-78)";
    if arg_keys.len() > MAX_PARAMETER_KEYS {
        return Err(invalid_input(
            format!("<= {MAX_PARAMETER_KEYS} argument keys"),
            format!("arg_keys_len={}", arg_keys.len()),
            location,
            "pass only declared tool parameters",
        ));
    }
    for t in OfficeToolName::ALL {
        let params = declared.for_tool(t);
        if params.len() > MAX_PARAMETER_KEYS {
            return Err(invalid_input(
                format!("<= {MAX_PARAMETER_KEYS} declared parameters per tool"),
                format!("tool={}, declared_len={}", t.as_str(), params.len()),
                location,
                "bound declared parameter lists within MAX_PARAMETER_KEYS",
            ));
        }
    }

    let tool_params = declared.for_tool(tool);
    for &key in arg_keys {
        if key.len() > MAX_PARAM_NAME_BYTES {
            return Err(invalid_input(
                format!("parameter name <= {MAX_PARAM_NAME_BYTES} bytes"),
                format!("key_len={}", key.len()),
                location,
                "use a declared parameter name",
            ));
        }
        if tool_params.iter().any(|p| p == key) {
            continue;
        }
        let owners: Vec<&'static str> = OfficeToolName::ALL
            .into_iter()
            .filter(|&other| declared.for_tool(other).iter().any(|p| p == key))
            .map(OfficeToolName::as_str)
            .collect();
        let message = if owners.is_empty() {
            format!("{} does not accept {}", tool.as_str(), key)
        } else {
            format!("{} applies only to {}", key, owners.join(" or "))
        };
        return Err(invalid_input(
            message,
            format!("undeclared key on {}", tool.as_str()),
            location,
            "remove the undeclared parameter or invoke the tool that owns it",
        ));
    }
    Ok(())
}

/// Lowercase file extension of a path without its dot (`formats.ts:76-80`).
///
/// Takes the final segment after the last `/` or `\`; if `dot <= 0` (absent or
/// leading dot such as `.env`), returns an empty string; otherwise lowercases
/// the slice after the last dot. Fails closed if `path.len() > MAX_PATH_BYTES`.
pub fn extension_of(path: &str) -> Result<String, HarnessError> {
    if path.len() > MAX_PATH_BYTES {
        return Err(invalid_input(
            format!("path <= {MAX_PATH_BYTES} UTF-8 bytes"),
            format!("path_len={}", path.len()),
            "harness-document::extension_of (formats.ts:85-89)",
            "bound path length within MAX_PATH_BYTES",
        ));
    }
    let name = match path.rfind(['/', '\\']) {
        Some(idx) => match idx.checked_add(1).and_then(|start| path.get(start..)) {
            Some(seg) => seg,
            None => "",
        },
        None => path,
    };
    let Some(dot) = name.rfind('.') else {
        return Ok(String::new());
    };
    if dot == 0 {
        return Ok(String::new());
    }
    let Some(ext) = dot.checked_add(1).and_then(|start| name.get(start..)) else {
        return Ok(String::new());
    };
    Ok(ext.to_lowercase())
}

/// Select the document family of an input path for one operation
/// (`formats.ts:89-99`).
///
/// - `Recalculate`: accepts only `spreadsheet` (`xls`, `xlsx`, `ods`).
/// - `Convert`: rejects `pdf` and unknown extensions (`doc, docx, odt, xls, xlsx, ods, ppt, pptx, or odp`).
/// - `Render`: accepts all 10 extensions including `pdf`.
pub fn input_family(
    operation: OfficeOperationName,
    path: &str,
) -> Result<OfficeFamily, HarnessError> {
    let location = "harness-document::input_family (formats.ts:98-110)";
    let extension = extension_of(path)?;
    let family = family_for_extension(&extension);
    if operation == OfficeOperationName::Recalculate {
        if family != Some(OfficeFamily::Spreadsheet) {
            return Err(invalid_input(
                "recalculate accepts xls, xlsx, or ods workbooks",
                format!("extension_len={}, path_len={}", extension.len(), path.len()),
                location,
                "supply a workbook with extension xls, xlsx, or ods",
            ));
        }
        return Ok(OfficeFamily::Spreadsheet);
    }
    match family {
        Some(f) if !(f == OfficeFamily::Pdf && operation == OfficeOperationName::Convert) => Ok(f),
        _ => {
            let accepted = match operation {
                OfficeOperationName::Render => {
                    "doc, docx, odt, xls, xlsx, ods, ppt, pptx, odp, or pdf"
                }
                OfficeOperationName::Convert => {
                    "doc, docx, odt, xls, xlsx, ods, ppt, pptx, or odp"
                }
                OfficeOperationName::Recalculate => "xls, xlsx, or ods",
            };
            Err(invalid_input(
                format!("{} accepts {} files", operation.as_str(), accepted),
                format!("extension_len={}, path_len={}", extension.len(), path.len()),
                location,
                "supply an input path whose extension is accepted by this operation",
            ))
        }
    }
}

/// Check render selections that schema validation cannot express
/// (`formats.ts:107-121`).
pub fn check_render_arguments(
    args: &OfficeRenderArgs,
    family: OfficeFamily,
) -> Result<(), HarnessError> {
    let location = "harness-document::check_render_arguments (formats.ts:118-133)";
    if args.input.len() > MAX_PATH_BYTES {
        return Err(invalid_input(
            format!("input path <= {MAX_PATH_BYTES} bytes"),
            format!("input_len={}", args.input.len()),
            location,
            "bound input path within MAX_PATH_BYTES",
        ));
    }
    if let Some(sheet) = &args.sheet {
        if sheet.len() > MAX_SHEET_NAME_BYTES {
            return Err(invalid_input(
                format!("sheet name <= {MAX_SHEET_NAME_BYTES} bytes"),
                format!("sheet_len={}", sheet.len()),
                location,
                "bound worksheet name within MAX_SHEET_NAME_BYTES",
            ));
        }
    }
    if let Some(range) = &args.range {
        if range.len() > MAX_RANGE_BYTES {
            return Err(invalid_input(
                format!("range <= {MAX_RANGE_BYTES} bytes"),
                format!("range_len={}", range.len()),
                location,
                "bound A1 range string within MAX_RANGE_BYTES",
            ));
        }
    }

    if let Some(pages) = &args.pages {
        if family == OfficeFamily::Spreadsheet {
            return Err(invalid_input(
                "pages does not apply to spreadsheets; select sheet and range instead",
                format!("family=spreadsheet, pages_len={}", pages.len()),
                location,
                "omit pages and select sheet/range for spreadsheets",
            ));
        }
        if pages.len() > MAX_RENDER_PAGES {
            return Err(invalid_input(
                format!("<= {MAX_RENDER_PAGES} pages"),
                format!("pages_len={}", pages.len()),
                location,
                "select fewer pages per render call",
            ));
        }
        if pages.is_empty() {
            return Err(invalid_input(
                "pages must list distinct one-based page numbers",
                "pages_len=0",
                location,
                "omit pages or pass at least one page >= 1",
            ));
        }
        let mut seen = HashSet::with_capacity(pages.len());
        for &page in pages {
            if !(1..=MAX_SAFE_INTEGER_I64).contains(&page) || !seen.insert(page) {
                return Err(invalid_input(
                    "pages must list distinct one-based page numbers",
                    format!("invalid_or_duplicate_page={page}"),
                    location,
                    "list distinct safe integers >= 1",
                ));
            }
        }
    }

    if family != OfficeFamily::Spreadsheet && args.sheet.is_some() {
        return Err(invalid_input(
            "sheet applies only to spreadsheets",
            format!("family={}", family.as_str()),
            location,
            "omit sheet for non-spreadsheet documents",
        ));
    }
    if args.range.is_some() && args.sheet.is_none() {
        return Err(invalid_input(
            "range requires sheet",
            "range=Some, sheet=None",
            location,
            "specify sheet alongside range",
        ));
    }
    if let Some(sheet) = &args.sheet {
        if sheet.trim().is_empty() {
            return Err(invalid_input(
                "sheet must be an exact worksheet name",
                format!("sheet_len={}", sheet.len()),
                location,
                "supply a non-blank worksheet name",
            ));
        }
    }
    if let Some(dpi) = args.dpi {
        if !(MIN_RENDER_DPI..=MAX_RENDER_DPI).contains(&dpi) {
            return Err(invalid_input(
                "dpi must be an integer from 24 to 600",
                format!("dpi={dpi}"),
                location,
                "choose a dpi between 24 and 600 inclusive",
            ));
        }
    }
    if args.renderer == Some(DocumentRenderer::Poppler) && family != OfficeFamily::Pdf {
        return Err(invalid_input(
            "renderer poppler renders only pdf; omit renderer or choose libreoffice",
            format!("renderer=poppler, family={}", family.as_str()),
            location,
            "omit renderer or select libreoffice for non-pdf inputs",
        ));
    }
    Ok(())
}

/// Check conversion format and worksheet selection against the input family
/// (`formats.ts:129-137`).
pub fn check_conversion_arguments(
    args: &OfficeConvertArgs,
    family: ConvertibleOfficeFamily,
) -> Result<(), HarnessError> {
    let location = "harness-document::check_conversion_arguments (formats.ts:141-148)";
    if args.input.len() > MAX_PATH_BYTES {
        return Err(invalid_input(
            format!("input path <= {MAX_PATH_BYTES} bytes"),
            format!("input_len={}", args.input.len()),
            location,
            "bound input path within MAX_PATH_BYTES",
        ));
    }
    if let Some(sheet) = &args.sheet {
        if sheet.len() > MAX_SHEET_NAME_BYTES {
            return Err(invalid_input(
                format!("sheet name <= {MAX_SHEET_NAME_BYTES} bytes"),
                format!("sheet_len={}", sheet.len()),
                location,
                "bound worksheet name within MAX_SHEET_NAME_BYTES",
            ));
        }
    }

    let accepted = conversion_outputs(family);
    if !accepted.contains(&args.format) {
        let accepted_list: Vec<&'static str> =
            accepted.iter().map(|f| f.as_str()).collect();
        return Err(invalid_input(
            format!("this file converts to {}", accepted_list.join(", ")),
            format!(
                "format={}, family={}, input_len={}",
                args.format.as_str(),
                family.as_str(),
                args.input.len()
            ),
            location,
            "choose an output format supported by the input family",
        ));
    }
    if args.sheet.is_some() && args.format != OfficeConversionFormat::Csv {
        return Err(invalid_input(
            "sheet applies only to CSV conversion",
            format!("format={}", args.format.as_str()),
            location,
            "omit sheet unless converting to csv",
        ));
    }
    if let Some(sheet) = &args.sheet {
        if sheet.trim().is_empty() {
            return Err(invalid_input(
                "sheet must be an exact worksheet name",
                format!("sheet_len={}", sheet.len()),
                location,
                "supply a non-blank worksheet name",
            ));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Content text projections (`tool-document/src/content.ts:11-104`)
// ---------------------------------------------------------------------------

/// Input pixel dimensions before normalization scaling (`attachment/src/types.ts:30-33`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageDimensions {
    /// Width in pixels.
    pub width: u64,
    /// Height in pixels.
    pub height: u64,
}

/// One rendered image and the document location it shows (`content.ts:14-24`).
///
/// `Debug` redacts `sheet`, `range`, and `attachment_id` to byte lengths.
#[derive(Clone, PartialEq, Eq)]
pub struct OfficeRenderedImage {
    /// Stored image MIME type (PNG, JPEG, or WebP).
    pub media_type: OfficeImageMediaType,
    /// Exact encoded byte length.
    pub bytes: u64,
    /// Intrinsic width in pixels.
    pub width: u64,
    /// Intrinsic height in pixels.
    pub height: u64,
    /// Pre-normalization dimensions, if scaled.
    pub original_dimensions: Option<ImageDimensions>,
    /// One-based page or slide; absent for worksheet areas.
    pub page: Option<u64>,
    /// Worksheet name for worksheet areas.
    pub sheet: Option<String>,
    /// A1 rectangle for worksheet areas.
    pub range: Option<String>,
    /// Opaque stored attachment identifier.
    pub attachment_id: String,
}

impl fmt::Debug for OfficeRenderedImage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OfficeRenderedImage")
            .field("media_type", &self.media_type)
            .field("bytes", &self.bytes)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("original_dimensions", &self.original_dimensions)
            .field("page", &self.page)
            .field("sheet_len", &self.sheet.as_ref().map(String::len))
            .field("range_len", &self.range.as_ref().map(String::len))
            .field("attachment_id_len", &self.attachment_id.len())
            .finish()
    }
}

/// Canonical result of `render` (`content.ts:27-38`).
///
/// `Debug` redacts `path` to length and `images`/`missing_fonts` to counts.
#[derive(Clone, PartialEq, Eq)]
pub struct OfficeRenderValue {
    /// Canonical absolute input path in the filesystem execution world.
    pub path: String,
    /// Pages or slides of a document, or visible worksheets of a workbook.
    pub page_count: u64,
    /// Raster resolution in DPI.
    pub dpi: u64,
    /// Rendered images in document order.
    pub images: Vec<OfficeRenderedImage>,
    /// Requested font families that were substituted.
    pub missing_fonts: Vec<String>,
    /// Backend that rendered the images.
    pub renderer: DocumentRenderer,
}

impl fmt::Debug for OfficeRenderValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OfficeRenderValue")
            .field("path_len", &self.path.len())
            .field("page_count", &self.page_count)
            .field("dpi", &self.dpi)
            .field("images_len", &self.images.len())
            .field("missing_fonts_len", &self.missing_fonts.len())
            .field("renderer", &self.renderer)
            .finish()
    }
}

/// File-producing operation paired with its typed output format
/// (`content.ts:41-58`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OfficeFileOperation {
    /// `convert` with one of the 9 conversion formats.
    Convert(OfficeConversionFormat),
    /// `recalculate` with `xlsx` or `ods`.
    Recalculate(OfficeRecalculationFormat),
}

impl OfficeFileOperation {
    /// Past-tense verb for the projected summary line (`content.ts:98`).
    pub const fn verb(self) -> &'static str {
        match self {
            Self::Convert(_) => "Converted",
            Self::Recalculate(_) => "Recalculated",
        }
    }

    /// Wire format string.
    pub const fn format_str(self) -> &'static str {
        match self {
            Self::Convert(f) => f.as_str(),
            Self::Recalculate(f) => f.as_str(),
        }
    }
}

/// Canonical result of `convert` and `recalculate` (`content.ts:47-58`).
///
/// `Debug` redacts `path` and `file` to lengths and `missing_fonts` to count.
#[derive(Clone, PartialEq, Eq)]
pub struct OfficeFileValue {
    /// Operation and output format.
    pub operation: OfficeFileOperation,
    /// Canonical absolute input path in the filesystem execution world.
    pub path: String,
    /// Absolute path of the temporary output file in the filesystem execution world.
    pub file: String,
    /// Exact output byte length.
    pub bytes: u64,
    /// Optional page count reported for the output.
    pub page_count: Option<u64>,
    /// Requested font families that were substituted.
    pub missing_fonts: Vec<String>,
}

impl fmt::Debug for OfficeFileValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OfficeFileValue")
            .field("operation", &self.operation)
            .field("path_len", &self.path.len())
            .field("file_len", &self.file.len())
            .field("bytes", &self.bytes)
            .field("page_count", &self.page_count)
            .field("missing_fonts_len", &self.missing_fonts.len())
            .finish()
    }
}

/// Projected image attachment block emitted by [`render_images_content`]
/// (`content.ts:83-87`).
///
/// `Debug` redacts `attachment_id` to byte length.
#[derive(Clone, PartialEq, Eq)]
pub struct OfficeImageAttachmentBlock {
    /// Opaque stored attachment identifier.
    pub attachment_id: String,
    /// Stored image MIME type.
    pub media_type: OfficeImageMediaType,
    /// Exact encoded byte length.
    pub bytes: u64,
    /// Intrinsic width in pixels.
    pub width: u64,
    /// Intrinsic height in pixels.
    pub height: u64,
    /// Pre-normalization dimensions, if scaled.
    pub original_dimensions: Option<ImageDimensions>,
}

impl fmt::Debug for OfficeImageAttachmentBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OfficeImageAttachmentBlock")
            .field("attachment_id_len", &self.attachment_id.len())
            .field("media_type", &self.media_type)
            .field("bytes", &self.bytes)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("original_dimensions", &self.original_dimensions)
            .finish()
    }
}

/// Model-facing content block produced by [`render_images_content`] or
/// [`render_file_content`] (`content.ts:75-104`).
///
/// `Debug` redacts text bodies to byte lengths.
#[derive(Clone, PartialEq, Eq)]
pub enum OfficeContentBlock {
    /// Text block (`{ type: 'text', text }`).
    Text(String),
    /// Image attachment block (`{ type: 'image', attachment }`).
    Image(OfficeImageAttachmentBlock),
}

impl fmt::Debug for OfficeContentBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(t) => write!(f, "OfficeContentBlock::Text(<{} bytes>)", t.len()),
            Self::Image(img) => f.debug_tuple("OfficeContentBlock::Image").field(img).finish(),
        }
    }
}

/// Format the optional substituted-fonts line (`content.ts:60-62`).
pub fn fonts_line(missing_fonts: &[String]) -> Result<String, HarnessError> {
    let location = "harness-document::fonts_line (content.ts:62-64)";
    if missing_fonts.len() > MAX_MISSING_FONTS {
        return Err(invalid_input(
            format!("<= {MAX_MISSING_FONTS} missing fonts"),
            format!("missing_fonts_len={}", missing_fonts.len()),
            location,
            "bound missing_fonts within MAX_MISSING_FONTS",
        ));
    }
    for font in missing_fonts {
        if font.len() > MAX_FONT_NAME_BYTES {
            return Err(invalid_input(
                format!("font name <= {MAX_FONT_NAME_BYTES} bytes"),
                format!("font_len={}", font.len()),
                location,
                "bound font family name within MAX_FONT_NAME_BYTES",
            ));
        }
    }
    if missing_fonts.is_empty() {
        Ok(String::new())
    } else {
        Ok(format!(
            "\nFonts not installed and substituted: {}.",
            missing_fonts.join(", ")
        ))
    }
}

/// Format the location label for one rendered image (`content.ts:64-68`).
///
/// Priority: `Page N` -> `Sheet "<sheet>" <range>` / `Sheet "<sheet>"` -> `Image`.
pub fn rendered_image_location(image: &OfficeRenderedImage) -> Result<String, HarnessError> {
    let location = "harness-document::rendered_image_location (content.ts:66-70)";
    if let Some(page) = image.page {
        return Ok(format!("Page {page}"));
    }
    let Some(sheet) = &image.sheet else {
        return Ok("Image".to_string());
    };
    if sheet.len() > MAX_SHEET_NAME_BYTES {
        return Err(invalid_input(
            format!("sheet name <= {MAX_SHEET_NAME_BYTES} bytes"),
            format!("sheet_len={}", sheet.len()),
            location,
            "bound worksheet name within MAX_SHEET_NAME_BYTES",
        ));
    }
    match &image.range {
        None => Ok(format!("Sheet \"{sheet}\"")),
        Some(range) => {
            if range.len() > MAX_RANGE_BYTES {
                return Err(invalid_input(
                    format!("range <= {MAX_RANGE_BYTES} bytes"),
                    format!("range_len={}", range.len()),
                    location,
                    "bound A1 range within MAX_RANGE_BYTES",
                ));
            }
            Ok(format!("Sheet \"{sheet}\" {range}"))
        }
    }
}

/// Project a render result into a summary text block followed by one label text
/// block and one image attachment block per rendered page or worksheet area
/// (`content.ts:75-90`).
pub fn render_images_content(
    value: &OfficeRenderValue,
) -> Result<Vec<OfficeContentBlock>, HarnessError> {
    let location = "harness-document::render_images_content (content.ts:77-92)";
    if value.path.len() > MAX_PATH_BYTES {
        return Err(invalid_input(
            format!("path <= {MAX_PATH_BYTES} bytes"),
            format!("path_len={}", value.path.len()),
            location,
            "bound input path within MAX_PATH_BYTES",
        ));
    }
    if value.images.len() > MAX_RENDER_IMAGES {
        return Err(invalid_input(
            format!("<= {MAX_RENDER_IMAGES} rendered images"),
            format!("images_len={}", value.images.len()),
            location,
            "bound rendered image count within MAX_RENDER_IMAGES",
        ));
    }
    let fonts = fonts_line(&value.missing_fonts)?;
    let count = value.images.len();
    let capacity = count
        .checked_mul(2)
        .and_then(|n| n.checked_add(1))
        .ok_or_else(|| {
            invalid_input(
                "bounded block count",
                "block count overflow",
                location,
                "reduce number of rendered images",
            )
        })?;
    let mut blocks = Vec::with_capacity(capacity);
    let plural = if count == 1 { "" } else { "s" };
    blocks.push(OfficeContentBlock::Text(format!(
        "Rendered {count} image{plural} of {} ({} in the document) at {} DPI with {}.{}",
        value.path,
        value.page_count,
        value.dpi,
        value.renderer.as_str(),
        fonts
    )));
    for image in &value.images {
        if image.attachment_id.is_empty() || image.attachment_id.len() > MAX_IDENTITY_BYTES {
            return Err(invalid_id(
                format!("non-empty attachment_id <= {MAX_IDENTITY_BYTES} bytes"),
                format!("attachment_id_len={}", image.attachment_id.len()),
                location,
                "supply a valid non-empty attachment identifier",
            ));
        }
        let loc = rendered_image_location(image)?;
        blocks.push(OfficeContentBlock::Text(format!(
            "{loc}: {}x{} px",
            image.width, image.height
        )));
        blocks.push(OfficeContentBlock::Image(OfficeImageAttachmentBlock {
            attachment_id: image.attachment_id.clone(),
            media_type: image.media_type,
            bytes: image.bytes,
            width: image.width,
            height: image.height,
            original_dimensions: image.original_dimensions,
        }));
    }
    Ok(blocks)
}

/// Project a conversion or recalculation result into one text block naming the
/// temporary output file and copy instruction (`content.ts:97-104`).
pub fn render_file_content(
    value: &OfficeFileValue,
) -> Result<Vec<OfficeContentBlock>, HarnessError> {
    let location = "harness-document::render_file_content (content.ts:99-104)";
    if value.path.len() > MAX_PATH_BYTES {
        return Err(invalid_input(
            format!("path <= {MAX_PATH_BYTES} bytes"),
            format!("path_len={}", value.path.len()),
            location,
            "bound input path within MAX_PATH_BYTES",
        ));
    }
    if value.file.len() > MAX_PATH_BYTES {
        return Err(invalid_input(
            format!("file path <= {MAX_PATH_BYTES} bytes"),
            format!("file_len={}", value.file.len()),
            location,
            "bound output file path within MAX_PATH_BYTES",
        ));
    }
    let fonts = fonts_line(&value.missing_fonts)?;
    let pages = match value.page_count {
        None => String::new(),
        Some(n) => {
            let plural = if n == 1 { "" } else { "s" };
            format!(", {n} page{plural}")
        }
    };
    let text = format!(
        "{} {} to {} ({} bytes{pages}): {}\nCopy this temporary file to its destination with the shell now; it may be deleted after a retention period or to free space, and is deleted when this conversation ends.{fonts}",
        value.operation.verb(),
        value.path,
        value.operation.format_str(),
        value.bytes,
        value.file
    );
    Ok(vec![OfficeContentBlock::Text(text)])
}

// ---------------------------------------------------------------------------
// Output byte validation (`office-kit/src/output.ts:6,23-69`)
// ---------------------------------------------------------------------------

const fn is_ascii_trim_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

/// Validate that output bytes do not exceed `limit` (`office-kit/src/output.ts:23,33`).
pub fn validate_output_size(bytes: &[u8], limit: usize) -> Result<(), OfficeKitError> {
    if bytes.len() > limit {
        return Err(OfficeKitError::new(
            OfficeKitErrorCode::OutputTooLarge,
            "The converter output exceeds its byte limit.",
            "harness-document::validate_output_size (office-kit/src/output.ts:24,34)",
            "select fewer pages, a smaller range, or a lower dpi",
        ));
    }
    Ok(())
}

/// Validate complete PDF output bytes against `limit`, `%PDF-d.d` header, and
/// `%%EOF` marker in the last 1024 bytes (`office-kit/src/output.ts:47-55`).
pub fn validate_pdf_bytes(bytes: &[u8], limit: usize) -> Result<(), OfficeKitError> {
    validate_output_size(bytes, limit)?;
    let location = "harness-document::validate_pdf_bytes (office-kit/src/output.ts:47-54)";
    let valid_header = match bytes.get(..8) {
        Some(hdr) => {
            hdr.starts_with(b"%PDF-")
                && hdr[5].is_ascii_digit()
                && hdr[6] == b'.'
                && hdr[7].is_ascii_digit()
        }
        None => false,
    };
    if !valid_header {
        return Err(OfficeKitError::new(
            OfficeKitErrorCode::InvalidOutput,
            "The converter did not produce a complete PDF.",
            location,
            "retry conversion or inspect converter health",
        ));
    }
    let tail_start = bytes.len().saturating_sub(PDF_EOF_TAIL_BYTES);
    let tail = bytes.get(tail_start..).unwrap_or(&[]);
    let mut end = tail.len();
    while end > 0 {
        let prev = end - 1;
        if is_ascii_trim_ws(tail[prev]) {
            end = prev;
        } else {
            break;
        }
    }
    let trimmed = tail.get(..end).unwrap_or(&[]);
    if !trimmed.ends_with(b"%%EOF") {
        return Err(OfficeKitError::new(
            OfficeKitErrorCode::InvalidOutput,
            "The converter did not produce a complete PDF.",
            location,
            "retry conversion or inspect converter health",
        ));
    }
    Ok(())
}

/// Validate complete PNG output bytes against `limit` and the 8-byte PNG
/// signature (`office-kit/src/output.ts:6,63-69`).
pub fn validate_png_bytes(bytes: &[u8], limit: usize) -> Result<(), OfficeKitError> {
    validate_output_size(bytes, limit)?;
    let location = "harness-document::validate_png_bytes (office-kit/src/output.ts:63-69)";
    if !bytes.starts_with(&PNG_SIGNATURE) {
        return Err(OfficeKitError::new(
            OfficeKitErrorCode::InvalidOutput,
            "The converter did not produce a PNG image.",
            location,
            "retry rendering or inspect converter health",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declared_caps_is_empty() {
        assert!(declared_caps().is_empty());
    }

    #[test]
    fn vocabularies_round_trip_and_families_table_matches_upstream() {
        for op in OfficeOperationName::ALL {
            assert_eq!(OfficeOperationName::parse(op.as_str()), Some(op));
        }
        assert_eq!(OfficeOperationName::parse("unknown"), None);

        for fam in OfficeFamily::ALL {
            assert_eq!(OfficeFamily::parse(fam.as_str()), Some(fam));
        }
        assert_eq!(OfficeFamily::Pdf.as_convertible(), None);
        assert_eq!(
            OfficeFamily::Text.as_convertible(),
            Some(ConvertibleOfficeFamily::Text)
        );

        for tool in OfficeToolName::ALL {
            assert_eq!(OfficeToolName::parse(tool.as_str()), Some(tool));
        }
        for ext in OfficeExtension::ALL {
            assert_eq!(OfficeExtension::parse(ext.as_str()), Some(ext));
        }
        assert_eq!(OfficeExtension::ALL.len(), 6);

        for ext in OfficeDocumentExtension::ALL {
            assert_eq!(OfficeDocumentExtension::parse(ext.as_str()), Some(ext));
        }
        assert_eq!(OfficeDocumentExtension::ALL.len(), 9);

        for ext in OfficeWorkbookExtension::ALL {
            assert_eq!(OfficeWorkbookExtension::parse(ext.as_str()), Some(ext));
        }
        assert_eq!(OfficeWorkbookExtension::ALL.len(), 3);

        for ext in OfficeImageInputExtension::ALL {
            assert_eq!(OfficeImageInputExtension::parse(ext.as_str()), Some(ext));
        }
        assert_eq!(OfficeImageInputExtension::ALL.len(), 10);

        for fmt in OfficeConversionFormat::ALL {
            assert_eq!(OfficeConversionFormat::parse(fmt.as_str()), Some(fmt));
        }
        assert_eq!(OUTPUT_FORMATS.len(), 9);

        for fmt in OfficeRecalculationFormat::ALL {
            assert_eq!(OfficeRecalculationFormat::parse(fmt.as_str()), Some(fmt));
        }
        assert_eq!(RECALCULATION_FORMATS.len(), 2);

        for r in DocumentRenderer::ALL {
            assert_eq!(DocumentRenderer::parse(r.as_str()), Some(r));
        }
        for p in OfficeKitPriority::ALL {
            assert_eq!(OfficeKitPriority::parse(p.as_str()), Some(p));
        }
        for m in OfficeImageMediaType::ALL {
            assert_eq!(OfficeImageMediaType::parse(m.as_str()), Some(m));
        }
        assert_eq!(OfficeImageMediaType::parse("image/gif"), None);

        assert_eq!(FAMILIES.len(), 10);
        for (ext, fam) in FAMILIES {
            assert_eq!(family_for_extension(ext), Some(fam));
        }
        assert_eq!(family_for_extension("png"), None);

        assert_eq!(
            conversion_outputs(ConvertibleOfficeFamily::Text),
            &[
                OfficeConversionFormat::Pdf,
                OfficeConversionFormat::Docx,
                OfficeConversionFormat::Odt,
                OfficeConversionFormat::Txt,
            ]
        );
        assert_eq!(
            conversion_outputs(ConvertibleOfficeFamily::Spreadsheet),
            &[
                OfficeConversionFormat::Pdf,
                OfficeConversionFormat::Xlsx,
                OfficeConversionFormat::Ods,
                OfficeConversionFormat::Csv,
            ]
        );
        assert_eq!(
            conversion_outputs(ConvertibleOfficeFamily::Presentation),
            &[
                OfficeConversionFormat::Pdf,
                OfficeConversionFormat::Pptx,
                OfficeConversionFormat::Odp,
            ]
        );
    }

    #[test]
    fn error_codes_and_kit_to_tool_mapping_are_exhaustive() {
        assert_eq!(OfficeKitErrorCode::ALL.len(), 11);
        assert_eq!(OfficeToolErrorCode::ALL.len(), 13);
        assert_eq!(OFFICE_KIT_FAILURE_CODES.len(), 11);

        for code in OfficeKitErrorCode::ALL {
            assert_eq!(OfficeKitErrorCode::parse(code.as_str()), Some(code));
            let mapped = code.to_tool_error_code();
            assert!(OFFICE_KIT_FAILURE_CODES
                .iter()
                .any(|&(k, t)| k == code && t == mapped));
        }
        for code in OfficeToolErrorCode::ALL {
            assert_eq!(OfficeToolErrorCode::parse(code.as_str()), Some(code));
        }
        assert_eq!(
            OfficeKitErrorCode::Failed.to_tool_error_code(),
            OfficeToolErrorCode::OfficeConversionFailed
        );
        assert_eq!(
            OfficeToolErrorCode::parse("MODEL_DOES_NOT_SUPPORT_IMAGES"),
            Some(OfficeToolErrorCode::ModelDoesNotSupportImages)
        );
    }

    #[test]
    fn extension_of_handles_posix_windows_dotfiles_non_ascii_and_caps() {
        assert_eq!(extension_of("/a/b/report.DOCX").unwrap(), "docx");
        assert_eq!(extension_of(r"C:\dir.v1\sheet.Xlsx").unwrap(), "xlsx");
        assert_eq!(extension_of(r"C:\dir.v1/noext").unwrap(), "");
        assert_eq!(extension_of(".hidden").unwrap(), "");
        assert_eq!(extension_of("/dir/.gitignore").unwrap(), "");
        assert_eq!(extension_of("archive.tar.PDF").unwrap(), "pdf");
        assert_eq!(extension_of("").unwrap(), "");
        assert_eq!(extension_of("/中文/报告.ODT").unwrap(), "odt");
        assert_eq!(extension_of("/中文/文件.测试").unwrap(), "测试");

        let huge = "a".repeat(MAX_PATH_BYTES + 1);
        let err = extension_of(&huge).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
    }

    #[test]
    fn input_family_enforces_operation_rules_and_accepted_lists() {
        assert_eq!(
            input_family(OfficeOperationName::Render, "/tmp/slides.pdf").unwrap(),
            OfficeFamily::Pdf
        );
        assert_eq!(
            input_family(OfficeOperationName::Recalculate, "budget.XLSX").unwrap(),
            OfficeFamily::Spreadsheet
        );

        let err = input_family(OfficeOperationName::Recalculate, "/secret/doc.docx").unwrap_err();
        assert!(err
            .expected
            .contains("xls, xlsx, or ods workbooks"));
        assert!(!err.to_string().contains("/secret/doc.docx"));

        let err = input_family(OfficeOperationName::Convert, "/secret/file.pdf").unwrap_err();
        assert!(err
            .expected
            .contains("doc, docx, odt, xls, xlsx, ods, ppt, pptx, or odp"));
        assert!(!err.to_string().contains("/secret/file.pdf"));

        let err = input_family(OfficeOperationName::Render, "image.png").unwrap_err();
        assert!(err
            .expected
            .contains("doc, docx, odt, xls, xlsx, ods, ppt, pptx, odp, or pdf"));
    }

    #[test]
    fn check_parameter_names_reports_owners_and_enforces_limits() {
        let declared = DeclaredToolParameters {
            document_render: vec![
                "input".into(),
                "pages".into(),
                "sheet".into(),
                "range".into(),
                "dpi".into(),
                "renderer".into(),
            ],
            document_convert: vec!["input".into(), "format".into(), "sheet".into()],
            document_recalculate: vec!["input".into(), "format".into()],
        };
        check_parameter_names(
            OfficeToolName::DocumentRender,
            &["input", "pages", "dpi"],
            &declared,
        )
        .unwrap();

        let err = check_parameter_names(
            OfficeToolName::DocumentRender,
            &["input", "format"],
            &declared,
        )
        .unwrap_err();
        assert_eq!(
            err.expected,
            "format applies only to document_convert or document_recalculate"
        );

        let err = check_parameter_names(
            OfficeToolName::DocumentConvert,
            &["input", "bogus"],
            &declared,
        )
        .unwrap_err();
        assert_eq!(err.expected, "document_convert does not accept bogus");

        let too_many: Vec<&str> = vec!["input"; MAX_PARAMETER_KEYS + 1];
        assert!(check_parameter_names(OfficeToolName::DocumentRender, &too_many, &declared).is_err());
    }

    #[test]
    fn check_render_arguments_covers_all_upstream_and_boundary_rules() {
        let valid_pdf = OfficeRenderArgs {
            input: "/doc/a.pdf".into(),
            pages: Some(vec![1, 3, 2]),
            sheet: None,
            range: None,
            dpi: Some(150),
            renderer: Some(DocumentRenderer::Poppler),
        };
        check_render_arguments(&valid_pdf, OfficeFamily::Pdf).unwrap();

        let valid_sheet = OfficeRenderArgs {
            input: "/doc/a.xlsx".into(),
            pages: None,
            sheet: Some("Summary".into()),
            range: Some("A1:D10".into()),
            dpi: Some(24),
            renderer: Some(DocumentRenderer::LibreOffice),
        };
        check_render_arguments(&valid_sheet, OfficeFamily::Spreadsheet).unwrap();

        // Spreadsheet rejects pages
        let mut bad = valid_sheet.clone();
        bad.pages = Some(vec![1]);
        assert!(check_render_arguments(&bad, OfficeFamily::Spreadsheet)
            .unwrap_err()
            .expected
            .contains("pages does not apply to spreadsheets"));

        // Empty / non-positive / duplicate / unsafe integer pages
        for bad_pages in [
            vec![],
            vec![0],
            vec![-1],
            vec![1, 1],
            vec![MAX_SAFE_INTEGER_I64 + 1],
        ] {
            let mut a = valid_pdf.clone();
            a.pages = Some(bad_pages);
            assert!(check_render_arguments(&a, OfficeFamily::Pdf)
                .unwrap_err()
                .expected
                .contains("distinct one-based page numbers"));
        }

        // Non-spreadsheet rejects sheet
        let mut a = valid_pdf.clone();
        a.sheet = Some("S1".into());
        assert!(check_render_arguments(&a, OfficeFamily::Pdf)
            .unwrap_err()
            .expected
            .contains("sheet applies only to spreadsheets"));

        // range requires sheet
        let mut a = valid_sheet.clone();
        a.sheet = None;
        assert!(check_render_arguments(&a, OfficeFamily::Spreadsheet)
            .unwrap_err()
            .expected
            .contains("range requires sheet"));

        // blank sheet
        let mut a = valid_sheet.clone();
        a.sheet = Some("   \t ".into());
        assert!(check_render_arguments(&a, OfficeFamily::Spreadsheet)
            .unwrap_err()
            .expected
            .contains("exact worksheet name"));

        // dpi out of 24..=600
        for bad_dpi in [i64::MIN, -1, 0, 23, 601, i64::MAX] {
            let mut a = valid_pdf.clone();
            a.dpi = Some(bad_dpi);
            assert!(check_render_arguments(&a, OfficeFamily::Pdf)
                .unwrap_err()
                .expected
                .contains("24 to 600"));
        }

        // poppler only for pdf
        let mut a = valid_pdf.clone();
        a.renderer = Some(DocumentRenderer::Poppler);
        assert!(check_render_arguments(&a, OfficeFamily::Text)
            .unwrap_err()
            .expected
            .contains("poppler renders only pdf"));
    }

    #[test]
    fn check_conversion_arguments_enforces_family_outputs_and_csv_sheet() {
        let ok = OfficeConvertArgs {
            input: "/secret/book.xlsx".into(),
            format: OfficeConversionFormat::Csv,
            sheet: Some("Q1".into()),
        };
        check_conversion_arguments(&ok, ConvertibleOfficeFamily::Spreadsheet).unwrap();

        let bad_fmt = OfficeConvertArgs {
            input: "/secret/slides.pptx".into(),
            format: OfficeConversionFormat::Csv,
            sheet: None,
        };
        let err = check_conversion_arguments(&bad_fmt, ConvertibleOfficeFamily::Presentation)
            .unwrap_err();
        assert!(err.expected.contains("pdf, pptx, odp"));
        assert!(!err.to_string().contains("/secret/slides.pptx"));

        let bad_sheet_non_csv = OfficeConvertArgs {
            input: "/secret/book.xlsx".into(),
            format: OfficeConversionFormat::Pdf,
            sheet: Some("Q1".into()),
        };
        assert!(
            check_conversion_arguments(&bad_sheet_non_csv, ConvertibleOfficeFamily::Spreadsheet)
                .unwrap_err()
                .expected
                .contains("CSV conversion")
        );

        let blank_sheet = OfficeConvertArgs {
            input: "/secret/book.xlsx".into(),
            format: OfficeConversionFormat::Csv,
            sheet: Some("  ".into()),
        };
        assert!(
            check_conversion_arguments(&blank_sheet, ConvertibleOfficeFamily::Spreadsheet)
                .unwrap_err()
                .expected
                .contains("exact worksheet name")
        );
    }

    #[test]
    fn branded_identities_validate_and_redact_debug() {
        assert!(OfficeSourceKey::new("").is_err());
        assert!(OfficeKitGeneration::new("").is_err());
        assert!(OfficeKitKey::new("").is_err());
        assert!(OfficeSourceKey::new("x".repeat(MAX_PATH_BYTES + 1)).is_err());
        assert!(OfficeKitGeneration::new("x".repeat(MAX_IDENTITY_BYTES + 1)).is_err());
        assert!(OfficeKitKey::new("x".repeat(MAX_IDENTITY_BYTES + 1)).is_err());

        let src = OfficeSourceKey::new("scope:/private/secret.docx").unwrap();
        let gen = OfficeKitGeneration::new("gen-secret-42").unwrap();
        let key = OfficeKitKey::new("digest-secret-99").unwrap();

        let d_src = format!("{src:?}");
        let d_gen = format!("{gen:?}");
        let d_key = format!("{key:?}");
        assert!(!d_src.contains("secret"));
        assert!(!d_gen.contains("secret"));
        assert!(!d_key.contains("secret"));
        assert!(d_src.contains(&src.len().to_string()));
        assert!(d_gen.contains(&gen.len().to_string()));
        assert!(d_key.contains(&key.len().to_string()));
    }

    #[test]
    fn content_projections_match_upstream_wording_and_redact_debug() {
        let render_val = OfficeRenderValue {
            path: "/private/budget.xlsx".into(),
            page_count: 3,
            dpi: 150,
            images: vec![
                OfficeRenderedImage {
                    media_type: OfficeImageMediaType::ImagePng,
                    bytes: 1200,
                    width: 800,
                    height: 600,
                    original_dimensions: Some(ImageDimensions {
                        width: 1600,
                        height: 1200,
                    }),
                    page: Some(2),
                    sheet: None,
                    range: None,
                    attachment_id: "att-1".into(),
                },
                OfficeRenderedImage {
                    media_type: OfficeImageMediaType::ImageWebp,
                    bytes: 900,
                    width: 400,
                    height: 300,
                    original_dimensions: None,
                    page: None,
                    sheet: Some("Summary".into()),
                    range: Some("A1:C5".into()),
                    attachment_id: "att-2".into(),
                },
                OfficeRenderedImage {
                    media_type: OfficeImageMediaType::ImageJpeg,
                    bytes: 500,
                    width: 200,
                    height: 100,
                    original_dimensions: None,
                    page: None,
                    sheet: None,
                    range: None,
                    attachment_id: "att-3".into(),
                },
            ],
            missing_fonts: vec!["Calibri".into(), "Cambria".into()],
            renderer: DocumentRenderer::LibreOffice,
        };
        let dbg = format!("{render_val:?}");
        assert!(!dbg.contains("/private/budget.xlsx"));
        assert!(!dbg.contains("Calibri"));

        let blocks = render_images_content(&render_val).unwrap();
        assert_eq!(blocks.len(), 7);
        assert_eq!(
            blocks[0],
            OfficeContentBlock::Text(
                "Rendered 3 images of /private/budget.xlsx (3 in the document) at 150 DPI with libreoffice.\nFonts not installed and substituted: Calibri, Cambria.".into()
            )
        );
        assert_eq!(blocks[1], OfficeContentBlock::Text("Page 2: 800x600 px".into()));
        assert_eq!(
            blocks[3],
            OfficeContentBlock::Text("Sheet \"Summary\" A1:C5: 400x300 px".into())
        );
        assert_eq!(blocks[5], OfficeContentBlock::Text("Image: 200x100 px".into()));
        // Debug of blocks redacts text and attachment_id
        assert!(!format!("{:?}", blocks[0]).contains("/private/budget.xlsx"));
        assert!(!format!("{:?}", blocks[2]).contains("att-1"));

        // Singular image count & sheet without range
        let single = OfficeRenderValue {
            path: "/a.xlsx".into(),
            page_count: 1,
            dpi: 96,
            images: vec![OfficeRenderedImage {
                media_type: OfficeImageMediaType::ImagePng,
                bytes: 10,
                width: 10,
                height: 10,
                original_dimensions: None,
                page: None,
                sheet: Some("Sheet1".into()),
                range: None,
                attachment_id: "id-1".into(),
            }],
            missing_fonts: vec![],
            renderer: DocumentRenderer::Poppler,
        };
        let s_blocks = render_images_content(&single).unwrap();
        assert_eq!(
            s_blocks[0],
            OfficeContentBlock::Text(
                "Rendered 1 image of /a.xlsx (1 in the document) at 96 DPI with poppler.".into()
            )
        );
        assert_eq!(
            s_blocks[1],
            OfficeContentBlock::Text("Sheet \"Sheet1\": 10x10 px".into())
        );

        // File content projection (convert singular page & recalculate plural pages)
        let conv = OfficeFileValue {
            operation: OfficeFileOperation::Convert(OfficeConversionFormat::Pdf),
            path: "/private/in.docx".into(),
            file: "/tmp/out.pdf".into(),
            bytes: 2048,
            page_count: Some(1),
            missing_fonts: vec![],
        };
        assert!(!format!("{conv:?}").contains("/private/in.docx"));
        assert!(!format!("{conv:?}").contains("/tmp/out.pdf"));
        let c_blocks = render_file_content(&conv).unwrap();
        assert_eq!(
            c_blocks[0],
            OfficeContentBlock::Text(
                "Converted /private/in.docx to pdf (2048 bytes, 1 page): /tmp/out.pdf\nCopy this temporary file to its destination with the shell now; it may be deleted after a retention period or to free space, and is deleted when this conversation ends.".into()
            )
        );

        let recalc = OfficeFileValue {
            operation: OfficeFileOperation::Recalculate(OfficeRecalculationFormat::Xlsx),
            path: "/in.xlsx".into(),
            file: "/tmp/out.xlsx".into(),
            bytes: 4096,
            page_count: Some(4),
            missing_fonts: vec!["Arial".into()],
        };
        let r_blocks = render_file_content(&recalc).unwrap();
        assert_eq!(
            r_blocks[0],
            OfficeContentBlock::Text(
                "Recalculated /in.xlsx to xlsx (4096 bytes, 4 pages): /tmp/out.xlsx\nCopy this temporary file to its destination with the shell now; it may be deleted after a retention period or to free space, and is deleted when this conversation ends.\nFonts not installed and substituted: Arial.".into()
            )
        );
    }

    #[test]
    fn output_byte_validators_check_pdf_png_limits_and_binary_streams() {
        let mut valid_pdf = b"%PDF-1.7\n".to_vec();
        valid_pdf.extend_from_slice(&[0xff, 0xfe, 0x00, 0x80]); // binary stream bytes
        valid_pdf.extend_from_slice(b"\n%%EOF\r\n  ");
        validate_pdf_bytes(&valid_pdf, valid_pdf.len()).unwrap();

        // Exceeding limit -> OutputTooLarge
        let err = validate_pdf_bytes(&valid_pdf, valid_pdf.len() - 1).unwrap_err();
        assert_eq!(err.code, OfficeKitErrorCode::OutputTooLarge);

        // Empty / truncated / bad header / missing %%EOF / %%EOF beyond 1024 tail
        assert_eq!(
            validate_pdf_bytes(b"", 1024).unwrap_err().code,
            OfficeKitErrorCode::InvalidOutput
        );
        assert_eq!(
            validate_pdf_bytes(b"%PDF-1", 1024).unwrap_err().code,
            OfficeKitErrorCode::InvalidOutput
        );
        assert_eq!(
            validate_pdf_bytes(b"%PDF-a.b\n%%EOF", 1024).unwrap_err().code,
            OfficeKitErrorCode::InvalidOutput
        );
        assert_eq!(
            validate_pdf_bytes(b"%PDF-1.4\nhello", 1024).unwrap_err().code,
            OfficeKitErrorCode::InvalidOutput
        );
        let mut trailing_garbage = b"%PDF-1.4\n%%EOF".to_vec();
        trailing_garbage.extend_from_slice(&vec![b'x'; 1025]);
        assert_eq!(
            validate_pdf_bytes(&trailing_garbage, 4096).unwrap_err().code,
            OfficeKitErrorCode::InvalidOutput
        );

        // Valid PNG & error cases
        let mut png = PNG_SIGNATURE.to_vec();
        png.extend_from_slice(&[0, 0, 0, 0]);
        validate_png_bytes(&png, png.len()).unwrap();
        assert_eq!(
            validate_png_bytes(&png, png.len() - 1).unwrap_err().code,
            OfficeKitErrorCode::OutputTooLarge
        );
        assert_eq!(
            validate_png_bytes(&PNG_SIGNATURE[..7], 1024).unwrap_err().code,
            OfficeKitErrorCode::InvalidOutput
        );
        assert_eq!(
            validate_png_bytes(b"", 1024).unwrap_err().code,
            OfficeKitErrorCode::InvalidOutput
        );
    }

    #[test]
    fn bar_v2_caps_error_redaction_and_harness_error_conversion() {
        // Missing fonts cap & font name byte cap
        let too_many_fonts = vec!["Arial".to_string(); MAX_MISSING_FONTS + 1];
        assert!(fonts_line(&too_many_fonts).is_err());
        let huge_font = vec!["F".repeat(MAX_FONT_NAME_BYTES + 1)];
        assert!(fonts_line(&huge_font).is_err());

        // Empty attachment_id in render_images_content fails closed
        let bad_render = OfficeRenderValue {
            path: "/中文/文档.pdf".into(),
            page_count: 1,
            dpi: 150,
            images: vec![OfficeRenderedImage {
                media_type: OfficeImageMediaType::ImagePng,
                bytes: 100,
                width: 10,
                height: 10,
                original_dimensions: None,
                page: Some(1),
                sheet: None,
                range: None,
                attachment_id: String::new(),
            }],
            missing_fonts: vec![],
            renderer: DocumentRenderer::Poppler,
        };
        assert_eq!(
            render_images_content(&bad_render).unwrap_err().code,
            ErrorCode::InvalidId
        );

        // OfficeKitError & OfficeToolError Debug redaction + conversion
        let kit_err = OfficeKitError::new(
            OfficeKitErrorCode::InvalidOutput,
            "failed on /private/secret.docx",
            "loc",
            "hint",
        );
        assert!(!format!("{kit_err:?}").contains("/private/secret.docx"));
        let tool_err = kit_err.to_tool_error("refused /private/secret.docx");
        assert_eq!(tool_err.code, OfficeToolErrorCode::OfficeInvalidOutput);
        assert!(!format!("{tool_err:?}").contains("/private/secret.docx"));
        assert_eq!(kit_err.into_harness_error().code, ErrorCode::InvalidState);
        assert_eq!(tool_err.into_harness_error().code, ErrorCode::InvalidState);
    }
}
