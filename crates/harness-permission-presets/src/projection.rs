//! Pure session knob state and projection fold for `permissions`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/permission-presets/src/index.ts:90-141,241-249`
//!     (`KnobState`, `PermissionProjectionState`, `EMPTY_KNOBS`, `applyPermissionEvent`,
//!     `permissions` projection definition)
//!   - Tests mirrored:
//!     - `upstream/dsh/packages/interaction/permission-presets/tests/permission-presets.spec.ts:90-110`
//!     - `upstream/dsh/packages/interaction/permission-presets/tests/projection.spec.ts:55-90`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt:19-28` (bounded fold count and preset length caps, zero panics)
//!   - `AGENTS.md` §6 (manual `Debug` redacts stored preset names)

use std::fmt;

use harness_caps::ApprovalPolicy;

use crate::error::{PermissionPresetError, PermissionPresetErrorCode};
use crate::types::{
    PermissionSelection, SandboxMode, MAX_FOLD_EVENTS, MAX_PRESET_NAME_BYTES,
};

/// Folded knob state: last seen value of each knob event, `None` before any override
/// (`index.ts:90-97`).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct KnobState {
    /// Last `permission/preset` payload, or `None`.
    pub preset: Option<String>,
    /// Last `sandbox/mode` payload, or `None`.
    pub sandbox: Option<SandboxMode>,
    /// Last `approval/policy` payload, or `None`.
    pub approval: Option<ApprovalPolicy>,
}

impl KnobState {
    /// Empty knob state: every knob at its composition default (`EMPTY_KNOBS`, `index.ts:116`).
    pub const fn empty() -> Self {
        Self {
            preset: None,
            sandbox: None,
            approval: None,
        }
    }
}

impl fmt::Debug for KnobState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KnobState")
            .field("preset_bytes", &self.preset.as_ref().map(String::len))
            .field("sandbox", &self.sandbox)
            .field("approval", &self.approval)
            .finish()
    }
}

/// Projection state for permission overrides and constructor-seed boundary (`index.ts:100-103`).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PermissionProjectionState {
    /// Folded knob overrides.
    pub knobs: KnobState,
    /// Whether the session log contains a `session/end-seed` boundary.
    pub seeded: bool,
}

impl PermissionProjectionState {
    /// Initial projection state for an empty session log (`index.ts:245`).
    pub const fn init() -> Self {
        Self {
            knobs: KnobState::empty(),
            seeded: false,
        }
    }
}

impl fmt::Debug for PermissionProjectionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PermissionProjectionState")
            .field("knobs", &self.knobs)
            .field("seeded", &self.seeded)
            .finish()
    }
}

/// Session events relevant to the `permissions` projection (`index.ts:124-141`).
#[derive(Clone, PartialEq, Eq)]
pub enum PermissionProjectionEvent {
    /// `'permission/preset'` durable user intent (`index.ts:51`).
    PermissionPreset {
        /// Selected preset key.
        preset: String,
    },
    /// `'sandbox/mode'` execution knob (`index.ts:132`).
    SandboxMode {
        /// Sandbox mode.
        mode: SandboxMode,
    },
    /// `'approval/policy'` execution knob (`index.ts:134`).
    ApprovalPolicy {
        /// Approval policy.
        policy: ApprovalPolicy,
    },
    /// `'session/end-seed'` constructor-seed boundary (`index.ts:136`).
    SessionEndSeed,
    /// Any unrelated session event (`index.ts:138`).
    Other,
}

impl fmt::Debug for PermissionProjectionEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PermissionPreset { preset } => f
                .debug_struct("PermissionProjectionEvent::PermissionPreset")
                .field("preset_bytes", &preset.len())
                .finish(),
            Self::SandboxMode { mode } => f
                .debug_struct("PermissionProjectionEvent::SandboxMode")
                .field("mode", mode)
                .finish(),
            Self::ApprovalPolicy { policy } => f
                .debug_struct("PermissionProjectionEvent::ApprovalPolicy")
                .field("policy", policy)
                .finish(),
            Self::SessionEndSeed => f.write_str("PermissionProjectionEvent::SessionEndSeed"),
            Self::Other => f.write_str("PermissionProjectionEvent::Other"),
        }
    }
}

/// Apply one session event to [`PermissionProjectionState`] (`index.ts:124-141`).
///
/// Returns `(next_state, changed)` where `changed == false` for unrelated events (matching DSH's
/// reference-equality change gate used by the projection registry).
pub fn apply_permission_event(
    state: &PermissionProjectionState,
    event: &PermissionProjectionEvent,
) -> Result<(PermissionProjectionState, bool), PermissionPresetError> {
    let location = "harness-permission-presets::projection::apply_permission_event (index.ts:124)";
    match event {
        PermissionProjectionEvent::PermissionPreset { preset } => {
            if preset.len() > MAX_PRESET_NAME_BYTES {
                return Err(PermissionPresetError::new(
                    PermissionPresetErrorCode::LimitExceeded,
                    "permission/preset event payload exceeds MAX_PRESET_NAME_BYTES",
                    format!("<= {MAX_PRESET_NAME_BYTES} bytes"),
                    format!("{} bytes", preset.len()),
                    location,
                    "bound preset identifier length in session events",
                ));
            }
            let mut next = state.clone();
            next.knobs.preset = Some(preset.clone());
            Ok((next, true))
        }
        PermissionProjectionEvent::SandboxMode { mode } => {
            let mut next = state.clone();
            next.knobs.sandbox = Some(*mode);
            Ok((next, true))
        }
        PermissionProjectionEvent::ApprovalPolicy { policy } => {
            let mut next = state.clone();
            next.knobs.approval = Some(*policy);
            Ok((next, true))
        }
        PermissionProjectionEvent::SessionEndSeed => {
            let mut next = state.clone();
            next.seeded = true;
            Ok((next, true))
        }
        PermissionProjectionEvent::Other => Ok((state.clone(), false)),
    }
}

/// Fold a bounded sequence of session events into [`PermissionProjectionState`].
pub fn fold_permission_events(
    events: &[PermissionProjectionEvent],
) -> Result<PermissionProjectionState, PermissionPresetError> {
    let location = "harness-permission-presets::projection::fold_permission_events (index.ts:124)";
    if events.len() > MAX_FOLD_EVENTS {
        return Err(PermissionPresetError::new(
            PermissionPresetErrorCode::LimitExceeded,
            "permission event fold exceeds MAX_FOLD_EVENTS",
            format!("<= {MAX_FOLD_EVENTS} events"),
            format!("{} events", events.len()),
            location,
            "apply incremental checkpoints rather than folding unbounded event slices",
        ));
    }
    let mut state = PermissionProjectionState::init();
    for event in events {
        let (next, _) = apply_permission_event(&state, event)?;
        state = next;
    }
    Ok(state)
}

/// Validate a wire [`PermissionSelection`] view (`index.ts:238-240`: `currentValue.min(1)`).
pub fn validate_projection_selection(
    selection: &PermissionSelection,
) -> Result<(), PermissionPresetError> {
    let location =
        "harness-permission-presets::projection::validate_projection_selection (index.ts:238)";
    if selection.current_value.is_empty() {
        return Err(PermissionPresetError::new(
            PermissionPresetErrorCode::InvalidInput,
            "PermissionSelection.currentValue must be non-empty",
            "non-empty currentValue",
            "0 bytes",
            location,
            "supply a non-empty preset identifier, \"auto\", or \"custom\"",
        ));
    }
    if selection.current_value.len() > MAX_PRESET_NAME_BYTES {
        return Err(PermissionPresetError::new(
            PermissionPresetErrorCode::LimitExceeded,
            "PermissionSelection.currentValue exceeds MAX_PRESET_NAME_BYTES",
            format!("<= {MAX_PRESET_NAME_BYTES} bytes"),
            format!("{} bytes", selection.current_value.len()),
            location,
            "bound currentValue length",
        ));
    }
    Ok(())
}
