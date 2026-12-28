//! Branded nominal identifiers for command definitions and command executions.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/commands/src/brand.ts:1-31`
//!     (`CommandDefinitionId`, `CommandId`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (nominal types preventing cross-ID confusion)
//!   - `AGENTS.md` §6 (manual `Debug` redacts opaque identifiers to byte lengths; construction
//!     enforces non-empty and bounded-length invariants fail-closed)

use std::fmt;
use std::str::FromStr;

use crate::error::{CommandError, CommandErrorCode};

/// Maximum accepted UTF-8 byte length for a [`CommandDefinitionId`] (DoS cap).
pub const MAX_COMMAND_DEFINITION_ID_BYTES: usize = 256;

/// Maximum accepted UTF-8 byte length for a [`CommandId`] (DoS cap).
pub const MAX_COMMAND_ID_BYTES: usize = 256;

macro_rules! define_command_brand {
    (
        $(#[$meta:meta])*
        pub struct $name:ident;
        max_bytes = $max:ident;
        location = $loc:literal;
    ) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            /// Construct a validated branded identifier, rejecting empty or oversized values.
            pub fn new(raw: impl Into<String>) -> Result<Self, CommandError> {
                let value = raw.into();
                if value.is_empty() {
                    return Err(CommandError::new(
                        CommandErrorCode::InvalidBrandId,
                        concat!(stringify!($name), " must be non-empty."),
                        concat!("non-empty ", stringify!($name), " (1..=", stringify!($max), " bytes)"),
                        "0 bytes",
                        $loc,
                        concat!("supply a non-empty ", stringify!($name)),
                    ));
                }
                if value.len() > $max {
                    return Err(CommandError::new(
                        CommandErrorCode::InvalidBrandId,
                        concat!(stringify!($name), " exceeds maximum byte length."),
                        format!("at most {} bytes", $max),
                        format!("{} bytes", value.len()),
                        $loc,
                        concat!("use a bounded ", stringify!($name)),
                    ));
                }
                Ok(Self(value))
            }

            /// Borrow the underlying identifier string.
            pub fn as_str(&self) -> &str {
                &self.0
            }

            /// Consume the branded wrapper and return the owned `String`.
            pub fn into_inner(self) -> String {
                self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "(<{} bytes>)"), self.0.len())
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl FromStr for $name {
            type Err = CommandError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::new(s)
            }
        }

        impl TryFrom<String> for $name {
            type Error = CommandError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::new(value)
            }
        }

        impl TryFrom<&str> for $name {
            type Error = CommandError;

            fn try_from(value: &str) -> Result<Self, Self::Error> {
                Self::new(value)
            }
        }
    };
}

define_command_brand! {
    /// Stable, plugin-owned identity of a command definition (`brand.ts:6-15`).
    pub struct CommandDefinitionId;
    max_bytes = MAX_COMMAND_DEFINITION_ID_BYTES;
    location = "harness-commands::brand::CommandDefinitionId::new (brand.ts:13)";
}

define_command_brand! {
    /// Executor-minted monotonic pairing id for `command/run`/`command/done` (`brand.ts:22-31`).
    pub struct CommandId;
    max_bytes = MAX_COMMAND_ID_BYTES;
    location = "harness-commands::brand::CommandId::new (brand.ts:29)";
}
