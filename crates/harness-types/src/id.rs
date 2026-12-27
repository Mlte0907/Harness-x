//! Branded nominal string identifier newtypes.
//!
//! Provenance:
//! - DSH: `upstream/dsh/packages/util/brand/src/index.ts` (`Branded<B>` prevents mixing
//!   structurally identical string IDs such as `SessionId` and `ToolCallId`).
//! - DSH: `upstream/dsh/packages/core/session/src/types.ts` (`SessionId`).
//! - DSH: `upstream/dsh/packages/core/agent-loop/src/inbox.ts:7` (`MessageId`).
//! - DSH: `upstream/dsh/packages/interaction/user-approval/src/types.ts:11` (`ToolCallId`).
//! - Blood: `upstream/blood-guide/style.txt` (`as_`/`into_`/`new` naming; illegal states unrepresentable).
//! - Own design (`own-design`): Runtime rejection of empty strings in `new`/`FromStr`/`TryFrom`
//!   (DSH `brandString` is a zero-cost TS cast without runtime emptiness checks).

use std::fmt;
use std::str::FromStr;

use crate::error::{ErrorCode, HarnessError};

macro_rules! define_branded_id {
    (
        $(#[$meta:meta])*
        pub struct $name:ident;
        location = $loc:literal;
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            /// Construct a validated branded identifier, rejecting empty strings.
            pub fn new(raw: impl Into<String>) -> Result<Self, HarnessError> {
                let value = raw.into();
                if value.is_empty() {
                    return Err(HarnessError::new(
                        ErrorCode::InvalidId,
                        concat!("non-empty ", stringify!($name)),
                        "empty string \"\"",
                        $loc,
                        concat!("provide a non-empty string for ", stringify!($name)),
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
            type Err = HarnessError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::new(s)
            }
        }

        impl TryFrom<String> for $name {
            type Error = HarnessError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::new(value)
            }
        }

        impl TryFrom<&str> for $name {
            type Error = HarnessError;

            fn try_from(value: &str) -> Result<Self, Self::Error> {
                Self::new(value)
            }
        }
    };
}

define_branded_id! {
    /// Nominal identifier for one Session (DSH `SessionId`).
    pub struct SessionId;
    location = "harness-types::id::SessionId::new";
}

define_branded_id! {
    /// Nominal identifier for one Message (DSH `MessageId`).
    pub struct MessageId;
    location = "harness-types::id::MessageId::new";
}

define_branded_id! {
    /// Nominal identifier pairing a tool call with its result/approval (DSH `ToolCallId`).
    pub struct ToolCallId;
    location = "harness-types::id::ToolCallId::new";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn branded_ids_construct_display_and_parse() {
        let sid = SessionId::new("sess-001").unwrap();
        assert_eq!(sid.as_str(), "sess-001");
        assert_eq!(sid.to_string(), "sess-001");
        assert_eq!("sess-001".parse::<SessionId>().unwrap(), sid);
        assert_eq!(SessionId::try_from("sess-001").unwrap(), sid);
        assert_eq!(SessionId::try_from(String::from("sess-001")).unwrap(), sid);
        assert_eq!(sid.into_inner(), "sess-001");

        let mid: MessageId = "msg-42".parse().unwrap();
        assert_eq!(mid.as_str(), "msg-42");
        assert_eq!(mid.to_string(), "msg-42");

        let tid = ToolCallId::new("call-7").unwrap();
        assert_eq!(tid.as_str(), "call-7");
        assert_eq!(tid.to_string(), "call-7");
    }

    #[test]
    fn branded_ids_reject_empty_strings() {
        let s_err = SessionId::new("").unwrap_err();
        assert_eq!(s_err.code, ErrorCode::InvalidId);
        assert!(s_err.location.contains("SessionId"));

        let m_err = "".parse::<MessageId>().unwrap_err();
        assert_eq!(m_err.code, ErrorCode::InvalidId);
        assert!(m_err.location.contains("MessageId"));

        let t_err = ToolCallId::try_from("").unwrap_err();
        assert_eq!(t_err.code, ErrorCode::InvalidId);
        assert!(t_err.location.contains("ToolCallId"));
    }
}
