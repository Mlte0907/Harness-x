//! Classification of fetch transport failures from cause chains and dual-stack aggregates.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/web/web-fetch-http/src/transport-failure.ts:1-121`
//!     (`TransportFailure`, `FAILURE_CLASSES`, `UNREACHABLE`, `UNCLASSIFIED`, `MAX_CAUSE_HOPS`,
//!     `MAX_ATTEMPTS`, `MAX_DETAIL_CHARS`, `classifyTransportFailure`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (pure classifier with zero I/O)
//!   - `upstream/blood-guide/traps.txt:23` (UTF-8 char-safe detail truncation at `MAX_DETAIL_CHARS`)

use std::collections::BTreeSet;

use crate::types::{
    WEB_FETCH_CERTIFICATE_INVALID, WEB_FETCH_CONNECTION_INTERRUPTED, WEB_FETCH_CONNECTION_REFUSED,
    WEB_FETCH_CONNECTION_TIMEOUT, WEB_FETCH_DNS_FAILED, WEB_FETCH_NETWORK_ERROR,
    WEB_FETCH_NETWORK_UNREACHABLE,
};

/// Cause hops followed below a transport rejection (`transport-failure.ts:62`).
pub const MAX_CAUSE_HOPS: usize = 4;

/// Aggregate error members named in a transport failure; remaining are counted (`transport-failure.ts:65`).
pub const MAX_ATTEMPTS: usize = 4;

/// Maximum characters of technical detail kept in the model-visible message (`transport-failure.ts:68`).
pub const MAX_DETAIL_CHARS: usize = 500;

/// Structured input mirroring JS Error / cause chain / AggregateError for pure classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportErrorInput {
    pub code: Option<String>,
    pub message: String,
    pub cause: Option<Box<TransportErrorInput>>,
    pub aggregate: Vec<TransportErrorInput>,
}

impl TransportErrorInput {
    /// Construct a leaf transport error with optional system code and message.
    pub fn leaf(code: Option<&str>, message: impl Into<String>) -> Self {
        Self {
            code: code.map(str::to_owned),
            message: message.into(),
            cause: None,
            aggregate: Vec::new(),
        }
    }

    /// Wrap an inner cause error.
    pub fn with_cause(message: impl Into<String>, cause: TransportErrorInput) -> Self {
        Self {
            code: None,
            message: message.into(),
            cause: Some(Box::new(cause)),
            aggregate: Vec::new(),
        }
    }

    /// Construct an aggregate of multi-address connection attempts.
    pub fn aggregate(message: impl Into<String>, errors: Vec<TransportErrorInput>) -> Self {
        Self {
            code: None,
            message: message.into(),
            cause: None,
            aggregate: errors,
        }
    }
}

/// Classified transport failure (`transport-failure.ts:9-14`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportFailure {
    pub code: &'static str,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum FailureClassId {
    DnsFailed,
    ConnectionRefused,
    ConnectionTimeout,
    CertificateInvalid,
    ConnectionInterrupted,
    NetworkUnreachable,
}

impl FailureClassId {
    const fn web_code(self) -> &'static str {
        match self {
            Self::DnsFailed => WEB_FETCH_DNS_FAILED,
            Self::ConnectionRefused => WEB_FETCH_CONNECTION_REFUSED,
            Self::ConnectionTimeout => WEB_FETCH_CONNECTION_TIMEOUT,
            Self::CertificateInvalid => WEB_FETCH_CERTIFICATE_INVALID,
            Self::ConnectionInterrupted => WEB_FETCH_CONNECTION_INTERRUPTED,
            Self::NetworkUnreachable => WEB_FETCH_NETWORK_UNREACHABLE,
        }
    }

    const fn summary(self) -> &'static str {
        match self {
            Self::DnsFailed => "could not resolve the host name",
            Self::ConnectionRefused => "the server refused the connection",
            Self::ConnectionTimeout => "the connection timed out",
            Self::CertificateInvalid => "the server certificate could not be verified",
            Self::ConnectionInterrupted => "the connection was interrupted",
            Self::NetworkUnreachable => "the network or host is unreachable",
        }
    }
}

fn class_for_system_code(code: &str) -> Option<FailureClassId> {
    match code {
        "ENOTFOUND" | "EAI_AGAIN" | "EAI_FAIL" | "EAI_NONAME" | "EAI_NODATA" => {
            Some(FailureClassId::DnsFailed)
        }
        "ECONNREFUSED" => Some(FailureClassId::ConnectionRefused),
        "ETIMEDOUT" | "UND_ERR_CONNECT_TIMEOUT" => Some(FailureClassId::ConnectionTimeout),
        "CERT_HAS_EXPIRED"
        | "CERT_NOT_YET_VALID"
        | "CERT_REVOKED"
        | "CERT_UNTRUSTED"
        | "CERT_REJECTED"
        | "CERT_SIGNATURE_FAILURE"
        | "DEPTH_ZERO_SELF_SIGNED_CERT"
        | "SELF_SIGNED_CERT_IN_CHAIN"
        | "UNABLE_TO_GET_ISSUER_CERT"
        | "UNABLE_TO_GET_ISSUER_CERT_LOCALLY"
        | "UNABLE_TO_VERIFY_LEAF_SIGNATURE"
        | "UNABLE_TO_DECRYPT_CERT_SIGNATURE"
        | "CERT_CHAIN_TOO_LONG"
        | "INVALID_CA"
        | "HOSTNAME_MISMATCH"
        | "ERR_TLS_CERT_ALTNAME_INVALID" => Some(FailureClassId::CertificateInvalid),
        "ECONNRESET" | "ECONNABORTED" | "EPIPE" | "UND_ERR_SOCKET" => {
            Some(FailureClassId::ConnectionInterrupted)
        }
        "ENETUNREACH" | "EHOSTUNREACH" | "ENETDOWN" | "EHOSTDOWN" => {
            Some(FailureClassId::NetworkUnreachable)
        }
        _ => None,
    }
}

/// Classify a transport rejection into a stable `WEB_FETCH_*` code and bounded message
/// (`upstream/dsh/packages/web/web-fetch-http/src/transport-failure.ts:79-91`).
pub fn classify_transport_failure(error: &TransportErrorInput) -> TransportFailure {
    let innermost = innermost_cause(error);
    let is_aggregate = !innermost.aggregate.is_empty();
    let attempts: Vec<&TransportErrorInput> = if is_aggregate {
        innermost.aggregate.iter().map(innermost_cause).collect()
    } else {
        vec![innermost]
    };

    let system_codes: Vec<Option<&str>> = attempts.iter().map(|a| a.code.as_deref()).collect();
    let mut classes: BTreeSet<Option<FailureClassId>> = system_codes
        .iter()
        .map(|code| code.and_then(class_for_system_code))
        .collect();

    // Dual-stack rule: an unreachable attempt alongside one other class adopts that other class
    // (`transport-failure.ts:84`).
    if classes.len() == 2 {
        classes.remove(&Some(FailureClassId::NetworkUnreachable));
    }

    let (code, summary) = if classes.len() == 1 {
        match classes.into_iter().next().flatten() {
            Some(class) => (class.web_code(), class.summary()),
            None => (WEB_FETCH_NETWORK_ERROR, "the network request failed"),
        }
    } else {
        (WEB_FETCH_NETWORK_ERROR, "the network request failed")
    };

    let unique_codes: BTreeSet<Option<&str>> = system_codes.iter().copied().collect();
    let single_system_code = if unique_codes.len() == 1 {
        unique_codes.into_iter().next().flatten()
    } else {
        None
    };

    let detail_raw = if is_aggregate {
        attempts_detail(&attempts, &error.message)
    } else {
        message_of(innermost, &error.message).to_owned()
    };
    let detail = bounded_detail(&detail_raw);
    let code_suffix = match single_system_code {
        Some(sc) => format!(" ({sc})"),
        None => String::new(),
    };

    TransportFailure {
        code,
        message: format!("{summary}{code_suffix}: {detail}"),
    }
}

fn innermost_cause(mut error: &TransportErrorInput) -> &TransportErrorInput {
    for _ in 0..MAX_CAUSE_HOPS {
        let Some(ref next) = error.cause else {
            break;
        };
        error = next;
    }
    error
}

fn attempts_detail(attempts: &[&TransportErrorInput], fallback: &str) -> String {
    let named: Vec<&str> = attempts
        .iter()
        .take(MAX_ATTEMPTS)
        .map(|a| message_of(a, fallback))
        .collect();
    let rest = attempts.len().saturating_sub(named.len());
    if rest > 0 {
        format!("{}; {rest} more", named.join("; "))
    } else {
        named.join("; ")
    }
}

fn message_of<'a>(error: &'a TransportErrorInput, fallback: &'a str) -> &'a str {
    if error.message.is_empty() {
        fallback
    } else {
        &error.message
    }
}

fn bounded_detail(detail: &str) -> String {
    if detail.chars().count() <= MAX_DETAIL_CHARS {
        detail.to_owned()
    } else {
        let prefix: String = detail.chars().take(MAX_DETAIL_CHARS).collect();
        format!("{prefix}…")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_dns_tls_dual_stack_and_unclassified_errors() {
        let dns = TransportErrorInput::with_cause(
            "fetch failed",
            TransportErrorInput::leaf(Some("ENOTFOUND"), "getaddrinfo ENOTFOUND example.invalid"),
        );
        let classified = classify_transport_failure(&dns);
        assert_eq!(classified.code, WEB_FETCH_DNS_FAILED);
        assert!(classified.message.contains("(ENOTFOUND)"));

        // Dual-stack IPv6 unreachable + IPv4 connection refused -> CONNECTION_REFUSED
        let dual = TransportErrorInput::with_cause(
            "fetch failed",
            TransportErrorInput::aggregate(
                "connect aggregate",
                vec![
                    TransportErrorInput::leaf(Some("ENETUNREACH"), "connect ENETUNREACH ::1"),
                    TransportErrorInput::leaf(Some("ECONNREFUSED"), "connect ECONNREFUSED 127.0.0.1"),
                ],
            ),
        );
        let dual_cls = classify_transport_failure(&dual);
        assert_eq!(dual_cls.code, WEB_FETCH_CONNECTION_REFUSED);
        assert!(dual_cls.message.contains("ENETUNREACH"));
        assert!(dual_cls.message.contains("ECONNREFUSED"));

        // TLS cert error
        let cert = TransportErrorInput::leaf(Some("CERT_HAS_EXPIRED"), "certificate has expired");
        assert_eq!(
            classify_transport_failure(&cert).code,
            WEB_FETCH_CERTIFICATE_INVALID
        );

        // Mixed unrelated classes fall back to WEB_FETCH_NETWORK_ERROR
        let mixed = TransportErrorInput::aggregate(
            "mixed",
            vec![
                TransportErrorInput::leaf(Some("ECONNREFUSED"), "refused"),
                TransportErrorInput::leaf(Some("ETIMEDOUT"), "timed out"),
            ],
        );
        assert_eq!(
            classify_transport_failure(&mixed).code,
            WEB_FETCH_NETWORK_ERROR
        );

        // Detail truncation at MAX_DETAIL_CHARS
        let huge = TransportErrorInput::leaf(Some("ECONNRESET"), "x".repeat(600));
        let huge_cls = classify_transport_failure(&huge);
        assert_eq!(huge_cls.code, WEB_FETCH_CONNECTION_INTERRUPTED);
        assert!(huge_cls.message.ends_with('…'));
    }
}
