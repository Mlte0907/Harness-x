//! `harness-extensions` — Pure-`std` dynamic Cordis plugin registry, run-attempt lifecycle state
//! machine, inspect registry/config/providers, and `cordis_inspect` tool validation.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/extensions/cordis-host-runner/src/types.ts:1-403`
//!     (branded IDs, `CordisInspectPlatform`, `CordisRunStatus`, `CordisHalfState`,
//!     `CordisRunDiagnostic`, `CordisDynamicRunMode`, `RequestRunOutcome`, inspect manifests &
//!     resolutions, `DynamicCordisRunAttempt`, inventory types, run/stop/undefine responses)
//!   - `upstream/dsh/packages/extensions/cordis-host-runner/src/registry.ts:1-277`
//!     (`DynamicCordisRegistry`, identity mints, `DynamicCordisDefineRequest`/`Receipt`,
//!     `DynamicCordisDefinition`, `DynamicCordisPlugin`, `DynamicCordisPendingRequest`,
//!     source-free `DynamicCordisReference` / `DynamicCordisPluginInspection`, explicit
//!     `DynamicCordisPackageInspection`, pending request arm/peek/claim/disarm)
//!   - `upstream/dsh/packages/extensions/cordis-host-runner/src/lifecycle.ts:1-57`
//!     (`missingServices` preserving declaration order, `"already registered"` replace recipe hint)
//!   - `upstream/dsh/packages/extensions/cordis-host-runner/src/inspect-registry.ts:1-366`
//!     (`INSPECT_ERROR_CODES`, `InspectError`, `validateManifest`, Host provider register/disposer
//!     identity semantics, atomic `syncClientManifest`, Host-then-Client `list`, query routing,
//!     pending Client query settle idempotence & first-failure retention, cancellation/disposal/timeout)
//!   - `upstream/dsh/packages/extensions/cordis-host-runner/src/inspect-config.ts:1-126`
//!     (`ConfigStatus`, `DEFAULT_LIMIT=25`, `MAX_LIMIT=100`, `parseQuery`, directory pagination)
//!   - `upstream/dsh/packages/extensions/cordis-host-runner/src/inspect-providers.ts:1-136`
//!     (first-party Host provider manifests `Service`/`Event`/`Config`/`Runtime`/`Tool`,
//!     `exactInput`, `readExact`)
//!   - `upstream/dsh/packages/extensions/cordis-host-runner/src/index.ts:171-246,294-334,467-471,507-658,801-1286`
//!     (pure define/undefine/reference/inspection/approval/run-mode/attempt-lifecycle semantics)
//!   - `upstream/dsh/packages/extensions/tool-cordis/src/index.ts:1-60`
//!     (`cordis_inspect` tool name, description, argument schema, read-only contract)
//!   - `upstream/dsh/packages/extensions/tool-cordis/src/present.ts:1-13`
//!     (`presentInspectCall` replay-safe presentation titles)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`: self-modification pure logic & read-only inspection hold no
//!     ambient capabilities; Client-bearing plugin activation stays blocked in `awaiting-approval`
//!     until explicitly approved)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums making illegal states unrepresentable)
//!   - `upstream/blood-guide/ownership.txt:39-48` & `AGENTS.md` §4 Invariant #4 (explicit state
//!     machine transitions and registration tokens)
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (pure `std`, zero
//!     ambient I/O, zero clocks/threads)
//!   - `upstream/blood-guide/traps.txt:19-28` (checked arithmetic, UTF-8 boundary safety, depth &
//!     quantity DoS caps)
//!   - `AGENTS.md` §6 (structured five-field errors; source code never enters `Debug`/errors/logs)
//! - **Own design (`own-design`)**:
//!   - Explicit DoS size/quantity/depth bounds (`MAX_PLUGIN_NAME_BYTES`, `MAX_PLUGIN_PURPOSE_BYTES`,
//!     `MAX_CODE_HALF_BYTES`, `MAX_PACKAGES_PER_PLUGIN`, `MAX_PLUGINS`, `MAX_PENDING_APPROVALS`,
//!     `MAX_INSPECT_PROVIDERS`, `MAX_METHODS_PER_PROVIDER`, `MAX_PENDING_CLIENT_QUERIES`,
//!     `MAX_JSON_SCAN_DEPTH`, etc.) and checked counter/pagination arithmetic.
//!   - Runtime non-empty + length validation on all 5 branded ID newtypes (DSH `Branded<T>` is a
//!     zero-cost TS type brand).
//!   - Manual redacted `Debug` implementations on all source-bearing structs
//!     (`DynamicCordisCodeSource`, `DynamicCordisDefineRequest`, `DynamicCordisDefinition`,
//!     `DynamicCordisPlugin`, `DynamicCordisPackageInspection`, `DynamicCordisRegistry`).
//!   - JSON payloads and schemas stored as `String` (JSON text) without adding `serde_json`.
//!   - Injected input/output validation closures on `CordisInspectRegistry` (full JSON Schema
//!     validator deferred).
//!   - `HostProviderRegistrationToken` numeric identity modeling upstream JS object-identity
//!     disposer semantics.
//!   - `validate_plugin_prefix` accepts lowercase semantic `[a-z0-9-]` without leading/trailing
//!     hyphen (preserved for backward compatibility); `validate_plugin_prefix_strict` enforces the
//!     strict upstream `/^[a-z]{3,6}$/` rule (`cordis-host-runner/src/index.ts:188-190`, batch15 A1).
//! - **Deferred** (recorded in `docs/tasks/M2-batch14.yaml`):
//!   - `guard`, `sandbox`, `evaluator`, `orchestrator`, `client-runner`, `ui-cordis`,
//!     `recommendations`, generated `api-catalog`/`slot-catalog`, code evaluation, and live
//!     Cordis/transport wiring.

#![forbid(unsafe_code)]

use harness_caps::Cap;

pub mod error;
pub mod inspect;
pub mod lifecycle;
pub mod registry;
pub mod tool_cordis;
pub mod types;

pub use error::{ExtensionsError, InspectError, InspectErrorCode, INSPECT_ERROR_CODES};
pub use inspect::{
    exact_input_schema, first_party_host_provider_manifests, paginate_config_entries,
    parse_config_query, read_exact, settled_failure_to_inspect_error, validate_manifest,
    ConfigDirectoryPage, ConfigQuery, ConfigStatus, CordisInspectRegistry,
    HostProviderRegistrationToken, RawConfigQueryInput, ANY_OUTPUT_SCHEMA, CONFIG_INPUT_SCHEMA,
    CONFIG_OUTPUT_SCHEMA, DEFAULT_CONFIG_LIST_LIMIT, EMPTY_INPUT_SCHEMA, EVENT_OUTPUT_SCHEMA,
    HOST_PROVIDER_CONFIG_DESC, HOST_PROVIDER_EVENT_DESC, HOST_PROVIDER_RUNTIME_DESC,
    HOST_PROVIDER_SERVICE_DESC, HOST_PROVIDER_TOOL_DESC, HOST_PROVIDER_TOOL_LIST_DESC,
    MAX_CONFIG_LIST_LIMIT, MAX_INSPECT_DESC_BYTES, MAX_INSPECT_ID_BYTES, MAX_INSPECT_INPUT_BYTES,
    MAX_INSPECT_PROVIDERS, MAX_INSPECT_SCHEMA_BYTES, MAX_JSON_SCAN_DEPTH,
    MAX_METHODS_PER_PROVIDER, MAX_PENDING_CLIENT_QUERIES, RUNTIME_OUTPUT_SCHEMA,
    SERVICE_OUTPUT_SCHEMA,
};
pub use lifecycle::{
    augment_already_registered_error, missing_services, RunAttemptMachine, MAX_WAITING_SERVICES,
};
pub use registry::{
    missing_plugin_message, validate_plugin_prefix, validate_plugin_prefix_strict,
    DynamicCordisDefineReceipt, DynamicCordisDefineRequest, DynamicCordisDefineTarget,
    DynamicCordisDefinition, DynamicCordisPackageInspection, DynamicCordisPendingRequest,
    DynamicCordisPlugin, DynamicCordisPluginInspection, DynamicCordisReference,
    DynamicCordisRegistry, MAX_CODE_HALF_BYTES, MAX_PACKAGES_PER_PLUGIN, MAX_PENDING_APPROVALS,
    MAX_PLUGINS, MAX_PLUGIN_NAME_BYTES, MAX_PLUGIN_PURPOSE_BYTES, MAX_PREFIX_BYTES,
    STRICT_PREFIX_MAX_LEN, STRICT_PREFIX_MIN_LEN,
};
pub use tool_cordis::{
    cordis_inspect_declared_caps, present_inspect_call, present_inspect_call_view,
    validate_cordis_inspect_args, CordisInspectArgs, CordisInspectCallView, RawCordisInspectArgs,
    RawCordisInspectQuery, ValidatedCordisInspectQuery, CORDIS_INSPECT_TOOL_DESCRIPTION,
    CORDIS_INSPECT_TOOL_NAME,
};
pub use types::{
    ApprovalRequestId, CordisDynamicPackageId, CordisDynamicPluginId, CordisDynamicPluginRunId,
    CordisDynamicRunMode, CordisErrorDetails, CordisHalfState, CordisInspectMethodManifest,
    CordisInspectPlatform, CordisInspectProviderManifest, CordisInspectProviderView,
    CordisInspectQueryFailureReason, CordisInspectQueryRequest, CordisInspectQueryResolution,
    CordisInspectRequestId, CordisInspectResolveAck, CordisRunDiagnostic, CordisRunStatus,
    DiagnosticPhase, DynamicCordisActiveRunRef, DynamicCordisCodeSource,
    DynamicCordisInventoryPackage, DynamicCordisInventoryRow, DynamicCordisRunAttempt,
    DynamicCordisRunFailureReason, DynamicCordisRunOkStatus, DynamicCordisRunResponse,
    DynamicCordisStopFailureReason, DynamicCordisStopResponse, DynamicCordisUndefineFailureReason,
    DynamicCordisUndefineReceipt, HalfStatus, RequestRunOutcome, MAX_ID_BYTES,
};

/// `harness-extensions` pure logic and read-only inspection declare zero host capabilities
/// (`AGENTS.md` §4 Invariant #2: deny-by-default; self-modification requires explicit approval).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use harness_types::SessionId;

    fn sid(s: &str) -> SessionId {
        SessionId::new(s).unwrap()
    }

    fn sample_method(name: &str) -> CordisInspectMethodManifest {
        CordisInspectMethodManifest {
            name: name.to_owned(),
            description: format!("Method {name}"),
            input_schema: EMPTY_INPUT_SCHEMA.to_owned(),
            output_schema: ANY_OUTPUT_SCHEMA.to_owned(),
        }
    }

    fn sample_provider(id: &str, methods: &[&str]) -> CordisInspectProviderManifest {
        CordisInspectProviderManifest {
            id: id.to_owned(),
            description: format!("Provider {id}"),
            methods: methods.iter().map(|m| sample_method(m)).collect(),
        }
    }

    fn define_new_host(
        reg: &mut DynamicCordisRegistry,
        session: &str,
        prefix: &str,
        code: &str,
    ) -> DynamicCordisDefineReceipt {
        reg.define(DynamicCordisDefineRequest {
            session_id: sid(session),
            plugin: DynamicCordisDefineTarget::New {
                id_prefix: prefix.to_owned(),
            },
            name: "Host Plugin".to_owned(),
            purpose: "Host purpose".to_owned(),
            code: DynamicCordisCodeSource::host_only(code),
        })
        .unwrap()
    }

    // --- Capabilities & Branded Types ----------------------------------------

    #[test]
    fn declared_caps_are_empty_deny_by_default() {
        assert!(declared_caps().is_empty());
        assert!(cordis_inspect_declared_caps().is_empty());
    }

    #[test]
    fn branded_ids_validate_non_empty_and_length_cap() {
        assert!(CordisDynamicPluginId::new("").is_err());
        assert!(CordisDynamicPackageId::new("").is_err());
        assert!(CordisDynamicPluginRunId::new("").is_err());
        assert!(ApprovalRequestId::new("").is_err());
        assert!(CordisInspectRequestId::new("").is_err());

        let too_long = "a".repeat(MAX_ID_BYTES + 1);
        assert_eq!(
            CordisDynamicPluginId::new(too_long).unwrap_err().code,
            "EXT_ID_TOO_LONG"
        );

        let id = CordisDynamicPluginId::new("demo-1").unwrap();
        assert_eq!(id.as_str(), "demo-1");
        assert_eq!(id.to_string(), "demo-1");
        assert_eq!("demo-1".parse::<CordisDynamicPluginId>().unwrap(), id);
    }

    #[test]
    fn platform_and_enum_strings_match_upstream() {
        assert_eq!(
            CordisInspectPlatform::parse("host").unwrap(),
            CordisInspectPlatform::Host
        );
        assert_eq!(
            CordisInspectPlatform::parse("client").unwrap(),
            CordisInspectPlatform::Client
        );
        assert_eq!(CordisInspectPlatform::Host.as_str(), "host");
        assert_eq!(CordisInspectPlatform::Client.as_str(), "client");
        assert!(CordisInspectPlatform::parse("HOST").is_err());
        assert!(CordisInspectPlatform::parse("browser").is_err());
        assert!(CordisInspectPlatform::parse("").is_err());

        assert_eq!(CordisRunStatus::AwaitingApproval.as_str(), "awaiting-approval");
        assert_eq!(CordisRunStatus::StartingHost.as_str(), "starting-host");
        assert_eq!(CordisRunStatus::ClientPending.as_str(), "client-pending");
        assert_eq!(CordisRunStatus::Running.as_str(), "running");
        assert_eq!(CordisRunStatus::Waiting.as_str(), "waiting");
        assert_eq!(CordisRunStatus::Rejected.as_str(), "rejected");
        assert_eq!(CordisRunStatus::Failed.as_str(), "failed");
        assert_eq!(CordisRunStatus::Cancelled.as_str(), "cancelled");
        assert_eq!(CordisRunStatus::Stopped.as_str(), "stopped");

        assert_eq!(HalfStatus::Absent.as_str(), "absent");
        assert_eq!(HalfStatus::Pending.as_str(), "pending");
        assert_eq!(HalfStatus::Stopped.as_str(), "stopped");
        assert_eq!(HalfStatus::Running.as_str(), "running");
        assert_eq!(HalfStatus::Waiting.as_str(), "waiting");
        assert_eq!(HalfStatus::Failed.as_str(), "failed");

        assert_eq!(DiagnosticPhase::Approval.as_str(), "approval");
        assert_eq!(DiagnosticPhase::HostLoad.as_str(), "host-load");
        assert_eq!(DiagnosticPhase::HostApply.as_str(), "host-apply");
        assert_eq!(DiagnosticPhase::ClientLoad.as_str(), "client-load");
        assert_eq!(DiagnosticPhase::ClientApply.as_str(), "client-apply");
        assert_eq!(DiagnosticPhase::ClientRender.as_str(), "client-render");

        assert_eq!(CordisDynamicRunMode::Run.as_str(), "run");
        assert_eq!(CordisDynamicRunMode::Update.as_str(), "update");
        assert!(CordisDynamicRunMode::parse("restart").is_err());

        assert_eq!(RequestRunOutcome::Approved.as_str(), "approved");
        assert_eq!(RequestRunOutcome::Completed.as_str(), "completed");
        assert_eq!(RequestRunOutcome::Rejected.as_str(), "rejected");
        assert_eq!(RequestRunOutcome::Cancelled.as_str(), "cancelled");
        assert_eq!(RequestRunOutcome::Failed.as_str(), "failed");

        assert_eq!(INSPECT_ERROR_CODES.len(), 8);
        assert_eq!(
            InspectErrorCode::InspectProviderNotFound.as_str(),
            "INSPECT_PROVIDER_NOT_FOUND"
        );
        assert_eq!(
            InspectErrorCode::InspectClientUnavailable.as_str(),
            "INSPECT_CLIENT_UNAVAILABLE"
        );
        assert_eq!(DynamicCordisRunOkStatus::AwaitingApproval.as_str(), "awaiting-approval");
        assert_eq!(DynamicCordisRunOkStatus::Starting.as_str(), "starting");
        assert_eq!(DynamicCordisRunOkStatus::Running.as_str(), "running");
        assert_eq!(
            DynamicCordisRunFailureReason::TransitionInFlight.as_str(),
            "transition-in-flight"
        );
        assert_eq!(
            DynamicCordisStopFailureReason::NotRunning.as_str(),
            "not-running"
        );
    }

    // --- Registry minting & collisions ---------------------------------------

    #[test]
    fn mint_ids_are_monotonic_and_skip_existing_collisions() {
        let mut reg = DynamicCordisRegistry::new();
        // Pre-seed "demo-1" so mint_plugin_id must skip it and return "demo-2".
        reg.add(DynamicCordisPlugin {
            plugin_id: CordisDynamicPluginId::new("demo-1").unwrap(),
            session_id: sid("s1"),
            packages: Vec::new(),
            approved_client_packages: Default::default(),
            client_version_updates_approved: false,
            current_package_id: None,
            next_package_id: None,
            active_run: None,
            latest_run: None,
        })
        .unwrap();

        assert_eq!(reg.mint_plugin_id("demo").unwrap().as_str(), "demo-2");
        assert_eq!(reg.mint_plugin_id("demo").unwrap().as_str(), "demo-3");
        assert_eq!(reg.mint_package_id().unwrap().as_str(), "pkg-1");
        assert_eq!(reg.mint_package_id().unwrap().as_str(), "pkg-2");
        assert_eq!(reg.mint_plugin_run_id().unwrap().as_str(), "run-1");
        assert_eq!(
            reg.mint_approval_request_id().unwrap().as_str(),
            "approval-1"
        );
    }

    #[test]
    fn mint_plugin_id_validates_prefix_and_checked_overflow() {
        let mut reg = DynamicCordisRegistry::new();
        for bad in ["", "-abc", "abc-", "Abc", "a_b", "a b", "中文", "a/b"] {
            assert!(
                reg.mint_plugin_id(bad).is_err(),
                "expected invalid prefix {bad:?} to fail"
            );
        }
        assert!(reg.mint_plugin_id(&"a".repeat(MAX_PREFIX_BYTES + 1)).is_err());
        assert!(reg.mint_plugin_id("my-plugin-2").is_ok());

        reg.set_counters_for_test(u64::MAX, u64::MAX, u64::MAX, u64::MAX);
        assert_eq!(
            reg.mint_plugin_id("ok").unwrap_err().code,
            "EXT_COUNTER_OVERFLOW"
        );
        assert_eq!(
            reg.mint_package_id().unwrap_err().code,
            "EXT_COUNTER_OVERFLOW"
        );
        assert_eq!(
            reg.mint_plugin_run_id().unwrap_err().code,
            "EXT_COUNTER_OVERFLOW"
        );
        assert_eq!(
            reg.mint_approval_request_id().unwrap_err().code,
            "EXT_COUNTER_OVERFLOW"
        );
    }

    // --- Registry define / immutability / cross-session / caps ---------------

    #[test]
    fn define_new_and_existing_preserves_immutable_version_order() {
        let mut reg = DynamicCordisRegistry::new();
        let r1 = reg
            .define(DynamicCordisDefineRequest {
                session_id: sid("sess-a"),
                plugin: DynamicCordisDefineTarget::New {
                    id_prefix: "note".to_owned(),
                },
                name: "  Notes v1  ".to_owned(),
                purpose: "  Keep notes  ".to_owned(),
                code: DynamicCordisCodeSource::host_only("return () => {}"),
            })
            .unwrap();
        assert_eq!(r1.plugin_id.as_str(), "note-1");
        assert_eq!(r1.package_id.as_str(), "pkg-1");
        assert_eq!(r1.name, "Notes v1");
        assert_eq!(r1.purpose, "Keep notes");
        assert!(r1.has_host_half);
        assert!(!r1.has_client_half);

        let r2 = reg
            .define(DynamicCordisDefineRequest {
                session_id: sid("sess-a"),
                plugin: DynamicCordisDefineTarget::Existing {
                    plugin_id: r1.plugin_id.clone(),
                },
                name: "Notes v2".to_owned(),
                purpose: "Add UI".to_owned(),
                code: DynamicCordisCodeSource::both("return () => {}", "export default {}"),
            })
            .unwrap();
        assert_eq!(r2.plugin_id, r1.plugin_id);
        assert_eq!(r2.package_id.as_str(), "pkg-2");
        assert!(r2.has_host_half && r2.has_client_half);

        let plugin = reg.get(&r1.plugin_id).unwrap();
        assert_eq!(plugin.packages.len(), 2);
        assert_eq!(plugin.packages[0].package_id, r1.package_id);
        assert_eq!(plugin.packages[0].name, "Notes v1");
        assert_eq!(plugin.packages[1].package_id, r2.package_id);
        assert_eq!(plugin.packages[1].name, "Notes v2");
    }

    #[test]
    fn define_rejects_cross_session_empty_no_code_and_oversize() {
        let mut reg = DynamicCordisRegistry::new();
        let r1 = define_new_host(&mut reg, "sess-a", "demo", "return () => {}");

        // Cross-session define on existing plugin rejected fail-closed.
        let err = reg
            .define(DynamicCordisDefineRequest {
                session_id: sid("sess-b"),
                plugin: DynamicCordisDefineTarget::Existing {
                    plugin_id: r1.plugin_id.clone(),
                },
                name: "Hijack".to_owned(),
                purpose: "Nope".to_owned(),
                code: DynamicCordisCodeSource::host_only("return () => {}"),
            })
            .unwrap_err();
        assert_eq!(err.code, "EXT_CROSS_SESSION_DENIED");

        // Empty name after trim.
        assert_eq!(
            reg.define(DynamicCordisDefineRequest {
                session_id: sid("sess-a"),
                plugin: DynamicCordisDefineTarget::New {
                    id_prefix: "bad".to_owned(),
                },
                name: "   \t\n ".to_owned(),
                purpose: "ok".to_owned(),
                code: DynamicCordisCodeSource::host_only("return 1"),
            })
            .unwrap_err()
            .code,
            "EXT_INVALID_DEFINE"
        );

        // Empty purpose after trim.
        assert_eq!(
            reg.define(DynamicCordisDefineRequest {
                session_id: sid("sess-a"),
                plugin: DynamicCordisDefineTarget::New {
                    id_prefix: "bad".to_owned(),
                },
                name: "ok".to_owned(),
                purpose: "   ".to_owned(),
                code: DynamicCordisCodeSource::host_only("return 1"),
            })
            .unwrap_err()
            .code,
            "EXT_INVALID_DEFINE"
        );

        // Neither host nor client code.
        assert_eq!(
            reg.define(DynamicCordisDefineRequest {
                session_id: sid("sess-a"),
                plugin: DynamicCordisDefineTarget::New {
                    id_prefix: "bad".to_owned(),
                },
                name: "ok".to_owned(),
                purpose: "ok".to_owned(),
                code: DynamicCordisCodeSource::default(),
            })
            .unwrap_err()
            .code,
            "EXT_INVALID_DEFINE"
        );

        // Whitespace-only code half rejected.
        assert_eq!(
            reg.define(DynamicCordisDefineRequest {
                session_id: sid("sess-a"),
                plugin: DynamicCordisDefineTarget::New {
                    id_prefix: "bad".to_owned(),
                },
                name: "ok".to_owned(),
                purpose: "ok".to_owned(),
                code: DynamicCordisCodeSource::client_only("   "),
            })
            .unwrap_err()
            .code,
            "EXT_INVALID_DEFINE"
        );

        // Oversize name, purpose, host_code, client_code rejected without leaking source!
        assert_eq!(
            reg.define(DynamicCordisDefineRequest {
                session_id: sid("sess-a"),
                plugin: DynamicCordisDefineTarget::New {
                    id_prefix: "big".to_owned(),
                },
                name: "x".repeat(MAX_PLUGIN_NAME_BYTES + 1),
                purpose: "ok".to_owned(),
                code: DynamicCordisCodeSource::host_only("return 1"),
            })
            .unwrap_err()
            .code,
            "EXT_LIMIT_EXCEEDED"
        );
        assert_eq!(
            reg.define(DynamicCordisDefineRequest {
                session_id: sid("sess-a"),
                plugin: DynamicCordisDefineTarget::New {
                    id_prefix: "big".to_owned(),
                },
                name: "ok".to_owned(),
                purpose: "x".repeat(MAX_PLUGIN_PURPOSE_BYTES + 1),
                code: DynamicCordisCodeSource::host_only("return 1"),
            })
            .unwrap_err()
            .code,
            "EXT_LIMIT_EXCEEDED"
        );
        let secret_marker = "TOP_SECRET_SOURCE_PAYLOAD_XYZ";
        let huge_code = format!("{secret_marker}{}", "a".repeat(MAX_CODE_HALF_BYTES));
        let err = reg
            .define(DynamicCordisDefineRequest {
                session_id: sid("sess-a"),
                plugin: DynamicCordisDefineTarget::New {
                    id_prefix: "big".to_owned(),
                },
                name: "ok".to_owned(),
                purpose: "ok".to_owned(),
                code: DynamicCordisCodeSource::host_only(huge_code),
            })
            .unwrap_err();
        assert_eq!(err.code, "EXT_LIMIT_EXCEEDED");
        assert!(!err.to_string().contains(secret_marker));
        assert!(!format!("{err:?}").contains(secret_marker));
    }

    #[test]
    fn define_enforces_package_cap_per_plugin() {
        let mut reg = DynamicCordisRegistry::new();
        let first = define_new_host(&mut reg, "s1", "cap", "return 1");
        for _ in 1..MAX_PACKAGES_PER_PLUGIN {
            reg.define(DynamicCordisDefineRequest {
                session_id: sid("s1"),
                plugin: DynamicCordisDefineTarget::Existing {
                    plugin_id: first.plugin_id.clone(),
                },
                name: "v".to_owned(),
                purpose: "p".to_owned(),
                code: DynamicCordisCodeSource::host_only("return 1"),
            })
            .unwrap();
        }
        let err = reg
            .define(DynamicCordisDefineRequest {
                session_id: sid("s1"),
                plugin: DynamicCordisDefineTarget::Existing {
                    plugin_id: first.plugin_id,
                },
                name: "overflow".to_owned(),
                purpose: "p".to_owned(),
                code: DynamicCordisCodeSource::host_only("return 1"),
            })
            .unwrap_err();
        assert_eq!(err.code, "EXT_LIMIT_EXCEEDED");
    }

    #[test]
    fn projections_and_debug_never_leak_source_code() {
        let mut reg = DynamicCordisRegistry::new();
        let host_secret = "HOST_SECRET_BODY_9911";
        let client_secret = "CLIENT_SECRET_BODY_8822";
        let req = DynamicCordisDefineRequest {
            session_id: sid("sess-1"),
            plugin: DynamicCordisDefineTarget::New {
                id_prefix: "sec".to_owned(),
            },
            name: "SecretPlugin".to_owned(),
            purpose: "Check redaction".to_owned(),
            code: DynamicCordisCodeSource::both(host_secret, client_secret),
        };
        let req_dbg = format!("{req:?}");
        assert!(!req_dbg.contains(host_secret));
        assert!(!req_dbg.contains(client_secret));
        assert!(req_dbg.contains("has_host: true"));
        assert!(req_dbg.contains("has_client: true"));

        let receipt = reg.define(req).unwrap();
        let plugin_dbg = format!("{:?}", reg.get(&receipt.plugin_id).unwrap());
        assert!(!plugin_dbg.contains(host_secret));
        assert!(!plugin_dbg.contains(client_secret));

        let reg_dbg = format!("{reg:?}");
        assert!(!reg_dbg.contains(host_secret));
        assert!(!reg_dbg.contains(client_secret));

        // Source-free projections have no source fields at all.
        let reference = reg.reference(&sid("sess-1"), &receipt.plugin_id, None).unwrap();
        assert_eq!(reference.package_id, receipt.package_id);
        let inspection = reg.inspection(&sid("sess-1"), &receipt.plugin_id).unwrap();
        assert_eq!(inspection.packages.len(), 1);
        assert!(inspection.packages[0].has_host_half);
        assert!(inspection.packages[0].has_client_half);

        // Explicit package_inspection returns source, yet its Debug STILL redacts it!
        let pkg_insp = reg
            .package_inspection(&sid("sess-1"), &receipt.plugin_id, &receipt.package_id)
            .unwrap();
        assert_eq!(pkg_insp.code.host.as_deref(), Some(host_secret));
        assert_eq!(pkg_insp.code.client.as_deref(), Some(client_secret));
        let pkg_dbg = format!("{pkg_insp:?}");
        assert!(!pkg_dbg.contains(host_secret));
        assert!(!pkg_dbg.contains(client_secret));
        assert!(pkg_dbg.contains(&format!("host_bytes: {}", host_secret.len())));
        assert!(pkg_dbg.contains(&format!("client_bytes: {}", client_secret.len())));

        // Cross-session projections rejected fail-closed.
        assert_eq!(
            reg.reference(&sid("other"), &receipt.plugin_id, None)
                .unwrap_err()
                .code,
            "EXT_CROSS_SESSION_DENIED"
        );
        assert_eq!(
            reg.package_inspection(&sid("other"), &receipt.plugin_id, &receipt.package_id)
                .unwrap_err()
                .code,
            "EXT_CROSS_SESSION_DENIED"
        );
    }

    #[test]
    fn approval_semantics_host_only_client_individual_and_future_updates() {
        let mut reg = DynamicCordisRegistry::new();
        let host_only = define_new_host(&mut reg, "s1", "host", "return () => {}");
        assert!(!reg
            .requires_approval(&host_only.plugin_id, &host_only.package_id)
            .unwrap());

        let v1 = reg
            .define(DynamicCordisDefineRequest {
                session_id: sid("s1"),
                plugin: DynamicCordisDefineTarget::New {
                    id_prefix: "ui".to_owned(),
                },
                name: "UI v1".to_owned(),
                purpose: "Render".to_owned(),
                code: DynamicCordisCodeSource::client_only("export default 1"),
            })
            .unwrap();
        let v2 = reg
            .define(DynamicCordisDefineRequest {
                session_id: sid("s1"),
                plugin: DynamicCordisDefineTarget::Existing {
                    plugin_id: v1.plugin_id.clone(),
                },
                name: "UI v2".to_owned(),
                purpose: "Render v2".to_owned(),
                code: DynamicCordisCodeSource::client_only("export default 2"),
            })
            .unwrap();

        // Unapproved client packages require approval.
        assert!(reg.requires_approval(&v1.plugin_id, &v1.package_id).unwrap());
        assert!(reg.requires_approval(&v1.plugin_id, &v2.package_id).unwrap());

        // Individual approval unlocks only v1, not v2.
        reg.approve_client_package(&sid("s1"), &v1.plugin_id, &v1.package_id, false)
            .unwrap();
        assert!(!reg.requires_approval(&v1.plugin_id, &v1.package_id).unwrap());
        assert!(reg.requires_approval(&v1.plugin_id, &v2.package_id).unwrap());

        // Approving future updates unlocks v2 and any future v3.
        reg.approve_client_package(&sid("s1"), &v1.plugin_id, &v2.package_id, true)
            .unwrap();
        assert!(!reg.requires_approval(&v1.plugin_id, &v2.package_id).unwrap());

        let v3 = reg
            .define(DynamicCordisDefineRequest {
                session_id: sid("s1"),
                plugin: DynamicCordisDefineTarget::Existing {
                    plugin_id: v1.plugin_id.clone(),
                },
                name: "UI v3".to_owned(),
                purpose: "Render v3".to_owned(),
                code: DynamicCordisCodeSource::both("return () => {}", "export default 3"),
            })
            .unwrap();
        assert!(!reg.requires_approval(&v1.plugin_id, &v3.package_id).unwrap());
    }

    #[test]
    fn current_next_pointers_reference_precedence_and_run_mode_validation() {
        let mut reg = DynamicCordisRegistry::new();
        let v1 = define_new_host(&mut reg, "s1", "ptr", "return 1");
        let v2 = reg
            .define(DynamicCordisDefineRequest {
                session_id: sid("s1"),
                plugin: DynamicCordisDefineTarget::Existing {
                    plugin_id: v1.plugin_id.clone(),
                },
                name: "v2".to_owned(),
                purpose: "v2".to_owned(),
                code: DynamicCordisCodeSource::host_only("return 2"),
            })
            .unwrap();
        let bogus_pkg = CordisDynamicPackageId::new("pkg-999").unwrap();

        // Existence validation rejects unknown package IDs.
        assert_eq!(
            reg.mark_current(&sid("s1"), &v1.plugin_id, &bogus_pkg)
                .unwrap_err()
                .code,
            "EXT_PACKAGE_NOT_FOUND"
        );
        assert_eq!(
            reg.mark_next(&sid("s1"), &v1.plugin_id, &bogus_pkg)
                .unwrap_err()
                .code,
            "EXT_PACKAGE_NOT_FOUND"
        );

        // Before current is set, mode "update" is invalid; "run" is valid.
        assert_eq!(
            reg.validate_run_mode(&sid("s1"), &v1.plugin_id, &v1.package_id, CordisDynamicRunMode::Update)
                .unwrap_err()
                .0,
            DynamicCordisRunFailureReason::InvalidMode
        );
        assert!(reg
            .validate_run_mode(&sid("s1"), &v1.plugin_id, &v1.package_id, CordisDynamicRunMode::Run)
            .is_ok());

        // Reference without current/next selects latest (v2).
        assert_eq!(
            reg.reference(&sid("s1"), &v1.plugin_id, None).unwrap().package_id,
            v2.package_id
        );

        // Mark v1 current -> reference selects v1; mode "run" on v2 invalid, "update" on v2 valid.
        reg.mark_current(&sid("s1"), &v1.plugin_id, &v1.package_id)
            .unwrap();
        assert_eq!(
            reg.reference(&sid("s1"), &v1.plugin_id, None).unwrap().package_id,
            v1.package_id
        );
        assert_eq!(
            reg.validate_run_mode(&sid("s1"), &v1.plugin_id, &v2.package_id, CordisDynamicRunMode::Run)
                .unwrap_err()
                .0,
            DynamicCordisRunFailureReason::InvalidMode
        );
        assert!(reg
            .validate_run_mode(&sid("s1"), &v1.plugin_id, &v2.package_id, CordisDynamicRunMode::Update)
            .is_ok());

        // Mark v2 next -> reference selects next (v2); clear_next reverts reference to current (v1).
        reg.mark_next(&sid("s1"), &v1.plugin_id, &v2.package_id).unwrap();
        assert_eq!(
            reg.reference(&sid("s1"), &v1.plugin_id, None).unwrap().package_id,
            v2.package_id
        );
        reg.clear_next(&sid("s1"), &v1.plugin_id).unwrap();
        assert_eq!(
            reg.reference(&sid("s1"), &v1.plugin_id, None).unwrap().package_id,
            v1.package_id
        );
    }

    #[test]
    fn pending_approval_requests_first_claim_wins_and_undefine_cleans_up() {
        let mut reg = DynamicCordisRegistry::new();
        let r = define_new_host(&mut reg, "s1", "appr", "return 1");
        let req_id = reg.mint_approval_request_id().unwrap();
        let run_id = reg.mint_plugin_run_id().unwrap();
        let pending = DynamicCordisPendingRequest {
            agent_id: sid("s1"),
            plugin_id: r.plugin_id.clone(),
            package_id: r.package_id.clone(),
            plugin_run_id: run_id.clone(),
            mode: CordisDynamicRunMode::Run,
            requires_approval: true,
        };
        reg.arm_request(req_id.clone(), pending.clone()).unwrap();
        // Duplicate arm rejected fail-closed.
        assert_eq!(
            reg.arm_request(req_id.clone(), pending.clone())
                .unwrap_err()
                .code,
            "EXT_DUPLICATE_REQUEST"
        );
        assert_eq!(reg.peek_request(&req_id), Some(&pending));
        assert_eq!(reg.pending_request_for(&r.plugin_id), Some(&req_id));

        // First claim wins, second returns None.
        assert_eq!(reg.claim_request(&req_id), Some(pending.clone()));
        assert_eq!(reg.claim_request(&req_id), None);
        assert_eq!(reg.pending_request_for(&r.plugin_id), None);

        // Re-arm and test undefine cross-session rejection + running cleanup.
        let req2 = reg.mint_approval_request_id().unwrap();
        reg.arm_request(req2.clone(), pending).unwrap();
        reg.set_active_run(
            &sid("s1"),
            &r.plugin_id,
            DynamicCordisActiveRunRef {
                plugin_run_id: run_id,
                package_id: r.package_id.clone(),
            },
        )
        .unwrap();

        // Cross-session undefine fails closed as PluginMissing and leaves plugin intact.
        match reg.undefine(&sid("s2"), &r.plugin_id) {
            DynamicCordisUndefineReceipt::Err { reason, .. } => {
                assert_eq!(reason, DynamicCordisUndefineFailureReason::PluginMissing);
            }
            other => panic!("expected PluginMissing, got {other:?}"),
        }
        assert!(reg.get(&r.plugin_id).is_some());

        // Owning session undefine succeeds with was_running=true and disarms pending approval.
        assert_eq!(
            reg.undefine(&sid("s1"), &r.plugin_id),
            DynamicCordisUndefineReceipt::Ok { was_running: true }
        );
        assert!(reg.get(&r.plugin_id).is_none());
        assert!(reg.peek_request(&req2).is_none());

        // Second undefine reports PluginMissing.
        assert!(matches!(
            reg.undefine(&sid("s1"), &r.plugin_id),
            DynamicCordisUndefineReceipt::Err {
                reason: DynamicCordisUndefineFailureReason::PluginMissing,
                ..
            }
        ));
    }

    #[test]
    fn registry_all_and_of_session_preserve_creation_order() {
        let mut reg = DynamicCordisRegistry::new();
        let a = define_new_host(&mut reg, "s1", "zeta", "return 1");
        let b = define_new_host(&mut reg, "s2", "alpha", "return 2");
        let c = define_new_host(&mut reg, "s1", "beta", "return 3");

        let all_ids: Vec<&str> = reg.all().iter().map(|p| p.plugin_id.as_str()).collect();
        assert_eq!(
            all_ids,
            vec![a.plugin_id.as_str(), b.plugin_id.as_str(), c.plugin_id.as_str()]
        );

        let s1_ids: Vec<&str> = reg
            .of_session(&sid("s1"))
            .iter()
            .map(|p| p.plugin_id.as_str())
            .collect();
        assert_eq!(s1_ids, vec![a.plugin_id.as_str(), c.plugin_id.as_str()]);
        assert_eq!(reg.inventory().len(), 3);
    }

    // --- Lifecycle State Machine ---------------------------------------------

    #[test]
    fn lifecycle_awaiting_approval_cannot_jump_to_running_directly() {
        let pid = CordisDynamicPluginId::new("ui-1").unwrap();
        let pkg = CordisDynamicPackageId::new("pkg-1").unwrap();
        let run = CordisDynamicPluginRunId::new("run-1").unwrap();
        let req = ApprovalRequestId::new("approval-1").unwrap();

        let mut m = RunAttemptMachine::start(
            pid,
            pkg,
            run,
            CordisDynamicRunMode::Run,
            true,
            true,
            true,
            Some(req),
        )
        .unwrap();
        assert_eq!(m.status(), CordisRunStatus::AwaitingApproval);

        // Illegal jumps before approve() MUST fail closed (Invariant #2).
        assert_eq!(
            m.complete_host_start(vec![]).unwrap_err().code,
            "EXT_ILLEGAL_TRANSITION"
        );
        assert_eq!(
            m.complete_client_start(vec![]).unwrap_err().code,
            "EXT_ILLEGAL_TRANSITION"
        );
        assert_eq!(
            m.update_waiting(Some(vec![]), None).unwrap_err().code,
            "EXT_ILLEGAL_TRANSITION"
        );
        assert_eq!(
            m.fail(DiagnosticPhase::HostLoad, "boom", None)
                .unwrap_err()
                .code,
            "EXT_ILLEGAL_TRANSITION"
        );
        assert_eq!(m.status(), CordisRunStatus::AwaitingApproval);

        // Legal sequence: approve -> starting-host -> client-pending -> running.
        assert_eq!(m.approve().unwrap(), CordisRunStatus::StartingHost);
        assert_eq!(
            m.complete_host_start(vec![]).unwrap(),
            CordisRunStatus::ClientPending
        );
        assert_eq!(m.attempt().host.status, HalfStatus::Running);
        assert_eq!(
            m.complete_client_start(vec![]).unwrap(),
            CordisRunStatus::Running
        );
        assert_eq!(m.attempt().client.status, HalfStatus::Running);
        assert!(m.attempt().approval_request_id.is_none());
    }

    #[test]
    fn lifecycle_client_only_and_host_only_and_waiting_transitions() {
        let pid = CordisDynamicPluginId::new("p-1").unwrap();
        let pkg = CordisDynamicPackageId::new("pkg-1").unwrap();
        let run = CordisDynamicPluginRunId::new("run-1").unwrap();
        let req = ApprovalRequestId::new("approval-1").unwrap();

        // Client-only with approval: awaiting-approval -> approve -> client-pending -> waiting <-> running.
        let mut c = RunAttemptMachine::start(
            pid.clone(),
            pkg.clone(),
            run.clone(),
            CordisDynamicRunMode::Run,
            false,
            true,
            true,
            Some(req),
        )
        .unwrap();
        assert_eq!(c.attempt().host.status, HalfStatus::Absent);
        assert_eq!(c.approve().unwrap(), CordisRunStatus::ClientPending);
        assert_eq!(
            c.complete_client_start(vec!["svcA".to_owned()]).unwrap(),
            CordisRunStatus::Waiting
        );
        assert_eq!(c.attempt().client.waiting_for, vec!["svcA"]);

        // Updating absent host half is rejected fail-closed.
        assert_eq!(
            c.update_waiting(Some(vec![]), None).unwrap_err().code,
            "EXT_ABSENT_HALF"
        );
        // Clearing client waiting transitions Waiting -> Running and back.
        assert_eq!(
            c.update_waiting(None, Some(vec![])).unwrap(),
            CordisRunStatus::Running
        );
        assert_eq!(
            c.update_waiting(None, Some(vec!["svcB".to_owned()])).unwrap(),
            CordisRunStatus::Waiting
        );

        // Host-only starts directly in StartingHost and transitions to Running/Waiting.
        let mut h = RunAttemptMachine::start(
            pid,
            pkg,
            run,
            CordisDynamicRunMode::Run,
            true,
            false,
            false,
            None,
        )
        .unwrap();
        assert_eq!(h.status(), CordisRunStatus::StartingHost);
        assert_eq!(h.attempt().client.status, HalfStatus::Absent);
        assert_eq!(
            h.complete_host_start(vec!["tools".to_owned()]).unwrap(),
            CordisRunStatus::Waiting
        );
        assert_eq!(
            h.update_waiting(Some(vec![]), None).unwrap(),
            CordisRunStatus::Running
        );
    }

    #[test]
    fn lifecycle_invalid_starts_and_terminal_states_reject_all_outgoing() {
        let pid = CordisDynamicPluginId::new("p-1").unwrap();
        let pkg = CordisDynamicPackageId::new("pkg-1").unwrap();
        let run = CordisDynamicPluginRunId::new("run-1").unwrap();
        let req = ApprovalRequestId::new("approval-1").unwrap();

        // Neither half present.
        assert!(RunAttemptMachine::start(
            pid.clone(),
            pkg.clone(),
            run.clone(),
            CordisDynamicRunMode::Run,
            false,
            false,
            false,
            None,
        )
        .is_err());

        // Host-only cannot require client approval.
        assert!(RunAttemptMachine::start(
            pid.clone(),
            pkg.clone(),
            run.clone(),
            CordisDynamicRunMode::Run,
            true,
            false,
            true,
            Some(req.clone()),
        )
        .is_err());

        // Approval required without request ID.
        assert!(RunAttemptMachine::start(
            pid.clone(),
            pkg.clone(),
            run.clone(),
            CordisDynamicRunMode::Run,
            false,
            true,
            true,
            None,
        )
        .is_err());

        // Rejected is terminal.
        let mut m_rej = RunAttemptMachine::start(
            pid.clone(),
            pkg.clone(),
            run.clone(),
            CordisDynamicRunMode::Run,
            false,
            true,
            true,
            Some(req),
        )
        .unwrap();
        m_rej.reject("user declined").unwrap();
        assert!(m_rej.is_terminal());
        assert_eq!(m_rej.status(), CordisRunStatus::Rejected);
        assert!(m_rej.approve().is_err());
        assert!(m_rej.cancel("late").is_err());
        assert!(m_rej.stop().is_err());
        assert!(m_rej.fail(DiagnosticPhase::Approval, "x", None).is_err());

        // Stopped is terminal and marks non-absent halves stopped.
        let mut m_stop = RunAttemptMachine::start(
            pid.clone(),
            pkg.clone(),
            run.clone(),
            CordisDynamicRunMode::Run,
            true,
            true,
            false,
            None,
        )
        .unwrap();
        m_stop.stop().unwrap();
        assert!(m_stop.is_terminal());
        assert_eq!(m_stop.attempt().host.status, HalfStatus::Stopped);
        assert_eq!(m_stop.attempt().client.status, HalfStatus::Stopped);
        assert!(m_stop.stop().is_err());
        assert!(m_stop.complete_host_start(vec![]).is_err());

        // Cancelled is terminal.
        let mut m_cancel = RunAttemptMachine::start(
            pid.clone(),
            pkg.clone(),
            run.clone(),
            CordisDynamicRunMode::Run,
            true,
            false,
            false,
            None,
        )
        .unwrap();
        m_cancel.cancel("aborted").unwrap();
        assert!(m_cancel.is_terminal());
        assert!(m_cancel.stop().is_err());

        // Failed is terminal and rejects mismatched half phase.
        let mut m_fail = RunAttemptMachine::start(
            pid,
            pkg,
            run,
            CordisDynamicRunMode::Run,
            true,
            false,
            false,
            None,
        )
        .unwrap();
        assert_eq!(
            m_fail
                .fail(DiagnosticPhase::ClientLoad, "wrong", None)
                .unwrap_err()
                .code,
            "EXT_PHASE_HALF_MISMATCH"
        );
        m_fail
            .fail(DiagnosticPhase::HostLoad, "syntax error", Some("stack".to_owned()))
            .unwrap();
        assert!(m_fail.is_terminal());
        assert_eq!(m_fail.attempt().host.status, HalfStatus::Failed);
        assert!(m_fail.stop().is_err());
    }

    #[test]
    fn missing_services_preserves_declaration_order_and_already_registered_hint() {
        let inject = vec![
            "zeta".to_owned(),
            "alpha".to_owned(),
            "mid".to_owned(),
            "beta".to_owned(),
        ];
        let missing = missing_services(&inject, |name| name == "alpha" || name == "beta");
        assert_eq!(missing, vec!["zeta", "mid"]);

        let augmented = augment_already_registered_error("tool \"foo\" is already registered");
        assert!(augmented.starts_with("tool \"foo\" is already registered — to REPLACE"));
        assert!(augmented.contains("Cordis panel"));

        let unchanged = augment_already_registered_error("unexpected syntax error");
        assert_eq!(unchanged, "unexpected syntax error");
    }

    // --- Inspect Registry, Sync Atomicity, Query Routing, Pending Queries ----

    #[test]
    fn inspect_manifest_validation_rejects_empty_duplicates_and_caps() {
        assert!(validate_manifest(&sample_provider("", &["m"])).is_err());
        assert!(validate_manifest(&sample_provider("   ", &["m"])).is_err());

        let mut no_desc = sample_provider("P", &["m"]);
        no_desc.description = "  ".to_owned();
        assert!(validate_manifest(&no_desc).is_err());

        assert!(validate_manifest(&sample_provider("P", &[""])).is_err());
        assert_eq!(
            validate_manifest(&sample_provider("P", &["m1", "m1"]))
                .unwrap_err()
                .code,
            "EXT_DUPLICATE_METHOD"
        );

        let mut empty_method_desc = sample_provider("P", &["m1"]);
        empty_method_desc.methods[0].description = "".to_owned();
        assert!(validate_manifest(&empty_method_desc).is_err());

        let mut empty_schema = sample_provider("P", &["m1"]);
        empty_schema.methods[0].input_schema = "   ".to_owned();
        assert!(validate_manifest(&empty_schema).is_err());

        let many_methods: Vec<CordisInspectMethodManifest> = (0..=MAX_METHODS_PER_PROVIDER)
            .map(|i| sample_method(&format!("m{i}")))
            .collect();
        let over_cap = CordisInspectProviderManifest {
            id: "Huge".to_owned(),
            description: "Too many".to_owned(),
            methods: many_methods,
        };
        assert_eq!(
            validate_manifest(&over_cap).unwrap_err().code,
            "EXT_LIMIT_EXCEEDED"
        );
    }

    #[test]
    fn inspect_host_registration_token_and_atomic_client_sync_and_list_order() {
        let mut reg = CordisInspectRegistry::new();
        let tok1 = reg.register_host(sample_provider("Service", &["list"])).unwrap();
        // Duplicate host provider rejected.
        assert_eq!(
            reg.register_host(sample_provider("Service", &["list"]))
                .unwrap_err()
                .code,
            "EXT_DUPLICATE_PROVIDER"
        );
        let _tok2 = reg.register_host(sample_provider("Event", &["list"])).unwrap();

        // Unregister Service with tok1, re-register with tok3; stale tok1 must NOT remove tok3.
        assert!(reg.unregister_host("Service", tok1));
        assert!(!reg.unregister_host("Service", tok1));
        let tok3 = reg
            .register_host(sample_provider("Service", &["listV2"]))
            .unwrap();
        assert!(!reg.unregister_host("Service", tok1));
        assert!(reg
            .resolve_method(CordisInspectPlatform::Host, "Service", "listV2")
            .is_ok());
        assert!(reg.unregister_host("Service", tok3));
        let _ = reg
            .register_host(sample_provider("Service", &["list"]))
            .unwrap();

        // Initial Client sync succeeds.
        reg.sync_client_manifest(vec![sample_provider("Slot", &["listSlots"])])
            .unwrap();

        // Atomic failure on duplicate Client provider leaves old manifest intact!
        let err = reg
            .sync_client_manifest(vec![
                sample_provider("NewProv", &["a"]),
                sample_provider("NewProv", &["b"]),
            ])
            .unwrap_err();
        assert_eq!(err.code, "EXT_DUPLICATE_PROVIDER");
        assert!(reg
            .resolve_method(CordisInspectPlatform::Client, "Slot", "listSlots")
            .is_ok());
        assert!(reg
            .resolve_method(CordisInspectPlatform::Client, "NewProv", "a")
            .is_err());

        // list() returns Host providers first, then Client providers.
        let listed = reg.list();
        assert_eq!(listed.len(), 3);
        assert_eq!(listed[0].platform, CordisInspectPlatform::Host);
        assert_eq!(listed[0].id, "Event");
        assert_eq!(listed[1].platform, CordisInspectPlatform::Host);
        assert_eq!(listed[1].id, "Service");
        assert_eq!(listed[2].platform, CordisInspectPlatform::Client);
        assert_eq!(listed[2].id, "Slot");
    }

    #[test]
    fn inspect_query_routing_and_injected_input_validation() {
        let mut reg = CordisInspectRegistry::new();
        reg.register_host(sample_provider("Config", &["listConfigs"]))
            .unwrap();

        assert_eq!(
            reg.resolve_method(CordisInspectPlatform::Host, "Missing", "x")
                .unwrap_err()
                .code,
            InspectErrorCode::InspectProviderNotFound
        );
        assert_eq!(
            reg.resolve_method(CordisInspectPlatform::Host, "Config", "nope")
                .unwrap_err()
                .code,
            InspectErrorCode::InspectMethodNotFound
        );

        let err = reg
            .validate_query_input(
                CordisInspectPlatform::Host,
                "Config",
                "listConfigs",
                Some(r#"{"limit":999}"#),
                |_method, _input| vec!["limit out of range".to_owned()],
            )
            .unwrap_err();
        assert_eq!(err.code, InspectErrorCode::InspectInvalidInput);
        assert!(err.message.contains("limit out of range"));

        let oversized = "x".repeat(MAX_INSPECT_INPUT_BYTES + 1);
        assert_eq!(
            reg.validate_query_input(
                CordisInspectPlatform::Host,
                "Config",
                "listConfigs",
                Some(&oversized),
                |_, _| Vec::new(),
            )
            .unwrap_err()
            .code,
            InspectErrorCode::InspectInvalidInput
        );
    }

    #[test]
    fn pending_client_query_settle_idempotence_wrong_session_and_first_failure_retention() {
        let mut reg = CordisInspectRegistry::new();
        reg.sync_client_manifest(vec![sample_provider("Slot", &["listSlots"])])
            .unwrap();

        let req = reg
            .begin_client_query(sid("sess-1"), "Slot", "listSlots", None, |_, _| Vec::new())
            .unwrap();
        assert_eq!(req.request_id.as_str(), "inspect-1");
        assert!(reg.is_pending(&req.request_id));
        assert_eq!(reg.pending_count(), 1);

        // Wrong session is rejected without modifying state.
        let (ack, settled) = reg.resolve_client_query(
            &sid("sess-wrong"),
            &req.request_id,
            CordisInspectQueryResolution::Ok {
                data: r#"{"ok":true}"#.to_owned(),
            },
            |_, _| Vec::new(),
        );
        assert!(!ack.accepted);
        assert!(settled.is_none());
        assert!(reg.is_pending(&req.request_id));

        // First failure is retained, accepted=false, query stays pending.
        let (ack, settled) = reg.resolve_client_query(
            &sid("sess-1"),
            &req.request_id,
            CordisInspectQueryResolution::Err {
                reason: CordisInspectQueryFailureReason::ProviderError,
                message: "page 1 crashed".to_owned(),
            },
            |_, _| Vec::new(),
        );
        assert!(!ack.accepted);
        assert!(settled.is_none());
        assert!(reg.is_pending(&req.request_id));
        assert_eq!(
            reg.retained_failure(&req.request_id),
            Some("provider-error: page 1 crashed")
        );

        // Second failure does NOT overwrite the first failure diagnostic.
        let (ack, _) = reg.resolve_client_query(
            &sid("sess-1"),
            &req.request_id,
            CordisInspectQueryResolution::Err {
                reason: CordisInspectQueryFailureReason::MethodMissing,
                message: "page 2 missing".to_owned(),
            },
            |_, _| Vec::new(),
        );
        assert!(!ack.accepted);
        assert_eq!(
            reg.retained_failure(&req.request_id),
            Some("provider-error: page 1 crashed")
        );

        // Invalid output fails output_validator -> accepted=false, query stays pending.
        let (ack, _) = reg.resolve_client_query(
            &sid("sess-1"),
            &req.request_id,
            CordisInspectQueryResolution::Ok {
                data: "bad".to_owned(),
            },
            |_, _| vec!["expected object".to_owned()],
        );
        assert!(!ack.accepted);
        assert!(reg.is_pending(&req.request_id));

        // Another page delivers a valid success -> settles once with accepted=true!
        let (ack, settled) = reg.resolve_client_query(
            &sid("sess-1"),
            &req.request_id,
            CordisInspectQueryResolution::Ok {
                data: r#"{"slots":[]}"#.to_owned(),
            },
            |_, _| Vec::new(),
        );
        assert!(ack.accepted);
        assert_eq!(
            settled,
            Some(CordisInspectQueryResolution::Ok {
                data: r#"{"slots":[]}"#.to_owned()
            })
        );
        assert!(!reg.is_pending(&req.request_id));

        // Duplicate / late answer after settlement -> accepted=false.
        let (ack, settled) = reg.resolve_client_query(
            &sid("sess-1"),
            &req.request_id,
            CordisInspectQueryResolution::Ok {
                data: r#"{"slots":[]}"#.to_owned(),
            },
            |_, _| Vec::new(),
        );
        assert!(!ack.accepted);
        assert!(settled.is_none());
    }

    #[test]
    fn pending_client_query_timeout_cancel_dispose_and_counter_overflow() {
        let mut reg = CordisInspectRegistry::new();
        reg.sync_client_manifest(vec![sample_provider("Slot", &["listSlots"])])
            .unwrap();

        // Timeout with retained failure vs without failure.
        let q1 = reg
            .begin_client_query(sid("s1"), "Slot", "listSlots", None, |_, _| Vec::new())
            .unwrap();
        let _ = reg.resolve_client_query(
            &sid("s1"),
            &q1.request_id,
            CordisInspectQueryResolution::Err {
                reason: CordisInspectQueryFailureReason::ProviderError,
                message: "first err".to_owned(),
            },
            |_, _| Vec::new(),
        );
        assert!(reg.timeout_client_query(&q1.request_id, 9_999, 10_000).is_none());
        let timed_out = reg
            .timeout_client_query(&q1.request_id, 10_000, 10_000)
            .unwrap();
        match &timed_out {
            CordisInspectQueryResolution::Err { reason, message } => {
                assert_eq!(*reason, CordisInspectQueryFailureReason::ProviderError);
                assert!(message.contains("Client failure: provider-error: first err"));
            }
            other => panic!("expected ProviderError, got {other:?}"),
        }
        let inspect_err =
            settled_failure_to_inspect_error("Slot", "listSlots", &timed_out).unwrap();
        assert_eq!(inspect_err.code, InspectErrorCode::InspectTimeout);

        // Cancel query.
        let q2 = reg
            .begin_client_query(sid("s1"), "Slot", "listSlots", None, |_, _| Vec::new())
            .unwrap();
        let cancelled = reg.cancel_client_query(&q2.request_id).unwrap();
        let cancel_err =
            settled_failure_to_inspect_error("Slot", "listSlots", &cancelled).unwrap();
        assert_eq!(cancel_err.code, InspectErrorCode::InspectClientUnavailable);
        assert!(reg.cancel_client_query(&q2.request_id).is_none());

        // Dispose settles all remaining pending queries as cancelled.
        let q3 = reg
            .begin_client_query(sid("s1"), "Slot", "listSlots", None, |_, _| Vec::new())
            .unwrap();
        let q4 = reg
            .begin_client_query(sid("s1"), "Slot", "listSlots", None, |_, _| Vec::new())
            .unwrap();
        let disposed = reg.dispose_all();
        assert_eq!(disposed.len(), 2);
        assert_eq!(disposed[0].0, q3.request_id);
        assert_eq!(disposed[1].0, q4.request_id);
        assert_eq!(reg.pending_count(), 0);

        // Counter overflow fails closed.
        reg.set_next_request_for_test(u64::MAX);
        assert_eq!(
            reg.begin_client_query(sid("s1"), "Slot", "listSlots", None, |_, _| Vec::new())
                .unwrap_err()
                .code,
            InspectErrorCode::InspectFailed
        );
    }

    // --- inspect-config & inspect-providers ----------------------------------

    #[test]
    fn config_query_parsing_bounds_and_checked_pagination() {
        let defaults = parse_config_query(&RawConfigQueryInput::default()).unwrap();
        assert_eq!(defaults.offset, 0);
        assert_eq!(defaults.limit, DEFAULT_CONFIG_LIST_LIMIT);
        assert!(defaults.entry.is_none());
        assert!(defaults.name.is_none());

        // Reject empty entry/name, negative offset, out-of-range limits.
        assert!(parse_config_query(&RawConfigQueryInput {
            entry: Some(String::new()),
            ..Default::default()
        })
        .is_err());
        assert!(parse_config_query(&RawConfigQueryInput {
            name: Some(String::new()),
            ..Default::default()
        })
        .is_err());
        assert!(parse_config_query(&RawConfigQueryInput {
            offset: Some(-1),
            ..Default::default()
        })
        .is_err());
        assert!(parse_config_query(&RawConfigQueryInput {
            limit: Some(0),
            ..Default::default()
        })
        .is_err());
        assert!(parse_config_query(&RawConfigQueryInput {
            limit: Some(101),
            ..Default::default()
        })
        .is_err());

        // Accept boundary limits 1 and 100.
        assert_eq!(
            parse_config_query(&RawConfigQueryInput {
                limit: Some(1),
                ..Default::default()
            })
            .unwrap()
            .limit,
            1
        );
        assert_eq!(
            parse_config_query(&RawConfigQueryInput {
                limit: Some(100),
                ..Default::default()
            })
            .unwrap()
            .limit,
            100
        );

        // Pagination slices cleanly and checks offset + limit overflow.
        let items: Vec<usize> = (0..5).collect();
        let p1 = paginate_config_entries(&items, 0, 2).unwrap();
        assert_eq!(p1.entries, vec![0, 1]);
        assert_eq!(p1.total, 5);
        assert_eq!(p1.next_offset, Some(2));

        let p3 = paginate_config_entries(&items, 4, 2).unwrap();
        assert_eq!(p3.entries, vec![4]);
        assert_eq!(p3.next_offset, None);

        let past = paginate_config_entries(&items, 10, 2).unwrap();
        assert!(past.entries.is_empty());
        assert_eq!(past.total, 5);
        assert_eq!(past.next_offset, None);

        assert_eq!(
            paginate_config_entries(&items, usize::MAX, 1)
                .unwrap_err()
                .code,
            "EXT_OFFSET_OVERFLOW"
        );
        assert_eq!(ConfigStatus::Schema.as_str(), "schema");
        assert_eq!(ConfigStatus::Absent.as_str(), "absent");
        assert_eq!(ConfigStatus::Unsupported.as_str(), "unsupported");
        assert_eq!(ConfigStatus::Tree.as_str(), "tree");
        assert_eq!(ConfigStatus::Inactive.as_str(), "inactive");
    }

    #[test]
    fn first_party_host_providers_and_read_exact_and_exact_input_schema() {
        let manifests = first_party_host_provider_manifests();
        assert_eq!(manifests.len(), 5);
        let pairs: Vec<(&str, &str)> = manifests
            .iter()
            .map(|p| (p.id.as_str(), p.methods[0].name.as_str()))
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("Service", "listService"),
                ("Event", "listEvents"),
                ("Config", "listConfigs"),
                ("Runtime", "getVersion"),
                ("Tool", "listTools"),
            ]
        );

        let mut reg = CordisInspectRegistry::new();
        for manifest in manifests {
            reg.register_host(manifest).unwrap();
        }
        assert_eq!(reg.list().len(), 5);

        let schema = exact_input_schema("service", "Exact \"Service\" key");
        assert!(schema.contains("\"service\""));
        assert!(schema.contains("\\\"Service\\\""));
        assert!(schema.contains("\"additionalProperties\":false"));

        assert_eq!(
            read_exact(Some(r#"{"service":"tools"}"#), "service"),
            Some("tools".to_owned())
        );
        assert_eq!(
            read_exact(
                Some(r#"{"other":[1,{"k":"v"}],"service":"café\n🚀"}"#),
                "service"
            ),
            Some("café\n🚀".to_owned())
        );
        assert_eq!(read_exact(Some(r#"{"service":123}"#), "service"), None);
        assert_eq!(read_exact(Some(r#"["service"]"#), "service"), None);
        assert_eq!(read_exact(None, "service"), None);
        assert_eq!(read_exact(Some("{malformed"), "service"), None);
    }

    // --- tool-cordis validation & presentation -------------------------------

    #[test]
    fn tool_cordis_args_validation_and_present_titles() {
        assert_eq!(CORDIS_INSPECT_TOOL_NAME, "cordis_inspect");
        assert!(CORDIS_INSPECT_TOOL_DESCRIPTION.contains("Read-only"));

        let dir = validate_cordis_inspect_args(&RawCordisInspectArgs::default()).unwrap();
        assert_eq!(dir, CordisInspectArgs::Directory);
        assert_eq!(present_inspect_call(&dir), "List Cordis Inspect Providers");
        let dir_view = present_inspect_call_view(&dir);
        assert_eq!(dir_view.card, "generic");
        assert_eq!(dir_view.kind, "read");

        let q = validate_cordis_inspect_args(&RawCordisInspectArgs {
            query: Some(RawCordisInspectQuery {
                platform: Some("host".to_owned()),
                provider: Some("Service".to_owned()),
                method: Some("listService".to_owned()),
                input: Some(r#"{"service":"tools"}"#.to_owned()),
                extra_fields: Vec::new(),
            }),
            extra_fields: Vec::new(),
        })
        .unwrap();
        assert_eq!(
            present_inspect_call(&q),
            "Query Cordis host Service.listService"
        );

        let client_q = validate_cordis_inspect_args(&RawCordisInspectArgs {
            query: Some(RawCordisInspectQuery {
                platform: Some("client".to_owned()),
                provider: Some("Slot".to_owned()),
                method: Some("listSlots".to_owned()),
                input: None,
                extra_fields: Vec::new(),
            }),
            extra_fields: Vec::new(),
        })
        .unwrap();
        assert_eq!(
            present_inspect_call(&client_q),
            "Query Cordis client Slot.listSlots"
        );

        // Missing required fields, bad platform, unknown extra fields all fail closed.
        assert_eq!(
            validate_cordis_inspect_args(&RawCordisInspectArgs {
                query: Some(RawCordisInspectQuery::default()),
                extra_fields: Vec::new(),
            })
            .unwrap_err()
            .code,
            "EXT_MISSING_FIELD"
        );
        assert_eq!(
            validate_cordis_inspect_args(&RawCordisInspectArgs {
                query: Some(RawCordisInspectQuery {
                    platform: Some("edge".to_owned()),
                    provider: Some("Service".to_owned()),
                    method: Some("listService".to_owned()),
                    input: None,
                    extra_fields: Vec::new(),
                }),
                extra_fields: Vec::new(),
            })
            .unwrap_err()
            .code,
            "EXT_INVALID_PLATFORM"
        );
        assert_eq!(
            validate_cordis_inspect_args(&RawCordisInspectArgs {
                query: Some(RawCordisInspectQuery {
                    platform: Some("host".to_owned()),
                    provider: Some("   ".to_owned()),
                    method: Some("listService".to_owned()),
                    input: None,
                    extra_fields: Vec::new(),
                }),
                extra_fields: Vec::new(),
            })
            .unwrap_err()
            .code,
            "EXT_INVALID_FIELD"
        );
        assert_eq!(
            validate_cordis_inspect_args(&RawCordisInspectArgs {
                query: None,
                extra_fields: vec!["bogus".to_owned()],
            })
            .unwrap_err()
            .code,
            "EXT_UNKNOWN_ARG_FIELD"
        );
        assert_eq!(
            validate_cordis_inspect_args(&RawCordisInspectArgs {
                query: Some(RawCordisInspectQuery {
                    platform: Some("host".to_owned()),
                    provider: Some("Service".to_owned()),
                    method: Some("listService".to_owned()),
                    input: None,
                    extra_fields: vec!["extra".to_owned()],
                }),
                extra_fields: Vec::new(),
            })
            .unwrap_err()
            .code,
            "EXT_UNKNOWN_ARG_FIELD"
        );
    }

    // --- Acceptance Bar v2 Boundary & Non-ASCII No-Panic Tests ---------------

    #[test]
    fn boundary_non_ascii_deep_nesting_and_extreme_values_never_panic() {
        let mut reg = DynamicCordisRegistry::new();

        // Non-ASCII UTF-8 name, purpose, and source code succeed cleanly.
        let r = reg
            .define(DynamicCordisDefineRequest {
                session_id: sid("会话-🚀"),
                plugin: DynamicCordisDefineTarget::New {
                    id_prefix: "utf8".to_owned(),
                },
                name: "插件✨名前".to_owned(),
                purpose: "测试多字节字符处理 café 🚀".to_owned(),
                code: DynamicCordisCodeSource::both(
                    "/* 日本語コメント */ return () => {}",
                    "/* 한국어 🚀 */ export default {}",
                ),
            })
            .unwrap();
        assert_eq!(r.name, "插件✨名前");

        // Deeply nested JSON beyond MAX_JSON_SCAN_DEPTH returns None without stack overflow.
        let deep = format!(
            "{{\"a\":{}\"x\"{}}}",
            "[".repeat(MAX_JSON_SCAN_DEPTH + 32),
            "]".repeat(MAX_JSON_SCAN_DEPTH + 32)
        );
        assert_eq!(read_exact(Some(&deep), "service"), None);

        // Truncated UTF-8 escapes and garbage JSON never panic.
        for weird in [
            "",
            "{",
            "{\"",
            "{\"k\":\"\\uD800\"}",
            "{\"k\":\"\\uD83D\\uDE80\"}",
            "{\"k\":\"🚀\", \"service\":\"ok\"}",
            "{\"service\":\"\\u0000\"}",
            "{\"service\":\"a",
            "{\"service\":-}",
        ] {
            let _ = read_exact(Some(weird), "service");
        }
        assert_eq!(
            read_exact(Some(r#"{"k":"\uD83D\uDE80","service":"ok"}"#), "service"),
            Some("ok".to_owned())
        );

        // Extreme i64 boundaries in parse_config_query never panic.
        assert!(parse_config_query(&RawConfigQueryInput {
            offset: Some(i64::MIN),
            limit: Some(i64::MAX),
            ..Default::default()
        })
        .is_err());
        assert!(parse_config_query(&RawConfigQueryInput {
            offset: Some(i64::MAX),
            limit: Some(i64::MIN),
            ..Default::default()
        })
        .is_err());

        // Non-ASCII in platform/mode/prefix rejected without panic.
        assert!(CordisInspectPlatform::parse("主机").is_err());
        assert!(CordisDynamicRunMode::parse("更新").is_err());
        assert!(validate_plugin_prefix("插件").is_err());
    }

    // --- Additional Granular Edge-Case & Coverage Tests (45+ total) ----------

    #[test]
    fn all_nine_run_failure_reasons_match_upstream_strings() {
        let expected = [
            (DynamicCordisRunFailureReason::PluginMissing, "plugin-missing"),
            (DynamicCordisRunFailureReason::PackageMissing, "package-missing"),
            (DynamicCordisRunFailureReason::InvalidMode, "invalid-mode"),
            (DynamicCordisRunFailureReason::TransitionInFlight, "transition-in-flight"),
            (DynamicCordisRunFailureReason::HostHalfFailed, "host-half-failed"),
            (DynamicCordisRunFailureReason::ClientHalfFailed, "client-half-failed"),
            (DynamicCordisRunFailureReason::Rejected, "rejected"),
            (DynamicCordisRunFailureReason::Cancelled, "cancelled"),
            (DynamicCordisRunFailureReason::NotRunning, "not-running"),
        ];
        for (variant, wire) in expected {
            assert_eq!(variant.as_str(), wire);
        }
    }

    #[test]
    fn all_five_inspect_query_failure_reasons_match_upstream_strings() {
        let expected = [
            (CordisInspectQueryFailureReason::ProviderMissing, "provider-missing"),
            (CordisInspectQueryFailureReason::MethodMissing, "method-missing"),
            (CordisInspectQueryFailureReason::InvalidInput, "invalid-input"),
            (CordisInspectQueryFailureReason::ProviderError, "provider-error"),
            (CordisInspectQueryFailureReason::Cancelled, "cancelled"),
        ];
        for (variant, wire) in expected {
            assert_eq!(variant.as_str(), wire);
        }
    }

    #[test]
    fn all_eight_inspect_error_codes_match_constant_table() {
        let variants = [
            InspectErrorCode::InspectProviderNotFound,
            InspectErrorCode::InspectMethodNotFound,
            InspectErrorCode::InspectTargetNotFound,
            InspectErrorCode::InspectInvalidInput,
            InspectErrorCode::InspectInvalidOutput,
            InspectErrorCode::InspectClientUnavailable,
            InspectErrorCode::InspectTimeout,
            InspectErrorCode::InspectFailed,
        ];
        let rendered: Vec<&str> = variants.iter().map(|v| v.as_str()).collect();
        assert_eq!(rendered.as_slice(), INSPECT_ERROR_CODES.as_slice());
    }

    #[test]
    fn define_missing_existing_plugin_returns_structured_not_found() {
        let mut reg = DynamicCordisRegistry::new();
        let err = reg
            .define(DynamicCordisDefineRequest {
                session_id: sid("s1"),
                plugin: DynamicCordisDefineTarget::Existing {
                    plugin_id: CordisDynamicPluginId::new("ghost-1").unwrap(),
                },
                name: "Name".to_owned(),
                purpose: "Purpose".to_owned(),
                code: DynamicCordisCodeSource::host_only("return 1"),
            })
            .unwrap_err();
        assert_eq!(err.code, "EXT_PLUGIN_NOT_FOUND");
        assert!(err.to_string().contains("ghost-1"));
    }

    #[test]
    fn define_failed_attempt_leaves_counters_and_registry_unchanged() {
        let mut reg = DynamicCordisRegistry::new();
        assert!(reg
            .define(DynamicCordisDefineRequest {
                session_id: sid("s1"),
                plugin: DynamicCordisDefineTarget::New {
                    id_prefix: "INVALID".to_owned(),
                },
                name: "Valid".to_owned(),
                purpose: "Valid".to_owned(),
                code: DynamicCordisCodeSource::host_only("return 1"),
            })
            .is_err());
        assert!(reg.all().is_empty());
        // Counters were not consumed by the failed define.
        let ok = define_new_host(&mut reg, "s1", "ok", "return 1");
        assert_eq!(ok.plugin_id.as_str(), "ok-1");
        assert_eq!(ok.package_id.as_str(), "pkg-1");
    }

    #[test]
    fn define_enforces_max_plugins_cap() {
        let mut reg = DynamicCordisRegistry::new();
        for i in 0..MAX_PLUGINS {
            let pid = CordisDynamicPluginId::new(format!("p-{i}")).unwrap();
            reg.add(DynamicCordisPlugin {
                plugin_id: pid,
                session_id: sid("s1"),
                packages: Vec::new(),
                approved_client_packages: Default::default(),
                client_version_updates_approved: false,
                current_package_id: None,
                next_package_id: None,
                active_run: None,
                latest_run: None,
            })
            .unwrap();
        }
        let err = reg
            .define(DynamicCordisDefineRequest {
                session_id: sid("s1"),
                plugin: DynamicCordisDefineTarget::New {
                    id_prefix: "extra".to_owned(),
                },
                name: "Extra".to_owned(),
                purpose: "Over cap".to_owned(),
                code: DynamicCordisCodeSource::host_only("return 1"),
            })
            .unwrap_err();
        assert_eq!(err.code, "EXT_LIMIT_EXCEEDED");
    }

    #[test]
    fn registry_add_rejects_duplicate_plugin_id() {
        let mut reg = DynamicCordisRegistry::new();
        let first = define_new_host(&mut reg, "s1", "dup", "return 1");
        let err = reg
            .add(DynamicCordisPlugin {
                plugin_id: first.plugin_id,
                session_id: sid("s1"),
                packages: Vec::new(),
                approved_client_packages: Default::default(),
                client_version_updates_approved: false,
                current_package_id: None,
                next_package_id: None,
                active_run: None,
                latest_run: None,
            })
            .unwrap_err();
        assert_eq!(err.code, "EXT_PLUGIN_EXISTS");
    }

    #[test]
    fn approve_client_version_updates_covers_existing_and_future_client_packages() {
        let mut reg = DynamicCordisRegistry::new();
        let r1 = reg
            .define(DynamicCordisDefineRequest {
                session_id: sid("s1"),
                plugin: DynamicCordisDefineTarget::New {
                    id_prefix: "upd".to_owned(),
                },
                name: "v1".to_owned(),
                purpose: "p1".to_owned(),
                code: DynamicCordisCodeSource::client_only("export default 1"),
            })
            .unwrap();
        assert!(reg.requires_approval(&r1.plugin_id, &r1.package_id).unwrap());

        // Cross-session approval rejected.
        assert_eq!(
            reg.approve_client_version_updates(&sid("other"), &r1.plugin_id)
                .unwrap_err()
                .code,
            "EXT_CROSS_SESSION_DENIED"
        );
        reg.approve_client_version_updates(&sid("s1"), &r1.plugin_id)
            .unwrap();
        assert!(!reg.requires_approval(&r1.plugin_id, &r1.package_id).unwrap());
    }

    #[test]
    fn requires_approval_rejects_unknown_plugin_or_package() {
        let mut reg = DynamicCordisRegistry::new();
        let r = define_new_host(&mut reg, "s1", "req", "return 1");
        assert_eq!(
            reg.requires_approval(
                &CordisDynamicPluginId::new("missing-1").unwrap(),
                &r.package_id
            )
            .unwrap_err()
            .code,
            "EXT_PLUGIN_NOT_FOUND"
        );
        assert_eq!(
            reg.requires_approval(
                &r.plugin_id,
                &CordisDynamicPackageId::new("pkg-999").unwrap()
            )
            .unwrap_err()
            .code,
            "EXT_PACKAGE_NOT_FOUND"
        );
    }

    #[test]
    fn explicit_reference_package_id_overrides_default_precedence() {
        let mut reg = DynamicCordisRegistry::new();
        let v1 = define_new_host(&mut reg, "s1", "ref", "return 1");
        let v2 = reg
            .define(DynamicCordisDefineRequest {
                session_id: sid("s1"),
                plugin: DynamicCordisDefineTarget::Existing {
                    plugin_id: v1.plugin_id.clone(),
                },
                name: "v2".to_owned(),
                purpose: "p2".to_owned(),
                code: DynamicCordisCodeSource::host_only("return 2"),
            })
            .unwrap();
        reg.mark_current(&sid("s1"), &v1.plugin_id, &v2.package_id)
            .unwrap();
        let explicit = reg
            .reference(&sid("s1"), &v1.plugin_id, Some(&v1.package_id))
            .unwrap();
        assert_eq!(explicit.package_id, v1.package_id);
        assert_eq!(explicit.current_package_id, Some(v2.package_id));
    }

    #[test]
    fn undefine_non_running_plugin_reports_was_running_false() {
        let mut reg = DynamicCordisRegistry::new();
        let r = define_new_host(&mut reg, "s1", "idle", "return 1");
        assert_eq!(
            reg.undefine(&sid("s1"), &r.plugin_id),
            DynamicCordisUndefineReceipt::Ok { was_running: false }
        );
    }

    #[test]
    fn disarm_request_removes_pending_approval_and_is_idempotent() {
        let mut reg = DynamicCordisRegistry::new();
        let r = define_new_host(&mut reg, "s1", "dis", "return 1");
        let req_id = reg.mint_approval_request_id().unwrap();
        let run_id = reg.mint_plugin_run_id().unwrap();
        reg.arm_request(
            req_id.clone(),
            DynamicCordisPendingRequest {
                agent_id: sid("s1"),
                plugin_id: r.plugin_id.clone(),
                package_id: r.package_id,
                plugin_run_id: run_id,
                mode: CordisDynamicRunMode::Run,
                requires_approval: true,
            },
        )
        .unwrap();
        assert!(reg.disarm_request(&req_id));
        assert!(!reg.disarm_request(&req_id));
        assert!(reg.peek_request(&req_id).is_none());
        assert!(reg.pending_request_for(&r.plugin_id).is_none());
    }

    #[test]
    fn lifecycle_client_only_preapproved_starts_in_client_pending() {
        let mut m = RunAttemptMachine::start(
            CordisDynamicPluginId::new("c-1").unwrap(),
            CordisDynamicPackageId::new("pkg-1").unwrap(),
            CordisDynamicPluginRunId::new("run-1").unwrap(),
            CordisDynamicRunMode::Update,
            false,
            true,
            false,
            None,
        )
        .unwrap();
        assert_eq!(m.status(), CordisRunStatus::ClientPending);
        assert_eq!(m.attempt().host.status, HalfStatus::Absent);
        assert_eq!(m.attempt().client.status, HalfStatus::Pending);
        assert_eq!(
            m.complete_client_start(vec![]).unwrap(),
            CordisRunStatus::Running
        );
    }

    #[test]
    fn lifecycle_dual_half_stays_waiting_until_both_halves_clear_waiting_for() {
        let mut m = RunAttemptMachine::start(
            CordisDynamicPluginId::new("dual-1").unwrap(),
            CordisDynamicPackageId::new("pkg-1").unwrap(),
            CordisDynamicPluginRunId::new("run-1").unwrap(),
            CordisDynamicRunMode::Run,
            true,
            true,
            false,
            None,
        )
        .unwrap();
        assert_eq!(
            m.complete_host_start(vec!["svcHost".to_owned()]).unwrap(),
            CordisRunStatus::ClientPending
        );
        assert_eq!(
            m.complete_client_start(vec!["svcClient".to_owned()]).unwrap(),
            CordisRunStatus::Waiting
        );
        // Clearing only host still leaves overall status Waiting.
        assert_eq!(
            m.update_waiting(Some(vec![]), None).unwrap(),
            CordisRunStatus::Waiting
        );
        // Clearing client too promotes overall status to Running.
        assert_eq!(
            m.update_waiting(None, Some(vec![])).unwrap(),
            CordisRunStatus::Running
        );
    }

    #[test]
    fn lifecycle_client_render_failure_preserves_client_waiting_for_and_sets_failed() {
        let mut m = RunAttemptMachine::start(
            CordisDynamicPluginId::new("ren-1").unwrap(),
            CordisDynamicPackageId::new("pkg-1").unwrap(),
            CordisDynamicPluginRunId::new("run-1").unwrap(),
            CordisDynamicRunMode::Run,
            false,
            true,
            false,
            None,
        )
        .unwrap();
        assert_eq!(
            m.complete_client_start(vec!["slotSvc".to_owned()]).unwrap(),
            CordisRunStatus::Waiting
        );
        m.fail(
            DiagnosticPhase::ClientRender,
            "slot component threw",
            Some("at render()".to_owned()),
        )
        .unwrap();
        assert_eq!(m.status(), CordisRunStatus::Failed);
        assert_eq!(m.attempt().client.status, HalfStatus::Failed);
        assert_eq!(m.attempt().client.waiting_for, vec!["slotSvc"]);
        let diag = m.attempt().error.as_ref().unwrap();
        assert_eq!(diag.phase, DiagnosticPhase::ClientRender);
        assert_eq!(diag.stack.as_deref(), Some("at render()"));
    }

    #[test]
    fn lifecycle_waiting_services_cap_enforced() {
        let mut m = RunAttemptMachine::start(
            CordisDynamicPluginId::new("w-1").unwrap(),
            CordisDynamicPackageId::new("pkg-1").unwrap(),
            CordisDynamicPluginRunId::new("run-1").unwrap(),
            CordisDynamicRunMode::Run,
            true,
            false,
            false,
            None,
        )
        .unwrap();
        let too_many: Vec<String> = (0..=MAX_WAITING_SERVICES)
            .map(|i| format!("svc-{i}"))
            .collect();
        assert_eq!(
            m.complete_host_start(too_many).unwrap_err().code,
            "EXT_LIMIT_EXCEEDED"
        );
    }

    #[test]
    fn inspect_validate_manifest_rejects_oversize_id_desc_and_schema() {
        let long_id = sample_provider(&"x".repeat(MAX_INSPECT_ID_BYTES + 1), &["m"]);
        assert_eq!(validate_manifest(&long_id).unwrap_err().code, "EXT_LIMIT_EXCEEDED");

        let mut long_desc = sample_provider("Ok", &["m"]);
        long_desc.description = "d".repeat(MAX_INSPECT_DESC_BYTES + 1);
        assert_eq!(validate_manifest(&long_desc).unwrap_err().code, "EXT_LIMIT_EXCEEDED");

        let mut long_schema = sample_provider("Ok", &["m"]);
        long_schema.methods[0].output_schema = "s".repeat(MAX_INSPECT_SCHEMA_BYTES + 1);
        assert_eq!(
            validate_manifest(&long_schema).unwrap_err().code,
            "EXT_INVALID_MANIFEST"
        );
    }

    #[test]
    fn inspect_client_sync_invalid_manifest_is_atomic() {
        let mut reg = CordisInspectRegistry::new();
        reg.sync_client_manifest(vec![sample_provider("Initial", &["ok"])])
            .unwrap();
        let bad = CordisInspectProviderManifest {
            id: "ValidOne".to_owned(),
            description: "ok".to_owned(),
            methods: vec![sample_method("dup"), sample_method("dup")],
        };
        assert!(reg
            .sync_client_manifest(vec![sample_provider("Other", &["m"]), bad])
            .is_err());
        let listed = reg.list();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, "Initial");
    }

    #[test]
    fn inspect_begin_client_query_rejects_missing_provider_method_and_invalid_input() {
        let mut reg = CordisInspectRegistry::new();
        reg.sync_client_manifest(vec![sample_provider("Slot", &["listSlots"])])
            .unwrap();
        assert_eq!(
            reg.begin_client_query(sid("s1"), "Missing", "m", None, |_, _| Vec::new())
                .unwrap_err()
                .code,
            InspectErrorCode::InspectProviderNotFound
        );
        assert_eq!(
            reg.begin_client_query(sid("s1"), "Slot", "missingMethod", None, |_, _| Vec::new())
                .unwrap_err()
                .code,
            InspectErrorCode::InspectMethodNotFound
        );
        assert_eq!(
            reg.begin_client_query(sid("s1"), "Slot", "listSlots", Some("{}".to_owned()), |_, _| {
                vec!["bad input".to_owned()]
            })
            .unwrap_err()
            .code,
            InspectErrorCode::InspectInvalidInput
        );
        assert_eq!(reg.pending_count(), 0);
    }

    #[test]
    fn inspect_pending_client_query_enforces_queue_cap() {
        let mut reg = CordisInspectRegistry::new();
        reg.sync_client_manifest(vec![sample_provider("Slot", &["listSlots"])])
            .unwrap();
        for _ in 0..MAX_PENDING_CLIENT_QUERIES {
            reg.begin_client_query(sid("s1"), "Slot", "listSlots", None, |_, _| Vec::new())
                .unwrap();
        }
        assert_eq!(
            reg.begin_client_query(sid("s1"), "Slot", "listSlots", None, |_, _| Vec::new())
                .unwrap_err()
                .code,
            InspectErrorCode::InspectFailed
        );
    }

    #[test]
    fn inspect_timeout_without_failure_uses_reconnect_hint() {
        let mut reg = CordisInspectRegistry::new();
        reg.sync_client_manifest(vec![sample_provider("Slot", &["listSlots"])])
            .unwrap();
        let req = reg
            .begin_client_query(sid("s1"), "Slot", "listSlots", None, |_, _| Vec::new())
            .unwrap();
        let res = reg.timeout_client_query(&req.request_id, 5_000, 5_000).unwrap();
        match res {
            CordisInspectQueryResolution::Err { reason, message } => {
                assert_eq!(reason, CordisInspectQueryFailureReason::ProviderError);
                assert!(message.contains("Open or reconnect the Harness page, then retry."));
            }
            other => panic!("expected ProviderError, got {other:?}"),
        }
        assert_eq!(reg.pending_count(), 0);
    }

    #[test]
    fn inspect_resolve_unknown_request_id_returns_not_accepted() {
        let mut reg = CordisInspectRegistry::new();
        let unknown = CordisInspectRequestId::new("inspect-999").unwrap();
        let (ack, settled) = reg.resolve_client_query(
            &sid("s1"),
            &unknown,
            CordisInspectQueryResolution::Ok {
                data: "{}".to_owned(),
            },
            |_, _| Vec::new(),
        );
        assert!(!ack.accepted);
        assert!(settled.is_none());
    }

    #[test]
    fn paginate_config_entries_rejects_zero_and_over_max_limit() {
        let items = [1, 2, 3];
        assert_eq!(
            paginate_config_entries(&items, 0, 0).unwrap_err().code,
            "EXT_INVALID_CONFIG_QUERY"
        );
        assert_eq!(
            paginate_config_entries(&items, 0, MAX_CONFIG_LIST_LIMIT + 1)
                .unwrap_err()
                .code,
            "EXT_INVALID_CONFIG_QUERY"
        );
        let exact = paginate_config_entries(&items, 0, 3).unwrap();
        assert_eq!(exact.entries, vec![1, 2, 3]);
        assert_eq!(exact.next_offset, None);
    }

    #[test]
    fn tool_cordis_rejects_missing_provider_missing_method_and_oversize_input() {
        assert_eq!(
            validate_cordis_inspect_args(&RawCordisInspectArgs {
                query: Some(RawCordisInspectQuery {
                    platform: Some("host".to_owned()),
                    provider: None,
                    method: Some("listService".to_owned()),
                    input: None,
                    extra_fields: Vec::new(),
                }),
                extra_fields: Vec::new(),
            })
            .unwrap_err()
            .code,
            "EXT_MISSING_FIELD"
        );
        assert_eq!(
            validate_cordis_inspect_args(&RawCordisInspectArgs {
                query: Some(RawCordisInspectQuery {
                    platform: Some("host".to_owned()),
                    provider: Some("Service".to_owned()),
                    method: None,
                    input: None,
                    extra_fields: Vec::new(),
                }),
                extra_fields: Vec::new(),
            })
            .unwrap_err()
            .code,
            "EXT_MISSING_FIELD"
        );
        assert_eq!(
            validate_cordis_inspect_args(&RawCordisInspectArgs {
                query: Some(RawCordisInspectQuery {
                    platform: Some("host".to_owned()),
                    provider: Some("Service".to_owned()),
                    method: Some("listService".to_owned()),
                    input: Some("a".repeat(MAX_INSPECT_INPUT_BYTES + 1)),
                    extra_fields: Vec::new(),
                }),
                extra_fields: Vec::new(),
            })
            .unwrap_err()
            .code,
            "EXT_LIMIT_EXCEEDED"
        );
    }

    #[test]
    fn read_exact_handles_nested_objects_escapes_and_duplicate_keys() {
        // Last duplicate key wins (JSON.parse parity), nested objects skipped cleanly.
        assert_eq!(
            read_exact(
                Some(r#"{"nested":{"service":"inner"},"service":"first","service":"second"}"#),
                "service"
            ),
            Some("second".to_owned())
        );
        // Trailing garbage rejected fail-closed.
        assert_eq!(
            read_exact(Some(r#"{"service":"ok"} trailing"#), "service"),
            None
        );
    }

    #[test]
    fn validate_plugin_prefix_strict_matches_upstream_and_preserves_legacy() {
        // Strict mode accepts only /^[a-z]{3,6}$/.
        for good in ["abc", "demo", "notes", "plugin", "zzz", "abcdef"] {
            assert!(
                validate_plugin_prefix_strict(good).is_ok(),
                "expected strict prefix {good:?} to pass"
            );
        }

        // Strict mode rejects length out of bounds, digits, hyphens, uppercase, whitespace, non-ASCII, NUL.
        for bad in [
            "",
            "a",
            "ab",
            "abcdefg",
            "abc1",
            "123",
            "ab-c",
            "-abc",
            "abc-",
            "Abc",
            "ABC",
            "a_bc",
            " abc",
            "abc ",
            "a bc",
            "中文文",
            "ééé",
            "ab\0c",
        ] {
            let err = validate_plugin_prefix_strict(bad).unwrap_err();
            assert_eq!(
                err.code, "EXT_INVALID_PREFIX",
                "expected strict prefix {bad:?} to fail with EXT_INVALID_PREFIX"
            );
            assert!(err.location.contains("index.ts:188-190"));
        }

        // Legacy loose validator remains backward compatible with digits and interior hyphens.
        assert!(validate_plugin_prefix("my-plugin-2").is_ok());
        assert!(validate_plugin_prefix("a").is_ok());
    }
}
