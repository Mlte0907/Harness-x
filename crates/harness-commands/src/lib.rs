//! `harness-commands` — Pure-`std` DeepSeek human slash-command identities, descriptors, builtin
//! alias resolution, scoped registry, attachment admission, and execution lifecycle decision logic.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/commands/src/brand.ts:1-31`
//!     (`CommandDefinitionId`, `CommandId`)
//!   - `upstream/dsh/packages/interaction/commands/src/types.ts:1-121`
//!     (`CommandSubmitAttachment`, `CommandInputDescriptor`, `CommandResult`, `CommandExecution`,
//!     `CommandDescriptor`, `CommandSource`, `command/run`, `command/done`)
//!   - `upstream/dsh/packages/interaction/commands/src/builtin.ts:1-49`
//!     (`BUILTINS`, `BuiltinCommandName`, `builtinCommandTokens`, `builtinCommandName`,
//!     `resolveCommand`)
//!   - `upstream/dsh/packages/interaction/commands/src/index.ts:1-533`
//!     (`name`, `COMMAND_NAME`, `parseCommand`, `normalizeDefinition`, `normalizeResult`,
//!     `CommandLayer`, `CommandRuntime`, `admitCommandAttachments`)
//!   - Tests mirrored:
//!     - `upstream/dsh/packages/interaction/commands/tests/builtin.spec.ts:1-39`
//!     - `upstream/dsh/packages/interaction/commands/tests/commands.spec.ts:40-680`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`: pure logic declares zero host capabilities)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums `CommandErrorCode`,
//!     `BuiltinCommandName`, `CommandResult`, `CommandResultKind`, `CommandSource`,
//!     `CommandLifecycleEvent`, `CommandScope`, `ExecuteOutcome`)
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (pure `std`, zero
//!     FS/Net/Process/Env/Clock/randomness/Cordis I/O; instance token, attachment store, receipt
//!     resolver, handler callback, and cancellation check are caller-injected)
//!   - `upstream/blood-guide/traps.txt:19-28` (linear O(N) command parser without regex, checked
//!     arithmetic, layer/line/attachment DoS caps, zero panics on all public APIs)
//!   - `AGENTS.md` §6 (structured five-field [`CommandError`]; raw user input, arguments, hints,
//!     descriptions, receipt IDs, brand IDs, and handler output are redacted from `Debug`)
//! - **Known Differences & Deferred (`docs/tasks/M2-batch22.yaml`)**:
//!   - Cordis `TypertRemoteService` wiring, `commands/change` event dispatch with broken-observer
//!     containment, async `Promise`/`AbortSignal` racing, and direct `session.append` persistence
//!     are deferred to the host-wiring batch.

#![forbid(unsafe_code)]

use harness_caps::Cap;

pub mod brand;
pub mod builtin;
pub mod error;
pub mod registry;
pub mod types;

pub use brand::{
    CommandDefinitionId, CommandId, MAX_COMMAND_DEFINITION_ID_BYTES, MAX_COMMAND_ID_BYTES,
};
pub use builtin::{
    builtin_command_name, resolve_command, BuiltinCommandName, ALL_BUILTIN_COMMANDS,
};
pub use error::{CommandError, CommandErrorCode, COMMAND_ERROR_CODES};
pub use registry::{
    admit_command_attachments, is_valid_command_name, normalize_registration, normalize_result,
    parse_command, CommandIdGenerator, CommandRegistry, CommandScope, ExecuteOutcome,
    FileReceiptResolverSlot,
};
pub use types::{
    AdmittedCommandAttachment, CommandDescriptor, CommandExecution, CommandInputDescriptor,
    CommandInvocation, CommandLifecycleEvent, CommandRegistration, CommandResult,
    CommandResultKind, CommandSource, CommandSubmitAttachment, ParsedCommand,
    MAX_COMMANDS_PER_LAYER, MAX_COMMAND_DESCRIPTION_BYTES, MAX_COMMAND_INPUT_HINT_BYTES,
    MAX_COMMAND_LINE_BYTES, MAX_COMMAND_NAME_BYTES, MAX_COMMAND_RESULT_TEXT_BYTES,
    MAX_RECEIPT_ID_BYTES, MAX_SAFE_JS_INTEGER, MAX_SCOPED_LAYERS, MAX_SUBMIT_ATTACHMENTS,
    SERVICE_NAME,
};

/// `harness-commands` pure logic declares zero host capabilities
/// (`AGENTS.md` §4 Invariant #2: deny-by-default).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use harness_attachment::{
        AttachmentBackend, AttachmentError, AttachmentErrorCode, AttachmentId,
        EncodedImageAttachment, FileAttachmentRef, ImageAttachmentLimits, ImageAttachmentRef,
        ImageMediaType, SaveImageAttachment, StoredImageAttachment,
    };
    use harness_types::SessionId;

    const PNG_B64: &str = "AAAA";

    struct StubAttachmentStore {
        limits: ImageAttachmentLimits,
        saved: u64,
    }

    impl StubAttachmentStore {
        fn new() -> Self {
            Self {
                limits: ImageAttachmentLimits {
                    max_image_bytes: 1024,
                    max_images_per_message: 2,
                    max_message_image_bytes: 1024,
                    max_image_pixels: 1_000_000,
                    max_image_dimension: 2000,
                    media_types: vec![ImageMediaType::Png],
                },
                saved: 0,
            }
        }
    }

    impl AttachmentBackend for StubAttachmentStore {
        fn image_limits(&self) -> &ImageAttachmentLimits {
            &self.limits
        }

        fn validate_image(&mut self, _input: &SaveImageAttachment) -> Result<(), AttachmentError> {
            Ok(())
        }

        fn save_image(
            &mut self,
            input: &SaveImageAttachment,
        ) -> Result<ImageAttachmentRef, AttachmentError> {
            self.saved += 1;
            Ok(ImageAttachmentRef {
                attachment_id: AttachmentId::new(format!("att-{}", self.saved)).unwrap(),
                media_type: input.media_type,
                bytes: input.data.len() as u64,
                width: 1,
                height: 1,
                coordinate_space: None,
                name: input.name.clone(),
                original_dimensions: None,
            })
        }

        fn read_image(
            &mut self,
            _reference: &ImageAttachmentRef,
        ) -> Result<StoredImageAttachment, AttachmentError> {
            Err(AttachmentError::new(
                AttachmentErrorCode::AttachmentNotFound,
                "unused",
                "stored image",
                "stub",
                "test",
                "unused",
            ))
        }
    }

    fn sid(s: &str) -> SessionId {
        SessionId::new(s).unwrap()
    }

    #[test]
    fn declared_caps_service_name_and_error_codes_roundtrip() {
        assert!(declared_caps().is_empty());
        assert_eq!(SERVICE_NAME, "commands");
        assert_eq!(COMMAND_ERROR_CODES.len(), 13);
        for wire in COMMAND_ERROR_CODES {
            let parsed = CommandErrorCode::parse(wire).expect("known code");
            assert_eq!(parsed.as_str(), wire);
            assert_eq!(parsed.to_string(), wire);
        }
        assert_eq!(CommandErrorCode::parse("UNKNOWN"), None);
    }

    #[test]
    fn parse_command_matches_all_upstream_spec_cases() {
        // commands.spec.ts:41-52
        for (line, name, raw_input) in [
            ("/goal", "goal", ""),
            ("/goal create the thing", "goal", " create the thing"),
            ("/goal\ncreate the thing", "goal", "\ncreate the thing"),
            ("/goal_name-2\t x ", "goal_name-2", "\t x "),
            ("/a\r\nline2", "a", "\r\nline2"),
        ] {
            let parsed = parse_command(line).expect("should parse");
            assert_eq!(parsed.name, name);
            assert_eq!(parsed.raw_input, raw_input);
        }

        for bad in [
            "",
            "goal",
            " /goal",
            "/",
            "/Goal",
            "/goal/path",
            "/goal🔥",
            "/1abc",
            "/_abc",
            "/-abc",
            "/中文",
        ] {
            assert_eq!(parse_command(bad), None, "should reject {bad:?}");
        }
    }

    #[test]
    fn builtin_resolution_matches_upstream_spec() {
        // builtin.spec.ts:15-38
        for builtin in ALL_BUILTIN_COMMANDS {
            let renamed = format!("renamed-{}", builtin.en_token());
            let descriptor = CommandDescriptor {
                definition_id: Some(CommandDefinitionId::new(builtin.definition_id()).unwrap()),
                name: renamed.clone(),
                description: "Renamed command".to_owned(),
                input: None,
            };
            assert_eq!(builtin_command_name(&descriptor), Some(builtin));
            for token in [builtin.en_token(), builtin.zh_token(), renamed.as_str()] {
                assert_eq!(
                    resolve_command(token, std::slice::from_ref(&descriptor)),
                    Some(&descriptor)
                );
            }
        }

        // Exact-name priority without assigning builtin identity to replacement
        let builtin_plan = CommandDescriptor {
            definition_id: Some(
                CommandDefinitionId::new(BuiltinCommandName::Plan.definition_id()).unwrap(),
            ),
            name: "planning".to_owned(),
            description: "Plan".to_owned(),
            input: None,
        };
        let replacement = CommandDescriptor {
            definition_id: Some(CommandDefinitionId::new("example/plan").unwrap()),
            name: "plan".to_owned(),
            description: "Other command".to_owned(),
            input: None,
        };
        let catalog = [builtin_plan.clone(), replacement.clone()];
        assert_eq!(resolve_command("plan", &catalog), Some(&replacement));
        assert_eq!(builtin_command_name(&replacement), None);
        assert_eq!(resolve_command("计划", &catalog), Some(&builtin_plan));
        assert_eq!(resolve_command("missing", &catalog), None);
        assert_eq!(resolve_command("plan", &[]), None);
    }

    #[test]
    fn scoped_registry_sorting_shadowing_disposal_and_duplicate_rejection() {
        let mut reg = CommandRegistry::new("inst01").unwrap();
        let a = sid("agent-a");
        let other = sid("agent-other");

        // Sorting distinct effective names (commands.spec.ts:82-89)
        reg.register(CommandScope::Global, CommandRegistration::new("zeta", "Z"))
            .unwrap();
        reg.register(CommandScope::Global, CommandRegistration::new("alpha", "A"))
            .unwrap();
        reg.register(CommandScope::Global, CommandRegistration::new("middle", "M"))
            .unwrap();
        let names: Vec<String> = reg.list(&a).into_iter().map(|d| d.name).collect();
        assert_eq!(names, vec!["alpha", "middle", "zeta"]);

        // Duplicate in global rejected, scoped shadow allowed, duplicate in same scope rejected
        let mut shared_global = CommandRegistration::new("shared", "Global shared");
        shared_global.definition_id = Some(CommandDefinitionId::new("example/shared").unwrap());
        reg.register(CommandScope::Global, shared_global).unwrap();
        assert_eq!(
            reg.register(
                CommandScope::Global,
                CommandRegistration::new("shared", "Dup")
            )
            .unwrap_err()
            .code,
            CommandErrorCode::DuplicateCommand
        );

        reg.register(
            CommandScope::Agent(a.clone()),
            CommandRegistration::new("shared", "Scoped shared"),
        )
        .unwrap();
        assert_eq!(
            reg.register(
                CommandScope::Agent(a.clone()),
                CommandRegistration::new("shared", "Dup scoped")
            )
            .unwrap_err()
            .code,
            CommandErrorCode::DuplicateCommand
        );

        // Agent A sees shadow without definitionId; other agent sees global with definitionId
        let a_shared = reg.list(&a).into_iter().find(|d| d.name == "shared").unwrap();
        assert_eq!(a_shared.definition_id, None);
        let other_shared = reg
            .list(&other)
            .into_iter()
            .find(|d| d.name == "shared")
            .unwrap();
        assert_eq!(
            other_shared.definition_id.as_ref().map(|id| id.as_str()),
            Some("example/shared")
        );

        // Disposing scope restores global shadow
        assert_eq!(reg.dispose_scope(&a), 1);
        let restored = reg.list(&a).into_iter().find(|d| d.name == "shared").unwrap();
        assert_eq!(
            restored.definition_id.as_ref().map(|id| id.as_str()),
            Some("example/shared")
        );

        // Unregister removes global
        assert!(reg.unregister(&CommandScope::Global, "alpha"));
        assert!(!reg.unregister(&CommandScope::Global, "alpha"));
        assert!(reg.find(&a, "alpha").is_none());
    }

    #[test]
    fn execution_lifecycle_record_input_attachments_and_cancellation() {
        let mut reg = CommandRegistry::new("tok12345").unwrap();
        let a = sid("agent-a");

        // Normal command + sourceEventSeq + recordInput=false
        reg.register(CommandScope::Global, CommandRegistration::new("deploy", "Deploy"))
            .unwrap();
        let mut priv_cmd = CommandRegistration::new("private", "Private");
        priv_cmd.record_input = false;
        reg.register(CommandScope::Global, priv_cmd).unwrap();

        // Admission misses produce NotMatched
        assert_eq!(
            reg.execute(
                &a,
                "not a command",
                &[],
                None::<&mut StubAttachmentStore>,
                |_| None,
                || None,
                |_| Ok(CommandResult::ok_empty()),
            ),
            ExecuteOutcome::NotMatched
        );
        assert_eq!(
            reg.execute(
                &a,
                "/missing",
                &[],
                None::<&mut StubAttachmentStore>,
                |_| None,
                || None,
                |_| Ok(CommandResult::ok_empty()),
            ),
            ExecuteOutcome::NotMatched
        );

        // Paired run/done with linked sourceEventSeq
        let out = reg.execute(
            &a,
            "/deploy now",
            &[],
            None::<&mut StubAttachmentStore>,
            |_| None,
            || None,
            |inv| {
                assert_eq!(inv.raw_input, " now");
                Ok(CommandResult::ok_linked(Some("deployed".to_owned()), 7))
            },
        );
        let ExecuteOutcome::Settled {
            execution,
            lifecycle,
        } = out
        else {
            panic!("expected Settled");
        };
        assert_eq!(execution.command_id.as_str(), "cmd-tok12345-1");
        assert_eq!(
            lifecycle,
            vec![
                CommandLifecycleEvent::Run {
                    command_id: execution.command_id.clone(),
                    name: "deploy".to_owned(),
                    args: Some(" now".to_owned()),
                    source: CommandSource::User,
                },
                CommandLifecycleEvent::Done {
                    command_id: execution.command_id.clone(),
                    kind: CommandResultKind::Success,
                    text: Some("deployed".to_owned()),
                    source_event_seq: Some(7),
                },
            ]
        );

        // record_input=false omits args in command/run while still passing raw_input to handler
        let out_priv = reg.execute(
            &a,
            "/private secret payload",
            &[],
            None::<&mut StubAttachmentStore>,
            |_| None,
            || None,
            |inv| {
                assert_eq!(inv.raw_input, " secret payload");
                Ok(CommandResult::ok_empty())
            },
        );
        let ExecuteOutcome::Settled { lifecycle, .. } = out_priv else {
            panic!("expected Settled");
        };
        assert!(matches!(
            &lifecycle[0],
            CommandLifecycleEvent::Run { args: None, .. }
        ));

        // Pre-aborted logs nothing
        let pre_abort = reg.execute(
            &a,
            "/deploy",
            &[],
            None::<&mut StubAttachmentStore>,
            |_| None,
            || Some("already gone".to_owned()),
            |_| panic!("handler must not run"),
        );
        assert!(matches!(
            pre_abort,
            ExecuteOutcome::Failed { ref error, ref lifecycle }
                if error.code == CommandErrorCode::Aborted && lifecycle.is_empty()
        ));

        // Attachments rejected for non-declaring command before handler
        let mut store = StubAttachmentStore::new();
        let rejected = reg.execute(
            &a,
            "/deploy now",
            &[CommandSubmitAttachment::Image(EncodedImageAttachment {
                media_type: ImageMediaType::Png,
                data: PNG_B64.to_owned(),
                name: None,
            })],
            Some(&mut store),
            |_| None,
            || None,
            |_| panic!("handler must not run"),
        );
        assert!(matches!(
            rejected,
            ExecuteOutcome::Settled { ref execution, ref lifecycle }
                if execution.result == CommandResult::err("/deploy does not accept attachments")
                    && lifecycle.len() == 2
        ));
        assert_eq!(store.saved, 0);

        // Mixed attachment batch preserves original submission order and checks receipts before image writes
        let mut vision = CommandRegistration::new("vision", "Accepts attachments");
        vision.input = Some(CommandInputDescriptor::with_attachments("<objective>", true));
        reg.register(CommandScope::Global, vision).unwrap();

        // Missing file receipt prevents any image save!
        let missing_receipt = reg.execute(
            &a,
            "/vision x",
            &[
                CommandSubmitAttachment::Image(EncodedImageAttachment {
                    media_type: ImageMediaType::Png,
                    data: PNG_B64.to_owned(),
                    name: Some("a.png".to_owned()),
                }),
                CommandSubmitAttachment::File {
                    receipt_id: "missing".to_owned(),
                },
            ],
            Some(&mut store),
            |_| None,
            || None,
            |_| panic!("handler must not run"),
        );
        assert!(matches!(
            missing_receipt,
            ExecuteOutcome::Settled { ref execution, .. }
                if execution.result == CommandResult::err("File upload receipt is unknown for this session.")
        ));
        assert_eq!(store.saved, 0);

        // Valid mixed batch restores exact order: [image a.png, file notes.txt, image b.png]
        let mixed = reg.execute(
            &a,
            "/vision x",
            &[
                CommandSubmitAttachment::Image(EncodedImageAttachment {
                    media_type: ImageMediaType::Png,
                    data: PNG_B64.to_owned(),
                    name: Some("a.png".to_owned()),
                }),
                CommandSubmitAttachment::File {
                    receipt_id: "receipt-notes".to_owned(),
                },
                CommandSubmitAttachment::Image(EncodedImageAttachment {
                    media_type: ImageMediaType::Png,
                    data: PNG_B64.to_owned(),
                    name: Some("b.png".to_owned()),
                }),
            ],
            Some(&mut store),
            |rid| {
                (rid == "receipt-notes").then(|| FileAttachmentRef {
                    attachment_id: AttachmentId::new("file-notes").unwrap(),
                    name: "notes.txt".to_owned(),
                    bytes: 5,
                })
            },
            || None,
            |inv| {
                assert_eq!(inv.attachments.len(), 3);
                assert!(matches!(
                    &inv.attachments[0],
                    AdmittedCommandAttachment::Image(r) if r.name.as_deref() == Some("a.png")
                ));
                assert!(matches!(
                    &inv.attachments[1],
                    AdmittedCommandAttachment::File(f) if f.name == "notes.txt"
                ));
                assert!(matches!(
                    &inv.attachments[2],
                    AdmittedCommandAttachment::Image(r) if r.name.as_deref() == Some("b.png")
                ));
                Ok(CommandResult::ok_empty())
            },
        );
        assert!(matches!(mixed, ExecuteOutcome::Settled { .. }));
        assert_eq!(store.saved, 2);

        // Single-owner file receipt resolver slot
        let tok1 = reg.receipt_resolver_slot().acquire().unwrap();
        assert_eq!(
            reg.receipt_resolver_slot().acquire().unwrap_err().code,
            CommandErrorCode::DuplicateReceiptResolver
        );
        assert!(reg.receipt_resolver_slot().release(tok1));
        let tok2 = reg.receipt_resolver_slot().acquire().unwrap();
        assert!(!reg.receipt_resolver_slot().release(tok1)); // stale disposer no-op
        assert!(reg.receipt_resolver_slot().is_registered());
        assert!(reg.receipt_resolver_slot().release(tok2));
        assert!(!reg.receipt_resolver_slot().is_registered());
    }

    #[test]
    fn boundaries_validation_dos_caps_and_debug_redaction() {
        // Brand validation
        assert_eq!(
            CommandDefinitionId::new("").unwrap_err().code,
            CommandErrorCode::InvalidBrandId
        );
        assert_eq!(
            CommandDefinitionId::new("a".repeat(MAX_COMMAND_DEFINITION_ID_BYTES + 1))
                .unwrap_err()
                .code,
            CommandErrorCode::InvalidBrandId
        );
        assert_eq!(
            CommandId::new("").unwrap_err().code,
            CommandErrorCode::InvalidBrandId
        );
        assert_eq!(
            CommandId::new("a".repeat(MAX_COMMAND_ID_BYTES + 1))
                .unwrap_err()
                .code,
            CommandErrorCode::InvalidBrandId
        );

        // Registration validation
        assert_eq!(
            normalize_registration(CommandRegistration::new("Bad", "desc"))
                .unwrap_err()
                .code,
            CommandErrorCode::InvalidName
        );
        assert_eq!(
            normalize_registration(CommandRegistration::new("ok", "   "))
                .unwrap_err()
                .code,
            CommandErrorCode::InvalidDescription
        );
        let mut bad_hint = CommandRegistration::new("ok", "desc");
        bad_hint.input = Some(CommandInputDescriptor::new("  "));
        assert_eq!(
            normalize_registration(bad_hint).unwrap_err().code,
            CommandErrorCode::InvalidInputHint
        );

        // Result validation (empty error text & unsafe sourceEventSeq)
        assert_eq!(
            normalize_result(CommandResult::err("  ")).unwrap_err().code,
            CommandErrorCode::InvalidResult
        );
        assert_eq!(
            normalize_result(CommandResult::ok_linked(None, MAX_SAFE_JS_INTEGER + 1))
                .unwrap_err()
                .code,
            CommandErrorCode::InvalidResult
        );

        // Oversized line never panics
        let huge = format!("/goal {}", "x".repeat(MAX_COMMAND_LINE_BYTES + 10));
        assert_eq!(parse_command(&huge), None);
        // Oversized name rejected
        let huge_name = format!("/{}", "a".repeat(MAX_COMMAND_NAME_BYTES + 1));
        assert_eq!(parse_command(&huge_name), None);

        // Debug redacts all user input, descriptions, hints, receipt IDs, brand IDs, result text
        let def_id = CommandDefinitionId::new("SECRET_DEF_ID_01").unwrap();
        let cmd_id = CommandId::new("SECRET_CMD_ID_02").unwrap();
        let desc = CommandDescriptor {
            definition_id: Some(def_id),
            name: "safe".to_owned(),
            description: "SECRET_DESC_03".to_owned(),
            input: Some(CommandInputDescriptor::new("SECRET_HINT_04")),
        };
        let parsed = ParsedCommand {
            name: "safe".to_owned(),
            raw_input: "SECRET_RAW_INPUT_05".to_owned(),
        };
        let res = CommandResult::ok_text("SECRET_RESULT_06");
        let err_res = CommandResult::err("SECRET_ERR_TEXT_07");
        let submit = CommandSubmitAttachment::File {
            receipt_id: "SECRET_RECEIPT_08".to_owned(),
        };
        let ev = CommandLifecycleEvent::Run {
            command_id: cmd_id.clone(),
            name: "safe".to_owned(),
            args: Some("SECRET_ARGS_09".to_owned()),
            source: CommandSource::User,
        };
        let inv = CommandInvocation {
            command_id: cmd_id,
            agent_id: sid("SECRET_AGENT_10"),
            raw_input: "SECRET_INV_INPUT_11".to_owned(),
            attachments: vec![],
        };
        let dbg = format!("{desc:?} {parsed:?} {res:?} {err_res:?} {submit:?} {ev:?} {inv:?}");
        for secret in [
            "SECRET_DEF_ID_01",
            "SECRET_CMD_ID_02",
            "SECRET_DESC_03",
            "SECRET_HINT_04",
            "SECRET_RAW_INPUT_05",
            "SECRET_RESULT_06",
            "SECRET_ERR_TEXT_07",
            "SECRET_RECEIPT_08",
            "SECRET_ARGS_09",
            "SECRET_AGENT_10",
            "SECRET_INV_INPUT_11",
        ] {
            assert!(!dbg.contains(secret), "leaked {secret} in Debug: {dbg}");
        }
    }

    #[test]
    fn extra_boundaries_non_ascii_handler_errors_midflight_abort_and_caps() {
        // Non-ASCII raw input preserved verbatim
        let parsed = parse_command("/goal 中文 😀\t保留空格 ").unwrap();
        assert_eq!(parsed.name, "goal");
        assert_eq!(parsed.raw_input, " 中文 😀\t保留空格 ");

        // Oversized metadata caps
        assert_eq!(
            CommandIdGenerator::new("").unwrap_err().code,
            CommandErrorCode::InvalidBrandId
        );
        assert_eq!(
            CommandIdGenerator::new("x".repeat(65)).unwrap_err().code,
            CommandErrorCode::InvalidBrandId
        );
        assert_eq!(
            normalize_registration(CommandRegistration::new(
                "ok",
                "d".repeat(MAX_COMMAND_DESCRIPTION_BYTES + 1)
            ))
            .unwrap_err()
            .code,
            CommandErrorCode::InvalidDescription
        );
        let mut long_hint = CommandRegistration::new("ok", "desc");
        long_hint.input = Some(CommandInputDescriptor::new(
            "h".repeat(MAX_COMMAND_INPUT_HINT_BYTES + 1),
        ));
        assert_eq!(
            normalize_registration(long_hint).unwrap_err().code,
            CommandErrorCode::InvalidInputHint
        );
        assert_eq!(
            normalize_result(CommandResult::ok_text(
                "t".repeat(MAX_COMMAND_RESULT_TEXT_BYTES + 1)
            ))
            .unwrap_err()
            .code,
            CommandErrorCode::LimitExceeded
        );

        let mut reg = CommandRegistry::new("edge01").unwrap();
        let a = sid("agent-edge");
        let mut vision = CommandRegistration::new("vision", "Accepts attachments");
        vision.input = Some(CommandInputDescriptor::with_attachments("<x>", true));
        reg.register(CommandScope::Global, vision).unwrap();

        // Missing attachment store settles as expected error
        let no_store = reg.execute(
            &a,
            "/vision hi",
            &[CommandSubmitAttachment::Image(EncodedImageAttachment {
                media_type: ImageMediaType::Png,
                data: PNG_B64.to_owned(),
                name: None,
            })],
            None::<&mut StubAttachmentStore>,
            |_| None,
            || None,
            |_| panic!("handler must not run"),
        );
        assert!(matches!(
            no_store,
            ExecuteOutcome::Settled { ref execution, ref lifecycle }
                if execution.result == CommandResult::err(
                    "/vision: attachments are unavailable because no attachment store is composed"
                ) && lifecycle.len() == 2
        ));

        // Mid-admission cancellation prevents handler execution and logs paired run+done(error)
        let mut store = StubAttachmentStore::new();
        let mut checks = 0u32;
        let mid_abort = reg.execute(
            &a,
            "/vision hi",
            &[CommandSubmitAttachment::Image(EncodedImageAttachment {
                media_type: ImageMediaType::Png,
                data: PNG_B64.to_owned(),
                name: None,
            })],
            Some(&mut store),
            |_| None,
            || {
                checks += 1;
                (checks >= 2).then(|| "cancelled during admission".to_owned())
            },
            |_| panic!("handler must not run after admission abort"),
        );
        assert!(matches!(
            mid_abort,
            ExecuteOutcome::Failed { ref error, ref lifecycle }
                if error.code == CommandErrorCode::Aborted && lifecycle.len() == 2
        ));

        // Handler error logs paired run+done(error)
        let boom = reg.execute(
            &a,
            "/vision hi",
            &[],
            None::<&mut StubAttachmentStore>,
            |_| None,
            || None,
            |_| Err("handler exploded".to_owned()),
        );
        assert!(matches!(
            boom,
            ExecuteOutcome::Failed { ref error, ref lifecycle }
                if error.code == CommandErrorCode::HandlerFailed && lifecycle.len() == 2
        ));

        // Malformed handler result (blank error text) logs paired run+done(error)
        let malformed = reg.execute(
            &a,
            "/vision hi",
            &[],
            None::<&mut StubAttachmentStore>,
            |_| None,
            || None,
            |_| Ok(CommandResult::err("   ")),
        );
        assert!(matches!(
            malformed,
            ExecuteOutcome::Failed { ref error, ref lifecycle }
                if error.code == CommandErrorCode::InvalidResult && lifecycle.len() == 2
        ));

        // Exceeding MAX_SUBMIT_ATTACHMENTS rejected fail-closed before saving
        let too_many: Vec<CommandSubmitAttachment> = (0..=MAX_SUBMIT_ATTACHMENTS)
            .map(|i| CommandSubmitAttachment::File {
                receipt_id: format!("r-{i}"),
            })
            .collect();
        let err = admit_command_attachments(&mut store, &too_many, |_| None).unwrap_err();
        assert_eq!(err.code, AttachmentErrorCode::TooManyImages);
    }
}
