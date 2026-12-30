//! Integration tests for M2-batch53 (M2-104): comment-preserving YAML document
//! editing (`mutableDocument` / `renderRef` / `renderRecord` / `deleteSectionEntry`
//! parity), fail-closed fallback on unsafe YAML structures, round-trip semantic
//! equivalence, Bar v2 limits, and secret sentinel redaction.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use harness_credentials::{credential_key, credential_ref};
use harness_credentials_local::LocalCredentialSource;
use harness_credentials_local_host::{
    CredentialRecord, CredentialsFileStore, CredentialsHostErrorCode, CredentialsService,
    SecretValue,
};
use harness_types::{JsonLimits, JsonValue};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hx-cred-yaml-edit-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write_owner_only(path: &Path, content: &str) {
    fs::write(path, content).unwrap();
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn refs_set_and_unset_preserve_comments_blanks_key_order_quotes_bigints_and_foreign_keys() {
    let tmp = TempDir::new("refs-preserve");
    let path = tmp.path().join(".credentials.yaml");

    let initial = concat!(
        "# Managed credentials file header\n",
        "version: 0x1 # schema version\n",
        "# Foreign top-level keys stay verbatim\n",
        "GITLAB_TOKEN: 'glpat-single-quoted-keep'\n",
        "ACCOUNT_ID: 9007199254740993\n",
        "HUGE_FOREIGN_INT: 99999999999999999999999999999\n",
        "HEX_FLAG: 0x2a\n",
        "\n",
        "# Refs section\n",
        "refs:\n",
        "  # zebra stays first (non-alphabetical)\n",
        "  ZEBRA_KEY: plain-zebra\n",
        "  # wrapped sibling block scalar stays untouched\n",
        "  DSH_REVIEW_WRAPPED: |-\n",
        "    line1\n",
        "    line2\n",
        "\n",
        "  # single-quoted sibling\n",
        "  SINGLE_QUOTED: 'keep: single'\n",
        "  # edited ref\n",
        "  ALPHA_KEY: old-alpha # rotate monthly\n",
        "\n",
        "# Records section untouched\n",
        "records:\n",
        "  # codex record keeps custom field order\n",
        "  llm-pi-ai/openai-codex:\n",
        "    payload:\n",
        "      token: \"keep-token\"\n",
        "    kind: grant\n",
        "TRAILING_FOREIGN: \"keep-trailing\"\n",
    );
    write_owner_only(&path, initial);

    let store = CredentialsFileStore::new(&path).unwrap();
    let empty_env = BTreeMap::new();

    let alpha = credential_ref("ALPHA_KEY").unwrap();
    let beta = credential_ref("BETA_NEW").unwrap();
    let wrapped = credential_ref("DSH_REVIEW_WRAPPED").unwrap();
    let zebra = credential_ref("ZEBRA_KEY").unwrap();
    let single = credential_ref("SINGLE_QUOTED").unwrap();

    // 1. Update ALPHA_KEY: version rewritten to 1, inline comment kept, all untouched lines verbatim.
    store
        .set_ref(&alpha, SecretValue::new("new-alpha-value!".to_string()).unwrap())
        .unwrap();

    let after_update = fs::read_to_string(&path).unwrap();
    let expected_after_update = concat!(
        "# Managed credentials file header\n",
        "version: 1 # schema version\n",
        "# Foreign top-level keys stay verbatim\n",
        "GITLAB_TOKEN: 'glpat-single-quoted-keep'\n",
        "ACCOUNT_ID: 9007199254740993\n",
        "HUGE_FOREIGN_INT: 99999999999999999999999999999\n",
        "HEX_FLAG: 0x2a\n",
        "\n",
        "# Refs section\n",
        "refs:\n",
        "  # zebra stays first (non-alphabetical)\n",
        "  ZEBRA_KEY: plain-zebra\n",
        "  # wrapped sibling block scalar stays untouched\n",
        "  DSH_REVIEW_WRAPPED: |-\n",
        "    line1\n",
        "    line2\n",
        "\n",
        "  # single-quoted sibling\n",
        "  SINGLE_QUOTED: 'keep: single'\n",
        "  # edited ref\n",
        "  ALPHA_KEY: \"new-alpha-value!\" # rotate monthly\n",
        "\n",
        "# Records section untouched\n",
        "records:\n",
        "  # codex record keeps custom field order\n",
        "  llm-pi-ai/openai-codex:\n",
        "    payload:\n",
        "      token: \"keep-token\"\n",
        "    kind: grant\n",
        "TRAILING_FOREIGN: \"keep-trailing\"\n",
    );
    assert_eq!(after_update, expected_after_update);

    // 2. Insert BETA_NEW: appended deterministically at end of `refs:`, before blank line + `# Records section`.
    store
        .set_ref(&beta, SecretValue::new("INJECTED_KEY: fake".to_string()).unwrap())
        .unwrap();

    let after_insert = fs::read_to_string(&path).unwrap();
    let expected_after_insert = concat!(
        "# Managed credentials file header\n",
        "version: 1 # schema version\n",
        "# Foreign top-level keys stay verbatim\n",
        "GITLAB_TOKEN: 'glpat-single-quoted-keep'\n",
        "ACCOUNT_ID: 9007199254740993\n",
        "HUGE_FOREIGN_INT: 99999999999999999999999999999\n",
        "HEX_FLAG: 0x2a\n",
        "\n",
        "# Refs section\n",
        "refs:\n",
        "  # zebra stays first (non-alphabetical)\n",
        "  ZEBRA_KEY: plain-zebra\n",
        "  # wrapped sibling block scalar stays untouched\n",
        "  DSH_REVIEW_WRAPPED: |-\n",
        "    line1\n",
        "    line2\n",
        "\n",
        "  # single-quoted sibling\n",
        "  SINGLE_QUOTED: 'keep: single'\n",
        "  # edited ref\n",
        "  ALPHA_KEY: \"new-alpha-value!\" # rotate monthly\n",
        "  BETA_NEW: \"INJECTED_KEY: fake\"\n",
        "\n",
        "# Records section untouched\n",
        "records:\n",
        "  # codex record keeps custom field order\n",
        "  llm-pi-ai/openai-codex:\n",
        "    payload:\n",
        "      token: \"keep-token\"\n",
        "    kind: grant\n",
        "TRAILING_FOREIGN: \"keep-trailing\"\n",
    );
    assert_eq!(after_insert, expected_after_insert);

    // 3. Round-trip verification of all refs, records, and non-injection.
    assert_eq!(
        store.resolve_ref(&alpha, &empty_env).unwrap().unwrap().value.expose_secret(),
        "new-alpha-value!"
    );
    assert_eq!(
        store.resolve_ref(&beta, &empty_env).unwrap().unwrap().value.expose_secret(),
        "INJECTED_KEY: fake"
    );
    assert_eq!(
        store.resolve_ref(&credential_ref("INJECTED_KEY").unwrap(), &empty_env).unwrap(),
        None
    );
    assert_eq!(
        store.resolve_ref(&wrapped, &empty_env).unwrap().unwrap().value.expose_secret(),
        "line1\nline2"
    );
    assert_eq!(
        store.resolve_ref(&zebra, &empty_env).unwrap().unwrap().value.expose_secret(),
        "plain-zebra"
    );
    assert_eq!(
        store.resolve_ref(&single, &empty_env).unwrap().unwrap().value.expose_secret(),
        "keep: single"
    );
    let shape = store.load_shape().unwrap();
    assert_eq!(shape.ignored_keys.len(), 5);
    assert_eq!(shape.records.len(), 1);

    store.close();
}

#[test]
fn delete_first_entry_drops_annotation_non_first_keeps_rest_and_empty_leaves_no_orphans() {
    let tmp = TempDir::new("delete-section-entry");
    let path = tmp.path().join(".credentials.yaml");

    let initial = concat!(
        "version: 1\n",
        "# Top-level refs comment stays even when refs empties\n",
        "refs:\n",
        "  # about the doomed first ref\n",
        "  # second comment line for first ref\n",
        "  FIRST_REF: gone\n",
        "\n",
        "  # about the middle ref\n",
        "  MIDDLE_REF: mid\n",
        "  # about the survivor ref\n",
        "  LAST_REF: stays\n",
        "  # trailing indented note inside refs\n",
        "# Top-level records comment stays\n",
        "records:\n",
        "  # annotation above first record\n",
        "  llm-pi-ai/openai-codex:\n",
        "    kind: grant\n",
        "    payload: 1\n",
        "  # annotation above second record\n",
        "  llm-pi-ai/amazon-bedrock:\n",
        "    kind: api-key\n",
    );
    write_owner_only(&path, initial);

    let store = CredentialsFileStore::new(&path).unwrap();
    let first_ref = credential_ref("FIRST_REF").unwrap();
    let middle_ref = credential_ref("MIDDLE_REF").unwrap();
    let last_ref = credential_ref("LAST_REF").unwrap();
    let codex = credential_key("llm-pi-ai", "openai-codex").unwrap();
    let bedrock = credential_key("llm-pi-ai", "amazon-bedrock").unwrap();

    // 1. Deleting FIRST_REF removes its above comment block (never transferred to MIDDLE_REF).
    store.unset_ref(&first_ref).unwrap();
    let after_del_first = fs::read_to_string(&path).unwrap();
    assert!(!after_del_first.contains("about the doomed first ref"));
    assert!(!after_del_first.contains("second comment line for first ref"));
    assert!(after_del_first.contains("refs:\n  # about the middle ref\n  MIDDLE_REF: mid\n"));
    assert!(after_del_first.contains("  # about the survivor ref\n  LAST_REF: stays\n"));

    // 2. Deleting non-first LAST_REF keeps MIDDLE_REF's comment intact.
    store.unset_ref(&last_ref).unwrap();
    let after_del_last = fs::read_to_string(&path).unwrap();
    assert!(!after_del_last.contains("about the survivor ref"));
    assert!(after_del_last.contains("  # about the middle ref\n  MIDDLE_REF: mid\n"));

    // 3. Deleting the only remaining ref empties `refs: {}` with zero orphan comments inside `refs:`,
    //    while preserving the top-level `# Top-level refs comment` above `refs:`.
    store.unset_ref(&middle_ref).unwrap();
    let after_refs_empty = fs::read_to_string(&path).unwrap();
    assert!(!after_refs_empty.contains("about the middle ref"));
    assert!(!after_refs_empty.contains("trailing indented note inside refs"));
    assert!(after_refs_empty.contains(
        "# Top-level refs comment stays even when refs empties\nrefs: {}\n# Top-level records comment stays\n"
    ));

    // 4. Re-inserting into `refs: {}` expands cleanly without disturbing records or comments.
    let reborn = credential_ref("REBORN_REF").unwrap();
    store
        .set_ref(&reborn, SecretValue::new("reborn-val".to_string()).unwrap())
        .unwrap();
    let after_reborn = fs::read_to_string(&path).unwrap();
    assert!(after_reborn.contains(
        "# Top-level refs comment stays even when refs empties\nrefs:\n  REBORN_REF: \"reborn-val\"\n# Top-level records comment stays\n"
    ));

    // 5. Deleting non-first record (`bedrock`) keeps first record's annotation (`records.spec.ts:236`).
    store.delete_record(&bedrock).unwrap();
    let after_del_bedrock = fs::read_to_string(&path).unwrap();
    assert!(!after_del_bedrock.contains("annotation above second record"));
    assert!(after_del_bedrock.contains(
        "records:\n  # annotation above first record\n  llm-pi-ai/openai-codex:\n    kind: grant\n    payload: 1\n"
    ));

    // 6. Deleting the last remaining record (`codex`) empties `records: {}` with zero orphan comments.
    store.delete_record(&codex).unwrap();
    let after_records_empty = fs::read_to_string(&path).unwrap();
    assert!(!after_records_empty.contains("annotation above first record"));
    assert_eq!(
        after_records_empty,
        concat!(
            "version: 1\n",
            "# Top-level refs comment stays even when refs empties\n",
            "refs:\n",
            "  REBORN_REF: \"reborn-val\"\n",
            "# Top-level records comment stays\n",
            "records: {}\n",
        )
    );

    // 7. Re-inserting into `records: {}` expands cleanly.
    store
        .modify_record(&bedrock, |_| Ok(Some(CredentialRecord::api_key(None, None)?)))
        .unwrap();
    assert_eq!(
        store.read_record(&bedrock).unwrap(),
        Some(CredentialRecord::api_key(None, None).unwrap())
    );
    assert!(fs::read_to_string(&path)
        .unwrap()
        .contains("# Top-level records comment stays\nrecords:\n  llm-pi-ai/amazon-bedrock:\n"));

    store.close();
}

#[test]
fn records_modify_preserves_comments_order_and_section_creation_order() {
    let tmp = TempDir::new("records-order");

    // Case A: modifying one record replaces it wholesale while preserving comments, order, and sibling formatting.
    let path_a = tmp.path().join("a.yaml");
    let initial_a = concat!(
        "version: 1\n",
        "records:\n",
        "  # zebra record first (non-alphabetical)\n",
        "  llm-pi-ai/zebra:\n",
        "    payload:\n",
        "      v: 1\n",
        "    kind: grant\n",
        "\n",
        "  # alpha record second\n",
        "  llm-pi-ai/alpha:\n",
        "    kind: api-key\n",
        "    key: 'old-key'\n",
    );
    write_owner_only(&path_a, initial_a);

    let store_a = CredentialsFileStore::new(&path_a).unwrap();
    let zebra = credential_key("llm-pi-ai", "zebra").unwrap();
    let alpha = credential_key("llm-pi-ai", "alpha").unwrap();
    let gamma = credential_key("llm-pi-ai", "gamma").unwrap();

    store_a
        .modify_record(&alpha, |_| {
            Ok(Some(CredentialRecord::api_key(
                Some(SecretValue::new("rotated-key".to_string())?),
                None,
            )?))
        })
        .unwrap();

    let after_mod = fs::read_to_string(&path_a).unwrap();
    assert!(after_mod.starts_with(concat!(
        "version: 1\n",
        "records:\n",
        "  # zebra record first (non-alphabetical)\n",
        "  llm-pi-ai/zebra:\n",
        "    payload:\n",
        "      v: 1\n",
        "    kind: grant\n",
        "\n",
        "  # alpha record second\n",
        "  llm-pi-ai/alpha:\n",
    )));
    assert_eq!(
        store_a.read_record(&zebra).unwrap(),
        Some(
            CredentialRecord::grant(JsonValue::Object(BTreeMap::from([(
                "v".to_string(),
                JsonValue::Int(1)
            )])))
            .unwrap()
        )
    );

    // Inserting a new record appends deterministically at end of `records:`.
    store_a
        .modify_record(&gamma, |_| Ok(Some(CredentialRecord::api_key(None, None)?)))
        .unwrap();
    let after_add = fs::read_to_string(&path_a).unwrap();
    let zebra_pos = after_add.find("llm-pi-ai/zebra:").unwrap();
    let alpha_pos = after_add.find("llm-pi-ai/alpha:").unwrap();
    let gamma_pos = after_add.find("llm-pi-ai/gamma:").unwrap();
    assert!(zebra_pos < alpha_pos && alpha_pos < gamma_pos);

    // Creating missing `refs:` section inserts between `version:` and `records:` (version/refs/records order).
    let ref_k = credential_ref("NEW_SECTION_REF").unwrap();
    store_a
        .set_ref(&ref_k, SecretValue::new("sec-val".to_string()).unwrap())
        .unwrap();
    let after_new_refs = fs::read_to_string(&path_a).unwrap();
    let ver_pos = after_new_refs.find("version: 1\n").unwrap();
    let refs_pos = after_new_refs.find("refs:\n").unwrap();
    let recs_pos = after_new_refs.find("records:\n").unwrap();
    assert!(ver_pos < refs_pos && refs_pos < recs_pos);
    store_a.close();

    // Case B: comment-only document preserves leading comments and stamps version: 1.
    let path_b = tmp.path().join("b.yaml");
    write_owner_only(&path_b, "# nothing stored yet\n");
    let store_b = CredentialsFileStore::new(&path_b).unwrap();
    store_b
        .set_ref(&ref_k, SecretValue::new("first-val".to_string()).unwrap())
        .unwrap();
    assert_eq!(
        fs::read_to_string(&path_b).unwrap(),
        "# nothing stored yet\nversion: 1\nrefs:\n  NEW_SECTION_REF: \"first-val\"\n"
    );
    store_b.close();

    // Case C: `refs: null` expands cleanly while keeping surrounding comments.
    let path_c = tmp.path().join("c.yaml");
    write_owner_only(
        &path_c,
        "version: 1\n# refs header\nrefs: null\n# foreign\nFOREIGN: 42\n",
    );
    let store_c = CredentialsFileStore::new(&path_c).unwrap();
    store_c
        .set_ref(&ref_k, SecretValue::new("from-null".to_string()).unwrap())
        .unwrap();
    assert_eq!(
        fs::read_to_string(&path_c).unwrap(),
        "version: 1\n# refs header\nrefs:\n  NEW_SECTION_REF: \"from-null\"\n# foreign\nFOREIGN: 42\n"
    );
    store_c.close();
}

#[test]
fn unsafe_structures_fail_closed_to_canonical_fallback_with_roundtrip_equivalence() {
    let tmp = TempDir::new("fallback-cases");
    let empty_env = BTreeMap::new();
    let ref_a = credential_ref("REF_A").unwrap();
    let ref_b = credential_ref("REF_B").unwrap();
    let ref_new = credential_ref("REF_NEW").unwrap();
    let codex = credential_key("llm-pi-ai", "openai-codex").unwrap();

    let cases: [(&str, &str); 10] = [
        (
            "root_json_flow",
            "{\"version\":1,\"refs\":{\"REF_A\":\"one\"},\"FOREIGN\":9007199254740993}\n",
        ),
        (
            "section_flow_map",
            "version: 1\n# note\nrefs: { REF_A: \"one\" }\n",
        ),
        (
            "multiline_flow_foreign",
            "version: 1\nforeign: {\n  a: 1\n}\nrefs:\n  REF_A: one\n",
        ),
        (
            "anchor_and_alias",
            "version: 1\nrefs:\n  REF_A: &shared one\n  REF_B: *shared\n",
        ),
        (
            "directives_and_markers",
            "%YAML 1.2\n---\nversion: 1\nrefs:\n  REF_A: one\n...\n",
        ),
        (
            "multiline_double_quoted",
            "version: 1\nrefs:\n  REF_A: \"line1\n    line2\"\n",
        ),
        (
            "multiline_plain_scalar",
            "version: 1\nrefs:\n  REF_A: hello\n    world\n",
        ),
        (
            "keep_chomping_block_scalar",
            "version: 1\nrefs:\n  REF_A: |+\n    line1\n\n  REF_B: two\n",
        ),
        (
            "explicit_indent_block_scalar",
            "version: 1\nrefs:\n  REF_A: |2-\n    line1\n",
        ),
        (
            "explicit_yaml_tag",
            "version: 1\nrefs:\n  REF_A: !!str 123\n",
        ),
    ];

    for (name, body) in cases {
        let path = tmp.path().join(format!("{name}.yaml"));
        write_owner_only(&path, body);
        let store = CredentialsFileStore::new(&path).unwrap();

        let before_a = store
            .resolve_ref(&ref_a, &empty_env)
            .unwrap()
            .unwrap()
            .value
            .expose_secret()
            .to_string();
        let before_b = store
            .resolve_ref(&ref_b, &empty_env)
            .unwrap()
            .map(|r| r.value.expose_secret().to_string());

        store
            .set_ref(&ref_new, SecretValue::new("added-via-fallback".to_string()).unwrap())
            .unwrap();

        // Semantic round-trip preserved across canonical fallback.
        assert_eq!(
            store
                .resolve_ref(&ref_a, &empty_env)
                .unwrap()
                .unwrap()
                .value
                .expose_secret(),
            before_a,
            "case {name}: REF_A changed"
        );
        assert_eq!(
            store
                .resolve_ref(&ref_b, &empty_env)
                .unwrap()
                .map(|r| r.value.expose_secret().to_string()),
            before_b,
            "case {name}: REF_B changed"
        );
        assert_eq!(
            store
                .resolve_ref(&ref_new, &empty_env)
                .unwrap()
                .unwrap()
                .value
                .expose_secret(),
            "added-via-fallback",
            "case {name}: REF_NEW missing"
        );
        #[cfg(unix)]
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        store.close();
    }

    // Flow record entry inside `records:` also falls back cleanly.
    let flow_rec_path = tmp.path().join("flow_rec.yaml");
    write_owner_only(
        &flow_rec_path,
        "version: 1\nrecords:\n  llm-pi-ai/openai-codex: { kind: api-key }\n",
    );
    let flow_rec_store = CredentialsFileStore::new(&flow_rec_path).unwrap();
    let bedrock = credential_key("llm-pi-ai", "amazon-bedrock").unwrap();
    flow_rec_store
        .modify_record(&bedrock, |_| Ok(Some(CredentialRecord::api_key(None, None)?)))
        .unwrap();
    assert_eq!(
        flow_rec_store.read_record(&codex).unwrap(),
        Some(CredentialRecord::api_key(None, None).unwrap())
    );
    assert_eq!(
        flow_rec_store.read_record(&bedrock).unwrap(),
        Some(CredentialRecord::api_key(None, None).unwrap())
    );
    flow_rec_store.close();
}

#[test]
fn bounds_sentinel_redaction_and_service_events_hold_on_comment_preserving_edits() {
    let tmp = TempDir::new("bounds-and-service");

    // 1. Tight byte limit fails closed with LimitExceeded (never falls back, never echoes sentinel).
    let tight_path = tmp.path().join("tight.yaml");
    let keep_sentinel = "FAKE_KEEP_SENTINEL_COMMENT_EDIT_778899";
    let new_sentinel = "FAKE_NEW_SENTINEL_LIMIT_TEST_11223344";
    let tight_doc = format!("version: 1\n# keep\nrefs:\n  KEEP: \"{keep_sentinel}\"\n");
    write_owner_only(&tight_path, &tight_doc);

    let tight_store = CredentialsFileStore::new(&tight_path)
        .unwrap()
        .with_limits(tight_doc.len() + 8, JsonLimits::default())
        .unwrap();
    let err = tight_store
        .set_ref(
            &credential_ref("OVER").unwrap(),
            SecretValue::new(new_sentinel.to_string()).unwrap(),
        )
        .unwrap_err();
    assert_eq!(err.code, CredentialsHostErrorCode::LimitExceeded);
    assert!(!format!("{err:?}").contains(keep_sentinel));
    assert!(!format!("{err:?}").contains(new_sentinel));
    assert!(!err.to_string().contains(keep_sentinel));
    assert!(!err.to_string().contains(new_sentinel));
    // Disk remains untouched byte-for-byte.
    assert_eq!(fs::read_to_string(&tight_path).unwrap(), tight_doc);
    tight_store.close();

    // 2. Line count exceeding MAX_EDIT_LINES (65,536) fails closed with LimitExceeded and zero echo.
    let many_lines_path = tmp.path().join("many_lines.yaml");
    let mut many_lines = String::with_capacity(140_000);
    for _ in 0..65_540 {
        many_lines.push_str("#\n");
    }
    many_lines.push_str(&format!("version: 1\nrefs:\n  KEEP: \"{keep_sentinel}\"\n"));
    write_owner_only(&many_lines_path, &many_lines);

    let many_store = CredentialsFileStore::new(&many_lines_path)
        .unwrap()
        .with_limits(512 * 1024, JsonLimits::default())
        .unwrap();
    let line_err = many_store
        .set_ref(
            &credential_ref("EXTRA").unwrap(),
            SecretValue::new(new_sentinel.to_string()).unwrap(),
        )
        .unwrap_err();
    assert_eq!(line_err.code, CredentialsHostErrorCode::LimitExceeded);
    assert!(!format!("{line_err:?}").contains(keep_sentinel));
    assert!(!format!("{line_err:?}").contains(new_sentinel));
    assert!(!line_err.to_string().contains(keep_sentinel));
    assert!(!line_err.to_string().contains(new_sentinel));
    assert_eq!(fs::read_to_string(&many_lines_path).unwrap(), many_lines);
    many_store.close();

    // 3. CredentialsService preserves comments and still fires exact-once events.
    let svc_path = tmp.path().join("service.yaml");
    let svc_doc = concat!(
        "# service file\n",
        "version: 1\n",
        "refs:\n",
        "  # ref one\n",
        "  ONE_REF: first\n",
        "  # ref two\n",
        "  TWO_REF: second\n",
    );
    write_owner_only(&svc_path, svc_doc);

    let svc = CredentialsService::new(
        CredentialsFileStore::new(&svc_path).unwrap(),
        BTreeMap::new(),
    )
    .unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_cb = Arc::clone(&seen);
    let _guard = svc
        .on_reference_updated(move |reference| {
            seen_cb.lock().unwrap().push(reference.clone());
        })
        .unwrap();

    let one = credential_ref("ONE_REF").unwrap();
    let two = credential_ref("TWO_REF").unwrap();
    svc.set_ref(&two, SecretValue::new(new_sentinel.to_string()).unwrap())
        .unwrap();
    svc.unset_ref(&one).unwrap();

    assert_eq!(*seen.lock().unwrap(), vec![two.clone(), one.clone()]);
    let final_disk = fs::read_to_string(&svc_path).unwrap();
    assert_eq!(
        final_disk,
        format!(
            "# service file\nversion: 1\nrefs:\n  # ref two\n  TWO_REF: \"{new_sentinel}\"\n"
        )
    );
    let resolved = svc.resolve_ref(&two).unwrap().unwrap();
    assert_eq!(resolved.source, LocalCredentialSource::File);
    assert_eq!(resolved.value.expose_secret(), new_sentinel);
    assert!(!format!("{svc:?}").contains(new_sentinel));
    svc.close();
}
