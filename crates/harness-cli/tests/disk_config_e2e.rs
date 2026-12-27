//! End-to-end integration tests (`M1.5-008`) exercising the compiled `harnessx` binary with real
//! temporary-directory `cordis.yml`, `cordis:include`, and repeatable `--patch` files in argv
//! order, plus fail-closed error handling and M1 default parity.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

const HARNESSX_BIN: &str = env!("CARGO_BIN_EXE_harnessx");

struct TempDir {
    dir: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let unique = format!(
            "harnessx-disk-cfg-{}-{}-{}",
            tag,
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let dir = std::env::temp_dir().join(unique);
        fs::create_dir_all(&dir).unwrap();
        Self { dir }
    }

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        let full = self.dir.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&full, content).unwrap();
        full
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn run_harnessx_clean_env(args: &[&str], cwd: Option<&PathBuf>) -> Output {
    let mut cmd = Command::new(HARNESSX_BIN);
    cmd.args(args)
        .env_remove("HARNESSX_LLM_BASE_URL")
        .env_remove("DEEPSEEK_BASE_URL")
        .env_remove("HARNESSX_LLM_MODEL")
        .env_remove("HARNESSX_LLM_API_KEY_ENV")
        .env_remove("HARNESSX_LLM_PROVIDER_ID")
        .env_remove("DEEPSEEK_API_KEY");
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    cmd.output().expect("spawn harnessx binary")
}

#[test]
fn disk_config_and_ordered_patches_compose_dump_and_drive_plan_via_binary() {
    let ws = TempDir::new("compose");
    let secret = "sk-disk-config-secret-must-not-appear-44556677";

    ws.write(
        "sub/base.cordis.yml",
        &format!(
            r#"
- id: llm
  name: '@deepseek-ai/dsh-llm'
  provide: [llm]
  config:
    apiKey: '{secret}'
- id: tools
  name: '@deepseek-ai/dsh-tools'
  provide: [tools]
  inject: [llm]
  disabled: true
"#
        ),
    );

    let root_cfg = ws.write(
        "cordis.yml",
        r#"
- id: inc-base
  name: cordis:include
  config:
    path: sub/base.cordis.yml
- id: agent
  name: '@deepseek-ai/dsh-agent'
  inject: [llm, tools]
"#,
    );

    let patch1 = ws.write(
        "patch1.yml",
        r#"
- id: tools
  disabled: false
- insert:
    - id: audit-plugin
      name: '@deepseek-ai/dsh-audit'
      inject: [llm]
      disabled: false
"#,
    );

    let patch2 = ws.write(
        "patch2.yml",
        r#"
- id: audit-plugin
  disabled: true
"#,
    );

    // 1. `--dump-config` with `--config` + two `--patch` overlays in argv order.
    let dump_out = run_harnessx_clean_env(
        &[
            "--config",
            root_cfg.to_str().unwrap(),
            "--patch",
            patch1.to_str().unwrap(),
            "--patch",
            patch2.to_str().unwrap(),
            "--dump-config",
        ],
        Some(&ws.dir),
    );
    assert!(
        dump_out.status.success(),
        "expected exit 0, stderr: {}",
        String::from_utf8_lossy(&dump_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&dump_out.stdout);
    assert!(stdout.contains("entries: 4"));
    assert!(stdout.contains("id=llm name=@deepseek-ai/dsh-llm disabled=false"));
    assert!(stdout.contains("id=tools name=@deepseek-ai/dsh-tools disabled=false"));
    assert!(stdout.contains("id=audit-plugin name=@deepseek-ai/dsh-audit disabled=true"));
    assert!(stdout.contains("loader_plan: [llm, tools, agent]"));
    assert!(
        !stdout.contains(secret) && !stdout.contains("44556677"),
        "secret leaked into --dump-config stdout"
    );

    // 2. Reversing patch order changes effective result (proves argv order is honored).
    //    `patch2` before `patch1` fails closed because `audit-plugin` does not exist yet!
    let reversed_out = run_harnessx_clean_env(
        &[
            "--config",
            root_cfg.to_str().unwrap(),
            "--patch",
            patch2.to_str().unwrap(),
            "--patch",
            patch1.to_str().unwrap(),
            "--dump-config",
        ],
        Some(&ws.dir),
    );
    assert!(
        !reversed_out.status.success(),
        "reversed patch order referencing uninserted id must fail closed"
    );
    let rev_stderr = String::from_utf8_lossy(&reversed_out.stderr);
    assert!(rev_stderr.contains("NOT_FOUND"));
    assert!(rev_stderr.contains("audit-plugin"));

    // 3. Running without `--dump-config` executes offline demo using the disk-loaded config plan.
    let run_out = run_harnessx_clean_env(
        &[
            "--config",
            "cordis.yml",
            "--patch",
            "patch1.yml",
            "--patch",
            "patch2.yml",
        ],
        Some(&ws.dir),
    );
    assert!(
        run_out.status.success(),
        "expected exit 0, stderr: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let run_stdout = String::from_utf8_lossy(&run_out.stdout);
    assert!(run_stdout.contains("preset: config"));
    assert!(run_stdout.contains("loader_plan: [llm, tools, agent]"));
    assert!(!run_stdout.contains(secret));
}

#[test]
fn disk_config_extracts_agent_presets_and_honors_profile_flag_via_binary() {
    let ws = TempDir::new("presets");
    ws.write("root.cordis.yml", "[]\n");
    ws.write(
        "presets.patch.yml",
        r#"
- insert:
    - id: preset-minimal
      name: '@deepseek-ai/dsh-agent-preset'
      config:
        id: minimal
        order: 2
        plugins:
          - id: llm
            name: '@deepseek-ai/dsh-llm'
            provide: [llm]
          - id: agent
            name: '@deepseek-ai/dsh-agent'
            inject: [llm]
    - id: preset-standard
      name: '@deepseek-ai/dsh-agent-preset'
      config:
        id: standard
        order: 1
        plugins:
          - id: llm
            name: '@deepseek-ai/dsh-llm'
            provide: [llm]
          - id: tools
            name: '@deepseek-ai/dsh-tools'
            provide: [tools]
            inject: [llm]
          - id: agent
            name: '@deepseek-ai/dsh-agent'
            inject: [llm, tools]
"#,
    );

    let out_std = run_harnessx_clean_env(
        &[
            "--config",
            "root.cordis.yml",
            "--patch",
            "presets.patch.yml",
            "--dump-config",
        ],
        Some(&ws.dir),
    );
    assert!(out_std.status.success());
    let s_std = String::from_utf8_lossy(&out_std.stdout);
    assert!(s_std.contains("agent_presets: [minimal, standard]"));
    assert!(s_std.contains("selected_preset: standard"));
    assert!(s_std.contains("loader_plan: [llm, tools, agent]"));

    let out_min = run_harnessx_clean_env(
        &[
            "--config",
            "root.cordis.yml",
            "--patch",
            "presets.patch.yml",
            "--profile",
            "minimal",
            "--dump-config",
        ],
        Some(&ws.dir),
    );
    assert!(out_min.status.success());
    let s_min = String::from_utf8_lossy(&out_min.stdout);
    assert!(s_min.contains("selected_preset: minimal"));
    assert!(s_min.contains("loader_plan: [llm, agent]"));
}

#[test]
fn disk_config_fail_closed_cases_exit_nonzero_with_structured_error_and_no_fallback() {
    let ws = TempDir::new("fail-closed");

    // 1. Missing --config file
    let missing_cfg = run_harnessx_clean_env(&["--config", "does-not-exist.yml"], Some(&ws.dir));
    assert!(!missing_cfg.status.success());
    let err1 = String::from_utf8_lossy(&missing_cfg.stderr);
    assert!(err1.contains("NOT_FOUND"));
    assert!(!String::from_utf8_lossy(&missing_cfg.stdout).contains("preset: default"));

    // 2. Malformed YAML
    ws.write("malformed.yml", "- id: [broken\n");
    let bad_yaml = run_harnessx_clean_env(&["--config", "malformed.yml"], Some(&ws.dir));
    assert!(!bad_yaml.status.success());
    assert!(String::from_utf8_lossy(&bad_yaml.stderr).contains("SERIALIZATION_ERROR"));

    // 3. `!!js` tag (verbatim style from upstream bundle/base/cordis.patch.yml)
    ws.write(
        "js-tag.patch.yml",
        "- insert:\n    - id: hmr\n      name: '@deepseek-ai/dsh-hmr'\n      disabled: !!js \"!ctx.get('profileContext')\"\n",
    );
    let js_out = run_harnessx_clean_env(&["--patch", "js-tag.patch.yml"], Some(&ws.dir));
    assert!(!js_out.status.success());
    let js_err = String::from_utf8_lossy(&js_out.stderr);
    assert!(js_err.contains("INVALID_INPUT"));
    assert!(js_err.contains("!!js"));

    // 4. Patch referencing non-existent id
    ws.write("valid.yml", "- id: llm\n  name: llm\n  provide: [llm]\n");
    ws.write("ghost.patch.yml", "- id: missing-row\n  disabled: true\n");
    let ghost_out = run_harnessx_clean_env(
        &["--config", "valid.yml", "--patch", "ghost.patch.yml"],
        Some(&ws.dir),
    );
    assert!(!ghost_out.status.success());
    let ghost_err = String::from_utf8_lossy(&ghost_out.stderr);
    assert!(ghost_err.contains("NOT_FOUND"));
    assert!(ghost_err.contains("missing-row"));

    // 5. Circular `cordis:include`
    ws.write("a.yml", "- name: cordis:include\n  config:\n    path: b.yml\n");
    ws.write("b.yml", "- name: cordis:include\n  config:\n    path: a.yml\n");
    let cycle_out = run_harnessx_clean_env(&["--config", "a.yml"], Some(&ws.dir));
    assert!(!cycle_out.status.success());
    let cycle_err = String::from_utf8_lossy(&cycle_out.stderr);
    assert!(cycle_err.contains("INVALID_INPUT"));
    assert!(cycle_err.contains("a.yml -> b.yml -> a.yml"));

    // 6. Oversized YAML (>1 MiB)
    ws.write("huge.yml", &"a".repeat(1024 * 1024 + 16));
    let huge_out = run_harnessx_clean_env(&["--config", "huge.yml"], Some(&ws.dir));
    assert!(!huge_out.status.success());
    assert!(String::from_utf8_lossy(&huge_out.stderr).contains("INVALID_INPUT"));
}

#[test]
fn default_no_args_help_and_version_behavior_remains_unchanged() {
    let help = run_harnessx_clean_env(&["--help"], None);
    assert!(help.status.success());
    let help_s = String::from_utf8_lossy(&help.stdout);
    assert!(help_s.contains("USAGE:"));
    assert!(help_s.contains("--config <path>"));
    assert!(help_s.contains("--smoke-live"));

    let ver = run_harnessx_clean_env(&["--version"], None);
    assert!(ver.status.success());
    assert!(String::from_utf8_lossy(&ver.stdout).contains("0.4.0rc1"));

    let demo = run_harnessx_clean_env(&[], None);
    assert!(demo.status.success());
    let demo_s = String::from_utf8_lossy(&demo.stdout);
    assert!(demo_s.contains("preset: default"));
    assert!(demo_s.contains("loader_plan: [llm, tools, agent]"));
    assert!(demo_s.contains("intercepted(APPROVAL_REJECTED)"));
    assert!(demo_s.contains("succeeded(wrote:draft-2)"));
}
