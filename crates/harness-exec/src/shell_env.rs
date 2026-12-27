//! Managed `DSH_*` shell environment registry (`ShellEnvRegistry`) and structured error codes.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/shell/shell-env/src/index.ts:44-220` (`BashEnvVariable`,
//!     `BashEnvContributor`, `BashEnvVariableInfo`, `RESERVED_BASH_ENV_KEYS`,
//!     `BASH_ENV_KEY_SUFFIX`, `ShellEnvRegistry::register`, `collect`, `list`)
//!   - `upstream/dsh/packages/shell/shell-env/src/error.ts:10-27` (`SHELL_ENV_ERROR_CODES`,
//!     `ShellEnvErrorCode`, `ShellEnvError`)
//!   - `upstream/dsh/packages/util/home-paths/src/index.ts:10-137` (`DSH_HOME_ENV`,
//!     `DSH_HOME_DIR_NAME`, `resolveDshHome`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `docs/blood-design.md` §7 & `AGENTS.md` §6 (structured error codes + actionable fix hints;
//!     contributor ownership conflicts fail at registration before the first command executes)
//! - **Own design (`own-design`)**:
//!   - `ShellEnvValue` enum (`String` / `NonString`) models runtime contributor validation so
//!     non-string contributions fail with `SHELL_ENV_CONTRIBUTION_INVALID` matching upstream.
//!   - Built-ins in M2-batch1 cover `DSH_HOME`, `DSH_SHELL=1`, and optional `DSH_SESSION_ID`;
//!     `DSH_PROFILE` / `DSH_PROFILE_DIR` / `DSH_INSTALL_DIR` / `DSH_NODE_EXECUTABLE` remain
//!     reserved keys (cannot be claimed by contributors) and await `app-boot` profileContext
//!     wiring (see `docs/tasks/M2-batch1.yaml` `known_differences`).

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use harness_types::{ErrorCode, HarnessError};

use crate::subprocess::{DshEnvironment, DSH_ENV_PREFIX};

/// Built-in reserved environment key for DeepSeek Harness home directory (`home-paths/src/index.ts:17`).
pub const DSH_HOME_KEY: &str = "DSH_HOME";
/// Built-in reserved environment key marking a harness shell (`shell-env/src/index.ts:73`).
pub const DSH_SHELL_KEY: &str = "DSH_SHELL";
/// Built-in reserved environment key for the active session id (`shell-env/src/index.ts:74`).
pub const DSH_SESSION_ID_KEY: &str = "DSH_SESSION_ID";
/// Built-in reserved environment key for active profile name (`shell-env/src/index.ts:75`).
pub const DSH_PROFILE_KEY: &str = "DSH_PROFILE";
/// Built-in reserved environment key for active profile directory (`shell-env/src/index.ts:76`).
pub const DSH_PROFILE_DIR_KEY: &str = "DSH_PROFILE_DIR";
/// Built-in reserved environment key for install directory (`shell-env/src/index.ts:77`).
pub const DSH_INSTALL_DIR_KEY: &str = "DSH_INSTALL_DIR";
/// Built-in reserved environment key for launcher node executable (`shell-env/src/index.ts:78`).
pub const DSH_NODE_EXECUTABLE_KEY: &str = "DSH_NODE_EXECUTABLE";

/// Built-in keys reserved by [`ShellEnvRegistry`] that contributors cannot claim
/// (`upstream/dsh/packages/shell/shell-env/src/index.ts:79-87`).
pub const RESERVED_BASH_ENV_KEYS: [&str; 7] = [
    DSH_HOME_KEY,
    DSH_SHELL_KEY,
    DSH_SESSION_ID_KEY,
    DSH_PROFILE_KEY,
    DSH_PROFILE_DIR_KEY,
    DSH_INSTALL_DIR_KEY,
    DSH_NODE_EXECUTABLE_KEY,
];

/// Every stable [`ShellEnvErrorCode`] string identifier
/// (`upstream/dsh/packages/shell/shell-env/src/error.ts:10`).
pub const SHELL_ENV_ERROR_CODES: [&str; 1] = ["SHELL_ENV_CONTRIBUTION_INVALID"];

/// Machine-routable shell-env failure codes
/// (`upstream/dsh/packages/shell/shell-env/src/error.ts:10-13`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShellEnvErrorCode {
    /// A registered contributor returned an undeclared key or a non-string value.
    ContributionInvalid,
}

impl ShellEnvErrorCode {
    /// Exact uppercase string matching upstream `SHELL_ENV_ERROR_CODES`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ContributionInvalid => "SHELL_ENV_CONTRIBUTION_INVALID",
        }
    }
}

impl fmt::Display for ShellEnvErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured shell-env failure carrying a stable [`ShellEnvErrorCode`]
/// (`upstream/dsh/packages/shell/shell-env/src/error.ts:16-27`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellEnvError {
    pub code: ShellEnvErrorCode,
    pub message: String,
}

impl ShellEnvError {
    /// Construct a `SHELL_ENV_CONTRIBUTION_INVALID` error.
    pub fn contribution_invalid(message: impl Into<String>) -> Self {
        Self {
            code: ShellEnvErrorCode::ContributionInvalid,
            message: message.into(),
        }
    }
}

impl fmt::Display for ShellEnvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for ShellEnvError {}

impl From<ShellEnvError> for HarnessError {
    fn from(err: ShellEnvError) -> Self {
        HarnessError::new(
            ErrorCode::InvalidInput,
            "declared DSH_* keys mapped to string values",
            format!("{}: {}", err.code.as_str(), err.message),
            "harness-exec::shell_env::ShellEnvRegistry::collect (upstream: packages/shell/shell-env/src/index.ts)",
            "return only keys declared in BashEnvContributor::variables with ShellEnvValue::String values",
        )
    }
}

/// Model-visible metadata for one managed `DSH_*` environment variable
/// (`upstream/dsh/packages/shell/shell-env/src/index.ts:44-47`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BashEnvVariable {
    pub description: String,
}

impl BashEnvVariable {
    pub fn new(description: impl Into<String>) -> Self {
        Self {
            description: description.into(),
        }
    }
}

/// Enumerable variable declaration returned by [`ShellEnvRegistry::list`]
/// (`upstream/dsh/packages/shell/shell-env/src/index.ts:66-71`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BashEnvVariableInfo {
    pub contributor: String,
    pub key: String,
    pub description: String,
}

/// Value returned by a [`BashEnvContributor`] resolver.
///
/// Mirrors upstream runtime string-type validation (`shell-env/src/index.ts:190-195`): non-string
/// variants fail `collect()` with `SHELL_ENV_CONTRIBUTION_INVALID`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShellEnvValue {
    String(String),
    NonString(String),
}

impl From<String> for ShellEnvValue {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

impl From<&str> for ShellEnvValue {
    fn from(value: &str) -> Self {
        Self::String(value.to_owned())
    }
}

/// Per-execution resolver callback for a [`BashEnvContributor`].
pub type ShellEnvResolver =
    Arc<dyn Fn(Option<&str>) -> BTreeMap<String, ShellEnvValue> + Send + Sync>;

/// Plugin contribution to the managed `DSH_*` environment of each shell execution
/// (`upstream/dsh/packages/shell/shell-env/src/index.ts:54-63`).
#[derive(Clone)]
pub struct BashEnvContributor {
    pub name: String,
    pub variables: BTreeMap<String, BashEnvVariable>,
    pub resolve: ShellEnvResolver,
}

impl fmt::Debug for BashEnvContributor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BashEnvContributor")
            .field("name", &self.name)
            .field("variables", &self.variables)
            .finish()
    }
}

impl BashEnvContributor {
    /// Construct a [`BashEnvContributor`] from a name, declared variable map, and resolver closure.
    pub fn new<F>(
        name: impl Into<String>,
        variables: BTreeMap<String, BashEnvVariable>,
        resolve: F,
    ) -> Self
    where
        F: Fn(Option<&str>) -> BTreeMap<String, ShellEnvValue> + Send + Sync + 'static,
    {
        Self {
            name: name.into(),
            variables,
            resolve: Arc::new(resolve),
        }
    }
}

/// Validate a managed environment variable key against `DSH_` prefix + `^[A-Z][A-Z0-9_]*$` suffix
/// (`upstream/dsh/packages/shell/shell-env/src/index.ts:88,128-131`).
pub fn is_valid_dsh_env_key(key: &str) -> bool {
    let Some(suffix) = key.strip_prefix(DSH_ENV_PREFIX) else {
        return false;
    };
    let mut bytes = suffix.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !first.is_ascii_uppercase() {
        return false;
    }
    bytes.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// Resolve `DSH_HOME` with precedence: explicit configured path > `$DSH_HOME` > `~/.dsh`
/// (`upstream/dsh/packages/util/home-paths/src/index.ts:135-137`).
pub fn resolve_dsh_home(configured: Option<&Path>) -> PathBuf {
    let env_val = std::env::var(DSH_HOME_KEY).ok();
    let home_dir = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    resolve_dsh_home_with_env(
        configured.and_then(|p| p.to_str()),
        env_val.as_deref(),
        home_dir.as_deref(),
    )
}

/// Pure-input variant of [`resolve_dsh_home`] for deterministic testing.
pub fn resolve_dsh_home_with_env(
    configured: Option<&str>,
    dsh_home_env: Option<&str>,
    home_dir: Option<&Path>,
) -> PathBuf {
    let selected = if let Some(cfg) = configured.filter(|s| !s.trim().is_empty()) {
        expand_home_prefix(cfg, home_dir)
    } else if let Some(from_env) = dsh_home_env.filter(|s| !s.trim().is_empty()) {
        expand_home_prefix(from_env, home_dir)
    } else if let Some(home) = home_dir {
        home.join(".dsh")
    } else {
        PathBuf::from(".dsh")
    };

    if selected.is_absolute() {
        selected
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(&selected))
            .unwrap_or(selected)
    }
}

fn expand_home_prefix(raw: &str, home_dir: Option<&Path>) -> PathBuf {
    if raw == "~" {
        if let Some(home) = home_dir {
            return home.to_path_buf();
        }
    } else if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\")) {
        if let Some(home) = home_dir {
            return home.join(rest);
        }
    }
    PathBuf::from(raw)
}

#[derive(Default)]
struct RegistryState {
    contributors: BTreeMap<String, BashEnvContributor>,
    key_owners: BTreeMap<String, String>,
}

/// Thread-safe registry for trusted, per-execution `DSH_*` variables
/// (`upstream/dsh/packages/shell/shell-env/src/index.ts:97-219`).
pub struct ShellEnvRegistry {
    dsh_home: PathBuf,
    state: Mutex<RegistryState>,
}

impl fmt::Debug for ShellEnvRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShellEnvRegistry")
            .field("dsh_home", &self.dsh_home)
            .finish()
    }
}

impl ShellEnvRegistry {
    /// Construct a [`ShellEnvRegistry`], resolving `DSH_HOME` from `dsh_home`, `$DSH_HOME`, or `~/.dsh`.
    pub fn new(dsh_home: Option<PathBuf>) -> Self {
        Self {
            dsh_home: resolve_dsh_home(dsh_home.as_deref()),
            state: Mutex::new(RegistryState::default()),
        }
    }

    /// Resolved `DSH_HOME` path owned by this registry.
    pub fn dsh_home(&self) -> &Path {
        &self.dsh_home
    }

    /// Register one [`BashEnvContributor`] with upfront ownership and format validation
    /// (`upstream/dsh/packages/shell/shell-env/src/index.ts:116-153`).
    pub fn register(&self, contributor: BashEnvContributor) -> Result<(), HarnessError> {
        let mut st = self.state.lock().expect("shell-env registry mutex poisoned");

        if contributor.name.trim().is_empty() {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "non-empty bash env contributor name",
                format!("name = {:?}", contributor.name),
                "harness-exec::shell_env::ShellEnvRegistry::register",
                "supply a non-empty unique contributor name",
            ));
        }
        if st.contributors.contains_key(&contributor.name) {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                format!("unique contributor name (not {:?})", contributor.name),
                format!("contributor {:?} is already registered", contributor.name),
                "harness-exec::shell_env::ShellEnvRegistry::register",
                "unregister the existing contributor or choose a distinct name",
            ));
        }

        for (key, variable) in &contributor.variables {
            if !is_valid_dsh_env_key(key) {
                return Err(HarnessError::new(
                    ErrorCode::InvalidInput,
                    "DSH_ prefix followed by [A-Z][A-Z0-9_]*",
                    format!(
                        "bash env contributor {:?} declared invalid key {:?}",
                        contributor.name, key
                    ),
                    "harness-exec::shell_env::ShellEnvRegistry::register",
                    "rename the variable to match ^DSH_[A-Z][A-Z0-9_]*$",
                ));
            }
            if RESERVED_BASH_ENV_KEYS.contains(&key.as_str()) {
                return Err(HarnessError::new(
                    ErrorCode::InvalidInput,
                    "non-reserved DSH_* environment key",
                    format!(
                        "bash env contributor {:?} cannot own reserved key {:?}",
                        contributor.name, key
                    ),
                    "harness-exec::shell_env::ShellEnvRegistry::register",
                    "choose a plugin-specific DSH_* key outside RESERVED_BASH_ENV_KEYS",
                ));
            }
            if variable.description.trim().is_empty() {
                return Err(HarnessError::new(
                    ErrorCode::InvalidInput,
                    format!("non-empty description for key {key:?}"),
                    format!(
                        "bash env contributor {:?} left description empty for {:?}",
                        contributor.name, key
                    ),
                    "harness-exec::shell_env::ShellEnvRegistry::register",
                    "provide a concise description in BashEnvVariable::description",
                ));
            }
            if let Some(owner) = st.key_owners.get(key) {
                return Err(HarnessError::new(
                    ErrorCode::InvalidInput,
                    format!("unclaimed DSH_* key {key:?}"),
                    format!(
                        "bash env key {:?} is already owned by contributor {:?}; contributor {:?} cannot also own it",
                        key, owner, contributor.name
                    ),
                    "harness-exec::shell_env::ShellEnvRegistry::register",
                    "resolve the ownership conflict by choosing a unique DSH_* key",
                ));
            }
        }

        for key in contributor.variables.keys() {
            st.key_owners.insert(key.clone(), contributor.name.clone());
        }
        st.contributors
            .insert(contributor.name.clone(), contributor);
        Ok(())
    }

    /// Unregister a previously registered contributor by name, releasing all keys it owned.
    pub fn unregister(&self, name: &str) -> bool {
        let mut st = self.state.lock().expect("shell-env registry mutex poisoned");
        let Some(removed) = st.contributors.remove(name) else {
            return false;
        };
        for key in removed.variables.keys() {
            st.key_owners.remove(key);
        }
        true
    }

    /// Build the trusted `DSH_*` snapshot for one shell execution
    /// (`upstream/dsh/packages/shell/shell-env/src/index.ts:160-204`).
    ///
    /// Includes built-ins (`DSH_HOME`, `DSH_SHELL=1`, optional `DSH_SESSION_ID`) and all
    /// contributor-resolved values. Rejects undeclared keys or non-string values with
    /// [`ShellEnvErrorCode::ContributionInvalid`] (`SHELL_ENV_CONTRIBUTION_INVALID`).
    pub fn collect(&self, session_id: Option<&str>) -> Result<DshEnvironment, ShellEnvError> {
        let mut values: DshEnvironment = BTreeMap::new();
        values.insert(
            DSH_HOME_KEY.to_owned(),
            self.dsh_home.to_string_lossy().into_owned(),
        );
        values.insert(DSH_SHELL_KEY.to_owned(), "1".to_owned());
        if let Some(sid) = session_id {
            values.insert(DSH_SESSION_ID_KEY.to_owned(), sid.to_owned());
        }

        // Snapshot contributors sorted by name (`BTreeMap` iteration order) before running callbacks.
        let contributors: Vec<BashEnvContributor> = {
            let st = self.state.lock().expect("shell-env registry mutex poisoned");
            st.contributors.values().cloned().collect()
        };

        for contributor in contributors {
            let resolved = (contributor.resolve)(session_id);
            for (key, value) in resolved {
                if !contributor.variables.contains_key(&key) {
                    return Err(ShellEnvError::contribution_invalid(format!(
                        "bash env contributor {:?} returned undeclared key {:?}",
                        contributor.name, key
                    )));
                }
                match value {
                    ShellEnvValue::String(text) => {
                        values.insert(key, text);
                    }
                    ShellEnvValue::NonString(kind) => {
                        return Err(ShellEnvError::contribution_invalid(format!(
                            "bash env contributor {:?} returned a non-string ({}) value for {:?}",
                            contributor.name, kind, key
                        )));
                    }
                }
            }
        }

        Ok(values)
    }

    /// Enumerate all plugin-contributed variable declarations sorted by environment variable name
    /// (`upstream/dsh/packages/shell/shell-env/src/index.ts:212-218`).
    pub fn list(&self) -> Vec<BashEnvVariableInfo> {
        let st = self.state.lock().expect("shell-env registry mutex poisoned");
        let mut out: Vec<BashEnvVariableInfo> = st
            .contributors
            .values()
            .flat_map(|contributor| {
                contributor.variables.iter().map(|(key, var)| BashEnvVariableInfo {
                    contributor: contributor.name.clone(),
                    key: key.clone(),
                    description: var.description.clone(),
                })
            })
            .collect();
        out.sort_by(|a, b| a.key.cmp(&b.key));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn var_map(entries: &[(&str, &str)]) -> BTreeMap<String, BashEnvVariable> {
        entries
            .iter()
            .map(|(k, d)| ((*k).to_owned(), BashEnvVariable::new(*d)))
            .collect()
    }

    #[test]
    fn resolve_dsh_home_precedence_and_tilde_expansion() {
        let fake_home = Path::new("/tmp/fake-user-home");

        assert_eq!(
            resolve_dsh_home_with_env(Some("/custom/dsh"), Some("/env/dsh"), Some(fake_home)),
            PathBuf::from("/custom/dsh")
        );
        assert_eq!(
            resolve_dsh_home_with_env(None, Some("/env/dsh"), Some(fake_home)),
            PathBuf::from("/env/dsh")
        );
        assert_eq!(
            resolve_dsh_home_with_env(None, Some("   "), Some(fake_home)),
            PathBuf::from("/tmp/fake-user-home/.dsh")
        );
        assert_eq!(
            resolve_dsh_home_with_env(Some("~/my-dsh"), None, Some(fake_home)),
            PathBuf::from("/tmp/fake-user-home/my-dsh")
        );
    }

    #[test]
    fn registry_rejects_invalid_names_keys_reserved_keys_and_conflicts() {
        let reg = ShellEnvRegistry::new(Some(PathBuf::from("/tmp/dsh-home")));

        // Empty contributor name
        let err = reg
            .register(BashEnvContributor::new("  ", var_map(&[]), |_| BTreeMap::new()))
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);

        // Invalid key formats
        for bad_key in [
            "FOO_BAR",
            "DSH_",
            "DSH_lower",
            "DSH_1DIGIT",
            "DSH_BAD-CHAR",
        ] {
            let err = reg
                .register(BashEnvContributor::new(
                    "bad-key-plugin",
                    var_map(&[(bad_key, "desc")]),
                    |_| BTreeMap::new(),
                ))
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidInput, "expected rejection for {bad_key}");
        }

        // Every reserved key is rejected
        for reserved in RESERVED_BASH_ENV_KEYS {
            let err = reg
                .register(BashEnvContributor::new(
                    "reserved-plugin",
                    var_map(&[(reserved, "desc")]),
                    |_| BTreeMap::new(),
                ))
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidInput, "expected rejection for reserved {reserved}");
        }

        // Empty description rejected
        let err = reg
            .register(BashEnvContributor::new(
                "empty-desc",
                var_map(&[("DSH_VALID", "   ")]),
                |_| BTreeMap::new(),
            ))
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);

        // Valid registration succeeds
        reg.register(BashEnvContributor::new(
            "plugin-a",
            var_map(&[
                ("DSH_ZEBRA", "Zebra fact"),
                ("DSH_ALPHA", "Alpha fact"),
            ]),
            |_| BTreeMap::new(),
        ))
        .unwrap();

        // Duplicate contributor name rejected
        let err = reg
            .register(BashEnvContributor::new(
                "plugin-a",
                var_map(&[("DSH_OTHER", "Other")]),
                |_| BTreeMap::new(),
            ))
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);

        // Duplicate key owned by another contributor rejected (and atomic: DSH_NEW not registered)
        let err = reg
            .register(BashEnvContributor::new(
                "plugin-b",
                var_map(&[("DSH_NEW", "New"), ("DSH_ALPHA", "Conflict")]),
                |_| BTreeMap::new(),
            ))
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);

        // list() sorted by key and unaffected by failed registration
        let listed = reg.list();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].key, "DSH_ALPHA");
        assert_eq!(listed[1].key, "DSH_ZEBRA");
    }

    #[test]
    fn registry_collect_builtins_contributions_and_rejects_undeclared_or_non_string() {
        let reg = ShellEnvRegistry::new(Some(PathBuf::from("/tmp/dsh-home")));

        // Built-ins without session id
        let base = reg.collect(None).unwrap();
        assert_eq!(base.get(DSH_HOME_KEY).map(String::as_str), Some("/tmp/dsh-home"));
        assert_eq!(base.get(DSH_SHELL_KEY).map(String::as_str), Some("1"));
        assert!(!base.contains_key(DSH_SESSION_ID_KEY));

        // Built-ins with session id + valid contributor
        reg.register(BashEnvContributor::new(
            "ctx-plugin",
            var_map(&[("DSH_CUSTOM_TAG", "Session tag")]),
            |sid| {
                let mut m = BTreeMap::new();
                if let Some(s) = sid {
                    m.insert(
                        "DSH_CUSTOM_TAG".to_owned(),
                        ShellEnvValue::from(format!("tag-{s}")),
                    );
                }
                m
            },
        ))
        .unwrap();

        let with_sid = reg.collect(Some("sess-42")).unwrap();
        assert_eq!(with_sid.get(DSH_SESSION_ID_KEY).map(String::as_str), Some("sess-42"));
        assert_eq!(with_sid.get("DSH_CUSTOM_TAG").map(String::as_str), Some("tag-sess-42"));

        // Undeclared key -> SHELL_ENV_CONTRIBUTION_INVALID
        reg.register(BashEnvContributor::new(
            "rogue-key",
            var_map(&[("DSH_DECLARED", "Declared")]),
            |_| {
                let mut m = BTreeMap::new();
                m.insert("DSH_UNDECLARED".to_owned(), ShellEnvValue::from("bad"));
                m
            },
        ))
        .unwrap();
        let err = reg.collect(None).unwrap_err();
        assert_eq!(err.code, ShellEnvErrorCode::ContributionInvalid);
        assert_eq!(err.code.as_str(), "SHELL_ENV_CONTRIBUTION_INVALID");
        assert!(reg.unregister("rogue-key"));

        // Non-string value -> SHELL_ENV_CONTRIBUTION_INVALID
        reg.register(BashEnvContributor::new(
            "rogue-type",
            var_map(&[("DSH_NUM", "Declared num")]),
            |_| {
                let mut m = BTreeMap::new();
                m.insert(
                    "DSH_NUM".to_owned(),
                    ShellEnvValue::NonString("number".to_owned()),
                );
                m
            },
        ))
        .unwrap();
        let err = reg.collect(None).unwrap_err();
        assert_eq!(err.code, ShellEnvErrorCode::ContributionInvalid);
        assert_eq!(err.code.as_str(), "SHELL_ENV_CONTRIBUTION_INVALID");
        let he: HarnessError = err.into();
        assert_eq!(he.code, ErrorCode::InvalidInput);
    }
}
