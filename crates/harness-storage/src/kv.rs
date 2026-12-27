//! Non-session KV storage domain/key types, `KvBackend` trait, `MemoryKvBackend`, and
//! `FsCap`-backed `JsonlKvBackend`.
//!
//! Provenance:
//! - DSH: `upstream/dsh/packages/bundle/base/cordis.patch.yml:196-205` (`storage`, `storage-json`,
//!   `storage-domain` under `storages/`).
//! - Blood: `upstream/blood-guide/effects.txt:5-23` (pure injected `FsCap`, zero `std::fs`).
//! - Own design (`own-design`): `StorageDomain` forbids reserved session-log domain names
//!   (`session`, `sessions`) and `SafePath` confines all persisted files beneath the storage root.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Mutex;

use harness_caps::FsCap;
use harness_types::{ErrorCode, HarnessError, SafePath};

/// Validated non-session storage domain identifier (`^[a-z][a-z0-9_-]*$`).
///
/// Rejects reserved append-only session-log domains (`"session"`, `"sessions"`) to keep
/// mutable KV storage strictly isolated from `harness-log` (Invariant #1).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageDomain(String);

impl StorageDomain {
    /// Validate and construct a non-session [`StorageDomain`].
    pub fn new(raw: impl AsRef<str>) -> Result<Self, HarnessError> {
        let s = raw.as_ref();
        let bytes = s.as_bytes();
        let valid_chars = !bytes.is_empty()
            && bytes[0].is_ascii_lowercase()
            && bytes[1..]
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-');
        if !valid_chars {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "lowercase storage domain matching ^[a-z][a-z0-9_-]*$",
                format!("{s:?}"),
                "harness-storage::kv::StorageDomain::new",
                "use a lowercase domain identifier such as `workspaces` or `projcache`",
            ));
        }
        if s == "session" || s == "sessions" {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "non-session storage domain (must not be `session` or `sessions`)",
                format!("reserved session domain `{s}`"),
                "harness-storage::kv::StorageDomain::new",
                "store session transcripts via `harness-log` AppendOnlyLog instead of mutable KV storage",
            ));
        }
        Ok(Self(s.to_owned()))
    }

    /// Borrow the validated domain name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for StorageDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated single-segment storage key (`^[A-Za-z0-9][A-Za-z0-9._-]*$`).
///
/// Disallows path separators, `..`, NUL, and empty strings so keys cannot escape storage bounds.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageKey(String);

impl StorageKey {
    /// Validate and construct a [`StorageKey`].
    pub fn new(raw: impl AsRef<str>) -> Result<Self, HarnessError> {
        let s = raw.as_ref();
        let bytes = s.as_bytes();
        let valid = !bytes.is_empty()
            && bytes[0].is_ascii_alphanumeric()
            && !s.contains("..")
            && bytes[1..]
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'.' | b'_' | b'-'));
        if !valid {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "storage key matching ^[A-Za-z0-9][A-Za-z0-9._-]*$ without `..`",
                format!("{s:?}"),
                "harness-storage::kv::StorageKey::new",
                "use an alphanumeric key without path separators or `..` segments",
            ));
        }
        Ok(Self(s.to_owned()))
    }

    /// Borrow the validated key string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for StorageKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Non-session key-value storage backend (`Send + Sync`).
pub trait KvBackend: Send + Sync {
    /// Stable backend identifier (e.g. `"memory"`, `"jsonl"`).
    fn backend_name(&self) -> &str;

    /// Read a key from `domain`, or `None` if absent.
    fn get(&self, domain: &StorageDomain, key: &StorageKey) -> Result<Option<String>, HarnessError>;

    /// Write or overwrite a key in `domain`.
    fn set(
        &self,
        domain: &StorageDomain,
        key: &StorageKey,
        value: &str,
    ) -> Result<(), HarnessError>;

    /// Delete a key from `domain`, returning `true` if the key existed.
    fn delete(&self, domain: &StorageDomain, key: &StorageKey) -> Result<bool, HarnessError>;

    /// List all present keys in `domain` in deterministic sorted order.
    fn list_keys(&self, domain: &StorageDomain) -> Result<Vec<StorageKey>, HarnessError>;
}

/// Thread-safe in-memory [`KvBackend`] for deterministic testing and ephemeral state.
#[derive(Debug, Default)]
pub struct MemoryKvBackend {
    data: Mutex<BTreeMap<String, BTreeMap<String, String>>>,
}

impl MemoryKvBackend {
    /// Construct an empty in-memory KV backend.
    pub fn new() -> Self {
        Self::default()
    }
}

impl KvBackend for MemoryKvBackend {
    fn backend_name(&self) -> &str {
        "memory"
    }

    fn get(&self, domain: &StorageDomain, key: &StorageKey) -> Result<Option<String>, HarnessError> {
        let guard = self.data.lock().expect("MemoryKvBackend mutex poisoned");
        Ok(guard
            .get(domain.as_str())
            .and_then(|d| d.get(key.as_str()))
            .cloned())
    }

    fn set(
        &self,
        domain: &StorageDomain,
        key: &StorageKey,
        value: &str,
    ) -> Result<(), HarnessError> {
        let mut guard = self.data.lock().expect("MemoryKvBackend mutex poisoned");
        guard
            .entry(domain.as_str().to_owned())
            .or_default()
            .insert(key.as_str().to_owned(), value.to_owned());
        Ok(())
    }

    fn delete(&self, domain: &StorageDomain, key: &StorageKey) -> Result<bool, HarnessError> {
        let mut guard = self.data.lock().expect("MemoryKvBackend mutex poisoned");
        Ok(guard
            .get_mut(domain.as_str())
            .and_then(|d| d.remove(key.as_str()))
            .is_some())
    }

    fn list_keys(&self, domain: &StorageDomain) -> Result<Vec<StorageKey>, HarnessError> {
        let guard = self.data.lock().expect("MemoryKvBackend mutex poisoned");
        let Some(map) = guard.get(domain.as_str()) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::with_capacity(map.len());
        for k in map.keys() {
            out.push(StorageKey::new(k)?);
        }
        Ok(out)
    }
}

/// `FsCap`-backed JSONL KV store confined under a [`SafePath`] root directory.
///
/// Each domain persists to `<root>/<domain>.jsonl` using single-line JSON records
/// (`{"op":"set","k":"...","v":"..."}` / `{"op":"del","k":"..."}`). Zero direct `std::fs`.
#[derive(Debug)]
pub struct JsonlKvBackend<F: FsCap> {
    fs: F,
    root: SafePath,
    lock: Mutex<()>,
}

impl<F: FsCap> JsonlKvBackend<F> {
    /// Create a JSONL KV backend rooted at `root` (e.g. `SafePath::new("storages")`).
    pub fn new(fs: F, root: SafePath) -> Self {
        Self {
            fs,
            root,
            lock: Mutex::new(()),
        }
    }

    /// Borrow the root [`SafePath`].
    pub fn root(&self) -> &SafePath {
        &self.root
    }

    /// Compute the confined [`SafePath`] for `domain`'s JSONL file (`<root>/<domain>.jsonl`).
    pub fn domain_path(&self, domain: &StorageDomain) -> Result<SafePath, HarnessError> {
        self.root.join(format!("{}.jsonl", domain.as_str()))
    }

    /// Rewrite `<root>/<domain>.jsonl` with only live keys in deterministic sorted order.
    pub fn compact(&self, domain: &StorageDomain) -> Result<usize, HarnessError> {
        let _guard = self.lock.lock().expect("JsonlKvBackend mutex poisoned");
        let path = self.domain_path(domain)?;
        let state = self.replay_domain(&path)?;
        let mut buf = String::new();
        for (k, v) in &state {
            buf.push_str(&encode_set_record(k, v));
            buf.push('\n');
        }
        self.fs.write_string(&path, &buf)?;
        Ok(state.len())
    }

    fn replay_domain(&self, path: &SafePath) -> Result<BTreeMap<String, String>, HarnessError> {
        if !self.fs.exists(path)? {
            return Ok(BTreeMap::new());
        }
        let raw = self.fs.read_to_string(path)?;
        let mut map = BTreeMap::new();
        for (idx, line) in raw.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            match decode_kv_record(line).map_err(|mut err| {
                err.location = format!("{} (path `{}`, line {})", err.location, path, idx + 1);
                err
            })? {
                KvRecord::Set { key, value } => {
                    map.insert(key, value);
                }
                KvRecord::Del { key } => {
                    map.remove(&key);
                }
            }
        }
        Ok(map)
    }
}

impl<F: FsCap> KvBackend for JsonlKvBackend<F> {
    fn backend_name(&self) -> &str {
        "jsonl"
    }

    fn get(&self, domain: &StorageDomain, key: &StorageKey) -> Result<Option<String>, HarnessError> {
        let _guard = self.lock.lock().expect("JsonlKvBackend mutex poisoned");
        let path = self.domain_path(domain)?;
        let state = self.replay_domain(&path)?;
        Ok(state.get(key.as_str()).cloned())
    }

    fn set(
        &self,
        domain: &StorageDomain,
        key: &StorageKey,
        value: &str,
    ) -> Result<(), HarnessError> {
        let _guard = self.lock.lock().expect("JsonlKvBackend mutex poisoned");
        let path = self.domain_path(domain)?;
        let line = encode_set_record(key.as_str(), value);
        self.fs.append_line(&path, &line)
    }

    fn delete(&self, domain: &StorageDomain, key: &StorageKey) -> Result<bool, HarnessError> {
        let _guard = self.lock.lock().expect("JsonlKvBackend mutex poisoned");
        let path = self.domain_path(domain)?;
        let state = self.replay_domain(&path)?;
        let existed = state.contains_key(key.as_str());
        if existed {
            let line = encode_del_record(key.as_str());
            self.fs.append_line(&path, &line)?;
        }
        Ok(existed)
    }

    fn list_keys(&self, domain: &StorageDomain) -> Result<Vec<StorageKey>, HarnessError> {
        let _guard = self.lock.lock().expect("JsonlKvBackend mutex poisoned");
        let path = self.domain_path(domain)?;
        let state = self.replay_domain(&path)?;
        let mut out = Vec::with_capacity(state.len());
        for k in state.keys() {
            out.push(StorageKey::new(k)?);
        }
        Ok(out)
    }
}

enum KvRecord {
    Set { key: String, value: String },
    Del { key: String },
}

fn push_escaped_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn encode_set_record(key: &str, value: &str) -> String {
    let mut out = String::with_capacity(key.len() + value.len() + 32);
    out.push_str(r#"{"op":"set","k":"#);
    push_escaped_str(&mut out, key);
    out.push_str(r#","v":"#);
    push_escaped_str(&mut out, value);
    out.push('}');
    out
}

fn encode_del_record(key: &str) -> String {
    let mut out = String::with_capacity(key.len() + 24);
    out.push_str(r#"{"op":"del","k":"#);
    push_escaped_str(&mut out, key);
    out.push('}');
    out
}

fn decode_kv_record(line: &str) -> Result<KvRecord, HarnessError> {
    let mut fields = parse_flat_string_object(line)?;
    let op = fields.remove("op").ok_or_else(|| {
        HarnessError::new(
            ErrorCode::CorruptLog,
            "`op` field in KV JSONL record",
            "missing `op` field",
            "harness-storage::kv::decode_kv_record",
            "ensure each line is encoded by JsonlKvBackend",
        )
    })?;
    let key = fields.remove("k").ok_or_else(|| {
        HarnessError::new(
            ErrorCode::CorruptLog,
            "`k` field in KV JSONL record",
            "missing `k` field",
            "harness-storage::kv::decode_kv_record",
            "ensure each line carries key field `k`",
        )
    })?;
    // Validate key format on reload as defense-in-depth.
    let _ = StorageKey::new(&key).map_err(|e| {
        HarnessError::new(
            ErrorCode::CorruptLog,
            e.expected,
            e.found,
            "harness-storage::kv::decode_kv_record",
            "repair or reject corrupt storage key in KV JSONL file",
        )
    })?;

    match op.as_str() {
        "set" => {
            let value = fields.remove("v").ok_or_else(|| {
                HarnessError::new(
                    ErrorCode::CorruptLog,
                    "`v` field for `set` record",
                    "missing `v` field",
                    "harness-storage::kv::decode_kv_record",
                    "ensure `set` records carry value field `v`",
                )
            })?;
            if !fields.is_empty() {
                return Err(HarnessError::new(
                    ErrorCode::CorruptLog,
                    "no extra fields in KV JSONL record",
                    format!("unexpected fields: {:?}", fields.keys().collect::<Vec<_>>()),
                    "harness-storage::kv::decode_kv_record",
                    "remove unexpected fields from KV JSONL record",
                ));
            }
            Ok(KvRecord::Set { key, value })
        }
        "del" => {
            if !fields.is_empty() {
                return Err(HarnessError::new(
                    ErrorCode::CorruptLog,
                    "no extra fields in `del` KV JSONL record",
                    format!("unexpected fields: {:?}", fields.keys().collect::<Vec<_>>()),
                    "harness-storage::kv::decode_kv_record",
                    "remove unexpected fields from `del` record",
                ));
            }
            Ok(KvRecord::Del { key })
        }
        other => Err(HarnessError::new(
            ErrorCode::CorruptLog,
            "KV record op `set` or `del`",
            format!("{other:?}"),
            "harness-storage::kv::decode_kv_record",
            "only `set` and `del` operations are valid in JsonlKvBackend",
        )),
    }
}

pub(crate) fn encode_flat_string_object(map: &BTreeMap<String, String>) -> String {
    let mut out = String::from("{");
    for (i, (k, v)) in map.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_escaped_str(&mut out, k);
        out.push(':');
        push_escaped_str(&mut out, v);
    }
    out.push('}');
    out
}

pub(crate) fn parse_flat_string_object(input: &str) -> Result<BTreeMap<String, String>, HarnessError> {
    let bytes = input.as_bytes();
    let mut pos = 0;

    let skip_ws = |pos: &mut usize| {
        while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t' | b'\r' | b'\n') {
            *pos += 1;
        }
    };

    let err = |pos: usize, expected: &str, found: &str| {
        HarnessError::new(
            ErrorCode::CorruptLog,
            expected,
            found,
            format!("harness-storage::kv::parse_flat_string_object at byte {pos}"),
            "verify JSON object contains string keys and string values",
        )
    };

    let parse_hex4 = |pos: &mut usize, found_msg: &str| -> Result<u16, HarnessError> {
        let Some(raw) = bytes.get(*pos..*pos + 4) else {
            return Err(err(*pos, "4 hex digits", "truncated \\u"));
        };
        let mut val: u16 = 0;
        for &b in raw {
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err(err(*pos, "4 hex digits", found_msg)),
            };
            val = (val << 4) | digit;
        }
        *pos += 4;
        Ok(val)
    };

    let parse_str = |pos: &mut usize| -> Result<String, HarnessError> {
        skip_ws(pos);
        if bytes.get(*pos) != Some(&b'"') {
            return Err(err(*pos, "opening '\"'", "non-string token"));
        }
        *pos += 1;
        let mut out = String::new();
        while *pos < bytes.len() {
            match bytes[*pos] {
                b'"' => {
                    *pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    *pos += 1;
                    let esc = *bytes
                        .get(*pos)
                        .ok_or_else(|| err(*pos, "escape character", "end of input"))?;
                    *pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = parse_hex4(pos, "invalid hex")?;
                            if (0xD800..=0xDBFF).contains(&hi) {
                                if !bytes[*pos..].starts_with(b"\\u") {
                                    return Err(err(*pos, "low surrogate", "unpaired high surrogate"));
                                }
                                *pos += 2;
                                let lo = parse_hex4(pos, "invalid low surrogate")?;
                                if !(0xDC00..=0xDFFF).contains(&lo) {
                                    return Err(err(*pos, "low surrogate range", "out of range"));
                                }
                                let scalar = 0x10000
                                    + (((hi as u32 - 0xD800) << 10) | (lo as u32 - 0xDC00));
                                out.push(
                                    char::from_u32(scalar)
                                        .ok_or_else(|| err(*pos, "unicode scalar", "invalid"))?,
                                );
                            } else {
                                out.push(
                                    char::from_u32(hi as u32)
                                        .ok_or_else(|| err(*pos, "unicode scalar", "invalid"))?,
                                );
                            }
                        }
                        _ => return Err(err(*pos, "valid escape", "unknown escape")),
                    }
                }
                c if c < 0x20 => return Err(err(*pos, "escaped control char", "raw control byte")),
                _ => {
                    let ch = input[*pos..]
                        .chars()
                        .next()
                        .ok_or_else(|| err(*pos, "UTF-8 char", "end of input"))?;
                    out.push(ch);
                    *pos += ch.len_utf8();
                }
            }
        }
        Err(err(*pos, "closing '\"'", "unterminated string"))
    };

    skip_ws(&mut pos);
    if bytes.get(pos) != Some(&b'{') {
        return Err(err(pos, "'{'", "missing object start"));
    }
    pos += 1;
    let mut map = BTreeMap::new();
    skip_ws(&mut pos);
    if bytes.get(pos) == Some(&b'}') {
        pos += 1;
        skip_ws(&mut pos);
        if pos != bytes.len() {
            return Err(err(pos, "end of input", "trailing chars"));
        }
        return Ok(map);
    }

    loop {
        let key = parse_str(&mut pos)?;
        skip_ws(&mut pos);
        if bytes.get(pos) != Some(&b':') {
            return Err(err(pos, "':'", "missing colon"));
        }
        pos += 1;
        let val = parse_str(&mut pos)?;
        map.insert(key, val);
        skip_ws(&mut pos);
        match bytes.get(pos) {
            Some(b',') => pos += 1,
            Some(b'}') => {
                pos += 1;
                break;
            }
            _ => return Err(err(pos, "',' or '}'", "unexpected token")),
        }
    }
    skip_ws(&mut pos);
    if pos != bytes.len() {
        return Err(err(pos, "end of input", "trailing chars"));
    }
    Ok(map)
}
