//! Deterministic in-memory `SimHost` implementing `HostCaps` (`FsCap + ClockCap + ProcessCap`).
//!
//! Provenance:
//! - Blood: `upstream/blood-guide/testing.txt:23-29` (`MemFs`, `Clock.Test` / `Clock.TestControl`).
//! - Blood: `upstream/blood-guide/effects.txt:15` (`Clock.Fixed`).
//! - Docs: `docs/blood-design.md` §6 & `AGENTS.md` §8 (SimHost deterministic replay).
//! - Own design (`own-design`): Thread-safe (`Send + Sync`) in-memory host with `BTreeMap`
//!   virtual filesystem, `AtomicU64` virtual clock, programmable/recorded subprocess table, and
//!   optional `CapabilityGate` enforcement.

use std::collections::BTreeMap;
use std::ops::Bound;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use harness_types::{ErrorCode, HarnessError, SafePath};

use crate::gate::{Cap, CapabilityGate, Grant};
use crate::host::{ClockCap, FsCap, ProcessCap, ProcessOutput, ProcessSpec};

/// Deterministic in-memory `HostCaps` implementation for unit tests and session replay.
///
/// Uses zero real filesystem, zero wall clock, and zero OS process spawning.
#[derive(Debug)]
pub struct SimHost {
    clock_ms: AtomicU64,
    files: Mutex<BTreeMap<String, Vec<u8>>>,
    process_responses: Mutex<BTreeMap<String, ProcessOutput>>,
    recorded_processes: Mutex<Vec<ProcessSpec>>,
    gate: CapabilityGate,
}

impl SimHost {
    /// Create a deterministic `SimHost` with `Fs`, `Clock`, and `Process` capabilities granted
    /// (for tests providing full host simulation, analogous to Blood `provide { MemFs, Clock.Test }`).
    pub fn new(initial_time_ms: u64) -> Self {
        let gate = CapabilityGate::from_grants(
            "sim-host",
            [Grant::direct([Cap::Fs, Cap::Clock, Cap::Process])],
        );
        Self::with_gate(initial_time_ms, gate)
    }

    /// Create a deterministic `SimHost` initialized with `caps = []` (deny-all).
    pub fn deny_all(initial_time_ms: u64) -> Self {
        Self::with_gate(initial_time_ms, CapabilityGate::deny_all("sim-host"))
    }

    /// Create a deterministic `SimHost` governed by a custom [`CapabilityGate`].
    pub fn with_gate(initial_time_ms: u64, gate: CapabilityGate) -> Self {
        Self {
            clock_ms: AtomicU64::new(initial_time_ms),
            files: Mutex::new(BTreeMap::new()),
            process_responses: Mutex::new(BTreeMap::new()),
            recorded_processes: Mutex::new(Vec::new()),
            gate,
        }
    }

    /// Access the active [`CapabilityGate`].
    pub fn gate(&self) -> &CapabilityGate {
        &self.gate
    }

    /// Advance the virtual clock deterministically by `delta_ms` milliseconds.
    pub fn advance_ms(&self, delta_ms: u64) -> u64 {
        self.clock_ms.fetch_add(delta_ms, Ordering::SeqCst) + delta_ms
    }

    /// Set the virtual clock to an exact Unix epoch millisecond value.
    pub fn set_time_ms(&self, timestamp_ms: u64) {
        self.clock_ms.store(timestamp_ms, Ordering::SeqCst);
    }

    /// Register a deterministic canned response for `program` invocations on this `SimHost`.
    pub fn register_process_response(
        &self,
        program: impl Into<String>,
        output: ProcessOutput,
    ) {
        let mut table = self
            .process_responses
            .lock()
            .expect("SimHost process_responses mutex poisoned");
        table.insert(program.into(), output);
    }

    /// Return all subprocess specifications executed against this `SimHost` in invocation order.
    pub fn recorded_processes(&self) -> Vec<ProcessSpec> {
        self.recorded_processes
            .lock()
            .expect("SimHost recorded_processes mutex poisoned")
            .clone()
    }
}

impl ClockCap for SimHost {
    fn now_ms(&self) -> Result<u64, HarnessError> {
        // Gate-enforced against Blood `.Clock` capability (`upstream/blood-guide/packages.txt:28`):
        // fails closed with `ErrorCode::CapabilityDenied` when `Cap::Clock` is not granted.
        self.gate.check(Cap::Clock)?;
        Ok(self.clock_ms.load(Ordering::SeqCst))
    }
}

/// Own design (`own-design`): Enforce POSIX/OS path-tree exclusivity in `SimHost`'s flat
/// `BTreeMap` so a regular file `a` and a nested path `a/b` can never coexist.
fn check_file_dir_conflict(
    files: &BTreeMap<String, Vec<u8>>,
    path: &SafePath,
    location: &'static str,
) -> Result<(), HarnessError> {
    let target = path.as_str();
    // 1. Reject if any ancestor directory of `target` already exists as a regular file.
    for (idx, _) in target.match_indices('/') {
        let ancestor = &target[..idx];
        if files.contains_key(ancestor) {
            return Err(HarnessError::new(
                ErrorCode::IoError,
                format!("directory prefix `{ancestor}` for path `{target}`"),
                format!("regular file already exists at ancestor `{ancestor}`"),
                location,
                "choose a path that does not place entries beneath an existing regular file",
            ));
        }
    }
    // 2. Reject if `target` is already an implicit directory containing descendant files.
    let dir_prefix = format!("{target}/");
    if let Some((existing, _)) = files
        .range::<str, _>((Bound::Included(dir_prefix.as_str()), Bound::Unbounded))
        .next()
    {
        if existing.starts_with(&dir_prefix) {
            return Err(HarnessError::new(
                ErrorCode::IoError,
                format!("regular file path `{target}` without descendant entries"),
                format!("directory `{target}` already contains `{existing}`"),
                location,
                "write to a file path inside the directory instead of overwriting the directory path",
            ));
        }
    }
    Ok(())
}

impl FsCap for SimHost {
    fn read_bytes(&self, path: &SafePath) -> Result<Vec<u8>, HarnessError> {
        self.gate.check(Cap::Fs)?;
        let files = self
            .files
            .lock()
            .expect("SimHost files mutex poisoned");
        files.get(path.as_str()).cloned().ok_or_else(|| {
            HarnessError::new(
                ErrorCode::NotFound,
                format!("existing file at `{path}`"),
                format!("file `{path}` not found in SimHost"),
                "harness-caps::sim::SimHost::read_bytes",
                "create the file via FsCap::write_bytes or FsCap::append_line before reading",
            )
        })
    }

    fn write_bytes(&self, path: &SafePath, data: &[u8]) -> Result<(), HarnessError> {
        self.gate.check(Cap::Fs)?;
        let mut files = self
            .files
            .lock()
            .expect("SimHost files mutex poisoned");
        check_file_dir_conflict(&files, path, "harness-caps::sim::SimHost::write_bytes")?;
        files.insert(path.as_str().to_owned(), data.to_vec());
        Ok(())
    }

    fn append_line(&self, path: &SafePath, line: &str) -> Result<(), HarnessError> {
        self.gate.check(Cap::Fs)?;
        if line.contains('\n') || line.contains('\r') {
            return Err(HarnessError::new(
                ErrorCode::SerializationError,
                "single-line record without raw '\\n' or '\\r'",
                "line containing embedded newline",
                "harness-caps::sim::SimHost::append_line",
                "escape newlines before calling FsCap::append_line",
            ));
        }
        let mut files = self
            .files
            .lock()
            .expect("SimHost files mutex poisoned");
        check_file_dir_conflict(&files, path, "harness-caps::sim::SimHost::append_line")?;
        let buf = files.entry(path.as_str().to_owned()).or_default();
        buf.extend_from_slice(line.as_bytes());
        buf.push(b'\n');
        Ok(())
    }

    fn exists(&self, path: &SafePath) -> Result<bool, HarnessError> {
        self.gate.check(Cap::Fs)?;
        let files = self
            .files
            .lock()
            .expect("SimHost files mutex poisoned");
        Ok(files.contains_key(path.as_str()))
    }

    fn list_dir(&self, prefix: Option<&SafePath>) -> Result<Vec<SafePath>, HarnessError> {
        self.gate.check(Cap::Fs)?;
        let files = self
            .files
            .lock()
            .expect("SimHost files mutex poisoned");
        let dir_prefix = prefix.map(|p| format!("{}/", p.as_str()));
        let mut results = Vec::new();
        for key in files.keys() {
            let matched = match &dir_prefix {
                None => true,
                Some(pfx) => key.starts_with(pfx),
            };
            if matched {
                results.push(SafePath::new(key)?);
            }
        }
        Ok(results)
    }
}

impl ProcessCap for SimHost {
    fn run(&self, spec: &ProcessSpec) -> Result<ProcessOutput, HarnessError> {
        self.gate.check(Cap::Process)?;
        self.recorded_processes
            .lock()
            .expect("SimHost recorded_processes mutex poisoned")
            .push(spec.clone());
        let table = self
            .process_responses
            .lock()
            .expect("SimHost process_responses mutex poisoned");
        table.get(&spec.program).cloned().ok_or_else(|| {
            HarnessError::new(
                ErrorCode::ProcessFailed,
                format!("registered SimHost response for program `{}`", spec.program),
                format!("no simulated handler registered for `{}`", spec.program),
                "harness-caps::sim::SimHost::run",
                "register a deterministic response via SimHost::register_process_response",
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::HostCaps;

    fn assert_host_caps<H: HostCaps>(_: &H) {}

    #[test]
    fn sim_host_satisfies_host_caps_send_sync() {
        let host = SimHost::new(1_700_000_000_000);
        assert_host_caps(&host);
        assert_host_caps(&&host);
    }

    #[test]
    fn sim_host_virtual_clock_is_deterministic() {
        let host = SimHost::new(1_000);
        assert_eq!(host.now_ms().unwrap(), 1_000);
        assert_eq!(host.advance_ms(250), 1_250);
        assert_eq!(host.now_ms().unwrap(), 1_250);
        host.set_time_ms(5_000);
        assert_eq!(host.now_ms().unwrap(), 5_000);
    }

    #[test]
    fn sim_host_memory_fs_round_trip_and_list() {
        let host = SimHost::new(0);
        let p1 = SafePath::new("sessions/a.jsonl").unwrap();
        let p2 = SafePath::new("sessions/b.jsonl").unwrap();
        let other = SafePath::new("notes/readme.txt").unwrap();

        assert!(!host.exists(&p1).unwrap());
        assert_eq!(host.read_to_string(&p1).unwrap_err().code, ErrorCode::NotFound);

        host.append_line(&p1, r#"{"seq":0}"#).unwrap();
        host.append_line(&p1, r#"{"seq":1}"#).unwrap();
        assert!(host.exists(&p1).unwrap());
        assert_eq!(
            host.read_to_string(&p1).unwrap(),
            "{\"seq\":0}\n{\"seq\":1}\n"
        );

        host.write_string(&p2, "ok").unwrap();
        host.write_string(&other, "hi").unwrap();

        let dir = SafePath::new("sessions").unwrap();
        assert_eq!(host.list_dir(Some(&dir)).unwrap(), vec![p1.clone(), p2.clone()]);
        assert_eq!(host.list_dir(None).unwrap(), vec![other, p1, p2]);
    }

    #[test]
    fn sim_host_rejects_file_and_directory_prefix_conflicts() {
        let host = SimHost::new(0);
        let file_a = SafePath::new("a").unwrap();
        let nested_ab = SafePath::new("a/b").unwrap();
        let nested_abc = SafePath::new("a/b/c").unwrap();
        let sibling_ab = SafePath::new("ab").unwrap();

        host.write_string(&file_a, "root-file").unwrap();
        // Sibling sharing a non-separator string prefix is permitted.
        host.write_string(&sibling_ab, "sibling").unwrap();
        // Overwriting or appending to the existing file itself is permitted.
        host.write_string(&file_a, "updated").unwrap();
        host.append_line(&file_a, "line").unwrap();

        // Ancestor file `a` blocks creating descendants `a/b` and `a/b/c`.
        assert_eq!(
            host.write_string(&nested_ab, "bad").unwrap_err().code,
            ErrorCode::IoError
        );
        assert_eq!(
            host.append_line(&nested_ab, "bad").unwrap_err().code,
            ErrorCode::IoError
        );
        assert_eq!(
            host.write_string(&nested_abc, "bad").unwrap_err().code,
            ErrorCode::IoError
        );

        // Reverse direction: existing nested file `dir/child` blocks creating file `dir`.
        let host2 = SimHost::new(0);
        let dir = SafePath::new("dir").unwrap();
        let child = SafePath::new("dir/child").unwrap();
        let sibling = SafePath::new("dir-other").unwrap();

        host2.append_line(&child, "entry").unwrap();
        host2.write_string(&sibling, "ok").unwrap();
        assert_eq!(
            host2.write_string(&dir, "bad").unwrap_err().code,
            ErrorCode::IoError
        );
        assert_eq!(
            host2.append_line(&dir, "bad").unwrap_err().code,
            ErrorCode::IoError
        );
    }

    #[test]
    fn sim_host_deny_all_blocks_fs_clock_and_process() {
        let host = SimHost::deny_all(42);
        let path = SafePath::new("blocked.txt").unwrap();

        assert_eq!(
            host.write_string(&path, "nope").unwrap_err().code,
            ErrorCode::CapabilityDenied
        );
        assert_eq!(
            host.read_to_string(&path).unwrap_err().code,
            ErrorCode::CapabilityDenied
        );
        assert_eq!(
            host.now_ms().unwrap_err().code,
            ErrorCode::CapabilityDenied
        );
        assert_eq!(
            host.run(&ProcessSpec::new("echo")).unwrap_err().code,
            ErrorCode::CapabilityDenied
        );
    }

    #[test]
    fn sim_host_process_simulation_records_invocations() {
        let host = SimHost::new(0);
        host.register_process_response(
            "git",
            ProcessOutput {
                exit_code: 0,
                stdout: "main\n".into(),
                stderr: String::new(),
            },
        );

        let mut spec = ProcessSpec::new("git");
        spec.args.push("branch".into());
        let out = host.run(&spec).unwrap();
        assert_eq!(out.exit_code, 0);
        assert_eq!(out.stdout, "main\n");
        assert_eq!(host.recorded_processes(), vec![spec]);

        let missing = host.run(&ProcessSpec::new("unknown")).unwrap_err();
        assert_eq!(missing.code, ErrorCode::ProcessFailed);
    }
}
