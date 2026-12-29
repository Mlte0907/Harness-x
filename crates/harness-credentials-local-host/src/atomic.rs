//! Compatibility re-export shim (M2-batch37 M2-086, batch36 Advisory A1).
//!
//! The owner-only atomic-write / symlink-rejection / bounded-read implementation
//! that previously lived here moved to the shared `harness-host-fs` crate
//! (`upstream/dsh/packages/util/atomic-write/src/index.ts:47-84`,
//! `upstream/dsh/packages/storage/storage-json/src/atomic.ts:18-51`); this module
//! remains only so the previously public `atomic` path keeps resolving. New code
//! must use `harness_host_fs` directly. The snapshot push mechanism cannot delete
//! remote files, so this shim also replaces the stale duplicated implementation
//! on `main` instead of orphaning it.

pub use harness_host_fs::MAX_TMP_CREATE_ATTEMPTS;
