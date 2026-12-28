//! Scoped and owner-filtered event routing with listener failure containment.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/jobs/jobs-local/src/events.ts:1-102` (`JobLayer`, `JobEventHub`,
//!     `subscribe`, `emit`, listener error containment)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/ownership.txt:42-48` & `AGENTS.md` §4 Invariant #4 (`#[must_use]`
//!     [`JobEventSubscription`] with explicit consuming `unsubscribe(self)`)

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use harness_types::SessionId;

use crate::types::{JobEvent, JobEventFilter};

/// Event callback returning `Result<(), String>` so listener failures are explicitly contained.
pub type JobEventListener = Arc<dyn Fn(&JobEvent) -> Result<(), String> + Send + Sync>;

struct SubscriptionEntry {
    filter: JobEventFilter,
    listener: JobEventListener,
}

#[derive(Default)]
struct HubInner {
    next_id: u64,
    subscriptions: BTreeMap<u64, SubscriptionEntry>,
    warnings: Vec<String>,
}

/// Explicit subscription handle returned by [`JobEventHub::subscribe`] (Invariant #4).
#[must_use = "hold or explicitly call `.unsubscribe()` to detach the event listener"]
pub struct JobEventSubscription {
    id: u64,
    hub: Arc<JobEventHub>,
    unsubscribed: bool,
}

impl std::fmt::Debug for JobEventSubscription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobEventSubscription")
            .field("id", &self.id)
            .field("unsubscribed", &self.unsubscribed)
            .finish()
    }
}

impl JobEventSubscription {
    /// Explicitly unregister this listener.
    pub fn unsubscribe(mut self) {
        self.unsubscribed = true;
        self.hub.remove(self.id);
    }
}

/// Routes committed [`JobEvent`]s to matching subscriptions (`events.ts:44-102`).
///
/// Filter semantics:
/// - [`JobEventFilter::Owner(session_id)`]: delivers events for `session_id` PLUS unowned jobs
///   (`owner == None`).
/// - [`JobEventFilter::All`]: delivers every event regardless of owner or scope.
/// - [`JobEventFilter::Scope(scope)`]: delivers events whose owner belongs to `scope` (an empty
///   scope string represents the global scope, which receives every event).
pub struct JobEventHub {
    inner: Mutex<HubInner>,
}

impl Default for JobEventHub {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for JobEventHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self
            .inner
            .lock()
            .map(|g| g.subscriptions.len())
            .unwrap_or(0);
        f.debug_struct("JobEventHub")
            .field("subscription_count", &count)
            .finish()
    }
}

impl JobEventHub {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(HubInner::default()),
        }
    }

    /// Subscribe a listener under `filter`, returning an explicit [`JobEventSubscription`].
    pub fn subscribe(
        self: &Arc<Self>,
        filter: JobEventFilter,
        listener: JobEventListener,
    ) -> JobEventSubscription {
        let mut g = self.inner.lock().expect("JobEventHub mutex poisoned");
        g.next_id = g.next_id.saturating_add(1);
        let id = g.next_id;
        g.subscriptions
            .insert(id, SubscriptionEntry { filter, listener });
        JobEventSubscription {
            id,
            hub: Arc::clone(self),
            unsubscribed: false,
        }
    }

    pub fn remove(&self, id: u64) -> bool {
        self.inner
            .lock()
            .expect("JobEventHub mutex poisoned")
            .subscriptions
            .remove(&id)
            .is_some()
    }

    /// Snapshot warnings recorded from contained listener failures.
    pub fn warnings(&self) -> Vec<String> {
        self.inner
            .lock()
            .expect("JobEventHub mutex poisoned")
            .warnings
            .clone()
    }

    /// Deliver `event` to every matching subscription outside the internal mutex, containing
    /// listener failures so an observer can never break a committed state transition
    /// (`events.ts:80-101`).
    pub fn emit(&self, event: &JobEvent, owner: Option<&SessionId>, owner_scope: Option<&str>) {
        let targets: Vec<JobEventListener> = {
            let g = self.inner.lock().expect("JobEventHub mutex poisoned");
            g.subscriptions
                .values()
                .filter(|sub| matches_filter(&sub.filter, owner, owner_scope))
                .map(|sub| Arc::clone(&sub.listener))
                .collect()
        };
        let mut new_warnings = Vec::new();
        for listener in targets {
            if let Err(err) = listener(event) {
                new_warnings.push(format!("jobs: event listener failed: {err}"));
            }
        }
        if !new_warnings.is_empty() {
            let mut g = self.inner.lock().expect("JobEventHub mutex poisoned");
            g.warnings.extend(new_warnings);
        }
    }
}

fn matches_filter(
    filter: &JobEventFilter,
    owner: Option<&SessionId>,
    owner_scope: Option<&str>,
) -> bool {
    match filter {
        JobEventFilter::All => true,
        JobEventFilter::Owner(target) => match owner {
            None => true, // unowned jobs are visible to every owner (`events.ts:84`)
            Some(o) => o == target,
        },
        JobEventFilter::Scope(scope) => {
            if scope.is_empty() {
                true // global scope receives every owner (`events.ts:87`)
            } else {
                owner_scope == Some(scope.as_str())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::JobId;

    #[test]
    fn event_hub_filters_by_owner_scope_all_and_contains_failures() {
        let hub = Arc::new(JobEventHub::new());
        let s_a = SessionId::new("sess-a").unwrap();
        let s_b = SessionId::new("sess-b").unwrap();

        let a_seen = Arc::new(Mutex::new(Vec::new()));
        let a_seen_c = Arc::clone(&a_seen);
        let sub_a = hub.subscribe(
            JobEventFilter::Owner(s_a.clone()),
            Arc::new(move |ev| {
                a_seen_c.lock().unwrap().push(ev.clone());
                Ok(())
            }),
        );

        let scope_seen = Arc::new(Mutex::new(Vec::new()));
        let scope_seen_c = Arc::clone(&scope_seen);
        let sub_scope = hub.subscribe(
            JobEventFilter::Scope("preset-alpha".to_owned()),
            Arc::new(move |ev| {
                scope_seen_c.lock().unwrap().push(ev.clone());
                Ok(())
            }),
        );

        let sub_fail = hub.subscribe(
            JobEventFilter::All,
            Arc::new(|_| Err("observer boom".to_owned())),
        );

        let ev_a = JobEvent::Output {
            id: JobId::new("bash-1").unwrap(),
            owner: Some(s_a.clone()),
            total: 10,
        };
        let ev_b = JobEvent::Output {
            id: JobId::new("bash-2").unwrap(),
            owner: Some(s_b.clone()),
            total: 20,
        };
        let ev_unowned = JobEvent::Output {
            id: JobId::new("bash-3").unwrap(),
            owner: None,
            total: 5,
        };

        hub.emit(&ev_a, Some(&s_a), Some("preset-alpha"));
        hub.emit(&ev_b, Some(&s_b), Some("preset-beta"));
        hub.emit(&ev_unowned, None, None);

        // Owner(s_a) receives s_a + unowned, NOT s_b
        assert_eq!(a_seen.lock().unwrap().len(), 2);
        // Scope(preset-alpha) receives ONLY ev_a
        assert_eq!(scope_seen.lock().unwrap().len(), 1);
        // Failing All listener was contained 3 times without breaking delivery
        assert_eq!(hub.warnings().len(), 3);

        sub_a.unsubscribe();
        sub_scope.unsubscribe();
        sub_fail.unsubscribe();
    }
}
