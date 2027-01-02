#![cfg(test)]
use ex_guard_audit::{AuditContext, ParsedSource, audit_unbounded_capacity};

#[test]
fn flags_unbounded_pub_stateful_map_and_queue_structs() {
    let src = r#"
        use std::collections::{BTreeMap, HashMap, VecDeque};

        pub struct UnboundedLedger {
            records: BTreeMap<u64, String>,
            counts: HashMap<String, usize>,
        }

        impl UnboundedLedger {
            pub fn insert(&mut self, id: u64, env: String) {
                self.records.insert(id, env.clone());
                *self.counts.entry(env).or_insert(0) += 1;
            }
        }

        pub struct UnboundedQueue {
            log: VecDeque<u64>,
        }

        impl UnboundedQueue {
            pub fn push(&mut self, v: u64) {
                self.log.push_back(v);
            }
        }
    "#;
    let parsed = ParsedSource::parse(src).expect("valid rust");
    let findings = audit_unbounded_capacity(&AuditContext::new(&parsed));
    let struct_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.kind == "unbounded_struct_collection")
        .collect();
    assert_eq!(struct_findings.len(), 2, "findings: {struct_findings:?}");
    assert!(
        struct_findings
            .iter()
            .any(|f| f.item_name == "UnboundedLedger")
    );
    assert!(
        struct_findings
            .iter()
            .any(|f| f.item_name == "UnboundedQueue")
    );
}

#[test]
fn flags_private_refcell_state_struct_inside_pub_coordinator() {
    let src = r#"
        use std::cell::RefCell;
        use std::collections::{BTreeMap, VecDeque};

        struct LockState {
            locks: BTreeMap<u64, u8>,
            waiters: VecDeque<u64>,
        }

        pub struct LockCoordinator {
            state: RefCell<LockState>,
        }

        impl LockCoordinator {
            pub fn begin(&self, id: u64) {
                self.state.borrow_mut().waiters.push_back(id);
            }
        }
    "#;
    let parsed = ParsedSource::parse(src).expect("valid rust");
    let findings = audit_unbounded_capacity(&AuditContext::new(&parsed));
    assert!(
        findings
            .iter()
            .any(|f| f.kind == "unbounded_struct_collection" && f.item_name == "LockState"),
        "expected LockState finding, got: {findings:?}"
    );
}

#[test]
fn accepts_bounded_structs_wrappers_immutable_fixtures_and_test_only_structs() {
    let src = r#"
        use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

        pub struct BoundedLedger {
            records: BTreeMap<u64, String>,
            max_records: usize,
        }

        impl BoundedLedger {
            pub fn insert(&mut self, id: u64, val: String) {
                if self.records.len() < self.max_records {
                    self.records.insert(id, val);
                }
            }
        }

        pub struct BoundedCacheWrapper<K, V> {
            inner: HashMapCache<K, V>,
        }

        impl<K, V> BoundedCacheWrapper<K, V> {
            pub fn put(&mut self, _k: K, _v: V) {}
        }

        pub struct ImmutablePolicy {
            allowed: HashSet<String>,
        }

        impl ImmutablePolicy {
            pub fn is_allowed(&self, s: &str) -> bool {
                self.allowed.contains(s)
            }
        }

        pub struct BorrowedView<'a> {
            scopes: &'a HashSet<String>,
        }

        impl BorrowedView<'_> {
            pub fn touch(&mut self) {
                let _ = self.scopes.len();
            }
        }

        #[cfg(test)]
        pub struct TestOnlyHarness {
            events: VecDeque<u64>,
        }

        #[cfg(test)]
        impl TestOnlyHarness {
            pub fn push(&mut self, v: u64) {
                self.events.push_back(v);
            }
        }
    "#;
    let parsed = ParsedSource::parse(src).expect("valid rust");
    let findings = audit_unbounded_capacity(&AuditContext::new(&parsed));
    assert!(
        findings.is_empty(),
        "expected no findings for bounded/immutable/test-only structs, got: {findings:?}"
    );
}

#[test]
fn flags_unbounded_sibling_map_next_to_ttl_store_unless_explicitly_bounded() {
    let src = r#"
        use std::collections::{HashMap, HashSet};

        pub struct UnboundedSecondaryIndex {
            records: MonotonicKeyedTtlStore<u64, String>,
            user_sessions: HashMap<u64, HashSet<u64>>,
        }

        impl UnboundedSecondaryIndex {
            pub fn issue(&mut self, user_id: u64, key: u64) {
                self.user_sessions.entry(user_id).or_default().insert(key);
            }
        }

        pub struct BoundedSecondaryIndex {
            records: MonotonicKeyedTtlStore<u64, String>,
            user_sessions: HashMap<u64, HashSet<u64>>,
            max_indexed_users: usize,
        }

        impl BoundedSecondaryIndex {
            pub fn issue(&mut self, user_id: u64, key: u64) {
                if self.user_sessions.len() < self.max_indexed_users {
                    self.user_sessions.entry(user_id).or_default().insert(key);
                }
            }
        }
    "#;
    let parsed = ParsedSource::parse(src).expect("valid rust");
    let findings = audit_unbounded_capacity(&AuditContext::new(&parsed));
    let struct_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.kind == "unbounded_struct_collection")
        .collect();
    assert_eq!(struct_findings.len(), 1, "findings: {struct_findings:?}");
    assert_eq!(struct_findings[0].item_name, "UnboundedSecondaryIndex");
    assert!(struct_findings[0].detail.contains("user_sessions: HashMap"));
}

#[test]
fn flags_stateful_append_only_vec_and_refcell_vec_but_skips_immutable_snapshots() {
    let src = r#"
        use std::cell::{Cell, RefCell};

        pub struct UnboundedHookRegistry {
            hooks: Vec<String>,
        }

        impl UnboundedHookRegistry {
            pub fn register(&mut self, hook: String) {
                self.hooks.push(hook);
            }
        }

        pub trait AuditSink {
            fn record(&self, event: &str);
        }

        pub struct UnboundedMemorySink {
            events: RefCell<Vec<String>>,
        }

        impl AuditSink for UnboundedMemorySink {
            fn record(&self, event: &str) {
                self.events.borrow_mut().push(event.to_string());
            }
        }

        pub struct BoundedHookRegistry {
            hooks: Vec<String>,
            max_hooks: usize,
        }

        impl BoundedHookRegistry {
            pub fn register(&mut self, hook: String) {
                if self.hooks.len() < self.max_hooks {
                    self.hooks.push(hook);
                }
            }
        }

        pub struct AuditSession {
            events: Vec<String>,
            rejected: Vec<String>,
            queries: Cell<usize>,
        }

        impl AuditSession {
            pub fn new(events: Vec<String>, rejected: Vec<String>) -> Self {
                Self { events, rejected, queries: Cell::new(0) }
            }

            pub fn events(&self) -> &[String] {
                self.queries.set(self.queries.get() + 1);
                &self.events
            }
        }
    "#;
    let parsed = ParsedSource::parse(src).expect("valid rust");
    let findings = audit_unbounded_capacity(&AuditContext::new(&parsed));
    let flagged: Vec<&str> = findings
        .iter()
        .filter(|f| f.kind == "unbounded_struct_collection")
        .map(|f| f.item_name.as_str())
        .collect();
    assert_eq!(
        flagged,
        vec!["UnboundedHookRegistry", "UnboundedMemorySink"],
        "findings: {findings:?}"
    );
}

#[test]
fn flags_unguarded_durable_job_store_enqueue_and_accepts_guarded_and_real_store() {
    let unguarded = r#"
        pub struct DurableJobStore;
        impl DurableJobStore {
            pub async fn enqueue(&self, key: &str, payload: &str) -> Result<u64, ()> {
                let _ = (key, payload);
                Ok(1)
            }
        }
    "#;
    let parsed_bad = ParsedSource::parse(unguarded).expect("valid rust");
    let bad_findings = audit_unbounded_capacity(&AuditContext::new(&parsed_bad));
    assert!(
        bad_findings.iter().any(|f| {
            f.kind == "unbounded_struct_collection" && f.item_name == "DurableJobStore::enqueue"
        }),
        "expected DurableJobStore::enqueue finding, got: {bad_findings:?}"
    );

    let guarded = r#"
        pub struct DurableJobStore {
            admission_limits: usize,
        }
        impl DurableJobStore {
            fn check_admission_limits(&self, _k: &str, _p: &str) -> Result<usize, ()> {
                Ok(self.admission_limits)
            }
            pub async fn enqueue(&self, key: &str, payload: &str) -> Result<u64, ()> {
                let _ = self.check_admission_limits(key, payload)?;
                Ok(1)
            }
        }
    "#;
    let parsed_ok = ParsedSource::parse(guarded).expect("valid rust");
    let ok_findings = audit_unbounded_capacity(&AuditContext::new(&parsed_ok));
    assert!(
        ok_findings.is_empty(),
        "expected no findings for guarded DurableJobStore::enqueue, got: {ok_findings:?}"
    );

    let real_store_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/level-04-tokio/src/durable_queue/store.rs");
    let real_src = std::fs::read_to_string(&real_store_path).expect("read durable_queue/store.rs");
    let parsed_real = ParsedSource::parse(&real_src).expect("valid store.rs");
    let real_findings = audit_unbounded_capacity(&AuditContext::new(&parsed_real));
    assert!(
        real_findings.is_empty(),
        "real durable_queue/store.rs must pass unbounded_capacity audit, got: {real_findings:?}"
    );
}
