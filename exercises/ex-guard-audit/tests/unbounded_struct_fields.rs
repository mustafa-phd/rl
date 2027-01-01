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
