//! مسابر الخصوصية الخارجية (`E0451`) وحظر السمات (`E0277`) وعقود AST لحزمة `ex-04-atomics`.

use ex_guard_kit::{DrillContract, DrillSuite};
use std::fs;
use std::path::Path;

const PERMIT_GUARD_PRIVACY_PROBE: &str = r#"
extern crate ex_04_atomics;
use ex_04_atomics::milestone::{BoundedPermitPool, PermitGuard};

pub fn forge_permit_guard(pool: &BoundedPermitPool) {
    let _forged = PermitGuard { pool };
}
"#;

const BOUNDED_PERMIT_POOL_PRIVACY_PROBE: &str = r#"
extern crate ex_04_atomics;
use ex_04_atomics::milestone::BoundedPermitPool;
use std::sync::atomic::AtomicUsize;

pub fn forge_permit_pool() {
    let _forged = BoundedPermitPool {
        active: AtomicUsize::new(0),
        max_in_flight: 1,
    };
}
"#;

const FENCED_COORDINATOR_PRIVACY_PROBE: &str = r#"
extern crate ex_04_atomics;
use ex_04_atomics::milestone::FencedTaskCoordinator;
use std::collections::BTreeMap;

pub fn forge_coordinator() {
    let _forged = FencedTaskCoordinator {
        cluster_nodes: 3,
        current_term: 0,
        committed: BTreeMap::new(),
    };
}
"#;

const FENCED_LEASE_TRACKER_PRIVACY_PROBE: &str = r#"
extern crate ex_04_atomics;
use ex_04_atomics::durable_queue::FencedLeaseTracker;
use std::collections::HashMap;

pub fn forge_lease_tracker() {
    let _forged = FencedLeaseTracker {
        next_token: 0,
        slots: HashMap::new(),
    };
}
"#;

const FENCED_LEASE_PRIVACY_PROBE: &str = r#"
extern crate ex_04_atomics;
use ex_04_atomics::durable_queue::FencedLease;

pub fn forge_fenced_lease() {
    let _forged = FencedLease {
        job_id: 1,
        token: 1,
    };
}
"#;

fn milestone_privacy_contract() -> DrillContract {
    DrillContract::new("src/milestone.rs")
        .require_all_fields_private("PermitGuard", &["pool"])
        .require_all_fields_private("BoundedPermitPool", &["active", "max_in_flight"])
        .require_all_fields_private(
            "FencedTaskCoordinator",
            &["cluster_nodes", "current_term", "committed"],
        )
}

fn durable_queue_privacy_contract() -> DrillContract {
    DrillContract::new("src/durable_queue.rs")
        .require_all_fields_private("FencedLeaseTracker", &["next_token", "slots"])
        .require_all_fields_private("FencedLease", &["job_id", "token"])
        .require_fn_sig_idents("ack_lease", &["FencedLease"])
        .forbid_fn_sig_idents("ack_lease", &["u64"])
}

fn crate_probe_suite() -> DrillSuite {
    DrillSuite::new("ex_04_crate_privacy", env!("CARGO_MANIFEST_DIR"))
        .expect_external_compile_fail(
            "src/milestone.rs",
            "error[E0451]",
            "pool",
            PERMIT_GUARD_PRIVACY_PROBE,
            "انتهاك تغليف PermitGuard (فشل فحص E0451): يجب أن يبقى الحقل `pool` خاصًا لمنع تزوير التصاريح.",
        )
        .expect_external_compile_fail(
            "src/milestone.rs",
            "error[E0451]",
            "active",
            BOUNDED_PERMIT_POOL_PRIVACY_PROBE,
            "انتهاك تغليف BoundedPermitPool (فشل فحص E0451): يجب أن تبقى حقول المجمّع خاصة لحماية سقف التزامن.",
        )
        .expect_external_compile_fail(
            "src/milestone.rs",
            "error[E0451]",
            "cluster_nodes",
            FENCED_COORDINATOR_PRIVACY_PROBE,
            "انتهاك تغليف FencedTaskCoordinator (فشل فحص E0451): يجب أن تبقى حقول المنسّق خاصة لمنع تجاوز التسييج والنصاب.",
        )
        .expect_external_compile_fail(
            "src/durable_queue.rs",
            "error[E0451]",
            "next_token",
            FENCED_LEASE_TRACKER_PRIVACY_PROBE,
            "انتهاك تغليف FencedLeaseTracker (فشل فحص E0451): يجب أن تبقى حقول متتبّع الإيجار خاصة لمنع العبث بأرقام التسييج.",
        )
        .expect_external_compile_fail(
            "src/durable_queue.rs",
            "error[E0451]",
            "job_id",
            FENCED_LEASE_PRIVACY_PROBE,
            "انتهاك تغليف FencedLease (فشل فحص E0451): يجب أن تبقى حقول مقبض الإيجار خاصة لمنع تزوير أرقام التسييج.",
        )
        .forbid_trait_compile_fail(
            "src/milestone.rs",
            "milestone::PermitGuard<'static>",
            "Clone",
        )
        .forbid_trait_compile_fail(
            "src/milestone.rs",
            "milestone::PermitGuard<'static>",
            "Copy",
        )
        .forbid_trait_compile_fail(
            "src/durable_queue.rs",
            "durable_queue::FencedLease",
            "Clone",
        )
        .forbid_trait_compile_fail(
            "src/durable_queue.rs",
            "durable_queue::FencedLease",
            "Copy",
        )
}

fn assert_ast_privacy_self_checks() {
    let valid_milestone = r#"
pub struct PermitGuard<'a> { pool: &'a BoundedPermitPool }
pub struct BoundedPermitPool { active: usize, max_in_flight: usize }
pub struct FencedTaskCoordinator { cluster_nodes: usize, current_term: u64, committed: usize }
"#;
    let milestone_c = milestone_privacy_contract();
    assert!(
        milestone_c.verify(valid_milestone).is_ok(),
        "self-check: valid private milestone structs must pass AST privacy contract"
    );
    milestone_c.assert_self_checks(&[
        (
            "pub pool on PermitGuard",
            &valid_milestone.replace(
                "pool: &'a BoundedPermitPool",
                "pub pool: &'a BoundedPermitPool",
            ),
        ),
        (
            "pub active on BoundedPermitPool",
            &valid_milestone.replace("active: usize", "pub active: usize"),
        ),
        (
            "pub current_term on FencedTaskCoordinator",
            &valid_milestone.replace("current_term: u64", "pub current_term: u64"),
        ),
    ]);

    let valid_durable = concat!(
        "pub struct FencedLeaseTracker { next_token: u64, slots: usize }\n",
        "pub struct FencedLease { job_id: u64, token: u64 }\n",
        "impl FencedLeaseTracker { pub fn ack_lease(&mut self, _lease: FencedLease) {} }\n",
    );
    let durable_c = durable_queue_privacy_contract();
    assert!(
        durable_c.verify(valid_durable).is_ok(),
        "self-check: valid private FencedLeaseTracker and FencedLease must pass AST privacy contract"
    );
    durable_c.assert_self_checks(&[
        (
            "pub next_token on FencedLeaseTracker",
            &valid_durable.replace("next_token: u64", "pub next_token: u64"),
        ),
        (
            "pub slots on FencedLeaseTracker",
            &valid_durable.replace("slots: usize", "pub slots: usize"),
        ),
        (
            "pub job_id on FencedLease",
            &valid_durable.replace("job_id: u64", "pub job_id: u64"),
        ),
        (
            "pub token on FencedLease",
            &valid_durable.replace("token: u64", "pub token: u64"),
        ),
        (
            "raw u64 token in ack_lease",
            &valid_durable.replace("_lease: FencedLease", "_job: u64, _tok: u64"),
        ),
    ]);
}

fn assert_external_probe_self_checks(suite: &DrillSuite) {
    let valid_stub = r#"
pub mod milestone {
    use std::collections::BTreeMap;
    use std::sync::atomic::AtomicUsize;
    pub struct PermitGuard<'a> { pool: &'a BoundedPermitPool }
    pub struct BoundedPermitPool { active: AtomicUsize, max_in_flight: usize }
    pub struct FencedTaskCoordinator {
        cluster_nodes: usize,
        current_term: u64,
        committed: BTreeMap<String, (u64, u16)>,
    }
}
pub mod durable_queue {
    use std::collections::HashMap;
    pub struct FencedLeaseTracker { next_token: u64, slots: HashMap<u64, bool> }
    pub struct FencedLease { job_id: u64, token: u64 }
}
"#;
    assert!(
        suite
            .run_crate_probes("ex_04_atomics", Some(valid_stub))
            .is_empty(),
        "self-check: valid private ex_04 stub must pass all E0451 and E0277 probes"
    );

    let mutations = [
        (
            "pub pool on PermitGuard",
            valid_stub.replace(
                "pool: &'a BoundedPermitPool",
                "pub pool: &'a BoundedPermitPool",
            ),
        ),
        (
            "pub fields on BoundedPermitPool",
            valid_stub.replace(
                "active: AtomicUsize, max_in_flight: usize",
                "pub active: AtomicUsize, pub max_in_flight: usize",
            ),
        ),
        (
            "pub fields on FencedTaskCoordinator",
            valid_stub
                .replace("cluster_nodes: usize,", "pub cluster_nodes: usize,")
                .replace("current_term: u64,", "pub current_term: u64,")
                .replace(
                    "committed: BTreeMap<String, (u64, u16)>,",
                    "pub committed: BTreeMap<String, (u64, u16)>,",
                ),
        ),
        (
            "pub fields on FencedLeaseTracker",
            valid_stub.replace(
                "next_token: u64, slots: HashMap<u64, bool>",
                "pub next_token: u64, pub slots: HashMap<u64, bool>",
            ),
        ),
        (
            "derive(Clone) on PermitGuard",
            valid_stub.replace(
                "pub struct PermitGuard<'a>",
                "#[derive(Clone)]\npub struct PermitGuard<'a>",
            ),
        ),
        (
            "derive(Copy, Clone) on PermitGuard",
            valid_stub.replace(
                "pub struct PermitGuard<'a>",
                "#[derive(Copy, Clone)]\npub struct PermitGuard<'a>",
            ),
        ),
        (
            "pub fields on FencedLease",
            valid_stub.replace("job_id: u64, token: u64", "pub job_id: u64, pub token: u64"),
        ),
        (
            "derive(Clone) on FencedLease",
            valid_stub.replace(
                "pub struct FencedLease",
                "#[derive(Clone)]\npub struct FencedLease",
            ),
        ),
        (
            "derive(Copy, Clone) on FencedLease",
            valid_stub.replace(
                "pub struct FencedLease",
                "#[derive(Copy, Clone)]\npub struct FencedLease",
            ),
        ),
    ];

    for (label, mutated) in mutations {
        assert!(
            !suite
                .run_crate_probes("ex_04_atomics", Some(&mutated))
                .is_empty(),
            "self-check: mutated ex_04 crate ({label}) must fail compile-fail probes"
        );
    }
}

pub(crate) fn assert_crate_encapsulation_and_compile_fail_probes() {
    assert_ast_privacy_self_checks();

    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let milestone_raw = fs::read_to_string(manifest_dir.join("src/milestone.rs"))
        .expect("قراءة src/milestone.rs لفحص خصوصية الحقول");
    milestone_privacy_contract()
        .verify(&milestone_raw)
        .unwrap_or_else(|err| panic!("{err}"));

    let durable_raw = fs::read_to_string(manifest_dir.join("src/durable_queue.rs"))
        .expect("قراءة src/durable_queue.rs لفحص خصوصية الحقول");
    durable_queue_privacy_contract()
        .verify(&durable_raw)
        .unwrap_or_else(|err| panic!("{err}"));

    let suite = crate_probe_suite();
    let live_errs = suite.run_crate_probes("ex_04_atomics", None);
    assert!(
        live_errs.is_empty(),
        "فشلت مسابر الخصوصية وحظر السمات الخارجية لحزمة ex_04_atomics:\n{}",
        live_errs.join("\n")
    );
    assert_external_probe_self_checks(&suite);
}
