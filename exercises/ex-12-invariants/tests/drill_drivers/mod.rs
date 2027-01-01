//! السائقون ومسابير فشل الترجمة الخارجية لتدريبات المستوى 12 (`ex-12-invariants`).

use ex_guard_kit::{ExternalCompileFailSpec, LibDrillSpec};

pub(crate) const DRILL01_DRIVER: &str = r#"
extern crate drill;
use drill::{burst_budget, compute_budget, policy};

fn main() {
    assert_eq!(policy::NonZeroRate::new(0), None);
    assert_eq!(compute_budget(0, 4), None);
    assert_eq!(compute_budget(5, 4), Some(20));
    assert_eq!(compute_budget(u32::MAX, 2), Some(u32::MAX));

    let valid = policy::NonZeroRate::new(7).expect("non-zero rate");
    assert_eq!(burst_budget(valid, 3), 21);
}
"#;

const DRILL02_DRIVER: &str = r#"
extern crate drill;
use drill::{deploy, run_release_pipeline};

fn main() {
    assert_eq!(
        run_release_pipeline("api-gateway", 14, true),
        Ok(("api-gateway", 14))
    );
    assert!(run_release_pipeline("api-gateway", 14, false).is_err());

    let staged = deploy::ReleasePipeline::stage("auth-svc", 3);
    assert!(staged.approve(false).is_err());
    let released = deploy::ReleasePipeline::stage("auth-svc", 3)
        .approve(true)
        .expect("approved")
        .promote();
    assert_eq!(released.summary(), ("auth-svc", 3));
}
"#;

pub(crate) const DRILL03_DRIVER: &str = r#"
extern crate drill;
use drill::{frame, update_lane_2};

fn main() {
    let mut lanes = [100u16, 200, 300, 400];
    let prev = update_lane_2(&mut lanes, 999);
    assert_eq!(prev, 300);
    assert_eq!(lanes, [100, 200, 999, 400]);

    let prev2 = update_lane_2(&mut lanes, 555);
    assert_eq!(prev2, 999);
    assert_eq!(lanes, [100, 200, 555, 400]);

    assert_eq!(frame::FrameCursor::<4>::at(4), None);
    assert_eq!(frame::FrameCursor::<4>::at(usize::MAX), None);

    let c0 = frame::FrameCursor::<4>::at(0).expect("offset 0 valid for width 4");
    assert_eq!(frame::write_lane(&mut lanes, c0, 77), 100);
    assert_eq!(lanes[0], 77);

    let c3 = frame::FrameCursor::<4>::at(3).expect("offset 3 valid for width 4");
    assert_eq!(frame::write_lane(&mut lanes, c3, 88), 400);
    assert_eq!(lanes[3], 88);

    let mut wide = [10u16, 20, 30, 40, 50, 60, 70, 80];
    assert_eq!(frame::FrameCursor::<8>::at(8), None);
    assert_eq!(frame::FrameCursor::<8>::at(usize::MAX), None);

    let w0 = frame::FrameCursor::<8>::at(0).expect("offset 0 valid for width 8");
    assert_eq!(frame::write_lane(&mut wide, w0, 111), 10);
    assert_eq!(wide[0], 111);

    let w7 = frame::FrameCursor::<8>::at(7).expect("offset 7 valid for width 8");
    assert_eq!(frame::write_lane(&mut wide, w7, 888), 80);
    assert_eq!(wide[7], 888);
    assert_eq!(wide, [111, 20, 30, 40, 50, 60, 70, 888]);
}
"#;

const DRILL04_DRIVER: &str = r#"
extern crate drill;
use drill::{audit, record_two_entries};

fn main() {
    assert_eq!(core::mem::size_of::<audit::WritePermit>(), 0);
    assert_eq!(record_two_entries(1, 2), vec![1, 2]);
    assert_eq!(record_two_entries(42, 99), vec![42, 99]);

    let log = audit::AuditLog::new();
    assert!(log.issue_permit(false).is_none());
}
"#;

pub(crate) const DRILL01_PRIVATE_CONSTRUCTOR_PROBE: &str = r#"
extern crate drill;

fn main() {
    let _forged = drill::policy::NonZeroRate(0);
}
"#;

pub(crate) const DRILL02_INVALID_TRANSITION_PROBE: &str = r#"
extern crate drill;

fn main() {
    let staged = drill::deploy::ReleasePipeline::stage("api-gateway", 1);
    let _ = staged.promote();
}
"#;

pub(crate) const DRILL02_PRIVATE_FIELD_PROBE: &str = r#"
extern crate drill;
use core::marker::PhantomData;

fn main() {
    let _forged: drill::deploy::ReleasePipeline<drill::deploy::Released> =
        drill::deploy::ReleasePipeline {
            service: "forged",
            version: 99,
            _stage: PhantomData,
        };
}
"#;

pub(crate) const DRILL02_SEALED_TRAIT_PROBE: &str = r#"
extern crate drill;

struct ForgedStage;
impl drill::deploy::DeployStage for ForgedStage {}

fn main() {}
"#;

pub(crate) const DRILL03_MISMATCHED_WIDTH_PROBE: &str = r#"
extern crate drill;

fn main() {
    let mut lanes = [1u16, 2, 3, 4];
    let wide_cursor = drill::frame::FrameCursor::<8>::at(2).expect("valid");
    let _ = drill::frame::write_lane(&mut lanes, wide_cursor, 9);
}
"#;

pub(crate) const DRILL03_PRIVATE_FIELD_PROBE: &str = r#"
extern crate drill;

fn main() {
    let _forged = drill::frame::FrameCursor::<4> { offset: 99 };
}
"#;

pub(crate) const DRILL04_PRIVATE_CONSTRUCTOR_PROBE: &str = r#"
extern crate drill;

fn main() {
    let _forged = drill::audit::WritePermit(());
}
"#;

pub(crate) const DRILL04_DOUBLE_USE_PROBE: &str = r#"
extern crate drill;

fn main() {
    let mut log = drill::audit::AuditLog::new();
    let permit = log.issue_permit(true).expect("permit");
    log.append_entry(permit, 1);
    log.append_entry(permit, 2);
}
"#;

pub(crate) const DRILL_SPECS: &[LibDrillSpec] = &[
    LibDrillSpec::safe("01_private_witness_constructor.rs", "drill", DRILL01_DRIVER),
    LibDrillSpec::safe("02_sealed_typestate_transition.rs", "drill", DRILL02_DRIVER),
    LibDrillSpec::safe("03_const_generic_bounds_token.rs", "drill", DRILL03_DRIVER),
    LibDrillSpec::safe(
        "04_zero_sized_proof_token_linear.rs",
        "drill",
        DRILL04_DRIVER,
    ),
];

pub(crate) const EXTERNAL_PROBES: &[ExternalCompileFailSpec] = &[
    ExternalCompileFailSpec::new(
        "01_private_witness_constructor.rs",
        "E0603",
        "NonZeroRate",
        DRILL01_PRIVATE_CONSTRUCTOR_PROBE,
        "انتهاك بوابة الشاهد الخاص: تمكّن السائق الخارجي من بناء `policy::NonZeroRate` مباشرةً.",
    ),
    ExternalCompileFailSpec::new(
        "02_sealed_typestate_transition.rs",
        "E0599",
        "promote",
        DRILL02_INVALID_TRANSITION_PROBE,
        "انتهاك انتقال الحالة: تمكّن السائق الخارجي من استدعاء `promote` على `ReleasePipeline<Staged>`.",
    ),
    ExternalCompileFailSpec::new(
        "02_sealed_typestate_transition.rs",
        "E0451",
        "service",
        DRILL02_PRIVATE_FIELD_PROBE,
        "انتهاك خصوصية الحقول: تمكّن السائق الخارجي من بناء `deploy::ReleasePipeline` مباشرةً.",
    ),
    ExternalCompileFailSpec::new(
        "02_sealed_typestate_transition.rs",
        "E0277",
        "Sealed",
        DRILL02_SEALED_TRAIT_PROBE,
        "انتهاك ختم السمة: تمكّن السائق الخارجي من تطبيق `DeployStage` على نوع خارجي.",
    ),
    ExternalCompileFailSpec::new(
        "03_const_generic_bounds_token.rs",
        "E0308",
        "FrameCursor",
        DRILL03_MISMATCHED_WIDTH_PROBE,
        "انتهاك حدود العرض الثابت: تمكّن السائق الخارجي من تمرير `FrameCursor<8>` إلى مصفوفة بعرض `4`.",
    ),
    ExternalCompileFailSpec::new(
        "03_const_generic_bounds_token.rs",
        "E0451",
        "offset",
        DRILL03_PRIVATE_FIELD_PROBE,
        "انتهاك خصوصية الحقول: تمكّن السائق الخارجي من بناء `frame::FrameCursor` مباشرة بحقل `offset`.",
    ),
    ExternalCompileFailSpec::new(
        "04_zero_sized_proof_token_linear.rs",
        "E0603",
        "WritePermit",
        DRILL04_PRIVATE_CONSTRUCTOR_PROBE,
        "انتهاك رمز القدرة المختوم: تمكّن السائق الخارجي من بناء `audit::WritePermit(())` مباشرةً.",
    ),
    ExternalCompileFailSpec::new(
        "04_zero_sized_proof_token_linear.rs",
        "E0382",
        "permit",
        DRILL04_DOUBLE_USE_PROBE,
        "انتهاك أحادية الاستخدام: تمكّن السائق الخارجي من إعادة استخدام `audit::WritePermit` بعد نقله.",
    ),
];
