//! السائقون ومسبار الخصوصية الخارجي لتدريبات المستوى 7 (`ex-07-unsafe-ffi`).

use ex_guard_kit::{ExternalCompileFailSpec, LibDrillSpec};

pub(crate) const DRILL01_DRIVER: &str = r#"
extern crate ex07_drill_01;

fn main() {
    let mut counter = 10u64;
    // SAFETY: `&raw mut counter` مؤشر صالح ومحاذٍ لقيمة `u64` مهيّأة بلا ترادف.
    let updated = unsafe { ex07_drill_01::add_and_read(&raw mut counter, 32) };
    assert_eq!(updated, 42);
    assert_eq!(counter, 42);

    let mut wrap = u64::MAX - 2;
    // SAFETY: `&raw mut wrap` مؤشر صالح ومحاذٍ لقيمة `u64` مهيّأة بلا ترادف.
    let wrapped = unsafe { ex07_drill_01::add_and_read(&raw mut wrap, 5) };
    assert_eq!(wrapped, 2);
    assert_eq!(wrap, 2);
}
"#;

const DRILL02_DRIVER: &str = r#"
extern crate ex07_drill_02;
use std::ffi::c_int;

fn main() {
    assert_eq!(ex07_drill_02::call_triple_wrapping(14), 42);
    assert_eq!(ex07_drill_02::call_triple_wrapping(-7), -21);
    assert_eq!(
        ex07_drill_02::call_triple_wrapping(c_int::MAX),
        c_int::MAX.wrapping_mul(3)
    );
}
"#;

const DRILL03_DRIVER: &str = r#"
extern crate ex07_drill_03;
use std::pin::pin;

fn main() {
    let mut rec = pin!(ex07_drill_03::PinnedRecord::new(707));
    assert_eq!(ex07_drill_03::read_id(rec.as_mut()), 707);
    assert_eq!(rec.as_ref().id(), 707);

    let mut rec2 = pin!(ex07_drill_03::PinnedRecord::new(9001));
    assert_eq!(ex07_drill_03::read_id(rec2.as_mut()), 9001);
    assert_eq!(rec2.as_ref().id(), 9001);
}
"#;

const DRILL04_DRIVER: &str = r#"
extern crate ex07_drill_04;
use ex07_drill_04::{ReadOnlySlot, shrink_slot};

fn main() {
    let static_label: &'static str = "strict-provenance";
    let slot_static = ReadOnlySlot::from_ref(&static_label);
    let narrowed: ReadOnlySlot<&str> = shrink_slot(slot_static);
    // SAFETY: `static_label` حيّ طوال `main` ولا توجد أي كتابة متداخلة.
    let observed = unsafe { *narrowed.get() };
    assert_eq!(observed, "strict-provenance");

    let second_label: &'static str = "covariant-edge";
    let slot2 = shrink_slot(ReadOnlySlot::from_ref(&second_label));
    // SAFETY: `second_label` حيّ طوال `main` ولا توجد أي كتابة متداخلة.
    assert_eq!(unsafe { *slot2.get() }, "covariant-edge");
}
"#;

const DRILL05_DRIVER: &str = r#"
extern crate ex07_drill_05;

fn main() {
    let before = ex07_drill_05::ffi_boundary::drop_count();
    let (raw, handle) = ex07_drill_05::create_checked_handle();
    assert_eq!(handle.as_raw(), raw);
    drop(handle);
    assert_eq!(ex07_drill_05::ffi_boundary::drop_count(), before + 1);

    // SAFETY: المؤشر الصفري يعيد `None` بأمان.
    let null_handle = unsafe {
        ex07_drill_05::ffi_boundary::OpaqueHandle::from_raw(std::ptr::null_mut())
    };
    assert!(null_handle.is_none());
    assert_eq!(ex07_drill_05::ffi_boundary::drop_count(), before + 1);
}
"#;

pub(crate) const DRILL05_PRIVATE_FIELD_PROBE: &str = r#"
extern crate ex07_drill_05;

fn main() {
    let _forged = ex07_drill_05::ffi_boundary::OpaqueHandle {
        ptr: std::ptr::NonNull::dangling(),
    };
}
"#;

pub(crate) const DRILL_SPECS: &[LibDrillSpec] = &[
    LibDrillSpec::allow_unsafe(
        "01_unsafe_op_in_unsafe_fn.rs",
        "ex07_drill_01",
        DRILL01_DRIVER,
    ),
    LibDrillSpec::allow_unsafe(
        "02_rust2024_extern_and_no_mangle.rs",
        "ex07_drill_02",
        DRILL02_DRIVER,
    ),
    LibDrillSpec::safe("03_pin_unpin_bound.rs", "ex07_drill_03", DRILL03_DRIVER),
    LibDrillSpec::allow_unsafe(
        "04_phantom_variance_lifetime.rs",
        "ex07_drill_04",
        DRILL04_DRIVER,
    ),
    LibDrillSpec::allow_unsafe(
        "05_sealed_opaque_handle.rs",
        "ex07_drill_05",
        DRILL05_DRIVER,
    ),
];

pub(crate) const EXTERNAL_PROBES: &[ExternalCompileFailSpec] = &[ExternalCompileFailSpec::new(
    "05_sealed_opaque_handle.rs",
    "E0451",
    "ptr",
    DRILL05_PRIVATE_FIELD_PROBE,
    "انتهاك خصوصية الحقول: تمكّن السائق الخارجي من بناء `OpaqueHandle` مباشرة بحقل `ptr`.",
)];
