//! حارس تدريبات المترجم للمستوى 2 (`exercises/ex-02-typestate/drills/*.rs`).
//!
//! مفصول عن `src/lib.rs` مع فحوص ذاتية موحّدة عبر [`DrillSuite::assert_contract_self_checks`].

#![forbid(unsafe_code)]

use ex_guard_kit::{DrillContract, DrillSuite};

fn drill_contract(file_name: &str) -> DrillContract {
    match file_name {
        "01_sealed_typestate_private_field.rs" => {
            DrillContract::new("01_sealed_typestate_private_field.rs")
                .sealed_typestate(
                    &["Unauthenticated", "Authenticated"],
                    Some(("SessionState", "sealed::Sealed")),
                    "Session",
                    &["user", "_state"],
                    true,
                )
                .require_fn_calls("login_alice", &["new", "authenticate"])
                .custom(|parsed, _raw| {
                    let auth_fn = parsed.unique_fn_body(
                        "01_sealed_typestate_private_field.rs",
                        "authenticate",
                    )?;
                    if !auth_fn.sig_contains_ident("Authenticated") {
                        return Err(
                            "انتهاك توقيع التدريب 01: يجب أن تُعيد `authenticate` جلسة `Session<Authenticated>`."
                                .to_string(),
                        );
                    }
                    Ok(())
                })
        }
        "02_dyn_compat_where_self_sized.rs" => {
            DrillContract::new("02_dyn_compat_where_self_sized.rs").custom(|parsed, _raw| {
                let fmt_fn = parsed.unique_fn_body(
                    "02_dyn_compat_where_self_sized.rs",
                    "formatted_with",
                )?;
                if !fmt_fn.sig_contains_ident("Display") || !fmt_fn.has_where_self_sized() {
                    return Err(
                        "انتهاك توافق الكائنات في التدريب 02: يجب إبقاء `<T: Display>` وإضافة القيد `where Self: Sized` على `formatted_with`."
                            .to_string(),
                    );
                }
                let sum_fn =
                    parsed.unique_fn_body("02_dyn_compat_where_self_sized.rs", "sum_all")?;
                if !sum_fn.sig_compact().contains("dynMetric") {
                    return Err(
                        "انتهاك توقيع التدريب 02: يجب أن تستقبل `sum_all` شريحة `&[&dyn Metric]`."
                            .to_string(),
                    );
                }
                Ok(())
            })
        }
        "03_phantom_unused_and_send.rs" => DrillContract::new("03_phantom_unused_and_send.rs")
            .require_field_type_ident("LocalOnly", "Rc")
            .require_field_type_ident("Ticket", "PhantomData")
            .custom(|parsed, _raw| {
                if parsed.has_trait_impl_for("Send", "Ticket") {
                    return Err(
                        "انتهاك ثابت الأمان في التدريب 03: يُمنع كتابة `unsafe impl Send for Ticket`؛ استخدم `PhantomData<fn() -> State>`."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "04_fnonce_vs_fnmut_capture.rs" => DrillContract::new("04_fnonce_vs_fnmut_capture.rs")
            .require_fn_calls("collect_tagged_events", &["apply_twice"])
            .custom(|parsed, _raw| {
                let apply_fn =
                    parsed.unique_fn_body("04_fnonce_vs_fnmut_capture.rs", "apply_twice")?;
                if !apply_fn.sig_contains_ident("FnMut") || apply_fn.count_calls("f") < 2 {
                    return Err(
                        "انتهاك توقيع التدريب 04: يجب أن تشترط `apply_twice` القيد `FnMut` وتستدعي `f` مرتين."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "05_hrtb_for_lifetime.rs" => DrillContract::new("05_hrtb_for_lifetime.rs")
            .require_fn_calls("inspect_local_frame", &["validate"])
            .custom(|parsed, _raw| {
                if !parsed.contains_ident("SliceValidator")
                    || !parsed.contains_ident("AsciiPrefixValidator")
                {
                    return Err(
                        "انتهاك بنية التدريب 05: يجب الإبقاء على `trait SliceValidator<'a>` و`AsciiPrefixValidator`."
                            .to_string(),
                    );
                }
                let inspect_fn =
                    parsed.unique_fn_body("05_hrtb_for_lifetime.rs", "inspect_local_frame")?;
                if !inspect_fn.has_hrtb_trait_bound("SliceValidator") {
                    return Err(
                        "انتهاك ثابت HRTB في التدريب 05: يجب تقييد `inspect_local_frame` بـ `for<'a> SliceValidator<'a>` واستدعاء `validator.validate(...)`."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        other => panic!("unexpected drill file name: {other}"),
    }
}

fn assert_drill_contract_self_checks(suite: &DrillSuite) {
    let drill01_pub_fields_bypass = "pub mod auth { mod sealed { pub trait Sealed {} } pub trait SessionState: sealed::Sealed {} pub struct Unauthenticated(()); pub struct Authenticated(pub ()); pub struct Session<S> { pub user: String, pub _state: S } }";
    suite.assert_contract_self_checks(&[
        (
            "01_sealed_typestate_private_field.rs",
            "public sealed unit field and public session fields",
            drill01_pub_fields_bypass,
        ),
        (
            "01_sealed_typestate_private_field.rs",
            "pub(crate) session field",
            "pub mod auth { use std::marker::PhantomData; mod sealed { pub trait Sealed {} } pub trait SessionState: sealed::Sealed {} pub struct Unauthenticated(()); pub struct Authenticated(()); pub struct Session<S: SessionState> { pub(crate) user: String, _state: PhantomData<fn() -> S> } impl Session<Unauthenticated> { pub fn new(_u: &str) -> Self { todo!() } pub fn authenticate(self, _t: &str) -> Result<Session<Authenticated>, &'static str> { todo!() } } } pub fn login_alice() -> auth::Session<auth::Authenticated> { let _ = auth::Session::new(\"alice\").authenticate(\"tok_valid\"); todo!() }",
        ),
        (
            "01_sealed_typestate_private_field.rs",
            "public sealed module",
            "pub mod auth { use std::marker::PhantomData; pub mod sealed { pub trait Sealed {} } pub trait SessionState: sealed::Sealed {} pub struct Unauthenticated(()); pub struct Authenticated(()); pub struct Session<S: SessionState> { user: String, _state: PhantomData<fn() -> S> } impl Session<Unauthenticated> { pub fn new(_u: &str) -> Self { todo!() } pub fn authenticate(self, _t: &str) -> Result<Session<Authenticated>, &'static str> { todo!() } } } pub fn login_alice() -> auth::Session<auth::Authenticated> { let _ = auth::Session::new(\"alice\").authenticate(\"tok_valid\"); todo!() }",
        ),
        (
            "01_sealed_typestate_private_field.rs",
            "session not encapsulated in module",
            "use std::marker::PhantomData; mod sealed { pub trait Sealed {} } pub trait SessionState: sealed::Sealed {} pub struct Unauthenticated(()); pub struct Authenticated(()); pub struct Session<S: SessionState> { user: String, _state: PhantomData<fn() -> S> } impl Session<Unauthenticated> { pub fn new(_u: &str) -> Self { todo!() } pub fn authenticate(self, _t: &str) -> Result<Session<Authenticated>, &'static str> { todo!() } } pub fn login_alice() -> Session<Authenticated> { let _ = Session::new(\"alice\").authenticate(\"tok_valid\"); todo!() }",
        ),
        (
            "02_dyn_compat_where_self_sized.rs",
            "generic sum_all instead of dyn Metric",
            "pub trait Metric { fn formatted_with<T: std::fmt::Display>(&self, _: T) -> String { todo!() } } pub fn sum_all<M: Metric>(_: &[&M]) -> u64 { todo!() }",
        ),
        (
            "03_phantom_unused_and_send.rs",
            "unsafe impl Send for Ticket bypass",
            "pub struct LocalOnly(pub Rc<u8>); pub struct Ticket<S>(u64, PhantomData<S>); unsafe impl<S> Send for Ticket<S> {}",
        ),
        (
            "03_phantom_unused_and_send.rs",
            "LocalOnly without Rc field",
            "pub struct LocalOnly; fn _decoy() { let _ = Rc::new(0u8); } pub struct Ticket<S> { id: u64, _marker: PhantomData<S> }",
        ),
        (
            "03_phantom_unused_and_send.rs",
            "Ticket without PhantomData field",
            "pub struct LocalOnly(pub Rc<u8>); fn _decoy() { let _ = PhantomData::<u8>; } pub struct Ticket<S> { id: u64 }",
        ),
        (
            "04_fnonce_vs_fnmut_capture.rs",
            "FnOnce single-call bypass",
            "pub fn apply_twice<F: FnOnce(&str)>(f: F) { f(\"first\"); todo!() } pub fn collect_tagged_events(_t: String) -> Vec<String> { todo!() }",
        ),
        (
            "05_hrtb_for_lifetime.rs",
            "early-bound lifetime instead of HRTB",
            "pub trait SliceValidator<'a> { fn validate(&self, _: &'a [u8]) -> Result<usize, &'static str>; } pub struct AsciiPrefixValidator; pub fn inspect_local_frame<'a, V: SliceValidator<'a>>(raw: &'a [u8], v: &V) -> Result<usize, &'static str> { let _ = v.validate(raw); todo!() }",
        ),
    ]);

    let phantom_send_fragment = "pub struct LocalOnly(pub Rc<u8>); pub struct Ticket<State> { id: u64, _marker: PhantomData<fn() -> State> }";
    assert!(
        drill_contract("03_phantom_unused_and_send.rs")
            .verify(phantom_send_fragment)
            .is_ok(),
        "self-check: valid PhantomData<fn() -> State> fragment must be accepted"
    );

    let qualified_sized_fragment = "pub trait Metric { fn formatted_with<T: Display>(&self, _: T) -> String where Self: core::marker::Sized { todo!() } } pub fn sum_all(_: &[&dyn Metric]) -> u64 { todo!() }";
    assert!(
        drill_contract("02_dyn_compat_where_self_sized.rs")
            .verify(qualified_sized_fragment)
            .is_ok(),
        "self-check: qualified where Self: core::marker::Sized must be accepted"
    );
}

#[test]
fn drills_compile_and_pass() {
    let drill_specs: &[(&str, &str, &str)] = &[
        (
            "01_sealed_typestate_private_field.rs",
            "ex02_drill_01",
            r#"
extern crate ex02_drill_01;

fn assert_sealed<S: ex02_drill_01::auth::SessionState>() {}

fn main() {
    assert_sealed::<ex02_drill_01::auth::Unauthenticated>();
    assert_sealed::<ex02_drill_01::auth::Authenticated>();
    assert_eq!(std::mem::size_of::<ex02_drill_01::auth::Authenticated>(), 0);

    let authed = ex02_drill_01::login_alice();
    assert_eq!(authed.user(), "alice");

    let rejected = ex02_drill_01::auth::Session::new("bob").authenticate("wrong");
    assert!(rejected.is_err());
}
"#,
        ),
        (
            "02_dyn_compat_where_self_sized.rs",
            "drill_02",
            r#"
extern crate drill_02;
use drill_02::{Counter, Gauge, Metric, sum_all};

struct ExternalMetric(u64);
impl Metric for ExternalMetric {
    fn name(&self) -> &'static str { "ext" }
    fn value(&self) -> u64 { self.0 }
}

fn main() {
    let c = Counter("req", 30);
    let g = Gauge("cpu", 70);
    let e = ExternalMetric(5);
    assert_eq!(sum_all(&[&c, &g, &e]), 105);
    assert_eq!(c.formatted_with("ops"), "req=30ops");
    assert_eq!(g.formatted_with('%'), "cpu=70%");
    assert_eq!(e.formatted_with("ms"), "ext=5ms");
}
"#,
        ),
        (
            "03_phantom_unused_and_send.rs",
            "ex02_drill_03",
            r#"
extern crate ex02_drill_03;
use ex02_drill_03::{LocalOnly, Ticket};

fn assert_send<T: Send>(_: &T) {}

fn main() {
    let ticket: Ticket<LocalOnly> = Ticket::new(42);
    assert_send(&ticket);
    assert_eq!(ticket.id(), 42);
    assert_eq!(
        std::mem::size_of::<Ticket<LocalOnly>>(),
        std::mem::size_of::<u64>()
    );
}
"#,
        ),
        (
            "04_fnonce_vs_fnmut_capture.rs",
            "ex02_drill_04",
            r#"
extern crate ex02_drill_04;

fn main() {
    assert_eq!(
        ex02_drill_04::collect_tagged_events(String::from("audit")),
        vec![String::from("audit:first"), String::from("audit:second")]
    );
    let mut seen = Vec::new();
    ex02_drill_04::apply_twice(|s| seen.push(s.to_owned()));
    assert_eq!(seen, vec!["first", "second"]);
}
"#,
        ),
        (
            "05_hrtb_for_lifetime.rs",
            "ex02_drill_05",
            r#"
extern crate ex02_drill_05;
use ex02_drill_05::{AsciiPrefixValidator, inspect_local_frame};

fn main() {
    let validator = AsciiPrefixValidator { prefix: b"hdr:" };
    assert_eq!(inspect_local_frame(b"  HDR: payload  ", &validator), Ok(7));
    assert_eq!(
        inspect_local_frame(b"BAD: data", &validator),
        Err("بادئة الإطار غير صالحة")
    );
}
"#,
        ),
    ];

    let mut suite = DrillSuite::new("ex_02", env!("CARGO_MANIFEST_DIR"));
    for &(file_name, crate_name, driver_src) in drill_specs {
        suite = suite.add_lib_with_driver_contract(
            drill_contract(file_name),
            crate_name,
            true,
            driver_src,
        );
    }

    assert_drill_contract_self_checks(&suite);
    suite.run();
}
