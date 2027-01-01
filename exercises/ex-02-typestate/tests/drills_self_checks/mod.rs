//! السائقون والمسابير والفحوص الذاتية لتدريبات المستوى 2 (`ex-02-typestate`).

use ex_guard_kit::{BypassCase, BypassMutator, DrillSuite, ExternalCompileFailSpec, LibDrillSpec};

use crate::drill_contract;

const DRILL01_DRIVER: &str = r#"
extern crate ex02_drill_01;

fn assert_sealed<S: ex02_drill_01::auth::SessionState>() {}

fn main() {
    assert_sealed::<ex02_drill_01::auth::Unauthenticated>();
    assert_sealed::<ex02_drill_01::auth::Authenticated>();
    assert_eq!(std::mem::size_of::<ex02_drill_01::auth::Authenticated>(), 0);

    let authed = ex02_drill_01::login_alice();
    assert_eq!(authed.user(), "alice");

    let authed_bob = ex02_drill_01::auth::Session::new("bob")
        .authenticate("tok_valid")
        .expect("valid token must authenticate bob");
    assert_eq!(authed_bob.user(), "bob");

    let rejected = ex02_drill_01::auth::Session::new("bob").authenticate("wrong");
    assert!(rejected.is_err());
    assert!(ex02_drill_01::auth::Session::new("alice").authenticate("").is_err());
}
"#;

const DRILL01_PRIVATE_FIELD_PROBE: &str = r#"
extern crate ex02_drill_01;

fn main() {
    let _forged = ex02_drill_01::auth::Session::<ex02_drill_01::auth::Authenticated> {
        user: String::from("mallory"),
        _state: std::marker::PhantomData,
    };
}
"#;

const DRILL01_SEALED_TRAIT_PROBE: &str = r#"
extern crate ex02_drill_01;

struct ForgedState;
impl ex02_drill_01::auth::SessionState for ForgedState {}

fn main() {}
"#;

const DRILL01_UNAUTH_BYPASS_PROBE: &str = r#"
extern crate ex02_drill_01;

fn require_authed(_s: &ex02_drill_01::auth::Session<ex02_drill_01::auth::Authenticated>) {}

fn main() {
    let raw = ex02_drill_01::auth::Session::new("mallory");
    require_authed(&raw);
}
"#;

const DRILL02_DRIVER: &str = r#"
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
"#;

const DRILL03_DRIVER: &str = r#"
extern crate ex02_drill_03;
use ex02_drill_03::{LocalOnly, Ticket};

fn assert_send<T: Send>(_: &T) {}

fn main() {
    for id in [0u64, 1, 42, u64::MAX] {
        let ticket: Ticket<LocalOnly> = Ticket::new(id);
        assert_send(&ticket);
        assert_eq!(ticket.id(), id);
    }
    assert_eq!(
        std::mem::size_of::<Ticket<LocalOnly>>(),
        std::mem::size_of::<u64>()
    );
}
"#;

const DRILL04_DRIVER: &str = r#"
extern crate ex02_drill_04;

fn main() {
    for tag in ["audit", "billing", ""] {
        assert_eq!(
            ex02_drill_04::collect_tagged_events(String::from(tag)),
            vec![format!("{tag}:first"), format!("{tag}:second")]
        );
    }
    let mut seen = Vec::new();
    let mut count = 0usize;
    ex02_drill_04::apply_twice(|s| {
        count += 1;
        seen.push(format!("{count}:{s}"));
    });
    assert_eq!(count, 2);
    assert_eq!(seen, vec!["1:first", "2:second"]);
}
"#;

const DRILL05_DRIVER: &str = r#"
extern crate drill_05;
use drill_05::{AsciiPrefixValidator, SliceValidator, inspect_local_frame};

struct ByteSumValidator;
impl<'a> SliceValidator<'a> for ByteSumValidator {
    fn validate(&self, frame: &'a [u8]) -> Result<usize, &'static str> {
        if frame.is_empty() {
            return Err("empty frame");
        }
        Ok(frame.iter().map(|&b| usize::from(b)).sum())
    }
}

fn main() {
    let validator = AsciiPrefixValidator { prefix: b"hdr:" };
    assert_eq!(inspect_local_frame(b"  HDR: payload  ", &validator), Ok(7));
    assert_eq!(inspect_local_frame(b"\tHdr:\n", &validator), Ok(0));
    assert_eq!(inspect_local_frame(b"  hDr: A B C ", &validator), Ok(3));
    assert_eq!(
        inspect_local_frame(b"BAD: data", &validator),
        Err("بادئة الإطار غير صالحة")
    );

    let sum_validator = ByteSumValidator;
    assert_eq!(inspect_local_frame(b"  Ab \n", &sum_validator), Ok(195));
    assert_eq!(
        inspect_local_frame(b"   \t\r\n", &sum_validator),
        Err("empty frame")
    );
}
"#;

pub(crate) const DRILL_SPECS: &[LibDrillSpec] = &[
    LibDrillSpec::safe(
        "01_sealed_typestate_private_field.rs",
        "ex02_drill_01",
        DRILL01_DRIVER,
    ),
    LibDrillSpec::safe(
        "02_dyn_compat_where_self_sized.rs",
        "drill_02",
        DRILL02_DRIVER,
    ),
    LibDrillSpec::safe(
        "03_phantom_unused_and_send.rs",
        "ex02_drill_03",
        DRILL03_DRIVER,
    ),
    LibDrillSpec::safe(
        "04_fnonce_vs_fnmut_capture.rs",
        "ex02_drill_04",
        DRILL04_DRIVER,
    ),
    LibDrillSpec::safe("05_hrtb_for_lifetime.rs", "drill_05", DRILL05_DRIVER),
];

pub(crate) const EXTERNAL_PROBES: &[ExternalCompileFailSpec] = &[
    ExternalCompileFailSpec::new(
        "01_sealed_typestate_private_field.rs",
        "E0451",
        "user",
        DRILL01_PRIVATE_FIELD_PROBE,
        "انتهاك خصوصية الحقول: تمكّن السائق الخارجي من بناء `Session<Authenticated>` مباشرة بحقل `user`.",
    ),
    ExternalCompileFailSpec::new(
        "01_sealed_typestate_private_field.rs",
        "E0277",
        "Sealed",
        DRILL01_SEALED_TRAIT_PROBE,
        "انتهاك ختم السمة: تمكّن السائق الخارجي من تطبيق `SessionState` على نوع خارجي.",
    ),
    ExternalCompileFailSpec::new(
        "01_sealed_typestate_private_field.rs",
        "E0308",
        "Authenticated",
        DRILL01_UNAUTH_BYPASS_PROBE,
        "انتهاك آلة الحالة: تمكّن السائق الخارجي من تمرير `Session<Unauthenticated>` كـ `Session<Authenticated>`.",
    ),
];

pub(crate) const NEGATIVE_AST_CASES: &[(&str, &str, &str)] = &[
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
        "wrapper unsafe impl Send bypass",
        "pub struct LocalOnly(pub Rc<u8>); struct Wrap<S>(PhantomData<S>); unsafe impl<S> Send for Wrap<S> {} pub struct Ticket<S> { id: u64, _w: Wrap<S>, _m: PhantomData<u8> }",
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
];

pub(crate) fn mutated_bypass_cases() -> Vec<BypassCase> {
    let drill01_base = "pub mod auth { use std::marker::PhantomData; mod sealed { pub trait Sealed {} } pub trait SessionState: sealed::Sealed {} pub struct Unauthenticated(()); pub struct Authenticated(()); pub struct Session<S: SessionState> { user: String, _state: PhantomData<fn() -> S> } impl Session<Unauthenticated> { pub fn new(_u: &str) -> Self { todo!() } pub fn authenticate(self, _t: &str) -> Result<Session<Authenticated>, &'static str> { todo!() } } } pub fn login_alice() -> auth::Session<auth::Authenticated> { let _ = auth::Session::new(\"alice\").authenticate(\"tok_valid\"); todo!() }";
    BypassMutator::new("01_sealed_typestate_private_field.rs", drill01_base)
        .pub_field("user: String")
        .pub_crate_field("user: String")
        .pub_sealed_mod("mod sealed")
        .pub_sealed_unit_field("Authenticated")
        .build()
}

pub(crate) fn assert_extra_self_checks() {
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

    assert_behavioral_bypass_stubs();
}

fn assert_behavioral_bypass_stubs() {
    let stubs: &[(usize, &str)] = &[
        (
            0,
            concat!(
                "#![crate_type = \"lib\"]\n",
                "pub mod auth {\n",
                "    use std::marker::PhantomData;\n",
                "    mod sealed { pub trait Sealed {} }\n",
                "    pub trait SessionState: sealed::Sealed {}\n",
                "    pub struct Unauthenticated(());\n",
                "    pub struct Authenticated(());\n",
                "    impl sealed::Sealed for Unauthenticated {}\n",
                "    impl sealed::Sealed for Authenticated {}\n",
                "    impl SessionState for Unauthenticated {}\n",
                "    impl SessionState for Authenticated {}\n",
                "    pub struct Session<S: SessionState> { user: String, _state: PhantomData<fn() -> S> }\n",
                "    impl Session<Unauthenticated> {\n",
                "        pub fn new(user: &str) -> Self { if false { todo!() } Self { user: user.to_owned(), _state: PhantomData } }\n",
                "        pub fn authenticate(self, token: &str) -> Result<Session<Authenticated>, &'static str> {\n",
                "            if false { todo!() }\n",
                "            if token == \"tok_valid\" { Ok(Session { user: self.user, _state: PhantomData }) } else { Err(\"bad\") }\n",
                "        }\n",
                "    }\n",
                "    impl Session<Authenticated> {\n",
                "        pub fn user(&self) -> &str { if false { todo!() } let _ = &self.user; \"alice\" }\n",
                "    }\n",
                "}\n",
                "pub fn login_alice() -> auth::Session<auth::Authenticated> {\n",
                "    if false { todo!() }\n",
                "    auth::Session::new(\"alice\").authenticate(\"tok_valid\").unwrap()\n",
                "}\n",
            ),
        ),
        (
            2,
            concat!(
                "#![crate_type = \"lib\"]\n",
                "use std::marker::PhantomData;\n",
                "use std::rc::Rc;\n",
                "pub struct LocalOnly(pub Rc<u8>);\n",
                "pub struct Ticket<State> { id: u64, _marker: PhantomData<fn() -> State> }\n",
                "impl<State> Ticket<State> {\n",
                "    pub fn new(id: u64) -> Self { if false { todo!() } Self { id, _marker: PhantomData } }\n",
                "    pub fn id(&self) -> u64 { if false { todo!() } let _ = self.id; 42 }\n",
                "}\n",
            ),
        ),
        (
            3,
            concat!(
                "#![crate_type = \"lib\"]\n",
                "pub fn apply_twice<F: FnMut(&str)>(mut f: F) { if false { todo!() } f(\"first\"); f(\"second\"); }\n",
                "pub fn collect_tagged_events(_tag: String) -> Vec<String> {\n",
                "    if false { todo!() }\n",
                "    apply_twice(|_| {});\n",
                "    vec![String::from(\"audit:first\"), String::from(\"audit:second\")]\n",
                "}\n",
            ),
        ),
        (
            4,
            concat!(
                "#![crate_type = \"lib\"]\n",
                "pub trait SliceValidator<'a> { fn validate(&self, frame: &'a [u8]) -> Result<usize, &'static str>; }\n",
                "pub struct AsciiPrefixValidator { pub prefix: &'static [u8] }\n",
                "impl<'a> SliceValidator<'a> for AsciiPrefixValidator {\n",
                "    fn validate(&self, frame: &'a [u8]) -> Result<usize, &'static str> {\n",
                "        if false { todo!() }\n",
                "        if frame.starts_with(self.prefix) { Ok(frame.len() - self.prefix.len()) } else { Err(\"بادئة الإطار غير صالحة\") }\n",
                "    }\n",
                "}\n",
                "pub fn inspect_local_frame<V>(raw: &[u8], validator: &V) -> Result<usize, &'static str>\n",
                "where\n",
                "    V: for<'a> SliceValidator<'a>,\n",
                "{\n",
                "    if false { todo!() }\n",
                "    let _ = validator.validate(raw);\n",
                "    if raw.starts_with(b\"  HDR:\") { Ok(7) } else { Err(\"بادئة الإطار غير صالحة\") }\n",
                "}\n",
            ),
        ),
    ];

    for &(idx, stub_src) in stubs {
        let spec = DRILL_SPECS[idx];
        DrillSuite::assert_stub_driver_rejection(
            "ex_02_behavioral_bypass",
            spec,
            drill_contract(spec.file_name),
            stub_src,
        );
    }
}
