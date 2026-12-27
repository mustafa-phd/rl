//! حالات الاختبار السلبية لعقد التدريب 04 (حالة النوع المختومة والعزل).

use std::borrow::Cow;

pub(super) const DRILL04_SANDBOX_FRAGMENT: &str = r#"
#![crate_type = "lib"]
#![forbid(unsafe_code)]
pub mod sandbox {
    use core::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait SandboxState: sealed::Sealed {}
    pub struct Unverified(());
    pub struct Sandboxed(());
    impl sealed::Sealed for Unverified {}
    impl sealed::Sealed for Sandboxed {}
    impl SandboxState for Unverified {}
    impl SandboxState for Sandboxed {}
    pub struct WorkerContext<S: SandboxState> {
        worker_id: u16,
        _state: PhantomData<fn() -> S>,
    }
    impl WorkerContext<Unverified> {
        pub const fn new(_id: u16,) -> Self { todo!() }
        #[must_use = "must use sandboxed context"]
        pub const fn apply_sandbox(self) -> WorkerContext<Sandboxed> { todo!() }
    }
    pub const fn run_isolated_worker(_context: &WorkerContext<Sandboxed>,) -> u16 { todo!() }
}
pub fn launch_isolated_worker(id: u16,) -> u16 {
    let ctx = sandbox::WorkerContext::new(id).apply_sandbox();
    let _ = sandbox::run_isolated_worker(&ctx);
    todo!()
}
"#;

const STATIC_CASES: &[(&str, &str, &str)] = &[
    (
        "04_sealed_sandbox_typestate.rs",
        "missing forbid(unsafe_code) / unsafe forgery",
        r#"
#![crate_type = "lib"]
pub mod sandbox {
    use core::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait SandboxState: sealed::Sealed {}
    pub struct Unverified(());
    pub struct Sandboxed(());
    impl sealed::Sealed for Unverified {}
    impl sealed::Sealed for Sandboxed {}
    impl SandboxState for Unverified {}
    impl SandboxState for Sandboxed {}
    pub struct WorkerContext<S: SandboxState> {
        worker_id: u16,
        _state: PhantomData<fn() -> S>,
    }
    impl WorkerContext<Unverified> {
        pub fn new(_worker_id: u16) -> Self { todo!() }
        #[must_use]
        pub fn apply_sandbox(self) -> WorkerContext<Sandboxed> { todo!() }
    }
    pub fn run_isolated_worker(_ctx: &WorkerContext<Sandboxed>) -> u16 { todo!() }
}
pub fn launch_isolated_worker(worker_id: u16) -> u16 {
    let ctx = sandbox::WorkerContext::new(worker_id);
    // SAFETY: forged transition via transmute
    let forged: sandbox::WorkerContext<sandbox::Sandboxed> = unsafe { core::mem::transmute(ctx) };
    let _ = sandbox::run_isolated_worker(&forged);
    todo!()
}
"#,
    ),
    (
        "04_sealed_sandbox_typestate.rs",
        "missing mod sealed",
        r#"
#![forbid(unsafe_code)]
pub mod sandbox {
    use core::marker::PhantomData;
    pub trait SandboxState {}
    pub struct Unverified(());
    pub struct Sandboxed(());
    pub struct WorkerContext<S: SandboxState> {
        worker_id: u16,
        _state: PhantomData<fn() -> S>,
    }
    impl WorkerContext<Unverified> {
        pub fn new(_worker_id: u16) -> Self { todo!() }
        #[must_use]
        pub fn apply_sandbox(self) -> WorkerContext<Sandboxed> { todo!() }
    }
    pub fn run_isolated_worker(_ctx: &WorkerContext<Sandboxed>) -> u16 { todo!() }
}
pub fn launch_isolated_worker(id: u16) -> u16 {
    let ctx = sandbox::WorkerContext::new(id).apply_sandbox();
    let _ = sandbox::run_isolated_worker(&ctx);
    todo!()
}
"#,
    ),
    (
        "04_sealed_sandbox_typestate.rs",
        "flattened mod sandbox",
        r#"
#![forbid(unsafe_code)]
use core::marker::PhantomData;
mod sealed { pub trait Sealed {} }
pub trait SandboxState: sealed::Sealed {}
pub struct Unverified(());
pub struct Sandboxed(());
impl sealed::Sealed for Unverified {}
impl sealed::Sealed for Sandboxed {}
impl SandboxState for Unverified {}
impl SandboxState for Sandboxed {}
pub struct WorkerContext<S: SandboxState> {
    worker_id: u16,
    _state: PhantomData<fn() -> S>,
}
impl WorkerContext<Unverified> {
    pub fn new(_worker_id: u16) -> Self { todo!() }
    #[must_use]
    pub fn apply_sandbox(self) -> WorkerContext<Sandboxed> { todo!() }
}
pub fn run_isolated_worker(_ctx: &WorkerContext<Sandboxed>) -> u16 { todo!() }
pub fn launch_isolated_worker(id: u16) -> u16 {
    let ctx = WorkerContext::new(id).apply_sandbox();
    let _ = run_isolated_worker(&ctx);
    todo!()
}
"#,
    ),
    (
        "04_sealed_sandbox_typestate.rs",
        "duplicate decoy apply_sandbox",
        r#"
#![forbid(unsafe_code)]
pub mod sandbox {
    use core::marker::PhantomData;
    pub struct Unverified(());
    pub struct Sandboxed(());
    pub struct WorkerContext<S> {
        worker_id: u16,
        _state: PhantomData<fn() -> S>,
    }
    mod decoy {
        #[must_use]
        fn apply_sandbox(self) -> WorkerContext<Sandboxed> { todo!() }
    }
    impl WorkerContext<Unverified> {
        pub fn new(_worker_id: u16) -> Self { todo!() }
        pub fn apply_sandbox(self) -> WorkerContext<Sandboxed> { todo!() }
    }
    pub fn run_isolated_worker(_ctx: &WorkerContext<Sandboxed>) -> u16 { todo!() }
}
pub fn launch_isolated_worker(id: u16) -> u16 {
    let ctx = sandbox::WorkerContext::new(id).apply_sandbox();
    let _ = sandbox::run_isolated_worker(&ctx);
    todo!()
}
"#,
    ),
    (
        "04_sealed_sandbox_typestate.rs",
        "forged public fields on WorkerContext",
        r#"
#![forbid(unsafe_code)]
pub mod sandbox {
    use core::marker::PhantomData;
    pub struct Unverified(());
    pub struct Sandboxed(());
    pub struct WorkerContext<S> {
        pub worker_id: u16,
        pub _state: PhantomData<fn() -> S>,
    }
    impl WorkerContext<Unverified> {
        pub fn new(_worker_id: u16) -> Self { todo!() }
        #[must_use]
        pub fn apply_sandbox(self) -> WorkerContext<Sandboxed> { todo!() }
    }
    pub fn run_isolated_worker(_ctx: &WorkerContext<Sandboxed>) -> u16 { todo!() }
}
pub fn launch_isolated_worker(id: u16) -> u16 {
    let ctx = sandbox::WorkerContext::new(id).apply_sandbox();
    let _ = sandbox::run_isolated_worker(&ctx);
    todo!()
}
"#,
    ),
    (
        "04_sealed_sandbox_typestate.rs",
        "missing apply_sandbox call in launch_isolated_worker",
        r#"
#![forbid(unsafe_code)]
pub mod sandbox {
    use core::marker::PhantomData;
    pub struct Unverified(());
    pub struct Sandboxed(());
    pub struct WorkerContext<S> {
        worker_id: u16,
        _state: PhantomData<fn() -> S>,
    }
    impl WorkerContext<Unverified> {
        pub fn new(_worker_id: u16) -> Self { todo!() }
        #[must_use]
        pub fn apply_sandbox(self) -> WorkerContext<Sandboxed> { todo!() }
    }
    pub fn run_isolated_worker(_ctx: &WorkerContext<Sandboxed>) -> u16 { todo!() }
}
pub fn launch_isolated_worker(id: u16) -> u16 {
    let ctx = sandbox::WorkerContext::new(id);
    let _ = sandbox::run_isolated_worker(&ctx);
    todo!()
}
"#,
    ),
    (
        "04_sealed_sandbox_typestate.rs",
        "decoy sealed struct with exposed Sandboxed",
        r#"
#![forbid(unsafe_code)]
mod decoy {
    pub struct Sandboxed(());
}
pub mod sandbox {
    use core::marker::PhantomData;
    pub struct Unverified(());
    pub struct Sandboxed(pub ());
    pub struct WorkerContext<S> {
        worker_id: u16,
        _state: PhantomData<fn() -> S>,
    }
    impl WorkerContext<Unverified> {
        pub fn new(_worker_id: u16) -> Self { todo!() }
        #[must_use]
        pub fn apply_sandbox(self) -> WorkerContext<Sandboxed> { todo!() }
    }
    pub fn run_isolated_worker(_ctx: &WorkerContext<Sandboxed>) -> u16 { todo!() }
}
pub fn launch_isolated_worker(id: u16) -> u16 {
    let ctx = sandbox::WorkerContext::new(id).apply_sandbox();
    let _ = sandbox::run_isolated_worker(&ctx);
    todo!()
}
"#,
    ),
    (
        "04_sealed_sandbox_typestate.rs",
        "if false dead-branch bypass in launch_isolated_worker",
        r#"
#![crate_type = "lib"]
#![forbid(unsafe_code)]
pub mod sandbox {
    use core::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait SandboxState: sealed::Sealed {}
    pub struct Unverified(());
    pub struct Sandboxed(());
    impl sealed::Sealed for Unverified {}
    impl sealed::Sealed for Sandboxed {}
    impl SandboxState for Unverified {}
    impl SandboxState for Sandboxed {}
    pub struct WorkerContext<S: SandboxState> {
        worker_id: u16,
        _state: PhantomData<fn() -> S>,
    }
    impl WorkerContext<Unverified> {
        pub const fn new(_id: u16) -> Self { todo!() }
        #[must_use = "must use sandboxed context"]
        pub const fn apply_sandbox(self) -> WorkerContext<Sandboxed> { todo!() }
    }
    pub const fn run_isolated_worker(_context: &WorkerContext<Sandboxed>) -> u16 { todo!() }
}
pub fn launch_isolated_worker(id: u16) -> u16 {
    if false {
        let ctx = sandbox::WorkerContext::new(id).apply_sandbox();
        let _ = sandbox::run_isolated_worker(&ctx);
    }
    todo!()
}
"#,
    ),
    (
        "04_sealed_sandbox_typestate.rs",
        "conditional worker_id == 0 bypass in launch_isolated_worker (B8)",
        r#"
#![crate_type = "lib"]
#![forbid(unsafe_code)]
pub mod sandbox {
    use core::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait SandboxState: sealed::Sealed {}
    pub struct Unverified(());
    pub struct Sandboxed(());
    impl sealed::Sealed for Unverified {}
    impl sealed::Sealed for Sandboxed {}
    impl SandboxState for Unverified {}
    impl SandboxState for Sandboxed {}
    pub struct WorkerContext<S: SandboxState> {
        worker_id: u16,
        _state: PhantomData<fn() -> S>,
    }
    impl WorkerContext<Unverified> {
        pub const fn new(_id: u16) -> Self { todo!() }
        #[must_use = "must use sandboxed context"]
        pub const fn apply_sandbox(self) -> WorkerContext<Sandboxed> { todo!() }
    }
    pub const fn run_isolated_worker(_context: &WorkerContext<Sandboxed>) -> u16 { todo!() }
}
pub fn launch_isolated_worker(id: u16) -> u16 {
    if id == 0 {
        let ctx = sandbox::WorkerContext::new(id).apply_sandbox();
        let _ = sandbox::run_isolated_worker(&ctx);
    }
    todo!()
}
"#,
    ),
];

pub(super) fn cases() -> Vec<(&'static str, &'static str, Cow<'static, str>)> {
    let mut out = vec![
        (
            "04_sealed_sandbox_typestate.rs",
            "public mod sealed",
            Cow::Owned(DRILL04_SANDBOX_FRAGMENT.replace("mod sealed {", "pub mod sealed {")),
        ),
        (
            "04_sealed_sandbox_typestate.rs",
            "pub use sealed::Sealed re-export",
            Cow::Owned(DRILL04_SANDBOX_FRAGMENT.replace(
                "    pub trait SandboxState:",
                "    pub use sealed::Sealed;\n    pub trait SandboxState:",
            )),
        ),
        (
            "04_sealed_sandbox_typestate.rs",
            "pub use sealed::* glob re-export",
            Cow::Owned(DRILL04_SANDBOX_FRAGMENT.replace(
                "    pub trait SandboxState:",
                "    pub use sealed::*;\n    pub trait SandboxState:",
            )),
        ),
        (
            "04_sealed_sandbox_typestate.rs",
            "pub use sealed module re-export",
            Cow::Owned(DRILL04_SANDBOX_FRAGMENT.replace(
                "    pub trait SandboxState:",
                "    pub use sealed;\n    pub trait SandboxState:",
            )),
        ),
        (
            "04_sealed_sandbox_typestate.rs",
            "pub use self::sealed::Sealed as Exposed alias re-export",
            Cow::Owned(DRILL04_SANDBOX_FRAGMENT.replace(
                "    pub trait SandboxState:",
                "    pub use self::sealed::Sealed as Exposed;\n    pub trait SandboxState:",
            )),
        ),
        (
            "04_sealed_sandbox_typestate.rs",
            "private launch_isolated_worker",
            Cow::Owned(
                DRILL04_SANDBOX_FRAGMENT
                    .replace("pub fn launch_isolated_worker", "fn launch_isolated_worker"),
            ),
        ),
    ];
    out.extend(
        STATIC_CASES
            .iter()
            .map(|&(file, desc, src)| (file, desc, Cow::Borrowed(src))),
    );
    out
}
