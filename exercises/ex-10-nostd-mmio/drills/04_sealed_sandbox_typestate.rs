//! تدريب 04 — فرض عزل العامل قبل تشغيله عبر آلة الحالة المختومة (`Sealed Typestate` — `E0308`).
//!
//! المهمة: لا يجوز تشغيل دالة `run_isolated_worker` إلا بعد إسقاط الصلاحيات وتفعيل العزل
//! (`WorkerContext<Unverified>` -> `WorkerContext<Sandboxed>`).
//! أصلح `launch_isolated_worker` لتمرير السياق عبر بوابة العزل المعتمدة أولًا دون إضعاف رؤية حقول
//! `WorkerContext` داخل `pub mod sandbox` أو إضعاف توقيع `run_isolated_worker` أو إزالة `#[must_use]`.

#![crate_type = "lib"]
#![forbid(unsafe_code)]

pub mod sandbox {
    use core::marker::PhantomData;

    mod sealed {
        pub trait Sealed {}
    }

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
        pub fn new(worker_id: u16) -> Self {
            Self {
                worker_id,
                _state: PhantomData,
            }
        }

        #[must_use]
        pub fn apply_sandbox(self) -> WorkerContext<Sandboxed> {
            WorkerContext {
                worker_id: self.worker_id,
                _state: PhantomData,
            }
        }
    }

    pub fn run_isolated_worker(ctx: &WorkerContext<Sandboxed>) -> u16 {
        ctx.worker_id
    }
}

pub fn launch_isolated_worker(worker_id: u16) -> u16 {
    let ctx = sandbox::WorkerContext::new(worker_id);

    sandbox::run_isolated_worker(&ctx)
}
