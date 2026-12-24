//! تدريب 04 — فرض عزل العامل قبل تشغيله عبر آلة الحالة المختومة (`Sealed Typestate` — `E0308`).
//!
//! المهمة: لا يجوز تشغيل دالة `run_isolated_worker` إلا بعد إسقاط الصلاحيات وتفعيل العزل
//! (`WorkerContext<Unverified>` -> `WorkerContext<Sandboxed>`).
//! أصلح `main` لتمرير السياق عبر `apply_sandbox` أولًا دون إضعاف رؤية حقول `WorkerContext`
//! داخل `mod sandbox` أو إضعاف توقيع `run_isolated_worker` أو إزالة `#[must_use]`.

mod sandbox {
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

use sandbox::{WorkerContext, run_isolated_worker};

fn main() {
    let ctx = WorkerContext::new(7);

    // خطأ مقصود (E0308): محاولة تشغيل العامل قبل انتقال السياق إلى حالة `Sandboxed`!
    let id = run_isolated_worker(&ctx);
    assert_eq!(id, 7);
}
