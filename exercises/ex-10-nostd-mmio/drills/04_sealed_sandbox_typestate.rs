//! تدريب 04 — فرض عزل العامل قبل تشغيله عبر آلة الحالة المختومة (`Sealed Typestate` — `E0308`).
//!
//! المهمة: لا يجوز تشغيل دالة `run_isolated_worker` إلا بعد إسقاط الصلاحيات وتفعيل العزل
//! (`WorkerContext<Unverified>` -> `WorkerContext<Sandboxed>`).
//! أصلح `main` لتمرير السياق عبر `apply_sandbox` أولًا دون إضعاف توقيع `run_isolated_worker`
//! أو إزالة `#[must_use]`.

use core::marker::PhantomData;

mod sealed {
    pub trait Sealed {}
}

pub struct Unverified(());
pub struct Sandboxed(());

impl sealed::Sealed for Unverified {}
impl sealed::Sealed for Sandboxed {}

struct WorkerContext<S: sealed::Sealed> {
    worker_id: u16,
    _state: PhantomData<fn() -> S>,
}

impl WorkerContext<Unverified> {
    fn new(worker_id: u16) -> Self {
        Self {
            worker_id,
            _state: PhantomData,
        }
    }

    #[must_use]
    fn apply_sandbox(self) -> WorkerContext<Sandboxed> {
        WorkerContext {
            worker_id: self.worker_id,
            _state: PhantomData,
        }
    }
}

fn run_isolated_worker(ctx: &WorkerContext<Sandboxed>) -> u16 {
    ctx.worker_id
}

fn main() {
    let ctx = WorkerContext::new(7);

    // خطأ مقصود (E0308): محاولة تشغيل العامل قبل انتقال السياق إلى حالة `Sandboxed`!
    let id = run_isolated_worker(&ctx);
    assert_eq!(id, 7);
}
