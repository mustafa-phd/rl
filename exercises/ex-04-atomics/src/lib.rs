//! # مختبر المستوى 4: التزامن النظمي، الذرّيات، `Future`/`Pin`، والإجماع الموزَّع
//!
//! الهدف: بناء لبنات التزامن الأساسية للمستوى 4 عبر الدروس `4.1` حتى `4.6` بأمان كامل وبصفر
//! `unsafe` في الشيفرة الإنتاجية (`#![cfg_attr(not(all(loom, test)), forbid(unsafe_code))]` على
//! جذر الحزمة مع `#[forbid(unsafe_code)]` على جميع الوحدات الفرعية، مع حصر أي `unsafe` داخل
//! اختبارات `#[cfg(all(loom, test))]` فقط):
//! 1. **درس 4.1 (`threads`):** الاختزال المتوازي عبر `std::thread::scope` (`scoped_parallel_max`)
//!    والضغط العكسي بقناة محدودة `std::sync::mpsc::sync_channel` (`bounded_try_send_and_drain`).
//! 2. **درسا 4.2 و 4.3 (`lib.rs` و `lock_free`):** `BoundedCounter`، `OnceSignal` (نشر قيمة ذرّية
//!    بـ `Relaxed` محمية بآلة حالات `Release`/`Acquire`)، `DropBarrier`، والطابور الحلقي الخالي
//!    من الأقفال (`LockFreeRingQueue`) بضمانات التزامن وترتيب الذاكرة (`Happens-Before`) تحت
//!    التزاحم وفحص النماذج بـ `loom`.
//! 3. **درس 4.4 (`futures`):** تنفيذ `Future::poll` مع `Pin<&mut Self>` (`SumFuture` و `TwoStageStateMachine`)
//!    ومنفّذا الاستطلاع و `Reactor` الآمنان (`poll_to_ready` و `block_on_reactor`).
//! 4. **درسا 4.5 و 4.5ب (`async_locks` و `tokio_patterns` و `durable_queue`):** انضباط تحرير الأقفال عبر `.await` للحفاظ على `Send`
//!    (`push_and_len_send`)، تجميع الإطارات الآمن للإلغاء (`CancelSafeFrameAccumulator` و `select_frame_or_interrupt`)،
//!    نقل `OwnedSemaphorePermit` إلى `spawn_blocking` (`BoundedBlockingExecutor`)، الإغلاق الرشيق (`run_bounded_workers`)،
//!    وطوابير المهام الدائمة المسيَّجة وقطع ذيل `WAL` وتصريف العمّال (`FencedLeaseTracker` و `replay_wal_and_truncate` و `drain_bounded_jobs`).
//! 5. **درس 4.6 (`consensus` و `raft`):** نصاب Raft و BFT وثوابت أمان الانتخاب، وبناء عقدة `RaftNode`
//!    كاملة بالتخزين الدائم (`RaftStorage`) ومحاكاة حقن الأعطال الحتمية عبر 30 بذرة.
//! 6. **تدريبات تشخيص المترجم (`drills/`):** 6 ملفات مستقلة تفشل عمدًا على أخطاء تزامن وملكية حقيقية،
//!    يُتحقّق منها عبر الاختبار `drills_compile_and_pass`.
//! 7. **مشروع المرحلة (`milestone`):** منسّق مهام متزامن ومسيَّج بالنصاب (`src/milestone.rs`) مع فحص `loom`.
//!
//! شغّل الاختبارات من جذر المستودع:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics
//! RUSTFLAGS="--cfg loom" cargo test --profile loom --manifest-path exercises/Cargo.toml -p ex-04-atomics
//! ```

#![cfg_attr(not(all(loom, test)), forbid(unsafe_code))]

#[forbid(unsafe_code)]
pub mod async_locks;
#[forbid(unsafe_code)]
pub mod consensus;
#[forbid(unsafe_code)]
pub mod durable_queue;
#[forbid(unsafe_code)]
pub mod futures;
#[forbid(unsafe_code)]
pub mod lock_free;
#[forbid(unsafe_code)]
pub mod milestone;
#[forbid(unsafe_code)]
pub mod raft;
#[forbid(unsafe_code)]
pub mod threads;
#[forbid(unsafe_code)]
pub mod tokio_patterns;

/// طبقة تجريد رقيقة تبدّل بدائيات التزامن بين `std` و `loom` عند التجميع تحت `cfg(all(loom, test))`.
pub(crate) mod sync {
    #[cfg(all(loom, test))]
    pub use loom::cell::UnsafeCell;
    #[cfg(all(loom, test))]
    pub use loom::sync::Arc;
    #[cfg(all(loom, test))]
    #[allow(unused_imports)]
    pub use loom::sync::atomic::{AtomicU8, AtomicUsize, Ordering, fence};
    #[cfg(all(loom, test))]
    pub use loom::thread;

    #[cfg(not(all(loom, test)))]
    #[allow(unused_imports)]
    pub use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering, fence};
}

#[allow(unused_imports)]
use crate::sync::{AtomicU8, AtomicUsize, Ordering, fence};

/// عدّاد ذرّي خالٍ من الأقفال لا يتجاوز السقف `max` أبدًا تحت تزاحم الخيوط.
pub struct BoundedCounter {
    count: AtomicUsize,
    max: usize,
}

impl BoundedCounter {
    pub fn new(max: usize) -> Self {
        Self {
            count: AtomicUsize::new(0),
            max,
        }
    }

    pub fn current(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }

    pub fn max(&self) -> usize {
        self.max
    }

    /// حاول زيادة العدّاد بمقدار 1 ذرّيًا دون تجاوز `self.max` تحت التزاحم المتزامن.
    ///
    /// - إذا كانت القيمة الحالية `< self.max`، زدها بمقدار 1 وأعد `Some(new_value)`
    ///   بحيث يحصل كل خيط فائز على رقم فريد ضمن `1..=self.max`.
    /// - إذا بلغت السقف `self.max`، أعد `None` دون تجاوز السقف أبدًا.
    /// - يجب أن تكون العملية خالية من الأقفال وبترتيب ذاكرة يضمن رؤية القيم المحدّثة عبر الخيوط.
    pub fn try_increment(&self) -> Option<usize> {
        todo!("نفّذ زيادة ذرّية محدودة بسقف self.max تحت التزاحم")
    }
}

/// إشارة نشر أحادية آمنة بالذرّيات فقط مع عدّة منتجين وقارئين بآلة حالات ذرّية ثلاثية
/// (`EMPTY` -> `PUBLISHING` -> `READY`) تضمن علاقة `Happens-Before` بين النشر والقراءة
/// دون أي `unsafe`: تُكتب `payload` وتُقرأ بترتيب `Ordering::Relaxed` محميةً بإعلان `Release`
/// وقراءة `Acquire` على `state`.
pub struct OnceSignal {
    state: AtomicU8,
    payload: AtomicUsize,
}

impl OnceSignal {
    const EMPTY: u8 = 0;
    const PUBLISHING: u8 = 1;
    const READY: u8 = 2;

    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(Self::EMPTY),
            payload: AtomicUsize::new(0),
        }
    }

    /// انشر `value` مرة واحدة فقط بأمان تام بالذرّيات حتى عند تنافس عدّة خيوط منتجة في آنٍ واحد.
    ///
    /// - يجب أن يفوز منتج واحد فقط بنقل `state` من `EMPTY` إلى `PUBLISHING` ويعيد `true`؛ بينما
    ///   يعيد أي منتج لاحق أو خاسر `false` دون الكتابة فوق `payload` (حتى لو كانت القيمة المنشورة `0`).
    /// - خزّن `value` في `self.payload` بترتيب `Ordering::Relaxed`، ثم أعلن `Self::READY` على
    ///   `self.state` بترتيب `Ordering::Release` لتأسيس علاقة `Happens-Before` مع `try_read`.
    pub fn publish(&self, value: usize) -> bool {
        let _ = (value, Self::EMPTY, Self::PUBLISHING, Self::READY);
        todo!(
            "نفّذ النشر الأحادي المتزامن بآلة الحالات الثلاثية (Relaxed على payload و Release على state)"
        )
    }

    /// اقرأ القيمة المنشورة من `payload` إن كانت الإشارة جاهزة بالفعل (`READY`).
    ///
    /// - افحص `self.state` بترتيب `Ordering::Acquire`، وإذا كانت `Self::READY` اقرأ `self.payload`
    ///   بترتيب `Ordering::Relaxed` وأعد `Some(value)` بضمان `Happens-Before` مع المنتج الفائز.
    /// - أعد `None` ما دامت الإشارة فارغة (`EMPTY`) أو قيد النشر (`PUBLISHING`).
    pub fn try_read(&self) -> Option<usize> {
        let _ = (&self.state, &self.payload, Self::READY);
        todo!(
            "اقرأ القيمة المنشورة عند اكتمال الجاهزية فقط (Acquire على state ثم Relaxed على payload)"
        )
    }
}

impl Default for OnceSignal {
    fn default() -> Self {
        Self::new()
    }
}

/// حاجز إسقاط بأسلوب `Arc`: يُعيد `true` للخيط الأخير فقط الذي يُنقص العداد من `1` إلى `0`.
pub struct DropBarrier {
    refs: AtomicUsize,
}

impl DropBarrier {
    pub fn new(initial_refs: usize) -> Self {
        Self {
            refs: AtomicUsize::new(initial_refs),
        }
    }

    pub fn remaining(&self) -> usize {
        self.refs.load(Ordering::Acquire)
    }

    /// أنقص عداد المراجع بمقدار 1 بأسلوب `Arc::drop`:
    ///
    /// - الخيط الوحيد الذي ينقص العدّاد من `1` إلى `0` يعيد `true` (المالك الأخير) ويجب أن
    ///   يؤسّس ترتيب الذاكرة علاقة `Happens-Before` مع جميع عمليات التحرير السابقة عبر كل الخيوط
    ///   (استخدم `fence` المستورد من `crate::sync` حتى يرصد `loom` الحاجز).
    /// - جميع الخيوط الأخرى تعيد `false` مع تجنّب حاجز قراءة غير ضروري على المسار السريع.
    pub fn release_one(&self) -> bool {
        todo!("نفّذ إنقاص العدّاد وانتخاب المالك الأخير بضمان Happens-Before")
    }
}

#[cfg(all(test, not(loom)))]
#[path = "lib_tests.rs"]
mod tests;

#[cfg(all(loom, test))]
#[path = "lib_loom_tests.rs"]
mod loom_tests;
