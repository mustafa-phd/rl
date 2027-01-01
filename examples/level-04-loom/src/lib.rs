//! # مختبر المستوى 4 (درس 4.2): حلقات CAS، النشر عبر `UnsafeCell`، وفحص النماذج بـ `loom`
//!
//! توفّر هذه الحزمة المعزولة عن `tokio` تطبيقات عملية قابلة للتنفيذ والتحقق الشامل بـ `loom`:
//! 1. [`BoundedCounter`]: عدّاد خالٍ من الأقفال بحلقة `compare_exchange_weak` (`AcqRel`/`Acquire`).
//! 2. [`oneshot`]: قناة نشر لمرة واحدة لبيانات غير ذرّية عبر `UnsafeCell<MaybeUninit<T>>`
//!    و `AtomicU8` (`EMPTY` / `READY` / `CLOSED` / `TAKEN` بترتيب `Release`/`Acquire`) مع
//!    ملكية خطّية في [`Receiver::try_recv`] و [`Receiver::recv`]، و `Option<Arc<_>>`
//!    في [`Sender`] للاستفادة من تحسين الفجوة (`niche optimization`) بلا أي `unsafe`، وحدود `Send` و `Sync` السليمة.
//!
//! شغّل اختبارات `std` الافتراضية:
//! ```text
//! cargo test --locked --manifest-path examples/Cargo.toml -p level-04-loom
//! ```
//!
//! شغّل فحص التداخلات الشامل بـ `loom`:
//! ```text
//! RUSTFLAGS="--cfg loom" cargo test --locked --release --manifest-path examples/Cargo.toml -p level-04-loom
//! ```

/// طبقة تجريد رقيقة تبدّل بدائيات التزامن بين `std` و `loom` عند التجميع تحت `cfg(all(loom, test))`.
#[forbid(unsafe_code)]
mod sync {
    #[cfg(all(loom, test))]
    pub use loom::cell::UnsafeCell;
    #[cfg(all(loom, test))]
    pub use loom::sync::Arc;
    #[cfg(all(loom, test))]
    pub use loom::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
    #[cfg(all(loom, test))]
    pub use loom::thread;

    #[cfg(not(all(loom, test)))]
    pub use std::sync::Arc;
    #[cfg(not(all(loom, test)))]
    pub use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
    #[cfg(not(all(loom, test)))]
    pub use std::thread;

    #[cfg(not(all(loom, test)))]
    #[derive(Debug)]
    pub struct UnsafeCell<T>(std::cell::UnsafeCell<T>);

    #[cfg(not(all(loom, test)))]
    impl<T> UnsafeCell<T> {
        pub fn new(data: T) -> Self {
            Self(std::cell::UnsafeCell::new(data))
        }

        pub fn with_mut<R>(&self, f: impl FnOnce(*mut T) -> R) -> R {
            f(self.0.get())
        }
    }
}

#[forbid(unsafe_code)]
mod counter {
    use crate::sync::{AtomicUsize, Ordering};

    /// عدّاد ذرّي خالٍ من الأقفال لا يتجاوز السقف `max` أبدًا تحت تزاحم الخيوط.
    #[derive(Debug)]
    pub struct BoundedCounter {
        count: AtomicUsize,
        max: usize,
    }

    impl BoundedCounter {
        /// ينشئ عدّادًا جديدًا يبدأ من `0` ولا يتجاوز `max`.
        pub fn new(max: usize) -> Self {
            Self {
                count: AtomicUsize::new(0),
                max,
            }
        }

        /// يعيد القيمة الحالية للعدّاد بترتيب `Acquire`.
        pub fn current(&self) -> usize {
            self.count.load(Ordering::Acquire)
        }

        /// يعيد السقف الأعلى للعدّاد.
        pub fn max(&self) -> usize {
            self.max
        }

        /// يحاول زيادة العدّاد بمقدار `1` عبر حلقة `compare_exchange_weak`.
        ///
        /// - يعيد `Some(new_val)` إذا نجحت الزيادة دون تجاوز `self.max`.
        /// - يعيد `None` إذا كان العدّاد قد بلغ `self.max`.
        pub fn try_increment(&self) -> Option<usize> {
            let mut current = self.count.load(Ordering::Acquire);
            loop {
                if current >= self.max {
                    return None;
                }
                match self.count.compare_exchange_weak(
                    current,
                    current + 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => return Some(current + 1),
                    Err(observed) => current = observed,
                }
            }
        }
    }
}

mod oneshot;

pub use counter::BoundedCounter;
pub use oneshot::{Receiver, RecvError, Sender, TryRecvError, oneshot};

#[cfg(all(test, not(loom)))]
use crate::oneshot::OneShotInner;
#[cfg(all(test, not(loom)))]
use crate::sync::AtomicU8;
#[cfg(test)]
use crate::sync::{Arc, AtomicUsize, Ordering, UnsafeCell, thread};

#[cfg(all(test, not(loom)))]
mod std_tests;

#[cfg(all(loom, test))]
mod loom_tests;
