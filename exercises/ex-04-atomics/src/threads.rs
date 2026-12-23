//! # درس 4.1: الخيوط النطاقية (`thread::scope`) والضغط العكسي (`sync_channel`)
//!
//! - `scoped_parallel_max`: تقسيم شريحة على خيطين متزامنين داخل `std::thread::scope` دون `Arc` أو نسخ.
//! - `bounded_try_send_and_drain`: فرض سقف السعة عبر `std::sync::mpsc::sync_channel` مع منتج ومستهلك
//!   متزامنين، وعدّ العناصر المرفوضة بالضغط العكسي، ثم تصريف القناة بنظافة بعد إسقاط المرسل.
//!
//! شغّل اختبارات هذه الوحدة:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics threads::
//! ```

/// احسب أكبر قيمة في `_nums` بالتوازي عبر خيطين يستعيران من الشريحة المحلية دون نسخها ودون `Arc`.
///
/// - إذا كانت الشريحة فارغة، أعد `None`.
/// - إذا احتوت عنصرًا واحدًا، أعد `Some(&nums[0])`.
/// - وإلا قسّم العمل بالتوازي بين خيطين متزامنين داخل `std::thread::scope` (يتحقّق الاختبار عبر
///   `std::sync::Barrier` من أن النصفين يعملان معًا فعليًا وليس تسلسليًا) وأعد المرجع إلى القيمة العظمى.
pub fn scoped_parallel_max<T: Ord + Sync>(_nums: &[T]) -> Option<&T> {
    todo!("احسب القيمة العظمى بالتوازي عبر خيوط نطاقية دون Arc أو نسخ")
}

/// أرسل عناصر `_items` عبر قناة محدودة بسعة `_capacity` مع منتج ومستهلك متزامنين ثم صرّف المقبول.
///
/// - شغّل منتجًا ومستهلكًا متزامنين (يتحقّق الاختبار عبر `std::sync::Barrier` من استدعاء
///   `_on_producer_ready` و `_on_consumer_ready` بالتزامن على خيطين مختلفين).
/// - يجب على المنتج محاولة إرسال كل عنصر بصورة غير حاجبة (`try_send`) قبل بدء الاستهلاك
///   وعدّ العناصر المرفوضة عند امتلاء القناة، ثم إغلاق طرف الإرسال بنظافة.
/// - بعد انتهاء مرحلة الإرسال، يجمع المستهلك كل العناصر المقبولة بالترتيب في `Vec<u32>`.
/// - أعد `(drained, rejected)` (وتنبّه لسلوك قناة الالتقاء عند `capacity == 0`).
pub fn bounded_try_send_and_drain<F, G>(
    _items: &[u32],
    _capacity: usize,
    _on_producer_ready: F,
    _on_consumer_ready: G,
) -> (Vec<u32>, usize)
where
    F: FnOnce() + Send,
    G: FnOnce() + Send,
{
    todo!("نفّذ الإرسال غير الحاجب عبر قناة محدودة مع منتج ومستهلك متزامنين ثم التصريف النظيف")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cmp::Ordering as CmpOrdering;
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier, Mutex, mpsc};
    use std::thread::{self, ThreadId};
    use std::time::Duration;

    #[test]
    fn scoped_parallel_max_handles_empty_single_and_multi_slices() {
        assert_eq!(scoped_parallel_max::<i32>(&[]), None);
        assert_eq!(scoped_parallel_max(&[42]), Some(&42));
        assert_eq!(scoped_parallel_max(&[3, 9, 1, 7, 4, 8]), Some(&9));
        assert_eq!(scoped_parallel_max(&[-50, -3, -100, -7, -1]), Some(&-1));
    }

    #[test]
    fn scoped_parallel_max_runs_halves_concurrently_across_threads() {
        struct BarrierTracked {
            value: i32,
            barrier: Arc<Barrier>,
            tids: Arc<Mutex<HashSet<ThreadId>>>,
            arrived: Arc<AtomicUsize>,
            barrier_passed: Arc<AtomicBool>,
        }

        impl PartialEq for BarrierTracked {
            fn eq(&self, other: &Self) -> bool {
                self.value == other.value
            }
        }

        impl Eq for BarrierTracked {}

        impl PartialOrd for BarrierTracked {
            fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
                Some(self.cmp(other))
            }
        }

        impl Ord for BarrierTracked {
            fn cmp(&self, other: &Self) -> CmpOrdering {
                let tid = thread::current().id();
                let is_new_thread = self.tids.lock().expect("tids lock poisoned").insert(tid);
                if is_new_thread
                    && !self.barrier_passed.load(Ordering::Acquire)
                    && self.arrived.fetch_add(1, Ordering::AcqRel) < 2
                {
                    self.barrier.wait();
                    self.barrier_passed.store(true, Ordering::Release);
                }
                self.value.cmp(&other.value)
            }
        }

        let barrier = Arc::new(Barrier::new(2));
        let tids = Arc::new(Mutex::new(HashSet::new()));
        let arrived = Arc::new(AtomicUsize::new(0));
        let barrier_passed = Arc::new(AtomicBool::new(false));

        let values = [14, 99, 27, 8, 63, 41, 72, 19];
        let items: Vec<BarrierTracked> = values
            .into_iter()
            .map(|value| BarrierTracked {
                value,
                barrier: Arc::clone(&barrier),
                tids: Arc::clone(&tids),
                arrived: Arc::clone(&arrived),
                barrier_passed: Arc::clone(&barrier_passed),
            })
            .collect();

        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let max_val = scoped_parallel_max(&items).map(|item| item.value);
            let _ = tx.send(max_val);
        });

        let result = rx.recv_timeout(Duration::from_secs(1)).expect(
            "فشل حاجز التزامن: يجب تنفيذ نصفي الشريحة على خيطين متزامنين داخل thread::scope وليس تسلسليًا",
        );
        assert_eq!(result, Some(99));
        assert!(
            barrier_passed.load(Ordering::Acquire),
            "يجب أن يلتقي الخيطان عند حاجز التزامن أثناء المقارنة"
        );
        assert!(
            tids.lock().expect("tids lock poisoned").len() >= 2,
            "يجب أن تشارك خيطان مختلفان على الأقل في حساب القيمة العظمى"
        );
    }

    #[test]
    fn bounded_channel_enforces_backpressure_and_drains_cleanly() {
        let (drained, rejected) = bounded_try_send_and_drain(&[10, 20, 30, 40], 2, || {}, || {});
        assert_eq!(drained, vec![10, 20]);
        assert_eq!(rejected, 2);

        let (drained_all, rejected_none) = bounded_try_send_and_drain(&[7, 8], 4, || {}, || {});
        assert_eq!(drained_all, vec![7, 8]);
        assert_eq!(rejected_none, 0);

        let (drained_zero, rejected_all) = bounded_try_send_and_drain(&[1, 2, 3], 0, || {}, || {});
        assert!(drained_zero.is_empty());
        assert_eq!(rejected_all, 3);
    }

    #[test]
    fn bounded_channel_runs_producer_and_consumer_concurrently_with_barrier() {
        let barrier = Arc::new(Barrier::new(2));
        let tids = Arc::new(Mutex::new(HashSet::new()));

        let prod_barrier = Arc::clone(&barrier);
        let prod_tids = Arc::clone(&tids);
        let cons_barrier = Arc::clone(&barrier);
        let cons_tids = Arc::clone(&tids);

        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let out = bounded_try_send_and_drain(
                &[10, 20, 30, 40, 50],
                3,
                move || {
                    prod_tids
                        .lock()
                        .expect("tids lock poisoned")
                        .insert(thread::current().id());
                    prod_barrier.wait();
                },
                move || {
                    cons_tids
                        .lock()
                        .expect("tids lock poisoned")
                        .insert(thread::current().id());
                    cons_barrier.wait();
                },
            );
            let _ = tx.send(out);
        });

        let (drained, rejected) = rx.recv_timeout(Duration::from_secs(1)).expect(
            "فشل حاجز التزامن: يجب تشغيل المنتج والمستهلك بالتزامن على خيطين مختلفين بدل تجاوز تسلسلي بـ take(capacity)",
        );
        assert_eq!(drained, vec![10, 20, 30]);
        assert_eq!(rejected, 2);
        assert_eq!(
            tids.lock().expect("tids lock poisoned").len(),
            2,
            "يجب أن يعمل المنتج والمستهلك على خيطين مختلفين"
        );
    }
}
