//! سائقو الاختبار الخارجيون لتدريبات المستوى 4 (`exercises/ex-04-atomics/drills/*.rs`).

pub(crate) const DRILL_SPECS: [(&str, &str, &str); 6] = [
    (
        "01_rc_not_send.rs",
        "drill_01",
        r#"
use std::sync::{Arc, Barrier, Mutex, mpsc};
use std::thread;
use std::time::Duration;

fn main() {
    let dynamic_label = format!("payload-{}-{}", std::process::id(), 42);
    let expected = dynamic_label.clone();
    let orig_ptr = dynamic_label.as_ptr() as usize;

    let barrier = Arc::new(Barrier::new(2));
    let worker_tid = Arc::new(Mutex::new(None));
    let main_tid = Arc::new(Mutex::new(None));

    let b_worker = Arc::clone(&barrier);
    let tid_worker = Arc::clone(&worker_tid);
    let b_main = Arc::clone(&barrier);
    let tid_main = Arc::clone(&main_tid);

    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let out = drill_01::share_label_across_thread(
            dynamic_label,
            move |s| {
                assert_eq!(
                    s.as_ptr() as usize,
                    orig_ptr,
                    "يُمنع استنساخ النص؛ يجب مشاركة نفس الحجز عبر Arc"
                );
                *tid_worker.lock().unwrap() = Some(thread::current().id());
                b_worker.wait();
                format!("{s}:worker")
            },
            move |s| {
                assert_eq!(
                    s.as_ptr() as usize,
                    orig_ptr,
                    "يُمنع استنساخ النص في الخيط الرئيسي؛ يجب مشاركة نفس الحجز عبر Arc"
                );
                *tid_main.lock().unwrap() = Some(thread::current().id());
                b_main.wait();
                format!("{s}:main")
            },
        );
        let _ = tx.send(out);
    });

    let (worker_out, main_out) = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("فشل حاجز التزامن في التدريب 01: يجب مشاركة الملكية بالتزامن بين الخيطين");

    assert_eq!(worker_out, format!("{expected}:worker"));
    assert_eq!(main_out, format!("{expected}:main"));
    let w_tid = worker_tid.lock().unwrap().expect("worker thread id missing");
    let m_tid = main_tid.lock().unwrap().expect("main thread id missing");
    assert_ne!(w_tid, m_tid, "يجب أن يعمل on_worker على خيط ثانٍ مختلف");
}
"#,
    ),
    (
        "02_refcell_not_sync.rs",
        "drill_02",
        r#"
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex, mpsc};
use std::thread;
use std::time::Duration;

fn main() {
    for iterations in [75u32, 180u32] {
        let barrier = Arc::new(Barrier::new(2));
        let tids = Arc::new(Mutex::new(HashSet::new()));
        let arrived = Arc::new(AtomicUsize::new(0));
        let barrier_passed = Arc::new(AtomicBool::new(false));
        let step_calls = Arc::new(AtomicUsize::new(0));

        let b = Arc::clone(&barrier);
        let t = Arc::clone(&tids);
        let a = Arc::clone(&arrived);
        let p = Arc::clone(&barrier_passed);
        let s = Arc::clone(&step_calls);

        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let total = drill_02::concurrent_increment(iterations, move || {
                s.fetch_add(1, Ordering::Relaxed);
                let is_new = t.lock().unwrap().insert(thread::current().id());
                if is_new && !p.load(Ordering::Acquire) && a.fetch_add(1, Ordering::AcqRel) < 2 {
                    b.wait();
                    p.store(true, Ordering::Release);
                }
            });
            let _ = tx.send(total);
        });

        let total = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("فشل حاجز التزامن في التدريب 02: يجب تشغيل خيطين متزامنين");

        assert_eq!(total, iterations * 2);
        assert_eq!(step_calls.load(Ordering::Acquire), (iterations * 2) as usize);
        assert!(barrier_passed.load(Ordering::Acquire));
        assert_eq!(tids.lock().unwrap().len(), 2, "يجب أن يعمل التحديث عبر خيطين مختلفين");
    }
}
"#,
    ),
    (
        "03_scoped_vs_static_lifetime.rs",
        "drill_03",
        r#"
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Barrier, Mutex, mpsc};
use std::thread;
use std::time::Duration;

struct NonCloneSlot<'a> {
    value: &'a u32,
}

fn main() {
    let empty: [NonCloneSlot<'_>; 0] = [];
    assert_eq!(drill_03::parallel_sum(&empty, &|slot| *slot.value), 0);

    let odd_backing = [5u32, 10, 15];
    let odd_slots: Vec<NonCloneSlot<'_>> =
        odd_backing.iter().map(|v| NonCloneSlot { value: v }).collect();
    assert_eq!(drill_03::parallel_sum(&odd_slots, &|slot| *slot.value), 30);

    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let backing = [11u32, 23, 37, 41, 53, 67, 79, 89];
        let slots: Vec<NonCloneSlot<'_>> =
            backing.iter().map(|v| NonCloneSlot { value: v }).collect();

        let barrier = Barrier::new(2);
        let tids = Mutex::new(HashSet::new());
        let arrived = AtomicUsize::new(0);
        let barrier_passed = AtomicBool::new(false);

        let sum = drill_03::parallel_sum(&slots, &|slot| {
            let is_new = tids.lock().unwrap().insert(thread::current().id());
            if is_new
                && !barrier_passed.load(Ordering::Acquire)
                && arrived.fetch_add(1, Ordering::AcqRel) < 2
            {
                barrier.wait();
                barrier_passed.store(true, Ordering::Release);
            }
            *slot.value
        });

        let expected: u32 = backing.iter().sum();
        let thread_count = tids.lock().unwrap().len();
        let _ = tx.send((sum, expected, barrier_passed.load(Ordering::Acquire), thread_count));
    });

    let (sum, expected, passed, thread_count) = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("فشل حاجز التزامن في التدريب 03: يجب جمع نصفي الشريحة بالتوازي عبر thread::scope");

    assert_eq!(sum, expected);
    assert!(passed, "يجب أن يلتقي الخيطان عند الحاجز أثناء الجمع المتوازي");
    assert!(thread_count >= 2, "يجب مشاركة خيطين مختلفين في parallel_sum");
}
"#,
    ),
    (
        "04_pin_unpin_self_ref.rs",
        "drill_04",
        r#"
use std::cell::Cell;
use std::future::Future;
use std::marker::PhantomPinned;
use std::pin::Pin;
use std::task::{Context, Poll};

struct PinnedSteps {
    steps_left: Cell<u32>,
    output: u32,
    observed_addr: Cell<usize>,
    _pin: PhantomPinned,
}

impl PinnedSteps {
    fn new(steps: u32, output: u32) -> Self {
        Self {
            steps_left: Cell::new(steps),
            output,
            observed_addr: Cell::new(0),
            _pin: PhantomPinned,
        }
    }
}

impl Future for PinnedSteps {
    type Output = u32;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let addr = (&*self as *const Self) as usize;
        let prev = self.observed_addr.get();
        if prev == 0 {
            self.observed_addr.set(addr);
        } else {
            assert_eq!(prev, addr, "تغيّر عنوان الـ Future المثبّت بين الاستطلاعات");
        }

        let rem = self.steps_left.get();
        if rem == 0 {
            Poll::Ready(self.output)
        } else {
            self.steps_left.set(rem - 1);
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

fn main() {
    assert_eq!(drill_04::drive_pinned(PinnedSteps::new(0, 42)), 42);
    assert_eq!(drill_04::drive_pinned(PinnedSteps::new(3, 91)), 91);
}
"#,
    ),
    (
        "05_mutex_guard_across_await.rs",
        "drill_05",
        r#"
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

fn enforce_send<F: Future + Send>(fut: F) -> F {
    fut
}

struct RealYieldPoint {
    yielded: Arc<AtomicBool>,
    log: Arc<Mutex<Vec<u32>>>,
    polled_once: bool,
}

impl Future for RealYieldPoint {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if !self.polled_once {
            self.polled_once = true;
            assert!(
                self.log.try_lock().is_ok(),
                "يجب تحرير MutexGuard قبل الوصول إلى نقطة التعليق .await"
            );
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            self.yielded.store(true, Ordering::Release);
            Poll::Ready(())
        }
    }
}

fn main() {
    let log = Arc::new(Mutex::new(vec![10, 20]));
    let yielded = Arc::new(AtomicBool::new(false));
    let yield_point = RealYieldPoint {
        yielded: Arc::clone(&yielded),
        log: Arc::clone(&log),
        polled_once: false,
    };

    let mut fut = std::pin::pin!(enforce_send(drill_05::record_and_yield(
        Arc::clone(&log),
        30,
        yield_point,
    )));
    let mut cx = Context::from_waker(Waker::noop());

    assert_eq!(
        fut.as_mut().poll(&mut cx),
        Poll::Pending,
        "يجب أن يتوقف record_and_yield فعليًا عند نقطة التعليق yield_point.await"
    );
    assert!(!yielded.load(Ordering::Acquire));
    {
        let guard = log
            .try_lock()
            .expect("يجب أن يكون القفل محرّرًا أثناء التعليق عند .await");
        assert_eq!(*guard, vec![10, 20, 30]);
    }

    assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(3));
    assert!(yielded.load(Ordering::Acquire));
    assert_eq!(*log.lock().unwrap(), vec![10, 20, 30]);
}
"#,
    ),
    (
        "06_borrowed_permit_across_spawn.rs",
        "drill_06",
        r#"
use std::sync::{Arc, mpsc};
use std::time::Duration;

fn main() {
    let pool = Arc::new(drill_06::SpawnPermitPool::new(1));
    assert_eq!(pool.active(), 0);

    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();

    let handle = drill_06::spawn_with_owned_permit(&pool, move || {
        started_tx.send(()).unwrap();
        release_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        42usize
    })
    .expect("أول تصريح في مجمّع بسعة 1 يجب أن ينجح");

    started_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("الخيط العامل لم يبدأ خلال المهلة");

    // يجب أن يبقى التصريح محجوزًا داخل الخيط العامل أثناء عمله، وأن يُرفض أي طلب ثانٍ
    assert_eq!(
        pool.active(),
        1,
        "يجب أن يبقى التصريح محجوزًا داخل الخيط العامل حتى انتهائه"
    );
    assert!(
        drill_06::spawn_with_owned_permit(&pool, || 0usize).is_none(),
        "يجب رفض طلب ثانٍ ما دام التصريح الوحيد محجوزًا في الخيط العامل"
    );

    release_tx.send(()).unwrap();
    assert_eq!(handle.join().unwrap(), 42);
    assert_eq!(
        pool.active(),
        0,
        "يجب تحرير التصريح تلقائيًا فور انتهاء الخيط العامل"
    );
}
"#,
    ),
];
