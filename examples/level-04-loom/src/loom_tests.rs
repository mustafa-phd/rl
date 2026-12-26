use super::*;
use crate::sync::AtomicBool;

#[test]
fn loom_bounded_counter_never_exceeds_cap() {
    loom::model(|| {
        let counter = Arc::new(BoundedCounter::new(2));
        let c1 = Arc::clone(&counter);
        let c2 = Arc::clone(&counter);

        let t1 = thread::spawn(move || {
            let mut wins = Vec::new();
            while let Some(v) = c1.try_increment() {
                wins.push(v);
            }
            wins
        });

        let t2 = thread::spawn(move || {
            let mut wins = Vec::new();
            while let Some(v) = c2.try_increment() {
                wins.push(v);
            }
            wins
        });

        let mut all = t1.join().unwrap();
        all.extend(t2.join().unwrap());
        all.sort_unstable();
        assert_eq!(all, vec![1, 2]);
        assert_eq!(counter.current(), 2);
    });
}

#[test]
fn loom_oneshot_release_acquire_publishes_payload() {
    loom::model(|| {
        let (tx, rx) = oneshot::<u64>();
        let producer = thread::spawn(move || {
            tx.send(0xCAFE_BABE);
        });

        match rx.try_recv() {
            Ok(val) => {
                assert_eq!(val, 0xCAFE_BABE);
                producer.join().unwrap();
            }
            Err(TryRecvError::Empty(rx)) => {
                producer.join().unwrap();
                assert_eq!(rx.recv(), Ok(0xCAFE_BABE));
            }
            Err(TryRecvError::Closed) => panic!("sender sent a value"),
        }
    });
}

#[test]
fn loom_oneshot_returns_err_when_sender_dropped() {
    loom::model(|| {
        let (tx, rx) = oneshot::<u64>();
        let producer = thread::spawn(move || {
            drop(tx);
        });

        assert_eq!(rx.recv(), Err(RecvError));
        producer.join().unwrap();
    });
}

#[test]
fn loom_oneshot_try_recv_closed_when_sender_dropped() {
    loom::model(|| {
        let (tx, rx) = oneshot::<u64>();
        let producer = thread::spawn(move || {
            drop(tx);
        });

        match rx.try_recv() {
            Ok(_) => panic!("sender never sent a value"),
            Err(TryRecvError::Closed) => producer.join().unwrap(),
            Err(TryRecvError::Empty(rx)) => {
                producer.join().unwrap();
                assert!(matches!(rx.try_recv(), Err(TryRecvError::Closed)));
            }
        }
    });
}

#[test]
fn loom_oneshot_drop_receiver_after_send_drops_payload_once() {
    struct DropCounter(Arc<AtomicUsize>);
    impl Drop for DropCounter {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::AcqRel);
        }
    }

    loom::model(|| {
        let drops = Arc::new(AtomicUsize::new(0));
        let producer_drops = Arc::clone(&drops);
        let (tx, rx) = oneshot::<DropCounter>();

        let producer = thread::spawn(move || {
            tx.send(DropCounter(producer_drops));
        });

        drop(rx);
        producer.join().unwrap();
        assert_eq!(drops.load(Ordering::Acquire), 1);
    });
}

/// يثبت أن استبدال `Release`/`Acquire` بـ `Relaxed` عند نشر ذاكرة داخل `UnsafeCell`
/// يسبّب سباق بيانات يكشفه `loom` حتميًا حتى لو مرّ على x86-64 في اختبارات `std::thread`.
#[test]
#[should_panic]
fn loom_relaxed_publication_bug_is_caught() {
    loom::model(|| {
        let data = Arc::new(UnsafeCell::new(0u64));
        let ready = Arc::new(AtomicBool::new(false));

        let d_prod = Arc::clone(&data);
        let r_prod = Arc::clone(&ready);
        let producer = thread::spawn(move || {
            d_prod.with_mut(|ptr| {
                // SAFETY: `ptr` مؤشر صالح ومحاذٍ بمصدرية كتابة من `UnsafeCell::with_mut`؛
                // هذا الاختبار (`#[should_panic]`) يُحدث عمدًا سباق بيانات بـ `Relaxed` ليلتقطه `loom`.
                unsafe {
                    *ptr = 42;
                }
            });
            // خطأ متعمَّد: Relaxed لا ينشئ علاقة Happens-Before للكتابة داخل UnsafeCell
            r_prod.store(true, Ordering::Relaxed);
        });

        if ready.load(Ordering::Relaxed) {
            let observed = data.with_mut(|ptr| {
                // SAFETY: `ptr` مؤشر صالح ومحاذٍ بمصدرية صالحة من `UnsafeCell::with_mut`؛
                // القراءة المتزامنة بلا `Acquire`/`Release` متعمَّدة داخل اختبار `#[should_panic]` لكشف سباق البيانات عبر `loom`.
                unsafe { *ptr }
            });
            assert_eq!(observed, 42);
        }

        producer.join().unwrap();
    });
}
