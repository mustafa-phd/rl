use super::*;
use crate::sync::{Arc, thread};

pub(super) fn check_then_act_race_body() {
    let pool = Arc::new(BoundedPermitPool::new(1));
    let in_flight = Arc::new(AtomicUsize::new(0));

    let p1 = Arc::clone(&pool);
    let f1 = Arc::clone(&in_flight);
    let t1 = thread::spawn(move || {
        if let Some(_guard) = p1.try_acquire() {
            let active_now = f1.fetch_add(1, Ordering::AcqRel) + 1;
            assert!(
                active_now <= 1,
                "انتهاك ثابت BoundedPermitPool (سباق Check-Then-Act): دخل خيطان معًا رغم أن max_in_flight == 1 (active_now={active_now}, pool_active={})",
                p1.active()
            );
            assert!(
                p1.active() <= 1,
                "انتهاك ثابت عداد BoundedPermitPool: تجاوز السقف 1 تحت التزاحم (pool_active={}, active_now={active_now})",
                p1.active()
            );
            f1.fetch_sub(1, Ordering::AcqRel);
            true
        } else {
            false
        }
    });

    let p2 = Arc::clone(&pool);
    let f2 = Arc::clone(&in_flight);
    let t2 = thread::spawn(move || {
        if let Some(_guard) = p2.try_acquire() {
            let active_now = f2.fetch_add(1, Ordering::AcqRel) + 1;
            assert!(
                active_now <= 1,
                "انتهاك ثابت BoundedPermitPool (سباق Check-Then-Act): دخل خيطان معًا رغم أن max_in_flight == 1 (active_now={active_now}, pool_active={})",
                p2.active()
            );
            assert!(
                p2.active() <= 1,
                "انتهاك ثابت عداد BoundedPermitPool: تجاوز السقف 1 تحت التزاحم (pool_active={}, active_now={active_now})",
                p2.active()
            );
            f2.fetch_sub(1, Ordering::AcqRel);
            true
        } else {
            false
        }
    });

    let r1 = t1.join().unwrap();
    let r2 = t2.join().unwrap();
    assert!(
        r1 || r2,
        "انتهاك حيوية BoundedPermitPool: يجب أن ينجح خيط واحد على الأقل في حجز التصريح (r1={r1}, r2={r2})"
    );
    assert_eq!(
        pool.active(),
        0,
        "انتهاك تسريب التصاريح في BoundedPermitPool: يجب أن يعود العداد إلى 0 بعد خروج الخيطين (pool_active={})",
        pool.active()
    );
}
