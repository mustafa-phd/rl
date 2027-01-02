//! اختبارات تكاملية توثّق وتثبت سلوك تصاريح `tokio::sync::Semaphore` في Rust 2024:
//!
//! 1. `let _permit = permit;` داخل `tokio::spawn(async move { ... })` ينقل الملكية إلى داخل
//!    المهمة ويُبقي التصريح محجوزًا طوال القسم الحرج حتى بعد عودة الدالة المُطلِقة.
//! 2. `let _ = permit;` داخل `tokio::spawn(async move { ... })` لا يلتقط `permit` داخل المهمة
//!    (بسبب قواعد الالتقاط المنفصل في Rust 2024)، فيسقط التصريح فور خروج النطاق الخارجي
//!    بينما المهمة ما زالت داخل القسم الحرج!
//! 3. `let _ = sem.acquire().await.unwrap();` يُسقط القيمة المؤقتة غير المسمّاة فورًا عند `;`.
//! 4. `BoundedBlockingPool::run_blocking` يُبقي التصريح محجوزًا طوال تنفيذ الإغلاق الحاجب
//!    ويحرّره عند اكتماله أو حتى عند ذعره (`panic!`).

#![cfg(test)]
use std::num::NonZeroUsize;
use std::sync::{Arc, Barrier};
use std::time::Duration;

use level_04_tokio::blocking_isolation::{BlockingError, BoundedBlockingPool};
use tokio::sync::{Semaphore, oneshot};

#[tokio::test(flavor = "current_thread")]
async fn let_permit_moves_into_spawned_task_and_holds_across_critical_section() {
    let sem = Arc::new(Semaphore::new(1));
    let (entered_tx, entered_rx) = oneshot::channel::<()>();
    let (release_tx, release_rx) = oneshot::channel::<()>();

    // نطلق المهمة داخل دالة فرعية تعود فورًا بعد `tokio::spawn`
    let handle = {
        let permit = Arc::clone(&sem).acquire_owned().await.unwrap();
        assert_eq!(sem.available_permits(), 0);
        tokio::spawn(async move {
            let _permit = permit; // ينقل الملكية لداخل المهمة ويُبقيه حيًا حتى خروجها
            let _ = entered_tx.send(());
            let _ = release_rx.await;
            42u32
        })
    };

    // حتى بعد خروج الكتلة الخارجية، يجب أن يبقى التصريح محجوزًا (0) طوال القسم الحرج
    entered_rx.await.unwrap();
    assert_eq!(
        sem.available_permits(),
        0,
        "`let _permit = permit;` inside `async move` must hold the permit across the critical section"
    );
    assert!(
        sem.try_acquire().is_err(),
        "no second caller may enter while the spawned task still holds `_permit`"
    );

    // بعد إنهاء القسم الحرج واكتمال المهمة يعود التصريح تلقائيًا إلى 1
    let _ = release_tx.send(());
    assert_eq!(handle.await.unwrap(), 42);
    assert_eq!(sem.available_permits(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn let_underscore_inside_async_move_fails_to_capture_permit() {
    let sem = Arc::new(Semaphore::new(1));
    let (entered_tx, entered_rx) = oneshot::channel::<()>();
    let (release_tx, release_rx) = oneshot::channel::<()>();

    // مثال توضيحي: `let _ = permit;` لا تُسقط `permit` فورًا في نطاقه نفسه، لكن داخل `async move`
    // النمط `_` لا يلتقط المتغير المحلي `permit` بالملكية إلى داخل المهمة؛ فيبقى `permit` مملوكًا
    // للكتلة الخارجية ويتحرّر عند انتهاء الكتلة الخارجية بينما المهمة ما زالت تعمل.
    let handle = {
        let permit = Arc::clone(&sem).acquire_owned().await.unwrap();
        assert_eq!(sem.available_permits(), 0);
        tokio::spawn(async move {
            #[allow(clippy::let_underscore_untyped)]
            let _ = permit;
            let _ = entered_tx.send(());
            let _ = release_rx.await;
        })
    };

    entered_rx.await.unwrap();
    // لأن `permit` لم يُنقل إلى المهمة، تحرّر التصريح فور خروج الكتلة الخارجية رغم أن المهمة ما زالت تعمل!
    assert_eq!(
        sem.available_permits(),
        1,
        "`let _ = permit;` inside `async move` does not move `permit` into the task"
    );

    let _ = release_tx.send(());
    handle.await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn let_underscore_temporary_acquire_drops_immediately() {
    let sem = Arc::new(Semaphore::new(1));

    // القيمة المؤقتة غير المسمّاة تسقط فورًا عند الفاصلة المنقوطة قبل أي عمل محمي
    let _ = sem.acquire().await.unwrap();
    assert_eq!(
        sem.available_permits(),
        1,
        "`let _ = sem.acquire().await;` must release the temporary permit immediately at `;`"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bounded_blocking_pool_holds_permit_across_critical_section_and_releases_on_exit_or_panic()
{
    let pool = Arc::new(BoundedBlockingPool::new(NonZeroUsize::MIN));
    let (started_tx, started_rx) = oneshot::channel::<()>();
    let gate = Arc::new(Barrier::new(2));

    let pool_clone = Arc::clone(&pool);
    let gate_clone = Arc::clone(&gate);
    let task = tokio::spawn(async move {
        pool_clone
            .run_blocking(move || {
                let _ = started_tx.send(());
                gate_clone.wait();
                7usize
            })
            .await
    });

    started_rx.await.unwrap();
    assert_eq!(pool.available_permits(), 0);
    assert_eq!(
        pool.try_run_blocking(|| 1usize).await,
        Err(BlockingError::Overloaded)
    );

    let gate_release = Arc::clone(&gate);
    tokio::task::spawn_blocking(move || gate_release.wait())
        .await
        .unwrap();

    let res = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("blocking task must finish")
        .unwrap();
    assert_eq!(res, Ok(7));
    assert_eq!(pool.available_permits(), 1);

    // التحقق من تحرير التصريح أيضًا عند ذعر الإغلاق داخل خيط الحجب
    let panic_res: Result<(), BlockingError> = pool
        .run_blocking(|| panic!("simulated blocking panic"))
        .await;
    assert_eq!(panic_res, Err(BlockingError::WorkerPanicked));
    assert_eq!(pool.available_permits(), 1);
}
