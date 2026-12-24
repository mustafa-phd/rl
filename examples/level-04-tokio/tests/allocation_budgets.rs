//! اختبارات ميزانية التخصيص الصفرية (`rl-alloc-counter`) لمسارات الرفض السريع في
//! [`DedicatedCpuPool::try_compute`] وتأطير [`read_frame_cancel_safe`] الصفري النسخ.

use bytes::BytesMut;
use level_04_tokio::async_internals::read_frame_cancel_safe;
use level_04_tokio::blocking_isolation::{BlockingError, DedicatedCpuPool};
use rl_alloc_counter::{AllocDelta, CountingAllocator};
use std::future::Future;
use std::num::NonZeroUsize;
use std::sync::{Arc, Barrier};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

fn measure_allocs<T>(f: impl FnOnce() -> T) -> (T, AllocDelta) {
    ALLOC.measure_allocs(f)
}

/// يشغّل اختبارات ميزانية التخصيص تسلسليًا داخل دالة اختبار واحدة على خيط واحد
/// لضمان قياس حتمي خالٍ من ضجيج الاختبارات المتوازية.
#[test]
fn overload_closed_rejection_and_ready_frame_perform_zero_heap_allocations() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build current_thread tokio runtime");

    // 1) إثبات 0 تخصيصات عند رفض الحمل الزائد (`BlockingError::Overloaded`) في `DedicatedCpuPool::try_compute`
    let workers = const { NonZeroUsize::new(1).unwrap() };
    let queue_cap = const { NonZeroUsize::new(1).unwrap() };
    let pool =
        Arc::new(DedicatedCpuPool::new(workers, queue_cap).expect("spawn dedicated cpu pool"));

    let worker_entered = Arc::new(Barrier::new(2));
    let worker_release = Arc::new(Barrier::new(2));
    let entered_clone = Arc::clone(&worker_entered);
    let release_clone = Arc::clone(&worker_release);

    // تشغل المهمة الأولى العامل الوحيد وتُمسك به عند الحاجز
    let pool_for_active = Arc::clone(&pool);
    let active_thread = std::thread::spawn(move || {
        let rt_bg = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("bg rt");
        rt_bg.block_on(pool_for_active.try_compute(move || {
            entered_clone.wait();
            release_clone.wait();
            1usize
        }))
    });

    // انتظر حتى يسحب العامل المهمة الأولى ويدخل الحاجز
    worker_entered.wait();

    {
        // املأ الخانة الوحيدة في الطابور (capacity = 1) حتميًا باستطلاع واحد على الخيط الحالي
        let mut queued_fut = std::pin::pin!(pool.try_compute(|| 2usize));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(queued_fut.as_mut().poll(&mut cx), Poll::Pending));

        // الآن الطابور ممتلئ والعامل مشغول: يجب أن يرفض `try_compute` فورًا بصفر تخصيصات على الكومة!
        let (overloaded_res, overloaded_delta) = measure_allocs(|| {
            let mut fut = std::pin::pin!(pool.try_compute(|| 123usize));
            let mut cx = Context::from_waker(Waker::noop());
            fut.as_mut().poll(&mut cx)
        });
        assert_eq!(overloaded_res, Poll::Ready(Err(BlockingError::Overloaded)));
        assert_eq!(
            overloaded_delta,
            AllocDelta::ZERO,
            "overload rejection must allocate zero bytes on the heap"
        );

        // حرّر العامل وأكمل المهمتين ثم أغلق الطابور لاختبار الرفض المغلق
        worker_release.wait();
        assert_eq!(active_thread.join().unwrap(), Ok(1));
        assert_eq!(rt.block_on(queued_fut), Ok(2));
    }

    // 2) إثبات 0 تخصيصات عند إرسال مهمة إلى مجمّع مغلق (`BlockingError::Closed`)
    pool.close();
    let (closed_res, closed_delta) = measure_allocs(|| {
        let mut fut = std::pin::pin!(pool.try_compute(|| 456usize));
        let mut cx = Context::from_waker(Waker::noop());
        fut.as_mut().poll(&mut cx)
    });
    assert_eq!(closed_res, Poll::Ready(Err(BlockingError::Closed)));
    assert_eq!(
        closed_delta,
        AllocDelta::ZERO,
        "closed-pool rejection must allocate zero bytes on the heap"
    );

    let Ok(pool) = Arc::try_unwrap(pool) else {
        panic!("expected sole owner of pool");
    };
    rt.block_on(pool.shutdown());

    // 3) إثبات 0 تخصيصات نسخ للإطار في `read_frame_cancel_safe` عندما تكون البايتات جاهزة في `BytesMut`
    //    (بعد ترقية `BytesMut` الأولى لمرة واحدة إلى مخزن مشترك `KIND_ARC`، لا يُخصَّص أي بايت لإطارات `Bytes` اللاحقة)
    rt.block_on(async {
        let (_client, mut server) = tokio::io::duplex(64);
        let mut buf = BytesMut::with_capacity(64);
        buf.extend_from_slice(b"WARMABCD1234");

        // تسخين أولي لترقية `BytesMut` الداخلية إلى `KIND_ARC` المشترك لمرة واحدة
        let warm = read_frame_cancel_safe(&mut server, &mut buf, 4, Duration::from_secs(1))
            .await
            .expect("warm read")
            .expect("warm 4-byte frame");
        assert_eq!(warm.as_ref(), b"WARM");

        let (res, frame_delta) = measure_allocs(|| {
            let mut fut = std::pin::pin!(read_frame_cancel_safe(
                &mut server,
                &mut buf,
                4,
                Duration::from_secs(1),
            ));
            let mut cx = Context::from_waker(Waker::noop());
            fut.as_mut().poll(&mut cx)
        });
        let frame = match res {
            Poll::Ready(Ok(Some(bytes))) => bytes,
            other => panic!("expected ready 4-byte frame, got {other:?}"),
        };
        assert_eq!(frame.as_ref(), b"ABCD");
        assert_eq!(&buf[..], b"1234");
        assert_eq!(
            frame_delta,
            AllocDelta::ZERO,
            "zero-copy Bytes framing via split_to().freeze() must not allocate"
        );
    });
}
