use super::*;
use rl_test_utils::assert_send_future;
use std::future::Future;
use std::task::{Context, Poll, Waker};

#[derive(Default)]
struct YieldOnce {
    yielded: bool,
}

impl Future for YieldOnce {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.yielded {
            Poll::Ready(())
        } else {
            self.yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

#[test]
fn push_and_len_send_releases_mutex_guard_before_await() {
    let data = Arc::new(Mutex::new(vec![10, 20]));
    let mut cx = Context::from_waker(Waker::noop());
    let mut fut = std::pin::pin!(assert_send_future(push_and_len_send(
        Arc::clone(&data),
        99,
        YieldOnce::default(),
    )));

    assert_eq!(
        fut.as_mut().poll(&mut cx),
        Poll::Pending,
        "يجب أن يعلّق الـ Future عند _yield_point.await في الاستطلاع الأول"
    );
    {
        let guard = data
            .try_lock()
            .expect("يجب تحرير MutexGuard قبل التعليق عند .await");
        assert_eq!(
            *guard,
            vec![10, 20, 99],
            "يجب إضافة القيمة وتحرير القفل قبل التعليق عند _yield_point.await"
        );
    }

    assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(3));
    assert_eq!(*data.lock().expect("mutex not poisoned"), vec![10, 20, 99]);
}

#[test]
fn cancel_safe_frame_accumulator_try_new_validates_bounds_without_panicking() {
    let ast = ex_guard_kit::ParsedSource::parse_cached_or_panic(include_str!("async_locks.rs"));
    ast.assert_non_exhaustive("src/async_locks.rs", &["FrameAccumulatorError"])
        .expect("حارس #[non_exhaustive] على FrameAccumulatorError");

    assert_eq!(
        CancelSafeFrameAccumulator::try_new(0).err(),
        Some(FrameAccumulatorError::ZeroFrameLen)
    );
    assert_eq!(
        CancelSafeFrameAccumulator::try_new(MAX_FRAME_LEN + 1).err(),
        Some(FrameAccumulatorError::FrameLenTooLarge {
            requested: MAX_FRAME_LEN + 1,
            max: MAX_FRAME_LEN,
        })
    );
    let acc = CancelSafeFrameAccumulator::try_new(4).expect("valid frame_len must succeed");
    assert_eq!(acc.max_buffered_bytes(), 256);
    assert_eq!(acc.buffered_len(), 0);
}

#[test]
fn cancel_safe_frame_accumulator_preserves_partial_bytes_across_interruptions() {
    let mut acc = CancelSafeFrameAccumulator::try_new(4).expect("valid frame_len");

    // وصول بايتين فقط ثم مقاطعة/إلغاء قبل اكتمال الإطار
    acc.push_chunk(b"AB");
    assert_eq!(acc.buffered_len(), 2);
    assert_eq!(acc.try_take_frame(), None);

    // وصول بقية الإطار الأول + بداية الإطار الثاني
    acc.push_chunk(b"CDEF");
    assert_eq!(acc.try_take_frame(), Some(b"ABCD".to_vec()));
    assert_eq!(acc.buffered_len(), 2);
    assert_eq!(acc.try_take_frame(), None);

    // اكتمال الإطار الثاني
    acc.push_chunk(b"GH");
    assert_eq!(acc.try_take_frame(), Some(b"EFGH".to_vec()));
    assert_eq!(acc.buffered_len(), 0);
}

#[test]
fn mid_flight_future_drop_preserves_partial_frame_bytes() {
    let mut stream = ChunkedStream::new();
    let mut acc = CancelSafeFrameAccumulator::try_new(4).expect("valid frame_len");
    let mut cx = Context::from_waker(Waker::noop());

    // وصول بايتين جزئيين فقط ("AB") ثم استطلاع Future مثبَّت بـ Pin وإسقاطه في منتصف الرحلة
    stream.push_chunk(b"AB");
    {
        let mut fut = std::pin::pin!(CancelSafeFrameFuture::new(&mut stream, &mut acc));
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
        // هنا يُسقط fut قبل اكتمال الإطار كما يحدث عند فوز فرع آخر في tokio::select!
    }

    // البايتات الجزئية ما زالت محفوظة في المجمّع الخارجي بعد إسقاط الـ Future
    assert_eq!(stream.remaining_chunks(), 0);
    assert_eq!(acc.buffered_len(), 2);

    // استئناف عبر Future جديد مثبَّت بـ Pin بعد وصول بقية الإطار الأول + بداية الإطار الثاني
    stream.push_chunk(b"CDEF");
    {
        let mut resumed_fut = std::pin::pin!(CancelSafeFrameFuture::new(&mut stream, &mut acc));
        assert_eq!(
            resumed_fut.as_mut().poll(&mut cx),
            Poll::Ready(b"ABCD".to_vec())
        );
    }
    assert_eq!(acc.buffered_len(), 2);

    // وصول بقية الإطار الثاني واستكماله بـ Future ثالث دون أي فقدان أو إزاحة
    stream.push_chunk(b"GH");
    let mut next_fut = std::pin::pin!(CancelSafeFrameFuture::new(&mut stream, &mut acc));
    assert_eq!(
        next_fut.as_mut().poll(&mut cx),
        Poll::Ready(b"EFGH".to_vec())
    );
    assert_eq!(acc.buffered_len(), 0);
}
