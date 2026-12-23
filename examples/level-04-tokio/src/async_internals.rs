//! أمثلة واختبارات حتمية لداخليات `async`/`Future` وسلامة الإلغاء في `tokio::select!` (الدرسان 4.4 و 4.5):
//!
//! 1. `TwoPhaseStateMachine`: آلة حالات `enum` يدوية تحاكي تفكيك `rustc` لـ `async fn` مع إثبات الكسل (Laziness).
//! 2. `TimerFuture` + `block_on_reactor`: منفّذ ومفاعل حقيقيان بصفر `unsafe` وبصفر دوران نشط (`std::task::Wake`).
//! 3. مقارنة حتمية لسلامة الإلغاء في `tokio::select!`: فقدان البايتات الجزئية في `read_exact` مقابل حفظها الكامل عبر
//!    `AsyncReadExt::read_buf` + `BytesMut` وتثبيت المستقبل خارج الحلقة عبر `tokio::pin!`.
//! 4. مقارنة `std::sync::Mutex` (يُسقَط قبل `.await`) مقابل `tokio::sync::Mutex` (يحفظ `Send` عبر `.await`).

use bytes::BytesMut;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex, PoisonError, mpsc as std_mpsc};
use std::task::{Context, Poll, Wake, Waker};
use std::thread;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::Mutex as TokioMutex;

/// آلة حالات يدوية تكافئ تفكيك `rustc` لدالة `async fn` ذات نقطتَي `.await`.
#[derive(Debug)]
pub enum TwoPhaseStateMachine {
    Start {
        seed: u32,
    },
    AwaitingFirst {
        base: u32,
        first_ready: bool,
    },
    AwaitingSecond {
        base: u32,
        first: u32,
        second_ready: bool,
    },
    Done,
}

impl TwoPhaseStateMachine {
    pub fn new(seed: u32) -> Self {
        Self::Start { seed }
    }
}

impl Future for TwoPhaseStateMachine {
    type Output = u32;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<u32> {
        let this = self.get_mut();
        loop {
            match this {
                Self::Start { seed } => {
                    let base = seed.saturating_add(10);
                    *this = Self::AwaitingFirst {
                        base,
                        first_ready: false,
                    };
                }
                Self::AwaitingFirst { base, first_ready } => {
                    if !*first_ready {
                        *first_ready = true;
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    let first = base.saturating_mul(2);
                    *this = Self::AwaitingSecond {
                        base: *base,
                        first,
                        second_ready: false,
                    };
                }
                Self::AwaitingSecond {
                    base,
                    first,
                    second_ready,
                } => {
                    if !*second_ready {
                        *second_ready = true;
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    let out = base.saturating_add(first.saturating_add(5));
                    *this = Self::Done;
                    return Poll::Ready(out);
                }
                Self::Done => panic!("TwoPhaseStateMachine polled after Poll::Ready"),
            }
        }
    }
}

struct TimerState {
    completed: bool,
    waker: Option<Waker>,
}

/// `Future` مؤقّت يربط نفسه بـ Reactor خلفي يستدعي `Waker::wake()` عند الجاهزية.
pub struct TimerFuture {
    state: Arc<StdMutex<TimerState>>,
}

impl TimerFuture {
    pub fn new(delay: Duration) -> Self {
        let state = Arc::new(StdMutex::new(TimerState {
            completed: false,
            waker: None,
        }));
        let reactor_state = Arc::clone(&state);
        thread::spawn(move || {
            thread::sleep(delay);
            let waker = {
                let mut st = reactor_state.lock().unwrap_or_else(PoisonError::into_inner);
                st.completed = true;
                st.waker.take()
            };
            if let Some(waker) = waker {
                waker.wake();
            }
        });
        Self { state }
    }
}

impl Future for TimerFuture {
    type Output = &'static str;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if st.completed {
            Poll::Ready("woken-by-reactor")
        } else {
            st.waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

struct ReadySignal(std_mpsc::Sender<()>);

impl Wake for ReadySignal {
    fn wake(self: Arc<Self>) {
        let _ = self.0.send(());
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let _ = self.0.send(());
    }
}

/// منفّذ استطلاع أحادي المهمة بصفر `unsafe` وبصفر دوران نشط (`0% CPU` أثناء انتظار `Poll::Pending`).
pub fn block_on_reactor<F: Future>(fut: F) -> F::Output {
    let (tx, rx) = std_mpsc::channel();
    let waker = Waker::from(Arc::new(ReadySignal(tx)));
    let mut cx = Context::from_waker(&waker);
    let mut fut = std::pin::pin!(fut);

    loop {
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(val) => return val,
            Poll::Pending => {
                rx.recv()
                    .expect("lost wakeup: reactor dropped before waking task");
            }
        }
    }
}

/// قراءة إطار ثابت الطول بشكل آمن للإلغاء (`Cancel-Safe`) داخل `tokio::select!`:
/// يحفظ `BytesMut` خارج `select!` جميع البايتات الجزئية، ويُثبّت `tokio::pin!(deadline)`
/// المهلة الكلية خارج الحلقة حتى لا تُعاد من الصفر في كل دورة.
pub async fn read_frame_cancel_safe<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
    frame_len: usize,
    total_timeout: Duration,
) -> std::io::Result<Option<Vec<u8>>> {
    let deadline = tokio::time::sleep(total_timeout);
    tokio::pin!(deadline);

    while buf.len() < frame_len {
        tokio::select! {
            res = reader.read_buf(buf) => {
                if res? == 0 {
                    return Ok(None);
                }
            }
            _ = &mut deadline => {
                return Ok(None);
            }
        }
    }
    Ok(Some(buf.split_to(frame_len).to_vec()))
}

/// مثال للاستخدام المشروع لـ `tokio::sync::Mutex` عند الحاجة الفعلية لإمساك القفل عبر `.await`
/// مع الحفاظ على سمة `Send` للمهمة.
pub async fn push_with_tokio_mutex_across_await(
    data: Arc<TokioMutex<Vec<u32>>>,
    value: u32,
) -> usize {
    let mut guard = data.lock().await;
    tokio::task::yield_now().await; // حارس tokio::sync::MutexGuard يحقق Send!
    guard.push(value);
    guard.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::sync::mpsc;

    #[test]
    fn two_phase_state_machine_is_lazy_and_transitions_cleanly() {
        let mut fut = std::pin::pin!(TwoPhaseStateMachine::new(5));
        assert!(matches!(&*fut, TwoPhaseStateMachine::Start { seed: 5 }));

        let mut cx = Context::from_waker(Waker::noop());
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
        assert!(matches!(
            &*fut,
            TwoPhaseStateMachine::AwaitingFirst {
                base: 15,
                first_ready: true
            }
        ));

        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
        assert!(matches!(
            &*fut,
            TwoPhaseStateMachine::AwaitingSecond {
                base: 15,
                first: 30,
                second_ready: true
            }
        ));

        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(50));
        assert!(matches!(&*fut, TwoPhaseStateMachine::Done));
    }

    #[test]
    fn mini_executor_and_timer_reactor_wake_without_busy_spin() {
        let out = block_on_reactor(TimerFuture::new(Duration::from_millis(10)));
        assert_eq!(out, "woken-by-reactor");
        assert_eq!(block_on_reactor(TwoPhaseStateMachine::new(5)), 50);
    }

    #[tokio::test]
    async fn read_exact_in_select_loses_partial_bytes_on_cancellation() {
        // نُثبت حتميًا أن `read_exact` داخل `select!` يُفقد البايتات الجزئية عند إلغائه
        let (mut client, mut server) = tokio::io::duplex(64);
        let (interrupt_tx, mut interrupt_rx) = mpsc::channel::<()>(1);

        // يرسل العميل أول بايتين فقط من إطار طوله 4 بايت: "AB"
        client.write_all(b"AB").await.unwrap();

        let mut tmp = [0u8; 4];
        {
            // نستطلع read_exact في select! مقابل إشارة مقاطعة تُرسل بعد قراءة البايتين الجزئيتين
            let read_fut = server.read_exact(&mut tmp);
            tokio::pin!(read_fut);

            // نستطلع read_fut مرة واحدة ليستهلك "AB" من المقبس ثم يعلّق منتظرًا البايتين التاليتين
            let mut cx = Context::from_waker(Waker::noop());
            assert!(matches!(read_fut.as_mut().poll(&mut cx), Poll::Pending));

            // الآن يفوز فرع المقاطعة في select! فيُسقَط read_fut عند نهاية النطاق وتتبخّر "AB" إلى الأبد!
            interrupt_tx.send(()).await.unwrap();
            let cancelled = tokio::select! {
                biased;
                Some(()) = interrupt_rx.recv() => true,
                _ = &mut read_fut => false,
            };
            assert!(cancelled);
        }

        // يرسل العميل البايتين المتبقيتين "CD" ثم إطارًا ثانيًا "EFGH"
        client.write_all(b"CDEFGH").await.unwrap();
        let mut corrupted_frame = [0u8; 4];
        server.read_exact(&mut corrupted_frame).await.unwrap();
        // النتيجة تالفة: قرأنا "CDEF" بدل "ABCD" لأن "AB" ضاعت عند الإلغاء!
        assert_eq!(&corrupted_frame, b"CDEF");
    }

    #[tokio::test]
    async fn read_buf_with_bytes_mut_survives_select_cancellation_without_data_loss() {
        // النمط الآمن للإلغاء: `BytesMut` خارج `select!` مع `read_buf` يحفظ كل بايت
        let (mut client, mut server) = tokio::io::duplex(64);
        let (interrupt_tx, mut interrupt_rx) = mpsc::channel::<()>(2);

        client.write_all(b"AB").await.unwrap();
        let mut buf = BytesMut::with_capacity(16);

        // الجولة 1: read_buf يقرأ "AB" ويحفظها في buf الخارجي
        let n = server.read_buf(&mut buf).await.unwrap();
        assert_eq!(n, 2);
        assert_eq!(&buf[..], b"AB");

        // الجولة 2: مقاطعة داخل select! تُلغي فرع read_buf دون فقدان "AB" المحفوظة في buf
        interrupt_tx.send(()).await.unwrap();
        let interrupted = tokio::select! {
            biased;
            Some(()) = interrupt_rx.recv() => true,
            _ = server.read_buf(&mut buf) => false,
        };
        assert!(interrupted);
        assert_eq!(&buf[..], b"AB");

        // الجولة 3: وصول "CD" ثم قراءة الإطار كاملًا "ABCD" دون أي انحراف
        client.write_all(b"CD").await.unwrap();
        let frame = read_frame_cancel_safe(&mut server, &mut buf, 4, Duration::from_secs(1))
            .await
            .unwrap()
            .expect("complete 4-byte frame");
        assert_eq!(&frame, b"ABCD");
        assert!(buf.is_empty());
    }

    #[tokio::test]
    async fn pinned_future_outside_select_loop_is_not_restarted() {
        // نتحقق أن تثبيت future عبر tokio::pin! خارج الحلقة يستكمله بدل إعادة إنشائه في كل دورة
        let (tx, mut rx) = mpsc::channel::<u32>(4);
        tx.send(1).await.unwrap();
        tx.send(2).await.unwrap();

        let shared_op = TwoPhaseStateMachine::new(5);
        tokio::pin!(shared_op);

        let mut messages = Vec::new();
        let result = loop {
            tokio::select! {
                Some(m) = rx.recv() => messages.push(m),
                res = &mut shared_op => break res,
            }
        };

        assert_eq!(result, 50);
        // مهما كان ترتيب الاختيار، اكتمل shared_op بنجاح دون إعادة ضبط من الصفر
        assert!(messages.len() <= 2);
    }

    #[tokio::test]
    async fn tokio_mutex_guard_is_send_across_await() {
        fn assert_send<F: Future + Send>(f: F) -> F {
            f
        }

        let shared = Arc::new(TokioMutex::new(vec![1u32, 2]));
        let fut = assert_send(push_with_tokio_mutex_across_await(Arc::clone(&shared), 3));
        assert_eq!(fut.await, 3);
        assert_eq!(*shared.lock().await, vec![1, 2, 3]);
    }

    #[test]
    fn timer_future_supports_reentrant_waker_without_deadlock() {
        struct InlineReEntrantWaker {
            future: Arc<StdMutex<TimerFuture>>,
            done_tx: std_mpsc::Sender<&'static str>,
        }

        impl Wake for InlineReEntrantWaker {
            fn wake(self: Arc<Self>) {
                let waker = Waker::from(Arc::clone(&self));
                let mut cx = Context::from_waker(&waker);
                let mut fut = self.future.lock().expect("future lock poisoned");
                if let Poll::Ready(val) = Pin::new(&mut *fut).poll(&mut cx) {
                    let _ = self.done_tx.send(val);
                }
            }
        }

        let future = Arc::new(StdMutex::new(TimerFuture::new(Duration::from_millis(30))));
        let (done_tx, done_rx) = std_mpsc::channel();
        let waker = Waker::from(Arc::new(InlineReEntrantWaker {
            future: Arc::clone(&future),
            done_tx,
        }));

        {
            let mut cx = Context::from_waker(&waker);
            let mut fut = future.lock().expect("future lock poisoned");
            assert_eq!(Pin::new(&mut *fut).poll(&mut cx), Poll::Pending);
        }

        let out = done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("re-entrant wake deadlocked: MutexGuard must be dropped before waker.wake()");
        assert_eq!(out, "woken-by-reactor");
    }

    #[tokio::test]
    async fn std_mutex_local_binding_before_await_remains_send() {
        fn assert_send<F: Future + Send>(f: F) -> F {
            f
        }

        let shared = Arc::new(StdMutex::new(Some(42u32)));
        let fut = assert_send(async move {
            // نسخ القيمة في متغير محلي يُسقط std::sync::MutexGuard قبل if let وقبل .await
            let maybe_val = *shared.lock().expect("shared mutex poisoned");
            if let Some(val) = maybe_val {
                tokio::task::yield_now().await;
                val
            } else {
                0
            }
        });
        assert_eq!(fut.await, 42);
    }
}
