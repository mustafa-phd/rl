//! أمثلة واختبارات حتمية لداخليات `async`/`Future` وسلامة الإلغاء في `tokio::select!` (الدرسان 4.4 و 4.5):
//!
//! 1. `TwoPhaseStateMachine`: آلة حالات `enum` يدوية تحاكي تفكيك `rustc` لـ `async fn` مع إثبات الكسل (Laziness).
//! 2. `TimerFuture` + `block_on_reactor`: منفّذ (`Executor`) و `Reactor` حقيقيان بصفر `unsafe` وبصفر دوران نشط (`std::task::Wake`).
//! 3. مقارنة حتمية لسلامة الإلغاء في `tokio::select!`: فقدان البايتات الجزئية في `read_exact` مقابل حفظها الكامل عبر
//!    `AsyncReadExt::read_buf` + `BytesMut` وتثبيت المستقبل خارج الحلقة عبر `tokio::pin!`.
//! 4. مقارنة `std::sync::Mutex` (يُسقَط قبل `.await`) مقابل `tokio::sync::Mutex` (يحفظ `Send` عبر `.await`).

use bytes::{Bytes, BytesMut};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Condvar, Mutex as StdMutex, mpsc as std_mpsc};
use std::task::{Context, Poll, Wake, Waker};
use std::thread;
use std::time::{Duration, Instant};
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

/// أخطاء مؤقّت المراقب (`TimerFuture`) عند تسمّم القفل المشترك.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TimerError {
    #[error("timer reactor state lock poisoned")]
    StatePoisoned,
}

struct TimerState {
    completed: bool,
    cancelled: bool,
    waker: Option<Waker>,
    #[cfg(test)]
    waker_updates: usize,
}

/// `Future` مؤقّت يربط نفسه بـ Reactor خلفي قابل للإلغاء عبر `Condvar`
/// ويستدعي `Waker::wake()` عند الجاهزية دون تسريب خيط OS عند الإسقاط المبكر.
pub struct TimerFuture {
    shared: Arc<(StdMutex<TimerState>, Condvar)>,
}

impl TimerFuture {
    pub fn new(delay: Duration) -> Self {
        Self::spawn_timer(delay, None)
    }

    fn spawn_timer(delay: Duration, exit_tx: Option<std_mpsc::Sender<()>>) -> Self {
        let shared = Arc::new((
            StdMutex::new(TimerState {
                completed: false,
                cancelled: false,
                waker: None,
                #[cfg(test)]
                waker_updates: 0,
            }),
            Condvar::new(),
        ));
        let reactor_shared = Arc::clone(&shared);
        thread::spawn(move || {
            struct ExitNotifier(Option<std_mpsc::Sender<()>>);
            impl Drop for ExitNotifier {
                fn drop(&mut self) {
                    if let Some(tx) = self.0.take() {
                        let _ = tx.send(());
                    }
                }
            }
            let _exit_notifier = ExitNotifier(exit_tx);

            let (lock, cvar) = &*reactor_shared;
            let deadline = Instant::now().checked_add(delay);
            let waker = {
                let Ok(mut st) = lock.lock() else {
                    return;
                };
                loop {
                    if st.cancelled {
                        return;
                    }
                    let Some(deadline) = deadline else {
                        let Ok(guard) = cvar.wait(st) else {
                            return;
                        };
                        st = guard;
                        continue;
                    };
                    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                        st.completed = true;
                        break st.waker.take();
                    };
                    if remaining.is_zero() {
                        st.completed = true;
                        break st.waker.take();
                    }
                    let Ok((guard, _)) = cvar.wait_timeout(st, remaining) else {
                        return;
                    };
                    st = guard;
                }
            }; // سقوط MutexGuard قبل wake() لتجنّب الجمود الذاتي (Self-Deadlock)
            if let Some(waker) = waker {
                waker.wake();
            }
        });
        Self { shared }
    }
}

impl Drop for TimerFuture {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.shared;
        if let Ok(mut st) = lock.lock() {
            st.cancelled = true;
            st.waker = None;
        }
        cvar.notify_one();
    }
}

impl Future for TimerFuture {
    type Output = Result<&'static str, TimerError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let (lock, _) = &*self.shared;
        let Ok(mut st) = lock.lock() else {
            return Poll::Ready(Err(TimerError::StatePoisoned));
        };
        if st.completed {
            Poll::Ready(Ok("woken-by-reactor"))
        } else {
            let needs_update = !st
                .waker
                .as_ref()
                .is_some_and(|existing| existing.will_wake(cx.waker()));
            if needs_update {
                st.waker = Some(cx.waker().clone());
                #[cfg(test)]
                {
                    st.waker_updates += 1;
                }
            }
            Poll::Pending
        }
    }
}

struct ReadySignal(std_mpsc::SyncSender<()>);

impl Wake for ReadySignal {
    fn wake(self: Arc<Self>) {
        let _ = self.0.try_send(());
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let _ = self.0.try_send(());
    }
}

/// منفّذ استطلاع أحادي المهمة بصفر `unsafe` وبصفر دوران نشط (`0% CPU` أثناء انتظار `Poll::Pending`)
/// مع قناة إيقاظ محدودة السعة (`sync_channel(1)`) تدمج الإشعارات المتكررة دون نمو غير محدود.
pub fn block_on_reactor<F: Future>(fut: F) -> F::Output {
    let (tx, rx) = std_mpsc::sync_channel(1);
    let waker = Waker::from(Arc::new(ReadySignal(tx)));
    let mut cx = Context::from_waker(&waker);
    let mut fut = std::pin::pin!(fut);

    loop {
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(val) => return val,
            Poll::Pending => {
                // يبقى `waker` حيًا في هذا الإطار حاملًا `tx`، لذا ينتظر الخيط إيقاظ المراقب (`Reactor`) بصفر CPU
                let _ = rx.recv();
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
) -> std::io::Result<Option<Bytes>> {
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
    Ok(Some(buf.split_to(frame_len).freeze()))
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
#[path = "async_internals_tests.rs"]
mod tests;
