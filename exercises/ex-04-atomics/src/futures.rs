//! # درس 4.4: داخليات `Future`، `Pin<&mut Self>`، ومنفّذ استطلاع و `Reactor` آمن
//!
//! - `SumFuture`: آلة حالات يدوية تطبّق `Future::poll` عبر `Pin<&mut Self>` وتجمع `n + (n-1) + ... + 1`.
//! - `poll_to_ready`: منفّذ استطلاع تعليمي بصفر `unsafe` يعتمد على `std::task::Waker::noop()` وتثبيت `std::pin::pin!`.
//! - `TwoStageStateMachine`: آلة حالات `enum` تحاكي تفكيك `rustc` مع عقد الذعر (`panic!`) بعد حالة `Done`.
//! - `block_on_reactor`: منفّذ `Reactor` بصفر `unsafe` وبصفر دوران نشط يعتمد على `std::task::Wake` و `std::sync::mpsc`.
//!
//! شغّل اختبارات هذه الوحدة:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics futures::
//! ```

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

/// `Future` يدوي يجمع الأرقام من `n` نزولًا إلى `1` بخطوة واحدة في كل استدعاء لـ `poll`.
pub struct SumFuture {
    n: u32,
    acc: u32,
}

impl SumFuture {
    /// أنشئ `SumFuture` جديدًا يبدأ من `n` بمراكم صفري.
    pub fn new(n: u32) -> Self {
        Self { n, acc: 0 }
    }

    /// العدد المتبقي من الخطوات قبل الجاهزية.
    pub fn remaining(&self) -> u32 {
        self.n
    }

    /// المجموع المتراكم حتى هذه اللحظة.
    pub fn acc(&self) -> u32 {
        self.acc
    }
}

impl Future for SumFuture {
    type Output = u32;

    /// تقدّم خطوة واحدة في كل استطلاع:
    ///
    /// - إذا كان `self.n == 0`: أعد `Poll::Ready(self.acc)` دون إيقاظ إضافي.
    /// - وإلا: أضف `self.n` إلى `self.acc`، أنقص `self.n` بمقدار 1، أشعر المنفّذ عبر `Waker`
    ///   للتنازل التعاوني، ثم أعد `Poll::Pending`.
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        todo!("نفّذ خطوة poll واحدة مع التنازل التعاوني حتى n == 0")
    }
}

/// شغّل `Future` محليًا حتى يُعيد `Poll::Ready` بصفر `unsafe` وبصفر تبعيات خارجية.
///
/// **حدّ تعليمي:** هذا المنفّذ بالاستطلاع المحلي مخصّص لاختبار الـ `Future`s المحلية،
/// وليس بديلًا عن `I/O Reactor` غير حاجب.
pub fn poll_to_ready<F: Future>(_fut: F) -> F::Output {
    todo!("ثبّت الـ Future واستطلعه محليًا بصفر unsafe حتى Poll::Ready")
}

/// آلة حالات `enum` من مرحلتين تحاكي تفكيك `rustc` لدالة `async fn` ذات نقطتَي `.await`:
///
/// 1. `Start { seed }`: يحسب `base = seed + 10` وينتقل إلى `AwaitingFirst { base }`
///    ثم يستدعي `cx.waker().wake_by_ref()` ويعيد `Poll::Pending`.
/// 2. `AwaitingFirst { base }`: يحسب `first = base * 2` وينتقل إلى `AwaitingSecond { base, first }`
///    ثم يستدعي `cx.waker().wake_by_ref()` ويعيد `Poll::Pending`.
/// 3. `AwaitingSecond { base, first }`: يحسب `base + first + 5` وينتقل إلى `Done`
///    ويعيد `Poll::Ready(result)`.
/// 4. `Done`: يُطلق `panic!("TwoStageStateMachine resumed after completion")`.
#[derive(Debug, PartialEq, Eq)]
pub enum TwoStageStateMachine {
    Start { seed: u32 },
    AwaitingFirst { base: u32 },
    AwaitingSecond { base: u32, first: u32 },
    Done,
}

impl TwoStageStateMachine {
    pub fn new(seed: u32) -> Self {
        Self::Start { seed }
    }
}

impl Future for TwoStageStateMachine {
    type Output = u32;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        todo!("نفّذ انتقالات آلة الحالات مع الإيقاظ التعاوني والذعر عند الاستطلاع بعد Done")
    }
}

/// شغّل `Future` حتى `Poll::Ready` عبر منفّذ `Reactor` بصفر `unsafe` وبصفر دوران نشط (`0% CPU` أثناء الانتظار).
///
/// المتطلبات:
/// - عند `Poll::Pending` يجب أن ينام الخيط على بدائية تزامن نظامية حتى يُوقظه الـ `Waker`
///   (لا يجوز الدوران النشط `Busy-Spin`؛ يتحقّق الاختبار أن عدد الاستطلاعات لمستقبِل مؤجّل لا يتجاوز 2).
/// - يجب دعم كلّ من `Waker::wake` و `Waker::wake_by_ref` (بما فيها المهام التي توقظ نفسها تعاونيًا).
pub fn block_on_reactor<F: Future>(_fut: F) -> F::Output {
    todo!("ابنِ منفّذًا نائمًا يربط std::task::Wake ببدائية تزامن نظامية بصفر unsafe")
}

#[cfg(test)]
#[path = "futures_tests.rs"]
mod tests;
