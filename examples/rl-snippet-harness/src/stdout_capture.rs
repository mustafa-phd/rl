//! استخراج تعليقات المخرجات المتوقّعة تحت `println!` والتقاط مخرجات `println!`
//! بأمان متزامن وغير متزامن (`Future`-aware و`Mutex`-scoped) دون أي `unsafe`.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use crate::lexer::{Token, tokenize};
use crate::visibility::{skip_balanced, tok_is_ident, tok_is_punct};

type CaptureBuf = Arc<Mutex<Vec<String>>>;

thread_local! {
    static CAPTURED_STDOUT: RefCell<Option<CaptureBuf>> = const { RefCell::new(None) };
}

struct SpawnCaptureState {
    active: Option<CaptureBuf>,
    waiters: VecDeque<Waker>,
}

static SCOPED_SPAWN_CAPTURE: Mutex<SpawnCaptureState> = Mutex::new(SpawnCaptureState {
    active: None,
    waiters: VecDeque::new(),
});

struct ThreadCaptureGuard {
    previous: Option<CaptureBuf>,
}

impl ThreadCaptureGuard {
    fn enter(buf: CaptureBuf) -> Self {
        let previous = CAPTURED_STDOUT.with(|slot| slot.borrow_mut().replace(buf));
        Self { previous }
    }
}

impl Drop for ThreadCaptureGuard {
    fn drop(&mut self) {
        let previous = self.previous.take();
        CAPTURED_STDOUT.with(|slot| {
            *slot.borrow_mut() = previous;
        });
    }
}

#[expect(
    clippy::expect_used,
    reason = "test stdout capture harness fails closed if capture mutex is poisoned"
)]
fn lock_capture<'a, T>(mutex: &'a Mutex<T>, label: &str) -> std::sync::MutexGuard<'a, T> {
    mutex.lock().expect(label)
}

fn push_line(buf: &CaptureBuf, line: String) {
    let mut guard = lock_capture(buf, "stdout capture mutex poisoned");
    guard.push(line);
}

fn take_lines(buf: &CaptureBuf) -> Vec<String> {
    let mut guard = lock_capture(buf, "stdout capture mutex poisoned");
    std::mem::take(&mut *guard)
}

fn forward_to_outer_capture(lines: &[String]) {
    CAPTURED_STDOUT.with(|slot| {
        if let Some(outer) = slot.borrow().as_ref() {
            let mut guard = lock_capture(outer, "outer stdout capture mutex poisoned");
            guard.extend(lines.iter().cloned());
        }
    });
}

/// يسجّل سطرًا واحدًا صادرًا عن `println!` داخل وحدة مفعّل فيها التقاط المخرجات.
///
/// يتحقق أولًا من مخزّن الخيط/المهمة الحالية (`thread_local!`) لعزل الاختبارات المتوازية تمامًا،
/// ثم يلجأ إلى مخزّن النطاق المقفول للمهام الخلفية (`tokio::spawn`) إن كان نشطًا،
/// وإلا يطبع السطر إلى المخرج القياسي كالمعتاد.
pub fn record_stdout_line(line: String) {
    let thread_target = CAPTURED_STDOUT.with(|slot| slot.borrow().as_ref().map(Arc::clone));
    if let Some(buf) = thread_target {
        push_line(&buf, line);
        return;
    }
    let spawn_target = {
        let guard = lock_capture(&SCOPED_SPAWN_CAPTURE, "scoped spawn capture mutex poisoned");
        guard.active.as_ref().map(Arc::clone)
    };
    if let Some(buf) = spawn_target {
        push_line(&buf, line);
        return;
    }
    println!("{line}");
}

/// ينفّذ الدالة المتزامنة `f` مع التقاط جميع استدعاءات `println!` على الخيط الحالي.
pub fn capture_stdout<R>(f: impl FnOnce() -> R) -> (R, Vec<String>) {
    let buf: CaptureBuf = Arc::new(Mutex::new(Vec::new()));
    let guard = ThreadCaptureGuard::enter(Arc::clone(&buf));
    let result = f();
    drop(guard);
    (result, take_lines(&buf))
}

struct CaptureFuture<F> {
    future: Pin<Box<F>>,
    buf: CaptureBuf,
}

impl<F: Future> Future for CaptureFuture<F> {
    type Output = (F::Output, Vec<String>);

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let _guard = ThreadCaptureGuard::enter(Arc::clone(&self.buf));
        match self.future.as_mut().poll(cx) {
            Poll::Ready(out) => Poll::Ready((out, take_lines(&self.buf))),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// ينفّذ المستقبل غير المتزامن `future` مع التقاط `println!` بأمان عبر تبدّل الخيوط في `tokio`
/// ودون أي تداخل بين الاختبارات المتوازية.
pub fn capture_stdout_async<F: Future>(
    future: F,
) -> impl Future<Output = (F::Output, Vec<String>)> {
    CaptureFuture {
        future: Box::pin(future),
        buf: Arc::new(Mutex::new(Vec::new())),
    }
}

struct SpawnSlotAcquire {
    buf: CaptureBuf,
}

struct SpawnSlotGuard;

impl Drop for SpawnSlotGuard {
    fn drop(&mut self) {
        let next_waker = {
            let mut state =
                lock_capture(&SCOPED_SPAWN_CAPTURE, "scoped spawn capture mutex poisoned");
            state.active = None;
            state.waiters.pop_front()
        };
        if let Some(waker) = next_waker {
            waker.wake();
        }
    }
}

impl Future for SpawnSlotAcquire {
    type Output = SpawnSlotGuard;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut state = lock_capture(&SCOPED_SPAWN_CAPTURE, "scoped spawn capture mutex poisoned");
        if state.active.is_none() {
            state.active = Some(Arc::clone(&self.buf));
            Poll::Ready(SpawnSlotGuard)
        } else {
            state.waiters.push_back(Waker::clone(cx.waker()));
            Poll::Pending
        }
    }
}

/// ينفّذ مستقبلًا غير متزامن قد يطلق مهام خلفية عبر `tokio::spawn` مع التقاط مخرجات `println!`
/// عبر نطاق مقفول غير معطِّل لخيوط التنفيذ (`Waker`-backed) ودون التأثير على الاختبارات الأخرى.
pub async fn capture_stdout_spawned_async<F: Future>(future: F) -> (F::Output, Vec<String>) {
    let buf: CaptureBuf = Arc::new(Mutex::new(Vec::new()));
    let _spawn_guard = SpawnSlotAcquire {
        buf: Arc::clone(&buf),
    }
    .await;
    let (out, lines) = CaptureFuture {
        future: Box::pin(future),
        buf,
    }
    .await;
    (out, lines)
}

#[expect(
    clippy::panic,
    reason = "test harness assertion intentionally fails the test when captured stdout mismatches expected lines"
)]
fn assert_stdout_matches(
    module_name: &str,
    expected: &[&str],
    actual: &[String],
    has_impl_drop: bool,
) {
    let trimmed_actual: Vec<&str> = actual.iter().map(|s| s.trim()).collect();
    if trimmed_actual == expected {
        return;
    }
    if has_impl_drop {
        let mut act_iter = trimmed_actual.iter();
        let subseq_ok = expected.iter().all(|exp| act_iter.any(|act| act == exp));
        if subseq_ok {
            return;
        }
    }
    for (idx, (exp, act)) in expected.iter().zip(trimmed_actual.iter()).enumerate() {
        if exp != act {
            panic!(
                "rl-snippet-harness: stdout mismatch in `{module_name}` at line {}: \
                 expected {exp:?}, got {act:?}\n  expected all: {expected:?}\n  actual all:   {trimmed_actual:?}",
                idx + 1
            );
        }
    }
    panic!(
        "rl-snippet-harness: stdout line count mismatch in `{module_name}`: \
         expected {} line(s) {expected:?}, got {} line(s) {trimmed_actual:?}",
        expected.len(),
        trimmed_actual.len()
    );
}

/// ينفّذ جسم مقتطف متزامن، ويتحقق من تطابق مخرجات `println!` مع تعليقات الدرس، ثم يمرّر
/// الأسطر الملتقطة لأي نطاق التقاط خارجي نشط (مثل `run_captured`).
pub fn verify_stdout_sync<R>(
    module_name: &str,
    expected: &[&str],
    has_impl_drop: bool,
    f: impl FnOnce() -> R,
) -> R {
    let (result, lines) = capture_stdout(f);
    assert_stdout_matches(module_name, expected, &lines, has_impl_drop);
    forward_to_outer_capture(&lines);
    result
}

/// ينفّذ جسم مقتطف غير متزامن، ويتحقق من تطابق مخرجات `println!` مع تعليقات الدرس، ثم يمرّر
/// الأسطر الملتقطة لأي نطاق التقاط خارجي نشط.
pub async fn verify_stdout_async<F: Future>(
    module_name: &str,
    expected: &[&str],
    has_impl_drop: bool,
    future: F,
) -> F::Output {
    let (result, lines) = capture_stdout_async(future).await;
    assert_stdout_matches(module_name, expected, &lines, has_impl_drop);
    forward_to_outer_capture(&lines);
    result
}

fn rust_string_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn skip_outer_attrs(tokens: &[Token], mut i: usize) -> usize {
    while tok_is_punct(tokens, i, '#') {
        let mut next = i + 1;
        if tok_is_punct(tokens, next, '!') {
            next += 1;
        }
        if tok_is_punct(tokens, next, '[') {
            i = skip_balanced(tokens, next, '[', ']');
        } else {
            break;
        }
    }
    i
}

/// يغلّف جسم دالة `fn_name` العليا باستدعاء `verify_stdout_sync` أو `verify_stdout_async`
/// للتحقق التلقائي من تطابق مخرجات `println!` مع تعليقات الدرس عند تنفيذ الدالة.
pub(crate) fn wrap_fn_body_with_stdout_verify(
    source: &str,
    fn_name: &str,
    is_async: bool,
    module_name: &str,
    expected: &[String],
    has_impl_drop: bool,
) -> String {
    let tokens = tokenize(source);
    let mut i = 0usize;
    while i < tokens.len() {
        i = skip_outer_attrs(&tokens, i);
        if i >= tokens.len() {
            break;
        }
        if tok_is_ident(source, &tokens, i, "pub") {
            i += 1;
            if tok_is_punct(&tokens, i, '(') {
                i = skip_balanced(&tokens, i, '(', ')');
            }
        }
        if tok_is_ident(source, &tokens, i, "const") {
            i += 1;
        }
        if tok_is_ident(source, &tokens, i, "async") {
            i += 1;
        }
        if tok_is_ident(source, &tokens, i, "unsafe") {
            i += 1;
        }
        if tok_is_ident(source, &tokens, i, "fn")
            && tok_is_ident(source, &tokens, i + 1, fn_name)
            && tok_is_punct(&tokens, i + 2, '(')
        {
            let mut j = skip_balanced(&tokens, i + 2, '(', ')');
            while let Some(tok) = tokens.get(j) {
                if tok.is_punct('{') || tok.is_punct(';') {
                    break;
                }
                if tok.is_punct('(') {
                    j = skip_balanced(&tokens, j, '(', ')');
                } else if tok.is_punct('[') {
                    j = skip_balanced(&tokens, j, '[', ']');
                } else {
                    j += 1;
                }
            }
            if let Some(open_tok) = tokens.get(j).filter(|t| t.is_punct('{')) {
                let close_idx = skip_balanced(&tokens, j, '{', '}');
                if close_idx > j + 1
                    && let Some(close_tok) = tokens.get(close_idx - 1).filter(|t| t.is_punct('}'))
                {
                    let body_start = open_tok.end;
                    let body_end = close_tok.start;
                    let (Some(head), Some(body), Some(tail)) = (
                        source.get(..body_start),
                        source.get(body_start..body_end),
                        source.get(body_end..),
                    ) else {
                        return source.to_owned();
                    };
                    let expected_slice: Vec<String> =
                        expected.iter().map(|s| rust_string_literal(s)).collect();
                    let expected_arr = format!("&[{}]", expected_slice.join(", "));
                    let mod_lit = rust_string_literal(module_name);
                    let mut out = String::with_capacity(source.len() + 256);
                    out.push_str(head);
                    if is_async {
                        out.push_str("\n    ::rl_snippet_harness::verify_stdout_async(");
                        out.push_str(&mod_lit);
                        out.push_str(", ");
                        out.push_str(&expected_arr);
                        out.push_str(if has_impl_drop {
                            ", true, async {"
                        } else {
                            ", false, async {"
                        });
                        out.push_str(body);
                        out.push_str("    }).await\n");
                    } else {
                        out.push_str("\n    ::rl_snippet_harness::verify_stdout_sync(");
                        out.push_str(&mod_lit);
                        out.push_str(", ");
                        out.push_str(&expected_arr);
                        out.push_str(if has_impl_drop {
                            ", true, || {"
                        } else {
                            ", false, || {"
                        });
                        out.push_str(body);
                        out.push_str("    })\n");
                    }
                    out.push_str(tail);
                    return out;
                }
            }
            return source.to_owned();
        }
        while let Some(tok) = tokens.get(i) {
            if tok.is_punct('{') {
                i = skip_balanced(&tokens, i, '{', '}');
                break;
            }
            if tok.is_punct('(') {
                i = skip_balanced(&tokens, i, '(', ')');
                continue;
            }
            if tok.is_punct('[') {
                i = skip_balanced(&tokens, i, '[', ']');
                continue;
            }
            if tok.is_punct(';') {
                i += 1;
                break;
            }
            i += 1;
        }
    }
    source.to_owned()
}
