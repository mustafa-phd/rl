//! استخراج تعليقات المخرجات المتوقّعة تحت `println!` والتقاط مخرجات `println!`
//! بأمان متزامن وغير متزامن (`Future`-aware و`Mutex`-scoped) دون أي `unsafe`.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use crate::lexer::{Token, tokenize};
use crate::visibility::skip_balanced;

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

fn push_line(buf: &CaptureBuf, line: String) {
    let mut guard = buf.lock().expect("stdout capture buffer mutex poisoned");
    guard.push(line);
}

fn take_lines(buf: &CaptureBuf) -> Vec<String> {
    let mut guard = buf.lock().expect("stdout capture buffer mutex poisoned");
    std::mem::take(&mut *guard)
}

fn forward_to_outer_capture(lines: &[String]) {
    CAPTURED_STDOUT.with(|slot| {
        if let Some(outer) = slot.borrow().as_ref() {
            let mut guard = outer.lock().expect("outer stdout capture mutex poisoned");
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
    let thread_target = CAPTURED_STDOUT.with(|slot| slot.borrow().clone());
    if let Some(buf) = thread_target {
        push_line(&buf, line);
        return;
    }
    let spawn_target = {
        let guard = SCOPED_SPAWN_CAPTURE
            .lock()
            .expect("scoped spawn capture mutex poisoned");
        guard.active.clone()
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
            let mut state = SCOPED_SPAWN_CAPTURE
                .lock()
                .expect("scoped spawn capture mutex poisoned");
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
        let mut state = SCOPED_SPAWN_CAPTURE
            .lock()
            .expect("scoped spawn capture mutex poisoned");
        if state.active.is_none() {
            state.active = Some(Arc::clone(&self.buf));
            Poll::Ready(SpawnSlotGuard)
        } else {
            state.waiters.push_back(cx.waker().clone());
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
    while i < tokens.len() && tokens[i].is_punct('#') {
        let mut next = i + 1;
        if next < tokens.len() && tokens[next].is_punct('!') {
            next += 1;
        }
        if next < tokens.len() && tokens[next].is_punct('[') {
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
        if tokens[i].is_ident(source, "pub") {
            i += 1;
            if i < tokens.len() && tokens[i].is_punct('(') {
                i = skip_balanced(&tokens, i, '(', ')');
            }
        }
        if i < tokens.len() && tokens[i].is_ident(source, "const") {
            i += 1;
        }
        if i < tokens.len() && tokens[i].is_ident(source, "async") {
            i += 1;
        }
        if i < tokens.len() && tokens[i].is_ident(source, "unsafe") {
            i += 1;
        }
        if i + 2 < tokens.len()
            && tokens[i].is_ident(source, "fn")
            && tokens[i + 1].is_ident(source, fn_name)
            && tokens[i + 2].is_punct('(')
        {
            let mut j = skip_balanced(&tokens, i + 2, '(', ')');
            while j < tokens.len() && !tokens[j].is_punct('{') && !tokens[j].is_punct(';') {
                if tokens[j].is_punct('(') {
                    j = skip_balanced(&tokens, j, '(', ')');
                } else if tokens[j].is_punct('[') {
                    j = skip_balanced(&tokens, j, '[', ']');
                } else {
                    j += 1;
                }
            }
            if j < tokens.len() && tokens[j].is_punct('{') {
                let close_idx = skip_balanced(&tokens, j, '{', '}');
                if close_idx > j + 1 && tokens[close_idx - 1].is_punct('}') {
                    let body_start = tokens[j].end;
                    let body_end = tokens[close_idx - 1].start;
                    let body = &source[body_start..body_end];
                    let expected_slice: Vec<String> =
                        expected.iter().map(|s| rust_string_literal(s)).collect();
                    let expected_arr = format!("&[{}]", expected_slice.join(", "));
                    let mod_lit = rust_string_literal(module_name);
                    let mut out = String::with_capacity(source.len() + 256);
                    out.push_str(&source[..body_start]);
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
                    out.push_str(&source[body_end..]);
                    return out;
                }
            }
            return source.to_owned();
        }
        while i < tokens.len() {
            if tokens[i].is_punct('{') {
                i = skip_balanced(&tokens, i, '{', '}');
                break;
            }
            if tokens[i].is_punct('(') {
                i = skip_balanced(&tokens, i, '(', ')');
                continue;
            }
            if tokens[i].is_punct('[') {
                i = skip_balanced(&tokens, i, '[', ']');
                continue;
            }
            if tokens[i].is_punct(';') {
                i += 1;
                break;
            }
            i += 1;
        }
    }
    source.to_owned()
}
