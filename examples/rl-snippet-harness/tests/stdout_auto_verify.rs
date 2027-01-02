#![cfg(test)]
#![forbid(unsafe_code)]

//! اختبارات التحقق التلقائي من مخرجات `println!`، وخيار الاستثناء `skip_stdout_check`،
//! وعزل الالتقاط غير المتزامن عبر تبدّل الخيوط دون أي تداخل بين الاختبارات المتوازية.

use std::fs;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};
use std::thread;

use rl_snippet_harness::{
    capture_stdout, capture_stdout_async, capture_stdout_spawned_async,
    emit_snippet_modules_from_manifest, extract_expected_stdout_lines,
    has_nondeterministic_stdout_marker, parse_snippet_manifest, record_stdout_line,
    verify_stdout_async, verify_stdout_sync,
};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("rl_stdout_auto_{}_{seq}_{tag}", std::process::id()));
    fs::create_dir_all(&dir).expect("create test temp dir");
    dir
}

fn noop_waker() -> Waker {
    Waker::noop().clone()
}

struct YieldOnce {
    yielded: bool,
}

impl Future for YieldOnce {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.yielded {
            Poll::Ready(())
        } else {
            self.yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

fn poll_to_completion_switching_threads<F>(future: F) -> F::Output
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    let mut boxed = Box::pin(future);
    let mut waker = noop_waker();
    loop {
        let step = match thread::spawn(move || {
            let mut cx = Context::from_waker(&waker);
            match boxed.as_mut().poll(&mut cx) {
                Poll::Ready(out) => Ok(out),
                Poll::Pending => Err((boxed, waker)),
            }
        })
        .join()
        {
            Ok(step) => step,
            Err(payload) => std::panic::resume_unwind(payload),
        };
        match step {
            Ok(out) => return out,
            Err((next_fut, next_waker)) => {
                boxed = next_fut;
                waker = next_waker;
            }
        }
    }
}

#[test]
fn extracts_expected_stdout_lines_matching_verifier_rules() {
    let body = r#"
// [خارجي: يتطلب foo]
println!("first=1");
// الناتج: first=1
println!(
    "paren ) and quote \" {}",
    42
);
// second=42
// SAFETY: ignored non-output comment
println!("inline={}", 7); // output: inline=7
if false {
    println!("never");
    std::process::exit(1);
}
"#;
    assert_eq!(
        extract_expected_stdout_lines(body),
        vec!["first=1", "second=42", "inline=7"]
    );
}

#[test]
fn detects_nondeterministic_markers_inline_and_html() {
    let inline_md = "```rust\n// verify: nondeterministic-stdout\nprintln!(\"x\");\n// x\n```\n";
    let inline_block = "// verify: nondeterministic-stdout\nprintln!(\"x\");\n// x\n";
    assert!(has_nondeterministic_stdout_marker(inline_md, inline_block));

    let html_md =
        "<!-- verify: nondeterministic-stdout -->\n```rust\nprintln!(\"x\");\n// x\n```\n";
    let html_block = "println!(\"x\");\n// x\n";
    assert!(has_nondeterministic_stdout_marker(html_md, html_block));

    let plain_md = "```rust\nprintln!(\"x\");\n// x\n```\n";
    assert!(!has_nondeterministic_stdout_marker(plain_md, html_block));
}

#[test]
fn manifest_validates_skip_stdout_check_requires_non_empty_reason() {
    let missing_reason = r#"
lessons_dir = "lessons"
[[snippet]]
module = "m1"
lesson = "01.md"
needles = ["println!"]
skip_stdout_check = true
"#;
    assert!(parse_snippet_manifest(missing_reason).is_err());

    let blank_reason = r#"
lessons_dir = "lessons"
[[snippet]]
module = "m1"
lesson = "01.md"
needles = ["println!"]
skip_stdout_check = true
skip_stdout_reason = "   "
"#;
    assert!(parse_snippet_manifest(blank_reason).is_err());

    let orphan_reason = r#"
lessons_dir = "lessons"
[[snippet]]
module = "m1"
lesson = "01.md"
needles = ["println!"]
skip_stdout_reason = "ephemeral port"
"#;
    assert!(parse_snippet_manifest(orphan_reason).is_err());

    let valid = r#"
lessons_dir = "lessons"
[[snippet]]
module = "m1"
lesson = "01.md"
needles = ["println!"]
skip_stdout_check = true
skip_stdout_reason = "prints ephemeral port 127.0.0.1:0"
"#;
    let parsed = parse_snippet_manifest(valid).expect("valid skip_stdout_check parses");
    assert!(parsed.snippets[0].skip_stdout_check());
    assert_eq!(
        parsed.snippets[0].skip_stdout_reason(),
        Some("prints ephemeral port 127.0.0.1:0")
    );
}

#[test]
fn auto_enables_stdout_verification_without_capture_stdout_flag_and_respects_opt_out() {
    let dir = temp_dir("auto_emit");
    let lessons = dir.join("lessons");
    let out = dir.join("out");
    fs::create_dir_all(&lessons).expect("create lessons dir");
    fs::create_dir_all(&out).expect("create out dir");

    fs::write(
        lessons.join("01-stdout.md"),
        r#"
```rust
let x = 42;
println!("val={x}");
// val=42
```

```rust
let y = 99;
println!("nonce={y}");
// nonce=99
```
"#,
    )
    .expect("write lesson");

    let manifest_path = dir.join("snippets.toml");
    fs::write(
        &manifest_path,
        r#"
lessons_dir = "lessons"

[[snippet]]
module = "auto_checked"
lesson = "01-stdout.md"
needles = ["let x = 42;"]
wrapper = "run_fn"

[[snippet]]
module = "explicit_skip"
lesson = "01-stdout.md"
needles = ["let y = 99;"]
wrapper = "run_fn"
skip_stdout_check = true
skip_stdout_reason = "non-deterministic nonce output"
"#,
    )
    .expect("write manifest");

    emit_snippet_modules_from_manifest(&dir, &manifest_path, &out);

    let checked_src = fs::read_to_string(out.join("auto_checked.rs")).expect("read auto_checked");
    assert!(checked_src.contains("macro_rules! println"));
    assert!(checked_src.contains("verify_stdout_sync(\"auto_checked\", &[\"val=42\"]"));

    let skipped_src = fs::read_to_string(out.join("explicit_skip.rs")).expect("read explicit_skip");
    assert!(skipped_src.contains("macro_rules! println"));
    assert!(!skipped_src.contains("verify_stdout_sync"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[should_panic(expected = "stdout mismatch")]
fn one_char_typo_fails_verify_stdout_sync() {
    verify_stdout_sync("typo_mod", &["hello=42"], false, || {
        record_stdout_line("hello=43".to_owned());
    });
}

#[test]
#[should_panic(expected = "stdout mismatch")]
fn one_char_typo_fails_verify_stdout_async() {
    poll_to_completion_switching_threads(verify_stdout_async(
        "async_typo_mod",
        &["status=ok"],
        false,
        async {
            record_stdout_line("status=ko".to_owned());
        },
    ));
}

#[test]
fn async_stdout_capture_migrates_across_threads_without_cross_test_interference() {
    let handles: Vec<_> = (0..8)
        .map(|id| {
            thread::spawn(move || {
                let (ret, lines) =
                    poll_to_completion_switching_threads(capture_stdout_async(async move {
                        record_stdout_line(format!("worker-{id}-before"));
                        YieldOnce { yielded: false }.await;
                        record_stdout_line(format!("worker-{id}-after"));
                        id
                    }));
                assert_eq!(ret, id);
                assert_eq!(
                    lines,
                    vec![format!("worker-{id}-before"), format!("worker-{id}-after")]
                );
            })
        })
        .collect();
    for handle in handles {
        handle.join().expect("async capture worker must pass");
    }
}

#[test]
fn spawned_async_capture_isolates_parallel_sync_capture_threads() {
    let sync_handle = thread::spawn(|| {
        let ((), lines) = capture_stdout(|| {
            for i in 0..5 {
                record_stdout_line(format!("sync-{i}"));
                thread::yield_now();
            }
        });
        assert_eq!(
            lines,
            vec!["sync-0", "sync-1", "sync-2", "sync-3", "sync-4"]
        );
    });

    let ((), spawned_lines) =
        poll_to_completion_switching_threads(capture_stdout_spawned_async(async {
            let bg = thread::spawn(|| {
                record_stdout_line("bg-spawned-line".to_owned());
            });
            bg.join().expect("bg thread joins");
        }));
    sync_handle.join().expect("sync thread joins");
    assert_eq!(spawned_lines, vec!["bg-spawned-line"]);
}
