#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use rl_snippet_harness::{
    SnippetSpec, apply_replacements, emit_snippet_modules, extract_rust_block, strip_tokio_main,
};

static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

fn unique_test_temp_dir(prefix: &str, tag: &str) -> PathBuf {
    let seq = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("{prefix}_{}_{seq}_{tag}", std::process::id()))
}

const SAMPLE_MD: &str = "\
# Lesson

```rust
fn alpha() -> u32 {
    1
}
```

```rust,lib
pub fn beta(x: u32) -> u32 {
    x + 1
}
```

```rust
fn dup() {}
```

```rust
fn dup() {}
```
";

#[test]
fn extracts_rust_and_rust_lib_blocks_uniquely() {
    let a = extract_rust_block(SAMPLE_MD, &["fn alpha()"], "alpha");
    assert!(a.contains("fn alpha()"));

    let b = extract_rust_block(SAMPLE_MD, &["pub fn beta("], "beta");
    assert!(b.contains("x + 1"));
}

#[test]
#[should_panic(expected = "missing ```rust block")]
fn panics_when_block_is_missing() {
    let _ = extract_rust_block(SAMPLE_MD, &["fn nonexistent()"], "missing");
}

#[test]
#[should_panic(expected = "ambiguous ```rust block")]
fn panics_when_multiple_blocks_match() {
    let _ = extract_rust_block(SAMPLE_MD, &["fn dup()"], "ambiguous");
}

#[test]
fn strip_tokio_main_and_apply_replacements_transform_source() {
    let raw = "fn helper() {}\n#[tokio::main]\nasync fn main() {}\n";
    let stripped = strip_tokio_main(raw);
    assert!(!stripped.contains("#[tokio::main]"));
    let promoted = apply_replacements(
        stripped.to_owned(),
        &[("fn helper()", "pub(crate) fn helper()")],
    );
    assert!(promoted.contains("pub(crate) fn helper()"));
}

#[test]
fn emit_snippet_modules_writes_modules_and_index() {
    let dir = unique_test_temp_dir("rl_snip_unit", "emit");
    let lessons = dir.join("lessons");
    let out = dir.join("out");
    fs::create_dir_all(&lessons).unwrap();
    fs::create_dir_all(&out).unwrap();
    fs::write(lessons.join("01.md"), SAMPLE_MD).unwrap();

    let specs = [
        SnippetSpec::new("mod_alpha", "01.md", &["fn alpha()"])
            .with_replacements(&[("fn alpha()", "pub(crate) fn alpha()")]),
        SnippetSpec::new("mod_beta", "01.md", &["pub fn beta("]),
    ];
    emit_snippet_modules(&lessons, &out, &specs);

    let alpha_rs = fs::read_to_string(out.join("mod_alpha.rs")).unwrap();
    assert!(alpha_rs.contains("pub(crate) fn alpha()"));
    let beta_rs = fs::read_to_string(out.join("mod_beta.rs")).unwrap();
    assert!(beta_rs.contains("pub fn beta("));
    let gen_rs = fs::read_to_string(out.join("lesson_snippets_gen.rs")).unwrap();
    assert!(gen_rs.contains("mod mod_alpha"));
    assert!(gen_rs.contains("mod mod_beta"));

    let _ = fs::remove_dir_all(&dir);
}
