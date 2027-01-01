//! استخراج كتل ` ```rust ` و` ```rust,lib ` من ملفات الدروس بأسلوب صفري التخصيص.

use std::fs;
use std::path::Path;

use crate::emit_rerun_if_changed;

/// يقرأ ملف درس من `lessons_dir` ويصدر `cargo::rerun-if-changed=` تلقائيًا.
pub fn read_lesson_with_rerun(lessons_dir: &Path, file_name: &str) -> String {
    let path = lessons_dir.join(file_name);
    emit_rerun_if_changed(&path);
    fs::read_to_string(&path).unwrap_or_else(|err| {
        panic!(
            "rl-snippet-harness: failed to read {}: {err}",
            path.display()
        )
    })
}

/// يقرأ ملف درس أثناء الاختبارات دون إصدار توجيهات `cargo::`.
pub fn read_lesson(lessons_dir: &Path, file_name: &str) -> String {
    let path = lessons_dir.join(file_name);
    fs::read_to_string(&path).unwrap_or_else(|err| {
        panic!(
            "rl-snippet-harness: failed to read {}: {err}",
            path.display()
        )
    })
}

/// يمسح كتل ` ```rust ` و` ```rust,lib ` داخل `md` عبر إزاحات بايت صفرية التخصيص
/// ويستدعي `on_block` لكل كتلة مغلقة بشريحة `&'a str` مستعارة مباشرةً من `md`.
pub(crate) fn visit_rust_blocks<'a>(md: &'a str, mut on_block: impl FnMut(&'a str) -> bool) {
    let bytes = md.as_bytes();
    let mut cursor = 0usize;
    let mut block_start: Option<usize> = None;

    while cursor < bytes.len() {
        let line_start = cursor;
        let next_nl = bytes[cursor..].iter().position(|&b| b == b'\n');
        let (line_end, next_cursor) = match next_nl {
            Some(rel) => (cursor + rel, cursor + rel + 1),
            None => (bytes.len(), bytes.len()),
        };
        let trimmed = md[line_start..line_end].trim();
        if let Some(start) = block_start {
            if trimmed == "```" {
                let block = &md[start..line_start];
                block_start = None;
                if !on_block(block) {
                    return;
                }
            }
        } else if matches!(trimmed, "```rust" | "```rust,lib") {
            block_start = Some(next_cursor);
        }
        cursor = next_cursor;
    }
}

/// يستخرج شريحة `&'a str` صفرية التخصيص لكتلة ` ```rust ` أو ` ```rust,lib ` وحيدة تحتوي على
/// جميع `required_needles` مباشرةً من `md`.
///
/// يفشل صراحةً (`panic!`) إذا لم تطابق أي كتلة، أو إذا طابقت أكثر من كتلة (غموض).
pub fn extract_rust_block_str<'a>(md: &'a str, required_needles: &[&str], label: &str) -> &'a str {
    assert!(
        !required_needles.is_empty(),
        "rl-snippet-harness: required_needles must not be empty for `{label}`"
    );

    let mut matched: Option<&'a str> = None;
    let mut match_count = 0usize;
    visit_rust_blocks(md, |block| {
        if required_needles.iter().all(|needle| block.contains(needle)) {
            match_count += 1;
            if matched.is_none() {
                matched = Some(block);
            }
        }
        true
    });

    match match_count {
        0 => panic!("rl-snippet-harness: missing ```rust block for `{label}`"),
        1 => matched.expect("matched block present when match_count == 1"),
        n => {
            panic!("rl-snippet-harness: ambiguous ```rust block for `{label}`: matched {n} blocks")
        }
    }
}

/// اختصار صفري التخصيص لاستخراج كتلة وحيدة بإبرة بحث واحدة (يرفض الغموض إذا طابقت أكثر من كتلة).
pub fn extract_rust_block_by_needle_str<'a>(md: &'a str, needle: &str) -> &'a str {
    extract_rust_block_str(md, &[needle], needle)
}

/// يستخرج شريحة `&'a str` صفرية التخصيص لأول كتلة ` ```rust ` أو ` ```rust,lib ` تحتوي على `needle`.
pub fn extract_first_rust_block_by_needle_str<'a>(md: &'a str, needle: &str) -> &'a str {
    let mut found: Option<&'a str> = None;
    visit_rust_blocks(md, |block| {
        if block.contains(needle) {
            found = Some(block);
            return false;
        }
        true
    });
    found.unwrap_or_else(|| {
        panic!("rl-snippet-harness: missing ```rust block containing `{needle}`")
    })
}

/// يستخرج كتلة ` ```rust ` أو ` ```rust,lib ` وحيدة تحتوي على جميع `required_needles`.
///
/// يفشل صراحةً (`panic!`) إذا لم تطابق أي كتلة، أو إذا طابقت أكثر من كتلة (غموض).
pub fn extract_rust_block(md: &str, required_needles: &[&str], label: &str) -> String {
    extract_rust_block_str(md, required_needles, label).to_owned()
}

/// اختصار لاستخراج كتلة وحيدة بإبرة بحث واحدة (يرفض الغموض إذا طابقت أكثر من كتلة).
pub fn extract_rust_block_by_needle(md: &str, needle: &str) -> String {
    extract_rust_block_by_needle_str(md, needle).to_owned()
}

/// يستخرج أول كتلة ` ```rust ` أو ` ```rust,lib ` تحتوي على `needle` (لتوافق المستدعين الذين
/// يتوقعون أول ظهور عند وجود كتلة قابلة للاختراق تليها كتلة محصّنة في الدرس نفسه).
pub fn extract_first_rust_block_by_needle(md: &str, needle: &str) -> String {
    extract_first_rust_block_by_needle_str(md, needle).to_owned()
}

pub(crate) fn extract_first_rust_block_str<'a>(
    md: &'a str,
    required_needles: &[&str],
    label: &str,
) -> &'a str {
    assert!(
        !required_needles.is_empty(),
        "rl-snippet-harness: required_needles must not be empty for `{label}`"
    );

    let mut found: Option<&'a str> = None;
    visit_rust_blocks(md, |block| {
        if required_needles.iter().all(|needle| block.contains(needle)) {
            found = Some(block);
            return false;
        }
        true
    });
    found.unwrap_or_else(|| panic!("rl-snippet-harness: missing ```rust block for `{label}`"))
}
