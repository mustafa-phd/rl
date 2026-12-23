//! فحص توثيق كتل `unsafe { ... }` بتعليقات `// SAFETY:` عبر شجرة `syn` 2 ومواقع `proc-macro2`.

use syn::visit::{self, Visit};

use crate::ast::ParsedSource;

struct UnsafeBlockCollector {
    lines: Vec<usize>,
}

impl<'ast> Visit<'ast> for UnsafeBlockCollector {
    fn visit_expr_unsafe(&mut self, node: &'ast syn::ExprUnsafe) {
        self.lines.push(node.unsafe_token.span.start().line);
        visit::visit_expr_unsafe(self, node);
    }
}

/// يتحقق من أن كل كتلة `unsafe { ... }` في شيفرة الإنتاج (بعد تجريد عناصر `#[cfg(test)]`
/// على مستوى الـ AST) يسبقها مباشرةً تعليق `// SAFETY:` متصل.
///
/// يعتمد على مواقع الأسطر من `proc-macro2` (`span-locations`) المقترنة بفهرس الأسطر الخام،
/// فلا يتأثر بوجود `#[cfg(test)]` داخل التعليقات أو السلاسل النصية أو نصوص `c"..."`/`r#"..."#`.
///
/// ```
/// use ex_guard_kit::check_safety_comments_for_unsafe_blocks;
///
/// let ok_src = r#"
/// pub unsafe fn read_ptr(p: *const u32) -> u32 {
///     // SAFETY: المؤشر صالح ومُحاذى وفق عقد الدالة.
///     unsafe { core::ptr::read_volatile(p) }
/// }
/// "#;
/// assert!(check_safety_comments_for_unsafe_blocks(ok_src).is_ok());
///
/// let bad_src = r#"
/// // #[cfg(test)]
/// pub unsafe fn read_ptr(p: *const u32) -> u32 {
///     unsafe { core::ptr::read_volatile(p) }
/// }
/// "#;
/// assert!(check_safety_comments_for_unsafe_blocks(bad_src).is_err());
/// ```
pub fn check_safety_comments_for_unsafe_blocks(raw_src: &str) -> Result<(), String> {
    let parsed = ParsedSource::parse(raw_src)?;
    let mut collector = UnsafeBlockCollector { lines: Vec::new() };
    collector.visit_file(parsed.file());

    let raw_lines = parsed.raw_lines();
    for line_no in collector.lines {
        if !has_preceding_safety_comment(raw_lines, line_no) {
            return Err(format!(
                "انتهاك توثيق الأمان (السطر {line_no}): كتلة `unsafe` تفتقد تعليق `// SAFETY:` مباشرًا يسبقها."
            ));
        }
    }

    Ok(())
}

fn has_preceding_safety_comment(raw_lines: &[String], unsafe_line_1based: usize) -> bool {
    if unsafe_line_1based == 0 || unsafe_line_1based > raw_lines.len() {
        return false;
    }

    let current_line = &raw_lines[unsafe_line_1based - 1];
    if let Some(unsafe_pos) = current_line.find("unsafe")
        && current_line[..unsafe_pos].contains("// SAFETY:")
    {
        return true;
    }

    let mut idx = unsafe_line_1based - 1;
    while idx > 0 {
        idx -= 1;
        let trimmed = raw_lines[idx].trim();
        if trimmed.is_empty() {
            return false;
        }
        if trimmed.starts_with("//") {
            if trimmed.contains("SAFETY:") {
                return true;
            }
            continue;
        }
        if trimmed.starts_with("#[") {
            continue;
        }
        return false;
    }

    false
}
