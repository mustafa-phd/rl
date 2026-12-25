//! دوال مساعدة مشتركة موحّدة تُستخدم عبر `ex-guard-kit` و`ex-guard-audit`
//! لمنع التكرار الحرفي بين وحدات التدقيق البنيوي.

use syn::{Attribute, Item, Type};

use crate::ast::{attrs_is_false_in_prod, attrs_is_test_only};

/// يعيد شريحة السمات (`#[...]`) المرفقة بعنصر `syn::Item`.
#[must_use]
pub fn item_attrs(item: &Item) -> &[Attribute] {
    match item {
        Item::Const(x) => &x.attrs,
        Item::Enum(x) => &x.attrs,
        Item::ExternCrate(x) => &x.attrs,
        Item::Fn(x) => &x.attrs,
        Item::ForeignMod(x) => &x.attrs,
        Item::Impl(x) => &x.attrs,
        Item::Macro(x) => &x.attrs,
        Item::Mod(x) => &x.attrs,
        Item::Static(x) => &x.attrs,
        Item::Struct(x) => &x.attrs,
        Item::Trait(x) => &x.attrs,
        Item::TraitAlias(x) => &x.attrs,
        Item::Type(x) => &x.attrs,
        Item::Union(x) => &x.attrs,
        Item::Use(x) => &x.attrs,
        _ => &[],
    }
}

/// يتحقق مما إذا كانت السمات تحتوي سمة اختبار مثل `#[test]` أو `#[tokio::test]`.
#[must_use]
pub fn attrs_have_test_fn_attr(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path()
            .segments
            .last()
            .is_some_and(|s| s.ident == "test")
    })
}

/// يتحقق مما إذا كان العنصر مخصّصًا للاختبار فقط أو مستبعَدًا في الإنتاج.
#[must_use]
pub fn item_is_skipped_in_prod(item: &Item) -> bool {
    let attrs = item_attrs(item);
    attrs_is_false_in_prod(attrs) || attrs_is_test_only(attrs) || attrs_have_test_fn_attr(attrs)
}

/// يتجوّل عبر العناصر الإنتاجية على مستوى الوحدات (`Item::Mod`) دون الدخول داخل أجسام الدوال،
/// مع تخطّي العناصر الموسومة بـ `#[cfg(test)]` أو `#[test]` أو شروط `cfg` كاذبة في الإنتاج.
pub fn visit_prod_mod_items(items: &[Item], f: &mut impl FnMut(&Item)) {
    for item in items {
        if item_is_skipped_in_prod(item) {
            continue;
        }
        f(item);
        if let Item::Mod(m) = item
            && let Some((_, inner)) = &m.content
        {
            visit_prod_mod_items(inner, f);
        }
    }
}

/// يستخرج المعرّف الأخير من نوع مساري بعد فك أغلفة `Group` و`Paren` فقط (دون فك المراجع `&T`).
#[must_use]
pub fn last_type_ident(ty: &Type) -> Option<&syn::Ident> {
    match ty {
        Type::Group(g) => last_type_ident(&g.elem),
        Type::Paren(p) => last_type_ident(&p.elem),
        Type::Path(tp) => tp.path.segments.last().map(|s| &s.ident),
        _ => None,
    }
}

/// يستخرج المعرّف الأخير من نوع مساري بعد فك أغلفة `Group` و`Paren` والمراجع `&T`/`&mut T`.
#[must_use]
pub fn extract_type_ident(ty: &Type) -> Option<&syn::Ident> {
    match ty {
        Type::Group(g) => extract_type_ident(&g.elem),
        Type::Paren(p) => extract_type_ident(&p.elem),
        Type::Reference(r) => extract_type_ident(&r.elem),
        Type::Path(tp) => tp.path.segments.last().map(|s| &s.ident),
        _ => None,
    }
}

/// يحسب حدود البايتات `(start, end)` لكل سطر (دون محرف نهاية السطر `\n`/`\r\n`).
#[must_use]
pub fn compute_line_ranges(src: &str) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut start = 0;
    let bytes = src.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            let end = if i > start && bytes[i - 1] == b'\r' {
                i - 1
            } else {
                i
            };
            ranges.push((start, end));
            start = i + 1;
        }
        i += 1;
    }
    if start <= bytes.len() {
        let end = if bytes.len() > start && bytes[bytes.len() - 1] == b'\r' {
            bytes.len() - 1
        } else {
            bytes.len()
        };
        ranges.push((start, end));
    }
    ranges
}

/// يحوّل `(line_1based, col_0based_chars)` من `proc-macro2` إلى إزاحة بايت في `raw_src`.
#[must_use]
pub fn line_col_to_byte(
    raw_src: &str,
    line_ranges: &[(usize, usize)],
    line_1based: usize,
    col_0based: usize,
) -> Option<usize> {
    if line_1based == 0 || line_1based > line_ranges.len() {
        return None;
    }
    let (line_start, line_end) = line_ranges[line_1based - 1];
    let line_str = &raw_src[line_start..line_end];
    let mut offset = line_start;
    for (idx, ch) in line_str.chars().enumerate() {
        if idx == col_0based {
            return Some(offset);
        }
        offset += ch.len_utf8();
    }
    Some(line_end)
}

/// يحسب إزاحة بايت بداية كل سطر في `src`.
#[must_use]
pub fn compute_line_starts(src: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (idx, b) in src.bytes().enumerate() {
        if b == b'\n' {
            starts.push(idx + 1);
        }
    }
    starts
}

/// يحوّل `proc_macro2::LineColumn` إلى إزاحة بايت محصورة ضمن `0..=src.len()`.
#[must_use]
pub fn line_col_to_byte_clamped(
    src: &str,
    line_starts: &[usize],
    lc: proc_macro2::LineColumn,
) -> usize {
    let line_idx = lc.line.saturating_sub(1);
    let Some(&base) = line_starts.get(line_idx) else {
        return src.len();
    };
    let rest = &src[base..];
    let mut offset = 0usize;
    for (ci, ch) in rest.chars().enumerate() {
        if ci >= lc.column {
            break;
        }
        offset += ch.len_utf8();
    }
    (base + offset).min(src.len())
}

/// يتحقق من احتواء `haystack` على `needle` بمقارنة ASCII غير حساسة لحالة الأحرف دون أي تخصيصات.
#[must_use]
pub fn contains_ascii_case_insensitive(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let nb = needle.as_bytes();
    haystack
        .as_bytes()
        .windows(nb.len())
        .any(|w| w.eq_ignore_ascii_case(nb))
}
