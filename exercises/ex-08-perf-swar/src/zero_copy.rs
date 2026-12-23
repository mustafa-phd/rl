//! # وحدة القياس الدقيق، المسار الصفري التخصيص، والشريط المسطّح (`zero_copy` — دروس 8.2، 8.3، 8.5)
//!
//! تغطي هذه الوحدة أربع لبنات متدرّجة:
//! 1. [`measure_ns_per_iter`]: القياس الدقيق مع منع حذف الشيفرة الميتة (`DCE`).
//! 2. [`format_kv_pairs_reuse`]: إعادة استخدام مخزن `String` لتنسيق أزواج `key=val` دون إعادة تخصيص.
//! 3. [`sanitize_tabs`]: الاستعارة الصفرية للنصوص النظيفة.
//! 4. [`scan_flat_tape`]: فهرسة الرموز الهيكلية والنصوص داخل شريط مسطّح صفري النسخ ([`Tape<'a>`] / [`Token<'a>`]).

use std::borrow::Cow;

/// قِس متوسط زمن تنفيذ الدالة `f` بالنانو ثانية عبر `iters` دورة دون السماح للمحسّن بحذف ناتجها.
///
/// العقد المطلوب:
/// - إذا كان `iters == 0`: أعد `0` فورًا دون استدعاء `f` ودون قسمة على صفر.
/// - نفّذ `f()` عدد `iters` مرة بالضبط مع تمرير ناتج كل استدعاء عبر حاجز التحسين القياسي.
/// - أعد متوسط الزمن بالنانو ثانية لكل تكرار كقيمة صحيحة `u128`.
#[expect(
    unused_variables,
    unused_mut,
    reason = "معامل غير مستخدم في قالب البداية حتى يكتمل الحل"
)]
pub fn measure_ns_per_iter<F, R>(iters: u32, mut f: F) -> u128
where
    F: FnMut() -> R,
{
    todo!("نفّذ قياس متوسط الزمن بالنانو ثانية مع حراسة iters == 0 وحاجز التحسين")
}

/// اكتب أزواج `(key, val)` من `pairs` بصيغة `key=val` مفصولة بالفاصل `sep` داخل `buf` مع الحفاظ على سعته المحجوزة (`capacity`).
///
/// العقد المطلوب:
/// - استبدل المحتوى السابق لـ `buf` بالمخرج الجديد دون تحرير المخزن المحجوز (`buf.clear()`).
/// - اكتب كل زوج بالصيغة `key=val` وافصل بين الأزواج المتجاورة بالمحرف `sep` (دون فاصل زائد في البداية أو النهاية).
/// - عند تمرير شريحة فارغة يصبح `buf` فارغًا مع بقاء `capacity()` وعنوان المخزن كما هما.
/// - عند كفاية السعة المحجوزة مسبقًا يجب ألّا يحدث أي تخصيص Heap جديد.
#[expect(
    unused_variables,
    clippy::ptr_arg,
    reason = "توقيع &mut String مقصود لإعادة استخدام السعة في التمرين"
)]
pub fn format_kv_pairs_reuse(buf: &mut String, pairs: &[(&str, u32)], sep: char) {
    todo!("اكتب أزواج key=val مفصولة بالمحرف sep داخل buf دون إعادة تخصيص")
}

/// استبدل كل محرف جدولة `'\t'` بمسافة `' '` مع تفادي تخصيص Heap للنصوص النظيفة.
///
/// العقد المطلوب:
/// - إذا لم يحتوِ `input` على `'\t'`: أعد نسخة مستعارة تشير إلى نفس عنوان `input` بلا تخصيص.
/// - إذا احتوى على `'\t'`: أعد نسخة مملوكة مع استبدال كل `'\t'` بمسافة واحدة `' '`.
#[expect(
    unused_variables,
    reason = "معامل غير مستخدم في قالب البداية حتى يكتمل الحل"
)]
pub fn sanitize_tabs(input: &str) -> Cow<'_, str> {
    todo!("استبدل محارف الجدولة مع استعارة صفرية للنص النظيف")
}

/// نوع الرمز الهيكلي في الشريط المسطّح (`Flat Tape`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    LBrace,   // {
    RBrace,   // }
    LBracket, // [
    RBracket, // ]
    Colon,    // :
    Comma,    // ,
    String,   // نص محصور بين "..." (شريحة صفرية النسخ دون علامتي الاقتباس)
}

/// رمز واحد في الشريط المسطّح يحمل شريحة صفرية النسخ `&'a [u8]` تشير مباشرةً إلى المدخل الأصلي.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Token<'a> {
    pub kind: TokenKind,
    pub pos: usize,
    pub slice: &'a [u8],
}

/// الشريط المسطّح (`Flat Tape`): مصفوفة متجاورة في الذاكرة بدل شجرة AST مبعثرة على الـ Heap.
pub type Tape<'a> = Vec<Token<'a>>;

/// امسح مدخل بايتات JSON-like إلى شريط مسطّح صفري النسخ [`Tape<'_>`].
///
/// العقد المطلوب:
/// - استخرج الرموز الهيكلية الواقعة **خارج** النصوص فقط (`{`, `}`, `[`, `]`, `:`, `,`)
///   مع إزاحة البايت `pos` وشريحة بطول بايت واحد مستعارة من `input`.
/// - داخل النصوص المحصورة بين `"..."`، احترم سلاسل التهريب بـ `\` (الفردية والزوجية) وتجاهل أي
///   رموز هيكلية داخلية؛ وعند الإغلاق أصدر `TokenKind::String` عند إزاحة الاقتباس الافتتاحي مع
///   شريحة المحتوى الداخلي دون علامتي الاقتباس.
/// - إذا بقي اقتباس غير مغلق حتى نهاية المدخل فتجاهله بأمان دون `panic!`.
/// - استدعِ [`crate::swar_parsers::delim_pair_mask_u64`] داخل الدالة مع تنفيذ shift-XOR مضمّن (`<< 1` و `^=`)
///   بدل حلقة بايت ببايت ساذجة.
#[expect(
    unused_variables,
    reason = "معامل غير مستخدم في قالب البداية حتى يكتمل الحل"
)]
pub fn scan_flat_tape(input: &[u8]) -> Tape<'_> {
    todo!("ابنِ شريط Flat Tape صفري النسخ للرموز الهيكلية والنصوص")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measure_ns_per_iter_guards_zero_and_executes_exact_iterations() {
        let mut zero_calls = 0u32;
        let zero_ns = measure_ns_per_iter(0, || {
            zero_calls += 1;
            zero_calls
        });
        assert_eq!(zero_ns, 0);
        assert_eq!(zero_calls, 0);

        let mut single_calls = 0u32;
        let _ = measure_ns_per_iter(1, || {
            single_calls += 1;
            single_calls
        });
        assert_eq!(single_calls, 1);

        let mut calls = 0u32;
        let data: Vec<u64> = (1..=256).collect();
        let avg_ns = measure_ns_per_iter(50, || {
            calls += 1;
            data.iter()
                .map(|&x| x.wrapping_mul(x))
                .fold(0u64, u64::wrapping_add)
        });
        assert_eq!(calls, 50);
        assert!(avg_ns < 10_000_000_000);

        // إغلاق حسابي نقي بلا آثار جانبية للتأكد من قابلية القياس مع حاجز التحسين black_box
        let pure_ns = measure_ns_per_iter(200, || {
            data.iter()
                .map(|&x| x.wrapping_mul(31).wrapping_add(7))
                .fold(0u64, u64::wrapping_add)
        });
        assert!(pure_ns < 10_000_000_000);

        let prod_src = strip_comments_and_tests(include_str!("zero_copy.rs"));
        let measure_body = extract_fn_body(&prod_src, "measure_ns_per_iter")
            .expect("يجب أن تبقى الدالة measure_ns_per_iter معرّفة في zero_copy.rs");
        assert!(
            measure_body.contains("black_box"),
            "يجب أن تستدعي measure_ns_per_iter حاجز التحسين std::hint::black_box لمنع حذف الشيفرة الميتة (DCE)"
        );
    }

    #[test]
    fn format_kv_pairs_reuse_preserves_capacity_and_formats_custom_sep() {
        let mut buf = String::with_capacity(96);
        let initial_cap = buf.capacity();
        let initial_ptr = buf.as_ptr();

        format_kv_pairs_reuse(&mut buf, &[("host", 8080), ("workers", 4)], ';');
        assert_eq!(buf, "host=8080;workers=4");

        format_kv_pairs_reuse(&mut buf, &[("min", 0), ("max", u32::MAX)], ',');
        assert_eq!(buf, format!("min=0,max={}", u32::MAX));

        format_kv_pairs_reuse(&mut buf, &[("single", 7)], '|');
        assert_eq!(buf, "single=7");

        format_kv_pairs_reuse(&mut buf, &[("", 1), ("k", 2)], ' ');
        assert_eq!(buf, "=1 k=2");

        format_kv_pairs_reuse(&mut buf, &[], ';');
        assert_eq!(buf, "");

        assert_eq!(buf.capacity(), initial_cap);
        assert_eq!(buf.as_ptr(), initial_ptr);
    }

    #[test]
    fn sanitize_tabs_borrows_clean_and_owns_dirty() {
        let empty = "";
        let res_empty = sanitize_tabs(empty);
        assert!(matches!(res_empty, Cow::Borrowed(_)));
        assert_eq!(res_empty.as_ref(), "");

        let clean = "rust-2024-zero-alloc";
        let res_clean = sanitize_tabs(clean);
        assert!(matches!(res_clean, Cow::Borrowed(_)));
        assert_eq!(res_clean.as_ref(), clean);
        assert_eq!(res_clean.as_ptr(), clean.as_ptr());

        let dirty = "\tcol1\t\tcol2\t";
        let res_dirty = sanitize_tabs(dirty);
        assert!(matches!(res_dirty, Cow::Owned(_)));
        assert_eq!(res_dirty.as_ref(), " col1  col2 ");
    }

    #[test]
    fn scan_flat_tape_indexes_structural_tokens_and_zero_copy_slices() {
        let input = br#"{"k":["v1",""]}"#;
        let tape = scan_flat_tape(input);

        let expected = vec![
            Token {
                kind: TokenKind::LBrace,
                pos: 0,
                slice: b"{",
            },
            Token {
                kind: TokenKind::String,
                pos: 1,
                slice: b"k",
            },
            Token {
                kind: TokenKind::Colon,
                pos: 4,
                slice: b":",
            },
            Token {
                kind: TokenKind::LBracket,
                pos: 5,
                slice: b"[",
            },
            Token {
                kind: TokenKind::String,
                pos: 6,
                slice: b"v1",
            },
            Token {
                kind: TokenKind::Comma,
                pos: 10,
                slice: b",",
            },
            Token {
                kind: TokenKind::String,
                pos: 11,
                slice: b"",
            },
            Token {
                kind: TokenKind::RBracket,
                pos: 13,
                slice: b"]",
            },
            Token {
                kind: TokenKind::RBrace,
                pos: 14,
                slice: b"}",
            },
        ];
        assert_eq!(tape, expected);

        let base = input.as_ptr() as usize;
        let end = base + input.len();
        for tok in &tape {
            let ptr = tok.slice.as_ptr() as usize;
            assert!(ptr >= base && ptr + tok.slice.len() <= end);
        }
    }

    #[test]
    fn scan_flat_tape_ignores_structural_bytes_inside_strings_and_escapes() {
        let input = br##"{"a":"#{,}[]:\"hi\"\\","b":"\\\"end",-1}"##;
        let tape = scan_flat_tape(input);

        let kinds: Vec<TokenKind> = tape.iter().map(|t| t.kind).collect();
        assert_eq!(
            kinds,
            vec![
                TokenKind::LBrace,
                TokenKind::String,
                TokenKind::Colon,
                TokenKind::String,
                TokenKind::Comma,
                TokenKind::String,
                TokenKind::Colon,
                TokenKind::String,
                TokenKind::Comma,
                TokenKind::RBrace,
            ]
        );
        assert_eq!(tape[3].slice, br##"#{,}[]:\"hi\"\\"##);
        assert_eq!(tape[7].slice, br#"\\\"end"#);
    }

    #[test]
    fn scan_flat_tape_handles_empty_unterminated_and_multi_chunk_inputs() {
        assert!(scan_flat_tape(b"").is_empty());
        assert!(scan_flat_tape(b"   \n\t  ").is_empty());

        let unterminated = br#"{"ok":"done","open": "no-close"#;
        let tape = scan_flat_tape(unterminated);
        let kinds: Vec<TokenKind> = tape.iter().map(|t| t.kind).collect();
        assert_eq!(
            kinds,
            vec![
                TokenKind::LBrace,
                TokenKind::String,
                TokenKind::Colon,
                TokenKind::String,
                TokenKind::Comma,
                TokenKind::String,
                TokenKind::Colon,
            ]
        );

        let multi = br#"["0123456789,:{[]}abcdef","tail"]"#;
        let multi_tape = scan_flat_tape(multi);
        assert_eq!(multi_tape.len(), 5);
        assert_eq!(multi_tape[1].slice, b"0123456789,:{[]}abcdef");
        assert_eq!(multi_tape[3].slice, b"tail");

        // فحص ثوابت المصدر: اشتراط بدائيات SWAR داخل جسم scan_flat_tape نفسه (delim_pair_mask_u64 مع shift-XOR مضمّن)
        verify_scan_flat_tape_source_guard();
        assert!(
            scan_flat_tape_uses_swar(include_str!("zero_copy.rs")),
            "يجب أن تستخدم scan_flat_tape نفسها delim_pair_mask_u64 مع تنفيذ shift-XOR مضمّن (<< 1 و ^=) بدل حلقة بايت ساذجة"
        );
    }

    fn scan_flat_tape_uses_swar(src: &str) -> bool {
        let prod_src = strip_comments_and_tests(src);
        let Some(scan_body) = extract_fn_body(&prod_src, "scan_flat_tape") else {
            return false;
        };
        let compact: String = scan_body.chars().filter(|c| !c.is_whitespace()).collect();
        let has_delim_mask = scan_body.contains("delim_pair_mask_u64");
        let has_inline_shift_xor = compact.contains("<<1") && compact.contains("^=");
        has_delim_mask && has_inline_shift_xor
    }

    fn verify_scan_flat_tape_source_guard() {
        let with_inline_shift_xor = r#"
            pub fn scan_flat_tape(input: &[u8]) -> Tape<'_> {
                let mut m = crate::swar_parsers::delim_pair_mask_u64(0, b'"', b'"');
                m ^= m << 1;
                m ^= m << 2;
                m ^= m << 4;
                let _ = m;
                Vec::new()
            }
        "#;
        assert!(scan_flat_tape_uses_swar(with_inline_shift_xor));

        let missing_shift_xor = r#"
            pub fn scan_flat_tape(input: &[u8]) -> Tape<'_> {
                let _ = crate::swar_parsers::delim_pair_mask_u64(0, b'"', b',');
                Vec::new()
            }
        "#;
        assert!(!scan_flat_tape_uses_swar(missing_shift_xor));

        let unused_import_bypass = r#"
            use crate::swar_parsers::delim_pair_mask_u64;
            pub fn scan_flat_tape(input: &[u8]) -> Tape<'_> {
                for &b in input { let _ = b; }
                Vec::new()
            }
        "#;
        assert!(!scan_flat_tape_uses_swar(unused_import_bypass));

        let commented_bypass = r#"
            pub fn scan_flat_tape(input: &[u8]) -> Tape<'_> {
                // delim_pair_mask_u64 << 1 ^=
                Vec::new()
            }
        "#;
        assert!(!scan_flat_tape_uses_swar(commented_bypass));
    }

    fn strip_comments_and_tests(src: &str) -> String {
        let head = src.split("#[cfg(test)]").next().unwrap_or(src);
        let bytes = head.as_bytes();
        let mut out = String::with_capacity(head.len());
        let mut i = 0;
        let mut block_depth = 0usize;
        let mut in_string = false;

        while i < bytes.len() {
            if block_depth > 0 {
                if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    block_depth += 1;
                    i += 2;
                } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    block_depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if in_string {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    in_string = false;
                }
                i += 1;
                continue;
            }
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_depth = 1;
                i += 2;
                continue;
            }
            if bytes[i] == b'\'' {
                if i + 3 < bytes.len() && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'' {
                    out.push(' ');
                    i += 4;
                    continue;
                }
                if i + 2 < bytes.len() && bytes[i + 1] != b'\'' && bytes[i + 2] == b'\'' {
                    out.push(' ');
                    i += 3;
                    continue;
                }
            }
            if bytes[i] == b'"' {
                in_string = true;
                out.push('"');
                i += 1;
                continue;
            }
            let ch = head[i..].chars().next().expect("valid utf-8 char");
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    fn extract_fn_body<'a>(src: &'a str, fn_name: &str) -> Option<&'a str> {
        let needle = format!("fn {fn_name}");
        let start = src.find(&needle)?;
        let rest = &src[start + needle.len()..];
        let open_rel = rest.find('{')?;
        let body_start = start + needle.len() + open_rel;
        let mut depth = 0usize;
        for (offset, ch) in src[body_start..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(&src[body_start..=body_start + offset]);
                    }
                }
                _ => {}
            }
        }
        None
    }
}
