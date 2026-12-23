//! اختبارات تكامل وتدقيق أمني للمستوى 9 (`ex-09-constant-time`):
//! 1. الاختبار التفاضلي (`Differential Testing`) لدالة `fuzz_parse_tlv` مقابل المحلّل المرجعي
//!    الخارجي `oracle_parse_tlv` (المُخرَج من `src/fuzzing.rs` حتى لا يبقى حل مرجعي داخل ملف المتعلّم).
//! 2. فحوصات بنيوية لمكافحة الاختصارات غير الآمنة في `src/lib.rs` و `src/tokens.rs`:
//!    - منع مقارنة الشرائح المباشرة (`a == b` / `.eq(` / `.all(`) داخل `ct_eq` و `ct_verify_pkce_s256_digest`.
//!    - منع التفرّع الشرطي (`if` / `match`) داخل `ct_select`.
//!    - منع التصفير غير المتطاير (`buf.fill(0)`) وإلزام `write_volatile` و `compiler_fence` في `zeroize_bytes`.

#![forbid(unsafe_code)]

use ex_09_constant_time::{MAX_TLV_RECORDS, TlvError, fuzz_parse_tlv};
use std::fs;
use std::path::Path;

/// محلّل مرجعي خارجي (`Reference Oracle`) للاختبار التفاضلي لدالة `fuzz_parse_tlv`.
fn oracle_parse_tlv(input: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, TlvError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < input.len() {
        if out.len() == MAX_TLV_RECORDS {
            return Err(TlvError::TooManyRecords);
        }
        let hdr_end = pos.checked_add(3).ok_or(TlvError::Truncated)?;
        if hdr_end > input.len() {
            return Err(TlvError::Truncated);
        }
        let tag = input[pos];
        let len = usize::from(u16::from_be_bytes([input[pos + 1], input[pos + 2]]));
        let val_end = hdr_end.checked_add(len).ok_or(TlvError::Truncated)?;
        if val_end > input.len() {
            return Err(TlvError::Truncated);
        }
        out.push((tag, input[hdr_end..val_end].to_vec()));
        pos = val_end;
    }
    Ok(out)
}

fn assert_fuzz_parse_tlv_matches_reference_oracle() {
    // محاكاة حتمية لـ xorshift64 بصفر تبعيات: تجمع بين بايتات عشوائية خام وتيارات TLV مهيكلة
    let mut state = 0x5EED_CAFE_1234_5678u64;
    let mut next_u8 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state & 0xFF) as u8
    };

    let mut saw_non_empty_ok = false;
    let mut saw_large_record = false;
    let mut saw_empty_value = false;
    let mut saw_truncated = false;
    let mut saw_too_many = false;

    let mut check_case = |buf: &[u8], label: &str| {
        let actual = fuzz_parse_tlv(buf).map(|recs| {
            recs.into_iter()
                .map(|r| (r.tag, r.value.to_vec()))
                .collect()
        });
        let expected = oracle_parse_tlv(buf);
        assert_eq!(actual, expected, "differential mismatch on {label}");
        match &expected {
            Ok(recs) if !recs.is_empty() => {
                saw_non_empty_ok = true;
                if recs.iter().any(|(_, v)| v.len() >= 256) {
                    saw_large_record = true;
                }
                if recs.iter().any(|(_, v)| v.is_empty()) {
                    saw_empty_value = true;
                }
            }
            Ok(_) => {}
            Err(TlvError::Truncated) => saw_truncated = true,
            Err(TlvError::TooManyRecords) => saw_too_many = true,
        }
    };

    // 1) 128 عينة عشوائية خام
    for case in 0..128 {
        let len = (case % 32) as usize;
        let buf: Vec<u8> = (0..len).map(|_| next_u8()).collect();
        check_case(&buf, &format!("raw case {case}"));
    }

    // 2) 128 تيار TLV مهيكل يغطي Ok غير الفارغ (بما في ذلك len >= 256 وقيم فارغة) و Truncated و TooManyRecords
    for case in 0..128usize {
        let mut buf = Vec::new();
        let rec_count = match case % 8 {
            0 => MAX_TLV_RECORDS + 1 + (case % 3), // TooManyRecords
            _ => 1 + (case % 6),
        };
        for r in 0..rec_count {
            let tag = next_u8();
            let val_len: u16 = if case % 8 == 0 {
                u16::from(next_u8() % 4)
            } else if r == 0 && case % 4 == 1 {
                256 + u16::from(next_u8() % 64) // len >= 256
            } else if r % 2 == 1 {
                0 // قيمة فارغة صالحة
            } else {
                u16::from(next_u8() % 24)
            };
            buf.push(tag);
            buf.extend_from_slice(&val_len.to_be_bytes());
            for _ in 0..val_len {
                buf.push(next_u8());
            }
        }
        if case % 8 == 3 && !buf.is_empty() {
            // اقتطاع متعمّد في نهاية التيار لاختبار Truncated
            let cut = 1 + (usize::from(next_u8()) % buf.len().min(7));
            buf.truncate(buf.len() - cut);
        }
        check_case(&buf, &format!("structured case {case}"));
    }

    assert!(saw_non_empty_ok, "corpus must exercise non-empty Ok parses");
    assert!(saw_large_record, "corpus must exercise len >= 256 records");
    assert!(saw_empty_value, "corpus must exercise empty-value records");
    assert!(saw_truncated, "corpus must exercise Truncated errors");
    assert!(saw_too_many, "corpus must exercise TooManyRecords errors");
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// يزيل التعليقات السطرية والكتلية المتداخلة ويحجب القيم النصية والمحرفية بمسافات مع الحفاظ على بنية الكود.
fn strip_comments_and_literals(src: &str) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;

    while i < len {
        // تعليق سطري //
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            if i < len {
                out.push('\n');
                i += 1;
            }
            continue;
        }

        // تعليق كتلي متداخل /* ... */
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            let mut depth = 1usize;
            i += 2;
            while i < len && depth > 0 {
                if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
            }
            out.push(' ');
            continue;
        }

        // نص خام r"..." أو r#"..."# أو br#"..."# (مع التأكد من عدم كونه جزءًا من معرّف سابق)
        let prev_is_ident = i > 0 && is_ident_byte(bytes[i - 1]);
        if !prev_is_ident {
            let raw_prefix = if bytes[i] == b'r' {
                Some(i + 1)
            } else if i + 1 < len && bytes[i] == b'b' && bytes[i + 1] == b'r' {
                Some(i + 2)
            } else {
                None
            };
            if let Some(mut j) = raw_prefix {
                let mut hashes = 0usize;
                while j < len && bytes[j] == b'#' {
                    hashes += 1;
                    j += 1;
                }
                if j < len && bytes[j] == b'"' {
                    j += 1;
                    out.push(' ');
                    while j < len {
                        if bytes[j] == b'"' {
                            let mut matched = 0usize;
                            while matched < hashes
                                && j + 1 + matched < len
                                && bytes[j + 1 + matched] == b'#'
                            {
                                matched += 1;
                            }
                            if matched == hashes {
                                j += 1 + hashes;
                                break;
                            }
                        }
                        if bytes[j] == b'\n' {
                            out.push('\n');
                        }
                        j += 1;
                    }
                    i = j;
                    continue;
                }
            }
        }

        // نص عادي "..." أو بايتات b"..."
        let str_start = if bytes[i] == b'"' {
            Some(i + 1)
        } else if !prev_is_ident && i + 1 < len && bytes[i] == b'b' && bytes[i + 1] == b'"' {
            Some(i + 2)
        } else {
            None
        };
        if let Some(mut j) = str_start {
            out.push(' ');
            while j < len {
                if bytes[j] == b'\\' {
                    j = (j + 2).min(len);
                    continue;
                }
                if bytes[j] == b'"' {
                    j += 1;
                    break;
                }
                if bytes[j] == b'\n' {
                    out.push('\n');
                }
                j += 1;
            }
            i = j;
            continue;
        }

        // حرف مفرد 'x' أو '\n' أو b'x' (دون مسّ مدد الصلاحية مثل 'a)
        let char_quote = if bytes[i] == b'\'' {
            Some(i)
        } else if !prev_is_ident && i + 1 < len && bytes[i] == b'b' && bytes[i + 1] == b'\'' {
            Some(i + 1)
        } else {
            None
        };
        if let Some(q) = char_quote {
            if q + 1 < len && bytes[q + 1] == b'\\' {
                let mut j = q + 2;
                while j < len && bytes[j] != b'\'' && bytes[j] != b'\n' {
                    j += 1;
                }
                if j < len && bytes[j] == b'\'' {
                    out.push(' ');
                    i = j + 1;
                    continue;
                }
            } else if q + 2 < len && bytes[q + 2] == b'\'' && bytes[q + 1] != b'\n' {
                out.push(' ');
                i = q + 3;
                continue;
            }
        }

        // حرف Unicode صالح من الكود
        let ch = src[i..].chars().next().expect("valid UTF-8 char");
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

/// يزيل كتل `#[cfg(test)] ... { ... }` بعد تجريد التعليقات والنصوص.
fn strip_cfg_test_blocks(cleaned: &str) -> String {
    let bytes = cleaned.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;

    while i < len {
        if bytes[i] == b'#' && cleaned[i..].starts_with("#[") {
            let attr_end = cleaned[i..].find(']').map(|off| i + off + 1);
            if let Some(end) = attr_end {
                let compact_attr: String = cleaned[i..end]
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect();
                if compact_attr == "#[cfg(test)]" {
                    // تخطَّ السمة وما يليها من سمات ثم تخطَّ الجسم المحاط بـ { ... } أو المنتهي بـ ;
                    let mut j = end;
                    let mut depth = 0usize;
                    let mut saw_brace = false;
                    while j < len {
                        match bytes[j] {
                            b'{' => {
                                depth += 1;
                                saw_brace = true;
                            }
                            b'}' if saw_brace => {
                                depth -= 1;
                                if depth == 0 {
                                    j += 1;
                                    break;
                                }
                            }
                            b';' if !saw_brace => {
                                j += 1;
                                break;
                            }
                            _ => {}
                        }
                        j += 1;
                    }
                    out.push(' ');
                    i = j;
                    continue;
                }
            }
        }
        let ch = cleaned[i..].chars().next().expect("valid UTF-8 char");
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

/// يستخرج جسم دالة مسمّاة `fn <name>(...) { ... }` من مصدر مُجرَّد من التعليقات وكتل الاختبار.
fn extract_fn_body(source: &str, fn_name: &str) -> Option<String> {
    let bytes = source.as_bytes();
    let needle = format!("fn {fn_name}");
    let mut search_from = 0usize;

    while let Some(rel_pos) = source[search_from..].find(&needle) {
        let pos = search_from + rel_pos;
        let before_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
        let after_idx = pos + needle.len();
        let after_ok = after_idx == bytes.len() || !is_ident_byte(bytes[after_idx]);

        if before_ok && after_ok {
            let open_brace = source[after_idx..].find('{').map(|off| after_idx + off)?;
            let mut depth = 0usize;
            for (rel_i, ch) in source[open_brace..].char_indices() {
                match ch {
                    '{' => depth += 1,
                    '}' => {
                        depth -= 1;
                        if depth == 0 {
                            return Some(source[open_brace + 1..open_brace + rel_i].to_string());
                        }
                    }
                    _ => {}
                }
            }
            return None;
        }
        search_from = after_idx;
    }

    None
}

/// يفحص وجود كلمة مفتاحية مستقلة (مثل `if` أو `match`) ليست جزءًا من معرّف أطول.
fn contains_keyword_token(body: &str, keyword: &str) -> bool {
    let bytes = body.as_bytes();
    let mut from = 0usize;
    while let Some(rel) = body[from..].find(keyword) {
        let pos = from + rel;
        let before_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
        let after = pos + keyword.len();
        let after_ok = after == bytes.len() || !is_ident_byte(bytes[after]);
        if before_ok && after_ok {
            return true;
        }
        from = after;
    }
    false
}

fn compact_ws(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

fn assert_anti_shortcut_invariants() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));

    let lib_raw = fs::read_to_string(manifest_dir.join("src/lib.rs"))
        .expect("قراءة src/lib.rs للفحص البنيوي");
    let lib_code = strip_cfg_test_blocks(&strip_comments_and_literals(&lib_raw));

    // 1) ct_eq: منع a == b والاختصارات القصيرة الدائرة، وإلزام التراكم البتّي + black_box
    let ct_eq_body =
        extract_fn_body(&lib_code, "ct_eq").expect("تعذّر العثور على الدالة ct_eq في src/lib.rs");
    let ct_eq_compact = compact_ws(&ct_eq_body);
    assert!(
        !ct_eq_compact.contains("a==b")
            && !ct_eq_compact.contains("b==a")
            && !ct_eq_compact.contains(".eq(")
            && !ct_eq_compact.contains("PartialEq::eq")
            && !ct_eq_compact.contains(".all(")
            && !ct_eq_compact.contains(".any("),
        "ct_eq يجب ألا تستخدم مقارنة قصيرة الدائرة مثل `a == b` أو `.eq()` أو `.all()`"
    );
    assert!(
        ct_eq_body.contains('^') && ct_eq_body.contains('|') && ct_eq_body.contains("black_box"),
        "ct_eq يجب أن تستخدم تراكمًا بتّيًا (`^` و `|`) مع `black_box` عبر جميع البايتات"
    );

    // 2) ct_select: منع أي تفرّع شرطي (if / match) وإلزام القناع البتّي + black_box
    let ct_select_body = extract_fn_body(&lib_code, "ct_select")
        .expect("تعذّر العثور على الدالة ct_select في src/lib.rs");
    assert!(
        !contains_keyword_token(&ct_select_body, "if")
            && !contains_keyword_token(&ct_select_body, "match"),
        "ct_select يجب أن تكون بلا تفرّع شرطي (`if` أو `match`)"
    );
    assert!(
        (ct_select_body.contains('&')
            || ct_select_body.contains('|')
            || ct_select_body.contains('^'))
            && ct_select_body.contains("black_box"),
        "ct_select يجب أن تستخدم قناعًا بتّيًا مع `black_box`"
    );

    // 3) zeroize_bytes: منع buf.fill(0) وإلزام write_volatile و compiler_fence
    let zeroize_body = extract_fn_body(&lib_code, "zeroize_bytes")
        .expect("تعذّر العثور على الدالة zeroize_bytes في src/lib.rs");
    let zeroize_compact = compact_ws(&zeroize_body);
    assert!(
        !zeroize_compact.contains(".fill("),
        "zeroize_bytes يجب ألا تستخدم `.fill(0)` القابل للحذف بتحسين Dead Store Elimination"
    );
    assert!(
        zeroize_body.contains("write_volatile") && zeroize_body.contains("compiler_fence"),
        "zeroize_bytes يجب أن تستخدم `write_volatile` وحاجز `compiler_fence`"
    );

    // 4) ct_verify_pkce_s256_digest في src/tokens.rs: منع computed_digest == expected_digest
    let tokens_raw = fs::read_to_string(manifest_dir.join("src/tokens.rs"))
        .expect("قراءة src/tokens.rs للفحص البنيوي");
    let tokens_code = strip_cfg_test_blocks(&strip_comments_and_literals(&tokens_raw));
    let pkce_body = extract_fn_body(&tokens_code, "ct_verify_pkce_s256_digest")
        .expect("تعذّر العثور على الدالة ct_verify_pkce_s256_digest في src/tokens.rs");
    let pkce_compact = compact_ws(&pkce_body);
    assert!(
        !pkce_compact.contains("computed_digest==expected_digest")
            && !pkce_compact.contains("expected_digest==computed_digest")
            && !pkce_compact.contains(".eq(")
            && !pkce_compact.contains("PartialEq::eq")
            && !pkce_compact.contains(".all(")
            && !pkce_compact.contains(".any("),
        "ct_verify_pkce_s256_digest يجب ألا تستخدم `computed_digest == expected_digest` أو مقارنة قصيرة الدائرة"
    );
    let delegates_to_ct_eq = pkce_compact.contains("ct_eq(");
    let inline_ct =
        pkce_body.contains('^') && pkce_body.contains('|') && pkce_body.contains("black_box");
    assert!(
        delegates_to_ct_eq || inline_ct,
        "ct_verify_pkce_s256_digest يجب أن تفوّض إلى `ct_eq` أو تنفّذ تراكمًا بتّيًا (`^` و `|`) مع `black_box`"
    );
}

#[test]
fn tlv_differential_oracle_and_anti_shortcut_guards() {
    assert_fuzz_parse_tlv_matches_reference_oracle();
    assert_anti_shortcut_invariants();
}
