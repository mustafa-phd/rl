//! اختبارات تكامل وتدقيق أمني للمستوى 9 (`ex-09-constant-time`):
//! 1. الاختبار التفاضلي (`Differential Testing`) لدالة `fuzz_parse_tlv` مقابل المحلّل المرجعي
//!    الخارجي `oracle_parse_tlv` (المُخرَج من `src/fuzzing.rs` حتى لا يبقى حل مرجعي داخل ملف المتعلّم).
//! 2. فحوصات بنيوية لمكافحة الاختصارات غير الآمنة في `src/lib.rs` و `src/tokens.rs` و `src/milestone.rs`:
//!    - منع مقارنة الشرائح المباشرة (`a == b` / `.eq(` / `.all(`) داخل `ct_eq` و `ct_verify_pkce_s256_digest`.
//!    - منع التفرّع الشرطي (`if` / `match`) داخل `ct_select`.
//!    - منع التصفير غير المتطاير (`buf.fill(0)`) وإلزام `write_volatile` و `compiler_fence` في `zeroize_bytes`.
//!    - منع `.fill(` و `panicking()` وإلزام استدعاء `zeroize_bytes(` داخل `SecretBuf::drop`.
//!    - منع المقارنات قصيرة الدائرة على وسم `MAC` وبصمة `PKCE` داخل `verify_gateway_packet` وإلزام `ct_eq` أو `SecretBuf::constant_time_eq` و `ct_verify_pkce_s256_digest`.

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
            if q + 2 < len && bytes[q + 1] == b'\\' && bytes[q + 2] != b'\n' {
                let mut j = q + 3;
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

/// يستخرج جسم `Drop::drop` الخاص بالنوع `SecretBuf` من مصدر مُجرَّد من التعليقات وكتل الاختبار.
fn extract_secret_buf_drop_body(source: &str) -> Option<String> {
    let bytes = source.as_bytes();
    let mut search_from = 0usize;

    while let Some(rel_pos) = source[search_from..].find("Drop") {
        let pos = search_from + rel_pos;
        let before_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
        let after_drop = pos + "Drop".len();
        let after_ok = after_drop == bytes.len() || !is_ident_byte(bytes[after_drop]);
        search_from = after_drop;
        if !(before_ok && after_ok) {
            continue;
        }

        let tail = source[after_drop..].trim_start();
        let Some(after_for) = tail.strip_prefix("for") else {
            continue;
        };
        if after_for
            .as_bytes()
            .first()
            .is_some_and(|&b| is_ident_byte(b))
        {
            continue;
        }
        let target = after_for.trim_start();
        if !target.starts_with("SecretBuf") {
            continue;
        }
        let after_sb = &target["SecretBuf".len()..];
        if after_sb
            .as_bytes()
            .first()
            .is_some_and(|&b| is_ident_byte(b))
        {
            continue;
        }

        let open_brace = source[after_drop..].find('{').map(|off| after_drop + off)?;
        let mut depth = 0usize;
        for (rel_i, ch) in source[open_brace..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        let impl_body = &source[open_brace + 1..open_brace + rel_i];
                        return extract_fn_body(impl_body, "drop");
                    }
                }
                _ => {}
            }
        }
        return None;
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
    let mut out = String::with_capacity(s.len());
    let mut pending_ws = false;
    for ch in s.chars() {
        if ch.is_whitespace() {
            pending_ws = true;
            continue;
        }
        if pending_ws
            && out.as_bytes().last().is_some_and(|&b| is_ident_byte(b))
            && ch.is_ascii()
            && is_ident_byte(ch as u8)
        {
            out.push(' ');
        }
        pending_ws = false;
        out.push(ch);
    }
    out
}

/// يحسب عدد استدعاءات دالة مسمّاة `fn_name(` مع احترام حدود المعرّف قبل الاسم.
fn count_call_occurrences(compact: &str, fn_name: &str) -> usize {
    let bytes = compact.as_bytes();
    let needle = format!("{fn_name}(");
    let mut count = 0usize;
    let mut from = 0usize;

    while let Some(rel) = compact[from..].find(&needle) {
        let pos = from + rel;
        let before_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
        if before_ok {
            count += 1;
        }
        from = pos + needle.len();
    }

    count
}

fn strip_slice_suffixes(mut tail: &str) -> &str {
    loop {
        if let Some(rest) = tail.strip_prefix(".as_slice()") {
            tail = rest;
        } else if let Some(rest) = tail.strip_prefix(".as_ref()") {
            tail = rest;
        } else if let Some(rest) = tail.strip_prefix(".as_bytes()") {
            tail = rest;
        } else if let Some(rest) = tail.strip_prefix("[..]") {
            tail = rest;
        } else {
            return tail;
        }
    }
}

fn contains_ident_token(compact: &str, ident: &str, allow_field_access: bool) -> bool {
    let bytes = compact.as_bytes();
    let mut from = 0usize;
    while let Some(rel) = compact[from..].find(ident) {
        let pos = from + rel;
        let after = pos + ident.len();
        let before_ok = pos == 0
            || (!is_ident_byte(bytes[pos - 1]) && (allow_field_access || bytes[pos - 1] != b'.'));
        let after_ok = after == bytes.len() || !is_ident_byte(bytes[after]);
        if before_ok && after_ok {
            return true;
        }
        from = after;
    }
    false
}

fn references_secret_target(slice: &str, secret_bindings: &[&str]) -> bool {
    contains_ident_token(slice, "expected_pkce_digest", true)
        || count_call_occurrences(slice, "compute_educational_gateway_tag") > 0
        || secret_bindings
            .iter()
            .any(|ident| contains_ident_token(slice, ident, false))
}

fn extract_balanced_parens(compact: &str, open_paren: usize) -> Option<&str> {
    let mut depth = 0usize;
    for (rel_i, ch) in compact[open_paren..].char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&compact[open_paren..=open_paren + rel_i]);
                }
            }
            _ => {}
        }
    }
    None
}

fn extract_receiver_before(compact: &str, dot_pos: usize) -> &str {
    let bytes = compact.as_bytes();
    let mut i = dot_pos;
    while i > 0 {
        let b = bytes[i - 1];
        if matches!(b, b')' | b']') || (b == b'}' && i == dot_pos) {
            let (close, open) = match b {
                b')' => (b')', b'('),
                b']' => (b']', b'['),
                _ => (b'}', b'{'),
            };
            let mut depth = 0usize;
            let mut j = i;
            while j > 0 {
                j -= 1;
                if bytes[j] == close {
                    depth += 1;
                } else if bytes[j] == open {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
            }
            if depth != 0 {
                break;
            }
            i = j;
            if close == b'}' {
                break;
            }
        } else if is_ident_byte(b) || matches!(b, b'.' | b':' | b'?') {
            i -= 1;
        } else {
            break;
        }
    }
    &compact[i..dot_pos]
}

/// يكشف استدعاءات `.eq(` أو `.all(` أو `.any(` أو `PartialEq::eq` التي تمسّ وسم MAC أو بصمة PKCE.
fn has_short_circuit_method_on_secrets(compact: &str, secret_bindings: &[&str]) -> bool {
    for needle in [".eq(", ".all(", ".any("] {
        let mut from = 0usize;
        while let Some(rel) = compact[from..].find(needle) {
            let dot_pos = from + rel;
            let receiver = extract_receiver_before(compact, dot_pos);
            if references_secret_target(receiver, secret_bindings) {
                return true;
            }
            let open_paren = dot_pos + needle.len() - 1;
            if let Some(args) = extract_balanced_parens(compact, open_paren)
                && references_secret_target(args, secret_bindings)
            {
                return true;
            }
            from = dot_pos + needle.len();
        }
    }

    for needle in ["PartialEq::eq", "PartialEq>::eq"] {
        let mut from = 0usize;
        while let Some(rel) = compact[from..].find(needle) {
            let pos = from + rel;
            let mut after = pos + needle.len();
            if compact[after..].starts_with("::<") {
                let mut angle_depth = 0usize;
                for (rel_i, ch) in compact[after + 2..].char_indices() {
                    match ch {
                        '<' => angle_depth += 1,
                        '>' => {
                            angle_depth -= 1;
                            if angle_depth == 0 {
                                after = after + 2 + rel_i + 1;
                                break;
                            }
                        }
                        _ => {}
                    }
                }
            }
            if compact[after..].starts_with('(')
                && let Some(args) = extract_balanced_parens(compact, after)
                && references_secret_target(args, secret_bindings)
            {
                return true;
            }
            from = pos + needle.len();
        }
    }

    false
}

fn preceded_by_eq_op(compact: &str, mut pos: usize, allow_dot: bool) -> bool {
    let bytes = compact.as_bytes();
    while pos > 0 {
        let b = bytes[pos - 1];
        if is_ident_byte(b) || b == b':' || (allow_dot && b == b'.') {
            pos -= 1;
        } else {
            break;
        }
    }
    while pos > 0 && matches!(bytes[pos - 1], b'&' | b'*') {
        pos -= 1;
    }
    pos >= 2 && matches!(&compact[pos - 2..pos], "==" | "!=")
}

/// يكشف استخدام `==` أو `!=` مباشرةً على معرّف سري (مع استثناء فحوصات `.len()`).
fn has_equality_op_on_ident(compact: &str, ident: &str, allow_field_access: bool) -> bool {
    let bytes = compact.as_bytes();
    let mut from = 0usize;

    while let Some(rel) = compact[from..].find(ident) {
        let pos = from + rel;
        let after = pos + ident.len();
        let before_ok = pos == 0
            || (!is_ident_byte(bytes[pos - 1]) && (allow_field_access || bytes[pos - 1] != b'.'));
        let after_ok = after == bytes.len() || !is_ident_byte(bytes[after]);

        if before_ok && after_ok && !compact[after..].starts_with(".len(") {
            let tail = strip_slice_suffixes(&compact[after..]);
            if tail.starts_with("==") || tail.starts_with("!=") {
                return true;
            }
            if preceded_by_eq_op(compact, pos, allow_field_access) {
                return true;
            }
        }
        from = after;
    }

    false
}

/// يكشف استخدام `==` أو `!=` مباشرةً على ناتج استدعاء دالة مثل `compute_educational_gateway_tag(...)`.
fn has_equality_op_on_call(compact: &str, fn_name: &str) -> bool {
    let bytes = compact.as_bytes();
    let needle = format!("{fn_name}(");
    let mut from = 0usize;

    while let Some(rel) = compact[from..].find(&needle) {
        let pos = from + rel;
        let before_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
        if before_ok {
            if preceded_by_eq_op(compact, pos, false) {
                return true;
            }
            let open_paren = pos + fn_name.len();
            let mut depth = 0usize;
            for (rel_i, ch) in compact[open_paren..].char_indices() {
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            let after = open_paren + rel_i + 1;
                            if !compact[after..].starts_with(".len(") {
                                let tail = strip_slice_suffixes(&compact[after..]);
                                if tail.starts_with("==") || tail.starts_with("!=") {
                                    return true;
                                }
                            }
                            break;
                        }
                    }
                    _ => {}
                }
            }
        }
        from = pos + needle.len();
    }

    false
}

struct SecretBinding {
    name: String,
    after_decl: usize,
}

/// يستخرج أسماء المتغيّرات المحلية المربوطة بقيمة MAC أو بصمة PKCE في `verify_gateway_packet` مع موضع نهاية التصريح.
fn extract_secret_bindings(body: &str) -> Vec<SecretBinding> {
    let bytes = body.as_bytes();
    let len = bytes.len();
    let mut bindings: Vec<SecretBinding> = Vec::new();
    let mut from = 0usize;

    while let Some(rel) = body[from..].find("let") {
        let pos = from + rel;
        let after_let = pos + 3;
        let before_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
        let after_ok = after_let == len || !is_ident_byte(bytes[after_let]);
        from = after_let;
        if !(before_ok && after_ok) {
            continue;
        }

        let mut i = after_let;
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if body[i..].starts_with("mut") && (i + 3 == len || !is_ident_byte(bytes[i + 3])) {
            i += 3;
            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
        }

        let name_start = i;
        while i < len && is_ident_byte(bytes[i]) {
            i += 1;
        }
        let name = &body[name_start..i];
        if name.is_empty() || name == "_" {
            continue;
        }

        let mut depth = 0usize;
        let mut eq_pos = None;
        while i < len {
            match bytes[i] {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth = depth.saturating_sub(1),
                b';' if depth == 0 => break,
                b'=' if depth == 0 => {
                    let next_is_eq_or_gt = i + 1 < len && matches!(bytes[i + 1], b'=' | b'>');
                    let prev_is_op = i > 0 && matches!(bytes[i - 1], b'!' | b'<' | b'>' | b'=');
                    if !next_is_eq_or_gt && !prev_is_op {
                        eq_pos = Some(i);
                        break;
                    }
                }
                _ => {}
            }
            i += 1;
        }

        let Some(eq_idx) = eq_pos else {
            continue;
        };

        let rhs_start = eq_idx + 1;
        let mut j = rhs_start;
        let mut rhs_depth = 0usize;
        while j < len {
            match bytes[j] {
                b'(' | b'[' | b'{' => rhs_depth += 1,
                b')' | b']' | b'}' => rhs_depth = rhs_depth.saturating_sub(1),
                b';' if rhs_depth == 0 => break,
                _ => {}
            }
            j += 1;
        }

        let rhs_compact = compact_ws(&body[rhs_start..j]);
        let binds_secret = rhs_compact.contains("compute_educational_gateway_tag(")
            || rhs_compact.contains("expected_pkce_digest")
            || bindings
                .iter()
                .any(|existing| contains_ident_token(&rhs_compact, &existing.name, false));
        let is_ct_result_or_len = rhs_compact.contains("ct_eq(")
            || rhs_compact.contains("constant_time_eq(")
            || rhs_compact.contains("ct_verify_pkce_s256_digest(")
            || rhs_compact.contains(".len(");
        if binds_secret && !is_ct_result_or_len && !bindings.iter().any(|b| b.name == name) {
            bindings.push(SecretBinding {
                name: name.to_string(),
                after_decl: (j + 1).min(len),
            });
        }
    }

    bindings
}

fn gateway_uses_short_circuit_eq(gateway_body: &str) -> bool {
    let gateway_compact = compact_ws(gateway_body);
    let secret_bindings = extract_secret_bindings(gateway_body);
    has_short_circuit_method_on_secrets(&gateway_compact, &[])
        || has_equality_op_on_ident(&gateway_compact, "expected_pkce_digest", true)
        || has_equality_op_on_call(&gateway_compact, "compute_educational_gateway_tag")
        || secret_bindings.iter().any(|binding| {
            let scope_compact = compact_ws(&gateway_body[binding.after_decl..]);
            has_equality_op_on_ident(&scope_compact, &binding.name, false)
                || has_short_circuit_method_on_secrets(&scope_compact, &[binding.name.as_str()])
        })
}

fn assert_gateway_anti_shortcut_invariants(gateway_body: &str) {
    assert!(
        !gateway_uses_short_circuit_eq(gateway_body),
        "verify_gateway_packet يجب ألا تستخدم مقارنة قصيرة الدائرة (`==` أو `!=` أو `.eq()` أو `PartialEq::eq` أو `.all()` أو `.any()`) على وسم MAC أو بصمة PKCE"
    );

    let gateway_compact = compact_ws(gateway_body);
    let ct_eq_calls = count_call_occurrences(&gateway_compact, "ct_eq")
        + count_call_occurrences(&gateway_compact, "constant_time_eq");
    let pkce_ct_calls = count_call_occurrences(&gateway_compact, "ct_verify_pkce_s256_digest");
    assert!(
        ct_eq_calls >= 1 && (ct_eq_calls >= 2 || pkce_ct_calls >= 1),
        "verify_gateway_packet يجب أن تتحقّق من وسم MAC عبر `ct_eq` أو `SecretBuf::constant_time_eq` ومن بصمة PKCE عبر `ct_eq` أو `SecretBuf::constant_time_eq` أو `ct_verify_pkce_s256_digest`"
    );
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

    // 3ب) SecretBuf::drop: منع .fill( و panicking() وإلزام استدعاء zeroize_bytes(
    let drop_body = extract_secret_buf_drop_body(&lib_code)
        .expect("تعذّر العثور على الدالة SecretBuf::drop في src/lib.rs");
    let drop_compact = compact_ws(&drop_body);
    assert!(
        !drop_compact.contains(".fill("),
        "SecretBuf::drop يجب ألا تستخدم `.fill(0)` القابل للحذف بتحسين Dead Store Elimination"
    );
    assert!(
        !drop_compact.contains("panicking("),
        "SecretBuf::drop يجب ألا تُقيَّد بشرط `panicking()` بل تصفّر الذاكرة دائمًا حتى أثناء فك المكدس"
    );
    assert!(
        count_call_occurrences(&drop_compact, "zeroize_bytes") >= 1,
        "SecretBuf::drop يجب أن تستدعي `zeroize_bytes(` لتصفير بايتات السر عند الهدم"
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

    // 5) verify_gateway_packet في src/milestone.rs: إلزام المقارنة ثابتة الزمن لوسم MAC وبصمة PKCE
    let milestone_raw = fs::read_to_string(manifest_dir.join("src/milestone.rs"))
        .expect("قراءة src/milestone.rs للفحص البنيوي");
    let milestone_code = strip_cfg_test_blocks(&strip_comments_and_literals(&milestone_raw));
    let gateway_body = extract_fn_body(&milestone_code, "verify_gateway_packet")
        .expect("تعذّر العثور على الدالة verify_gateway_packet في src/milestone.rs");
    assert_gateway_anti_shortcut_invariants(&gateway_body);
}

#[test]
fn tlv_differential_matches_reference_oracle() {
    assert_fuzz_parse_tlv_matches_reference_oracle();
}

#[test]
fn anti_shortcut_invariants_hold() {
    assert_anti_shortcut_invariants();
}

#[test]
fn gateway_anti_shortcut_guard_handles_field_access_and_declaration_scope() {
    // 1) آمن: الوصول إلى حقل البنية `rec.tag == TAG_MAC` و `TAG_MAC == rec.tag` و `rec.tag.eq(&TAG_MAC)`
    //    مع ربط محلي `let tag = compute_educational_gateway_tag(...)` ومقارنة الأسرار بـ `ct_eq`.
    let safe_field_access = r#"
        for rec in records {
            if rec.tag == TAG_MAC || TAG_MAC == rec.tag || rec.tag.eq(&TAG_MAC) {
                mac = Some(rec.value);
            }
        }
        let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
        let other = rec.tag;
        if other == TAG_MAC {
            return Err(GatewayError::UnknownTag(other));
        }
        if !ct_eq(&tag, mac) {
            return Err(GatewayError::AuthenticationFailed);
        }
        if !ct_eq(pkce, policy.expected_pkce_digest) {
            return Err(GatewayError::PkceMismatch);
        }
    "#;
    assert!(
        !gateway_uses_short_circuit_eq(safe_field_access),
        "struct field access rec.tag must not falsely trigger on local binding `let tag = ...`"
    );
    assert_gateway_anti_shortcut_invariants(safe_field_access);

    // 2) آمن: إعادة استخدام اسم المعرّف قبل التصريح السري (`if tag == TAG_MAC` قبل `let tag = ...`).
    let safe_pre_declaration = r#"
        let tag = rec.tag;
        if tag == TAG_MAC || tag.eq(&TAG_MAC) {
            mac = Some(rec.value);
        }
        let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
        if !ct_eq(&tag, mac) {
            return Err(GatewayError::AuthenticationFailed);
        }
        if !ct_eq(pkce, policy.expected_pkce_digest) {
            return Err(GatewayError::PkceMismatch);
        }
    "#;
    assert!(
        !gateway_uses_short_circuit_eq(safe_pre_declaration),
        "pre-declaration comparisons on an unrelated `tag` must not falsely trigger"
    );
    assert_gateway_anti_shortcut_invariants(safe_pre_declaration);

    // 3) غير آمن: مقارنات قصيرة الدائرة على الربط السري أو على `policy.expected_pkce_digest`.
    let unsafe_cases = [
        (
            "tag == mac",
            r#"
                let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
                if tag == mac { return Ok(req); }
            "#,
        ),
        (
            "mac != tag",
            r#"
                let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
                if mac != tag { return Err(GatewayError::AuthenticationFailed); }
            "#,
        ),
        (
            "tag.eq(mac)",
            r#"
                let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
                if !tag.eq(mac) { return Err(GatewayError::AuthenticationFailed); }
            "#,
        ),
        (
            "PartialEq::eq(&tag, &mac)",
            r#"
                let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
                if !PartialEq::eq(&tag, &mac) { return Err(GatewayError::AuthenticationFailed); }
            "#,
        ),
        (
            "policy.expected_pkce_digest == pkce",
            r#"
                let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
                if !ct_eq(&tag, mac) { return Err(GatewayError::AuthenticationFailed); }
                if policy.expected_pkce_digest == pkce { return Ok(req); }
            "#,
        ),
        (
            "pkce != policy.expected_pkce_digest",
            r#"
                let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
                if !ct_eq(&tag, mac) { return Err(GatewayError::AuthenticationFailed); }
                if pkce != policy.expected_pkce_digest { return Err(GatewayError::PkceMismatch); }
            "#,
        ),
    ];
    for (label, snippet) in unsafe_cases {
        assert!(
            gateway_uses_short_circuit_eq(snippet),
            "unsafe shortcut snippet `{label}` must be rejected by the anti-shortcut guard"
        );
    }

    // 4) تطبيق الحارس على جسم `verify_gateway_packet` الفعلي في `src/milestone.rs`.
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let milestone_raw = fs::read_to_string(manifest_dir.join("src/milestone.rs"))
        .expect("قراءة src/milestone.rs للفحص البنيوي");
    let milestone_code = strip_cfg_test_blocks(&strip_comments_and_literals(&milestone_raw));
    let gateway_body = extract_fn_body(&milestone_code, "verify_gateway_packet")
        .expect("تعذّر العثور على الدالة verify_gateway_packet في src/milestone.rs");
    assert_gateway_anti_shortcut_invariants(&gateway_body);
}
