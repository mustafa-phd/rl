//! اختبارات تكامل وتدقيق بنيوي وفك مكدس للمستوى 11 (`ex-11-hardening`):
//! 1. فحص بنيوي لدالة `verify_pinned_fingerprint`: منع المقارنة قصيرة الدائرة (`==` / `!=` على
//!    شرائح الإدخال، `.eq(`، `PartialEq::eq`، `.all(`، `.any(`، والخروج المبكر داخل حلقات البايتات)
//!    مع السماح بفحص الطول الابتدائي (`.len()`) وإلزام التراكم البتّي (`^` و `|`) مع `black_box`.
//! 2. فحص بنيوي لدالة `array_index_mask_nospec`: منع أي تفرّع شرطي (`if` / `match`) وإلزام
//!    العمليات البتّية مع `black_box`.
//! 3. فحص بنيوي لدالة `SecretBuf::drop`: منع حراس `panicking(` ومنع `.fill(0)` المجردة دون
//!    حواجز منع حذف الكتابة الميتة (`DSE`)، وإلزام وجود `black_box` و `compiler_fence`.
//! 4. اختبار فك المكدس عند الذعر (`catch_unwind` + `AssertUnwindSafe`) للتحقق من أن `SecretBuf`
//!    يصفّر الشريحة الخلفية بالكامل حتى أثناء `panic unwind`.
//! 5. فحص بنيوي لدالة `lookup_policy_flag` في `src/milestone.rs`: إلزام التقييد ضد `Spectre v1`
//!    (`spectre_safe_get` أو `spectre_safe_get_with_mask` أو `array_index_mask_nospec` مع قناع `&`)
//!    ومنع `.get(` المجردة أو الفهرسة المباشرة غير المقنَّعة.
//! 6. فحص بنيوي لدالة `dispatch_with_secret` في `src/milestone.rs`: إلزام تغليف `ephemeral_token`
//!    داخل `SecretBuf` والتحقق بزمن ثابت (`verify_pinned_fingerprint` أو تراكم بتّي مع `black_box`)
//!    ومنع المقارنات قصيرة الدائرة والخروج المبكر داخل الحلقات.

#![forbid(unsafe_code)]

use ex_11_hardening::SecretBuf;
use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;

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

        // نص خام r"..." أو r#"..."# أو br#"..."# أو cr#"..."#
        let prev_is_ident = i > 0 && is_ident_byte(bytes[i - 1]);
        if !prev_is_ident {
            let raw_prefix = if bytes[i] == b'r' {
                Some(i + 1)
            } else if i + 1 < len && matches!(bytes[i], b'b' | b'c') && bytes[i + 1] == b'r' {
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

        // نص عادي "..." أو بايتات b"..." أو نص C c"..."
        let str_start = if bytes[i] == b'"' {
            Some(i + 1)
        } else if !prev_is_ident
            && i + 1 < len
            && matches!(bytes[i], b'b' | b'c')
            && bytes[i + 1] == b'"'
        {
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

        // حرف مفرد 'x' أو '\n' أو b'x' (دون مسّ مدد الصلاحية مثل 'a أو '_)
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
                if j < len {
                    j += 1;
                }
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

/// يستخرج أسماء معاملات دالة وجسمها من مصدر مُجرَّد من التعليقات وكتل الاختبار.
fn extract_fn_params_and_body(source: &str, fn_name: &str) -> Option<(Vec<String>, String)> {
    let bytes = source.as_bytes();
    let needle = format!("fn {fn_name}");
    let mut search_from = 0usize;

    while let Some(rel_pos) = source[search_from..].find(&needle) {
        let pos = search_from + rel_pos;
        let before_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
        let after_idx = pos + needle.len();
        let after_ok = after_idx == bytes.len() || !is_ident_byte(bytes[after_idx]);

        if before_ok && after_ok {
            let open_paren = source[after_idx..].find('(').map(|off| after_idx + off)?;
            let mut paren_depth = 0usize;
            let mut close_paren = None;
            for (rel_i, ch) in source[open_paren..].char_indices() {
                match ch {
                    '(' => paren_depth += 1,
                    ')' => {
                        paren_depth -= 1;
                        if paren_depth == 0 {
                            close_paren = Some(open_paren + rel_i);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let close_paren = close_paren?;
            let params_src = &source[open_paren + 1..close_paren];
            let mut params = Vec::new();
            let mut seg_start = 0usize;
            let mut depth = 0usize;
            for (idx, ch) in params_src.char_indices() {
                match ch {
                    '(' | '[' | '<' | '{' => depth += 1,
                    ')' | ']' | '>' | '}' => depth = depth.saturating_sub(1),
                    ',' if depth == 0 => {
                        if let Some(name) = parse_param_ident(&params_src[seg_start..idx]) {
                            params.push(name);
                        }
                        seg_start = idx + 1;
                    }
                    _ => {}
                }
            }
            if let Some(name) = parse_param_ident(&params_src[seg_start..]) {
                params.push(name);
            }

            let open_brace = source[close_paren..]
                .find('{')
                .map(|off| close_paren + off)?;
            let mut brace_depth = 0usize;
            for (rel_i, ch) in source[open_brace..].char_indices() {
                match ch {
                    '{' => brace_depth += 1,
                    '}' => {
                        brace_depth -= 1;
                        if brace_depth == 0 {
                            return Some((
                                params,
                                source[open_brace + 1..open_brace + rel_i].to_string(),
                            ));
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

fn parse_param_ident(segment: &str) -> Option<String> {
    let before_colon = segment.split(':').next()?.trim();
    let stripped = before_colon
        .strip_prefix("mut")
        .filter(|rest| rest.starts_with(char::is_whitespace))
        .map_or(before_colon, str::trim);
    if !stripped.is_empty() && stripped != "_" && stripped.bytes().all(is_ident_byte) {
        Some(stripped.to_string())
    } else {
        None
    }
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
                        return extract_fn_params_and_body(impl_body, "drop").map(|(_, body)| body);
                    }
                }
                _ => {}
            }
        }
        return None;
    }

    None
}

/// يفحص وجود كلمة مفتاحية مستقلة (مثل `if` أو `match` أو `return`) ليست جزءًا من معرّف أطول.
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

fn strip_slice_suffixes(mut tail: &str) -> &str {
    loop {
        if let Some(rest) = tail.strip_prefix(".as_slice()") {
            tail = rest;
        } else if let Some(rest) = tail.strip_prefix(".as_bytes()") {
            tail = rest;
        } else if let Some(rest) = tail.strip_prefix(".as_ref()") {
            tail = rest;
        } else if tail.starts_with('[') {
            let mut depth = 0usize;
            let mut end_idx = None;
            for (i, ch) in tail.char_indices() {
                match ch {
                    '[' => depth += 1,
                    ']' => {
                        depth -= 1;
                        if depth == 0 {
                            end_idx = Some(i + 1);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(end) = end_idx {
                tail = &tail[end..];
            } else {
                return tail;
            }
        } else {
            return tail;
        }
    }
}

fn preceded_by_eq_op(compact: &str, mut pos: usize) -> bool {
    let bytes = compact.as_bytes();
    while pos > 0 {
        let b = bytes[pos - 1];
        if is_ident_byte(b) || b == b':' || b == b'.' {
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

/// يكشف استخدام `==` أو `!=` مباشرةً على شريحة إدخال (مع استثناء فحوصات `.len()`).
fn has_equality_op_on_ident(compact: &str, ident: &str) -> bool {
    let bytes = compact.as_bytes();
    let mut from = 0usize;

    while let Some(rel) = compact[from..].find(ident) {
        let pos = from + rel;
        let after = pos + ident.len();
        let before_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
        let after_ok = after == bytes.len() || !is_ident_byte(bytes[after]);

        if before_ok && after_ok && !compact[after..].starts_with(".len(") {
            let tail = strip_slice_suffixes(&compact[after..]);
            if tail.starts_with("==") || tail.starts_with("!=") {
                return true;
            }
            if preceded_by_eq_op(compact, pos) {
                return true;
            }
        }
        from = after;
    }

    false
}

/// يكشف وجود خروج مبكر (`return` أو `break`) داخل أي حلقة (`for` أو `while` أو `loop`).
/// يسمح بفحص الطول الابتدائي خارج الحلقات مثل `if expected.len() != received.len() { return false; }`.
fn has_loop_early_exit(body: &str) -> bool {
    let bytes = body.as_bytes();
    let len = bytes.len();

    for keyword in ["for", "while", "loop"] {
        let mut from = 0usize;
        while let Some(rel) = body[from..].find(keyword) {
            let pos = from + rel;
            let after = pos + keyword.len();
            let before_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
            let after_ok = after == len || !is_ident_byte(bytes[after]);
            from = after;
            if !(before_ok && after_ok) {
                continue;
            }

            // اعثر على قوس `{` الافتتاحي لجسم الحلقة عند عمق أقواس صفر
            let mut paren_depth = 0usize;
            let mut bracket_depth = 0usize;
            let mut open_brace = None;
            for (rel_i, ch) in body[after..].char_indices() {
                match ch {
                    '(' => paren_depth += 1,
                    ')' => paren_depth = paren_depth.saturating_sub(1),
                    '[' => bracket_depth += 1,
                    ']' => bracket_depth = bracket_depth.saturating_sub(1),
                    '{' if paren_depth == 0 && bracket_depth == 0 => {
                        open_brace = Some(after + rel_i);
                        break;
                    }
                    ';' if paren_depth == 0 && bracket_depth == 0 => break,
                    _ => {}
                }
            }

            if let Some(open) = open_brace {
                let mut brace_depth = 0usize;
                for (rel_i, ch) in body[open..].char_indices() {
                    match ch {
                        '{' => brace_depth += 1,
                        '}' => {
                            brace_depth -= 1;
                            if brace_depth == 0 {
                                let loop_body = &body[open + 1..open + rel_i];
                                if contains_keyword_token(loop_body, "return")
                                    || contains_keyword_token(loop_body, "break")
                                {
                                    return true;
                                }
                                break;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    false
}

/// يكشف وجود معامل `AND` البتّي الثنائي (`&`) مع استبعاد `&&` والمراجع الأحادية مثل `&slice`.
fn contains_bitwise_and(body: &str) -> bool {
    let bytes = body.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b != b'&' {
            continue;
        }
        let prev_is_amp = i > 0 && bytes[i - 1] == b'&';
        let next_is_amp = i + 1 < bytes.len() && bytes[i + 1] == b'&';
        if prev_is_amp || next_is_amp {
            continue;
        }
        let prev_non_ws = bytes[..i]
            .iter()
            .rev()
            .copied()
            .find(|c| !c.is_ascii_whitespace());
        if prev_non_ws.is_some_and(|c| is_ident_byte(c) || c == b')' || c == b']') {
            return true;
        }
    }
    false
}

/// يكشف الفهرسة المباشرة غير المقنَّعة مثل `policy_table[index]` داخل نص مضغوط المسافات.
fn has_direct_unmasked_slice_index(compact: &str, slice_ident: &str, index_ident: &str) -> bool {
    let bytes = compact.as_bytes();
    let mut from = 0usize;

    while let Some(rel) = compact[from..].find(slice_ident) {
        let pos = from + rel;
        let after = pos + slice_ident.len();
        let before_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
        let after_ok = after == bytes.len() || !is_ident_byte(bytes[after]);
        from = after;

        if !(before_ok && after_ok) || !compact[after..].starts_with('[') {
            continue;
        }

        let bracket_tail = &compact[after..];
        let mut depth = 0usize;
        for (rel_i, ch) in bracket_tail.char_indices() {
            match ch {
                '[' => depth += 1,
                ']' => {
                    depth -= 1;
                    if depth == 0 {
                        let inner = &bracket_tail[1..rel_i];
                        if inner == index_ident {
                            return true;
                        }
                        break;
                    }
                }
                _ => {}
            }
        }
    }

    false
}

/// يتحقق من تمرير المعرّف المطلوب (مثل `ephemeral_token`) داخل استدعاء `SecretBuf::new(...)`.
fn secret_buf_wraps_ident(compact: &str, ident: &str) -> bool {
    let needle = "SecretBuf::new(";
    let mut from = 0usize;

    while let Some(rel) = compact[from..].find(needle) {
        let args_start = from + rel + needle.len();
        let mut depth = 1usize;
        let mut args_end = None;
        for (rel_i, ch) in compact[args_start..].char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        args_end = Some(args_start + rel_i);
                        break;
                    }
                }
                _ => {}
            }
        }
        if let Some(end) = args_end {
            let args = &compact[args_start..end];
            if contains_keyword_token(args, ident) {
                return true;
            }
            from = end + 1;
        } else {
            break;
        }
    }

    false
}

fn load_production_source(rel_path: &str) -> String {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let raw = fs::read_to_string(manifest_dir.join(rel_path))
        .unwrap_or_else(|e| panic!("قراءة {rel_path} للفحص البنيوي: {e}"));
    strip_cfg_test_blocks(&strip_comments_and_literals(&raw))
}

fn load_production_lib_source() -> String {
    load_production_source("src/lib.rs")
}

fn load_production_milestone_source() -> String {
    load_production_source("src/milestone.rs")
}

#[test]
fn verify_pinned_fingerprint_enforces_constant_time_structure() {
    let lib_code = load_production_lib_source();
    let (params, body) = extract_fn_params_and_body(&lib_code, "verify_pinned_fingerprint")
        .expect("تعذّر العثور على الدالة verify_pinned_fingerprint في src/lib.rs");
    let compact = compact_ws(&body);

    let direct_slice_eq = params
        .iter()
        .any(|param| has_equality_op_on_ident(&compact, param));
    assert!(
        !direct_slice_eq
            && !compact.contains(".eq(")
            && !compact.contains("PartialEq::eq")
            && !compact.contains(".all(")
            && !compact.contains(".any("),
        "verify_pinned_fingerprint يجب ألا تستخدم مقارنة قصيرة الدائرة مثل `expected == received` أو `!=` على شرائح الإدخال أو `.eq()` أو `PartialEq::eq` أو `.all()` أو `.any()` (يُسمح فقط بفحص الطول الابتدائي `.len()`)"
    );
    assert!(
        !has_loop_early_exit(&body),
        "verify_pinned_fingerprint يجب ألا تحتوي على خروج مبكر (`return` أو `break`) داخل حلقة مقارنة البايتات"
    );
    assert!(
        body.contains('^') && body.contains('|') && body.contains("black_box"),
        "verify_pinned_fingerprint يجب أن تستخدم تراكمًا بتّيًا (`^` و `|`) مع `black_box` عبر جميع البايتات"
    );
}

#[test]
fn array_index_mask_nospec_enforces_branchless_structure() {
    let lib_code = load_production_lib_source();
    let (_, body) = extract_fn_params_and_body(&lib_code, "array_index_mask_nospec")
        .expect("تعذّر العثور على الدالة array_index_mask_nospec في src/lib.rs");

    assert!(
        !contains_keyword_token(&body, "if") && !contains_keyword_token(&body, "match"),
        "array_index_mask_nospec يجب أن تكون خالية تمامًا من التفرّع الشرطي (`if` أو `match`)"
    );
    let has_bitwise_ops = body.contains('|')
        || body.contains('&')
        || body.contains('^')
        || body.contains(">>")
        || body.contains("<<");
    assert!(
        has_bitwise_ops && body.contains("black_box"),
        "array_index_mask_nospec يجب أن تستخدم عمليات بتّية مع حاجز اعتمادية البيانات `black_box`"
    );
}

#[test]
fn secret_buf_drop_enforces_dse_barriers_without_panicking_guard() {
    let lib_code = load_production_lib_source();
    let drop_body = extract_secret_buf_drop_body(&lib_code)
        .expect("تعذّر العثور على الدالة SecretBuf::drop في src/lib.rs");
    let drop_compact = compact_ws(&drop_body);

    assert!(
        !drop_compact.contains("panicking("),
        "SecretBuf::drop يجب ألا تُقيَّد بشرط `panicking()` بل تصفّر الذاكرة دائمًا حتى أثناء فك المكدس"
    );
    let has_dse_barriers = drop_body.contains("black_box") && drop_body.contains("compiler_fence");
    assert!(
        !(drop_compact.contains(".fill(0)") && !has_dse_barriers),
        "SecretBuf::drop يجب ألا تكتفي بـ `.fill(0)` المجردة القابلة للحذف بتحسين Dead Store Elimination دون حواجز `black_box` و `compiler_fence`"
    );
    assert!(
        has_dse_barriers,
        "SecretBuf::drop يجب أن تستخدم حاجزَي `black_box` و `compiler_fence` لمنع حذف الكتابة الميتة (DSE) تحت `#![forbid(unsafe_code)]`"
    );
}

#[test]
fn secret_buf_zeroizes_backing_slice_on_panic_unwind() {
    let mut backing = [0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE];
    let unwind_result = catch_unwind(AssertUnwindSafe(|| {
        let secret = SecretBuf::new(&mut backing);
        assert_eq!(
            secret.as_bytes(),
            &[0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE]
        );
        panic!("فك مكدس متعمّد للتحقق من تصفير SecretBuf أثناء الذعر");
    }));

    assert!(
        unwind_result.is_err(),
        "يجب أن يلتقط catch_unwind حالة الذعر المتعمّدة"
    );
    assert_eq!(
        backing, [0u8; 8],
        "SecretBuf::drop يجب أن تصفّر الشريحة الخلفية بالكامل حتى أثناء فك المكدس (panic unwind)"
    );
}

#[test]
fn milestone_lookup_policy_flag_enforces_spectre_masking_structure() {
    let milestone_code = load_production_milestone_source();
    let (params, body) = extract_fn_params_and_body(&milestone_code, "lookup_policy_flag")
        .expect("تعذّر العثور على الدالة lookup_policy_flag في src/milestone.rs");
    let compact = compact_ws(&body);

    assert!(
        !compact.contains(".get("),
        "lookup_policy_flag في src/milestone.rs يجب ألا تستخدم `.get()` المجردة بل القراءة المقنّعة ضد Spectre v1"
    );

    let uses_spectre_helper = contains_keyword_token(&body, "spectre_safe_get")
        || contains_keyword_token(&body, "spectre_safe_get_with_mask");
    let uses_mask_nospec = contains_keyword_token(&body, "array_index_mask_nospec");

    let direct_unmasked_index =
        params
            .first()
            .zip(params.get(1))
            .is_some_and(|(table_param, index_param)| {
                has_direct_unmasked_slice_index(&compact, table_param, index_param)
            });
    assert!(
        !direct_unmasked_index,
        "lookup_policy_flag في src/milestone.rs يجب ألا تفهرس شريحة السياسة مباشرةً دون تطبيق قناع Spectre v1"
    );

    assert!(
        uses_spectre_helper || (uses_mask_nospec && contains_bitwise_and(&body)),
        "lookup_policy_flag في src/milestone.rs يجب أن تستخدم `spectre_safe_get` أو `spectre_safe_get_with_mask` أو `array_index_mask_nospec` مع قناع `&` البتّي"
    );
}

#[test]
fn milestone_dispatch_with_secret_enforces_secret_buf_and_constant_time_structure() {
    let milestone_code = load_production_milestone_source();
    let (params, body) = extract_fn_params_and_body(&milestone_code, "dispatch_with_secret")
        .expect("تعذّر العثور على الدالة dispatch_with_secret في src/milestone.rs");
    let compact = compact_ws(&body);

    let wraps_ephemeral_in_secret_buf = params
        .get(1)
        .is_some_and(|ephemeral_param| secret_buf_wraps_ident(&compact, ephemeral_param));
    assert!(
        wraps_ephemeral_in_secret_buf,
        "dispatch_with_secret في src/milestone.rs يجب أن تغلّف رمز التفويض العابر (`ephemeral_token`) داخل `SecretBuf::new(...)` لضمان تصفيره حتميًا عند الخروج"
    );

    let token_params = params.iter().take(2);
    let direct_token_eq = token_params
        .into_iter()
        .any(|param| has_equality_op_on_ident(&compact, param))
        || compact.contains(".as_bytes()==")
        || compact.contains(".as_bytes()!=");
    assert!(
        !direct_token_eq
            && !compact.contains(".eq(")
            && !compact.contains("PartialEq::eq")
            && !compact.contains(".all(")
            && !compact.contains(".any("),
        "dispatch_with_secret في src/milestone.rs يجب ألا تستخدم مقارنة قصيرة الدائرة (`==` أو `!=` أو `.eq()` أو `PartialEq::eq` أو `.all()` أو `.any()`) على معاملات الرمز"
    );

    assert!(
        !has_loop_early_exit(&body),
        "dispatch_with_secret في src/milestone.rs يجب ألا تحتوي على خروج مبكر (`return` أو `break`) داخل حلقة مقارنة الرمز"
    );

    let uses_ct_helper = contains_keyword_token(&body, "verify_pinned_fingerprint");
    let uses_inline_ct =
        body.contains('^') && body.contains('|') && contains_keyword_token(&body, "black_box");
    assert!(
        uses_ct_helper || uses_inline_ct,
        "dispatch_with_secret في src/milestone.rs يجب أن تتحقق من الرمز بزمن ثابت عبر `verify_pinned_fingerprint` أو عبر تراكم بتّي (`^` و `|`) مع `black_box`"
    );
}
