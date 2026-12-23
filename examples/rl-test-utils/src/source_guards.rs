//! محرك فحص بنية الشيفرة المصدرية المشترك المقاوم للتحايل (بصفر تبعيات خارجية وتحت `#![forbid(unsafe_code)]`).
//!
//! يجمع هذا المحرك بين:
//! - حجب التعليقات (السطرية والكتلية المتداخلة) والقيم الحرفية النصية والمحرفية
//!   مع الحفاظ الدقيق على عدد الأسطر وإزاحات البايتات (`len` متطابق 1:1).
//! - تجريد عناصر `#[cfg(test)]` *بعد* الحجب حتى لا تُستخدم تعليقات أو نصوص متعدّدة الأسطر
//!   تحوي `#[cfg(test)]` لإخفاء كتل `unsafe` أو شيفرة الإنتاج.
//! - استخراج *جميع* أجسام الدوال المطابقة `fn <name>` مع تتبّع عمق `()` و`[]` حتى لا تكسر
//!   الفواصل المنقوطة داخل توقيعات المصفوفات `[T; N]` عملية الاستخراج.
//! - التحقق من تعبيرات الاستدعاء الحقيقية (`<callee>(` أو `<callee>::<...>(`) بدل مطابقة
//!   المعرّفات العارية.

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn push_masked(out: &mut String, slice: &[u8]) {
    for &b in slice {
        out.push(if b == b'\n' { '\n' } else { ' ' });
    }
}

/// يزيل تعليقات Rust (`//...` و`/* ... */` المتداخلة) ويحجب جميع القيم النصية والمحرفية
/// (`"..."` و`r#"..."#` و`b"..."` و`br#"..."#` و`c"..."` و`cr#"..."#` و`'x'` و`b'x'`)
/// بمسافات مع الحفاظ على مدد الصلاحية (`'a` و`'_`) وفواصل الأسطر وطول البايتات بالضبط.
#[must_use]
pub fn strip_comments_and_literals(src: &str) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;

    while i < len {
        // تعليق سطري `//`
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            let start = i;
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            push_masked(&mut out, &bytes[start..i]);
            if i < len {
                out.push('\n');
                i += 1;
            }
            continue;
        }

        // تعليق كتلي متداخل `/* ... */`
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            let start = i;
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
                    i += 1;
                }
            }
            push_masked(&mut out, &bytes[start..i]);
            continue;
        }

        let prev_is_ident = i > 0 && is_ident_byte(bytes[i - 1]);

        // سلسلة نصية خام `r"..."` أو `r#"..."#` أو `br#"..."#` أو `cr#"..."#`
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
                        j += 1;
                    }
                    push_masked(&mut out, &bytes[i..j]);
                    i = j;
                    continue;
                }
            }
        }

        // سلسلة نصية عادية `"..."` أو بايتات `b"..."` أو نص C `c"..."`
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
            while j < len {
                if bytes[j] == b'\\' {
                    j = (j + 2).min(len);
                    continue;
                }
                if bytes[j] == b'"' {
                    j += 1;
                    break;
                }
                j += 1;
            }
            push_masked(&mut out, &bytes[i..j]);
            i = j;
            continue;
        }

        // ثابت محرف `'x'` أو `'\n'` أو بايت `b'x'` (مع الإبقاء على مدد الصلاحية `'a` و`'_`)
        let char_quote = if bytes[i] == b'\'' {
            Some((i, false))
        } else if !prev_is_ident && i + 1 < len && bytes[i] == b'b' && bytes[i + 1] == b'\'' {
            Some((i + 1, true))
        } else {
            None
        };
        if let Some((q, is_byte)) = char_quote {
            if q + 1 < len && bytes[q + 1] == b'\\' {
                let mut j = q + 2;
                if j < len {
                    j += 1;
                }
                while j < len && bytes[j] != b'\'' && bytes[j] != b'\n' {
                    j += 1;
                }
                if j < len && bytes[j] == b'\'' {
                    push_masked(&mut out, &bytes[i..=j]);
                    i = j + 1;
                    continue;
                }
            } else if q + 1 < len {
                let ch = src[q + 1..].chars().next().expect("valid UTF-8 boundary");
                let end_q = q + 1 + ch.len_utf8();
                let valid_kind = !is_byte || ch.is_ascii();
                if valid_kind && ch != '\n' && ch != '\'' && end_q < len && bytes[end_q] == b'\'' {
                    push_masked(&mut out, &bytes[i..=end_q]);
                    i = end_q + 1;
                    continue;
                }
            }
        }

        let ch = src[i..].chars().next().expect("valid UTF-8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn find_matching_brace(src: &str, open_pos: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (offset, ch) in src[open_pos..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(open_pos + offset);
                }
            }
            _ => {}
        }
    }
    None
}

fn match_cfg_test_attr(src: &str, start: usize) -> Option<usize> {
    let bytes = src.as_bytes();
    let mut i = start;
    if bytes.get(i) != Some(&b'#') {
        return None;
    }
    i += 1;
    i = skip_ws(bytes, i);
    if bytes.get(i) != Some(&b'[') {
        return None;
    }
    i += 1;
    i = skip_ws(bytes, i);
    if !src[i..].starts_with("cfg") {
        return None;
    }
    i += 3;
    if i < bytes.len() && is_ident_byte(bytes[i]) {
        return None;
    }
    i = skip_ws(bytes, i);
    if bytes.get(i) != Some(&b'(') {
        return None;
    }
    i += 1;
    i = skip_ws(bytes, i);
    if !src[i..].starts_with("test") {
        return None;
    }
    i += 4;
    if i < bytes.len() && is_ident_byte(bytes[i]) {
        return None;
    }
    i = skip_ws(bytes, i);
    if bytes.get(i) != Some(&b')') {
        return None;
    }
    i += 1;
    i = skip_ws(bytes, i);
    if bytes.get(i) != Some(&b']') {
        return None;
    }
    Some(i + 1)
}

fn skip_annotated_item(src: &str, mut i: usize) -> usize {
    let bytes = src.as_bytes();
    // تخطّي أي سمات إضافية لاحقة على نفس العنصر (`#[allow(...)]` ونحوها)
    loop {
        i = skip_ws(bytes, i);
        if bytes.get(i) == Some(&b'#') {
            let mut j = skip_ws(bytes, i + 1);
            if bytes.get(j) == Some(&b'[') {
                let mut depth = 0usize;
                while j < bytes.len() {
                    match bytes[j] {
                        b'[' => depth += 1,
                        b']' => {
                            depth -= 1;
                            if depth == 0 {
                                i = j + 1;
                                break;
                            }
                        }
                        _ => {}
                    }
                    j += 1;
                }
                continue;
            }
        }
        break;
    }

    // تخطّي العنصر حتى `;` على العمق 0 أو حتى نهاية الكتلة `{ ... }` المتوازنة
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => paren_depth += 1,
            b')' => paren_depth = paren_depth.saturating_sub(1),
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b';' if paren_depth == 0 && bracket_depth == 0 => {
                return i + 1;
            }
            b'{' if paren_depth == 0 && bracket_depth == 0 => {
                if let Some(end_brace) = find_matching_brace(src, i) {
                    let after = skip_ws(bytes, end_brace + 1);
                    if bytes.get(after) == Some(&b';') {
                        return after + 1;
                    }
                    return end_brace + 1;
                }
                return bytes.len();
            }
            _ => {}
        }
        i += 1;
    }
    bytes.len()
}

/// يحجب جميع العناصر الموسومة بـ `#[cfg(test)]` داخل شيفرة محجوبة التعليقات والنصوص مسبقًا،
/// مع الحفاظ الدقيق على عدد الأسطر وإزاحات البايتات.
#[must_use]
pub fn strip_cfg_test_items(masked: &str) -> String {
    let bytes = masked.as_bytes();
    let mut out = String::with_capacity(masked.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'#'
            && let Some(after_attr) = match_cfg_test_attr(masked, i)
        {
            let end = skip_annotated_item(masked, after_attr);
            push_masked(&mut out, &bytes[i..end]);
            i = end;
            continue;
        }
        let ch = masked[i..].chars().next().expect("valid UTF-8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

/// يحجب التعليقات والقيم النصية والمحرفية أولًا ثم يحجب عناصر `#[cfg(test)]`،
/// مع الحفاظ الدقيق على عدد الأسطر وإزاحات البايتات (`len` مساوٍ للمصدر الأصلي).
#[must_use]
pub fn production_source(raw_src: &str) -> String {
    let masked = strip_comments_and_literals(raw_src);
    strip_cfg_test_items(&masked)
}

/// يضغط المسافات المتتالية إلى مسافة واحدة ويزيل المسافات المحيطة بـ `(`, `)`, `;` لتوحيد المطابقة.
#[must_use]
pub fn compact_tokens(code: &str) -> String {
    let mut out = String::with_capacity(code.len());
    let mut prev_space = false;
    for ch in code.chars() {
        if ch.is_whitespace() {
            if !prev_space && !out.is_empty() {
                out.push(' ');
                prev_space = true;
            }
        } else {
            if matches!(ch, '(' | ')' | ';') && out.ends_with(' ') {
                out.pop();
            }
            out.push(ch);
            prev_space = matches!(ch, '(');
        }
    }
    out
}

/// يستخرج *جميع* أجسام الدوال المطابقة `fn <fn_name>(...) { ... }` بمطابقة أقواس متوازنة
/// من شيفرة محجوبة التعليقات والنصوص، مع تتبّع عمق `()` و`[]` حتى لا تكسر الفواصل المنقوطة
/// داخل أنواع المصفوفات `[T; N]` في التوقيع عملية الاستخراج.
#[must_use]
pub fn extract_fn_bodies<'a>(code: &'a str, fn_name: &str) -> Vec<&'a str> {
    let bytes = code.as_bytes();
    let name_bytes = fn_name.as_bytes();
    let mut bodies = Vec::new();
    let mut i = 0;

    while i < bytes.len() {
        // البحث عن الكلمة المفتاحية `fn` بحدود كلمة صالحة
        if i + 2 < bytes.len()
            && bytes[i] == b'f'
            && bytes[i + 1] == b'n'
            && bytes[i + 2].is_ascii_whitespace()
            && (i == 0 || !is_ident_byte(bytes[i - 1]))
        {
            let j = skip_ws(bytes, i + 2);

            if j + name_bytes.len() <= bytes.len() && &bytes[j..j + name_bytes.len()] == name_bytes
            {
                let after_name = j + name_bytes.len();
                let after_name_ok = after_name < bytes.len() && !is_ident_byte(bytes[after_name]);
                let k = skip_ws(bytes, after_name);

                if after_name_ok && k < bytes.len() && matches!(bytes[k], b'(' | b'<') {
                    // تقدّم حتى بداية جسم الدالة `{` على العمق 0 مع تجاهل `;` داخل `(...)` و`[...]`
                    // وتجاهل توقيعات السمات المنتهية بـ `;` على العمق 0
                    let mut sig = k;
                    let mut paren_depth = 0usize;
                    let mut bracket_depth = 0usize;
                    let mut open_brace = None;

                    while sig < bytes.len() {
                        match bytes[sig] {
                            b'(' => paren_depth += 1,
                            b')' => paren_depth = paren_depth.saturating_sub(1),
                            b'[' => bracket_depth += 1,
                            b']' => bracket_depth = bracket_depth.saturating_sub(1),
                            b'{' if paren_depth == 0 && bracket_depth == 0 => {
                                open_brace = Some(sig);
                                break;
                            }
                            b';' if paren_depth == 0 && bracket_depth == 0 => {
                                break;
                            }
                            _ => {}
                        }
                        sig += 1;
                    }

                    if let Some(start_brace) = open_brace
                        && let Some(end_brace) = find_matching_brace(code, start_brace)
                    {
                        bodies.push(&code[start_brace + 1..end_brace]);
                        i = start_brace + 1;
                        continue;
                    }
                }
            }
        }

        i += 1;
    }

    bodies
}

/// يتحقق من وجود تعبير استدعاء حقيقي `<callee>(` أو `<callee>::<...>(` داخل الشيفرة
/// (ولا يقبل المعرّفات العارية مثل `let _ = callee;` أو تعريفات الدوال `fn callee()`).
#[must_use]
pub fn contains_call(code: &str, callee: &str) -> bool {
    let bytes = code.as_bytes();
    let cbytes = callee.as_bytes();
    if cbytes.is_empty() || cbytes.len() > bytes.len() {
        return false;
    }

    let mut i = 0;
    while i + cbytes.len() <= bytes.len() {
        if &bytes[i..i + cbytes.len()] == cbytes {
            let left_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
            let right_idx = i + cbytes.len();
            let right_ok = right_idx == bytes.len() || !is_ident_byte(bytes[right_idx]);

            if left_ok && right_ok && !preceded_by_fn_keyword(bytes, i) {
                let mut j = skip_ws(bytes, right_idx);
                if j < bytes.len() && bytes[j] == b'(' {
                    return true;
                }
                if j + 1 < bytes.len() && bytes[j] == b':' && bytes[j + 1] == b':' {
                    j = skip_ws(bytes, j + 2);
                    if j < bytes.len() && bytes[j] == b'<' {
                        let mut angle_depth = 0usize;
                        while j < bytes.len() {
                            match bytes[j] {
                                b'<' => angle_depth += 1,
                                b'>' if j == 0 || bytes[j - 1] != b'-' => {
                                    angle_depth = angle_depth.saturating_sub(1);
                                    if angle_depth == 0 {
                                        j += 1;
                                        break;
                                    }
                                }
                                _ => {}
                            }
                            j += 1;
                        }
                        j = skip_ws(bytes, j);
                        if j < bytes.len() && bytes[j] == b'(' {
                            return true;
                        }
                    }
                }
            }
        }
        i += 1;
    }

    false
}

fn preceded_by_fn_keyword(bytes: &[u8], pos: usize) -> bool {
    let mut end = pos;
    while end > 0 && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    if end < 2 || &bytes[end - 2..end] != b"fn" {
        return false;
    }
    let start = end - 2;
    start == 0 || !is_ident_byte(bytes[start - 1])
}

/// يتحقق من وجود كلمة كاملة بحدود معرّف صالحة داخل النص.
#[must_use]
pub fn contains_word(haystack: &str, word: &str) -> bool {
    let bytes = haystack.as_bytes();
    let wbytes = word.as_bytes();
    if wbytes.is_empty() || wbytes.len() > bytes.len() {
        return false;
    }
    let mut i = 0;
    while i + wbytes.len() <= bytes.len() {
        if &bytes[i..i + wbytes.len()] == wbytes {
            let left_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
            let right_idx = i + wbytes.len();
            let right_ok = right_idx == bytes.len() || !is_ident_byte(bytes[right_idx]);
            if left_ok && right_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// يتحقق من أن كل كتلة `unsafe {` في شيفرة الإنتاج (بعد حجب التعليقات والنصوص ثم تجريد `#[cfg(test)]`)
/// مسبوقة مباشرةً بتعليق `// SAFETY:`.
pub fn check_safety_comments_for_unsafe_blocks(raw_src: &str) -> Result<(), String> {
    let lines: Vec<&str> = raw_src.lines().collect();
    let masked = production_source(raw_src);
    let bytes = masked.as_bytes();
    let mut i = 0;
    let mut line_idx = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'\n' {
            line_idx += 1;
            i += 1;
            continue;
        }

        if i + 6 <= bytes.len()
            && &bytes[i..i + 6] == b"unsafe"
            && (i == 0 || !is_ident_byte(bytes[i - 1]))
            && (i + 6 == bytes.len() || !is_ident_byte(bytes[i + 6]))
        {
            let j = skip_ws(bytes, i + 6);
            if j < bytes.len() && bytes[j] == b'{' {
                let mut found_safety = false;
                let mut k = line_idx;
                while k > 0 {
                    k -= 1;
                    let trimmed = lines[k].trim();
                    if trimmed.starts_with("//") {
                        if trimmed.contains("// SAFETY:") {
                            found_safety = true;
                            break;
                        }
                    } else {
                        break;
                    }
                }
                if !found_safety {
                    return Err(format!(
                        "انتهاك توثيق الأمان: كتلة `unsafe {{` في السطر {} يجب أن يسبقها تعليق `// SAFETY:` مباشرةً.",
                        line_idx + 1
                    ));
                }
            }
            i += 6;
            continue;
        }

        i += 1;
    }

    Ok(())
}

/// يتحقق من وجود سمة حقيقية `#[unsafe(link_section = "<expected_section>")]` خارج التعليقات والنصوص.
#[must_use]
pub fn has_real_unsafe_link_section(raw_src: &str, masked: &str, expected_section: &str) -> bool {
    debug_assert_eq!(raw_src.len(), masked.len());
    let expected_lit = format!("\"{expected_section}\"");
    let mut search_from = 0;

    while let Some(rel_start) = masked[search_from..].find("#[") {
        let start = search_from + rel_start;
        let Some(rel_end) = masked[start..].find(']') else {
            break;
        };
        let end = start + rel_end;
        let attr_masked = &masked[start..=end];
        let compact_attr = compact_tokens(attr_masked);
        if (compact_attr == "#[unsafe(link_section =)]"
            || compact_attr == "#[unsafe(link_section=)]")
            && let (Some(eq_off), Some(close_paren_off)) =
                (attr_masked.find('='), attr_masked.rfind(')'))
        {
            let val_raw = raw_src[start + eq_off + 1..start + close_paren_off].trim();
            if val_raw == expected_lit {
                return true;
            }
        }
        search_from = end + 1;
    }

    false
}

/// يتحقق من وجود توقيع دالة حقيقية `pub extern "<expected_abi>" fn <fn_name>` خارج التعليقات والنصوص.
#[must_use]
pub fn has_real_extern_fn(raw_src: &str, masked: &str, expected_abi: &str, fn_name: &str) -> bool {
    debug_assert_eq!(raw_src.len(), masked.len());
    let expected_lit = format!("\"{expected_abi}\"");
    let bytes = masked.as_bytes();
    let mut search_from = 0;

    while let Some(rel_pub) = masked[search_from..].find("pub") {
        let pub_pos = search_from + rel_pub;
        let after_pub = pub_pos + 3;
        let pub_before_ok = pub_pos == 0 || !is_ident_byte(bytes[pub_pos - 1]);
        let pub_after_ok = after_pub < bytes.len() && bytes[after_pub].is_ascii_whitespace();
        search_from = after_pub;
        if !(pub_before_ok && pub_after_ok) {
            continue;
        }

        let idx = skip_ws(bytes, after_pub);
        if !masked[idx..].starts_with("extern") {
            continue;
        }
        let after_extern = idx + "extern".len();
        if after_extern >= bytes.len() || !bytes[after_extern].is_ascii_whitespace() {
            continue;
        }

        let fn_pos = skip_ws(bytes, after_extern);
        if !masked[fn_pos..].starts_with("fn") {
            continue;
        }
        let after_fn = fn_pos + 2;
        if after_fn >= bytes.len() || !bytes[after_fn].is_ascii_whitespace() {
            continue;
        }

        let name_pos = skip_ws(bytes, after_fn);
        if !masked[name_pos..].starts_with(fn_name) {
            continue;
        }
        let after_name = name_pos + fn_name.len();
        if after_name < bytes.len() && is_ident_byte(bytes[after_name]) {
            continue;
        }

        let abi_raw = raw_src[after_extern..fn_pos].trim();
        if abi_raw == expected_lit {
            return true;
        }
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_comments_and_literals_preserving_offsets_lines_and_lifetimes() {
        let src = r##"
// read_volatile in line comment
/* outer /* spin_loop */ eval_seccomp_filter */
fn spoof<'a>(buf: &'a [u8], tag: &'_ str) -> &'static str {
    let _a = "read_volatile";
    let _b = r#"spin_loop"#;
    let _c = b"eval_seccomp_filter";
    let _d = br#"eval_seccomp_filter"#;
    let _e = c"xdp_filter_packet";
    let _f = cr#"xdp_filter_packet"#;
    let _g = '{';
    let _h = '}';
    let _i = b'{';
    let _j = '\'';
    let _ = (buf, tag);
    "ok"
}
"##;
        let masked = strip_comments_and_literals(src);
        assert_eq!(masked.len(), src.len());
        assert_eq!(
            masked.bytes().filter(|&b| b == b'\n').count(),
            src.bytes().filter(|&b| b == b'\n').count()
        );

        for forbidden in [
            "read_volatile",
            "spin_loop",
            "eval_seccomp_filter",
            "xdp_filter_packet",
        ] {
            assert!(!masked.contains(forbidden));
        }

        assert!(masked.contains("'a"));
        assert!(masked.contains("'_"));
        assert!(masked.contains("'static"));
        assert!(contains_word(&masked, "static"));

        let bodies = extract_fn_bodies(&masked, "spoof");
        assert_eq!(bodies.len(), 1);
        assert!(bodies[0].contains("(buf, tag)"));
    }

    #[test]
    fn comment_and_multiline_string_cfg_test_decoys_cannot_hide_unsafe_or_production_code() {
        let comment_decoy = r#"
// #[cfg(test)]
pub fn sneaky_comment(p: *const u32) -> u32 {
    unsafe { core::ptr::read_volatile(p) }
}
"#;
        let prod_comment = production_source(comment_decoy);
        assert_eq!(prod_comment.len(), comment_decoy.len());
        assert_eq!(extract_fn_bodies(&prod_comment, "sneaky_comment").len(), 1);
        assert!(check_safety_comments_for_unsafe_blocks(comment_decoy).is_err());

        let string_decoy = r##"
pub const BANNER: &str = "
#[cfg(test)]
";
pub fn sneaky_string(p: *const u32) -> u32 {
    unsafe { core::ptr::read_volatile(p) }
}
"##;
        let prod_string = production_source(string_decoy);
        assert_eq!(prod_string.len(), string_decoy.len());
        assert_eq!(extract_fn_bodies(&prod_string, "sneaky_string").len(), 1);
        assert!(check_safety_comments_for_unsafe_blocks(string_decoy).is_err());

        let raw_string_decoy = r###"
pub const RAW: &str = r#"
#[cfg(test)]
"#;
pub fn sneaky_raw(p: *const u32) -> u32 {
    unsafe { core::ptr::read_volatile(p) }
}
"###;
        assert!(check_safety_comments_for_unsafe_blocks(raw_string_decoy).is_err());
    }

    #[test]
    fn strips_real_cfg_test_items_while_preserving_subsequent_production_code_and_line_numbers() {
        let src = r#"
#[cfg(test)]
#[allow(dead_code)]
mod early_tests {
    fn test_only(p: *const u32) -> u32 {
        unsafe { *p }
    }
}

pub fn after_tests(p: *const u32) -> u32 {
    unsafe { core::ptr::read_volatile(p) }
}
"#;
        let prod = production_source(src);
        assert_eq!(prod.len(), src.len());
        assert_eq!(
            prod.bytes().filter(|&b| b == b'\n').count(),
            src.bytes().filter(|&b| b == b'\n').count()
        );
        assert!(extract_fn_bodies(&prod, "test_only").is_empty());
        assert_eq!(extract_fn_bodies(&prod, "after_tests").len(), 1);

        let err = check_safety_comments_for_unsafe_blocks(src).unwrap_err();
        assert!(
            err.contains("السطر 11"),
            "يجب الإبلاغ عن السطر الدقيق 11 وليس سطرًا منزاحًا: {err}"
        );

        let valid_src = r#"
#[cfg(test)]
mod early_tests {
    fn test_only(p: *const u32) -> u32 {
        unsafe { *p }
    }
}

pub fn after_tests(p: *const u32) -> u32 {
    // SAFETY: valid pointer in test fixture.
    unsafe { core::ptr::read_volatile(p) }
}
"#;
        assert!(check_safety_comments_for_unsafe_blocks(valid_src).is_ok());
    }

    #[test]
    fn extract_fn_bodies_returns_all_definitions_including_dead_decoys() {
        let src = r#"
#[allow(dead_code)]
mod decoy {
    pub fn read(p: *const u32) -> u32 {
        // SAFETY: decoy
        unsafe { core::ptr::read_volatile(p) }
    }
}

pub struct Reg(u32);
impl Reg {
    pub fn read(&self) -> u32 {
        self.0
    }
}
"#;
        let prod = production_source(src);
        let bodies = extract_fn_bodies(&prod, "read");
        assert_eq!(bodies.len(), 2);
        assert!(contains_call(bodies[0], "read_volatile"));
        assert!(!contains_call(bodies[1], "read_volatile"));
    }

    #[test]
    fn extract_fn_bodies_handles_array_type_semicolons_and_skips_trait_declarations() {
        let src = r#"
trait Reader {
    fn read_block(&self, buf: [u8; 4]) -> [u8; 2];
}

struct Dev;
impl Reader for Dev {
    fn read_block(&self, buf: [u8; 4]) -> [u8; 2]
    where
        [u8; 4]: Copy,
    {
        let _ = buf;
        read_volatile_block(&buf)
    }
}
"#;
        let prod = production_source(src);
        let bodies = extract_fn_bodies(&prod, "read_block");
        assert_eq!(bodies.len(), 1);
        assert!(contains_call(bodies[0], "read_volatile_block"));
    }

    #[test]
    fn contains_call_accepts_real_calls_and_rejects_non_call_identifier_decoys() {
        assert!(contains_call(
            "core::ptr::read_volatile(addr)",
            "read_volatile"
        ));
        assert!(contains_call(
            "core::ptr::read_volatile::<u32>(addr)",
            "read_volatile"
        ));
        assert!(contains_call(
            "core::ptr::read_volatile :: < [u8; 4] > (addr)",
            "read_volatile"
        ));
        assert!(contains_call("addr.read_volatile()", "read_volatile"));
        assert!(contains_call("core::hint::spin_loop()", "spin_loop"));
        assert!(contains_call("foo::<fn() -> u32>(bar)", "foo"));

        // معرّفات عارية وتعريفات دوال مزيفة ليست تعبيرات استدعاء
        assert!(!contains_call(
            "let _ = core::ptr::read_volatile::<u32>;",
            "read_volatile"
        ));
        assert!(!contains_call("let _ = read_volatile;", "read_volatile"));
        assert!(!contains_call("let read_volatile = 1;", "read_volatile"));
        assert!(!contains_call(
            "use core::ptr::read_volatile;",
            "read_volatile"
        ));
        assert!(!contains_call("fn read_volatile() {} 0", "read_volatile"));
        assert!(!contains_call("my_read_volatile(addr)", "read_volatile"));
        assert!(!contains_call("read_volatile_extra(addr)", "read_volatile"));
    }

    #[test]
    fn validates_real_unsafe_link_section_and_extern_fn() {
        let valid = r#"
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text")]
pub extern "C" fn xdp_status_code(allow: bool) -> u32 {
    u32::from(allow)
}
"#;
        let prod = production_source(valid);
        assert!(has_real_unsafe_link_section(valid, &prod, ".text"));
        assert!(!has_real_unsafe_link_section(valid, &prod, ".data"));
        assert!(has_real_extern_fn(valid, &prod, "C", "xdp_status_code"));
        assert!(!has_real_extern_fn(valid, &prod, "Rust", "xdp_status_code"));

        let spoofed = r##"
fn main() {
    let _ = "#[unsafe(link_section = \".text\")] pub extern \"C\" fn xdp_status_code";
}
"##;
        let prod_spoofed = production_source(spoofed);
        assert!(!has_real_unsafe_link_section(
            spoofed,
            &prod_spoofed,
            ".text"
        ));
        assert!(!has_real_extern_fn(
            spoofed,
            &prod_spoofed,
            "C",
            "xdp_status_code"
        ));
    }
}
