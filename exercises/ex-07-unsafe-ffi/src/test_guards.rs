//! أدوات فحص بنية الشيفرة المصدرية المشتركة لاختبارات المستوى 7 (`#[cfg(test)]` فقط).
//!
//! تُزيل التعليقات (السطرية والكتلية المتداخلة) والقيم الحرفية النصية والمحرفية
//! (العادية والخام والثنائية ونصوص C) وأقسام `#[cfg(test)]` قبل التحقق من
//! التزام الحلّ بالثوابت الهيكلية المطلوبة دون السماح للتحايل عبر التعليقات أو النصوص.

/// إزالة التعليقات والقيم الحرفية النصية والمحرفية ثم حذف جميع عناصر `#[cfg(test)]`.
pub(crate) fn strip_comments_and_tests(src: &str) -> String {
    let masked = mask_comments_and_literals(src);
    strip_cfg_test_items(&masked)
}

/// استخراج جسم الدالة `{ ... }` الموافق لتعريف `fn <fn_name>` من شيفرة سبق تنظيفها.
pub(crate) fn extract_fn_body<'a>(src: &'a str, fn_name: &str) -> Option<&'a str> {
    let bytes = src.as_bytes();
    let mut search_from = 0;

    while let Some(rel) = src[search_from..].find("fn") {
        let fn_pos = search_from + rel;
        let prev_ok = fn_pos == 0 || !is_ident_byte(bytes[fn_pos - 1]);
        let after_fn = fn_pos + 2;
        if prev_ok && after_fn < bytes.len() && bytes[after_fn].is_ascii_whitespace() {
            let mut name_start = after_fn;
            while name_start < bytes.len() && bytes[name_start].is_ascii_whitespace() {
                name_start += 1;
            }
            if src[name_start..].starts_with(fn_name) {
                let name_end = name_start + fn_name.len();
                let next_ok = name_end == bytes.len() || !is_ident_byte(bytes[name_end]);
                if next_ok {
                    let body_start = find_fn_body_open_brace(src, name_end)?;
                    let body_end = find_matching_brace(src, body_start)?;
                    return Some(&src[body_start..=body_end]);
                }
            }
        }
        search_from = after_fn;
    }

    None
}

/// توحيد المسافات المتتالية إلى مسافة مفردة لتسهيل مطابقة الرموز المركّبة مثل `&raw mut`.
pub(crate) fn normalize_whitespace(src: &str) -> String {
    src.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// التحقق من وجود تطبيق `impl ... Drop for <Type>` في الشيفرة الإنتاجية لنوع آخر غير `excluded_type`.
pub(crate) fn has_custom_drop_impl_excluding(prod_src: &str, excluded_type: &str) -> bool {
    let normalized = normalize_whitespace(prod_src);
    let bytes = normalized.as_bytes();
    let needle = "Drop for ";
    let mut search_from = 0;

    while let Some(rel) = normalized[search_from..].find(needle) {
        let pos = search_from + rel;
        let prev_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
        let after_start = pos + needle.len();
        if prev_ok {
            let target = &normalized[after_start..];
            let type_ident: String = target
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !type_ident.is_empty() && type_ident != excluded_type {
                return true;
            }
        }
        search_from = after_start;
    }

    false
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn mask_comments_and_literals(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    let mut block_depth = 0usize;

    while i < bytes.len() {
        if block_depth > 0 {
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_depth += 1;
                i += 2;
            } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                block_depth -= 1;
                i += 2;
                if block_depth == 0 {
                    out.push(' ');
                }
            } else {
                i += 1;
            }
            continue;
        }

        // تعليق سطري `// ...`
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // بداية تعليق كتلي `/* ... */`
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            block_depth = 1;
            i += 2;
            continue;
        }

        let prev_is_ident = i > 0 && is_ident_byte(bytes[i - 1]);

        // نص خام: `r"..."`, `r#"..."#`, `br"..."`, `br#"..."#`, `cr"..."`, `cr#"..."#`
        if !prev_is_ident && let Some(next_i) = try_consume_raw_string(bytes, i) {
            out.push_str("\"\"");
            i = next_i;
            continue;
        }

        // نص بايتات أو نص C: `b"..."`, `c"..."`
        if !prev_is_ident
            && i + 1 < bytes.len()
            && (bytes[i] == b'b' || bytes[i] == b'c')
            && bytes[i + 1] == b'"'
        {
            out.push_str("\"\"");
            i = consume_quoted_string(bytes, i + 2);
            continue;
        }

        // نص عادي: `"..."`
        if bytes[i] == b'"' {
            out.push_str("\"\"");
            i = consume_quoted_string(bytes, i + 1);
            continue;
        }

        // محرف بايت: `b'...'`
        if !prev_is_ident
            && i + 1 < bytes.len()
            && bytes[i] == b'b'
            && bytes[i + 1] == b'\''
            && let Some(next_i) = try_consume_char_literal(src, i + 1)
        {
            out.push(' ');
            i = next_i;
            continue;
        }

        // محرف عادي `'a'` أو `'\n'` أو `'\u{...}'` دون المساس بمدد الصلاحية مثل `'a` و `'static`
        if bytes[i] == b'\''
            && let Some(next_i) = try_consume_char_literal(src, i)
        {
            out.push(' ');
            i = next_i;
            continue;
        }

        let ch = src[i..].chars().next().expect("valid utf-8 char");
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn try_consume_raw_string(bytes: &[u8], start: usize) -> Option<usize> {
    let after_prefix = if start + 1 < bytes.len()
        && (bytes[start] == b'b' || bytes[start] == b'c')
        && bytes[start + 1] == b'r'
    {
        start + 2
    } else if bytes[start] == b'r' {
        start + 1
    } else {
        return None;
    };

    let mut j = after_prefix;
    let mut hashes = 0usize;
    while j < bytes.len() && bytes[j] == b'#' {
        hashes += 1;
        j += 1;
    }
    if j >= bytes.len() || bytes[j] != b'"' {
        return None;
    }

    j += 1;
    while j < bytes.len() {
        if bytes[j] == b'"' {
            let mut matched = 0usize;
            while matched < hashes
                && j + 1 + matched < bytes.len()
                && bytes[j + 1 + matched] == b'#'
            {
                matched += 1;
            }
            if matched == hashes {
                return Some(j + 1 + hashes);
            }
        }
        j += 1;
    }
    Some(bytes.len())
}

fn consume_quoted_string(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

fn try_consume_char_literal(src: &str, quote_pos: usize) -> Option<usize> {
    let bytes = src.as_bytes();
    let mut k = quote_pos + 1;
    if k >= bytes.len() || bytes[k] == b'\'' || bytes[k] == b'\n' {
        return None;
    }
    if bytes[k] == b'\\' {
        k += 2;
        while k < bytes.len() && bytes[k] != b'\'' && bytes[k] != b'\n' {
            k += 1;
        }
        if k < bytes.len() && bytes[k] == b'\'' {
            return Some(k + 1);
        }
        return None;
    }
    let ch = src[k..].chars().next()?;
    let after_ch = k + ch.len_utf8();
    if after_ch < bytes.len() && bytes[after_ch] == b'\'' {
        Some(after_ch + 1)
    } else {
        None
    }
}

fn strip_cfg_test_items(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'#'
            && let Some(after_attr) = match_cfg_test_attr(src, i)
        {
            i = skip_annotated_item(src, after_attr);
            out.push(' ');
            continue;
        }
        let ch = src[i..].chars().next().expect("valid utf-8 char");
        out.push(ch);
        i += ch.len_utf8();
    }

    out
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

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn find_fn_body_open_brace(src: &str, start: usize) -> Option<usize> {
    let bytes = src.as_bytes();
    let mut i = start;
    // تخطّي معاملات التعميم الاختيارية `<...>`
    i = skip_ws(bytes, i);
    if bytes.get(i) == Some(&b'<') {
        let mut angle_depth = 0usize;
        while i < bytes.len() {
            match bytes[i] {
                b'<' => angle_depth += 1,
                b'>' => {
                    angle_depth -= 1;
                    if angle_depth == 0 {
                        i += 1;
                        break;
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }
    // تخطّي قائمة المعاملات `(...)`
    i = skip_ws(bytes, i);
    if bytes.get(i) == Some(&b'(') {
        let mut paren_depth = 0usize;
        while i < bytes.len() {
            match bytes[i] {
                b'(' => paren_depth += 1,
                b')' => {
                    paren_depth -= 1;
                    if paren_depth == 0 {
                        i += 1;
                        break;
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }
    // إيجاد القوس `{` الفاتح لجسم الدالة (قبل أي `;` خارج `[...]` و `(...)`)
    let mut bracket_depth = 0usize;
    let mut paren_depth = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b'(' => paren_depth += 1,
            b')' => paren_depth = paren_depth.saturating_sub(1),
            b'{' if bracket_depth == 0 && paren_depth == 0 => return Some(i),
            b';' if bracket_depth == 0 && paren_depth == 0 => return None,
            _ => {}
        }
        i += 1;
    }
    None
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
