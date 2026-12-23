//! محرك تحليل معجمي وبنيوي قابل لإعادة الاستخدام للتحقق من ثوابت تدريبات المترجم في Rust 2024.
//!
//! مفصول عن `src/lib.rs` وخالٍ تمامًا من أي حلول مرجعية للتدريبات.

fn is_ident_continue_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn consume_raw_string(bytes: &[u8], i: usize) -> Option<usize> {
    if i > 0 && is_ident_continue_byte(bytes[i - 1]) {
        return None;
    }
    let prefix_end = if bytes[i] == b'r' {
        i + 1
    } else if (bytes[i] == b'b' || bytes[i] == b'c') && i + 1 < bytes.len() && bytes[i + 1] == b'r'
    {
        i + 2
    } else {
        return None;
    };

    let mut j = prefix_end;
    while j < bytes.len() && bytes[j] == b'#' {
        j += 1;
    }
    if j >= bytes.len() || bytes[j] != b'"' {
        return None;
    }

    let hashes = j - prefix_end;
    j += 1;
    while j < bytes.len() {
        if bytes[j] == b'"' {
            let mut k = j + 1;
            let mut matched = 0;
            while matched < hashes && k < bytes.len() && bytes[k] == b'#' {
                matched += 1;
                k += 1;
            }
            if matched == hashes {
                return Some(k);
            }
        }
        j += 1;
    }

    Some(bytes.len())
}

fn consume_char_or_byte_literal(src: &str, i: usize) -> Option<usize> {
    let bytes = src.as_bytes();
    let (is_byte, quote_idx) = if bytes[i] == b'\'' {
        (false, i)
    } else if bytes[i] == b'b'
        && (i == 0 || !is_ident_continue_byte(bytes[i - 1]))
        && i + 1 < bytes.len()
        && bytes[i + 1] == b'\''
    {
        (true, i + 1)
    } else {
        return None;
    };

    let content_start = quote_idx + 1;
    if content_start >= bytes.len() {
        return None;
    }

    if bytes[content_start] == b'\\' {
        let esc_start = content_start + 1;
        if esc_start >= bytes.len() {
            return None;
        }
        let after_esc = match bytes[esc_start] {
            b'x' => {
                if esc_start + 3 <= bytes.len()
                    && bytes[esc_start + 1].is_ascii_hexdigit()
                    && bytes[esc_start + 2].is_ascii_hexdigit()
                {
                    esc_start + 3
                } else {
                    return None;
                }
            }
            b'u' if !is_byte && esc_start + 1 < bytes.len() && bytes[esc_start + 1] == b'{' => {
                let mut k = esc_start + 2;
                let mut has_hex = false;
                while k < bytes.len() && (bytes[k].is_ascii_hexdigit() || bytes[k] == b'_') {
                    if bytes[k].is_ascii_hexdigit() {
                        has_hex = true;
                    }
                    k += 1;
                }
                if has_hex && k < bytes.len() && bytes[k] == b'}' {
                    k + 1
                } else {
                    return None;
                }
            }
            b'n' | b'r' | b't' | b'\\' | b'0' | b'\'' | b'"' => esc_start + 1,
            _ => return None,
        };
        if after_esc < bytes.len() && bytes[after_esc] == b'\'' {
            return Some(after_esc + 1);
        }
        return None;
    }

    let ch = src[content_start..].chars().next()?;
    if ch == '\'' || ch == '\n' || ch == '\r' || (is_byte && !ch.is_ascii()) {
        return None;
    }
    let after_ch = content_start + ch.len_utf8();
    if after_ch < bytes.len() && bytes[after_ch] == b'\'' {
        Some(after_ch + 1)
    } else {
        None
    }
}

fn consume_quoted_string(src: &str, i: usize) -> Option<usize> {
    let bytes = src.as_bytes();
    let quote_idx = if bytes[i] == b'"' {
        i
    } else if (bytes[i] == b'b' || bytes[i] == b'c')
        && (i == 0 || !is_ident_continue_byte(bytes[i - 1]))
        && i + 1 < bytes.len()
        && bytes[i + 1] == b'"'
    {
        i + 1
    } else {
        return None;
    };

    let mut j = quote_idx + 1;
    while j < bytes.len() {
        if bytes[j] == b'\\' {
            j += 1;
            if j < bytes.len() {
                let escaped = src[j..].chars().next().expect("valid UTF-8 boundary");
                j += escaped.len_utf8();
            }
            continue;
        }
        if bytes[j] == b'"' {
            return Some(j + 1);
        }
        let ch = src[j..].chars().next().expect("valid UTF-8 boundary");
        j += ch.len_utf8();
    }

    Some(bytes.len())
}

/// يزيل تعليقات Rust (`//...` و `/* ... */` المتداخلة) مع الحفاظ على السلاسل النصية العادية والخام والمحارف والبايتات.
pub fn strip_rust_comments(src: &str) -> String {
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
            } else {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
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

        if let Some(end) = consume_raw_string(bytes, i) {
            out.push_str(&src[i..end]);
            i = end;
            continue;
        }

        if let Some(end) = consume_char_or_byte_literal(src, i) {
            out.push_str(&src[i..end]);
            i = end;
            continue;
        }

        if let Some(end) = consume_quoted_string(src, i) {
            out.push_str(&src[i..end]);
            i = end;
            continue;
        }

        let ch = src[i..].chars().next().expect("valid UTF-8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

/// يستبدل السلاسل النصية وحرفيات المحارف/البايتات بمسافات في شيفرة مجردة من التعليقات.
pub fn mask_rust_literals(code: &str) -> String {
    let bytes = code.as_bytes();
    let mut out = String::with_capacity(code.len());
    let mut i = 0;

    while i < bytes.len() {
        if let Some(end) = consume_raw_string(bytes, i)
            .or_else(|| consume_char_or_byte_literal(code, i))
            .or_else(|| consume_quoted_string(code, i))
        {
            for b in &bytes[i..end] {
                out.push(if *b == b'\n' { '\n' } else { ' ' });
            }
            i = end;
            continue;
        }

        let ch = code[i..].chars().next().expect("valid UTF-8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

/// يضغط المسافات المتتالية إلى مسافة واحدة ويزيل المسافات المحيطة بـ `(`, `)`, `;`, `,` لتوحيد المطابقة.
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
            if matches!(ch, '(' | ')' | ';' | ',') && out.ends_with(' ') {
                out.pop();
            }
            out.push(ch);
            prev_space = matches!(ch, '(');
        }
    }
    out
}

/// يتحقق من وجود معرّف أو كلمة محجوزة بحدود كلمة كاملة داخل شيفرة مقنّعة الحرفيات.
pub fn contains_ident(masked_code: &str, ident: &str) -> bool {
    let bytes = masked_code.as_bytes();
    let needle = ident.as_bytes();
    if needle.is_empty() || needle.len() > bytes.len() {
        return false;
    }
    let mut i = 0;
    while i + needle.len() <= bytes.len() {
        if &bytes[i..i + needle.len()] == needle
            && (i == 0 || !is_ident_continue_byte(bytes[i - 1]))
            && (i + needle.len() == bytes.len() || !is_ident_continue_byte(bytes[i + needle.len()]))
        {
            return true;
        }
        i += 1;
    }
    false
}

/// يستخرج `(التوقيع، الجسم)` لدالة `fn <fn_name>(...) { ... }` متوازنة الأقواس مع تخطي الحرفيات.
pub fn extract_fn_sig_and_body<'a>(stripped: &'a str, fn_name: &str) -> Option<(&'a str, &'a str)> {
    let bytes = stripped.as_bytes();
    let name_bytes = fn_name.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if let Some(end) = consume_raw_string(bytes, i)
            .or_else(|| consume_char_or_byte_literal(stripped, i))
            .or_else(|| consume_quoted_string(stripped, i))
        {
            i = end;
            continue;
        }

        let is_fn_kw = i + 2 <= bytes.len()
            && &bytes[i..i + 2] == b"fn"
            && (i == 0 || !is_ident_continue_byte(bytes[i - 1]))
            && (i + 2 == bytes.len() || !is_ident_continue_byte(bytes[i + 2]));

        if is_fn_kw {
            let mut j = i + 2;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j + name_bytes.len() <= bytes.len()
                && &bytes[j..j + name_bytes.len()] == name_bytes
                && (j + name_bytes.len() == bytes.len()
                    || !is_ident_continue_byte(bytes[j + name_bytes.len()]))
            {
                let mut k = j + name_bytes.len();
                let mut paren_depth = 0usize;
                let mut bracket_depth = 0usize;
                let mut body_open = None;
                while k < bytes.len() {
                    if let Some(end) = consume_raw_string(bytes, k)
                        .or_else(|| consume_char_or_byte_literal(stripped, k))
                        .or_else(|| consume_quoted_string(stripped, k))
                    {
                        k = end;
                        continue;
                    }
                    match bytes[k] {
                        b'(' => paren_depth += 1,
                        b')' => paren_depth = paren_depth.saturating_sub(1),
                        b'[' => bracket_depth += 1,
                        b']' => bracket_depth = bracket_depth.saturating_sub(1),
                        b'{' if paren_depth == 0 && bracket_depth == 0 => {
                            body_open = Some(k);
                            break;
                        }
                        b';' if paren_depth == 0 && bracket_depth == 0 => break,
                        _ => {}
                    }
                    let ch = stripped[k..].chars().next().expect("valid UTF-8 boundary");
                    k += ch.len_utf8();
                }

                if let Some(open_idx) = body_open {
                    let sig = &stripped[i..open_idx];
                    let mut depth = 1usize;
                    let mut m = open_idx + 1;
                    while m < bytes.len() {
                        if let Some(end) = consume_raw_string(bytes, m)
                            .or_else(|| consume_char_or_byte_literal(stripped, m))
                            .or_else(|| consume_quoted_string(stripped, m))
                        {
                            m = end;
                            continue;
                        }
                        match bytes[m] {
                            b'{' => depth += 1,
                            b'}' => {
                                depth -= 1;
                                if depth == 0 {
                                    return Some((sig, &stripped[open_idx + 1..m]));
                                }
                            }
                            _ => {}
                        }
                        let ch = stripped[m..].chars().next().expect("valid UTF-8 boundary");
                        m += ch.len_utf8();
                    }
                    return None;
                }
            }
        }

        let ch = stripped[i..].chars().next().expect("valid UTF-8 boundary");
        i += ch.len_utf8();
    }

    None
}

/// يتحقق من الثوابت البنيوية لملفات تدريبات المستوى 5 لمنع التحايل على أخطاء المترجم.
pub fn verify_drill_source_invariants(file_name: &str, raw_src: &str) -> Result<(), String> {
    let stripped = strip_rust_comments(raw_src);
    let masked = mask_rust_literals(&stripped);
    let compact_masked = compact_tokens(&masked);

    match file_name {
        "01_sealed_auth_typestate.rs" => {
            if !compact_masked.contains("pub struct Unverified(());")
                || !compact_masked.contains("pub struct Verified(());")
                || !compact_masked.contains("pub trait TokenState: sealed::Sealed")
            {
                return Err(
                    "انتهاك ثابت الإغلاق في التدريب 01: يجب أن تبقى `pub struct Unverified(());` و`pub struct Verified(());` و`pub trait TokenState: sealed::Sealed` سليمة."
                        .to_string(),
                );
            }
            let Some((handler_sig, _)) =
                extract_fn_sig_and_body(&stripped, "protected_billing_handler")
            else {
                return Err(
                    "انتهاك بنية التدريب 01: يجب الإبقاء على `fn protected_billing_handler`."
                        .to_string(),
                );
            };
            let masked_handler_sig = mask_rust_literals(handler_sig);
            if !contains_ident(&masked_handler_sig, "AuthToken")
                || !contains_ident(&masked_handler_sig, "Verified")
            {
                return Err(
                    "انتهاك توقيع التدريب 01: يجب أن يشترط `protected_billing_handler` رمز `AuthToken<...Verified>`."
                        .to_string(),
                );
            }
            let Some((_, main_body)) = extract_fn_sig_and_body(&stripped, "main") else {
                return Err("انتهاك بنية التدريب 01: يجب الإبقاء على `fn main`.".to_string());
            };
            let masked_main = mask_rust_literals(main_body);
            let compact_main = compact_tokens(&masked_main);
            if !compact_main.contains("protected_billing_handler(")
                || !compact_main.contains(".verify(")
                || !compact_main.contains("assert_eq!(")
            {
                return Err(
                    "انتهاك تأكيدات التدريب 01: يجب تمرير الرمز عبر `.verify(...)` ثم `protected_billing_handler(...)` مع الإبقاء على `assert_eq!`."
                        .to_string(),
                );
            }
            for required in ["\"billing:svc-payments\"", "\"token revoked\""] {
                if !stripped.contains(required) {
                    return Err(format!(
                        "انتهاك تأكيدات التدريب 01: يجب الإبقاء على التحقق من {required}."
                    ));
                }
            }
        }
        "02_send_sync_app_state.rs" => {
            if !contains_ident(&masked, "AppState") || !contains_ident(&masked, "in_flight") {
                return Err(
                    "انتهاك بنية التدريب 02: يجب الإبقاء على هيكل `AppState` وحقله `in_flight`."
                        .to_string(),
                );
            }
            let Some((mount_sig, _)) = extract_fn_sig_and_body(&stripped, "mount_shared_state")
            else {
                return Err(
                    "انتهاك بنية التدريب 02: يجب الإبقاء على `fn mount_shared_state`.".to_string(),
                );
            };
            let compact_mount_sig = compact_tokens(&mask_rust_literals(mount_sig));
            if !compact_mount_sig.contains("Send + Sync + 'static") {
                return Err(
                    "انتهاك توقيع التدريب 02: يجب الإبقاء على قيد `Send + Sync + 'static` في `mount_shared_state`."
                        .to_string(),
                );
            }
            let Some((_, main_body)) = extract_fn_sig_and_body(&stripped, "main") else {
                return Err("انتهاك بنية التدريب 02: يجب الإبقاء على `fn main`.".to_string());
            };
            let masked_main = mask_rust_literals(main_body);
            let compact_main = compact_tokens(&masked_main);
            if !compact_main.contains("mount_shared_state(")
                || !compact_main.contains("assert_eq!(")
                || !contains_ident(&masked_main, "2")
            {
                return Err(
                    "انتهاك تأكيدات التدريب 02: يجب استدعاء `mount_shared_state(...)` والإبقاء على `assert_eq!(..., 2)` داخل `main`."
                        .to_string(),
                );
            }
        }
        "03_oneshot_idempotency_lease.rs" => {
            if contains_ident(&masked, "Copy") || contains_ident(&masked, "Clone") {
                return Err(
                    "انتهاك ثابت التدريب 03: يُمنع إضافة `Copy` أو `Clone` إلى `IdempotencyLease`."
                        .to_string(),
                );
            }
            let Some((_, fn_body)) = extract_fn_sig_and_body(&stripped, "process_payment") else {
                return Err(
                    "انتهاك بنية التدريب 03: يجب الإبقاء على الدالة `fn process_payment` بجسم متوازن."
                        .to_string(),
                );
            };
            let compact_body = compact_tokens(&mask_rust_literals(fn_body));
            if !compact_body.contains(".begin(")
                || !compact_body.contains(".complete(")
                || !compact_body.contains(".abort(")
            {
                return Err(
                    "انتهاك ثابت التدريب 03: يجب الإبقاء على `.begin(...)` و`.complete(...)` و`.abort(...)` داخل `process_payment`."
                        .to_string(),
                );
            }
            let Some((_, main_body)) = extract_fn_sig_and_body(&stripped, "main") else {
                return Err("انتهاك بنية التدريب 03: يجب الإبقاء على `fn main`.".to_string());
            };
            let compact_main = compact_tokens(&mask_rust_literals(main_body));
            if !compact_main.contains("process_payment(") || !compact_main.contains("assert_eq!(") {
                return Err(
                    "انتهاك تأكيدات التدريب 03: يجب الإبقاء على استدعاءات `process_payment` وتأكيدات `assert_eq!` داخل `main`."
                        .to_string(),
                );
            }
            for required in ["\"idem-1\"", "\"idem-2\""] {
                if !stripped.contains(required) {
                    return Err(format!(
                        "انتهاك تأكيدات التدريب 03: يجب الإبقاء على التحقق من {required}."
                    ));
                }
            }
        }
        "04_hrtb_from_row_lifetime.rs" => {
            if !compact_masked.contains("trait FromRow<'r>: Sized")
                || !contains_ident(&masked, "UserRow")
            {
                return Err(
                    "انتهاك بنية التدريب 04: يجب الإبقاء على `trait FromRow<'r>: Sized` وهيكل `UserRow`."
                        .to_string(),
                );
            }
            let Some((fetch_sig, fetch_body)) = extract_fn_sig_and_body(&stripped, "fetch_one")
            else {
                return Err(
                    "انتهاك بنية التدريب 04: يجب الإبقاء على الدالة `fn fetch_one` بجسم متوازن."
                        .to_string(),
                );
            };
            let compact_sig = compact_tokens(&mask_rust_literals(fetch_sig));
            if !compact_sig.contains("for<") || !compact_sig.contains("FromRow<") {
                return Err(
                    "انتهاك ثابت HRTB في التدريب 04: يجب استخدام قيد عالي الرتبة `for<'r> FromRow<'r>` في توقيع `fetch_one`."
                        .to_string(),
                );
            }
            let compact_body = compact_tokens(&mask_rust_literals(fetch_body));
            if !compact_body.contains("T::from_row(") {
                return Err(
                    "انتهاك ثابت التدريب 04: يجب الإبقاء على استدعاء `T::from_row(...)` داخل `fetch_one`."
                        .to_string(),
                );
            }
            let Some((_, main_body)) = extract_fn_sig_and_body(&stripped, "main") else {
                return Err("انتهاك بنية التدريب 04: يجب الإبقاء على `fn main`.".to_string());
            };
            let compact_main = compact_tokens(&mask_rust_literals(main_body));
            if !compact_main.contains("fetch_one") || !compact_main.contains("assert_eq!(") {
                return Err(
                    "انتهاك تأكيدات التدريب 04: يجب الإبقاء على استدعاء `fetch_one` و`assert_eq!` داخل `main`."
                        .to_string(),
                );
            }
            for required in ["b\"user:salma\"", "\"salma\"", "b\"invalid\""] {
                if !stripped.contains(required) {
                    return Err(format!(
                        "انتهاك تأكيدات التدريب 04: يجب الإبقاء على التحقق من {required}."
                    ));
                }
            }
        }
        _ => {}
    }

    Ok(())
}

/// فحص ذاتي لحارس التدريبات بعيّنات تركيبية مجرّدة لا تنتمي لمجال التدريبات،
/// للتحقق من دقة إزالة التعليقات وتقنيع الحرفيات واستخراج الدوال ورفض القوالب الفارغة.
pub fn assert_drill_harness_self_checks() {
    // 1. دقة strip_rust_comments مع الحرفيات الصعبة والتعليقات المتداخلة
    let odd_byte_quote = "let q = b'\"';\n// \"hidden_comment\"\nlet ok = 1;";
    let stripped_byte_quote = strip_rust_comments(odd_byte_quote);
    assert!(
        !stripped_byte_quote.contains("hidden_comment"),
        "self-check: odd b'\"' must not invert comment stripping"
    );
    assert!(stripped_byte_quote.contains("b'\"'"));

    let odd_char_quote = "let q = '\"'; /* outer /* nested_block */ tail */ let esc = ('\\'', b'\\\\', '\\u{22}', b'\\x22');";
    let stripped_char_quote = strip_rust_comments(odd_char_quote);
    assert!(
        !stripped_char_quote.contains("nested_block"),
        "self-check: nested block comments after '\"' must be stripped"
    );
    assert!(stripped_char_quote.contains("'\\u{22}'"));

    let raw_and_lifetimes = "fn demo<'a>(s: &'a str) -> &'static str {\n    let _a = br#\"/* keep_br */\"#;\n    let _b = cr\"// keep_cr\";\n    'outer: loop { break 'outer \"ok\"; }\n} // strip_me\n";
    let stripped_lifetimes = strip_rust_comments(raw_and_lifetimes);
    assert!(stripped_lifetimes.contains("'a"));
    assert!(stripped_lifetimes.contains("keep_br"));
    assert!(stripped_lifetimes.contains("keep_cr"));
    assert!(!stripped_lifetimes.contains("strip_me"));

    // 2. دقة mask_rust_literals و contains_ident و compact_tokens على عيّنة تركيبية مجرّدة
    let synthetic = r#"
struct SampleWidget {
    label: &'static str,
}
// Clone في تعليق يجب ألا يُحسب
fn alpha_demo<T: Default>(input: T) -> usize {
    let decoy = "Clone Copy { not a brace }";
    let _ = (input, decoy);
    42
}
"#;
    let syn_stripped = strip_rust_comments(synthetic);
    let syn_masked = mask_rust_literals(&syn_stripped);
    assert!(contains_ident(&syn_masked, "SampleWidget"));
    assert!(!contains_ident(&syn_masked, "Clone"));
    assert!(!contains_ident(&syn_masked, "Copy"));
    assert!(!contains_ident(&syn_masked, "Sample"));

    let (sig, body) =
        extract_fn_sig_and_body(&syn_stripped, "alpha_demo").expect("synthetic fn must parse");
    assert_eq!(
        compact_tokens(&mask_rust_literals(sig)).trim(),
        "fn alpha_demo<T: Default>(input: T) -> usize"
    );
    assert!(compact_tokens(&mask_rust_literals(body)).contains("42"));
    assert!(extract_fn_sig_and_body(&syn_stripped, "missing_fn").is_none());

    // 3. رفض `fn main() {}` لجميع التدريبات الأربعة
    let all_drills = [
        "01_sealed_auth_typestate.rs",
        "02_send_sync_app_state.rs",
        "03_oneshot_idempotency_lease.rs",
        "04_hrtb_from_row_lifetime.rs",
    ];
    for drill in all_drills {
        assert!(
            verify_drill_source_invariants(drill, "fn main() {}").is_err(),
            "self-check: empty fn main() {{}} must be rejected for {drill}"
        );
    }
}
