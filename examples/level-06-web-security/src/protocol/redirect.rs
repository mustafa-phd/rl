//! حارس Open Redirect لمنع إعادة التوجيه إلى مضيفين غير موثوقين أو ترميزات مزدوجة مشبوهة.

use authority_primitives::{AuthorityHost, HttpsUrl, ValidatedAuthority};
use thiserror::Error;

use super::encoding::{MAX_PERCENT_DECODE_LAYERS, PercentDecode, decode_percent_into_slice};

/// السقف الافتراضي لطول هدف إعادة التوجيه بالبايتات قبل حلقات فك الترميز النسبي (2 KiB).
pub const DEFAULT_MAX_REDIRECT_TARGET_BYTES: usize = 2 * 1024;

/// أخطاء التحقق من أهداف إعادة التوجيه.
#[non_exhaustive]
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RedirectError {
    #[error("unsafe redirect target rejected")]
    UnsafeRedirect,
}

#[inline]
fn validate_decoded_redirect_layer(decoded: &str, is_relative: bool) -> Result<(), RedirectError> {
    if is_relative {
        let bytes = decoded.as_bytes();
        if bytes.first() != Some(&b'/') || matches!(bytes.get(1), Some(b'/' | b'\\' | b' ')) {
            return Err(RedirectError::UnsafeRedirect);
        }
    }
    if !decoded.is_ascii() {
        for (idx, ch) in decoded.chars().enumerate() {
            if ch.is_control() || (ch.is_whitespace() && (ch != ' ' || (is_relative && idx == 1))) {
                return Err(RedirectError::UnsafeRedirect);
            }
        }
    }
    Ok(())
}

fn decode_and_check_redirect_layer(
    src: &str,
    dst: &mut [u8],
    is_relative: bool,
) -> Result<Option<usize>, RedirectError> {
    let mut in_authority = !is_relative;
    let outcome = decode_percent_into_slice(src, dst, |b| {
        if b == b'\\' || b < 0x20 || b == 0x7f {
            return true;
        }
        if in_authority {
            if b == b'@' {
                return true;
            }
            if matches!(b, b'/' | b'?' | b'#') {
                in_authority = false;
            }
        }
        false
    })
    .ok_or(RedirectError::UnsafeRedirect)?;

    match outcome {
        PercentDecode::Unchanged(_) => Ok(None),
        PercentDecode::Decoded(decoded) => {
            validate_decoded_redirect_layer(decoded, is_relative)?;
            Ok(Some(decoded.len()))
        }
    }
}

/// فحص تكراري للطبقات المفكّكة (حتى 4 جولات) عبر مخزنَي مكدس متناوبين (4 KiB إجمالاً)
/// بصفر تخصيص كومة، مع رفض أي `%` متبقٍ بعد الطبقة الرابعة.
fn validate_redirect_percent_layers(initial: &str, is_relative: bool) -> Result<(), RedirectError> {
    if !initial.as_bytes().contains(&b'%') {
        return Ok(());
    }

    let mut buf_a = [0u8; DEFAULT_MAX_REDIRECT_TARGET_BYTES];
    let mut buf_b = [0u8; DEFAULT_MAX_REDIRECT_TARGET_BYTES];

    let Some(mut cur_len) = decode_and_check_redirect_layer(initial, &mut buf_a, is_relative)?
    else {
        return Ok(());
    };
    let mut use_a_as_src = true;

    for _ in 1..MAX_PERCENT_DECODE_LAYERS {
        let next_len = if use_a_as_src {
            let src = buf_a
                .get(..cur_len)
                .and_then(|bytes| std::str::from_utf8(bytes).ok())
                .ok_or(RedirectError::UnsafeRedirect)?;
            decode_and_check_redirect_layer(src, &mut buf_b, is_relative)?
        } else {
            let src = buf_b
                .get(..cur_len)
                .and_then(|bytes| std::str::from_utf8(bytes).ok())
                .ok_or(RedirectError::UnsafeRedirect)?;
            decode_and_check_redirect_layer(src, &mut buf_a, is_relative)?
        };

        let Some(len) = next_len else {
            return Ok(());
        };
        cur_len = len;
        use_a_as_src = !use_a_as_src;
    }

    // إذا بقي أي `%` بعد 4 طبقات فك، نرفضه كترميز متعدد مشبوه أو مشوّه
    let final_slice = if use_a_as_src {
        buf_a.get(..cur_len).unwrap_or_default()
    } else {
        buf_b.get(..cur_len).unwrap_or_default()
    };
    if final_slice.contains(&b'%') {
        return Err(RedirectError::UnsafeRedirect);
    }
    Ok(())
}

/// يتحقق من أن هدف إعادة التوجيه مسار نسبي آمن أو مضيف `https://` ضمن قائمة السماح
/// وبمنفذ مسموح افتراضيًا (`443` فقط لـ HTTPS؛ لتخصيص المنافذ استخدم [`validate_safe_redirect_with_ports`]).
///
/// يرفض:
/// - `//evil.com` و `/\evil.com` (حيث تطبّع المتصفحات `\` إلى `/` وفق WHATWG URL Standard).
/// - تجاوزات الترميز النسبي والمزدوج: `/%5cevil.com`، `/%5Cevil.com`، `/%2f%2fevil.com`،
///   `/%2fevil.com`، `/%2f%5cevil.com`، `/%255cevil.com`، و`/%252f%252fevil.com`.
/// - أحرف التحكم الخام والمشفّرة (`%00`..`%1f`, `%7f`, `%0d%0a`) و`javascript:` وخدع `@`.
/// - أي منفذ صريح خارج قائمة السماح (مثل `:80` أو `:8080` أو `:8443` عند استخدام القائمة الافتراضية).
pub fn validate_safe_redirect<'a>(
    target: &'a str,
    allowed_hosts: &[&str],
) -> Result<&'a str, RedirectError> {
    validate_safe_redirect_with_ports(target, allowed_hosts, &[443])
}

/// يتحقق من أن هدف إعادة التوجيه مسار نسبي آمن أو مضيف `https://` ضمن قائمة السماح
/// ومنفذ ضمن `allowed_ports` (المنفذ الضمني `443` يُفحص أيضًا مقابل `allowed_ports`).
pub fn validate_safe_redirect_with_ports<'a>(
    target: &'a str,
    allowed_hosts: &[&str],
    allowed_ports: &[u16],
) -> Result<&'a str, RedirectError> {
    if target.is_empty()
        || target.len() > DEFAULT_MAX_REDIRECT_TARGET_BYTES
        || target
            .chars()
            .any(|c| c == '\\' || c.is_control() || c.is_whitespace())
    {
        return Err(RedirectError::UnsafeRedirect);
    }

    if target.starts_with('/') {
        if target.starts_with("//") {
            return Err(RedirectError::UnsafeRedirect);
        }
        validate_redirect_percent_layers(target, true)?;
        return Ok(target);
    }

    let Ok(parsed) = ValidatedAuthority::<HttpsUrl>::parse_url(target) else {
        return Err(RedirectError::UnsafeRedirect);
    };
    if !allowed_ports.contains(&parsed.port()) {
        return Err(RedirectError::UnsafeRedirect);
    }
    if !allowed_hosts
        .iter()
        .any(|allowed| AuthorityHost::parse_bare(allowed).is_ok_and(|host| host == parsed.host()))
    {
        return Err(RedirectError::UnsafeRedirect);
    }
    let Some((scheme, rest)) = target.split_once("://") else {
        return Err(RedirectError::UnsafeRedirect);
    };
    let raw_authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if !scheme.eq_ignore_ascii_case("https") || raw_authority.contains('@') {
        return Err(RedirectError::UnsafeRedirect);
    }

    // التحقق من عدم إخفاء `\` أو أحرف تحكم أو `@` مشفّرة داخل المضيف/المسار/الاستعلام بعد المضيف المسموح
    validate_redirect_percent_layers(rest, false)?;
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_safe_redirect_enforces_pre_decode_length_cap() {
        let allowed = ["app.example.com"];

        // Relative target at exact boundary succeeds; +1 byte fails closed.
        let exact_rel = format!("/{}", "a".repeat(DEFAULT_MAX_REDIRECT_TARGET_BYTES - 1));
        assert_eq!(exact_rel.len(), DEFAULT_MAX_REDIRECT_TARGET_BYTES);
        assert_eq!(
            validate_safe_redirect(&exact_rel, &allowed),
            Ok(exact_rel.as_str())
        );

        let over_rel = format!("/{}", "a".repeat(DEFAULT_MAX_REDIRECT_TARGET_BYTES));
        assert_eq!(
            validate_safe_redirect(&over_rel, &allowed),
            Err(RedirectError::UnsafeRedirect)
        );

        // Absolute HTTPS target at exact boundary succeeds; +1 byte fails closed.
        let prefix = "https://app.example.com/";
        let exact_abs = format!(
            "{prefix}{}",
            "b".repeat(DEFAULT_MAX_REDIRECT_TARGET_BYTES - prefix.len())
        );
        assert_eq!(exact_abs.len(), DEFAULT_MAX_REDIRECT_TARGET_BYTES);
        assert_eq!(
            validate_safe_redirect(&exact_abs, &allowed),
            Ok(exact_abs.as_str())
        );

        let over_abs = format!(
            "{prefix}{}",
            "b".repeat(DEFAULT_MAX_REDIRECT_TARGET_BYTES - prefix.len() + 1)
        );
        assert_eq!(
            validate_safe_redirect(&over_abs, &allowed),
            Err(RedirectError::UnsafeRedirect)
        );
    }

    #[test]
    fn validate_safe_redirect_handles_multi_layer_encoded_targets() {
        let allowed = ["app.example.com"];

        // 1-layer and 4-layer benign relative and HTTPS targets succeed.
        let rel_1 = "/settings/hello%20world";
        let rel_4 = "/settings/%25252561";
        assert_eq!(validate_safe_redirect(rel_1, &allowed), Ok(rel_1));
        assert_eq!(validate_safe_redirect(rel_4, &allowed), Ok(rel_4));

        let abs_1 = "https://app.example.com/users/@alice?q=hello%20world";
        let abs_4 = "https://app.example.com/docs/%25252561";
        assert_eq!(validate_safe_redirect(abs_1, &allowed), Ok(abs_1));
        assert_eq!(validate_safe_redirect(abs_4, &allowed), Ok(abs_4));

        // 5-layer encoding is rejected as excessive nesting.
        assert_eq!(
            validate_safe_redirect("/settings/%2525252561", &allowed),
            Err(RedirectError::UnsafeRedirect)
        );
        assert_eq!(
            validate_safe_redirect("https://app.example.com/docs/%2525252561", &allowed),
            Err(RedirectError::UnsafeRedirect)
        );

        // 4-layer hidden backslash, slash, control byte, and leading space are rejected.
        for malicious in [
            "/%2525255cevil.com",
            "/%2525252fevil.com",
            "/%20evil.com",
            "/path%2525250d%2525250aHeader:x",
            "https://app.example.com/path%2525255csub",
            "https://app.example.com/path%25252500",
        ] {
            assert_eq!(
                validate_safe_redirect(malicious, &allowed),
                Err(RedirectError::UnsafeRedirect),
                "expected UnsafeRedirect for {malicious}"
            );
        }
    }
}
