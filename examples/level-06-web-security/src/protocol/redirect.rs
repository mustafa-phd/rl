//! حارس Open Redirect لمنع إعادة التوجيه إلى مضيفين غير موثوقين أو ترميزات مزدوجة مشبوهة.

use authority_primitives::{AuthorityHost, HttpsUrl, ValidatedAuthority};
use std::borrow::Cow;
use thiserror::Error;

use super::encoding::{
    MAX_PERCENT_DECODE_LAYERS, contains_forbidden_control_or_backslash, strict_percent_decode_once,
};

/// السقف الافتراضي لطول هدف إعادة التوجيه بالبايتات قبل حلقات فك الترميز النسبي (2 KiB).
pub const DEFAULT_MAX_REDIRECT_TARGET_BYTES: usize = 2 * 1024;

/// أخطاء التحقق من أهداف إعادة التوجيه.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RedirectError {
    #[error("unsafe redirect target rejected")]
    UnsafeRedirect,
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
        || target.chars().any(|c| c.is_control() || c.is_whitespace())
        || contains_forbidden_control_or_backslash(target)
    {
        return Err(RedirectError::UnsafeRedirect);
    }

    if target.starts_with('/') {
        if target.starts_with("//") {
            return Err(RedirectError::UnsafeRedirect);
        }

        // فحص تكراري للطبقات المفكّكة (حتى 4 جولات) لصدّ /%5cevil.com و /%2f%2fevil.com والترميز المزدوج
        let mut current = Cow::Borrowed(target);
        for _ in 0..MAX_PERCENT_DECODE_LAYERS {
            let (next, changed) =
                strict_percent_decode_once(&current).ok_or(RedirectError::UnsafeRedirect)?;
            if !changed {
                return Ok(target);
            }
            if !next.starts_with('/')
                || next.starts_with("//")
                || contains_forbidden_control_or_backslash(&next)
                || next
                    .chars()
                    .any(|c| c.is_control() || (c.is_whitespace() && c != ' '))
                || next
                    .chars()
                    .nth(1)
                    .is_some_and(|c| c == '/' || c == '\\' || c.is_control() || c.is_whitespace())
            {
                return Err(RedirectError::UnsafeRedirect);
            }
            current = Cow::Owned(next.into_owned());
        }
        // إذا بقي `%` قابل للفك بعد 4 طبقات، نرفضه كترميز متعدد مشبوه
        let (_, still_changing) =
            strict_percent_decode_once(&current).ok_or(RedirectError::UnsafeRedirect)?;
        if still_changing {
            return Err(RedirectError::UnsafeRedirect);
        }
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

    // التحقق من عدم إخفاء `\` أو أحرف تحكم مشفّرة داخل المسار/الاستعلام بعد المضيف المسموح
    let mut current = Cow::Borrowed(rest);
    for _ in 0..MAX_PERCENT_DECODE_LAYERS {
        let (next, changed) =
            strict_percent_decode_once(&current).ok_or(RedirectError::UnsafeRedirect)?;
        if !changed {
            return Ok(target);
        }
        if contains_forbidden_control_or_backslash(&next)
            || next
                .chars()
                .any(|c| c.is_control() || (c.is_whitespace() && c != ' '))
        {
            return Err(RedirectError::UnsafeRedirect);
        }
        let decoded_authority = next.split(['/', '?', '#']).next().unwrap_or("");
        if decoded_authority.contains('@') {
            return Err(RedirectError::UnsafeRedirect);
        }
        current = Cow::Owned(next.into_owned());
    }
    let (_, still_changing) =
        strict_percent_decode_once(&current).ok_or(RedirectError::UnsafeRedirect)?;
    if still_changing {
        return Err(RedirectError::UnsafeRedirect);
    }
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
}
