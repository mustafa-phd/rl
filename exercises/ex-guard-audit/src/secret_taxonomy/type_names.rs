//! تصنيف أسماء البنى والتعدادات بحدود الكلمات (`CamelCase`/`snake_case`) لمدقّق الأسرار.

use super::{SECRET_KEY_QUALIFIERS, eq_any_ascii_ci};
use ex_ast_core::shared::strip_raw_ident_str;

/// مكرّر صفري التخصيص يقسّم معرّفًا (`CamelCase` أو `snake_case`) إلى كلمات على حدود الكلمات.
struct IdentWords<'a> {
    rest: &'a str,
}

impl<'a> IdentWords<'a> {
    fn new(ident: &'a str) -> Self {
        Self {
            rest: strip_raw_ident_str(ident),
        }
    }
}

impl<'a> Iterator for IdentWords<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<Self::Item> {
        self.rest = self.rest.trim_start_matches('_');
        if self.rest.is_empty() {
            return None;
        }
        let bytes = self.rest.as_bytes();
        let mut end = 1;
        while let Some(&cur) = bytes.get(end) {
            if cur == b'_' {
                break;
            }
            let prev = bytes.get(end - 1).copied().unwrap_or(b'_');
            let next_is_lower = bytes.get(end + 1).is_some_and(u8::is_ascii_lowercase);
            if cur.is_ascii_uppercase()
                && (prev.is_ascii_lowercase()
                    || prev.is_ascii_digit()
                    || (prev.is_ascii_uppercase() && next_is_lower))
            {
                break;
            }
            end += 1;
        }
        let word = &self.rest[..end];
        self.rest = &self.rest[end..];
        Some(word)
    }
}

#[rustfmt::skip]
const UNCONDITIONAL_NON_SECRET_TYPE_MODIFIERS: &[&str] = &[
    "public", "verifying",
];

#[rustfmt::skip]
const WEAK_NON_SECRET_TYPE_MODIFIERS: &[&str] = &[
    "idempotency", "cache", "fuzz", "scratch",
];

#[rustfmt::skip]
const HARD_NON_SECRET_TYPE_TAIL_WORDS: &[&str] = &[
    "error", "scope", "policy", "sizes", "finding", "id",
    "claims", "host", "provenance", "lease", "decision", "scan",
    "metadata", "summary", "report", "kind", "mode",
    "type", "format", "version", "url", "uri",
];

#[rustfmt::skip]
const AMBIGUOUS_NON_SECRET_TYPE_TAIL_WORDS: &[&str] = &[
    "status", "binding", "params", "verified",
];

#[rustfmt::skip]
const CONTAINER_NON_SECRET_TYPE_TAIL_WORDS: &[&str] = &[
    "config", "store", "record", "guard", "header", "request", "info",
];

#[rustfmt::skip]
const SECRET_TYPE_STRONG_WORDS: &[&str] = &[
    "secret", "secrets", "password", "passwd", "passphrase", "pepper",
    "hmac", "credential", "credentials", "signer", "otp", "totp",
];

#[rustfmt::skip]
const SECRET_TOKEN_TYPE_QUALIFIERS: &[&str] = &[
    "auth", "bearer", "session", "csrf", "refresh", "access", "api", "secret",
    "oauth", "jwt", "paseto", "reset", "recovery", "raw", "unverified",
    "signed", "encrypted", "identity", "id", "mfa", "otp", "totp", "remember",
    "delegation", "bootstrap", "invite", "service",
];

const NON_SECRET_KEY_QUALIFIERS: &[&str] = &["canonical", "ed25519"];

/// يتحقق بحدود الكلمات مما إذا كان اسم النوع يحتوي على كلمة سرّية قوية (`secret`, `password`, `hmac`, ...).
#[must_use]
pub fn has_strong_secret_type_word(name: &str) -> bool {
    IdentWords::new(name).any(|w| eq_any_ascii_ci(w, SECRET_TYPE_STRONG_WORDS))
}

/// يتحقق بحدود الكلمات مما إذا كان اسم النوع يحمل مُعدِّلًا غير سري غير مشروط (`public`/`verifying`)
/// أو لاحقة وصفية غير مشروطة (`error`, `policy`, `finding`, `kind`, `metadata`, ...).
#[must_use]
pub fn is_unconditional_non_secret_type_name(name: &str) -> bool {
    let mut last = "";
    let mut count = 0usize;
    let mut has_uncond_mod = false;
    for w in IdentWords::new(name) {
        has_uncond_mod |= eq_any_ascii_ci(w, UNCONDITIONAL_NON_SECRET_TYPE_MODIFIERS);
        last = w;
        count += 1;
    }
    count == 0 || has_uncond_mod || eq_any_ascii_ci(last, HARD_NON_SECRET_TYPE_TAIL_WORDS)
}

/// يتحقق مما إذا كان اسم النوع أو المتغير أو الحقل يحمل دلالة سرّية صريحة
/// (كلمة سرّية قوية، أو `key`/`keys` مقترنة بمحدّد سري، أو `token` مقترنة بمحدّد سري)
/// دون احتساب `key` العارية (مثل `MissingKey`/`DuplicateKey`/`InvalidTrailerKey` في تعدادات الأخطاء).
#[must_use]
pub fn is_explicit_secret_name(name: &str) -> bool {
    if is_unconditional_non_secret_type_name(name) {
        return false;
    }
    let mut count = 0usize;
    let mut last = "";
    let mut has_strong = false;
    let mut has_key_word = false;
    let mut has_secret_key_qual = false;
    let mut has_token_qual = false;
    for w in IdentWords::new(name) {
        let is_strong = eq_any_ascii_ci(w, SECRET_TYPE_STRONG_WORDS);
        has_strong |= is_strong;
        has_key_word |= w.eq_ignore_ascii_case("key") || w.eq_ignore_ascii_case("keys");
        has_secret_key_qual |= eq_any_ascii_ci(w, SECRET_KEY_QUALIFIERS) || is_strong;
        if !w.eq_ignore_ascii_case("token") {
            has_token_qual |= eq_any_ascii_ci(w, SECRET_TOKEN_TYPE_QUALIFIERS);
        }
        last = w;
        count += 1;
    }
    if count == 0 {
        return false;
    }
    if has_strong || (has_key_word && has_secret_key_qual) {
        return true;
    }
    last.eq_ignore_ascii_case("token") && count > 1 && has_token_qual
}

/// يتحقق بحدود الكلمات (`CamelCase`/`snake_case`) مما إذا كان اسم نوع يُستثنى صراحةً من تصنيف الأسرار.
#[must_use]
pub fn is_non_secret_type_name(name: &str) -> bool {
    let mut first = "";
    let mut last = "";
    let mut count = 0usize;
    let mut has_uncond_mod = false;
    let mut has_weak_mod = false;
    let mut has_ed25519_canonical = false;
    let mut has_strong_secret = false;
    let mut has_secret_key_qual = false;
    for w in IdentWords::new(name) {
        if count == 0 {
            first = w;
        }
        has_uncond_mod |= eq_any_ascii_ci(w, UNCONDITIONAL_NON_SECRET_TYPE_MODIFIERS);
        has_weak_mod |= eq_any_ascii_ci(w, WEAK_NON_SECRET_TYPE_MODIFIERS);
        has_ed25519_canonical |= eq_any_ascii_ci(w, NON_SECRET_KEY_QUALIFIERS);
        let is_strong = eq_any_ascii_ci(w, SECRET_TYPE_STRONG_WORDS);
        has_strong_secret |= is_strong;
        has_secret_key_qual |= eq_any_ascii_ci(w, SECRET_KEY_QUALIFIERS) || is_strong;
        last = w;
        count += 1;
    }
    if count == 0 {
        return true;
    }
    if has_uncond_mod || eq_any_ascii_ci(last, HARD_NON_SECRET_TYPE_TAIL_WORDS) {
        return true;
    }
    if !has_strong_secret && !has_secret_key_qual {
        if has_weak_mod {
            return true;
        }
        if first.eq_ignore_ascii_case("verified") || first.eq_ignore_ascii_case("validated") {
            return true;
        }
        if eq_any_ascii_ci(last, AMBIGUOUS_NON_SECRET_TYPE_TAIL_WORDS) {
            return true;
        }
    }
    if eq_any_ascii_ci(last, CONTAINER_NON_SECRET_TYPE_TAIL_WORDS) && !has_strong_secret {
        return true;
    }
    if has_ed25519_canonical && !has_secret_key_qual {
        return true;
    }
    false
}

/// يصنّف اسم بنية أو تعداد بحدود الكلمات (`CamelCase`/`snake_case`) كنوع حامل للأسرار.
#[must_use]
pub fn is_secret_type_name(name: &str) -> bool {
    if is_non_secret_type_name(name) {
        return false;
    }
    let mut count = 0usize;
    let mut last = "";
    let mut has_strong = false;
    let mut has_key_word = false;
    let mut has_token_qual = false;
    for w in IdentWords::new(name) {
        has_strong |= eq_any_ascii_ci(w, SECRET_TYPE_STRONG_WORDS);
        has_key_word |= w.eq_ignore_ascii_case("key") || w.eq_ignore_ascii_case("keys");
        if !w.eq_ignore_ascii_case("token") {
            has_token_qual |= eq_any_ascii_ci(w, SECRET_TOKEN_TYPE_QUALIFIERS);
        }
        last = w;
        count += 1;
    }
    if count == 0 {
        return false;
    }
    if has_strong || has_key_word || last.eq_ignore_ascii_case("verifier") {
        return true;
    }
    if last.eq_ignore_ascii_case("token") {
        return count > 1 && has_token_qual;
    }
    false
}
