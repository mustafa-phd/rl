//! تصنيف تركيبي صفري التخصيص لأسماء حقول الأسرار ودوال إصدار الرموز والجلسات.
//!
//! تتشارك هذه الوحدة كلٌّ من `ex-ast-core` (`verifier_audit`) و`ex-guard-audit`
//! (`secret_guards` و`extra_guards`) لتفادي تكرار قوائم الأسرار وتوحيد رصد
//! `password_hash` و`csrf_token` و`session_id` و`session_token` و`create_session`.

mod type_names;
pub use type_names::{
    has_strong_secret_type_word, is_explicit_secret_name, is_non_secret_type_name,
    is_secret_type_name, is_unconditional_non_secret_type_name,
};

use ex_ast_core::shared::{contains_ascii_case_insensitive, strip_raw_ident_str};

const SINGLE_WORD_SECRET_ROOTS: &[&str] = &[
    "secret",
    "password",
    "passwd",
    "passphrase",
    "pepper",
    "mac",
    "hmac",
    "digest",
    "salt",
    "seed",
    "token",
    "credential",
    "credentials",
    "otp",
    "totp",
];

const COMPOUND_SECRET_TAIL_ROOTS: &[&str] = &[
    "secret",
    "secrets",
    "password",
    "passwd",
    "passphrase",
    "pepper",
    "salt",
    "seed",
    "hmac",
    "token",
    "credential",
    "credentials",
    "otp",
    "totp",
];

const NON_SECRET_METADATA_SUFFIXES: &[&str] = &[
    "type",
    "count",
    "len",
    "length",
    "size",
    "ttl",
    "alg",
    "algorithm",
    "name",
    "label",
    "version",
    "format",
    "kind",
    "mode",
    "status",
    "state",
    "age",
    "lifetime",
    "timeout",
    "window",
    "limit",
    "max",
    "min",
    "cap",
    "capacity",
    "budget",
    "cost",
    "params",
    "config",
    "policy",
    "error",
    "err",
    "url",
    "uri",
    "path",
    "dir",
    "file",
    "source",
    "header",
    "issuer",
    "audience",
    "subject",
    "scope",
    "scopes",
    "prefix",
    "hint",
    "index",
    "idx",
    "secs",
    "ms",
    "ns",
    "duration",
    "at",
    "ts",
    "timestamp",
    "created",
    "updated",
    "issued",
    "expires",
    "expiry",
    "exp",
    "origin",
    "context",
    "sha256",
    "principal",
];

const SECRET_KEY_QUALIFIERS: &[&str] = &[
    "secret",
    "private",
    "signing",
    "hmac",
    "mac",
    "master",
    "raw",
    "api",
    "session",
    "encryption",
    "enc",
    "cipher",
    "aes",
    "aead",
    "kek",
    "dek",
    "root",
    "auth",
    "token",
    "jwt",
    "paseto",
    "pepper",
    "shared",
    "derived",
    "kdf",
    "wrapping",
    "wrap",
    "unwrapped",
];

const SECRET_HASH_QUALIFIERS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "session",
    "pin",
    "otp",
    "totp",
    "api",
    "key",
    "credential",
    "credentials",
    "auth",
    "recovery",
    "reset",
    "csrf",
    "bearer",
    "cookie",
];

const SECRET_BYTES_QUALIFIERS: &[&str] = &[
    "secret",
    "key",
    "password",
    "passwd",
    "passphrase",
    "token",
    "hmac",
    "mac",
    "pepper",
    "salt",
    "seed",
    "session",
    "private",
    "signing",
    "master",
    "otp",
    "totp",
    "credential",
    "credentials",
];

const SECRET_CODE_QUALIFIERS: &[&str] = &[
    "otp",
    "totp",
    "expected",
    "auth",
    "recovery",
    "backup",
    "verification",
    "reset",
    "mfa",
    "secret",
    "pin",
];

const SECRET_COOKIE_QUALIFIERS: &[&str] = &[
    "session", "auth", "csrf", "remember", "me", "secret", "raw", "signed",
];

const STRONG_UNCONDITIONAL_SECRET_ROOTS: &[&str] = &[
    "secret",
    "secrets",
    "password",
    "passwd",
    "passphrase",
    "pepper",
    "hmac",
    "totp",
];

fn eq_any_ascii_ci(seg: &str, candidates: &[&str]) -> bool {
    candidates.iter().any(|c| seg.eq_ignore_ascii_case(c))
}

/// يصنّف اسم حقل `snake_case` كمادة سرية خام دون أي تخصيص على الكومة، مع استبعاد
/// البيانات الوصفية غير السرية مثل `public_key` و`key_id` و`token_type` و`hash_alg` و`session_ttl`.
#[must_use]
pub fn is_secret_field_name(name: &str) -> bool {
    let ident = strip_raw_ident_str(name);
    let mut count = 0usize;
    let mut prev: Option<&str> = None;
    let mut last = "";
    let mut has_public = false;
    let mut has_strong_root = false;
    let mut has_secret_key_pair = false;
    let mut has_key_qual = false;
    let mut has_hash_qual = false;
    let mut has_digest_qual = false;
    let mut has_bytes_qual = false;
    let mut has_code_qual = false;
    let mut has_cookie_qual = false;

    for seg in ident.split('_').filter(|s| !s.is_empty()) {
        if count > 0 {
            let prior = last;
            has_key_qual |= eq_any_ascii_ci(prior, SECRET_KEY_QUALIFIERS);
            let hq = eq_any_ascii_ci(prior, SECRET_HASH_QUALIFIERS);
            has_hash_qual |= hq;
            has_digest_qual |=
                hq || prior.eq_ignore_ascii_case("hmac") || prior.eq_ignore_ascii_case("mac");
            has_bytes_qual |= eq_any_ascii_ci(prior, SECRET_BYTES_QUALIFIERS);
            has_code_qual |= eq_any_ascii_ci(prior, SECRET_CODE_QUALIFIERS);
            has_cookie_qual |= eq_any_ascii_ci(prior, SECRET_COOKIE_QUALIFIERS);
            if seg.eq_ignore_ascii_case("key") && has_key_qual {
                has_secret_key_pair = true;
            }
            prev = Some(prior);
        }
        has_public |= seg.eq_ignore_ascii_case("public")
            || seg.eq_ignore_ascii_case("pub")
            || seg.eq_ignore_ascii_case("verifying");
        has_strong_root |= eq_any_ascii_ci(seg, STRONG_UNCONDITIONAL_SECRET_ROOTS);
        last = seg;
        count += 1;
    }

    if count == 0 || has_public {
        return false;
    }
    if count == 1 {
        return eq_any_ascii_ci(last, SINGLE_WORD_SECRET_ROOTS);
    }
    if eq_any_ascii_ci(last, NON_SECRET_METADATA_SUFFIXES) {
        return false;
    }
    if last.eq_ignore_ascii_case("id") {
        return prev.is_some_and(|p| p.eq_ignore_ascii_case("session"));
    }
    if eq_any_ascii_ci(last, COMPOUND_SECRET_TAIL_ROOTS) || has_strong_root || has_secret_key_pair {
        return true;
    }
    if last.eq_ignore_ascii_case("key") {
        return has_key_qual;
    }
    if last.eq_ignore_ascii_case("hash") {
        return has_hash_qual;
    }
    if last.eq_ignore_ascii_case("digest") {
        return has_digest_qual;
    }
    if last.eq_ignore_ascii_case("mac") {
        return has_hash_qual || prev.is_some_and(|p| p.eq_ignore_ascii_case("expected"));
    }
    if last.eq_ignore_ascii_case("bytes")
        || last.eq_ignore_ascii_case("material")
        || last.eq_ignore_ascii_case("buf")
        || last.eq_ignore_ascii_case("raw")
    {
        return has_bytes_qual;
    }
    if last.eq_ignore_ascii_case("code") {
        return has_code_qual;
    }
    if last.eq_ignore_ascii_case("cookie") {
        return has_cookie_qual;
    }
    false
}

const NON_SECRET_SINGLE_WORDS: &[&str] = &[
    "id",
    "kid",
    "iss",
    "sub",
    "aud",
    "jti",
    "iat",
    "nbf",
    "email",
    "username",
    "role",
    "roles",
    "tenant",
    "description",
    "fingerprint",
    "principal",
    "origin",
];

/// يتحقق دون تخصيص مما إذا كان اسم الحقل يمثّل بيانات وصفية غير سرية أو مفتاحًا عامًا
/// (مثل `key_id`, `public_key`, `issuer`, `alg`, `created_at`, `token_type`) ينبغي استبعاده
/// عند وراثة سياق سرية البنية أو التعداد.
#[must_use]
pub fn is_non_secret_metadata_or_public_field(name: &str) -> bool {
    let ident = strip_raw_ident_str(name);
    let mut count = 0usize;
    let mut prev: Option<&str> = None;
    let mut prev2: Option<&str> = None;
    let mut last = "";
    let mut has_public = false;
    for seg in ident.split('_').filter(|s| !s.is_empty()) {
        if count > 0 {
            prev2 = prev;
            prev = Some(last);
        }
        has_public |= seg.eq_ignore_ascii_case("public")
            || seg.eq_ignore_ascii_case("pub")
            || seg.eq_ignore_ascii_case("verifying");
        last = seg;
        count += 1;
    }
    if count == 0 {
        return false;
    }
    if has_public {
        return true;
    }
    if eq_any_ascii_ci(last, NON_SECRET_METADATA_SUFFIXES) {
        return true;
    }
    if last.eq_ignore_ascii_case("hash")
        && prev.is_some_and(|p| p.eq_ignore_ascii_case("id"))
        && prev2.is_some_and(|p| p.eq_ignore_ascii_case("rp"))
    {
        return true;
    }
    if last.eq_ignore_ascii_case("id") {
        return !prev.is_some_and(|p| p.eq_ignore_ascii_case("session"));
    }
    count == 1 && eq_any_ascii_ci(last, NON_SECRET_SINGLE_WORDS)
}

/// أهداف التوقيع التي تُعدّ إصدارًا لبيانات اعتماد سرية عند اقترانها بـ `sign_*`.
pub const SIGN_ISSUER_TARGETS: &[&str] =
    &["jws", "jwt", "paseto", "token", "cookie", "csrf", "session"];

/// أهداف الختم التي تُعدّ إصدارًا لبيانات اعتماد سرية عند اقترانها بـ `seal_*`.
pub const SEAL_ISSUER_TARGETS: &[&str] = &["paseto", "token", "cookie", "session"];

/// أفعال الإصدار الموحَّدة للدوال الحرّة وأساليب الأنواع والسمات (بما فيها `create`).
pub const ISSUE_VERBS: &[&str] = &[
    "issue",
    "mint",
    "create",
    "generate",
    "rotate",
    "verify_and_rotate",
];

/// كائنات الإصدار الموحَّدة (بما فيها `session` و`session_id` و`token` و`csrf`).
pub const ISSUE_OBJECTS: &[&str] = &[
    "token",
    "jwt",
    "jws",
    "paseto",
    "cookie",
    "csrf",
    "api_key",
    "remember_me",
    "session",
    "session_id",
    "recovery",
    "bearer",
];

/// كلمات مفاتيح أسماء أنواع/سمات مُصدِري الرموز والجلسات.
pub const ISSUER_IMPL_TYPE_KEYWORDS: &[&str] = &[
    "token",
    "cookie",
    "csrf",
    "rememberme",
    "apikey",
    "session",
    "recovery",
    "jwt",
    "jws",
    "paseto",
];

fn matches_ident_or_prefix(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('_'))
}

/// يتحقق مما إذا كان اسم الدالة يطابق مُصدِر رمز/ملف ارتباط/جلسة (مثل `create_session` أو `issue_csrf_token`).
#[must_use]
pub fn is_token_issuer_fn_name(name: &str) -> bool {
    let name = strip_raw_ident_str(name);
    if let Some(rest) = name.strip_prefix("sign_") {
        return SIGN_ISSUER_TARGETS
            .iter()
            .any(|t| matches_ident_or_prefix(rest, t));
    }
    if let Some(rest) = name.strip_prefix("seal_") {
        return SEAL_ISSUER_TARGETS
            .iter()
            .any(|t| matches_ident_or_prefix(rest, t));
    }
    for verb in ISSUE_VERBS {
        if let Some(rest) = name
            .strip_prefix(verb)
            .and_then(|tail| tail.strip_prefix('_'))
        {
            return ISSUE_OBJECTS.iter().any(|kw| rest.contains(kw));
        }
    }
    false
}

/// يتحقق مما إذا كان اسم النوع/السمة يطابق نوعًا مُصدِرًا للرموز أو الجلسات.
#[must_use]
pub fn is_token_issuer_impl_type(type_name: &str) -> bool {
    let type_name = strip_raw_ident_str(type_name);
    ISSUER_IMPL_TYPE_KEYWORDS
        .iter()
        .any(|kw| contains_ascii_case_insensitive(type_name, kw))
}

/// يتحقق مما إذا كان اسم الأسلوب داخل `impl`/`trait` لمُصدِر رموز/جلسات يطابق فعل إصدار موحَّدًا.
#[must_use]
pub fn is_token_issuer_method_name(name: &str) -> bool {
    let name = strip_raw_ident_str(name);
    ISSUE_VERBS
        .iter()
        .copied()
        .chain(["sign", "seal"])
        .any(|verb| matches_ident_or_prefix(name, verb))
}

/// لاحقات أدوار السمات الأمنية التي يجب ختمها بوحدة خاصة (`mod sealed`) لمنع التزوير الخارجي.
pub const SECURITY_TRAIT_ROLE_SUFFIXES: &[&str] = &[
    "Verifier",
    "Signer",
    "Authenticator",
    "TokenIssuer",
    "Authorizer",
    "KeyStore",
    "Guard",
];

/// يصنّف اسم سمة أمنية تتطلب ختمًا بوحدة خاصة (`*Verifier`, `*Signer`, `*Authenticator`,
/// `*TokenIssuer`, `*Authorizer`, `*KeyStore`, `*Guard`) دون أي تخصيص على الكومة،
/// مع استبعاد السمات القابلة للتمديد عمدًا مثل `ContentHook` أو `KekProvider`.
#[must_use]
pub fn is_sealed_security_trait_name(name: &str) -> bool {
    let ident = strip_raw_ident_str(name);
    SECURITY_TRAIT_ROLE_SUFFIXES
        .iter()
        .any(|suffix| ident.ends_with(suffix))
}
