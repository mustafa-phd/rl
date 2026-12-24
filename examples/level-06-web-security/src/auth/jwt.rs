//! التحقق الصارم من ترويسة ومطالبات `JWT HS256` وتفويض البدائيات إلى `token-primitives`.

use std::net::Ipv6Addr;
use token_primitives::{
    Hs256Key, JwtClaims, JwtError, JwtHeader, JwtHeaderPolicy, JwtValidationPolicy, SafeJwtHeader,
    SecretString,
};

fn is_valid_bare_allowlist_host(host: &str) -> bool {
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return inner.parse::<Ipv6Addr>().is_ok();
    }
    !host.is_empty() && !host.contains([':', '[', ']'])
}

/// يتحقق من أن رابط `jku`/`x5u` يستخدم `https://` فقط ويطابق أحد المضيفين والمنافذ المصرّح بهم
/// عبر التفويض إلى [`token_primitives::is_allowed_https_url`].
pub fn is_allowed_https_url_with_ports(
    url: &str,
    allowed_hosts: &[String],
    allowed_ports: &[u16],
) -> bool {
    let expanded: Vec<String> = allowed_hosts
        .iter()
        .filter(|host| is_valid_bare_allowlist_host(host))
        .flat_map(|host| {
            allowed_ports
                .iter()
                .filter(|&&port| port != 0)
                .map(move |port| format!("{host}:{port}"))
        })
        .collect();
    token_primitives::is_allowed_https_url(url, &expanded)
}

/// يتحقق من أمان ترويسة JWT عبر التفويض المباشر إلى [`token_primitives::validate_jwt_header`].
pub fn validate_jwt_header(
    header: &JwtHeader,
    policy: &JwtHeaderPolicy<'_>,
) -> Result<(), JwtError> {
    token_primitives::validate_jwt_header(header, policy)
}

/// ينشئ JWT موقَّعًا بـ `HS256` باستخدام [`SafeJwtHeader`] ومفتاح [`Hs256Key`] محمي بـ `ZeroizeOnDrop`
/// عبر التفويض إلى [`token_primitives::sign_jwt_hs256_with_header`] ويعيد الرمز داخل [`SecretString`].
pub fn sign_jwt_hs256(
    key: &Hs256Key,
    header: &SafeJwtHeader,
    claims: &JwtClaims,
) -> Result<SecretString, JwtError> {
    token_primitives::sign_jwt_hs256_with_header(key, header, claims)
}

/// يتحقق بشكل صارم من JWT موقَّع بـ `HS256` دون أي تخصيصات `String` لمدخل التوقيع أو السياسة
/// عبر التفويض إلى [`token_primitives::verify_jwt_hs256`].
pub fn validate_jwt_hs256(
    token: &str,
    key: &Hs256Key,
    policy: &JwtValidationPolicy<'_>,
) -> Result<JwtClaims, JwtError> {
    token_primitives::verify_jwt_hs256(token, key, policy)
}
