//! سياسات التحقق من ترويسات `JWT`، فحص `kid`، تطبيع `typ`، وقائمة سماح روابط `jku`/`x5u`.

use super::{JwtError, JwtHeader, JwtHeaderRef};
use authority_primitives::{AuthorityHost, HttpsUrl, ValidatedAuthority};

/// سياسة التحقق من خوارزمية التوقيع `alg` في ترويسة `JWT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlgorithmPolicy<'a> {
    /// قائمة سماح صارمة بفشل مغلق: ترفض أي خوارزمية غير مدرجة فيها (بما في ذلك القائمة الفارغة).
    AllowList(&'a [&'a str]),
}

/// سياسة التحقق من أمان محارف معرّف المفتاح `kid` في ترويسة `JWT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KidValidationMode {
    /// فرض فحص محارف `kid` الآمنة داخل `validate_jwt_header` (منع اجتياز المسار ومحارف التحكم).
    EnforceSafeChars,
    /// تأجيل فحص `kid` عندما تتحقق السياسة الأعلى من مطابقة `pinned_kid` الصريحة ثم تفحصه.
    SkipWhenPinned,
}

/// سياسة التحقق الموحّدة لترويسة `JWT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtHeaderPolicy<'a> {
    /// سياسة تثبيت خوارزمية `alg` عبر قائمة سماح بفشل مغلق.
    pub algorithm_policy: AlgorithmPolicy<'a>,
    /// قيمة `typ` المتوقّعة (تطبيع `application/` ومقارنة غير حساسة لحالة الأحرف وفق RFC 7515 / RFC 9068).
    pub expected_typ: Option<&'a str>,
    /// قائمة المضيفين (أو `host:port`) المسموح بهم في `jku`/`x5u` (فارغة افتراضيًا لرفض أي رابط خارجي).
    pub allowed_jku_hosts: &'a [String],
    /// وضع فحص محارف `kid` الآمنة داخل `validate_jwt_header`.
    pub kid_validation: KidValidationMode,
}

impl<'a> JwtHeaderPolicy<'a> {
    /// سياسة صارمة بقائمة سماح مغلقة بلا أي روابط `jku`/`x5u` مع فحص `kid`.
    pub const fn strict_single_alg(
        allowed_algorithms: &'a [&'a str],
        expected_typ: Option<&'a str>,
    ) -> Self {
        Self::with_allowlist(allowed_algorithms, expected_typ)
    }

    /// سياسة صارمة بقائمة سماح مغلقة (`AlgorithmPolicy::AllowList`) بلا روابط `jku`/`x5u` مع فحص `kid`.
    pub const fn with_allowlist(
        allowed_algorithms: &'a [&'a str],
        expected_typ: Option<&'a str>,
    ) -> Self {
        Self {
            algorithm_policy: AlgorithmPolicy::AllowList(allowed_algorithms),
            expected_typ,
            allowed_jku_hosts: &[],
            kid_validation: KidValidationMode::EnforceSafeChars,
        }
    }
}

/// يتحقق من أمان قيمة `kid` لمنع اجتياز المسار (`..` / `.` / `/` / `\`) وحقن أحرف التحكم.
pub fn validate_safe_kid(kid: &str) -> Result<(), JwtError> {
    if kid.is_empty()
        || kid == "."
        || kid.len() > 128
        || kid.contains("..")
        || kid.contains('/')
        || kid.contains('\\')
        || kid.contains('\0')
        || !kid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(JwtError::UnsafeKid);
    }
    Ok(())
}

/// يتحقق من أن رابط `jku`/`x5u` يستخدم `https://` فقط ويطابق أحد المضيفين المصرّح بهم ومنفذه المسموح
/// دون تهريب `authority`:
/// - قيد المضيف فقط (`"auth.example.com"` أو `"[2001:db8::1]"`) يطابق المنفذ `443` فقط (ضمنيًا أو `:443`).
/// - قيد `host:port` الصريح (`"auth.example.com:8443"` أو `"[2001:db8::1]:8443"`) يطابق ذلك المضيف وذلك المنفذ حصرًا.
/// - تُقارن عناوين IPv6 المحصورة بأقواس مربعة (`RFC 3986`) بصورتها القياسية، وتُرفض المنافذ الصفرية أو ذات الأصفار البادئة مثل `:000443`.
pub fn is_allowed_https_url(url: &str, allowed_hosts: &[impl AsRef<str>]) -> bool {
    let Ok(parsed_url) = ValidatedAuthority::<HttpsUrl>::parse_url(url) else {
        return false;
    };
    allowed_hosts.iter().any(|entry| {
        ValidatedAuthority::<HttpsUrl>::parse_authority(entry.as_ref())
            .is_ok_and(|allowed| allowed == parsed_url)
    })
}

/// يتحقق من أن رابط `jku`/`x5u` يستخدم `https://` فقط ويطابق أحد المضيفين المجردين (دون منفذ مضمّن)
/// وأحد المنافذ غير الصفرية المصرّح بها دون أي تخصيص كومة.
pub fn is_allowed_https_url_with_ports(
    url: &str,
    allowed_hosts: &[impl AsRef<str>],
    allowed_ports: &[u16],
) -> bool {
    let Ok(parsed_url) = ValidatedAuthority::<HttpsUrl>::parse_url(url) else {
        return false;
    };
    let port = parsed_url.port();
    if !allowed_ports.iter().any(|&p| p != 0 && p == port) {
        return false;
    }
    allowed_hosts.iter().any(|entry| {
        AuthorityHost::parse_bare(entry.as_ref())
            .is_ok_and(|allowed_host| allowed_host == parsed_url.host())
    })
}

/// يحلّل رقم منفذ TCP/HTTP صارم (`1..=65535`) دون أصفار بادئة أو إشارات أو محارف غير رقمية.
pub fn parse_strict_port(port_str: &str) -> Option<u16> {
    authority_primitives::parse_strict_port(port_str)
}

/// يطبّع قيمة `typ` وفق RFC 7515 §4.1.9 و RFC 9068 §§2.1/4 بإزالة بادئة `application/`
/// غير الحساسة لحالة الأحرف عندما لا يحتوي النوع الفرعي المتبقي على `/`.
pub fn normalize_jwt_typ(typ: &str) -> Option<&str> {
    if typ.is_empty() {
        return None;
    }
    if let Some((prefix, subtype)) = typ.split_once('/') {
        if prefix.eq_ignore_ascii_case("application")
            && !subtype.is_empty()
            && !subtype.contains('/')
        {
            Some(subtype)
        } else {
            None
        }
    } else {
        Some(typ)
    }
}

#[cold]
fn alg_none_error(alg: &str) -> JwtError {
    JwtError::AlgNoneForbidden(alg.to_owned())
}

#[cold]
fn disallowed_alg_error(alg: &str) -> JwtError {
    JwtError::DisallowedAlgorithm(alg.to_owned())
}

#[cold]
fn unsupported_crit_error(crit: &[impl AsRef<str>]) -> JwtError {
    JwtError::UnsupportedCriticalHeader(crit.iter().map(|s| s.as_ref().to_owned()).collect())
}

#[cold]
fn invalid_typ_error(expected: &str, actual: Option<&str>) -> JwtError {
    JwtError::InvalidTokenType {
        expected: expected.to_owned(),
        actual: actual.map(str::to_owned),
    }
}

fn validate_jwt_header_fields(
    alg: &str,
    typ: Option<&str>,
    kid: Option<&str>,
    jku: Option<&str>,
    x5u: Option<&str>,
    crit: Option<&[impl AsRef<str>]>,
    policy: &JwtHeaderPolicy<'_>,
) -> Result<(), JwtError> {
    if alg.trim().eq_ignore_ascii_case("none") {
        return Err(alg_none_error(alg));
    }
    if alg.is_empty() || alg.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(disallowed_alg_error(alg));
    }

    let AlgorithmPolicy::AllowList(algs) = policy.algorithm_policy;
    if algs.is_empty() || !algs.contains(&alg) {
        return Err(disallowed_alg_error(alg));
    }

    // RFC 7515 §4.1.11: أي معامل حرج غير مفهوم (أو قائمة crit فارغة) يجب أن يرفض الرمز فورًا
    if let Some(crit) = crit {
        return Err(unsupported_crit_error(crit));
    }

    if policy.kid_validation == KidValidationMode::EnforceSafeChars
        && let Some(kid) = kid
    {
        validate_safe_kid(kid)?;
    }

    for url in [jku, x5u].into_iter().flatten() {
        if !is_allowed_https_url(url, policy.allowed_jku_hosts) {
            return Err(JwtError::UntrustedKeyUrl);
        }
    }

    if let Some(expected_typ) = policy.expected_typ {
        let matched = match (typ, normalize_jwt_typ(expected_typ)) {
            (Some(actual), Some(norm_expected)) => normalize_jwt_typ(actual)
                .is_some_and(|norm_actual| norm_actual.eq_ignore_ascii_case(norm_expected)),
            _ => false,
        };
        if !matched {
            return Err(invalid_typ_error(expected_typ, typ));
        }
    }

    Ok(())
}

/// يتحقق بصرامة من ترويسة `JWT` وفق `RFC 7515` و `RFC 8725` و `RFC 9068`:
/// 1. يرفض `alg: none` (بأي حالة أحرف) أولًا، ثم يطبّق `policy.algorithm_policy` بفشل مغلق.
/// 2. يرفض أي حقل `crit` (سواء قائمة غير مدعومة أو مصفوفة فارغة `crit: []`).
/// 3. يفحص `kid` الآمن (بما في ذلك رفض `"."`) عند ضبط `policy.kid_validation` على [`KidValidationMode::EnforceSafeChars`].
/// 4. يرفض روابط `jku`/`x5u` غير المدرجة في `policy.allowed_jku_hosts` مع تثبيت المنفذ.
/// 5. يطبّع `typ` (`application/` اختيارية) ويقارنه دون حساسية لحالة الأحرف.
pub fn validate_jwt_header(
    header: &JwtHeader,
    policy: &JwtHeaderPolicy<'_>,
) -> Result<(), JwtError> {
    validate_jwt_header_fields(
        &header.alg,
        header.typ.as_deref(),
        header.kid.as_deref(),
        header.jku.as_deref(),
        header.x5u.as_deref(),
        header.crit.as_deref(),
        policy,
    )
}

/// يتحقق بصرامة من ترويسة `JWT` مستعارة ([`JwtHeaderRef`]) دون أي تخصيص كومة على الترويسات الصالحة.
pub fn validate_jwt_header_ref(
    header: &JwtHeaderRef<'_>,
    policy: &JwtHeaderPolicy<'_>,
) -> Result<(), JwtError> {
    validate_jwt_header_fields(
        header.alg(),
        header.typ(),
        header.kid(),
        header.jku(),
        header.x5u(),
        header.crit.as_deref(),
        policy,
    )
}
