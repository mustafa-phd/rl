//! سياسات التحقق من ترويسات `JWT`، فحص `kid`، تطبيع `typ`، وقائمة سماح روابط `jku`/`x5u`.

use super::{InlineLabel, JwtError, JwtHeader, JwtHeaderRef, JwtValidationPolicy};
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

/// سياسة التحقق الموحّدة لترويسة `JWT` (بحقول خاصة لمنع تجاوز الفشل المغلق أو تعطيل فحص `kid`).
///
/// محاولة بناء حقول `JwtHeaderPolicy` مباشرةً من خارج الوحدة تفشل وقت الترجمة (`E0451`):
/// ```compile_fail,E0451
/// use token_primitives::{AlgorithmPolicy, JwtHeaderPolicy, KidValidationMode};
///
/// let _forged = JwtHeaderPolicy {
///     algorithm_policy: AlgorithmPolicy::AllowList(&["HS256"]),
///     expected_typ: None,
///     allowed_jku_hosts: &[],
///     kid_validation: KidValidationMode::SkipWhenPinned,
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtHeaderPolicy<'a> {
    /// سياسة تثبيت خوارزمية `alg` عبر قائمة سماح بفشل مغلق.
    algorithm_policy: AlgorithmPolicy<'a>,
    /// قيمة `typ` المتوقّعة (تطبيع `application/` ومقارنة غير حساسة لحالة الأحرف وفق RFC 7515 / RFC 9068).
    expected_typ: Option<&'a str>,
    /// قائمة السلطات المحقَّقة مسبقًا (`https://`) المسموح بها في `jku`/`x5u` (فارغة افتراضيًا لرفض أي رابط خارجي).
    allowed_jku_hosts: &'a [ValidatedAuthority<'a, HttpsUrl>],
    /// وضع فحص محارف `kid` الآمنة داخل `validate_jwt_header`.
    kid_validation: KidValidationMode,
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

    /// يشتق سياسة ترويسة `JWT` من [`JwtValidationPolicy`] مع قصر [`KidValidationMode::SkipWhenPinned`]
    /// حصرًا على الحالة التي تكون فيها `policy.pinned_kid().is_some()`.
    pub const fn for_validation_policy(
        allowed_algorithms: &'a [&'a str],
        policy: &JwtValidationPolicy<'a>,
    ) -> Self {
        Self {
            algorithm_policy: AlgorithmPolicy::AllowList(allowed_algorithms),
            expected_typ: policy.expected_typ(),
            allowed_jku_hosts: policy.allowed_jku_hosts(),
            kid_validation: if policy.pinned_kid().is_some() {
                KidValidationMode::SkipWhenPinned
            } else {
                KidValidationMode::EnforceSafeChars
            },
        }
    }

    /// يضبط قائمة سلطات `jku`/`x5u` المحقَّقة مسبقًا على سياسة الترويسة.
    pub const fn with_allowed_jku_hosts(
        mut self,
        allowed_jku_hosts: &'a [ValidatedAuthority<'a, HttpsUrl>],
    ) -> Self {
        self.allowed_jku_hosts = allowed_jku_hosts;
        self
    }

    /// يضبط قيمة `typ` المتوقّعة على سياسة الترويسة.
    pub const fn with_expected_typ(mut self, expected_typ: Option<&'a str>) -> Self {
        self.expected_typ = expected_typ;
        self
    }

    /// يعيد سياسة الخوارزميات للقراءة فقط.
    pub const fn algorithm_policy(&self) -> AlgorithmPolicy<'a> {
        self.algorithm_policy
    }

    /// يعيد قيمة `typ` المتوقّعة للقراءة فقط.
    pub const fn expected_typ(&self) -> Option<&'a str> {
        self.expected_typ
    }

    /// يعيد قائمة سلطات `jku`/`x5u` المسموح بها للقراءة فقط.
    pub const fn allowed_jku_hosts(&self) -> &'a [ValidatedAuthority<'a, HttpsUrl>] {
        self.allowed_jku_hosts
    }

    /// يعيد وضع فحص `kid` للقراءة فقط.
    pub const fn kid_validation(&self) -> KidValidationMode {
        self.kid_validation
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

/// يتحقق من أن رابط `jku`/`x5u` يستخدم `https://` فقط ويطابق إحدى السلطات المحقَّقة مسبقًا
/// ([`ValidatedAuthority<HttpsUrl>`]) دون إعادة تحليل قائمة السماح في كل طلب ودون أي تخصيص كومة.
pub fn is_allowed_https_url(url: &str, allowed_hosts: &[ValidatedAuthority<'_, HttpsUrl>]) -> bool {
    let Ok(parsed_url) = ValidatedAuthority::<HttpsUrl>::parse_url(url) else {
        return false;
    };
    allowed_hosts.contains(&parsed_url)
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
/// غير الحساسة لحالة الأحرف عندما لا يحتوي النوع الفرعي المتبقي على `/` ولا يتجاوز الطول `MAX_VALIDATED_TYP_LEN`.
pub fn normalize_jwt_typ(typ: &str) -> Option<&str> {
    if typ.is_empty() || typ.len() > MAX_VALIDATED_TYP_LEN {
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
    JwtError::AlgNoneForbidden(InlineLabel::from_str_trunc(alg))
}

#[cold]
fn disallowed_alg_error(alg: &str) -> JwtError {
    JwtError::DisallowedAlgorithm(InlineLabel::from_str_trunc(alg))
}

#[cold]
fn unsupported_crit_error(crit: &[impl AsRef<str>]) -> JwtError {
    JwtError::UnsupportedCriticalHeader(InlineLabel::from_joined(crit, ", "))
}

#[cold]
fn invalid_typ_error(expected: &str, actual: Option<&str>) -> JwtError {
    JwtError::InvalidTokenType {
        expected: InlineLabel::from_str_trunc(expected),
        actual: actual.map(InlineLabel::from_str_trunc),
    }
}

/// السقف الأقصى بالبايتات لقيمة `typ` في ترويسة `JWT` (متطابق مع سعة مخزن [`super::ValidatedJwtHeader`]).
pub(crate) const MAX_VALIDATED_TYP_LEN: usize = 64;

pub(crate) fn validate_expected_typ(
    actual: Option<&str>,
    expected: Option<&str>,
) -> Result<(), JwtError> {
    if let Some(actual_typ) = actual
        && (actual_typ.is_empty() || actual_typ.len() > MAX_VALIDATED_TYP_LEN)
    {
        return Err(invalid_typ_error(
            expected.unwrap_or("valid RFC 7515/9068 typ"),
            Some(actual_typ),
        ));
    }
    if let Some(expected_typ) = expected {
        let matched = match (actual, normalize_jwt_typ(expected_typ)) {
            (Some(actual_typ), Some(norm_expected)) => normalize_jwt_typ(actual_typ)
                .is_some_and(|norm_actual| norm_actual.eq_ignore_ascii_case(norm_expected)),
            _ => false,
        };
        if !matched {
            return Err(invalid_typ_error(expected_typ, actual));
        }
    }
    Ok(())
}

pub(crate) fn validate_pinned_kid(
    actual_kid: Option<&str>,
    pinned_kid: Option<&str>,
) -> Result<(), JwtError> {
    if let Some(pinned_kid) = pinned_kid {
        let actual_kid = actual_kid
            .filter(|k| !k.is_empty())
            .ok_or(JwtError::MissingKeyId)?;
        if actual_kid != pinned_kid {
            return Err(JwtError::UnpinnedKeyId {
                expected: InlineLabel::from_str_trunc(pinned_kid),
                actual: InlineLabel::from_str_trunc(actual_kid),
            });
        }
        validate_safe_kid(actual_kid)?;
    }
    Ok(())
}

pub(crate) fn validate_jwt_header_for_policy(
    header: &JwtHeaderRef<'_>,
    allowed_algorithms: &[&str],
    policy: &JwtValidationPolicy<'_>,
) -> Result<(), JwtError> {
    let header_policy = JwtHeaderPolicy::for_validation_policy(allowed_algorithms, policy);
    validate_jwt_header_ref(header, &header_policy)?;
    validate_pinned_kid(header.kid(), policy.pinned_kid())
}

pub(super) fn validate_jwt_header_fields(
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

    validate_expected_typ(typ, policy.expected_typ)?;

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
