//! # أمن الرموز للمستوى 9: تحقق `JWT` الصارم، ترميز `PAE`، ومقارنة `PKCE S256` بزمن ثابت
//!
//! الهدف: تطبيق بدائيات أمن الرموز بصفر تبعيات خارجية (`std` فقط) وتحت `#[forbid(unsafe_code)]`:
//! 1. **التحقق الصارم من ترويسة `JWT` (`validate_jwt_header`):** رفض `alg: none` وأي خوارزمية
//!    غير `"HS256"`، ورفض أي معرّف مفتاح `kid` غير مثبّت (`pinned_kid`) أو غير آمن (`UnsafeKid`).
//! 2. **التحقق من مطالبات `JWT` (`validate_jwt_claims`):** فحص `iss` و `aud` و `exp` و `nbf` و `iat`
//!    بفشل مغلق (`nbf < exp` وحدود `iat` وسقف عمر الرمز `max_token_age_secs`) مع هامش السماح
//!    (`leeway_secs`) وحساب آمن ضد الفيضان (`saturating_add` و `saturating_sub`).
//! 3. **ترميز `PAE` القياسي (`pae_encode`):** ترميز `Pre-Authentication Encoding` وفق مواصفة
//!    PASETO لمنع غموض اللصق بين الحقول.
//! 4. **مقارنة بصمة `PKCE S256` بزمن ثابت (`ct_verify_pkce_s256_digest`):** مقارنة بصمتي
//!    `SHA-256` بطول 32 بايت دون خروج مبكر.
//!
//! > **تنبيه أمني (للتعلّم فقط — ليس للإنتاج):**
//! > هذه الدوال تمارين تعليمية بصفر تبعيات لفهم ثوابت التحقق من الرموز والترميز القياسي.
//! > في الإنتاج استخدم مكتبات مدقَّقة مثل `jsonwebtoken` و `pasetors` و `subtle::ConstantTimeEq`.

/// عرض مستعار لحقول ترويسة `JWT` الحرجة أمنيًا.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JwtHeaderView<'a> {
    pub alg: &'a str,
    pub kid: &'a str,
}

/// عرض مستعار لمطالبة الجمهور (`aud`) وفق RFC 7519 §4.1.3: نص مفرد أو شريحة نصوص.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtAudienceView<'a> {
    Single(&'a str),
    Multiple(&'a [&'a str]),
}

impl JwtAudienceView<'_> {
    /// يعيد `true` إذا كانت مطالبة الجمهور تحتوي على `expected` حرفيًا.
    pub fn contains(&self, expected: &str) -> bool {
        match self {
            Self::Single(aud) => *aud == expected,
            Self::Multiple(auds) => auds.contains(&expected),
        }
    }
}

/// عرض مستعار لمطالبات `JWT` القياسية (`iss`, `aud`, `exp`, `nbf`, `iat`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JwtClaimsView<'a> {
    pub iss: &'a str,
    pub aud: JwtAudienceView<'a>,
    pub exp: u64,
    pub nbf: Option<u64>,
    pub iat: Option<u64>,
}

/// السقف الأقصى المسموح به لهامش انحراف الساعة في التحقق من مطالبات `JWT` (`30` ثانية).
pub const MAX_LEEWAY_SECS: u64 = 30;

/// السقف الأقصى الافتراضي المسموح به لعمر رمز `JWT` بالثواني (`3_600` ثانية = ساعة واحدة).
pub const DEFAULT_MAX_TOKEN_AGE_SECS: u64 = 3_600;

/// سياسة التحقق الحتمية من مطالبات `JWT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JwtPolicy<'a> {
    pub expected_iss: &'a str,
    pub expected_aud: &'a str,
    pub now_unix: u64,
    pub leeway_secs: u64,
    /// السقف الأقصى لعمر الرمز بالثواني (`exp - iat` و`now_unix - iat` عند وجود `iat`، أو `exp - now_unix` عند غيابه).
    pub max_token_age_secs: u64,
}

/// أخطاء التحقق الصارم من ترويسات ومطالبات `JWT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenValidationError {
    /// خوارزمية غير مدعومة أو خطيرة (مثل `"none"` أو `"RS256"` عند توقّع `"HS256"`).
    UnsupportedAlgorithm,
    /// معرّف المفتاح `kid` لا يطابق المفتاح المثبّت في السياسة.
    UnpinnedKeyId,
    /// معرّف المفتاح `kid` غير آمن (فارغ، أو يتجاوز 128 بايت، أو يحتوي على اجتياز مسار أو أحرف غير مسموح بها).
    UnsafeKid,
    /// هامش السماح `leeway_secs` يتجاوز السقف الأمني [`MAX_LEEWAY_SECS`].
    ExcessiveLeeway,
    /// المُصدر `iss` لا يطابق القيمة المتوقَّعة.
    InvalidIssuer,
    /// الجمهور `aud` لا يطابق الخدمة المستهدفة.
    InvalidAudience,
    /// نافذة الصلاحية الزمنية فارغة أو معكوسة (`nbf >= exp`).
    InvalidTimeWindow,
    /// وقت الإصدار `iat` غير صالح (`iat >= exp` أو `iat > now_unix + leeway_secs`).
    InvalidIssuedAt,
    /// الرمز منتهي الصلاحية (`now_unix >= exp + leeway_secs`).
    TokenExpired,
    /// الرمز لم يدخل حيّز الصلاحية بعد (`now_unix + leeway_secs < nbf`).
    TokenNotYetValid,
    /// عمر الرمز يتجاوز السقف المسموح به `policy.max_token_age_secs`.
    TokenLifetimeExceeded,
}

/// تحقّق بصرامة من ترويسة `JWT` وفق ترتيب فحص حتمي يغلق خلط الخوارزميات وحقن `kid`:
///
/// 1. **الخوارزمية (`alg`) أولًا:** اقبل فقط `header.alg == "HS256"`؛ وإلا أعد
///    `Err(TokenValidationError::UnsupportedAlgorithm)` قبل أي فحص على `kid`
///    (حتى لا يُخفي خطأ `kid` ترويسة محظورة مثل `"none"` أو `"RS256"`).
/// 2. **تثبيت المفتاح (`pinned_kid`) ثانيًا:** تحقّق من `header.kid == pinned_kid`؛ وإلا أعد
///    `Err(TokenValidationError::UnpinnedKeyId)`.
/// 3. **أمان `kid` ثالثًا (حتى لو طابق `pinned_kid`):** ارفض بـ `Err(TokenValidationError::UnsafeKid)`
///    إذا كان `header.kid` فارغًا، أو أطول من `128` بايت، أو يساوي `"."`، أو يحتوي على `".."` أو `/`
///    أو `\` أو مسافات بيضاء أو أحرف تحكم، أو احتوى أي بايت خارج ASCII `[A-Za-z0-9._-]`.
///    مثال صالح: `"key-2026_01.v1"`؛ أمثلة مرفوضة: `"."`، `"../x"`، `"key/1"`، وطول `129` بايت.
#[allow(unused_variables)]
pub fn validate_jwt_header(
    header: &JwtHeaderView<'_>,
    pinned_kid: &str,
) -> Result<(), TokenValidationError> {
    todo!("تحقّق بالترتيب من alg == HS256 ثم kid == pinned_kid ثم أمان kid")
}

/// تحقّق بصرامة من مطالبات `JWT` وفق `policy` بترتيب فحص حتمي بفشل مغلق:
/// 1. إذا كان `policy.leeway_secs > MAX_LEEWAY_SECS` أعد `Err(TokenValidationError::ExcessiveLeeway)`
///    قبل أي حساب على `exp` أو `nbf` أو `iat` (حتى لا يخفي هامش سماح مفرط رمزًا غير صالح).
/// 2. إذا كان `claims.iss != policy.expected_iss` أعد `Err(TokenValidationError::InvalidIssuer)`.
/// 3. إذا كان `!claims.aud.contains(policy.expected_aud)` أعد `Err(TokenValidationError::InvalidAudience)`.
/// 4. إذا كانت `claims.nbf` تساوي `Some(nbf)` وكان `nbf >= claims.exp` أعد
///    `Err(TokenValidationError::InvalidTimeWindow)` لمنع النوافذ الفارغة أو المعكوسة `[nbf, exp)` تحت `2 * leeway`.
/// 5. إذا كانت `claims.iat` تساوي `Some(iat)` وكان `iat >= claims.exp` أو
///    `iat > policy.now_unix.saturating_add(policy.leeway_secs)` أعد `Err(TokenValidationError::InvalidIssuedAt)`.
/// 6. إذا كان `policy.now_unix >= claims.exp.saturating_add(policy.leeway_secs)` أعد
///    `Err(TokenValidationError::TokenExpired)`.
/// 7. إذا كانت `claims.nbf` تساوي `Some(nbf)` وكان `policy.now_unix.saturating_add(policy.leeway_secs) < nbf`
///    أعد `Err(TokenValidationError::TokenNotYetValid)`.
/// 8. افرض سقف العمر الأقصى `policy.max_token_age_secs` بحسابات مشبعة (`saturating_sub`) مطابقًا لـ
///    `token_primitives::validate_jwt_temporal_claims`:
///    - إذا كانت `claims.iat` تساوي `Some(iat)` وكان
///      `claims.exp.saturating_sub(iat) > policy.max_token_age_secs` أو
///      `policy.now_unix.saturating_sub(iat) > policy.max_token_age_secs`، أعد
///      `Err(TokenValidationError::TokenLifetimeExceeded)`.
///    - وإذا كانت `claims.iat` تساوي `None` وكان
///      `claims.exp.saturating_sub(policy.now_unix) > policy.max_token_age_secs`، أعد
///      `Err(TokenValidationError::TokenLifetimeExceeded)`.
#[allow(unused_variables)]
pub fn validate_jwt_claims(
    claims: &JwtClaimsView<'_>,
    policy: &JwtPolicy<'_>,
) -> Result<(), TokenValidationError> {
    todo!(
        "تحقّق من سقف leeway_secs ثم iss و aud ثم nbf < exp و iat ثم exp و nbf ثم max_token_age_secs مع saturating_add/saturating_sub"
    )
}

/// نفّذ ترميز ما قبل المصادقة القياسي (`PAE` — Pre-Authentication Encoding) وفق مواصفة PASETO:
/// - احسب الطول الإجمالي بأمان ضد الفيضان عبر `checked_mul` و `checked_add`:
///   `let header_len = pieces.len().checked_mul(8)?.checked_add(8)?;`
///   ثم اجمع أطوال جميع القطع بـ `try_fold(header_len, |acc, p| acc.checked_add(p.len()))?`
///   (عند الفيضان أعد `None`).
/// - خصّص `Vec::with_capacity(total_len)` ثم اكتب عدد القطع `(pieces.len() as u64).to_le_bytes()`.
/// - لكل قطعة في `pieces`: اكتب طولها `(piece.len() as u64).to_le_bytes()` ثم بايتات القطعة، وأعد `Some(out)`.
#[allow(unused_variables)]
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {
    todo!("احسب الطول بـ checked_mul/checked_add ثم اكتب عدد القطع وطول كل قطعة (u64 LE) وبايتاتها")
}

/// قارن بصمتي `SHA-256` (32 بايت) لتحدي `PKCE S256` بزمن ثابت دون خروج مبكر.
///
/// راكم `diff |= std::hint::black_box(x ^ y)` عبر جميع الـ 32 بايت ثم أعد
/// `std::hint::black_box(diff) == 0`.
///
/// **ملاحظة تعليمية:** `std::hint::black_box` تلميح لقياس الأداء ولا يقدّم ضمانًا تشفيريًا
/// رسميًا ضد تحسينات المترجم؛ هذا التطبيق للتدريب فقط، وفي الإنتاج استخدم
/// `subtle::ConstantTimeEq` (راجع الدرس 9.2 و 9.2b).
#[allow(unused_variables)]
pub fn ct_verify_pkce_s256_digest(computed_digest: &[u8; 32], expected_digest: &[u8; 32]) -> bool {
    todo!("قارن جميع الـ 32 بايت بتراكم XOR/OR دون خروج مبكر")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_jwt_header_accepts_hs256_with_pinned_kid_and_rejects_alg_none() {
        let valid = JwtHeaderView {
            alg: "HS256",
            kid: "key-2026-01",
        };
        assert_eq!(validate_jwt_header(&valid, "key-2026-01"), Ok(()));

        let valid_mixed = JwtHeaderView {
            alg: "HS256",
            kid: "Key-2026_01.v1",
        };
        assert_eq!(validate_jwt_header(&valid_mixed, "Key-2026_01.v1"), Ok(()));

        for bad_alg in [
            "none", "None", "RS256", "HS512", "", "hs256", " HS256 ", "HS256\n",
        ] {
            let hdr = JwtHeaderView {
                alg: bad_alg,
                kid: "key-2026-01",
            };
            assert_eq!(
                validate_jwt_header(&hdr, "key-2026-01"),
                Err(TokenValidationError::UnsupportedAlgorithm)
            );
        }

        let unpinned = JwtHeaderView {
            alg: "HS256",
            kid: "../attacker-key",
        };
        assert_eq!(
            validate_jwt_header(&unpinned, "key-2026-01"),
            Err(TokenValidationError::UnpinnedKeyId)
        );
    }

    #[test]
    fn validate_jwt_header_rejects_unsafe_kid_even_when_pinned() {
        let max_valid_kid = "k".repeat(128);
        let max_valid = JwtHeaderView {
            alg: "HS256",
            kid: max_valid_kid.as_str(),
        };
        assert_eq!(
            validate_jwt_header(&max_valid, max_valid_kid.as_str()),
            Ok(())
        );

        let overlong_kid = "k".repeat(129);
        for bad_kid in [
            "",
            ".",
            "..",
            "../x",
            "a..b",
            "key..1",
            "key/1",
            "key\\1",
            "key with space",
            "key\0id",
            "key\nid",
            "key@1",
            "key-أ",
            "key-é",
            overlong_kid.as_str(),
        ] {
            let hdr = JwtHeaderView {
                alg: "HS256",
                kid: bad_kid,
            };
            assert_eq!(
                validate_jwt_header(&hdr, bad_kid),
                Err(TokenValidationError::UnsafeKid),
                "expected validate_jwt_header to reject unsafe kid {bad_kid:?}"
            );
        }
    }

    #[test]
    fn validate_jwt_header_checks_alg_before_kid() {
        for bad_alg in ["none", "None", "RS256", "hs256", " HS256 ", "HS256\n"] {
            let bad_alg_unpinned = JwtHeaderView {
                alg: bad_alg,
                kid: "other-key",
            };
            assert_eq!(
                validate_jwt_header(&bad_alg_unpinned, "key-2026-01"),
                Err(TokenValidationError::UnsupportedAlgorithm)
            );

            let bad_alg_unsafe_pinned = JwtHeaderView {
                alg: bad_alg,
                kid: "../attacker-key",
            };
            assert_eq!(
                validate_jwt_header(&bad_alg_unsafe_pinned, "../attacker-key"),
                Err(TokenValidationError::UnsupportedAlgorithm)
            );
        }
    }

    #[test]
    fn validate_jwt_claims_enforces_iss_aud_exp_and_nbf() {
        let policy = JwtPolicy {
            expected_iss: "https://idp.internal",
            expected_aud: "orders-api",
            now_unix: 2_000,
            leeway_secs: 30,
            max_token_age_secs: DEFAULT_MAX_TOKEN_AGE_SECS,
        };

        let ok_claims = JwtClaimsView {
            iss: "https://idp.internal",
            aud: JwtAudienceView::Single("orders-api"),
            exp: 2_100,
            nbf: Some(1_950),
            iat: Some(1_950),
        };
        assert_eq!(validate_jwt_claims(&ok_claims, &policy), Ok(()));

        // مقبول ضمن هامش السماح لـ exp على نافذة صالحة غير معكوسة (قبل الحد الدقيق لـ exp بثانية واحدة)
        let exp_leeway_claims = JwtClaimsView {
            exp: 1_971,
            nbf: Some(1_900),
            iat: Some(1_900),
            ..ok_claims
        };
        assert_eq!(validate_jwt_claims(&exp_leeway_claims, &policy), Ok(()));

        // مقبول ضمن هامش السماح لـ nbf على نافذة صالحة غير معكوسة (عند الحد الدقيق لـ nbf)
        let nbf_leeway_claims = JwtClaimsView {
            exp: 2_100,
            nbf: Some(2_030),
            iat: Some(2_000),
            ..ok_claims
        };
        assert_eq!(validate_jwt_claims(&nbf_leeway_claims, &policy), Ok(()));

        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    iss: "https://evil.example",
                    ..ok_claims
                },
                &policy
            ),
            Err(TokenValidationError::InvalidIssuer)
        );

        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    aud: JwtAudienceView::Single("other-api"),
                    ..ok_claims
                },
                &policy
            ),
            Err(TokenValidationError::InvalidAudience)
        );

        // قبول مصفوفة جماهير RFC 7519 تحتوي الجمهور المتوقّع، ورفض غير المطابقة أو الفارغة
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    aud: JwtAudienceView::Multiple(&["analytics-api", "orders-api"]),
                    ..ok_claims
                },
                &policy
            ),
            Ok(())
        );
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    aud: JwtAudienceView::Multiple(&["analytics-api", "billing-api"]),
                    ..ok_claims
                },
                &policy
            ),
            Err(TokenValidationError::InvalidAudience)
        );
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    aud: JwtAudienceView::Multiple(&[]),
                    ..ok_claims
                },
                &policy
            ),
            Err(TokenValidationError::InvalidAudience)
        );
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    aud: JwtAudienceView::Single(""),
                    ..ok_claims
                },
                &policy
            ),
            Err(TokenValidationError::InvalidAudience)
        );

        // مرفوض عند الحد الدقيق (exp + leeway_secs == now_unix) وفق RFC 7519 §4.1.4
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    exp: 1_970,
                    ..ok_claims
                },
                &policy
            ),
            Err(TokenValidationError::TokenExpired)
        );

        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    nbf: Some(2_031),
                    ..ok_claims
                },
                &policy
            ),
            Err(TokenValidationError::TokenNotYetValid)
        );

        // مقبول عند غياب nbf أو iat (None)
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    nbf: None,
                    ..ok_claims
                },
                &policy
            ),
            Ok(())
        );
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    iat: None,
                    ..ok_claims
                },
                &policy
            ),
            Ok(())
        );

        // رفض exp == u64::MAX عندما يكون now_unix == 2_000 و iat == Some(1_950) دون فيضان (TokenLifetimeExceeded)
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    exp: u64::MAX,
                    nbf: None,
                    ..ok_claims
                },
                &policy
            ),
            Err(TokenValidationError::TokenLifetimeExceeded)
        );

        // فرض saturating_add على now_unix + leeway_secs عند الاقتراب من u64::MAX على نافذة صالحة غير فارغة
        let near_max_policy = JwtPolicy {
            now_unix: u64::MAX - 10,
            leeway_secs: 30,
            ..policy
        };
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    exp: u64::MAX,
                    nbf: Some(u64::MAX - 1),
                    iat: None,
                    ..ok_claims
                },
                &near_max_policy
            ),
            Ok(())
        );

        // فرض saturating_add على now_unix + leeway_secs عند فحص iat قرب u64::MAX دون فيضان
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    exp: u64::MAX,
                    nbf: Some(u64::MAX - 1),
                    iat: Some(u64::MAX - 1),
                    ..ok_claims
                },
                &near_max_policy
            ),
            Ok(())
        );

        // عند now_unix == u64::MAX مع leeway_secs > 0 يجب ألا يفيض الحساب ويعيد TokenExpired على نافذة صالحة
        let max_now_policy = JwtPolicy {
            now_unix: u64::MAX,
            leeway_secs: 30,
            ..policy
        };
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    exp: u64::MAX,
                    nbf: Some(u64::MAX - 1),
                    iat: None,
                    ..ok_claims
                },
                &max_now_policy
            ),
            Err(TokenValidationError::TokenExpired)
        );
        // الحد الأقصى المسموح به لهامش السماح (30 ثانية) مقبول، بينما 31 ثانية تُرفض قبل حساب exp/nbf
        let max_leeway_policy = JwtPolicy {
            leeway_secs: MAX_LEEWAY_SECS,
            ..policy
        };
        assert_eq!(validate_jwt_claims(&ok_claims, &max_leeway_policy), Ok(()));

        let excessive_leeway_policy = JwtPolicy {
            leeway_secs: MAX_LEEWAY_SECS + 1,
            ..policy
        };
        assert_eq!(
            validate_jwt_claims(&ok_claims, &excessive_leeway_policy),
            Err(TokenValidationError::ExcessiveLeeway)
        );
        // حتى لو كان الرمز منتهيًا ضمن 31 ثانية، يجب رفض السياسة بـ ExcessiveLeeway لا قبوله
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    exp: 1_970,
                    ..ok_claims
                },
                &excessive_leeway_policy
            ),
            Err(TokenValidationError::ExcessiveLeeway)
        );

        // حدود دقيقة عند leeway_secs == 0 (دون أي هامش انحراف ساعة)
        let zero_leeway_policy = JwtPolicy {
            leeway_secs: 0,
            ..policy
        };
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    exp: 2_000,
                    nbf: Some(1_950),
                    iat: Some(1_950),
                    ..ok_claims
                },
                &zero_leeway_policy
            ),
            Err(TokenValidationError::TokenExpired)
        );
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    exp: 2_001,
                    nbf: Some(2_000),
                    iat: Some(2_000),
                    ..ok_claims
                },
                &zero_leeway_policy
            ),
            Ok(())
        );
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    exp: 2_100,
                    nbf: Some(2_001),
                    iat: Some(2_000),
                    ..ok_claims
                },
                &zero_leeway_policy
            ),
            Err(TokenValidationError::TokenNotYetValid)
        );
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    exp: 2_100,
                    nbf: Some(1_950),
                    iat: Some(2_001),
                    ..ok_claims
                },
                &zero_leeway_policy
            ),
            Err(TokenValidationError::InvalidIssuedAt)
        );
    }

    #[test]
    fn validate_jwt_claims_rejects_invalid_time_windows_and_iat() {
        let policy = JwtPolicy {
            expected_iss: "https://idp.internal",
            expected_aud: "orders-api",
            now_unix: 2_000,
            leeway_secs: 30,
            max_token_age_secs: DEFAULT_MAX_TOKEN_AGE_SECS,
        };

        let ok_claims = JwtClaimsView {
            iss: "https://idp.internal",
            aud: JwtAudienceView::Single("orders-api"),
            exp: 2_100,
            nbf: Some(1_950),
            iat: Some(1_950),
        };

        // رفض نافذة معكوسة (nbf > exp) حتى لو وقع كلاهما داخل هامش 2 * leeway
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    exp: 1_971,
                    nbf: Some(2_030),
                    iat: Some(1_900),
                    ..ok_claims
                },
                &policy
            ),
            Err(TokenValidationError::InvalidTimeWindow)
        );

        // رفض النوافذ الفارغة (exp == nbf)، بما في ذلك عند u64::MAX
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    exp: 2_000,
                    nbf: Some(2_000),
                    ..ok_claims
                },
                &policy
            ),
            Err(TokenValidationError::InvalidTimeWindow)
        );

        let near_max_policy = JwtPolicy {
            now_unix: u64::MAX - 10,
            leeway_secs: 30,
            ..policy
        };
        let max_now_policy = JwtPolicy {
            now_unix: u64::MAX,
            leeway_secs: 30,
            ..policy
        };
        for max_policy in [&near_max_policy, &max_now_policy] {
            assert_eq!(
                validate_jwt_claims(
                    &JwtClaimsView {
                        exp: u64::MAX,
                        nbf: Some(u64::MAX),
                        iat: None,
                        ..ok_claims
                    },
                    max_policy
                ),
                Err(TokenValidationError::InvalidTimeWindow)
            );
        }

        // قبول iat عند الحد الدقيق (now_unix + leeway_secs) ورفضه بعده بثانية واحدة
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    iat: Some(2_030),
                    ..ok_claims
                },
                &policy
            ),
            Ok(())
        );
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    iat: Some(2_031),
                    ..ok_claims
                },
                &policy
            ),
            Err(TokenValidationError::InvalidIssuedAt)
        );

        // رفض iat >= exp سواء تجاوز now_unix + leeway_secs أم كان ضمنه
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    exp: 2_100,
                    iat: Some(2_100),
                    ..ok_claims
                },
                &policy
            ),
            Err(TokenValidationError::InvalidIssuedAt)
        );
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    exp: 2_010,
                    iat: Some(2_010),
                    ..ok_claims
                },
                &policy
            ),
            Err(TokenValidationError::InvalidIssuedAt)
        );
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    exp: 2_010,
                    iat: Some(2_020),
                    ..ok_claims
                },
                &policy
            ),
            Err(TokenValidationError::InvalidIssuedAt)
        );

        // أولوية الأخطاء: ExcessiveLeeway قبل InvalidTimeWindow
        let excessive_leeway_policy = JwtPolicy {
            leeway_secs: MAX_LEEWAY_SECS + 1,
            ..policy
        };
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    exp: 1_971,
                    nbf: Some(2_030),
                    ..ok_claims
                },
                &excessive_leeway_policy
            ),
            Err(TokenValidationError::ExcessiveLeeway)
        );

        // أولوية الأخطاء: InvalidTimeWindow قبل InvalidIssuedAt و TokenExpired و TokenNotYetValid
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    exp: 1_971,
                    nbf: Some(2_030),
                    iat: Some(2_031),
                    ..ok_claims
                },
                &policy
            ),
            Err(TokenValidationError::InvalidTimeWindow)
        );
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    exp: 1_900,
                    nbf: Some(1_950),
                    iat: Some(1_800),
                    ..ok_claims
                },
                &policy
            ),
            Err(TokenValidationError::InvalidTimeWindow)
        );
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    exp: 2_050,
                    nbf: Some(2_060),
                    iat: Some(1_950),
                    ..ok_claims
                },
                &policy
            ),
            Err(TokenValidationError::InvalidTimeWindow)
        );
    }

    #[test]
    fn validate_jwt_claims_enforces_max_token_age_bounds_and_precedence() {
        assert_eq!(DEFAULT_MAX_TOKEN_AGE_SECS, 3_600);

        let policy = JwtPolicy {
            expected_iss: "https://idp.internal",
            expected_aud: "orders-api",
            now_unix: 2_000,
            leeway_secs: 30,
            max_token_age_secs: DEFAULT_MAX_TOKEN_AGE_SECS,
        };
        let base_claims = JwtClaimsView {
            iss: "https://idp.internal",
            aud: JwtAudienceView::Single("orders-api"),
            exp: 2_100,
            nbf: Some(1_950),
            iat: Some(1_950),
        };

        // مع iat: Some(_): قبول الحد الدقيق exp - iat == max_token_age_secs ورفض الزيادة بثانية واحدة
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    iat: Some(1_950),
                    exp: 1_950 + DEFAULT_MAX_TOKEN_AGE_SECS,
                    ..base_claims
                },
                &policy
            ),
            Ok(())
        );
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    iat: Some(1_950),
                    exp: 1_950 + DEFAULT_MAX_TOKEN_AGE_SECS + 1,
                    ..base_claims
                },
                &policy
            ),
            Err(TokenValidationError::TokenLifetimeExceeded)
        );

        // مع iat: Some(_): قبول الحد الدقيق now_unix - iat == max_token_age_secs ورفض تجاوز عمر الرمز
        let short_age_policy = JwtPolicy {
            now_unix: 2_000,
            leeway_secs: 30,
            max_token_age_secs: 100,
            ..policy
        };
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    iat: Some(1_900),
                    nbf: Some(1_900),
                    exp: 2_000,
                    ..base_claims
                },
                &short_age_policy
            ),
            Ok(())
        );
        // exp - iat == 100 (ضمن السقف) و exp + leeway > now (غير منتهٍ)، لكن now_unix - iat == 101 > 100
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    iat: Some(1_899),
                    nbf: Some(1_899),
                    exp: 1_999,
                    ..base_claims
                },
                &short_age_policy
            ),
            Err(TokenValidationError::TokenLifetimeExceeded)
        );

        // مع iat: None: قبول الحد الدقيق exp - now_unix == max_token_age_secs ورفض الزيادة بثانية أو u64::MAX
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    iat: None,
                    nbf: None,
                    exp: 2_000 + DEFAULT_MAX_TOKEN_AGE_SECS,
                    ..base_claims
                },
                &policy
            ),
            Ok(())
        );
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    iat: None,
                    nbf: None,
                    exp: 2_000 + DEFAULT_MAX_TOKEN_AGE_SECS + 1,
                    ..base_claims
                },
                &policy
            ),
            Err(TokenValidationError::TokenLifetimeExceeded)
        );
        // مع iat: None ضمن هامش السماح (exp < now_unix و exp + leeway > now_unix): فرض saturating_sub دون طرح سالب
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    iat: None,
                    nbf: None,
                    exp: 1_971,
                    ..base_claims
                },
                &policy
            ),
            Ok(())
        );
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    iat: None,
                    nbf: None,
                    exp: u64::MAX,
                    ..base_claims
                },
                &policy
            ),
            Err(TokenValidationError::TokenLifetimeExceeded)
        );

        // أولوية الأخطاء: TokenExpired و TokenNotYetValid و InvalidIssuedAt قبل TokenLifetimeExceeded
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    iat: Some(1_000),
                    nbf: None,
                    exp: 1_970,
                    ..base_claims
                },
                &short_age_policy
            ),
            Err(TokenValidationError::TokenExpired)
        );
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    iat: Some(1_950),
                    nbf: Some(2_031),
                    exp: 10_000,
                    ..base_claims
                },
                &policy
            ),
            Err(TokenValidationError::TokenNotYetValid)
        );
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    iat: Some(2_031),
                    nbf: None,
                    exp: 10_000,
                    ..base_claims
                },
                &policy
            ),
            Err(TokenValidationError::InvalidIssuedAt)
        );

        // أولوية الأخطاء متعددة الأعطال عبر سلسلة التحقق الكاملة:
        // ExcessiveLeeway -> InvalidIssuer -> InvalidAudience -> InvalidTimeWindow -> InvalidIssuedAt -> TokenExpired
        let excessive_leeway_policy = JwtPolicy {
            leeway_secs: MAX_LEEWAY_SECS + 1,
            ..policy
        };
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    iss: "https://evil.example",
                    aud: JwtAudienceView::Single("other-api"),
                    exp: 1_900,
                    nbf: Some(2_100),
                    iat: Some(2_200),
                },
                &excessive_leeway_policy
            ),
            Err(TokenValidationError::ExcessiveLeeway)
        );
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    iss: "https://evil.example",
                    aud: JwtAudienceView::Single("other-api"),
                    exp: 1_900,
                    nbf: Some(2_100),
                    iat: Some(2_200),
                },
                &policy
            ),
            Err(TokenValidationError::InvalidIssuer)
        );
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    iss: "https://idp.internal",
                    aud: JwtAudienceView::Single("other-api"),
                    exp: 1_900,
                    nbf: Some(2_100),
                    iat: Some(2_200),
                },
                &policy
            ),
            Err(TokenValidationError::InvalidAudience)
        );
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    iss: "https://idp.internal",
                    aud: JwtAudienceView::Single("orders-api"),
                    exp: 1_900,
                    nbf: Some(2_100),
                    iat: Some(2_200),
                },
                &policy
            ),
            Err(TokenValidationError::InvalidTimeWindow)
        );
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    iss: "https://idp.internal",
                    aud: JwtAudienceView::Single("orders-api"),
                    exp: 1_970,
                    nbf: Some(1_900),
                    iat: Some(1_970),
                },
                &policy
            ),
            Err(TokenValidationError::InvalidIssuedAt)
        );
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    iss: "https://idp.internal",
                    aud: JwtAudienceView::Single("orders-api"),
                    exp: 2_200,
                    nbf: Some(2_031),
                    iat: Some(2_031),
                },
                &policy
            ),
            Err(TokenValidationError::InvalidIssuedAt)
        );
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    iss: "https://idp.internal",
                    aud: JwtAudienceView::Single("orders-api"),
                    exp: 1_970,
                    nbf: Some(1_000),
                    iat: Some(1_000),
                },
                &short_age_policy
            ),
            Err(TokenValidationError::TokenExpired)
        );
    }

    #[test]
    fn pae_encode_matches_canonical_le64_layout_and_prevents_ambiguity() {
        assert_eq!(pae_encode(&[]), Some(0u64.to_le_bytes().to_vec()));

        // قطعة فارغة واحدة &[b""] يجب أن تختلف عن &[] وتُرمَّز بـ count=1 ثم len=0 (16 بايت)
        let mut expected_single_empty = Vec::with_capacity(16);
        expected_single_empty.extend_from_slice(&1u64.to_le_bytes());
        expected_single_empty.extend_from_slice(&0u64.to_le_bytes());
        assert_eq!(pae_encode(&[b""]), Some(expected_single_empty));
        assert_ne!(pae_encode(&[b""]), pae_encode(&[]));

        let left = pae_encode(&[b"v4.local.", b"ab", b"c"]).expect("valid PAE encoding");
        let right = pae_encode(&[b"v4.local.", b"a", b"bc"]).expect("valid PAE encoding");
        assert_ne!(left, right);

        let mut expected = Vec::new();
        expected.extend_from_slice(&2u64.to_le_bytes());
        expected.extend_from_slice(&2u64.to_le_bytes());
        expected.extend_from_slice(b"ab");
        expected.extend_from_slice(&1u64.to_le_bytes());
        expected.extend_from_slice(b"c");
        assert_eq!(pae_encode(&[b"ab", b"c"]), Some(expected));

        // قطعة بطول >= 256 بايت للتحقق من ترميز u64 Little-Endian الكامل دون اقتطاع
        let large_piece = vec![0x5Au8; 300];
        let mut expected_large = Vec::with_capacity(16 + large_piece.len());
        expected_large.extend_from_slice(&1u64.to_le_bytes());
        expected_large.extend_from_slice(&(large_piece.len() as u64).to_le_bytes());
        expected_large.extend_from_slice(&large_piece);
        assert_eq!(pae_encode(&[large_piece.as_slice()]), Some(expected_large));
    }

    #[test]
    fn ct_verify_pkce_s256_digest_matches_exact_32_byte_digest() {
        let digest = [0x42u8; 32];
        assert!(ct_verify_pkce_s256_digest(&digest, &digest));

        // قلب كل بايت (البداية والداخل والنهاية) بالاتجاهين لمنع تمرير المقارنات الجزئية
        for idx in 0..digest.len() {
            let mut flipped = digest;
            flipped[idx] ^= if idx == digest.len() - 1 { 0x80 } else { 0x01 };
            assert!(
                !ct_verify_pkce_s256_digest(&digest, &flipped),
                "expected mismatch when flipping byte {idx}"
            );
            assert!(
                !ct_verify_pkce_s256_digest(&flipped, &digest),
                "expected symmetric mismatch when flipping byte {idx}"
            );
        }
    }
}
