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

/// السقف الأعلى المطلق المسموح به لعمر رمز `JWT` بالثواني (`86_400` ثانية = 24 ساعة).
pub const MAX_ALLOWED_TOKEN_AGE_SECS: u64 = 86_400;

/// سياسة التحقق الحتمية من مطالبات `JWT`.
///
/// جميع الحقول خاصة ومحقَّقة عند البناء عبر [`JwtPolicy::try_new`] لمنع تمرير مُصدِر أو جمهور
/// فارغ أو هامش ساعة مفرط أو سقف عمر صفري/غير محدود عبر قوالب الهياكل المباشرة:
///
/// ```compile_fail,E0451
/// use ex_09_constant_time::tokens::JwtPolicy;
///
/// // ❌ خطأ ترجمة E0451: حقول JwtPolicy خاصة ولا يمكن بناؤها مباشرة دون المرور عبر try_new
/// let _forged = JwtPolicy {
///     expected_iss: "",
///     expected_aud: "",
///     now_unix: 0,
///     leeway_secs: u64::MAX,
///     max_token_age_secs: 0,
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JwtPolicy<'a> {
    expected_iss: &'a str,
    expected_aud: &'a str,
    now_unix: u64,
    leeway_secs: u64,
    /// السقف الأقصى لعمر الرمز بالثواني (`exp - iat` و`now_unix - iat` عند وجود `iat`، أو `exp - now_unix` عند غيابه).
    max_token_age_secs: u64,
}

impl<'a> JwtPolicy<'a> {
    /// ينشئ سياسة تحقق `JWT` محقَّقة مع رفض المُصدِر/الجمهور الفارغ، وهامش الساعة فوق
    /// [`MAX_LEEWAY_SECS`]، وسقف العمر الصفري أو الذي يتجاوز [`MAX_ALLOWED_TOKEN_AGE_SECS`].
    pub fn try_new(
        expected_iss: &'a str,
        expected_aud: &'a str,
        now_unix: u64,
        leeway_secs: u64,
        max_token_age_secs: u64,
    ) -> Result<Self, TokenValidationError> {
        if expected_iss.trim().is_empty() {
            return Err(TokenValidationError::EmptyIssuer);
        }
        if expected_aud.trim().is_empty() {
            return Err(TokenValidationError::EmptyAudience);
        }
        if leeway_secs > MAX_LEEWAY_SECS {
            return Err(TokenValidationError::ExcessiveLeeway);
        }
        if max_token_age_secs == 0 || max_token_age_secs > MAX_ALLOWED_TOKEN_AGE_SECS {
            return Err(TokenValidationError::InvalidMaxTokenAge);
        }
        Ok(Self {
            expected_iss,
            expected_aud,
            now_unix,
            leeway_secs,
            max_token_age_secs,
        })
    }

    /// يعيد نسخة من السياسة بطابع زمني حالي محدَّث (`now_unix`).
    pub const fn with_now_unix(mut self, now_unix: u64) -> Self {
        self.now_unix = now_unix;
        self
    }

    /// يضبط هامش السماح مع رفض أي قيمة تتجاوز [`MAX_LEEWAY_SECS`].
    pub const fn with_leeway_secs(
        mut self,
        leeway_secs: u64,
    ) -> Result<Self, TokenValidationError> {
        if leeway_secs > MAX_LEEWAY_SECS {
            return Err(TokenValidationError::ExcessiveLeeway);
        }
        self.leeway_secs = leeway_secs;
        Ok(self)
    }

    /// يضبط السقف الأقصى لعمر الرمز مع رفض القيمة الصفرية أو ما يتجاوز [`MAX_ALLOWED_TOKEN_AGE_SECS`].
    pub const fn with_max_token_age_secs(
        mut self,
        max_token_age_secs: u64,
    ) -> Result<Self, TokenValidationError> {
        if max_token_age_secs == 0 || max_token_age_secs > MAX_ALLOWED_TOKEN_AGE_SECS {
            return Err(TokenValidationError::InvalidMaxTokenAge);
        }
        self.max_token_age_secs = max_token_age_secs;
        Ok(self)
    }

    /// يعيد المُصدِر المتوقَّع (`expected_iss`) للقراءة فقط.
    pub const fn expected_iss(&self) -> &'a str {
        self.expected_iss
    }

    /// يعيد الجمهور المتوقَّع (`expected_aud`) للقراءة فقط.
    pub const fn expected_aud(&self) -> &'a str {
        self.expected_aud
    }

    /// يعيد الطابع الزمني الحالي (`now_unix`) للقراءة فقط.
    pub const fn now_unix(&self) -> u64 {
        self.now_unix
    }

    /// يعيد هامش انحراف الساعة المسموح به بالثواني.
    pub const fn leeway_secs(&self) -> u64 {
        self.leeway_secs
    }

    /// يعيد السقف الأقصى لعمر الرمز بالثواني.
    pub const fn max_token_age_secs(&self) -> u64 {
        self.max_token_age_secs
    }
}

/// أخطاء التحقق الصارم من ترويسات ومطالبات `JWT`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenValidationError {
    /// خوارزمية غير مدعومة أو خطيرة (مثل `"none"` أو `"RS256"` عند توقّع `"HS256"`).
    UnsupportedAlgorithm,
    /// معرّف المفتاح `kid` لا يطابق المفتاح المثبّت في السياسة.
    UnpinnedKeyId,
    /// معرّف المفتاح `kid` غير آمن (فارغ، أو يتجاوز 128 بايت، أو يحتوي على اجتياز مسار أو أحرف غير مسموح بها).
    UnsafeKid,
    /// المُصدِر المتوقَّع في السياسة فارغ أو مكوّن من مسافات فقط.
    EmptyIssuer,
    /// الجمهور المتوقَّع في السياسة فارغ أو مكوّن من مسافات فقط.
    EmptyAudience,
    /// هامش السماح `leeway_secs` يتجاوز السقف الأمني [`MAX_LEEWAY_SECS`].
    ExcessiveLeeway,
    /// سقف عمر الرمز `max_token_age_secs` صفري أو يتجاوز [`MAX_ALLOWED_TOKEN_AGE_SECS`].
    InvalidMaxTokenAge,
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
    /// نوع الرمز (`typ`) لا يطابق ملف `at+jwt` (`RFC 9068`) أو `dpop+jwt` (`RFC 9449`).
    InvalidTokenType,
    /// إثبات `DPoP` لا يطابق الطريقة (`htm`) أو الرابط (`htu`) أو نافذة الزمن المسموحة.
    InvalidDpopProof,
    /// بصمة مفتاح `DPoP` (`jkt`) لا تطابق البصمة المثبّتة (`cnf.jkt`) بزمن ثابت.
    DpopBindingMismatch,
}

/// تحقّق بصرامة من ترويسة `JWT` وفق ترتيب فحص حتمي يغلق خلط الخوارزميات وحقن `kid`:
///
/// 1. **الخوارزمية (`alg`) أولًا:** اقبل `"HS256"` حرفيًا فقط؛ وإلا أعد
///    `Err(TokenValidationError::UnsupportedAlgorithm)` قبل أي فحص على `kid`.
/// 2. **تثبيت المفتاح (`pinned_kid`) ثانيًا:** يجب أن يطابق `header.kid` القيمة `pinned_kid`؛
///    وإلا أعد `Err(TokenValidationError::UnpinnedKeyId)`.
/// 3. **أمان `kid` ثالثًا (حتى لو طابق `pinned_kid`):** ارفض بـ `Err(TokenValidationError::UnsafeKid)`
///    إذا كان `header.kid` فارغًا، أو أطول من `128` بايت، أو يساوي `"."`، أو يحتوي على `".."` أو `/`
///    أو `\` أو مسافات أو أحرف تحكم، أو احتوى أي بايت خارج ASCII `[A-Za-z0-9._-]`.
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn validate_jwt_header(
    header: &JwtHeaderView<'_>,
    pinned_kid: &str,
) -> Result<(), TokenValidationError> {
    todo!("نفّذ التحقق الصارم من ترويسة JWT وفق ترتيب الأخطاء المحدد")
}

/// تحقّق بصرامة من مطالبات `JWT` وفق `policy` بترتيب فحص حتمي بفشل مغلق ودون فيضان عددي
/// (ملاحظة: حدود `expected_iss`/`expected_aud` غير الفارغة وهامش السماح `<= MAX_LEEWAY_SECS`
/// وسقف العمر `1..=MAX_ALLOWED_TOKEN_AGE_SECS` محقَّقة مسبقًا وقت البناء في [`JwtPolicy::try_new`]):
///
/// 1. المُصدِر والجمهور: طابق `iss` (`InvalidIssuer`) ثم احتواء `aud` على `expected_aud` (`InvalidAudience`).
/// 2. سلامة النافذة الزمنية: عند وجود `nbf` يجب أن يكون `nbf < exp` وإلا `InvalidTimeWindow`.
/// 3. سلامة وقت الإصدار: عند وجود `iat` يجب أن يكون `iat < exp` و
///    `iat <= policy.now_unix().saturating_add(policy.leeway_secs())` (تشبّع الجمع عند `u64::MAX`
///    بفشل مغلق عبر `saturating_add`) وإلا `InvalidIssuedAt`.
/// 4. انتهاء الصلاحية وبدء السريان: ارفض بـ `TokenExpired` عند
///    `policy.now_unix() >= claims.exp.saturating_add(policy.leeway_secs())` (مع التشبّع عند `u64::MAX`
///    بفشل مغلق بحيث يُرفض `now_unix == u64::MAX` مع `exp == u64::MAX`)، وبـ `TokenNotYetValid`
///    عند وجود `nbf` و `policy.now_unix().saturating_add(policy.leeway_secs()) < nbf`.
/// 5. سقف العمر الأقصى (`policy.max_token_age_secs()`): عند وجود `iat` يجب ألا يتجاوز
///    `claims.exp.saturating_sub(iat)` ولا `policy.now_unix().saturating_sub(iat)` السقف المحدد؛
///    وعند غياب `iat` يجب ألا يتجاوز `claims.exp.saturating_sub(policy.now_unix())` السقف
///    (عبر `saturating_sub` لتفادي الطرح السالب)، وإلا `TokenLifetimeExceeded`.
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn validate_jwt_claims(
    claims: &JwtClaimsView<'_>,
    policy: &JwtPolicy<'_>,
) -> Result<(), TokenValidationError> {
    todo!("نفّذ التحقق الصارم من مطالبات JWT وسقف العمر دون فيضان عددي")
}

/// احسب الطول الإجمالي بالبايتات لترميز `PAE` القياسي لمجموعة قطع أطوالها `piece_lens`
/// بحساب آمن ضد الفيضان العددي:
///
/// - الصيغة: `8 + piece_lens.len() * 8 + sum(piece_lens)` (8 بايت لعدد القطع + 8 بايت لطول كل قطعة + بياناتها).
/// - استخدم الحساب المفحوص (`checked_mul` و `checked_add` أو `try_fold` مع `checked_add`)؛
///   وعند حدوث أي فيضان عددي أعد `None`.
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn pae_encoded_len(piece_lens: &[usize]) -> Option<usize> {
    todo!("احسب طول ترميز PAE الإجمالي بأمان ضد الفيضان العددي")
}

/// نفّذ ترميز ما قبل المصادقة القياسي (`PAE` — Pre-Authentication Encoding) وفق مواصفة PASETO:
///
/// - التنسيق القياسي: `LE64(pieces.len()) || LE64(p0.len()) || p0 || LE64(p1.len()) || p1 || ...`
///   حيث تُرمَّز كل الأعداد بطول `u64 Little-Endian`.
/// - يجب حساب الطول الإجمالي بأمان ضد الفيضان العددي (إما بالتفويض إلى [`pae_encoded_len`]
///   أو مباشرةً عبر الحساب المفحوص مثل `checked_mul` + `checked_add` أو `try_fold` مع
///   `checked_add`)؛ وعند حدوث فيضان أعد `None`.
/// - بعد التحقق من الطول، خصّص المخزن مسبقًا عبر `Vec::with_capacity` أو `try_reserve_exact`
///   أو `try_reserve` قبل كتابة البايتات.
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {
    todo!("نفّذ ترميز PAE القياسي (u64 LE) مع حماية الطول من الفيضان")
}

/// قارن بصمتي `SHA-256` (32 بايت) لتحدي `PKCE S256` بزمن ثابت دون خروج مبكر.
///
/// استخدم التراكم البتّي مع حاجز تحسين تعليمي (`std::hint::black_box`) عبر جميع الـ 32 بايت.
///
/// **ملاحظة تعليمية:** `std::hint::black_box` تلميح لقياس الأداء ولا يقدّم ضمانًا تشفيريًا
/// رسميًا ضد تحسينات المترجم؛ هذا التطبيق للتدريب فقط، وفي الإنتاج استخدم
/// `subtle::ConstantTimeEq` (راجع الدرس 9.2 و 9.2b).
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn ct_verify_pkce_s256_digest(computed_digest: &[u8; 32], expected_digest: &[u8; 32]) -> bool {
    todo!("نفّذ مقارنة بصمة PKCE S256 ثابتة الزمن دون خروج مبكر")
}

/// عرض مستعار لترويسة رمز وصول `JWT` وفق `RFC 9068` (`at+jwt`) وخوارزمية `EdDSA`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JwtAccessHeaderView<'a> {
    pub alg: &'a str,
    pub typ: Option<&'a str>,
    pub kid: &'a str,
}

/// تحقّق بصرامة من ترويسة رمز وصول `EdDSA` وفق `RFC 9068 §2.1`:
///
/// 1. اقبل `"EdDSA"` حرفيًا فقط؛ وإلا `Err(TokenValidationError::UnsupportedAlgorithm)`.
/// 2. طبّع `header.typ` بإزالة بادئة `"application/"` (بلا حساسية لحالة أحرف ASCII)
///    واشترط أن تساوي النتيجة `"at+jwt"` (بلا حساسية لحالة أحرف ASCII)؛ وإلا
///    `Err(TokenValidationError::InvalidTokenType)`.
/// 3. تحقّق من تثبيت `header.kid == pinned_kid` (`UnpinnedKeyId`) ثم أمان `kid` (`UnsafeKid`).
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn validate_eddsa_access_header(
    header: &JwtAccessHeaderView<'_>,
    pinned_kid: &str,
) -> Result<(), TokenValidationError> {
    todo!("نفّذ التحقق من ترويسة EdDSA وملف RFC 9068 at+jwt")
}

/// بادئة رمز `PASETO v4.local`.
pub const PASETO_V4_LOCAL_PREFIX: &str = "v4.local.";
/// بادئة رمز `PASETO v4.public`.
pub const PASETO_V4_PUBLIC_PREFIX: &str = "v4.public.";
/// السقف الأقصى لطول تذييل `PASETO v4` المرمّز بـ `Base64URL` (`4 KiB`).
pub const MAX_PASETO_V4_FOOTER_BYTES: usize = 4096;

/// غرض رمز `PASETO v4` (`local` متماثل أو `public` غير متماثل).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasetoV4Purpose {
    Local,
    Public,
}

fn is_valid_base64url_no_pad(segment: &str) -> bool {
    segment
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// إطار رمز `PASETO v4` محلَّل صفري النسخ (`v4.<purpose>.<payload>[.<footer>]`).
///
/// جميع الحقول خاصة ومحقَّقة عند البناء عبر [`PasetoV4Frame::try_new`] أو
/// [`parse_paseto_v4_frame`] لمنع تزوير إطار بحمولة فارغة أو تذييل غير صالح عبر قوالب الهياكل المباشرة:
///
/// ```compile_fail,E0451
/// use ex_09_constant_time::tokens::{PasetoV4Frame, PasetoV4Purpose};
///
/// // ❌ خطأ ترجمة E0451: حقول PasetoV4Frame خاصة ولا يمكن بناؤها مباشرة دون المرور عبر try_new
/// let _forged = PasetoV4Frame {
///     purpose: PasetoV4Purpose::Local,
///     payload: "",
///     footer: Some("bad=footer"),
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasetoV4Frame<'a> {
    purpose: PasetoV4Purpose,
    payload: &'a str,
    footer: Option<&'a str>,
}

impl<'a> PasetoV4Frame<'a> {
    /// ينشئ إطار `PASETO v4` محقَّقًا مع رفض الحمولة الفارغة وأحرف خارج `Base64URL` بلا حشو
    /// (`[A-Za-z0-9_-]`) والتذييل الفارغ أو المتجاوز [`MAX_PASETO_V4_FOOTER_BYTES`].
    pub fn try_new(
        purpose: PasetoV4Purpose,
        payload: &'a str,
        footer: Option<&'a str>,
    ) -> Result<Self, PasetoFrameError> {
        if payload.is_empty() {
            return Err(PasetoFrameError::MissingPayload);
        }
        if !is_valid_base64url_no_pad(payload) {
            return Err(PasetoFrameError::InvalidBase64Url);
        }
        if let Some(footer_str) = footer {
            if footer_str.is_empty() || footer_str.len() > MAX_PASETO_V4_FOOTER_BYTES {
                return Err(PasetoFrameError::InvalidFooter);
            }
            if !is_valid_base64url_no_pad(footer_str) {
                return Err(PasetoFrameError::InvalidBase64Url);
            }
        }
        Ok(Self {
            purpose,
            payload,
            footer,
        })
    }

    pub const fn purpose(&self) -> PasetoV4Purpose {
        self.purpose
    }

    pub const fn payload(&self) -> &'a str {
        self.payload
    }

    pub const fn footer(&self) -> Option<&'a str> {
        self.footer
    }
}

/// أخطاء تأطير رمز `PASETO v4`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasetoFrameError {
    /// الرمز لا يبدأ بـ `v4.local.` أو `v4.public.`.
    InvalidPrefix,
    /// مقطع الحمولة فارغ.
    MissingPayload,
    /// يحتوي الرمز على أكثر من 4 مقاطع مفصولة بنقطة `.`.
    TooManySegments,
    /// مقطع الحمولة أو التذييل يحتوي أحرفًا خارج `Base64URL` بلا حشو (`[A-Za-z0-9_-]`).
    InvalidBase64Url,
    /// التذييل فارغ بعد النقطة الرابعة أو يتجاوز [`MAX_PASETO_V4_FOOTER_BYTES`].
    InvalidFooter,
}

/// حلّل تأطير رمز `PASETO v4` صفري النسخ (`v4.local.<payload>[.<footer>]` أو `v4.public.<payload>[.<footer>]`)
/// دون تخصيص كومة ودون `panic!`.
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn parse_paseto_v4_frame(token: &str) -> Result<PasetoV4Frame<'_>, PasetoFrameError> {
    todo!("نفّذ محلّل تأطير PASETO v4 وفق المواصفة دون panic!")
}

/// عرض مستعار لإثبات الحيازة `DPoP` (`RFC 9449`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DpopProofView<'a> {
    pub typ: &'a str,
    pub htm: &'a str,
    pub htu: &'a str,
    pub jkt: &'a [u8; 32],
    pub iat: u64,
}

/// تحقّق من ربط إثبات `DPoP` (`RFC 9449`) بالطلب وببصمة المفتاح المثبّتة `cnf.jkt`:
///
/// 1. يجب أن يكون `proof.typ` مطابقًا لـ `"dpop+jwt"` (بلا حساسية لحالة أحرف ASCII)؛ وإلا `InvalidTokenType`.
/// 2. يجب أن تطابق `proof.htm == expected_htm` و `proof.htu == expected_htu` وأن يقع `proof.iat`
///    ضمن `now_unix.saturating_sub(max_skew_secs)..=now_unix.saturating_add(max_skew_secs)`؛
///    وإلا `InvalidDpopProof`.
/// 3. قارن `proof.jkt` مع `expected_cnf_jkt` بزمن ثابت (عبر `ct_eq`)؛ وإلا `DpopBindingMismatch`.
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn validate_dpop_binding(
    proof: &DpopProofView<'_>,
    expected_htm: &str,
    expected_htu: &str,
    expected_cnf_jkt: &[u8; 32],
    now_unix: u64,
    max_skew_secs: u64,
) -> Result<(), TokenValidationError> {
    todo!("نفّذ التحقق من إثبات DPoP وربط بصمة jkt بزمن ثابت")
}
