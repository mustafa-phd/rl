//! # تحدي الإنجاز للمستوى 9 (`Milestone`): بوابة التحقق المحصَّنة للبروتوكول والرموز
//!
//! يجمع هذا التحدي مهارات المستوى التاسع كاملةً في مسار تحقق واحد بصفر تبعيات خارجية وتحت `#[forbid(unsafe_code)]`:
//! - **التأطير الثنائي الصفري النسخ (درس 9.1):** فك إطار السلك المحدود ورفض البايتات الزائدة.
//! - **تحليل `TLV` المقاوم للانهيار (درس 9.4):** استخراج حقول مصفوفة `TLV` مع رفض الوسوم المكرّرة.
//! - **ربط التشفير الهجين `PQC` (درس 9.3):** بناء نص التجميع الهجين مفصول النطاق وربطه بوسم المصادقة.
//! - **تأطير `PAE` وأمن الرموز (درس 9.2ب):** تأطير سياق المصادقة بـ `PAE` والتحقق الصارم من ترويسة ومطالبات `JWT` و `PKCE S256`.
//! - **المقارنة ثابتة الزمن وحماية الأسرار (درس 9.2):** مقارنة وسم المصادقة وبصمة `PKCE` بزمن ثابت فوق مفتاح `SecretBuf<32>`.

use crate::SecretBuf;
use crate::framing::FrameError;
use crate::fuzzing::TlvError;
use crate::pqc::{HybridCombinerError, SHARED_SECRET_LEN};
use crate::tokens::{JwtPolicy, TokenValidationError};
use std::fmt;

/// وسم `TLV` لوسم المصادقة بطول `32` بايت.
pub const TAG_MAC: u8 = 0x01;
/// وسم `TLV` لخوارزمية `JWT` (`alg` بنص `UTF-8`).
pub const TAG_JWT_ALG: u8 = 0x02;
/// وسم `TLV` لمعرّف المفتاح (`kid` بنص `UTF-8`).
pub const TAG_JWT_KID: u8 = 0x03;
/// وسم `TLV` للمُصدِر (`iss` بنص `UTF-8`).
pub const TAG_JWT_ISS: u8 = 0x04;
/// وسم `TLV` للجمهور (`aud` بنص `UTF-8`).
pub const TAG_JWT_AUD: u8 = 0x05;
/// وسم `TLV` لوقت انتهاء الصلاحية (`exp` بصيغة `u64 Big-Endian`).
pub const TAG_JWT_EXP: u8 = 0x06;
/// وسم `TLV` اختياري لوقت بدء الصلاحية (`nbf` بصيغة `u64 Big-Endian`).
pub const TAG_JWT_NBF: u8 = 0x07;
/// وسم `TLV` اختياري لوقت الإصدار (`iat` بصيغة `u64 Big-Endian`).
pub const TAG_JWT_IAT: u8 = 0x08;
/// وسم `TLV` لبصمة تحدي `PKCE S256` بطول `32` بايت.
pub const TAG_PKCE_DIGEST: u8 = 0x09;
/// وسم `TLV` لحمولة الأمر الصفرية النسخ.
pub const TAG_COMMAND: u8 = 0x0A;

/// سياق جلسة التشفير الهجين `PQC` المربوط بالبوابة.
///
/// الحقول خاصة وتغلّف الأسرار المشتركة ومفتاح الجلسة عبر [`SecretBuf`] مع حجب `Debug`،
/// لمنع تسريب الأسرار أو بناء الهيكل مباشرةً عبر قوالب الهياكل من خارج الوحدة:
///
/// ```compile_fail,E0451
/// use ex_09_constant_time::{HybridSessionContext, SHARED_SECRET_LEN, SecretBuf};
///
/// let classical = SecretBuf::new([0x11u8; SHARED_SECRET_LEN]);
/// let pqc = SecretBuf::new([0x22u8; SHARED_SECRET_LEN]);
/// let key = SecretBuf::new([0x33u8; 32]);
/// // ❌ خطأ ترجمة E0451: حقول HybridSessionContext خاصة ولا يمكن بناؤها مباشرةً
/// let _forged = HybridSessionContext {
///     suite_label: b"X25519-MLKEM768-v1",
///     classical_ss: &classical,
///     pqc_ss: &pqc,
///     pqc_ciphertext: b"ct",
///     session_key: &key,
/// };
/// ```
pub struct HybridSessionContext<'a> {
    suite_label: &'a [u8],
    classical_ss: &'a SecretBuf<SHARED_SECRET_LEN>,
    pqc_ss: &'a SecretBuf<SHARED_SECRET_LEN>,
    pqc_ciphertext: &'a [u8],
    session_key: &'a SecretBuf<32>,
}

impl<'a> HybridSessionContext<'a> {
    /// ينشئ سياق جلسة هجينًا مغلَّفًا بـ [`SecretBuf`] للأسرار المشتركة ومفتاح الجلسة.
    pub const fn new(
        suite_label: &'a [u8],
        classical_ss: &'a SecretBuf<SHARED_SECRET_LEN>,
        pqc_ss: &'a SecretBuf<SHARED_SECRET_LEN>,
        pqc_ciphertext: &'a [u8],
        session_key: &'a SecretBuf<32>,
    ) -> Self {
        Self {
            suite_label,
            classical_ss,
            pqc_ss,
            pqc_ciphertext,
            session_key,
        }
    }

    /// يعيد وسم مجموعة التشفير الهجينة للقراءة فقط.
    pub const fn suite_label(&self) -> &'a [u8] {
        self.suite_label
    }

    /// يعيد السر المشترك الكلاسيكي المغلَّف بـ [`SecretBuf`] للقراءة فقط.
    pub const fn classical_ss(&self) -> &'a SecretBuf<SHARED_SECRET_LEN> {
        self.classical_ss
    }

    /// يعيد السر المشترك ما بعد الكمّي المغلَّف بـ [`SecretBuf`] للقراءة فقط.
    pub const fn pqc_ss(&self) -> &'a SecretBuf<SHARED_SECRET_LEN> {
        self.pqc_ss
    }

    /// يعيد النص المشفّر `PQC` للقراءة فقط.
    pub const fn pqc_ciphertext(&self) -> &'a [u8] {
        self.pqc_ciphertext
    }

    /// يعيد مفتاح الجلسة المغلَّف بـ [`SecretBuf`] للقراءة فقط.
    pub const fn session_key(&self) -> &'a SecretBuf<32> {
        self.session_key
    }
}

impl fmt::Debug for HybridSessionContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridSessionContext")
            .field("suite_label_len", &self.suite_label.len())
            .field("classical_ss", &"[REDACTED]")
            .field("pqc_ss", &"[REDACTED]")
            .field("pqc_ciphertext_len", &self.pqc_ciphertext.len())
            .field("session_key", &"[REDACTED]")
            .finish()
    }
}

/// سياسة التحقق الأمنية للبوابة.
///
/// الحقول خاصة ومحقَّقة عند البناء عبر [`GatewayPolicy::try_new`] لمنع تمرير معرّف مفتاح غير آمن
/// أو بصمة `PKCE` صفرية عبر قوالب الهياكل المباشرة:
///
/// ```compile_fail,E0451
/// use ex_09_constant_time::milestone::GatewayPolicy;
/// use ex_09_constant_time::tokens::{DEFAULT_MAX_TOKEN_AGE_SECS, JwtPolicy};
///
/// let jwt_policy = JwtPolicy::try_new(
///     "https://idp.internal",
///     "pqc-gateway",
///     2_000,
///     30,
///     DEFAULT_MAX_TOKEN_AGE_SECS,
/// )
/// .unwrap();
///
/// // ❌ خطأ ترجمة E0451: حقول GatewayPolicy خاصة ولا يمكن بناؤها مباشرة دون المرور عبر try_new
/// let _forged = GatewayPolicy {
///     pinned_kid: "",
///     jwt_policy,
///     expected_pkce_digest: &[0u8; 32],
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GatewayPolicy<'a> {
    pinned_kid: &'a str,
    jwt_policy: JwtPolicy<'a>,
    expected_pkce_digest: &'a [u8; 32],
}

impl<'a> GatewayPolicy<'a> {
    /// ينشئ سياسة بوابة محقَّقة مع رفض معرّف المفتاح غير الآمن (`UnsafeKid`) وبصمة `PKCE` الصفرية (`ZeroPkceDigest`).
    pub fn try_new(
        pinned_kid: &'a str,
        jwt_policy: JwtPolicy<'a>,
        expected_pkce_digest: &'a [u8; 32],
    ) -> Result<Self, GatewayError> {
        if pinned_kid.is_empty()
            || pinned_kid.len() > 128
            || pinned_kid == "."
            || pinned_kid.contains("..")
            || !pinned_kid
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(GatewayError::Token(TokenValidationError::UnsafeKid));
        }
        let digest_or = expected_pkce_digest
            .iter()
            .fold(0u8, |acc, &byte| acc | byte);
        if digest_or == 0 {
            return Err(GatewayError::ZeroPkceDigest);
        }
        Ok(Self {
            pinned_kid,
            jwt_policy,
            expected_pkce_digest,
        })
    }

    /// يعيد معرّف المفتاح المثبّت (`pinned_kid`) للقراءة فقط.
    pub const fn pinned_kid(&self) -> &'a str {
        self.pinned_kid
    }

    /// يعيد سياسة التحقق من مطالبات `JWT` للقراءة فقط.
    pub const fn jwt_policy(&self) -> &JwtPolicy<'a> {
        &self.jwt_policy
    }

    /// يعيد بصمة تحدي `PKCE S256` المتوقّعة للقراءة فقط.
    pub const fn expected_pkce_digest(&self) -> &'a [u8; 32] {
        self.expected_pkce_digest
    }
}

/// نتيجة التحقق الناجح للبوابة (تستعير الحقول وحمولة الأمر صفرية النسخ من الحزمة الواردة).
///
/// الحقول الداخلية خاصة لمنع تزوير [`VerifiedGatewayRequest`] خارج [`verify_gateway_packet`]:
///
/// ```compile_fail,E0451
/// use ex_09_constant_time::milestone::VerifiedGatewayRequest;
///
/// // ❌ خطأ ترجمة E0451: الحقول الخاصة تمنع تزوير VerifiedGatewayRequest خارج verify_gateway_packet
/// let _forged = VerifiedGatewayRequest {
///     flags: 0,
///     kid: "forged-kid",
///     issuer: "https://evil.example",
///     command_payload: b"cmd",
///     hybrid_transcript_len: 0,
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedGatewayRequest<'a> {
    flags: u8,
    kid: &'a str,
    issuer: &'a str,
    command_payload: &'a [u8],
    hybrid_transcript_len: usize,
}

impl<'a> VerifiedGatewayRequest<'a> {
    /// يعيد بايت الأعلام (`flags`) من ترويسة الإطار الثنائي الموثَّق.
    pub const fn flags(&self) -> u8 {
        self.flags
    }

    /// يعيد معرّف المفتاح (`kid`) باستعارة صفرية النسخ من الحزمة الواردة.
    pub const fn kid(&self) -> &'a str {
        self.kid
    }

    /// يعيد المُصدِر (`issuer`) باستعارة صفرية النسخ من الحزمة الواردة.
    pub const fn issuer(&self) -> &'a str {
        self.issuer
    }

    /// يعيد حمولة الأمر (`command_payload`) باستعارة صفرية النسخ من الحزمة الواردة.
    pub const fn command_payload(&self) -> &'a [u8] {
        self.command_payload
    }

    /// يعيد طول سجل الربط الهجين `PQC` بالبايتات.
    pub const fn hybrid_transcript_len(&self) -> usize {
        self.hybrid_transcript_len
    }
}

/// أخطاء بوابة التحقق المحصَّنة (مهيكلة بالكامل بلا `panic!`).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewayError {
    Frame(FrameError),
    TrailingBytes(usize),
    Tlv(TlvError),
    DuplicateTag(u8),
    UnknownTag(u8),
    MissingField(u8),
    MalformedField(u8),
    Hybrid(HybridCombinerError),
    TranscriptEncodingFailed,
    AuthenticationFailed,
    PkceMismatch,
    ZeroPkceDigest,
    Token(TokenValidationError),
}

impl fmt::Display for GatewayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Frame(_) => f.write_str("فشل تحليل الإطار الثنائي"),
            Self::TrailingBytes(n) => write!(f, "توجد {n} بايتات زائدة بعد نهاية الإطار"),
            Self::Tlv(_) => f.write_str("فشل تحليل تيار سجلات TLV"),
            Self::DuplicateTag(tag) => write!(f, "تكرار غير مسموح لوسم TLV: 0x{tag:02X}"),
            Self::UnknownTag(tag) => write!(f, "وسم TLV غير معروف: 0x{tag:02X}"),
            Self::MissingField(tag) => write!(f, "حقل TLV إلزامي مفقود: 0x{tag:02X}"),
            Self::MalformedField(tag) => write!(f, "حقل TLV غير صالح البنية: 0x{tag:02X}"),
            Self::Hybrid(_) => f.write_str("فشل بناء سجل ربط المفاتيح الهجين"),
            Self::TranscriptEncodingFailed => f.write_str("فشل ترميز سجل المصادقة بـ PAE"),
            Self::AuthenticationFailed => f.write_str("فشل التحقق من وسم المصادقة"),
            Self::PkceMismatch => f.write_str("عدم تطابق بصمة PKCE S256"),
            Self::ZeroPkceDigest => f.write_str("بصمة PKCE S256 المتوقَّعة في السياسة صفرية"),
            Self::Token(_) => f.write_str("فشل التحقق من ترويسة أو مطالبات JWT"),
        }
    }
}

impl std::error::Error for GatewayError {}

/// دالة وسم مفتاحية تعليمية حتمية (بصفر تبعيات خارجية) لربط مفتاح الجلسة بسجل المصادقة.
///
/// > **تنبيه أمني:** هذه الدالة تعليمية للتحقق الحتمي في مختبر عديم التبعيات وليست MAC تشفيريًا؛
/// > في الإنتاج استخدم `HMAC-SHA256` أو `BLAKE2b-256` المفتاحي عبر حزم مدقَّقة.
pub fn compute_educational_gateway_tag(key: &SecretBuf<32>, transcript: &[u8]) -> [u8; 32] {
    let kb = key.as_bytes();
    let mut state = [
        u64::from_le_bytes([kb[0], kb[1], kb[2], kb[3], kb[4], kb[5], kb[6], kb[7]])
            ^ 0x243F_6A88_85A3_08D3,
        u64::from_le_bytes([kb[8], kb[9], kb[10], kb[11], kb[12], kb[13], kb[14], kb[15]])
            ^ 0x1319_8A2E_0370_7344,
        u64::from_le_bytes([
            kb[16], kb[17], kb[18], kb[19], kb[20], kb[21], kb[22], kb[23],
        ]) ^ 0xA409_3822_299F_31D0,
        u64::from_le_bytes([
            kb[24], kb[25], kb[26], kb[27], kb[28], kb[29], kb[30], kb[31],
        ]) ^ 0x082E_FA98_EC4E_6C89,
    ];

    let mix = |s: &mut [u64; 4]| {
        for _ in 0..4 {
            s[0] = s[0].wrapping_add(s[1]).rotate_left(13);
            s[1] = s[1].wrapping_add(s[2]).rotate_left(17);
            s[2] = s[2].wrapping_add(s[3]).rotate_left(29);
            s[3] = s[3].wrapping_add(s[0]).rotate_left(41);
            s[0] ^= s[2];
            s[1] ^= s[3];
        }
    };

    for (idx, &byte) in transcript.iter().enumerate() {
        let lane = idx & 3;
        if let Some(s) = state.get_mut(lane) {
            *s ^= u64::from(byte).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        }
        if let Some(s) = state.get_mut((lane + 1) & 3) {
            *s = s.wrapping_add(idx as u64 ^ 0x55);
        }
        mix(&mut state);
    }
    state[0] ^= transcript.len() as u64;
    mix(&mut state);

    let mut out = [0u8; 32];
    for (chunk, word) in out.as_chunks_mut::<8>().0.iter_mut().zip(state) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// تحقّق من حزمة بوابة واردة عبر سلسلة الفحوص الأمنية الكاملة للمستوى 9 بترتيب حتمي بفشل مغلق:
///
/// 1. **التأطير الثنائي:** فكّ إطارًا واحدًا محدودًا من `wire_packet` (`GatewayError::Frame`)؛
///    إذا بقيت أي بايتات زائدة بعد نهاية الإطار أعد `Err(GatewayError::TrailingBytes(rem.len()))`.
/// 2. **تحليل `TLV` ورفض التكرار والوسوم المجهولة:** حلّل حمولة الإطار إلى سجلات `TLV` (`GatewayError::Tlv`).
///    ارفض أي وسم مكرّر بـ `Err(GatewayError::DuplicateTag(tag))`، وارفض أي وسم خارج الوسوم
///    العشرة المعرَّفة أدناه بفشل مغلق عبر `Err(GatewayError::UnknownTag(tag))` حتى لا تُهرَّب
///    بيانات غير مصادَق عليها خارج سجل `PAE`. استخرج الحقول الإلزامية
///    (`TAG_MAC`, `TAG_JWT_ALG`, `TAG_JWT_KID`, `TAG_JWT_ISS`, `TAG_JWT_AUD`, `TAG_JWT_EXP`,
///    `TAG_PKCE_DIGEST`, `TAG_COMMAND`) والاختيارية (`TAG_JWT_NBF`, `TAG_JWT_IAT`)؛
///    أعد `MissingField(tag)` عند غياب حقل إلزامي، و `MalformedField(tag)` عند فشل `UTF-8`
///    أو خطأ طول حقل ثابت (`32` بايت للوسوم/البصمات و `8` بايتات لأعداد `u64` بترتيب `Big-Endian`).
/// 3. **سجل الربط الهجين `PQC`:** ابنِ دخل التجميع الهجين مفصول النطاق من `hybrid` (`GatewayError::Hybrid`، بما يشمل رفض `[0u8; 32]` عبر `ZeroSharedSecret`).
/// 4. **المصادقة المؤطَّرة بـ `PAE` وزمن ثابت:** ابنِ سجل المصادقة عبر `pae_encode` على القطع الـ `11`
///    بالترتيب القياسي التالي:
///    `[&hybrid_transcript, &header_wire, alg.as_bytes(), kid.as_bytes(), iss.as_bytes(), aud.as_bytes(), &exp.to_be_bytes(), nbf_bytes, iat_bytes, pkce_digest, command_payload]`
///    (حيث `header_wire` هو بايتات الترويسة الأربعة `[version, flags, len_hi, len_lo]`، ويكون كلٌّ من
///    `nbf_bytes` و `iat_bytes` إمّا 8 بايتات بترتيب `Big-Endian` عند وجود المطالبة `Some(v)` أو شريحة
///    فارغة `&[]` عند غيابها `None` بحيث لا يتصادم `Some(0)` ذو الـ 8 بايتات مع `None` ذي الصفر بايت)؛
///    إن فشل الترميز أعد `TranscriptEncodingFailed`.
///    احسب الوسم المتوقَّع عبر [`compute_educational_gateway_tag`] وقارنه بـ `TAG_MAC` بزمن ثابت؛
///    عند عدم التطابق أعد `Err(GatewayError::AuthenticationFailed)`.
/// 5. **التحقق من `PKCE S256` بزمن ثابت:** قارن `TAG_PKCE_DIGEST` بـ `policy.expected_pkce_digest`
///    بزمن ثابت؛ عند عدم التطابق أعد `Err(GatewayError::PkceMismatch)`.
/// 6. **سياسة `JWT` الصارمة:** تحقّق من الترويسة (`alg`, `kid`) مقابل `policy.pinned_kid`
///    ثم من المطالبات (`iss`, `JwtAudienceView::Single(aud)`, `exp`, `nbf`, `iat`) مقابل `policy.jwt_policy`
///    (`GatewayError::Token`).
/// 7. أعد [`VerifiedGatewayRequest`] مستعيرًا `kid` و `issuer` و `command_payload` مباشرةً من الحزمة الواردة.
#[expect(unused_variables, reason = "تحدي بداية غير محلول حتى يكمله المتعلّم")]
pub fn verify_gateway_packet<'a>(
    wire_packet: &'a [u8],
    hybrid: &HybridSessionContext<'_>,
    policy: &GatewayPolicy<'_>,
) -> Result<VerifiedGatewayRequest<'a>, GatewayError> {
    todo!("نفّذ بوابة التحقق المحصَّنة وفق المواصفة والترتيب الأمني في تعليق التوثيق")
}

#[cfg(test)]
#[path = "milestone_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "milestone_wire_tests.rs"]
mod wire_tests;
