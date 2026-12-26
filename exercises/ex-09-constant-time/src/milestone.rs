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
pub struct HybridSessionContext<'a> {
    pub suite_label: &'a [u8],
    pub classical_ss: &'a [u8; SHARED_SECRET_LEN],
    pub pqc_ss: &'a [u8; SHARED_SECRET_LEN],
    pub pqc_ciphertext: &'a [u8],
    pub session_key: &'a SecretBuf<32>,
}

/// سياسة التحقق الأمنية للبوابة.
pub struct GatewayPolicy<'a> {
    pub pinned_kid: &'a str,
    pub jwt_policy: JwtPolicy<'a>,
    pub expected_pkce_digest: &'a [u8; 32],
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
        state[lane] ^= u64::from(byte).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        state[(lane + 1) & 3] = state[(lane + 1) & 3].wrapping_add(idx as u64 ^ 0x55);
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
mod tests {
    use super::*;
    use crate::framing::PROTOCOL_VERSION;
    use crate::tokens::DEFAULT_MAX_TOKEN_AGE_SECS;

    fn encode_tlv(out: &mut Vec<u8>, tag: u8, val: &[u8]) {
        out.push(tag);
        out.extend_from_slice(&(val.len() as u16).to_be_bytes());
        out.extend_from_slice(val);
    }

    fn encode_frame(version: u8, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut wire = Vec::with_capacity(4 + payload.len());
        wire.push(version);
        wire.push(flags);
        wire.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        wire.extend_from_slice(payload);
        wire
    }

    #[allow(clippy::too_many_arguments)]
    fn build_valid_packet(
        flags: u8,
        alg: &str,
        kid: &str,
        iss: &str,
        aud: &str,
        exp: u64,
        nbf: Option<u64>,
        iat: Option<u64>,
        pkce_digest: &[u8; 32],
        command: &[u8],
        hybrid: &HybridSessionContext<'_>,
    ) -> Vec<u8> {
        // بناء حمولة TLV مبدئية بوسم MAC صفري لحساب الطول النهائي للترويسة
        let build_payload = |mac: &[u8; 32]| {
            let mut p = Vec::new();
            encode_tlv(&mut p, TAG_MAC, mac);
            encode_tlv(&mut p, TAG_JWT_ALG, alg.as_bytes());
            encode_tlv(&mut p, TAG_JWT_KID, kid.as_bytes());
            encode_tlv(&mut p, TAG_JWT_ISS, iss.as_bytes());
            encode_tlv(&mut p, TAG_JWT_AUD, aud.as_bytes());
            encode_tlv(&mut p, TAG_JWT_EXP, &exp.to_be_bytes());
            if let Some(v) = nbf {
                encode_tlv(&mut p, TAG_JWT_NBF, &v.to_be_bytes());
            }
            if let Some(v) = iat {
                encode_tlv(&mut p, TAG_JWT_IAT, &v.to_be_bytes());
            }
            encode_tlv(&mut p, TAG_PKCE_DIGEST, pkce_digest);
            encode_tlv(&mut p, TAG_COMMAND, command);
            p
        };

        let placeholder = build_payload(&[0u8; 32]);
        let len_be = (placeholder.len() as u16).to_be_bytes();
        let header_wire = [PROTOCOL_VERSION, flags, len_be[0], len_be[1]];

        // حساب سجل الربط الهجين وسجل PAE بنفس المواصفة المعيارية
        let mut hybrid_transcript = Vec::new();
        hybrid_transcript.extend_from_slice(&(hybrid.suite_label.len() as u16).to_be_bytes());
        hybrid_transcript.extend_from_slice(hybrid.suite_label);
        hybrid_transcript.extend_from_slice(hybrid.classical_ss);
        hybrid_transcript.extend_from_slice(hybrid.pqc_ss);
        hybrid_transcript.extend_from_slice(&(hybrid.pqc_ciphertext.len() as u32).to_be_bytes());
        hybrid_transcript.extend_from_slice(hybrid.pqc_ciphertext);

        let exp_be = exp.to_be_bytes();
        let nbf_be = nbf.map(u64::to_be_bytes);
        let iat_be = iat.map(u64::to_be_bytes);
        let pieces: [&[u8]; 11] = [
            &hybrid_transcript,
            &header_wire,
            alg.as_bytes(),
            kid.as_bytes(),
            iss.as_bytes(),
            aud.as_bytes(),
            &exp_be,
            nbf_be.as_ref().map_or(&[][..], |b| &b[..]),
            iat_be.as_ref().map_or(&[][..], |b| &b[..]),
            pkce_digest,
            command,
        ];
        let mut auth_transcript = Vec::new();
        auth_transcript.extend_from_slice(&(pieces.len() as u64).to_le_bytes());
        for piece in pieces {
            auth_transcript.extend_from_slice(&(piece.len() as u64).to_le_bytes());
            auth_transcript.extend_from_slice(piece);
        }

        let mac = compute_educational_gateway_tag(hybrid.session_key, &auth_transcript);
        let payload = build_payload(&mac);
        encode_frame(PROTOCOL_VERSION, flags, &payload)
    }

    fn fixture_context<'a>(
        classical: &'a [u8; 32],
        pqc: &'a [u8; 32],
        ct: &'a [u8],
        key: &'a SecretBuf<32>,
    ) -> HybridSessionContext<'a> {
        HybridSessionContext {
            suite_label: b"X25519-MLKEM768-v1",
            classical_ss: classical,
            pqc_ss: pqc,
            pqc_ciphertext: ct,
            session_key: key,
        }
    }

    fn fixture_policy(pkce: &[u8; 32]) -> GatewayPolicy<'_> {
        GatewayPolicy {
            pinned_kid: "gw-key-2026.v1",
            jwt_policy: JwtPolicy {
                expected_iss: "https://idp.internal",
                expected_aud: "pqc-gateway",
                now_unix: 2_000,
                leeway_secs: 30,
                max_token_age_secs: DEFAULT_MAX_TOKEN_AGE_SECS,
            },
            expected_pkce_digest: pkce,
        }
    }

    #[test]
    fn milestone_accepts_valid_authenticated_gateway_packet() {
        let ast = ex_guard_kit::ParsedSource::parse(include_str!("milestone.rs"))
            .expect("milestone.rs must parse cleanly");
        ast.assert_non_exhaustive("src/milestone.rs", &["GatewayError"])
            .expect("حارس #[non_exhaustive] على GatewayError");

        let (classical, pqc, ct) = ([0x11u8; 32], [0x22u8; 32], b"mlkem768-ct-sample");
        let key = SecretBuf::new([0x7Au8; 32]);
        let pkce = [0x42u8; 32];

        let hybrid = fixture_context(&classical, &pqc, ct, &key);
        let policy = fixture_policy(&pkce);
        let wire = build_valid_packet(
            0x05,
            "HS256",
            "gw-key-2026.v1",
            "https://idp.internal",
            "pqc-gateway",
            2_600,
            Some(1_950),
            Some(1_950),
            &pkce,
            b"rotate-session-key",
            &hybrid,
        );

        let verified =
            verify_gateway_packet(&wire, &hybrid, &policy).expect("valid gateway packet must pass");
        assert_eq!(verified.flags(), 0x05);
        assert_eq!(verified.kid(), "gw-key-2026.v1");
        assert_eq!(verified.issuer(), "https://idp.internal");
        assert_eq!(verified.command_payload(), b"rotate-session-key");
        assert_eq!(
            verified.hybrid_transcript_len(),
            2 + hybrid.suite_label.len() + 64 + 4 + ct.len()
        );
    }

    #[test]
    fn milestone_rejects_framing_tlv_and_hybrid_binding_violations() {
        let (classical, pqc, ct) = ([0x11u8; 32], [0x22u8; 32], b"mlkem768-ct-sample");
        let (key, pkce) = (SecretBuf::new([0x7Au8; 32]), [0x42u8; 32]);
        let hybrid = fixture_context(&classical, &pqc, ct, &key);
        let policy = fixture_policy(&pkce);
        // 1) إطار مقطوع وبايتات زائدة بعد الإطار
        assert_eq!(
            verify_gateway_packet(&[0x01, 0x00], &hybrid, &policy),
            Err(GatewayError::Frame(FrameError::Truncated))
        );
        let valid_wire = build_valid_packet(
            0x01,
            "HS256",
            "gw-key-2026.v1",
            "https://idp.internal",
            "pqc-gateway",
            2_600,
            None,
            None,
            &pkce,
            b"ping",
            &hybrid,
        );
        let mut with_trailing = valid_wire.clone();
        with_trailing.extend_from_slice(&[0xDE, 0xAD]);
        assert_eq!(
            verify_gateway_packet(&with_trailing, &hybrid, &policy),
            Err(GatewayError::TrailingBytes(2))
        );
        // 2) تكرار وسم TLV (Parser Differential defense)
        let mut dup_payload = Vec::new();
        encode_tlv(&mut dup_payload, TAG_COMMAND, b"a");
        encode_tlv(&mut dup_payload, TAG_COMMAND, b"b");
        let dup_wire = encode_frame(PROTOCOL_VERSION, 0, &dup_payload);
        assert_eq!(
            verify_gateway_packet(&dup_wire, &hybrid, &policy),
            Err(GatewayError::DuplicateTag(TAG_COMMAND))
        );
        // 3) سياق هجين غير صالح (نص مشفّر فارغ أو سر مشترك صفري بالكامل [0u8; 32])
        let zero_ss = [0u8; 32];
        for (bad_hybrid, expected) in [
            (
                HybridSessionContext {
                    pqc_ciphertext: b"",
                    ..hybrid
                },
                HybridCombinerError::EmptyCiphertext,
            ),
            (
                HybridSessionContext {
                    classical_ss: &zero_ss,
                    ..hybrid
                },
                HybridCombinerError::ZeroSharedSecret,
            ),
            (
                HybridSessionContext {
                    pqc_ss: &zero_ss,
                    ..hybrid
                },
                HybridCombinerError::ZeroSharedSecret,
            ),
        ] {
            assert_eq!(
                verify_gateway_packet(&valid_wire, &bad_hybrid, &policy),
                Err(GatewayError::Hybrid(expected))
            );
        }
    }

    #[test]
    fn milestone_rejects_forged_mac_bad_pkce_and_policy_violations() {
        let classical = [0x11u8; 32];
        let pqc = [0x22u8; 32];
        let ct = b"mlkem768-ct-sample";
        let key = SecretBuf::new([0x7Au8; 32]);
        let pkce = [0x42u8; 32];

        let hybrid = fixture_context(&classical, &pqc, ct, &key);
        let policy = fixture_policy(&pkce);

        // 1) قلب بت واحد في وسم المصادقة أو تغيير سياق الربط الهجين يُفشل المصادقة
        let mut tampered_mac = build_valid_packet(
            0x01,
            "HS256",
            "gw-key-2026.v1",
            "https://idp.internal",
            "pqc-gateway",
            2_600,
            Some(1_950),
            Some(1_950),
            &pkce,
            b"transfer",
            &hybrid,
        );
        // أول سجل TLV هو TAG_MAC، وقيمته تبدأ عند الإزاحة 4 (frame hdr) + 3 (tlv hdr) = 7
        tampered_mac[7] ^= 0x01;
        assert_eq!(
            verify_gateway_packet(&tampered_mac, &hybrid, &policy),
            Err(GatewayError::AuthenticationFailed)
        );

        let valid_wire = build_valid_packet(
            0x01,
            "HS256",
            "gw-key-2026.v1",
            "https://idp.internal",
            "pqc-gateway",
            2_600,
            Some(1_950),
            Some(1_950),
            &pkce,
            b"transfer",
            &hybrid,
        );
        let other_ct_hybrid = HybridSessionContext {
            pqc_ciphertext: b"mlkem768-ct-DIFFERENT",
            ..hybrid
        };
        assert_eq!(
            verify_gateway_packet(&valid_wire, &other_ct_hybrid, &policy),
            Err(GatewayError::AuthenticationFailed)
        );

        // 2) بصمة PKCE غير مطابقة رغم صحة MAC
        let mut wrong_pkce = pkce;
        wrong_pkce[31] ^= 0x80;
        let wrong_pkce_wire = build_valid_packet(
            0x01,
            "HS256",
            "gw-key-2026.v1",
            "https://idp.internal",
            "pqc-gateway",
            2_600,
            Some(1_950),
            Some(1_950),
            &wrong_pkce,
            b"transfer",
            &hybrid,
        );
        assert_eq!(
            verify_gateway_packet(&wrong_pkce_wire, &hybrid, &policy),
            Err(GatewayError::PkceMismatch)
        );

        // 3) رفض alg: none والرمز المنتهي الصلاحية حتى مع صحة MAC و PKCE
        let alg_none_wire = build_valid_packet(
            0x01,
            "none",
            "gw-key-2026.v1",
            "https://idp.internal",
            "pqc-gateway",
            2_600,
            Some(1_950),
            Some(1_950),
            &pkce,
            b"transfer",
            &hybrid,
        );
        assert_eq!(
            verify_gateway_packet(&alg_none_wire, &hybrid, &policy),
            Err(GatewayError::Token(
                TokenValidationError::UnsupportedAlgorithm
            ))
        );

        let expired_wire = build_valid_packet(
            0x01,
            "HS256",
            "gw-key-2026.v1",
            "https://idp.internal",
            "pqc-gateway",
            1_970,
            Some(1_900),
            Some(1_900),
            &pkce,
            b"transfer",
            &hybrid,
        );
        assert_eq!(
            verify_gateway_packet(&expired_wire, &hybrid, &policy),
            Err(GatewayError::Token(TokenValidationError::TokenExpired))
        );
    }

    fn find_tlv_value_range(wire_packet: &[u8], target_tag: u8) -> (usize, usize) {
        let mut pos = 4usize; // تخطّي ترويسة الإطار (4 بايتات)
        while pos + 3 <= wire_packet.len() {
            let tag = wire_packet[pos];
            let len = usize::from(u16::from_be_bytes([
                wire_packet[pos + 1],
                wire_packet[pos + 2],
            ]));
            let val_start = pos + 3;
            let val_end = val_start + len;
            if tag == target_tag {
                return (val_start, val_end);
            }
            pos = val_end;
        }
        panic!("expected TLV tag 0x{target_tag:02X} in test packet");
    }

    #[test]
    fn milestone_rejects_wire_tampering_in_jwt_and_pkce_tlv_values() {
        let classical = [0x11u8; 32];
        let pqc = [0x22u8; 32];
        let ct = b"mlkem768-ct-sample";
        let key = SecretBuf::new([0x7Au8; 32]);
        let pkce = [0x42u8; 32];

        let hybrid = fixture_context(&classical, &pqc, ct, &key);
        let policy = fixture_policy(&pkce);

        let mut valid_wire = build_valid_packet(
            0x01,
            "HS256",
            "gw-key-2026.v1",
            "https://idp.internal",
            "pqc-gateway",
            2_600,
            Some(1_950),
            Some(1_950),
            &pkce,
            b"transfer",
            &hybrid,
        );

        // قلب بت واحد داخل كل حقل JWT أو PKCE أو أمر عبر الشبكة يجب أن يفشل في المصادقة
        // (AuthenticationFailed) قبل الوصول إلى فحوصات PKCE أو JWT.
        // استخدام ^= 0x01 يحافظ على صلاحية ASCII UTF-8 لحقول النصوص فلا يتخفّى كـ MalformedField.
        for tag in [
            TAG_JWT_ALG,
            TAG_JWT_KID,
            TAG_JWT_ISS,
            TAG_JWT_AUD,
            TAG_JWT_EXP,
            TAG_JWT_NBF,
            TAG_JWT_IAT,
            TAG_PKCE_DIGEST,
            TAG_COMMAND,
        ] {
            let (val_start, val_end) = find_tlv_value_range(&valid_wire, tag);
            assert!(val_start < val_end, "tag 0x{tag:02X} must be non-empty");
            valid_wire[val_start] ^= 0x01;
            assert_eq!(
                verify_gateway_packet(&valid_wire, &hybrid, &policy),
                Err(GatewayError::AuthenticationFailed),
                "tampering with TLV tag 0x{tag:02X} must fail MAC verification before downstream checks"
            );
            valid_wire[val_start] ^= 0x01;
        }

        // التحقق من عدم تصادم nbf = Some(0) (قطعة PAE بطول 8 بايتات) مع nbf = None (قطعة فارغة)
        let nbf_zero_wire = build_valid_packet(
            0x01,
            "HS256",
            "gw-key-2026.v1",
            "https://idp.internal",
            "pqc-gateway",
            2_600,
            Some(0),
            None,
            &pkce,
            b"transfer",
            &hybrid,
        );
        verify_gateway_packet(&nbf_zero_wire, &hybrid, &policy)
            .expect("nbf = Some(0) must encode as 8-byte BE piece distinct from None");
    }

    #[test]
    fn milestone_rejects_malformed_mac_field_on_complete_packet() {
        let classical = [0x11u8; 32];
        let pqc = [0x22u8; 32];
        let ct = b"mlkem768-ct-sample";
        let key = SecretBuf::new([0x7Au8; 32]);
        let pkce = [0x42u8; 32];

        let hybrid = fixture_context(&classical, &pqc, ct, &key);
        let policy = fixture_policy(&pkce);

        // حزمة مكتملة بجميع الحقول الإلزامية لكن بطول 16 بايت فقط لـ TAG_MAC بدل 32 بايت
        let mut payload = Vec::new();
        encode_tlv(&mut payload, TAG_MAC, &[0xAA; 16]);
        encode_tlv(&mut payload, TAG_JWT_ALG, b"HS256");
        encode_tlv(&mut payload, TAG_JWT_KID, b"gw-key-2026.v1");
        encode_tlv(&mut payload, TAG_JWT_ISS, b"https://idp.internal");
        encode_tlv(&mut payload, TAG_JWT_AUD, b"pqc-gateway");
        encode_tlv(&mut payload, TAG_JWT_EXP, &2_600u64.to_be_bytes());
        encode_tlv(&mut payload, TAG_PKCE_DIGEST, &pkce);
        encode_tlv(&mut payload, TAG_COMMAND, b"ping");

        let wire = encode_frame(PROTOCOL_VERSION, 0, &payload);
        assert_eq!(
            verify_gateway_packet(&wire, &hybrid, &policy),
            Err(GatewayError::MalformedField(TAG_MAC))
        );
    }

    fn build_complete_packet_with_override(
        pkce: &[u8; 32],
        override_tag: u8,
        override_val: &[u8],
    ) -> Vec<u8> {
        let exp_be = 2_600u64.to_be_bytes();
        let nbf_be = 1_950u64.to_be_bytes();
        let iat_be = 1_950u64.to_be_bytes();
        let fields: [(u8, &[u8]); 10] = [
            (TAG_MAC, &[0xAA; 32]),
            (TAG_JWT_ALG, b"HS256"),
            (TAG_JWT_KID, b"gw-key-2026.v1"),
            (TAG_JWT_ISS, b"https://idp.internal"),
            (TAG_JWT_AUD, b"pqc-gateway"),
            (TAG_JWT_EXP, &exp_be),
            (TAG_JWT_NBF, &nbf_be),
            (TAG_JWT_IAT, &iat_be),
            (TAG_PKCE_DIGEST, pkce),
            (TAG_COMMAND, b"ping"),
        ];

        let mut payload = Vec::new();
        for (tag, default_val) in fields {
            let val = if tag == override_tag {
                override_val
            } else {
                default_val
            };
            encode_tlv(&mut payload, tag, val);
        }
        encode_frame(PROTOCOL_VERSION, 0, &payload)
    }

    #[test]
    fn milestone_rejects_malformed_utf8_jwt_string_fields_on_complete_packet() {
        let classical = [0x11u8; 32];
        let pqc = [0x22u8; 32];
        let ct = b"mlkem768-ct-sample";
        let key = SecretBuf::new([0x7Au8; 32]);
        let pkce = [0x42u8; 32];

        let hybrid = fixture_context(&classical, &pqc, ct, &key);
        let policy = fixture_policy(&pkce);

        // حزمة مكتملة بجميع الحقول لكن بايتات UTF-8 غير صالحة في كل حقل نصي على حدة
        let invalid_utf8: &[u8] = &[0xFF, 0xFE, 0x80];
        for tag in [TAG_JWT_ALG, TAG_JWT_KID, TAG_JWT_ISS, TAG_JWT_AUD] {
            let wire = build_complete_packet_with_override(&pkce, tag, invalid_utf8);
            assert_eq!(
                verify_gateway_packet(&wire, &hybrid, &policy),
                Err(GatewayError::MalformedField(tag)),
                "invalid UTF-8 in TLV tag 0x{tag:02X} must return MalformedField(0x{tag:02X})"
            );
        }
    }

    #[test]
    fn milestone_rejects_malformed_fixed_length_pkce_and_time_fields_on_complete_packet() {
        let classical = [0x11u8; 32];
        let pqc = [0x22u8; 32];
        let ct = b"mlkem768-ct-sample";
        let key = SecretBuf::new([0x7Au8; 32]);
        let pkce = [0x42u8; 32];

        let hybrid = fixture_context(&classical, &pqc, ct, &key);
        let policy = fixture_policy(&pkce);

        // حزمة مكتملة بجميع الحقول لكن بطول خاطئ لـ TAG_PKCE_DIGEST (ليس 32 بايت)
        // أو لحقول الوقت TAG_JWT_EXP / TAG_JWT_NBF / TAG_JWT_IAT (ليست 8 بايتات)
        let bad_cases: [(u8, &[u8]); 5] = [
            (TAG_PKCE_DIGEST, &[0x42u8; 31]),
            (TAG_PKCE_DIGEST, &[0x42u8; 33]),
            (TAG_JWT_EXP, &[0u8; 4]),
            (TAG_JWT_NBF, &[0u8; 7]),
            (TAG_JWT_IAT, &[0u8; 9]),
        ];
        for (tag, bad_val) in bad_cases {
            let wire = build_complete_packet_with_override(&pkce, tag, bad_val);
            assert_eq!(
                verify_gateway_packet(&wire, &hybrid, &policy),
                Err(GatewayError::MalformedField(tag)),
                "wrong length ({} bytes) for TLV tag 0x{tag:02X} must return MalformedField(0x{tag:02X})",
                bad_val.len()
            );
        }
    }

    #[test]
    fn milestone_rejects_missing_required_tlv_field() {
        let classical = [0x11u8; 32];
        let pqc = [0x22u8; 32];
        let ct = b"mlkem768-ct-sample";
        let key = SecretBuf::new([0x7Au8; 32]);
        let pkce = [0x42u8; 32];

        let hybrid = fixture_context(&classical, &pqc, ct, &key);
        let policy = fixture_policy(&pkce);

        // حزمة سليمة البنية ينقصها الحقل الإلزامي TAG_COMMAND
        let mut payload = Vec::new();
        encode_tlv(&mut payload, TAG_MAC, &[0xAA; 32]);
        encode_tlv(&mut payload, TAG_JWT_ALG, b"HS256");
        encode_tlv(&mut payload, TAG_JWT_KID, b"gw-key-2026.v1");
        encode_tlv(&mut payload, TAG_JWT_ISS, b"https://idp.internal");
        encode_tlv(&mut payload, TAG_JWT_AUD, b"pqc-gateway");
        encode_tlv(&mut payload, TAG_JWT_EXP, &2_600u64.to_be_bytes());
        encode_tlv(&mut payload, TAG_PKCE_DIGEST, &pkce);

        let wire = encode_frame(PROTOCOL_VERSION, 0, &payload);
        assert_eq!(
            verify_gateway_packet(&wire, &hybrid, &policy),
            Err(GatewayError::MissingField(TAG_COMMAND))
        );
    }

    #[test]
    fn milestone_rejects_truncated_tlv_stream() {
        let classical = [0x11u8; 32];
        let pqc = [0x22u8; 32];
        let ct = b"mlkem768-ct-sample";
        let key = SecretBuf::new([0x7Au8; 32]);
        let pkce = [0x42u8; 32];

        let hybrid = fixture_context(&classical, &pqc, ct, &key);
        let policy = fixture_policy(&pkce);

        // إطار ثنائي مكتمل يحمل تيار TLV مقطوعًا (سجل MAC يعلن 32 بايت لكنه لا يضم سوى بايتين)
        let truncated_tlv = [TAG_MAC, 0x00, 0x20, 0xAA, 0xBB];
        let wire = encode_frame(PROTOCOL_VERSION, 0, &truncated_tlv);
        assert_eq!(
            verify_gateway_packet(&wire, &hybrid, &policy),
            Err(GatewayError::Tlv(TlvError::Truncated))
        );
    }

    #[test]
    fn milestone_enforces_jwt_temporal_claims_nbf_iat_and_lifetime() {
        let classical = [0x11u8; 32];
        let pqc = [0x22u8; 32];
        let ct = b"mlkem768-ct-sample";
        let key = SecretBuf::new([0x7Au8; 32]);
        let pkce = [0x42u8; 32];

        let hybrid = fixture_context(&classical, &pqc, ct, &key);
        let policy = fixture_policy(&pkce);

        // 1) nbf بعد now_unix + leeway_secs (2_031 > 2_030) => TokenNotYetValid
        let not_yet_valid_wire = build_valid_packet(
            0x01,
            "HS256",
            "gw-key-2026.v1",
            "https://idp.internal",
            "pqc-gateway",
            2_600,
            Some(2_031),
            Some(1_950),
            &pkce,
            b"transfer",
            &hybrid,
        );
        assert_eq!(
            verify_gateway_packet(&not_yet_valid_wire, &hybrid, &policy),
            Err(GatewayError::Token(TokenValidationError::TokenNotYetValid))
        );

        // 2) نافذة زمنية فارغة أو معكوسة (nbf >= exp) => InvalidTimeWindow
        let invalid_window_wire = build_valid_packet(
            0x01,
            "HS256",
            "gw-key-2026.v1",
            "https://idp.internal",
            "pqc-gateway",
            2_100,
            Some(2_100),
            Some(1_950),
            &pkce,
            b"transfer",
            &hybrid,
        );
        assert_eq!(
            verify_gateway_packet(&invalid_window_wire, &hybrid, &policy),
            Err(GatewayError::Token(TokenValidationError::InvalidTimeWindow))
        );

        // 3) وقت إصدار في المستقبل (iat > now_unix + leeway_secs) => InvalidIssuedAt
        let invalid_iat_wire = build_valid_packet(
            0x01,
            "HS256",
            "gw-key-2026.v1",
            "https://idp.internal",
            "pqc-gateway",
            2_600,
            Some(1_950),
            Some(2_031),
            &pkce,
            b"transfer",
            &hybrid,
        );
        assert_eq!(
            verify_gateway_packet(&invalid_iat_wire, &hybrid, &policy),
            Err(GatewayError::Token(TokenValidationError::InvalidIssuedAt))
        );

        // 4) عمر الرمز يتجاوز DEFAULT_MAX_TOKEN_AGE_SECS (exp - iat == 3_601 > 3_600) => TokenLifetimeExceeded
        let lifetime_exceeded_wire = build_valid_packet(
            0x01,
            "HS256",
            "gw-key-2026.v1",
            "https://idp.internal",
            "pqc-gateway",
            1_950 + DEFAULT_MAX_TOKEN_AGE_SECS + 1,
            Some(1_950),
            Some(1_950),
            &pkce,
            b"transfer",
            &hybrid,
        );
        assert_eq!(
            verify_gateway_packet(&lifetime_exceeded_wire, &hybrid, &policy),
            Err(GatewayError::Token(
                TokenValidationError::TokenLifetimeExceeded
            ))
        );
    }

    #[test]
    fn milestone_rejects_unknown_tlv_tag() {
        let classical = [0x11u8; 32];
        let pqc = [0x22u8; 32];
        let ct = b"mlkem768-ct-sample";
        let key = SecretBuf::new([0x7Au8; 32]);
        let pkce = [0x42u8; 32];

        let hybrid = fixture_context(&classical, &pqc, ct, &key);
        let policy = fixture_policy(&pkce);
        let unknown_tag: u8 = 0x7F;

        let build_payload_with_unknown = |mac: &[u8; 32]| {
            let mut p = Vec::new();
            encode_tlv(&mut p, TAG_MAC, mac);
            encode_tlv(&mut p, TAG_JWT_ALG, b"HS256");
            encode_tlv(&mut p, TAG_JWT_KID, b"gw-key-2026.v1");
            encode_tlv(&mut p, TAG_JWT_ISS, b"https://idp.internal");
            encode_tlv(&mut p, TAG_JWT_AUD, b"pqc-gateway");
            encode_tlv(&mut p, TAG_JWT_EXP, &2_600u64.to_be_bytes());
            encode_tlv(&mut p, TAG_JWT_NBF, &1_950u64.to_be_bytes());
            encode_tlv(&mut p, TAG_JWT_IAT, &1_950u64.to_be_bytes());
            encode_tlv(&mut p, TAG_PKCE_DIGEST, &pkce);
            encode_tlv(&mut p, TAG_COMMAND, b"transfer");
            encode_tlv(&mut p, unknown_tag, b"smuggled-extension");
            p
        };

        let placeholder = build_payload_with_unknown(&[0u8; 32]);
        let len_be = (placeholder.len() as u16).to_be_bytes();
        let header_wire = [PROTOCOL_VERSION, 0x01, len_be[0], len_be[1]];

        let mut hybrid_transcript = Vec::new();
        hybrid_transcript.extend_from_slice(&(hybrid.suite_label.len() as u16).to_be_bytes());
        hybrid_transcript.extend_from_slice(hybrid.suite_label);
        hybrid_transcript.extend_from_slice(hybrid.classical_ss);
        hybrid_transcript.extend_from_slice(hybrid.pqc_ss);
        hybrid_transcript.extend_from_slice(&(hybrid.pqc_ciphertext.len() as u32).to_be_bytes());
        hybrid_transcript.extend_from_slice(hybrid.pqc_ciphertext);

        let exp_be = 2_600u64.to_be_bytes();
        let nbf_be = 1_950u64.to_be_bytes();
        let iat_be = 1_950u64.to_be_bytes();
        let pieces: [&[u8]; 11] = [
            &hybrid_transcript,
            &header_wire,
            b"HS256",
            b"gw-key-2026.v1",
            b"https://idp.internal",
            b"pqc-gateway",
            &exp_be,
            &nbf_be,
            &iat_be,
            &pkce,
            b"transfer",
        ];
        let mut auth_transcript = Vec::new();
        auth_transcript.extend_from_slice(&(pieces.len() as u64).to_le_bytes());
        for piece in pieces {
            auth_transcript.extend_from_slice(&(piece.len() as u64).to_le_bytes());
            auth_transcript.extend_from_slice(piece);
        }

        let mac = compute_educational_gateway_tag(hybrid.session_key, &auth_transcript);
        let payload = build_payload_with_unknown(&mac);
        let wire = encode_frame(PROTOCOL_VERSION, 0x01, &payload);

        assert_eq!(
            verify_gateway_packet(&wire, &hybrid, &policy),
            Err(GatewayError::UnknownTag(unknown_tag))
        );
    }
}
