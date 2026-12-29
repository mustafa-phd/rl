//! تقسيم وتوقيع والتحقق بأولوية المصادقة (`MAC-First`) لرموز `JWS`/`JWT HS256`.

#[cfg(any(test, feature = "test-forged-headers"))]
use super::JwtHeader;
use super::{
    DEFAULT_MAX_JWT_CLAIMS_BYTES, DEFAULT_MAX_JWT_HEADER_BYTES,
    DEFAULT_MAX_JWT_HS256_SIGNATURE_BYTES, DEFAULT_MAX_JWT_HS256_TOKEN_BYTES,
    DEFAULT_MAX_JWT_TOKEN_BYTES, InlineLabel, JwtClaims, JwtClaimsRef, JwtError, JwtHeaderPolicy,
    JwtValidationPolicy, MAX_DECODED_JWT_HEADER_BYTES, SafeJwtHeader,
    decode_and_validate_jwt_claims, decode_and_validate_jwt_claims_with_hook,
    decode_jwt_header_into, normalize_jwt_typ, validate_jwt_header_ref, validate_jwt_leeway,
    validate_safe_kid,
};
use crate::encoding::{
    base64url_decode_fixed, base64url_decoded_len_exact, base64url_encode_into,
    base64url_encoded_len,
};
use crate::hmac::compute_hs256_mac;
use crate::{CtDigest32, Hs256Key, PrimitiveError, SecretString};
use serde::Serialize;
use stack_buf_primitives::StackScratch;
use zeroize::{Zeroize, Zeroizing};

/// سياسة اشتراط وجود مقطع توقيع غير فارغ عند تقسيم رمز `JWT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureRequirement {
    /// يشترط مقطع توقيع غير فارغ (الوضع الإنتاجي الإلزامي للتحقق من الرموز الموقَّعة).
    Required,
    /// يسمح بمقطع توقيع فارغ (لأدوات الفحص أو الاختبار العشوائي للترويسات فقط).
    AllowEmpty,
}

/// الأجزاء المستعارة لرمز `JWT` مقسَّم دون أي تخصيص (`header.claims.sig`) مع شريحة مدخل التوقيع المتجاورة.
///
/// جميع الحقول خاصة لمنع تزوير أو تبديل المقاطع خارج [`split_jwt_parts`] وقت الترجمة (`E0451`):
/// ```compile_fail,E0451
/// use token_primitives::SplitJwtParts;
///
/// let _forged = SplitJwtParts {
///     header_b64: "eyJhbGciOiJFZERTQSJ9",
///     claims_b64: "eyJzdWIiOiJhZG1pbiJ9",
///     sig_b64: "c2ln",
///     signing_input: "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJ1c2VyIn0",
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitJwtParts<'a> {
    header_b64: &'a str,
    claims_b64: &'a str,
    sig_b64: &'a str,
    signing_input: &'a str,
}

impl<'a> SplitJwtParts<'a> {
    /// يعيد مقطع الترويسة المرمَّز بـ `Base64url`.
    pub const fn header_b64(&self) -> &'a str {
        self.header_b64
    }

    /// يعيد مقطع المطالبات المرمَّز بـ `Base64url`.
    pub const fn claims_b64(&self) -> &'a str {
        self.claims_b64
    }

    /// يعيد مقطع التوقيع المرمَّز بـ `Base64url`.
    pub const fn sig_b64(&self) -> &'a str {
        self.sig_b64
    }

    /// يعيد شريحة مدخل التوقيع المتجاورة (`header_b64.claims_b64`).
    pub const fn signing_input(&self) -> &'a str {
        self.signing_input
    }
}

/// يقسّم رمز `JWT` إلى أجزائه الثلاثة مع شريحة `signing_input` المستعارة مباشرةً عبر `rsplit_once('.')`.
///
/// يرفض أي رمز لا يتكوّن من 3 مقاطع بالضبط أو يحوي مقطع ترويسة أو مطالبات فارغًا.
/// عند تمرير [`SignatureRequirement::Required`] يُرفض أيضًا مقطع التوقيع الفارغ.
pub fn split_jwt_parts(
    token: &str,
    signature_requirement: SignatureRequirement,
) -> Result<SplitJwtParts<'_>, JwtError> {
    if token.len() > DEFAULT_MAX_JWT_TOKEN_BYTES {
        return Err(JwtError::TokenTooLarge {
            actual: token.len(),
            max: DEFAULT_MAX_JWT_TOKEN_BYTES,
        });
    }

    let (signing_input, sig_b64) = token.rsplit_once('.').ok_or(JwtError::MalformedToken)?;
    let (header_b64, claims_b64) = signing_input
        .split_once('.')
        .ok_or(JwtError::MalformedToken)?;

    if claims_b64.contains('.')
        || header_b64.is_empty()
        || claims_b64.is_empty()
        || (signature_requirement == SignatureRequirement::Required && sig_b64.is_empty())
    {
        return Err(JwtError::MalformedToken);
    }

    Ok(SplitJwtParts {
        header_b64,
        claims_b64,
        sig_b64,
        signing_input,
    })
}

#[derive(Serialize)]
struct BorrowedJwtHeader<'a> {
    alg: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    typ: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kid: Option<&'a str>,
}

const JWS_SIGN_STACK_SCRATCH_BYTES: usize = 2048;

enum JsonScratchBuf<'a> {
    Stack { buf: &'a mut [u8], len: usize },
    Heap(Zeroizing<Vec<u8>>),
}

impl<'a> JsonScratchBuf<'a> {
    fn new(stack: &'a mut [u8]) -> Self {
        Self::Stack { buf: stack, len: 0 }
    }

    fn len(&self) -> usize {
        match self {
            Self::Stack { len, .. } => *len,
            Self::Heap(vec) => vec.len(),
        }
    }

    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Stack { buf, len } => &buf[..*len],
            Self::Heap(vec) => vec.as_slice(),
        }
    }
}

impl std::io::Write for JsonScratchBuf<'_> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Stack { buf, len } => {
                if let Some(end) = len.checked_add(data.len())
                    && end <= buf.len()
                {
                    buf[*len..end].copy_from_slice(data);
                    *len = end;
                    return Ok(data.len());
                }
                let cap = len
                    .saturating_add(data.len())
                    .max(buf.len().saturating_mul(2));
                let mut heap = Zeroizing::new(Vec::with_capacity(cap));
                heap.extend_from_slice(&buf[..*len]);
                heap.extend_from_slice(data);
                *self = Self::Heap(heap);
                Ok(data.len())
            }
            Self::Heap(vec) => {
                vec.extend_from_slice(data);
                Ok(data.len())
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn sign_jws_compact_with_writer<const SIG_LEN: usize, H: Serialize, C: Serialize>(
    header: &H,
    claims: &C,
    write_sig: impl FnOnce(&[u8], &mut [u8; SIG_LEN]),
) -> Result<SecretString, JwtError> {
    let mut stack_scratch = StackScratch::<JWS_SIGN_STACK_SCRATCH_BYTES>::new();
    let stack_buf = stack_scratch
        .init_prefix_zeroed(JWS_SIGN_STACK_SCRATCH_BYTES)
        .map_err(|_| JwtError::MalformedToken)?;
    let mut json_buf = JsonScratchBuf::new(stack_buf);
    serde_json::to_writer(&mut json_buf, header).map_err(|_| JwtError::InvalidJson)?;
    let header_json_end = json_buf.len();
    serde_json::to_writer(&mut json_buf, claims).map_err(|_| JwtError::InvalidJson)?;

    let all_json = json_buf.as_slice();
    let header_json = &all_json[..header_json_end];
    let claims_json = &all_json[header_json_end..];
    let header_b64_len =
        base64url_encoded_len(header_json.len()).ok_or(JwtError::MalformedToken)?;
    let claims_b64_len =
        base64url_encoded_len(claims_json.len()).ok_or(JwtError::MalformedToken)?;
    let sig_b64_len = base64url_encoded_len(SIG_LEN).ok_or(JwtError::MalformedToken)?;

    let signing_input_len = header_b64_len
        .checked_add(1)
        .and_then(|n| n.checked_add(claims_b64_len))
        .ok_or(JwtError::MalformedToken)?;
    let total_len = signing_input_len
        .checked_add(1)
        .and_then(|n| n.checked_add(sig_b64_len))
        .ok_or(JwtError::MalformedToken)?;
    let mut out = Zeroizing::new(vec![0u8; total_len]);

    base64url_encode_into(header_json, &mut out[..header_b64_len])
        .map_err(|_| JwtError::InvalidBase64Url)?;
    out[header_b64_len] = b'.';
    base64url_encode_into(claims_json, &mut out[header_b64_len + 1..signing_input_len])
        .map_err(|_| JwtError::InvalidBase64Url)?;

    let mut sig_bytes = Zeroizing::new([0u8; SIG_LEN]);
    write_sig(&out[..signing_input_len], &mut sig_bytes);
    out[signing_input_len] = b'.';
    base64url_encode_into(sig_bytes.as_slice(), &mut out[signing_input_len + 1..])
        .map_err(|_| JwtError::InvalidBase64Url)?;

    String::from_utf8(std::mem::take(&mut *out))
        .map(SecretString::new)
        .map_err(|err| {
            let mut bytes = err.into_bytes();
            bytes.zeroize();
            JwtError::InvalidBase64Url
        })
}

/// يرمّز ترويسة ومطالبات `JWS`/`JWT` بتنسيق مدمج (`header.claims.sig`) بتوقيع ثابت الطول `SIG_LEN`
/// ويعيد الرمز داخل [`SecretString`]، مع حجز مخزن الإخراج بدقة مسبقة وتصفير مخزن JSON ومخزن الإخراج
/// (`Zeroizing<Vec<u8>>`) دون تخصيص إضافي لمدخل التوقيع.
pub fn sign_jws_compact<const SIG_LEN: usize, H: Serialize, C: Serialize>(
    header: &H,
    claims: &C,
    sign: impl FnOnce(&[u8]) -> [u8; SIG_LEN],
) -> Result<SecretString, JwtError> {
    sign_jws_compact_with_writer(header, claims, |signing_input, dst| {
        *dst = sign(signing_input);
    })
}

fn sign_jwt_hs256_serializable_header<H: Serialize>(
    key: &Hs256Key,
    header: &H,
    claims: &JwtClaims,
) -> Result<SecretString, JwtError> {
    sign_jws_compact_with_writer::<32, _, _>(header, claims, |signing_input, dst| {
        let tag = compute_hs256_mac(key, signing_input);
        dst.copy_from_slice(tag.as_slice());
    })
}

/// يوقّع ترويسة [`SafeJwtHeader`] ومطالبات `JWT` بخوارزمية `HS256` مثبّتة باستخدام مفتاح [`Hs256Key`]
/// محمي بـ `ZeroizeOnDrop` ويعيد الرمز داخل [`SecretString`].
pub fn sign_jwt_hs256_with_header(
    key: &Hs256Key,
    header: &SafeJwtHeader,
    claims: &JwtClaims,
) -> Result<SecretString, JwtError> {
    if header.alg() != "HS256" {
        return Err(JwtError::DisallowedAlgorithm(InlineLabel::from_str_trunc(
            header.alg(),
        )));
    }
    sign_jwt_hs256_serializable_header(key, header, claims)
}

/// دالة اختبارية فقط لتوقيع ترويسة [`JwtHeader`] غير مفحوصة لاختبار مسارات الرفض؛
/// غير متاحة في إصدارات الإنتاج إلا عند تفعيل الميزة الصريحة `test-forged-headers`.
#[cfg(any(test, feature = "test-forged-headers"))]
pub fn sign_jwt_hs256_with_unvalidated_header(
    key: &Hs256Key,
    header: &JwtHeader,
    claims: &JwtClaims,
) -> Result<SecretString, JwtError> {
    sign_jwt_hs256_serializable_header(key, header, claims)
}

/// يوقّع مطالبات `JWT` بخوارزمية `HS256` مثبّتة مع معرّف مفتاح اختياري `kid` (مفحوص الأمان) ونوع رمز اختياري `typ`
/// ويعيد الرمز داخل [`SecretString`].
pub fn sign_jwt_hs256(
    key: &Hs256Key,
    kid: Option<&str>,
    typ: Option<&str>,
    claims: &JwtClaims,
) -> Result<SecretString, JwtError> {
    if let Some(kid) = kid {
        validate_safe_kid(kid)?;
    }
    if let Some(typ) = typ
        && normalize_jwt_typ(typ).is_none()
    {
        return Err(JwtError::InvalidTokenType {
            expected: InlineLabel::from_str_trunc("valid RFC 7515/9068 typ"),
            actual: Some(InlineLabel::from_str_trunc(typ)),
        });
    }
    let header = BorrowedJwtHeader {
        alg: "HS256",
        typ,
        kid,
    };
    sign_jwt_hs256_serializable_header(key, &header, claims)
}

fn verify_jwt_hs256_mac_and_header<'a>(
    token: &'a str,
    key: &Hs256Key,
    policy: &JwtValidationPolicy<'_>,
) -> Result<SplitJwtParts<'a>, JwtError> {
    validate_jwt_leeway(policy.exp_nbf_leeway_secs())?;
    validate_jwt_leeway(policy.iat_leeway_secs())?;

    if token.len() > DEFAULT_MAX_JWT_HS256_TOKEN_BYTES {
        return Err(JwtError::TokenTooLarge {
            actual: token.len(),
            max: DEFAULT_MAX_JWT_HS256_TOKEN_BYTES,
        });
    }

    let parts = split_jwt_parts(token, SignatureRequirement::Required)?;
    if parts.header_b64().len() > DEFAULT_MAX_JWT_HEADER_BYTES {
        return Err(JwtError::TokenTooLarge {
            actual: parts.header_b64().len(),
            max: DEFAULT_MAX_JWT_HEADER_BYTES,
        });
    }
    if parts.claims_b64().len() > DEFAULT_MAX_JWT_CLAIMS_BYTES {
        return Err(JwtError::TokenTooLarge {
            actual: parts.claims_b64().len(),
            max: DEFAULT_MAX_JWT_CLAIMS_BYTES,
        });
    }
    if parts.sig_b64().len() > DEFAULT_MAX_JWT_HS256_SIGNATURE_BYTES {
        return Err(JwtError::TokenTooLarge {
            actual: parts.sig_b64().len(),
            max: DEFAULT_MAX_JWT_HS256_SIGNATURE_BYTES,
        });
    }

    let sig_bytes = match base64url_decode_fixed::<32>(parts.sig_b64()) {
        Ok(bytes) => bytes,
        Err(PrimitiveError::InvalidBase64Url) => return Err(JwtError::InvalidBase64Url),
        Err(_) => return Err(JwtError::InvalidSignature),
    };
    let expected_mac = compute_hs256_mac(key, parts.signing_input().as_bytes());
    if expected_mac != CtDigest32::new(sig_bytes) {
        return Err(JwtError::InvalidSignature);
    }

    let header_decoded_len =
        base64url_decoded_len_exact(parts.header_b64().len()).ok_or(JwtError::InvalidBase64Url)?;
    let mut header_scratch = StackScratch::<MAX_DECODED_JWT_HEADER_BYTES>::new();
    let header_buf = header_scratch
        .init_prefix_zeroed(header_decoded_len)
        .map_err(|_| JwtError::InvalidBase64Url)?;
    let header = decode_jwt_header_into(parts.header_b64(), header_buf)?;

    let header_policy = JwtHeaderPolicy::for_validation_policy(&["HS256"], policy);
    validate_jwt_header_ref(&header, &header_policy)?;

    if let Some(pinned_kid) = policy.pinned_kid() {
        let actual_kid = header.kid().ok_or(JwtError::MissingKeyId)?;
        if actual_kid != pinned_kid {
            return Err(JwtError::UnpinnedKeyId {
                expected: InlineLabel::from_str_trunc(pinned_kid),
                actual: InlineLabel::from_str_trunc(actual_kid),
            });
        }
        validate_safe_kid(actual_kid)?;
    }

    Ok(parts)
}

/// يتحقق بصرامة ومن دون نسخ لمدخل التوقيع من رمز `JWT HS256` بأولوية المصادقة (`MAC-First`):
/// 1. يفحص حدود هامش الساعة (`<= 30s`).
/// 2. يقسّم الرمز عبر [`split_jwt_parts`] (رافضًا التوقيع الفارغ) ويفحص حدود طول المقاطع دون تخصيص.
/// 3. يفك ترميز الوسم (32 بايت) على المكدس ويتحقق من وسم `HMAC-SHA256` بزمن ثابت **قبل** تحليل الترويسة.
/// 4. يفك ترميز الترويسة المصادَق عليها على المكدس عبر [`decode_jwt_header_into`] ويفحصها عبر
///    [`validate_jwt_header_ref`] (`alg == "HS256"`، رفض `alg: none` و`crit`، فحص `kid` و`jku`/`x5u` و`typ`).
/// 5. يفحص `iss` و `aud` والثوابت الزمنية عبر [`decode_and_validate_jwt_claims`].
pub fn verify_jwt_hs256(
    token: &str,
    key: &Hs256Key,
    policy: &JwtValidationPolicy<'_>,
) -> Result<JwtClaims, JwtError> {
    let parts = verify_jwt_hs256_mac_and_header(token, key, policy)?;
    decode_and_validate_jwt_claims(parts.claims_b64(), policy)
}

/// يتحقق بصرامة من رمز `JWT HS256` بأولوية المصادقة (`MAC-First`) ويمرّر المطالبات المستعارة
/// ([`JwtClaimsRef`]) إلى خطّاف `on_validated_claims` (مثل فحص إلغاء `jti`) **قبل** تخصيص سلاسل
/// [`JwtClaims`] المملوكة على الكومة.
pub fn verify_jwt_hs256_with_claims_hook<E, F>(
    token: &str,
    key: &Hs256Key,
    policy: &JwtValidationPolicy<'_>,
    on_validated_claims: F,
) -> Result<JwtClaims, E>
where
    E: From<JwtError>,
    F: FnOnce(&JwtClaimsRef<'_>) -> Result<(), E>,
{
    let parts = verify_jwt_hs256_mac_and_header(token, key, policy)?;
    decode_and_validate_jwt_claims_with_hook(parts.claims_b64(), policy, on_validated_claims)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jwt::{DEFAULT_JWT_MAX_TOKEN_AGE_SECS, JwtAudience};
    use crate::{base64url_decode_fixed, base64url_encode};

    fn sample_hs256_claims() -> JwtClaims {
        JwtClaims {
            sub: "user-42".to_string(),
            iss: "https://auth.example.test".to_string(),
            aud: JwtAudience::from("api.example.test"),
            jti: Some("jti-001".to_string()),
            iat: Some(1_700_000_000),
            exp: 1_700_000_900,
            nbf: Some(1_700_000_000),
        }
    }

    #[test]
    fn verify_jwt_hs256_rejects_alg_none_wrong_alg_and_bad_pinned_kid() {
        let key = Hs256Key::new([0x5Au8; 32]);
        let claims = sample_hs256_claims();
        let claims_b64 = base64url_encode(&serde_json::to_vec(&claims).unwrap());
        let policy = JwtValidationPolicy::try_strict(
            "https://auth.example.test",
            "api.example.test",
            Some("JWT"),
            1_700_000_100,
            0,
            DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
        )
        .unwrap()
        .try_with_pinned_kid("k-2026-01")
        .unwrap();

        // MAC-first: unsigned or forged alg: none is rejected before header decoding
        let dummy_sig = base64url_encode(b"forged-signature");
        for none_alg in ["none", "None", "NONE"] {
            let hdr = JwtHeader {
                alg: none_alg.to_string(),
                typ: Some("JWT".to_string()),
                kid: Some("k-2026-01".to_string()),
                jku: None,
                x5u: None,
                crit: None,
            };
            let hdr_b64 = base64url_encode(&serde_json::to_vec(&hdr).unwrap());
            let unsigned = format!("{hdr_b64}.{claims_b64}.");
            assert_eq!(
                verify_jwt_hs256(&unsigned, &key, &policy),
                Err(JwtError::MalformedToken)
            );
            let forged_sig = format!("{hdr_b64}.{claims_b64}.{dummy_sig}");
            assert_eq!(
                verify_jwt_hs256(&forged_sig, &key, &policy),
                Err(JwtError::InvalidSignature)
            );
            // Validly HMAC-signed alg: none still fails closed at header validation
            let signed_none = sign_jwt_hs256_with_unvalidated_header(&key, &hdr, &claims).unwrap();
            assert_eq!(
                verify_jwt_hs256(signed_none.as_str(), &key, &policy),
                Err(JwtError::AlgNoneForbidden(none_alg.into()))
            );
        }

        // Wrong algorithm (RS256 / HS512 / EdDSA)
        for bad_alg in ["RS256", "HS512", "EdDSA"] {
            let hdr = JwtHeader {
                alg: bad_alg.to_string(),
                typ: Some("JWT".to_string()),
                kid: Some("k-2026-01".to_string()),
                jku: None,
                x5u: None,
                crit: None,
            };
            let forged = sign_jwt_hs256_with_unvalidated_header(&key, &hdr, &claims).unwrap();
            assert_eq!(
                verify_jwt_hs256(forged.as_str(), &key, &policy),
                Err(JwtError::DisallowedAlgorithm(bad_alg.into()))
            );
        }

        // Unpinned kid and missing kid
        let wrong_kid_tok = sign_jwt_hs256(&key, Some("k-other"), Some("JWT"), &claims).unwrap();
        assert_eq!(
            verify_jwt_hs256(wrong_kid_tok.as_str(), &key, &policy),
            Err(JwtError::UnpinnedKeyId {
                expected: "k-2026-01".into(),
                actual: "k-other".into(),
            })
        );
        let no_kid_tok = sign_jwt_hs256(&key, None, Some("JWT"), &claims).unwrap();
        assert_eq!(
            verify_jwt_hs256(no_kid_tok.as_str(), &key, &policy),
            Err(JwtError::MissingKeyId)
        );
    }

    #[test]
    fn sign_jws_compact_frames_custom_signature_lengths() {
        let header = BorrowedJwtHeader {
            alg: "EdDSA",
            typ: Some("JWT"),
            kid: Some("ed-1"),
        };
        let claims = sample_hs256_claims();
        let token = sign_jws_compact::<64, _, _>(&header, &claims, |_| [0xABu8; 64]).unwrap();
        let parts = split_jwt_parts(token.as_str(), SignatureRequirement::Required).unwrap();
        let decoded_sig = base64url_decode_fixed::<64>(parts.sig_b64()).unwrap();
        assert_eq!(decoded_sig, [0xABu8; 64]);
    }

    #[test]
    fn sign_jws_compact_returns_redacted_zeroize_on_drop_secret_string() {
        use rl_test_utils::assert_zeroize_on_drop;

        let header = BorrowedJwtHeader {
            alg: "EdDSA",
            typ: Some("JWT"),
            kid: Some("ed-1"),
        };
        let claims = sample_hs256_claims();
        assert_zeroize_on_drop::<SecretString>();
        let token: SecretString =
            sign_jws_compact::<64, _, _>(&header, &claims, |_| [0xCDu8; 64]).unwrap();
        assert_eq!(format!("{token:?}"), "SecretString([REDACTED])");
        assert!(!format!("{token:?}").contains(token.as_str()));
    }

    #[test]
    fn sign_jws_compact_spills_to_zeroized_heap_when_payload_exceeds_stack_scratch() {
        let key = Hs256Key::new([0x5Au8; 32]);
        let mut claims = sample_hs256_claims();
        claims.sub = "u".repeat(JWS_SIGN_STACK_SCRATCH_BYTES + 512);
        let policy = JwtValidationPolicy::try_strict(
            "https://auth.example.test",
            "api.example.test",
            Some("JWT"),
            1_700_000_100,
            0,
            DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
        )
        .unwrap()
        .try_with_pinned_kid("k-big")
        .unwrap();

        let token = sign_jwt_hs256(&key, Some("k-big"), Some("JWT"), &claims)
            .expect("oversized claims should succeed via zeroized heap fallback");
        let verified = verify_jwt_hs256(token.as_str(), &key, &policy)
            .expect("oversized signed token should verify cleanly");
        assert_eq!(verified, claims);
    }
}
