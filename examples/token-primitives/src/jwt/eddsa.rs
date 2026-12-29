//! توقيع والتحقق الصارم من رموز `JWT EdDSA` (`Ed25519`).

use std::net::{Ipv4Addr, Ipv6Addr};

use authority_primitives::{AuthorityHost, HttpsUrl, ValidatedAuthority};
use ed25519_dalek::{Signature as Ed25519Signature, Signer as _, SigningKey};
use serde::Serialize;
use stack_buf_primitives::{INLINE_LABEL_CAP, StackScratch};

use super::policy::validate_expected_typ;
use super::{
    DEFAULT_MAX_JWT_CLAIMS_BYTES, DEFAULT_MAX_JWT_HEADER_BYTES, InlineLabel, JwtClaims,
    JwtClaimsRef, JwtError, JwtHeaderPolicy, JwtValidationPolicy, MAX_DECODED_JWT_HEADER_BYTES,
    SafeJwtHeader, SignatureRequirement, SplitJwtParts, decode_and_validate_jwt_claims,
    decode_and_validate_jwt_claims_with_hook, decode_jwt_header_into, sign_jws_compact,
    split_jwt_parts, validate_jwt_header_ref, validate_jwt_leeway, validate_safe_kid,
};
use crate::encoding::{base64url_decode_fixed, base64url_decoded_len_exact, base64url_encoded_len};
use crate::{CanonicalEd25519Key, PrimitiveError, SecretString};

/// السقف الأقصى الافتراضي لطول توقيع `JWT EdDSA` (`Ed25519`) المرمَّز بـ `Base64url` (64 بايت = 86 حرفًا).
pub const DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES: usize = match base64url_encoded_len(64) {
    Some(len) => len,
    None => panic!("64-byte Ed25519 signature Base64url length fits in usize"),
};

/// السقف الأقصى الافتراضي لطول رمز `JWT EdDSA` (`Ed25519`) كاملًا قبل التقسيم (`header.claims.sig`).
pub const DEFAULT_MAX_JWT_EDDSA_TOKEN_BYTES: usize = DEFAULT_MAX_JWT_HEADER_BYTES
    + 1
    + DEFAULT_MAX_JWT_CLAIMS_BYTES
    + 1
    + DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES;

/// السقف الأقصى بالبايتات لقيمة `typ` المخزَّنة على المكدس داخل [`ValidatedJwtHeader`].
const MAX_VALIDATED_TYP_LEN: usize = 64;

/// السقف الأقصى لاسم نطاق RFC 1035 المخزَّن على المكدس داخل [`KeyUrlProvenance`].
const MAX_DNS_NAME_LEN: usize = 253;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "stack-backed Copy provenance avoids heap allocations in ValidatedJwtHeader"
)]
enum KeyUrlHost {
    Dns {
        buf: [u8; MAX_DNS_NAME_LEN],
        len: u8,
    },
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
}

/// مصدر سلطة رابط `jku`/`x5u` المخزَّن على المكدس (`Copy`) لإعادة فحص سياسة المرحلة الثانية
/// دون أي إعادة فك ترميز أو إعادة تحليل JSON للترويسة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct KeyUrlProvenance {
    host: KeyUrlHost,
    port: u16,
}

impl KeyUrlProvenance {
    fn from_url(url: &str) -> Result<Self, JwtError> {
        let parsed = ValidatedAuthority::<HttpsUrl>::parse_url(url)
            .map_err(|_| JwtError::UntrustedKeyUrl)?;
        let host = match parsed.host() {
            AuthorityHost::DnsName(dns) => {
                let bytes = dns.as_str().as_bytes();
                if bytes.len() > MAX_DNS_NAME_LEN {
                    return Err(JwtError::UntrustedKeyUrl);
                }
                let mut buf = [0u8; MAX_DNS_NAME_LEN];
                buf[..bytes.len()].copy_from_slice(bytes);
                KeyUrlHost::Dns {
                    buf,
                    len: bytes.len() as u8,
                }
            }
            AuthorityHost::Ipv4(addr) => KeyUrlHost::Ipv4(addr),
            AuthorityHost::Ipv6(addr) => KeyUrlHost::Ipv6(addr),
        };
        Ok(Self {
            host,
            port: parsed.port(),
        })
    }

    fn is_allowed_by(&self, allowed_hosts: &[ValidatedAuthority<'_, HttpsUrl>]) -> bool {
        allowed_hosts.iter().any(|allowed| {
            allowed.port() == self.port
                && match (&self.host, allowed.host()) {
                    (KeyUrlHost::Dns { buf, len }, AuthorityHost::DnsName(dns)) => {
                        buf[..usize::from(*len)].eq_ignore_ascii_case(dns.as_str().as_bytes())
                    }
                    (KeyUrlHost::Ipv4(a), AuthorityHost::Ipv4(b)) => *a == b,
                    (KeyUrlHost::Ipv6(a), AuthorityHost::Ipv6(b)) => *a == b,
                    _ => false,
                }
        })
    }
}

/// إثبات مختوم وقت الترجمة على اجتياز ترويسة `JWT` فحص الخوارزمية (`alg`) و`typ` و`kid`
/// و`crit` و`jku`/`x5u` وهوامش الساعة وفق [`JwtValidationPolicy`].
///
/// يحفظ الإثبات مصدر سلطات `jku`/`x5u` على المكدس (`Copy`) حتى تتحقق المرحلة الثانية
/// ([`verify_eddsa_signature_and_claims`]) من تشديد السياسة دون أي إعادة تحليل للترويسة.
///
/// جميع الحقول خاصة لمنع تزوير الإثبات أو تجاوز فحص الترويسة وقت الترجمة (`E0451`):
/// ```compile_fail,E0451
/// use token_primitives::ValidatedJwtHeader;
///
/// let _forged = ValidatedJwtHeader {
///     header_b64: "eyJhbGciOiJub25lIn0",
///     alg: "EdDSA".into(),
///     typ_buf: [0u8; 64],
///     typ_len: 0,
///     kid_buf: [0u8; 128],
///     kid_len: 0,
///     jku: None,
///     x5u: None,
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
// عند إضافة أي حقل خاص جديد هنا، يجب إضافته أيضًا إلى مثال `compile_fail,E0451` أعلاه
// حتى يستمر `rustc --edition 2024` بإصدار `E0451` بدل تشخيص غير مرمَّز.
pub struct ValidatedJwtHeader<'a> {
    header_b64: &'a str,
    alg: InlineLabel,
    typ_buf: [u8; MAX_VALIDATED_TYP_LEN],
    typ_len: u8,
    kid_buf: [u8; 128],
    kid_len: u8,
    jku: Option<KeyUrlProvenance>,
    x5u: Option<KeyUrlProvenance>,
}

impl<'a> ValidatedJwtHeader<'a> {
    /// يفك ترميز مقطع ترويسة `JWT` على المكدس دون تخصيص كومة، ويتحقق من هوامش الساعة
    /// وقائمة سماح الخوارزميات `allowed_algorithms` و`typ` و`pinned_kid` و`crit` و`jku`/`x5u`،
    /// ثم يصدر إثباتًا مختومًا [`ValidatedJwtHeader`].
    pub fn validate(
        header_b64: &'a str,
        allowed_algorithms: &[&str],
        policy: &JwtValidationPolicy<'_>,
    ) -> Result<Self, JwtError> {
        validate_jwt_leeway(policy.exp_nbf_leeway_secs())?;
        validate_jwt_leeway(policy.iat_leeway_secs())?;

        if header_b64.is_empty() {
            return Err(JwtError::InvalidBase64Url);
        }
        if header_b64.len() > DEFAULT_MAX_JWT_HEADER_BYTES {
            return Err(JwtError::TokenTooLarge {
                actual: header_b64.len(),
                max: DEFAULT_MAX_JWT_HEADER_BYTES,
            });
        }

        let decoded_len =
            base64url_decoded_len_exact(header_b64.len()).ok_or(JwtError::InvalidBase64Url)?;
        let mut header_scratch = StackScratch::<MAX_DECODED_JWT_HEADER_BYTES>::new();
        let header_buf = header_scratch
            .init_prefix_zeroed(decoded_len)
            .map_err(|_| JwtError::InvalidBase64Url)?;
        let header = decode_jwt_header_into(header_b64, header_buf)?;

        let header_policy = JwtHeaderPolicy::for_validation_policy(allowed_algorithms, policy);
        validate_jwt_header_ref(&header, &header_policy)?;

        if let Some(pinned_kid) = policy.pinned_kid() {
            let actual_kid = header
                .kid()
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

        if header.alg().len() > INLINE_LABEL_CAP {
            return Err(JwtError::DisallowedAlgorithm(InlineLabel::from_str_trunc(
                header.alg(),
            )));
        }

        let mut typ_buf = [0u8; MAX_VALIDATED_TYP_LEN];
        let typ_len = if let Some(typ) = header.typ() {
            let bytes = typ.as_bytes();
            if bytes.is_empty() || bytes.len() > typ_buf.len() {
                return Err(JwtError::InvalidTokenType {
                    expected: InlineLabel::from_str_trunc(
                        policy.expected_typ().unwrap_or("valid RFC 7515/9068 typ"),
                    ),
                    actual: Some(InlineLabel::from_str_trunc(typ)),
                });
            }
            typ_buf[..bytes.len()].copy_from_slice(bytes);
            bytes.len() as u8
        } else {
            0
        };

        let mut kid_buf = [0u8; 128];
        let kid_len = if let Some(kid) = header.kid() {
            let bytes = kid.as_bytes();
            if bytes.len() > kid_buf.len() {
                return Err(JwtError::UnsafeKid);
            }
            kid_buf[..bytes.len()].copy_from_slice(bytes);
            bytes.len() as u8
        } else {
            0
        };

        let jku = header.jku().map(KeyUrlProvenance::from_url).transpose()?;
        let x5u = header.x5u().map(KeyUrlProvenance::from_url).transpose()?;

        Ok(Self {
            header_b64,
            alg: InlineLabel::from_str_trunc(header.alg()),
            typ_buf,
            typ_len,
            kid_buf,
            kid_len,
            jku,
            x5u,
        })
    }

    /// يفك ترميز ترويسة `JWT EdDSA` ويتحقق من تثبيت `alg == "EdDSA"` وكافة حقول الترويسة في [`JwtValidationPolicy`].
    pub fn validate_eddsa(
        header_b64: &'a str,
        policy: &JwtValidationPolicy<'_>,
    ) -> Result<Self, JwtError> {
        Self::validate(header_b64, &["EdDSA"], policy)
    }

    /// يعيد مقطع الترويسة المرمَّز بـ `Base64url` الذي أُصدر له هذا الإثبات.
    pub const fn header_b64(&self) -> &'a str {
        self.header_b64
    }

    /// يعيد الخوارزمية المتحقَّق منها (`alg`).
    pub fn alg(&self) -> &str {
        self.alg.as_str()
    }

    /// يعيد نوع الرمز المتحقَّق منه (`typ`) إن وُجد.
    pub fn typ(&self) -> Option<&str> {
        if self.typ_len == 0 {
            None
        } else {
            std::str::from_utf8(&self.typ_buf[..usize::from(self.typ_len)]).ok()
        }
    }

    /// يعيد معرّف المفتاح المتحقَّق منه (`kid`) إن وُجد.
    pub fn kid(&self) -> Option<&str> {
        if self.kid_len == 0 {
            None
        } else {
            std::str::from_utf8(&self.kid_buf[..usize::from(self.kid_len)]).ok()
        }
    }
}

#[derive(Serialize)]
struct BorrowedEdDsaHeader<'a> {
    alg: &'a str,
    typ: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    kid: Option<&'a str>,
}

/// يوقّع مطالبات `JWT` بخوارزمية `EdDSA` (`Ed25519`) الحتمية غير المتماثلة ويعيد الرمز داخل [`SecretString`].
pub fn sign_jwt_eddsa(key: &SigningKey, claims: &JwtClaims) -> Result<SecretString, JwtError> {
    sign_jwt_eddsa_internal(key, None, claims)
}

/// يوقّع مطالبات `JWT` بخوارزمية `EdDSA` (`Ed25519`) مع تضمين معرّف المفتاح `kid` في الترويسة ويعيد الرمز داخل [`SecretString`].
pub fn sign_jwt_eddsa_with_kid(
    key: &SigningKey,
    kid: impl AsRef<str>,
    claims: &JwtClaims,
) -> Result<SecretString, JwtError> {
    sign_jwt_eddsa_internal(key, Some(kid.as_ref()), claims)
}

/// يوقّع ترويسة [`SafeJwtHeader`] ومطالبات `JWT` بخوارزمية `EdDSA` (`Ed25519`) مثبّتة ويعيد الرمز داخل [`SecretString`].
///
/// يرفض أي ترويسة ليست بخوارزمية `"EdDSA"` (مثل [`SafeJwtHeader::hs256`]) بخطأ [`JwtError::DisallowedAlgorithm`].
pub fn sign_jwt_eddsa_with_header(
    key: &SigningKey,
    header: &SafeJwtHeader,
    claims: &JwtClaims,
) -> Result<SecretString, JwtError> {
    if header.alg() != "EdDSA" {
        return Err(JwtError::DisallowedAlgorithm(InlineLabel::from_str_trunc(
            header.alg(),
        )));
    }
    sign_jws_compact::<64, _, _>(header, claims, |signing_input| {
        key.sign(signing_input).to_bytes()
    })
}

fn sign_jwt_eddsa_internal(
    key: &SigningKey,
    kid: Option<&str>,
    claims: &JwtClaims,
) -> Result<SecretString, JwtError> {
    if let Some(kid) = kid {
        validate_safe_kid(kid)?;
    }

    let header = BorrowedEdDsaHeader {
        alg: "EdDSA",
        typ: "JWT",
        kid,
    };

    sign_jws_compact::<64, _, _>(&header, claims, |signing_input| {
        key.sign(signing_input).to_bytes()
    })
}

fn validate_eddsa_segment_lengths(parts: SplitJwtParts<'_>) -> Result<(), JwtError> {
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
    if parts.sig_b64().len() > DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES {
        return Err(JwtError::TokenTooLarge {
            actual: parts.sig_b64().len(),
            max: DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES,
        });
    }
    Ok(())
}

/// يتحقق بصرامة من رمز `JWT EdDSA` (`Ed25519`) كاملًا بخطوة واحدة:
/// 1. يفحص حدود هامش الساعة (`<= 30s`) وطول الرمز ومقاطعه.
/// 2. يفك ترميز الترويسة على المكدس ويتحقق من `alg == "EdDSA"` و`typ` و`pinned_kid` و`crit` و`jku`/`x5u`
///    لإصدار الإثبات المختوم [`ValidatedJwtHeader`].
/// 3. يتحقق من توقيع `Ed25519` (`verify_strict`) عبر مفتاح قياسي غير ضعيف [`CanonicalEd25519Key`]
///    ثم يفك ترميز المطالبات ويتحقق منها وفق [`JwtValidationPolicy`].
///
/// يمنع نظام الأنواع تمرير [`ed25519_dalek::VerifyingKey`] خام (قد يحمل نقطة ضعيفة أو ترميزًا غير قياسي) وقت الترجمة (`E0308`):
/// ```compile_fail,E0308
/// use ed25519_dalek::VerifyingKey;
/// use token_primitives::{
///     DEFAULT_JWT_MAX_TOKEN_AGE_SECS, JwtValidationPolicy, verify_jwt_eddsa,
/// };
///
/// let mut identity = [0u8; 32];
/// identity[0] = 1;
/// let weak_vk = VerifyingKey::from_bytes(&identity).unwrap();
/// let policy = JwtValidationPolicy::try_strict(
///     "https://auth.example.internal",
///     "billing-api",
///     Some("JWT"),
///     1_750_000_100,
///     0,
///     DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
/// )
/// .unwrap();
/// // ❌ خطأ ترجمة E0308: يجب تمرير &CanonicalEd25519Key بدل &VerifyingKey خام
/// let _ = verify_jwt_eddsa("a.b.c", &weak_vk, &policy);
/// ```
pub fn verify_jwt_eddsa(
    token: &str,
    verifying_key: &CanonicalEd25519Key,
    policy: &JwtValidationPolicy<'_>,
) -> Result<JwtClaims, JwtError> {
    validate_jwt_leeway(policy.exp_nbf_leeway_secs())?;
    validate_jwt_leeway(policy.iat_leeway_secs())?;

    if token.len() > DEFAULT_MAX_JWT_EDDSA_TOKEN_BYTES {
        return Err(JwtError::TokenTooLarge {
            actual: token.len(),
            max: DEFAULT_MAX_JWT_EDDSA_TOKEN_BYTES,
        });
    }

    let parts = split_jwt_parts(token, SignatureRequirement::Required)?;
    validate_eddsa_segment_lengths(parts)?;
    let _validated_header = ValidatedJwtHeader::validate_eddsa(parts.header_b64(), policy)?;
    verify_eddsa_signature_and_claims_checked(parts, verifying_key, policy)
}

/// يتحقق بصرامة من حدود طول مقاطع `JWT EdDSA` وتوقيع `Ed25519` (`verify_strict`) عبر مفتاح قياسي
/// [`CanonicalEd25519Key`] ثم يفك ترميز المطالبات ويتحقق منها وفق [`JwtValidationPolicy`]،
/// مع اشتراط إثبات [`ValidatedJwtHeader`] وقت الترجمة وإعادة فرض سياسة المرحلة الثانية
/// (`leeway` و`jku`/`x5u` و`typ` و`pinned_kid`) من حقول الإثبات المكدسية دون أي إعادة تحليل للترويسة.
///
/// يمنع نظام الأنواع تمرير [`ed25519_dalek::VerifyingKey`] خام وقت الترجمة (`E0308`):
/// ```compile_fail,E0308
/// use ed25519_dalek::VerifyingKey;
/// use token_primitives::{
///     DEFAULT_JWT_MAX_TOKEN_AGE_SECS, JwtValidationPolicy, SignatureRequirement,
///     ValidatedJwtHeader, split_jwt_parts, verify_eddsa_signature_and_claims,
/// };
///
/// let mut identity = [0u8; 32];
/// identity[0] = 1;
/// let weak_vk = VerifyingKey::from_bytes(&identity).unwrap();
/// let policy = JwtValidationPolicy::try_strict(
///     "https://auth.example.internal",
///     "billing-api",
///     Some("JWT"),
///     1_750_000_100,
///     0,
///     DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
/// )
/// .unwrap();
/// let parts = split_jwt_parts("a.b.c", SignatureRequirement::Required).unwrap();
/// let hdr = ValidatedJwtHeader::validate_eddsa(parts.header_b64(), &policy).unwrap();
/// // ❌ خطأ ترجمة E0308: يجب تمرير &CanonicalEd25519Key بدل &VerifyingKey خام
/// let _ = verify_eddsa_signature_and_claims(parts, hdr, &weak_vk, &policy);
/// ```
pub fn verify_eddsa_signature_and_claims(
    parts: SplitJwtParts<'_>,
    validated_header: ValidatedJwtHeader<'_>,
    verifying_key: &CanonicalEd25519Key,
    policy: &JwtValidationPolicy<'_>,
) -> Result<JwtClaims, JwtError> {
    validate_eddsa_phase2_header_and_sig(parts, validated_header, verifying_key, policy)?;
    decode_and_validate_jwt_claims(parts.claims_b64(), policy)
}

/// يتحقق بصرامة من توقيع `Ed25519` (`verify_strict`) وسياسة المرحلة الثانية، ثم يفك ترميز
/// المطالبات كشرائح مستعارة ([`JwtClaimsRef`]) ويمرّرها إلى خطّاف `on_validated_claims`
/// (مثل فحص إلغاء `jti`) **قبل** تخصيص سلاسل [`JwtClaims`] المملوكة على الكومة.
pub fn verify_eddsa_signature_and_claims_with_hook<E, F>(
    parts: SplitJwtParts<'_>,
    validated_header: ValidatedJwtHeader<'_>,
    verifying_key: &CanonicalEd25519Key,
    policy: &JwtValidationPolicy<'_>,
    on_validated_claims: F,
) -> Result<JwtClaims, E>
where
    E: From<JwtError>,
    F: FnOnce(&JwtClaimsRef<'_>) -> Result<(), E>,
{
    validate_eddsa_phase2_header_and_sig(parts, validated_header, verifying_key, policy)?;
    decode_and_validate_jwt_claims_with_hook(parts.claims_b64(), policy, on_validated_claims)
}

fn validate_eddsa_phase2_header_and_sig(
    parts: SplitJwtParts<'_>,
    validated_header: ValidatedJwtHeader<'_>,
    verifying_key: &CanonicalEd25519Key,
    policy: &JwtValidationPolicy<'_>,
) -> Result<(), JwtError> {
    validate_jwt_leeway(policy.exp_nbf_leeway_secs())?;
    validate_jwt_leeway(policy.iat_leeway_secs())?;

    if validated_header.header_b64() != parts.header_b64() {
        return Err(JwtError::MalformedToken);
    }
    if validated_header.alg() != "EdDSA" {
        return Err(JwtError::DisallowedAlgorithm(InlineLabel::from_str_trunc(
            validated_header.alg(),
        )));
    }
    for url_prov in [validated_header.jku, validated_header.x5u]
        .into_iter()
        .flatten()
    {
        if !url_prov.is_allowed_by(policy.allowed_jku_hosts()) {
            return Err(JwtError::UntrustedKeyUrl);
        }
    }
    validate_expected_typ(validated_header.typ(), policy.expected_typ())?;
    if let Some(pinned_kid) = policy.pinned_kid() {
        let actual_kid = validated_header
            .kid()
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

    verify_eddsa_signature_only(parts, verifying_key)
}

fn verify_eddsa_signature_only(
    parts: SplitJwtParts<'_>,
    verifying_key: &CanonicalEd25519Key,
) -> Result<(), JwtError> {
    validate_eddsa_segment_lengths(parts)?;

    let sig_array = match base64url_decode_fixed::<64>(parts.sig_b64()) {
        Ok(bytes) => bytes,
        Err(PrimitiveError::InvalidBase64Url) => return Err(JwtError::InvalidBase64Url),
        Err(_) => return Err(JwtError::InvalidSignature),
    };
    let signature = Ed25519Signature::from_bytes(&sig_array);

    verifying_key
        .verifying_key()
        .verify_strict(parts.signing_input().as_bytes(), &signature)
        .map_err(|_| JwtError::InvalidSignature)
}

fn verify_eddsa_signature_and_claims_checked(
    parts: SplitJwtParts<'_>,
    verifying_key: &CanonicalEd25519Key,
    policy: &JwtValidationPolicy<'_>,
) -> Result<JwtClaims, JwtError> {
    verify_eddsa_signature_only(parts, verifying_key)?;
    decode_and_validate_jwt_claims(parts.claims_b64(), policy)
}
