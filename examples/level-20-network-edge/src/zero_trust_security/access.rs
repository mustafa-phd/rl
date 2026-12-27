//! مقيّم وصول الثقة الصفرية (`Zero-Trust Access`) مع ربط `DevicePosture` وبصمة `mTLS`
//! و`nbf` ومنع إعادة تشغيل `jti` عبر `BoundedTtlStore` وحالة نوعية مختومة (`Sealed Typestate`).

use super::{AccessDenyReason, ZeroTrustError};
use secret_primitives::hmac_framing::DomainHmacVerifier;
use secret_primitives::{CtDigest32, constant_time_eq};
use std::marker::PhantomData;
use ttl_store::{BoundedTtlStore, OverflowPolicy};

const DEFAULT_JTI_REPLAY_CAPACITY: usize = 4_096;

mod sealed {
    pub trait Sealed {}
}

/// سمة حالة مختومة (`Sealed Trait`) لتأكيد وصول الثقة الصفرية تمنع تجاوز التحقق وقت الترجمة.
///
/// ```compile_fail,E0277
/// use level_20_network_edge::zero_trust_security::AccessAuthState;
///
/// struct ForgedAuth;
/// // ❌ لا يُترجم: السمة AccessAuthState مختومة ولا يمكن تطبيقها خارج الحزمة
/// impl AccessAuthState for ForgedAuth {}
/// ```
pub trait AccessAuthState: sealed::Sealed {}

/// حالة طلب وصول قبل المصادقة التشفيرية وفحص سلامة الجهاز.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnauthenticatedAccess;

/// حالة طلب وصول بعد التحقق التشفيري الكامل من `HMAC` و`DevicePosture` و`nbf` و`jti`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedAccess;

impl sealed::Sealed for UnauthenticatedAccess {}
impl sealed::Sealed for VerifiedAccess {}
impl AccessAuthState for UnauthenticatedAccess {}
impl AccessAuthState for VerifiedAccess {}

/// رمز وصول ثقة صفرية مقيد بحالة نوعية مختومة (`UnauthenticatedAccess` -> `VerifiedAccess`).
///
/// ```compile_fail,E0599
/// use level_20_network_edge::zero_trust_security::{
///     DevicePosture, ZeroTrustAccessToken, ZeroTrustVerifier,
/// };
///
/// let verifier = ZeroTrustVerifier::new([0x5Au8; 32]);
/// let posture = DevicePosture {
///     disk_encrypted: true,
///     os_patch_current: true,
///     mtls_cert_valid: true,
///     cert_sha256: [0x11u8; 32],
/// };
/// let req = verifier.issue("eng-42", "sre", "prod-admin", 100, 200, [0x22u8; 16], posture);
/// let unauth = ZeroTrustAccessToken::from_unverified(&req);
/// // ❌ لا يُترجم: لا يمكن قراءة principal() قبل اجتياز التحقق إلى VerifiedAccess
/// let _ = unauth.principal();
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZeroTrustAccessToken<'a, S: AccessAuthState> {
    principal: &'a str,
    role: &'a str,
    audience: &'a str,
    cert_sha256: [u8; 32],
    _state: PhantomData<S>,
}

impl<'a> ZeroTrustAccessToken<'a, UnauthenticatedAccess> {
    pub fn from_unverified(req: &'a SignedAccessRequest) -> Self {
        Self {
            principal: req.principal(),
            role: req.role(),
            audience: req.audience(),
            cert_sha256: req.posture().cert_sha256,
            _state: PhantomData,
        }
    }
}

impl<'a> ZeroTrustAccessToken<'a, VerifiedAccess> {
    pub const fn principal(&self) -> &'a str {
        self.principal
    }

    pub const fn role(&self) -> &'a str {
        self.role
    }

    pub const fn audience(&self) -> &'a str {
        self.audience
    }

    pub const fn cert_sha256(&self) -> &[u8; 32] {
        &self.cert_sha256
    }
}

/// حالة سلامة الجهاز في نموذج الثقة الصفرية (`Device Posture`) مربوطة ببصمة شهادة `mTLS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DevicePosture {
    pub disk_encrypted: bool,
    pub os_patch_current: bool,
    pub mtls_cert_valid: bool,
    pub cert_sha256: [u8; 32],
}

/// مدقّق ومُصدِر تأكيدات وصول الثقة الصفرية عبر `DomainHmacVerifier` مع سجل منع إعادة تشغيل `jti`.
#[derive(Debug)]
pub struct ZeroTrustVerifier {
    verifier: DomainHmacVerifier,
    seen_jtis: BoundedTtlStore<[u8; 16], ()>,
}

impl ZeroTrustVerifier {
    pub fn new(signing_key: [u8; 32]) -> Self {
        Self::with_replay_capacity(signing_key, DEFAULT_JTI_REPLAY_CAPACITY)
    }

    pub fn with_replay_capacity(signing_key: [u8; 32], max_jtis: usize) -> Self {
        Self {
            verifier: DomainHmacVerifier::new(
                b"level20-zero-trust-access-v2",
                "ZeroTrustVerifier",
                signing_key,
            ),
            seen_jtis: BoundedTtlStore::new(max_jtis.max(1), OverflowPolicy::RejectOnFull),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        &self,
        principal: &str,
        role: &str,
        audience: &str,
        nbf: u64,
        expires_at: u64,
        jti: [u8; 16],
        posture: DevicePosture,
    ) -> SignedAccessRequest {
        let nbf_be = nbf.to_be_bytes();
        let exp_be = expires_at.to_be_bytes();
        let posture_flags = [
            u8::from(posture.disk_encrypted),
            u8::from(posture.os_patch_current),
            u8::from(posture.mtls_cert_valid),
        ];
        let signature = self.verifier.compute_tag(&[
            principal.as_bytes(),
            role.as_bytes(),
            audience.as_bytes(),
            &nbf_be,
            &exp_be,
            &jti,
            &posture_flags,
            &posture.cert_sha256,
        ]);
        SignedAccessRequest {
            principal: principal.to_string(),
            role: role.to_string(),
            audience: audience.to_string(),
            nbf,
            expires_at,
            jti,
            posture,
            signature,
        }
    }

    fn verify_request(&self, assertion: &SignedAccessRequest) -> bool {
        let nbf_be = assertion.nbf.to_be_bytes();
        let exp_be = assertion.expires_at.to_be_bytes();
        let posture_flags = [
            u8::from(assertion.posture.disk_encrypted),
            u8::from(assertion.posture.os_patch_current),
            u8::from(assertion.posture.mtls_cert_valid),
        ];
        self.verifier.verify_tag(
            &[
                assertion.principal.as_bytes(),
                assertion.role.as_bytes(),
                assertion.audience.as_bytes(),
                &nbf_be,
                &exp_be,
                &assertion.jti,
                &posture_flags,
                &assertion.posture.cert_sha256,
            ],
            assertion.signature.as_slice(),
        )
    }

    pub fn seen_jti_count(&self) -> usize {
        self.seen_jtis.len()
    }
}

/// طلب وصول قصير العمر موقّع بـ `HMAC-SHA256` يربط `DevicePosture` وبصمة `mTLS` و`nbf` و`jti`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedAccessRequest {
    principal: String,
    role: String,
    audience: String,
    nbf: u64,
    expires_at: u64,
    jti: [u8; 16],
    posture: DevicePosture,
    signature: CtDigest32,
}

impl SignedAccessRequest {
    #[allow(clippy::too_many_arguments)]
    pub fn from_wire_parts(
        principal: impl Into<String>,
        role: impl Into<String>,
        audience: impl Into<String>,
        nbf: u64,
        expires_at: u64,
        jti: [u8; 16],
        posture: DevicePosture,
        signature: [u8; 32],
    ) -> Self {
        Self {
            principal: principal.into(),
            role: role.into(),
            audience: audience.into(),
            nbf,
            expires_at,
            jti,
            posture,
            signature: CtDigest32::new(signature),
        }
    }

    pub fn principal(&self) -> &str {
        &self.principal
    }

    pub fn role(&self) -> &str {
        &self.role
    }

    pub fn audience(&self) -> &str {
        &self.audience
    }

    pub const fn nbf(&self) -> u64 {
        self.nbf
    }

    pub const fn expires_at(&self) -> u64 {
        self.expires_at
    }

    pub const fn jti(&self) -> [u8; 16] {
        self.jti
    }

    pub const fn posture(&self) -> DevicePosture {
        self.posture
    }

    pub fn signature_bytes(&self) -> &[u8; 32] {
        self.signature.as_bytes()
    }
}

/// يُصدر تأكيد وصول قصير العمر موقّعًا بـ `HMAC-SHA256` عبر [`ZeroTrustVerifier`].
#[allow(clippy::too_many_arguments)]
pub fn issue_access_assertion(
    verifier: &ZeroTrustVerifier,
    principal: &str,
    role: &str,
    audience: &str,
    nbf: u64,
    expires_at: u64,
    jti: [u8; 16],
    posture: DevicePosture,
) -> SignedAccessRequest {
    verifier.issue(principal, role, audience, nbf, expires_at, jti, posture)
}

/// يتحقق في كل طلب من: التوقيع التشفيري أولًا، ثم `nbf <= now < expires_at`، ثم تطابق وصحة `DevicePosture`
/// وبصمة `mTLS`، ثم الدور والمورد، وأخيرًا منع إعادة تشغيل `jti`، ويعيد رمزًا مختومًا [`ZeroTrustAccessToken<VerifiedAccess>`].
pub fn evaluate_zero_trust_access<'a>(
    verifier: &mut ZeroTrustVerifier,
    assertion: &'a SignedAccessRequest,
    observed_posture: DevicePosture,
    required_audience: &str,
    allowed_roles: &[&str],
    now: u64,
) -> Result<ZeroTrustAccessToken<'a, VerifiedAccess>, ZeroTrustError> {
    if !verifier.verify_request(assertion) {
        return Err(ZeroTrustError::InvalidAssertionSignature);
    }
    if now < assertion.nbf {
        return Err(ZeroTrustError::AssertionNotYetValid {
            nbf: assertion.nbf,
            now,
        });
    }
    if assertion.expires_at <= now || assertion.nbf >= assertion.expires_at {
        return Err(ZeroTrustError::AssertionExpired {
            expires_at: assertion.expires_at,
            now,
        });
    }
    if observed_posture.disk_encrypted != assertion.posture.disk_encrypted
        || observed_posture.os_patch_current != assertion.posture.os_patch_current
        || observed_posture.mtls_cert_valid != assertion.posture.mtls_cert_valid
        || !constant_time_eq(
            &observed_posture.cert_sha256,
            &assertion.posture.cert_sha256,
        )
    {
        return Err(ZeroTrustError::UnhealthyDevice {
            reason: "observed device posture or mTLS thumbprint does not match signed assertion",
        });
    }
    if !observed_posture.disk_encrypted
        || !observed_posture.os_patch_current
        || !observed_posture.mtls_cert_valid
    {
        return Err(ZeroTrustError::UnhealthyDevice {
            reason: "disk encryption, OS patch, and mTLS cert are all required",
        });
    }
    if assertion.audience != required_audience {
        return Err(ZeroTrustError::AccessDenied {
            reason: AccessDenyReason::AudienceMismatch,
        });
    }
    if !allowed_roles.contains(&assertion.role.as_str()) {
        return Err(ZeroTrustError::AccessDenied {
            reason: AccessDenyReason::RoleNotAllowed,
        });
    }
    if verifier.seen_jtis.get_live(&assertion.jti, now).is_some() {
        return Err(ZeroTrustError::AssertionReplayed);
    }
    verifier
        .seen_jtis
        .insert(assertion.jti, (), assertion.expires_at, now)
        .map_err(|_| ZeroTrustError::AssertionReplayed)?;

    Ok(ZeroTrustAccessToken {
        principal: assertion.principal.as_str(),
        role: assertion.role.as_str(),
        audience: assertion.audience.as_str(),
        cert_sha256: assertion.posture.cert_sha256,
        _state: PhantomData,
    })
}
