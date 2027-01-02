//! بوابة الخروج الآمنة (`Secure Web / DNS Gateway`) ومقيّم وصول الثقة الصفرية (`Zero-Trust Access`).

use std::borrow::Cow;
use std::collections::{HashSet, VecDeque};
use std::net::Ipv4Addr;
use thiserror::Error;

/// الحد الأقصى لعدد لواحق النطاقات المحظورة في [`OutboundGateway`].
pub const MAX_BLOCKED_SUFFIXES: usize = 16_384;

/// الحد الأقصى لعدد المنافذ المسموح بها في [`OutboundGateway`].
pub const MAX_ALLOWED_PORTS: usize = 8_192;

/// أخطاء تهيئة بوابة الخروج الآمنة عند تجاوز سقوف السياسة (فشل مغلق).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum GatewayConfigError {
    #[error("blocked domain suffix count ({requested}) exceeds maximum ({max})")]
    TooManyBlockedSuffixes { requested: usize, max: usize },
    #[error("allowed egress port count ({requested}) exceeds maximum ({max})")]
    TooManyAllowedPorts { requested: usize, max: usize },
}

/// تصنيف النطاقات في بوابة الخروج الآمنة (`Secure Web / DNS Gateway`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainCategory {
    CorporateAllowed,
    MalwareC2,
    UnverifiedExfiltration,
}

/// سجل تدقيق لكل قرار خروج عبر البوابة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayAuditRecord {
    pub timestamp: u64,
    pub src_ip: Ipv4Addr,
    pub domain: Cow<'static, str>,
    pub dst_port: u16,
    pub allowed: bool,
    pub reason: &'static str,
}

/// واجهة مصرف تدقيق (`AuditSink`) لبث قرارات البوابة إلى تخزين دائم دون `Vec` غير محدود.
pub trait AuditSink {
    fn record(&mut self, entry: GatewayAuditRecord);
}

/// مصرف تدقيق حلقي محدود السعة للاختبارات والمراقبة المحلية.
#[derive(Debug, Clone)]
pub struct BoundedRingAuditSink {
    capacity: usize,
    entries: VecDeque<GatewayAuditRecord>,
}

impl BoundedRingAuditSink {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: VecDeque::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn iter(&self) -> impl Iterator<Item = &GatewayAuditRecord> {
        self.entries.iter()
    }
}

impl AuditSink for BoundedRingAuditSink {
    fn record(&mut self, entry: GatewayAuditRecord) {
        if self.entries.len() >= self.capacity {
            let _ = self.entries.pop_front();
        }
        self.entries.push_back(entry);
    }
}

/// بوابة خروج آمنة تطبّق سياسة النطاقات والمنافذ بزمن `O(1)` وتبث كل قرار إلى [`AuditSink`].
#[derive(Debug, Clone)]
pub struct OutboundGateway<S: AuditSink> {
    blocked_suffixes: HashSet<String>,
    allowed_ports: HashSet<u16>,
    max_blocked_suffixes: usize,
    max_allowed_ports: usize,
    audit_sink: S,
}

impl<S: AuditSink> OutboundGateway<S> {
    /// ينشئ بوابة خروج بفشل مغلق إذا تجاوز عدد اللواحق المحظورة أو المنافذ المسموح بها السقف المحدد.
    pub fn try_new(
        blocked_suffixes: Vec<String>,
        allowed_ports: Vec<u16>,
        audit_sink: S,
    ) -> Result<Self, GatewayConfigError> {
        if blocked_suffixes.len() > MAX_BLOCKED_SUFFIXES {
            return Err(GatewayConfigError::TooManyBlockedSuffixes {
                requested: blocked_suffixes.len(),
                max: MAX_BLOCKED_SUFFIXES,
            });
        }
        if allowed_ports.len() > MAX_ALLOWED_PORTS {
            return Err(GatewayConfigError::TooManyAllowedPorts {
                requested: allowed_ports.len(),
                max: MAX_ALLOWED_PORTS,
            });
        }
        Ok(Self::new(blocked_suffixes, allowed_ports, audit_sink))
    }

    pub fn new(blocked_suffixes: Vec<String>, allowed_ports: Vec<u16>, audit_sink: S) -> Self {
        Self {
            blocked_suffixes: blocked_suffixes
                .into_iter()
                .take(MAX_BLOCKED_SUFFIXES)
                .map(|s| s.trim_matches('.').to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
            allowed_ports: allowed_ports.into_iter().take(MAX_ALLOWED_PORTS).collect(),
            max_blocked_suffixes: MAX_BLOCKED_SUFFIXES,
            max_allowed_ports: MAX_ALLOWED_PORTS,
            audit_sink,
        }
    }

    pub const fn max_blocked_suffixes(&self) -> usize {
        self.max_blocked_suffixes
    }

    pub const fn max_allowed_ports(&self) -> usize {
        self.max_allowed_ports
    }

    pub fn blocked_suffix_count(&self) -> usize {
        self.blocked_suffixes.len()
    }

    pub fn allowed_port_count(&self) -> usize {
        self.allowed_ports.len()
    }

    pub fn evaluate_egress(
        &mut self,
        timestamp: u64,
        src_ip: Ipv4Addr,
        domain: &str,
        dst_port: u16,
        category: DomainCategory,
    ) -> bool {
        let stripped = domain.strip_suffix('.').unwrap_or(domain);
        let (recorded_domain, allowed, reason) =
            if !authority_primitives::is_valid_dns_name(stripped) {
                (
                    Cow::Borrowed("<invalid-dns-name>"),
                    false,
                    "invalid_dns_name",
                )
            } else {
                let normalized = stripped.to_ascii_lowercase();
                let (allowed, reason) = if !self.allowed_ports.contains(&dst_port) {
                    (false, "disallowed_egress_port")
                } else if category != DomainCategory::CorporateAllowed {
                    (false, "blocked_domain_category")
                } else if self.is_blocked_suffix(&normalized) {
                    (false, "blocked_domain_suffix")
                } else {
                    (true, "allowed_corporate_egress")
                };
                (Cow::Owned(normalized), allowed, reason)
            };
        self.audit_sink.record(GatewayAuditRecord {
            timestamp,
            src_ip,
            domain: recorded_domain,
            dst_port,
            allowed,
            reason,
        });
        allowed
    }

    fn is_blocked_suffix(&self, normalized_domain: &str) -> bool {
        if self.blocked_suffixes.is_empty() {
            return false;
        }
        let mut candidate = normalized_domain;
        loop {
            if self.blocked_suffixes.contains(candidate) {
                return true;
            }
            let Some((_, rest)) = candidate.split_once('.') else {
                return false;
            };
            candidate = rest;
        }
    }

    pub fn audit_sink(&self) -> &S {
        &self.audit_sink
    }
}

pub(super) mod access {
    use super::super::{AccessDenyReason, ZeroTrustError};
    use secret_primitives::hmac_framing::DomainHmacVerifier;
    use secret_primitives::{CtDigest32, constant_time_eq};
    use std::marker::PhantomData;
    use ttl_store::{MonotonicReplayStore, ReplayError};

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
    pub struct UnauthenticatedAccess(());

    /// حالة طلب وصول بعد التحقق التشفيري الكامل من `HMAC` و`DevicePosture` و`nbf` و`jti`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct VerifiedAccess(());

    impl sealed::Sealed for UnauthenticatedAccess {}
    impl sealed::Sealed for VerifiedAccess {}
    impl AccessAuthState for UnauthenticatedAccess {}
    impl AccessAuthState for VerifiedAccess {}

    /// رمز وصول ثقة صفرية مقيد بحالة نوعية مختومة (`UnauthenticatedAccess` -> `VerifiedAccess`).
    ///
    /// غير قابل للنسخ أو الاستنساخ (`!Copy` و`!Clone`) ليُستهلك بالقيمة مرة واحدة فقط
    /// بالتوازي مع حماية إعادة تشغيل `jti` في وقت التشغيل.
    ///
    /// ```compile_fail,E0599
    /// use level_20_network_edge::zero_trust_security::{
    ///     AccessAssertionInput, DevicePosture, ZeroTrustAccessToken, ZeroTrustVerifier,
    /// };
    ///
    /// let verifier = ZeroTrustVerifier::new([0x5Au8; 32]);
    /// let posture = DevicePosture {
    ///     disk_encrypted: true, os_patch_current: true, mtls_cert_valid: true, cert_sha256: [0x11u8; 32],
    /// };
    /// let req = verifier.issue(AccessAssertionInput {
    ///     principal: "eng-42", role: "sre", audience: "prod-admin",
    ///     nbf: 100, expires_at: 200, jti: [0x22u8; 16], posture,
    /// });
    /// let unauth = ZeroTrustAccessToken::from_unverified(&req);
    /// // ❌ لا يُترجم: لا يمكن قراءة principal() قبل اجتياز التحقق إلى VerifiedAccess
    /// let _ = unauth.principal();
    /// ```
    ///
    /// ```compile_fail,E0382
    /// use level_20_network_edge::zero_trust_security::{
    ///     AccessAssertionInput, DevicePosture, ZeroTrustVerifier, evaluate_zero_trust_access,
    /// };
    ///
    /// let mut verifier = ZeroTrustVerifier::new([0x5Au8; 32]);
    /// let posture = DevicePosture {
    ///     disk_encrypted: true, os_patch_current: true, mtls_cert_valid: true, cert_sha256: [0x11u8; 32],
    /// };
    /// let req = verifier.issue(AccessAssertionInput {
    ///     principal: "eng-42", role: "sre", audience: "prod-admin",
    ///     nbf: 100, expires_at: 200, jti: [0x22u8; 16], posture,
    /// });
    /// let verified =
    ///     evaluate_zero_trust_access(&mut verifier, &req, posture, "prod-admin", &["sre"], 150)
    ///         .unwrap();
    /// let _first = verified.execute_once(|principal, _, _, _| principal.len());
    /// // ❌ لا يُترجم (E0382): الرمز الموثّق أُحادي الاستهلاك وقد نُقلت ملكيته بالفعل
    /// let _second = verified.execute_once(|principal, _, _, _| principal.len());
    /// ```
    #[derive(Debug, PartialEq, Eq)]
    pub struct ZeroTrustAccessToken<'a, S: AccessAuthState> {
        principal: &'a str,
        role: &'a str,
        audience: &'a str,
        cert_sha256: [u8; 32],
        _state: PhantomData<fn() -> S>,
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

        /// يستهلك رمز الوصول الموثّق بالقيمة لتنفيذ إجراء محمي لمرة واحدة فقط،
        /// فيمنع المترجم إعادة استخدام الرمز أو نسخه بعد الاستهلاك (`E0382`).
        pub fn execute_once<T>(
            self,
            action: impl FnOnce(&'a str, &'a str, &'a str, &[u8; 32]) -> T,
        ) -> T {
            action(self.principal, self.role, self.audience, &self.cert_sha256)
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

    impl DevicePosture {
        const fn flags_bytes(self) -> [u8; 3] {
            [
                self.disk_encrypted as u8,
                self.os_patch_current as u8,
                self.mtls_cert_valid as u8,
            ]
        }
    }

    /// مطالبات تأكيد وصول الثقة الصفرية المقترضة بحقول مسمّاة تمنع خلط السلاسل أو الأزمان.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct AccessAssertionInput<'a> {
        pub principal: &'a str,
        pub role: &'a str,
        pub audience: &'a str,
        pub nbf: u64,
        pub expires_at: u64,
        pub jti: [u8; 16],
        pub posture: DevicePosture,
    }

    /// أجزاء سلكية لبناء [`SignedAccessRequest`] بحقول مسمّاة مع التوقيع الخام.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct SignedAccessWireParts<'a> {
        pub claims: AccessAssertionInput<'a>,
        pub signature: [u8; 32],
    }

    /// مدقّق ومُصدِر تأكيدات وصول الثقة الصفرية عبر `DomainHmacVerifier` مع سجل منع إعادة تشغيل `jti`.
    #[derive(Debug)]
    pub struct ZeroTrustVerifier {
        verifier: DomainHmacVerifier,
        seen_jtis: MonotonicReplayStore<[u8; 16]>,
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
                seen_jtis: MonotonicReplayStore::new(max_jtis.max(1)),
            }
        }

        fn compute_request_tag(&self, req: &SignedAccessRequest) -> CtDigest32 {
            let (nbf_be, exp_be, flags) = (
                req.nbf.to_be_bytes(),
                req.expires_at.to_be_bytes(),
                req.posture.flags_bytes(),
            );
            self.verifier.compute_tag(&[
                req.principal.as_bytes(),
                req.role.as_bytes(),
                req.audience.as_bytes(),
                &nbf_be,
                &exp_be,
                &req.jti,
                &flags,
                &req.posture.cert_sha256,
            ])
        }

        pub fn issue(&self, input: AccessAssertionInput<'_>) -> SignedAccessRequest {
            let mut req = SignedAccessRequest {
                principal: input.principal.to_string(),
                role: input.role.to_string(),
                audience: input.audience.to_string(),
                nbf: input.nbf,
                expires_at: input.expires_at,
                jti: input.jti,
                posture: input.posture,
                signature: CtDigest32::new([0u8; 32]),
            };
            req.signature = self.compute_request_tag(&req);
            req
        }

        fn verify_request(&self, assertion: &SignedAccessRequest) -> bool {
            let expected = self.compute_request_tag(assertion);
            constant_time_eq(expected.as_bytes(), assertion.signature.as_bytes())
        }

        pub fn seen_jti_count(&self) -> usize {
            self.seen_jtis.len()
        }
    }

    /// طلب وصول قصير العمر موقّع بـ `HMAC-SHA256` يربط `DevicePosture` وبصمة `mTLS` و`nbf` و`jti`.
    #[derive(Debug, PartialEq, Eq)]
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
        pub fn from_wire_parts(parts: SignedAccessWireParts<'_>) -> Self {
            Self {
                principal: parts.claims.principal.to_owned(),
                role: parts.claims.role.to_owned(),
                audience: parts.claims.audience.to_owned(),
                nbf: parts.claims.nbf,
                expires_at: parts.claims.expires_at,
                jti: parts.claims.jti,
                posture: parts.claims.posture,
                signature: CtDigest32::new(parts.signature),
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
    pub fn issue_access_assertion(
        verifier: &ZeroTrustVerifier,
        input: AccessAssertionInput<'_>,
    ) -> SignedAccessRequest {
        verifier.issue(input)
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
        let effective_now = verifier.seen_jtis.effective_now(now);
        if now < assertion.nbf {
            return Err(ZeroTrustError::AssertionNotYetValid {
                nbf: assertion.nbf,
                now,
            });
        }
        if assertion.expires_at <= effective_now || assertion.nbf >= assertion.expires_at {
            return Err(ZeroTrustError::AssertionExpired {
                expires_at: assertion.expires_at,
                now: effective_now,
            });
        }
        if observed_posture.flags_bytes() != assertion.posture.flags_bytes()
            || !constant_time_eq(
                &observed_posture.cert_sha256,
                &assertion.posture.cert_sha256,
            )
        {
            return Err(ZeroTrustError::UnhealthyDevice {
                reason: "observed device posture or mTLS thumbprint does not match signed assertion",
            });
        }
        if observed_posture.flags_bytes() != [1, 1, 1] {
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
        verifier
            .seen_jtis
            .check_and_record_until(&assertion.jti, now, assertion.expires_at)
            .map_err(|err| match err {
                ReplayError::ExpiredDeadline => ZeroTrustError::AssertionExpired {
                    expires_at: assertion.expires_at,
                    now: effective_now,
                },
                ReplayError::Replayed | ReplayError::CapacityExceeded | _ => {
                    ZeroTrustError::AssertionReplayed
                }
            })?;

        Ok(ZeroTrustAccessToken {
            principal: assertion.principal.as_str(),
            role: assertion.role.as_str(),
            audience: assertion.audience.as_str(),
            cert_sha256: assertion.posture.cert_sha256,
            _state: PhantomData,
        })
    }
}

#[cfg(test)]
#[path = "gateway_tests.rs"]
mod tests;
