//! سلسلة ثقة `DNSSEC` بتوقيع غير متماثل `Ed25519` وتأطير مسبوق بالطول وحالات نوعية مختومة (`Sealed Typestates`).

use crate::ed25519::{Ed25519SigningKey, Ed25519VerifyingKey};
use crate::routing_dns_edge::RoutingEdgeError;
use secret_primitives::constant_time_eq;
use sha2::{Digest, Sha256};
use std::marker::PhantomData;

const DNSSEC_DS_DOMAIN: &[u8] = b"level20-dnssec-ds-v1";
const DNSSEC_RRSIG_DOMAIN: &[u8] = b"level20-dnssec-rrsig-v1";
const MAX_DNS_NAME_LEN: usize = 255;
const MAX_DNSSEC_RDATA_LEN: usize = 65_535;

mod sealed {
    pub trait Sealed {}
}

/// سمة حالة مختومة (`Sealed Trait`) لسجل `DNSSEC` تمنع التطبيق الخارجي أو تجاوز التحقق.
///
/// ```compile_fail,E0277
/// use level_20_network_edge::routing_dns_edge::DnssecState;
///
/// struct ForgedState;
/// // ❌ لا يُترجم: السمة DnssecState مختومة عبر وحدة خاصة ولا يمكن تطبيقها خارج الحزمة
/// impl DnssecState for ForgedState {}
/// ```
pub trait DnssecState: sealed::Sealed {}

/// حالة سجل `DNSSEC` قبل التحقق التشفيري من `DS` و`RRSIG`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnverifiedDnssec(());

/// حالة سجل `DNSSEC` بعد التحقق التشفيري الكامل من سلسلة الثقة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedDnssec(());

impl sealed::Sealed for UnverifiedDnssec {}
impl sealed::Sealed for VerifiedDnssec {}
impl DnssecState for UnverifiedDnssec {}
impl DnssecState for VerifiedDnssec {}

/// مفتاح توقيع منطقة `DNSSEC` (`Ed25519`) يصفّر بذرته تلقائيًا ويحجبها في `Debug`.
#[derive(Debug)]
pub struct DnssecSigningKey {
    inner: Ed25519SigningKey,
}

impl DnssecSigningKey {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            inner: Ed25519SigningKey::from_bytes(seed),
        }
    }

    pub const fn verifying_key_bytes(&self) -> [u8; 32] {
        self.inner.verifying_key_bytes()
    }

    pub fn verifying_key(&self) -> Ed25519VerifyingKey {
        self.inner.verifying_key()
    }

    /// يوقّع مجموعة سجلات `RRset` بتوقيع `Ed25519` فوق خلاصة `SHA-256` المتدفّقة بصفر تخصيص.
    pub fn sign_rrset(
        &self,
        zone_name: &str,
        rrtype: u16,
        inception: u64,
        expiration: u64,
        canonical_rdata: &[u8],
    ) -> [u8; 64] {
        let digest = compute_rrsig_transcript_digest(
            zone_name,
            rrtype,
            inception,
            expiration,
            canonical_rdata,
        );
        self.inner.sign(&digest)
    }
}

fn compute_rrsig_transcript_digest(
    zone_name: &str,
    rrtype: u16,
    inception: u64,
    expiration: u64,
    canonical_rdata: &[u8],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update((DNSSEC_RRSIG_DOMAIN.len() as u64).to_be_bytes());
    hasher.update(DNSSEC_RRSIG_DOMAIN);
    hasher.update((zone_name.len() as u64).to_be_bytes());
    stream_ascii_lowercase(|b| hasher.update(b), zone_name);
    hasher.update(rrtype.to_be_bytes());
    hasher.update(inception.to_be_bytes());
    hasher.update(expiration.to_be_bytes());
    hasher.update((canonical_rdata.len() as u64).to_be_bytes());
    hasher.update(canonical_rdata);
    hasher.finalize().into()
}

fn stream_ascii_lowercase(mut feed: impl FnMut(&[u8]), input: &str) {
    let mut chunk = [0u8; 64];
    for slice in input.as_bytes().chunks(chunk.len()) {
        for (dst, &src) in chunk.iter_mut().zip(slice.iter()) {
            *dst = src.to_ascii_lowercase();
        }
        if let Some(out) = chunk.get(..slice.len()) {
            feed(out);
        }
    }
}

/// يحسب خلاصة سجل `DS` (`SHA-256`) المرتبطة بمفتاح `Ed25519` العام مع فاصل نطاق وتأطير مسبوق بالطول.
pub fn compute_ds_digest(zone_name: &str, dnskey_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update((DNSSEC_DS_DOMAIN.len() as u64).to_be_bytes());
    hasher.update(DNSSEC_DS_DOMAIN);
    hasher.update((zone_name.len() as u64).to_be_bytes());
    stream_ascii_lowercase(|b| hasher.update(b), zone_name);
    hasher.update((dnskey_bytes.len() as u64).to_be_bytes());
    hasher.update(dnskey_bytes);
    hasher.finalize().into()
}

/// خلاصة سجل `DS` لدى المنطقة الأب (`SHA-256`) بنوع مستقل يمنع خلطها بمفتاح التحقق للابن.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParentDsDigest([u8; 32]);

impl ParentDsDigest {
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// المفتاح العام `Ed25519` للمنطقة الابن بنوع مستقل يمنع خلطه بخلاصة `DS` لدى الأب.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChildVerifyingKey([u8; 32]);

impl ChildVerifyingKey {
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// نافذة صلاحية توقيع `RRSIG` (`inception` إلى `expiration` بالثواني).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnssecValidityWindow {
    pub inception: u64,
    pub expiration: u64,
}

/// مدخلات التحقق من سلسلة ثقة `DNSSEC` بحقول مسمّاة وأنواع مميّزة بصفر تخصيص.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnssecChainVerifyInput<'a> {
    pub zone_name: &'a str,
    pub parent_ds_digest: ParentDsDigest,
    pub child_verifying_key: ChildVerifyingKey,
    pub rrtype: u16,
    pub validity: DnssecValidityWindow,
    pub now_secs: u64,
    pub canonical_rdata: &'a [u8],
    pub rrsig_ed25519: &'a [u8; 64],
}

/// مدخلات إنشاء [`DnssecRrset<UnverifiedDnssec>`] بحقول مسمّاة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnssecRrsetInput<'a> {
    pub zone_name: &'a str,
    pub child_verifying_key: ChildVerifyingKey,
    pub rrtype: u16,
    pub validity: DnssecValidityWindow,
    pub canonical_rdata: Vec<u8>,
    pub rrsig_ed25519: [u8; 64],
}

/// يتحقق من سلسلة ثقة `DNSSEC`: خلاصة `DS` المرتبطة بالمفتاح العام، نافذة الزمن الصالحة،
/// وتوقيع `Ed25519` فوق السجل المؤطّر بالطول وبصفر تخصيص.
///
/// ```compile_fail,E0308
/// use level_20_network_edge::routing_dns_edge::{
///     ChildVerifyingKey, DnssecChainVerifyInput, DnssecSigningKey, DnssecValidityWindow,
///     ParentDsDigest, compute_ds_digest, verify_dnssec_chain,
/// };
///
/// let sk = DnssecSigningKey::from_seed([0x11u8; 32]);
/// let vk = ChildVerifyingKey::new(sk.verifying_key_bytes());
/// let ds = ParentDsDigest::new(compute_ds_digest("example.com", vk.as_bytes()));
/// let sig = sk.sign_rrset("example.com", 1, 100, 200, &[93, 184, 216, 34]);
/// // ❌ لا يُترجم (E0308): تبديل ParentDsDigest وChildVerifyingKey مرفوض وقت الترجمة
/// let _ = verify_dnssec_chain(DnssecChainVerifyInput {
///     zone_name: "example.com",
///     parent_ds_digest: vk,
///     child_verifying_key: ds,
///     rrtype: 1,
///     validity: DnssecValidityWindow { inception: 100, expiration: 200 },
///     now_secs: 150,
///     canonical_rdata: &[93, 184, 216, 34],
///     rrsig_ed25519: &sig,
/// });
/// ```
///
/// ```compile_fail,E0063
/// use level_20_network_edge::routing_dns_edge::{
///     ChildVerifyingKey, DnssecChainVerifyInput, DnssecSigningKey, ParentDsDigest,
///     compute_ds_digest, verify_dnssec_chain,
/// };
///
/// let sk = DnssecSigningKey::from_seed([0x11u8; 32]);
/// let vk = ChildVerifyingKey::new(sk.verifying_key_bytes());
/// let ds = ParentDsDigest::new(compute_ds_digest("example.com", vk.as_bytes()));
/// let sig = sk.sign_rrset("example.com", 1, 100, 200, &[93, 184, 216, 34]);
/// // ❌ لا يُترجم (E0063): إغفال حقل validity المطلوب يفشل وقت الترجمة
/// let _ = verify_dnssec_chain(DnssecChainVerifyInput {
///     zone_name: "example.com",
///     parent_ds_digest: ds,
///     child_verifying_key: vk,
///     rrtype: 1,
///     now_secs: 150,
///     canonical_rdata: &[93, 184, 216, 34],
///     rrsig_ed25519: &sig,
/// });
/// ```
pub fn verify_dnssec_chain(input: DnssecChainVerifyInput<'_>) -> Result<(), RoutingEdgeError> {
    if input.zone_name.len() > MAX_DNS_NAME_LEN {
        return Err(RoutingEdgeError::DnsNameTooLong);
    }
    if input.canonical_rdata.len() > MAX_DNSSEC_RDATA_LEN {
        return Err(RoutingEdgeError::DnssecRdataTooLong);
    }
    let actual_ds = compute_ds_digest(input.zone_name, input.child_verifying_key.as_bytes());
    if !constant_time_eq(&actual_ds, input.parent_ds_digest.as_bytes()) {
        return Err(RoutingEdgeError::DnssecDsMismatch);
    }
    if input.validity.inception > input.validity.expiration
        || input.now_secs < input.validity.inception
        || input.now_secs > input.validity.expiration
    {
        return Err(RoutingEdgeError::DnssecSignatureExpired);
    }
    let Some(vk) = Ed25519VerifyingKey::from_bytes(input.child_verifying_key.0) else {
        return Err(RoutingEdgeError::DnssecSignatureInvalid);
    };
    let digest = compute_rrsig_transcript_digest(
        input.zone_name,
        input.rrtype,
        input.validity.inception,
        input.validity.expiration,
        input.canonical_rdata,
    );
    if vk.verify(&digest, input.rrsig_ed25519) {
        Ok(())
    } else {
        Err(RoutingEdgeError::DnssecSignatureInvalid)
    }
}

/// مجموعة سجلات `DNSSEC RRset` محمية بحالة نوعية مختومة (`UnverifiedDnssec` -> `VerifiedDnssec`).
///
/// ```compile_fail,E0599
/// use level_20_network_edge::routing_dns_edge::{
///     ChildVerifyingKey, DnssecRrset, DnssecRrsetInput, DnssecSigningKey, DnssecValidityWindow,
/// };
///
/// let sk = DnssecSigningKey::from_seed([0x11u8; 32]);
/// let sig = sk.sign_rrset("example.com", 1, 100, 200, &[93, 184, 216, 34]);
/// let unverified = DnssecRrset::new_unverified(DnssecRrsetInput {
///     zone_name: "example.com",
///     child_verifying_key: ChildVerifyingKey::new(sk.verifying_key_bytes()),
///     rrtype: 1,
///     validity: DnssecValidityWindow { inception: 100, expiration: 200 },
///     canonical_rdata: vec![93, 184, 216, 34],
///     rrsig_ed25519: sig,
/// });
/// // ❌ لا يُترجم: لا يمكن قراءة بيانات rdata قبل استدعاء verify()
/// let _ = unverified.rdata();
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnssecRrset<S: DnssecState> {
    zone_name: String,
    child_verifying_key: ChildVerifyingKey,
    rrtype: u16,
    validity: DnssecValidityWindow,
    canonical_rdata: Vec<u8>,
    rrsig_ed25519: [u8; 64],
    _state: PhantomData<fn() -> S>,
}

impl DnssecRrset<UnverifiedDnssec> {
    pub fn new_unverified(input: DnssecRrsetInput<'_>) -> Self {
        Self {
            zone_name: input.zone_name.to_owned(),
            child_verifying_key: input.child_verifying_key,
            rrtype: input.rrtype,
            validity: input.validity,
            canonical_rdata: input.canonical_rdata,
            rrsig_ed25519: input.rrsig_ed25519,
            _state: PhantomData,
        }
    }

    /// يتحقق تشفيريًا من سلسلة `DS` و`Ed25519` ويرقّي النوع إلى [`DnssecRrset<VerifiedDnssec>`].
    pub fn verify(
        self,
        parent_ds_digest: ParentDsDigest,
        now_secs: u64,
    ) -> Result<DnssecRrset<VerifiedDnssec>, RoutingEdgeError> {
        verify_dnssec_chain(DnssecChainVerifyInput {
            zone_name: &self.zone_name,
            parent_ds_digest,
            child_verifying_key: self.child_verifying_key,
            rrtype: self.rrtype,
            validity: self.validity,
            now_secs,
            canonical_rdata: &self.canonical_rdata,
            rrsig_ed25519: &self.rrsig_ed25519,
        })?;
        Ok(DnssecRrset {
            zone_name: self.zone_name,
            child_verifying_key: self.child_verifying_key,
            rrtype: self.rrtype,
            validity: self.validity,
            canonical_rdata: self.canonical_rdata,
            rrsig_ed25519: self.rrsig_ed25519,
            _state: PhantomData,
        })
    }
}

impl DnssecRrset<VerifiedDnssec> {
    pub fn zone_name(&self) -> &str {
        &self.zone_name
    }

    pub const fn rrtype(&self) -> u16 {
        self.rrtype
    }

    pub fn rdata(&self) -> &[u8] {
        &self.canonical_rdata
    }
}
