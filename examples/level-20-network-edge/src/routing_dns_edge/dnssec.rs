//! سلسلة ثقة `DNSSEC` بتوقيع غير متماثل `Ed25519` وتأطير مسبوق بالطول وحالات نوعية مختومة (`Sealed Typestates`).

use super::RoutingEdgeError;
use super::ed25519::{Ed25519SigningKey, Ed25519VerifyingKey};
use secret_primitives::constant_time_eq;
use sha2::{Digest, Sha256};
use std::marker::PhantomData;

const DNSSEC_DS_DOMAIN: &[u8] = b"level20-dnssec-ds-v1";
const DNSSEC_RRSIG_DOMAIN: &[u8] = b"level20-dnssec-rrsig-v1";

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
pub struct UnverifiedDnssec;

/// حالة سجل `DNSSEC` بعد التحقق التشفيري الكامل من سلسلة الثقة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedDnssec;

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

    /// يوقّع مجموعة سجلات `RRset` بتوقيع `Ed25519` مع فاصل نطاق وتأطير مسبوق بالطول وبصفر تخصيص.
    pub fn sign_rrset(
        &self,
        zone_name: &str,
        rrtype: u16,
        inception: u64,
        expiration: u64,
        canonical_rdata: &[u8],
    ) -> [u8; 64] {
        let mut zone_buf = [0u8; 256];
        let zone_len = zone_name.len().min(zone_buf.len());
        for (dst, &src) in zone_buf.iter_mut().zip(zone_name.as_bytes().iter()) {
            *dst = src.to_ascii_lowercase();
        }
        let domain_len = (DNSSEC_RRSIG_DOMAIN.len() as u64).to_be_bytes();
        let full_zone_len = (zone_name.len() as u64).to_be_bytes();
        let rrtype_be = rrtype.to_be_bytes();
        let inc_be = inception.to_be_bytes();
        let exp_be = expiration.to_be_bytes();
        let rdata_len = (canonical_rdata.len() as u64).to_be_bytes();

        if zone_name.len() <= zone_buf.len() {
            self.inner.sign_parts(&[
                &domain_len,
                DNSSEC_RRSIG_DOMAIN,
                &full_zone_len,
                &zone_buf[..zone_len],
                &rrtype_be,
                &inc_be,
                &exp_be,
                &rdata_len,
                canonical_rdata,
            ])
        } else {
            let lowered = zone_name.to_ascii_lowercase();
            self.inner.sign_parts(&[
                &domain_len,
                DNSSEC_RRSIG_DOMAIN,
                &full_zone_len,
                lowered.as_bytes(),
                &rrtype_be,
                &inc_be,
                &exp_be,
                &rdata_len,
                canonical_rdata,
            ])
        }
    }
}

fn stream_ascii_lowercase(mut feed: impl FnMut(&[u8]), input: &str) {
    let mut chunk = [0u8; 64];
    for slice in input.as_bytes().chunks(chunk.len()) {
        for (dst, &src) in chunk.iter_mut().zip(slice.iter()) {
            *dst = src.to_ascii_lowercase();
        }
        feed(&chunk[..slice.len()]);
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

/// يتحقق من سلسلة ثقة `DNSSEC`: خلاصة `DS` المرتبطة بالمفتاح العام، نافذة الزمن الصالحة،
/// وتوقيع `Ed25519` فوق السجل المؤطّر بالطول وبصفر تخصيص.
#[allow(clippy::too_many_arguments)]
pub fn verify_dnssec_chain(
    zone_name: &str,
    parent_ds_digest: &[u8; 32],
    child_verifying_key: &[u8; 32],
    rrtype: u16,
    inception: u64,
    expiration: u64,
    now_secs: u64,
    canonical_rdata: &[u8],
    rrsig_ed25519: &[u8; 64],
) -> Result<(), RoutingEdgeError> {
    let actual_ds = compute_ds_digest(zone_name, child_verifying_key);
    if !constant_time_eq(&actual_ds, parent_ds_digest) {
        return Err(RoutingEdgeError::DnssecDsMismatch);
    }
    if inception > expiration || now_secs < inception || now_secs > expiration {
        return Err(RoutingEdgeError::DnssecSignatureExpired);
    }
    let Some(vk) = Ed25519VerifyingKey::from_bytes(*child_verifying_key) else {
        return Err(RoutingEdgeError::DnssecSignatureInvalid);
    };

    let mut zone_buf = [0u8; 256];
    let domain_len = (DNSSEC_RRSIG_DOMAIN.len() as u64).to_be_bytes();
    let full_zone_len = (zone_name.len() as u64).to_be_bytes();
    let rrtype_be = rrtype.to_be_bytes();
    let inc_be = inception.to_be_bytes();
    let exp_be = expiration.to_be_bytes();
    let rdata_len = (canonical_rdata.len() as u64).to_be_bytes();

    let ok = if zone_name.len() <= zone_buf.len() {
        for (dst, &src) in zone_buf.iter_mut().zip(zone_name.as_bytes().iter()) {
            *dst = src.to_ascii_lowercase();
        }
        vk.verify_parts(
            &[
                &domain_len,
                DNSSEC_RRSIG_DOMAIN,
                &full_zone_len,
                &zone_buf[..zone_name.len()],
                &rrtype_be,
                &inc_be,
                &exp_be,
                &rdata_len,
                canonical_rdata,
            ],
            rrsig_ed25519,
        )
    } else {
        let lowered = zone_name.to_ascii_lowercase();
        vk.verify_parts(
            &[
                &domain_len,
                DNSSEC_RRSIG_DOMAIN,
                &full_zone_len,
                lowered.as_bytes(),
                &rrtype_be,
                &inc_be,
                &exp_be,
                &rdata_len,
                canonical_rdata,
            ],
            rrsig_ed25519,
        )
    };

    if ok {
        Ok(())
    } else {
        Err(RoutingEdgeError::DnssecSignatureInvalid)
    }
}

/// مجموعة سجلات `DNSSEC RRset` محمية بحالة نوعية مختومة (`UnverifiedDnssec` -> `VerifiedDnssec`).
///
/// ```compile_fail,E0599
/// use level_20_network_edge::routing_dns_edge::{DnssecRrset, DnssecSigningKey};
///
/// let sk = DnssecSigningKey::from_seed([0x11u8; 32]);
/// let sig = sk.sign_rrset("example.com", 1, 100, 200, &[93, 184, 216, 34]);
/// let unverified = DnssecRrset::new_unverified(
///     "example.com",
///     sk.verifying_key_bytes(),
///     1,
///     100,
///     200,
///     vec![93, 184, 216, 34],
///     sig,
/// );
/// // ❌ لا يُترجم: لا يمكن قراءة بيانات rdata قبل استدعاء verify()
/// let _ = unverified.rdata();
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnssecRrset<S: DnssecState> {
    zone_name: String,
    child_verifying_key: [u8; 32],
    rrtype: u16,
    inception: u64,
    expiration: u64,
    canonical_rdata: Vec<u8>,
    rrsig_ed25519: [u8; 64],
    _state: PhantomData<S>,
}

impl DnssecRrset<UnverifiedDnssec> {
    #[allow(clippy::too_many_arguments)]
    pub fn new_unverified(
        zone_name: impl Into<String>,
        child_verifying_key: [u8; 32],
        rrtype: u16,
        inception: u64,
        expiration: u64,
        canonical_rdata: Vec<u8>,
        rrsig_ed25519: [u8; 64],
    ) -> Self {
        Self {
            zone_name: zone_name.into(),
            child_verifying_key,
            rrtype,
            inception,
            expiration,
            canonical_rdata,
            rrsig_ed25519,
            _state: PhantomData,
        }
    }

    /// يتحقق تشفيريًا من سلسلة `DS` و`Ed25519` ويرقّي النوع إلى [`DnssecRrset<VerifiedDnssec>`].
    pub fn verify(
        self,
        parent_ds_digest: &[u8; 32],
        now_secs: u64,
    ) -> Result<DnssecRrset<VerifiedDnssec>, RoutingEdgeError> {
        verify_dnssec_chain(
            &self.zone_name,
            parent_ds_digest,
            &self.child_verifying_key,
            self.rrtype,
            self.inception,
            self.expiration,
            now_secs,
            &self.canonical_rdata,
            &self.rrsig_ed25519,
        )?;
        Ok(DnssecRrset {
            zone_name: self.zone_name,
            child_verifying_key: self.child_verifying_key,
            rrtype: self.rrtype,
            inception: self.inception,
            expiration: self.expiration,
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
