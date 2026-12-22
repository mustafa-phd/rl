//! الدرس 5.3: معمارية مفاتيح API الإنتاجية — بادئة مميّزة (`sk_live_<key_id>_<secret>`),
//! تخزين بصمة `HMAC-SHA256` بمفتاح فلفل (`Pepper`) دون حفظ السرّ الخام أبدًا،
//! التحقق بزمن ثابت (`subtle::ConstantTimeEq`)، صلاحيات بأقل امتياز (`Scopes`)،
//! انتهاء الصلاحية والإلغاء، وتدوير المفاتيح بلا توقف عبر نافذة المفتاحين النشطين.

use std::collections::{HashMap, HashSet};
use std::fmt;

use subtle::ConstantTimeEq;
use thiserror::Error;
use token_primitives::{base64url_encode, compute_hs256_mac};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// الحد الأدنى لإنتروبيا الجزء السري من مفتاح API (32 بايت = 256 بت).
pub const MIN_API_KEY_SECRET_BYTES: usize = 32;

/// مفتاح فلفل (`Pepper`) خادمي لحساب بصمة `HMAC-SHA256` لمفاتيح API — يُصفَّر تلقائيًا عند التحرير.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ApiKeyPepper([u8; 32]);

impl ApiKeyPepper {
    /// ينشئ مفتاح فلفل خادمي بطول 256-bit.
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    fn mac(&self, key_id: &str, secret: &str) -> [u8; 32] {
        let mut msg = Vec::with_capacity(key_id.len() + secret.len() + 1);
        msg.extend_from_slice(key_id.as_bytes());
        msg.push(b':');
        msg.extend_from_slice(secret.as_bytes());
        compute_hs256_mac(&self.0, &msg)
    }
}

impl fmt::Debug for ApiKeyPepper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiKeyPepper([REDACTED])")
    }
}

/// أخطاء تحليل والتحقق من مفاتيح API.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ApiKeyError {
    #[error("malformed API key format (expected '<env_prefix>_<key_id>_<secret>')")]
    MalformedFormat,
    #[error("API key secret entropy is too short")]
    WeakSecret,
    #[error("unknown API key ID")]
    UnknownKeyId,
    #[error("API key has been revoked")]
    Revoked,
    #[error("API key has expired")]
    Expired,
    #[error("API key digest verification failed")]
    InvalidSecret,
    #[error("API key missing required scope: {0}")]
    MissingScope(String),
}

/// مفتاح API خام يُسلَّم للمستخدم مرة واحدة فقط عند الإنشاء ولا يُخزَّن أبدًا في قاعدة البيانات.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct IssuedApiKey(String);

impl IssuedApiKey {
    /// يعرض النص الخام للمفتاح عند لحظة الإصدار فقط.
    pub fn expose_once(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for IssuedApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IssuedApiKey([REDACTED])")
    }
}

/// الأجزاء المفكّكة لمفتاح API قادم في الطلب: `<env_prefix>_<key_id>_<secret>`.
#[derive(Debug, PartialEq, Eq)]
pub struct ParsedApiKey<'a> {
    pub env_prefix: &'a str,
    pub key_id: &'a str,
    pub secret: &'a str,
}

impl<'a> ParsedApiKey<'a> {
    /// يحلّل مفتاحًا بالصيغة `sk_live_<key_id>_<secret>` أو `sk_test_<key_id>_<secret>`.
    pub fn parse(raw: &'a str) -> Result<Self, ApiKeyError> {
        let (env_prefix, rest) = if let Some(r) = raw.strip_prefix("sk_live_") {
            ("sk_live", r)
        } else if let Some(r) = raw.strip_prefix("sk_test_") {
            ("sk_test", r)
        } else {
            return Err(ApiKeyError::MalformedFormat);
        };

        let (key_id, secret) = rest.split_once('_').ok_or(ApiKeyError::MalformedFormat)?;
        if key_id.is_empty() || secret.len() < 43 {
            return Err(ApiKeyError::WeakSecret);
        }
        Ok(Self {
            env_prefix,
            key_id,
            secret,
        })
    }
}

/// سجل مفتاح API المخزّن في قاعدة البيانات (بصمة `HMAC-SHA256` فقط — صفر نص خام!).
#[derive(Debug, Clone)]
pub struct ApiKeyRecord {
    pub key_id: String,
    pub owner_id: String,
    pub env_prefix: String,
    pub digest: [u8; 32],
    pub scopes: HashSet<String>,
    pub expires_at_unix: Option<u64>,
    pub revoked: bool,
}

/// هوية العميل بعد نجاح التحقق من مفتاح API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedApiKey {
    pub key_id: String,
    pub owner_id: String,
    pub scopes: HashSet<String>,
}

/// مخزن مفاتيح API يدعم البحث بـ `O(1)` عبر `key_id`، التحقق ثابت الزمن، وتدوير المفاتيح بلا توقف.
pub struct ApiKeyStore {
    pepper: ApiKeyPepper,
    records: HashMap<String, ApiKeyRecord>,
}

impl ApiKeyStore {
    /// ينشئ مخزن مفاتيح API محميًا بمفتاح فلفل خادمي.
    pub fn new(pepper: ApiKeyPepper) -> Self {
        Self {
            pepper,
            records: HashMap::new(),
        }
    }

    /// يُصدر مفتاح API جديدًا من 32 بايت إنتروبيا (256-bit) ويخزّن البصمة فقط.
    pub fn issue(
        &mut self,
        env_prefix: &str,
        key_id: &str,
        owner_id: &str,
        secret_entropy: &[u8; MIN_API_KEY_SECRET_BYTES],
        scopes: &[&str],
        expires_at_unix: Option<u64>,
    ) -> Result<IssuedApiKey, ApiKeyError> {
        if env_prefix != "sk_live" && env_prefix != "sk_test" {
            return Err(ApiKeyError::MalformedFormat);
        }
        if key_id.is_empty() || key_id.contains('_') {
            return Err(ApiKeyError::MalformedFormat);
        }

        let secret_b64 = base64url_encode(secret_entropy);
        let digest = self.pepper.mac(key_id, &secret_b64);
        let record = ApiKeyRecord {
            key_id: key_id.to_string(),
            owner_id: owner_id.to_string(),
            env_prefix: env_prefix.to_string(),
            digest,
            scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
            expires_at_unix,
            revoked: false,
        };
        self.records.insert(key_id.to_string(), record);
        Ok(IssuedApiKey(format!("{env_prefix}_{key_id}_{secret_b64}")))
    }

    /// يتحقق من مفتاح API بزمن ثابت (`subtle::ConstantTimeEq`) مع فحص الانتهاء والإلغاء والنطاق المطلوب.
    pub fn verify(
        &self,
        raw_key: &str,
        required_scope: &str,
        now_unix: u64,
    ) -> Result<VerifiedApiKey, ApiKeyError> {
        let parsed = ParsedApiKey::parse(raw_key)?;
        let record = self
            .records
            .get(parsed.key_id)
            .ok_or(ApiKeyError::UnknownKeyId)?;

        if record.env_prefix != parsed.env_prefix {
            return Err(ApiKeyError::MalformedFormat);
        }
        if record.revoked {
            return Err(ApiKeyError::Revoked);
        }
        if record.expires_at_unix.is_some_and(|exp| now_unix >= exp) {
            return Err(ApiKeyError::Expired);
        }

        let candidate = self.pepper.mac(parsed.key_id, parsed.secret);
        if !bool::from(candidate.ct_eq(&record.digest)) {
            return Err(ApiKeyError::InvalidSecret);
        }
        if !record.scopes.contains(required_scope) {
            return Err(ApiKeyError::MissingScope(required_scope.to_string()));
        }

        Ok(VerifiedApiKey {
            key_id: record.key_id.clone(),
            owner_id: record.owner_id.clone(),
            scopes: record.scopes.clone(),
        })
    }

    /// يبدأ تدويرًا بلا توقف: يُصدر مفتاحًا جديدًا مع إبقاء القديم نشطًا لنافذة سماح (`grace_window_secs`).
    pub fn rotate_with_grace(
        &mut self,
        old_key_id: &str,
        new_key_id: &str,
        new_secret_entropy: &[u8; MIN_API_KEY_SECRET_BYTES],
        now_unix: u64,
        grace_window_secs: u64,
    ) -> Result<IssuedApiKey, ApiKeyError> {
        let (env_prefix, owner_id, scopes) = {
            let old = self
                .records
                .get_mut(old_key_id)
                .ok_or(ApiKeyError::UnknownKeyId)?;
            let grace_exp = now_unix.saturating_add(grace_window_secs);
            old.expires_at_unix = Some(
                old.expires_at_unix
                    .map_or(grace_exp, |prev| prev.min(grace_exp)),
            );
            (
                old.env_prefix.clone(),
                old.owner_id.clone(),
                old.scopes.clone(),
            )
        };

        let scope_refs: Vec<&str> = scopes.iter().map(String::as_str).collect();
        self.issue(
            &env_prefix,
            new_key_id,
            &owner_id,
            new_secret_entropy,
            &scope_refs,
            None,
        )
    }

    /// يُبطِل مفتاحًا فورًا عند الاشتباه بتسريبه.
    pub fn revoke(&mut self, key_id: &str) -> Result<(), ApiKeyError> {
        let rec = self
            .records
            .get_mut(key_id)
            .ok_or(ApiKeyError::UnknownKeyId)?;
        rec.revoked = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_key_issue_verify_scope_and_zero_downtime_rotation() {
        let mut store = ApiKeyStore::new(ApiKeyPepper::new([0xA5; 32]));
        let entropy_v1 = [0x12; 32];
        let entropy_v2 = [0x34; 32];

        let key_v1 = store
            .issue(
                "sk_live",
                "k01",
                "svc-billing",
                &entropy_v1,
                &["invoices:read", "invoices:write"],
                Some(2000),
            )
            .unwrap();

        // 1) التحقق بنطاق مسموح ينجح
        let verified = store
            .verify(key_v1.expose_once(), "invoices:read", 1000)
            .unwrap();
        assert_eq!(verified.owner_id, "svc-billing");
        assert_eq!(verified.key_id, "k01");

        // 2) رفض نطاق غير ممنوح (أقل صلاحية)
        assert_eq!(
            store.verify(key_v1.expose_once(), "admin:delete", 1000),
            Err(ApiKeyError::MissingScope("admin:delete".into()))
        );

        // 3) رفض سرّ مزوّر بنفس key_id
        let forged = format!("sk_live_k01_{}", base64url_encode(&[0xFF; 32]));
        assert_eq!(
            store.verify(&forged, "invoices:read", 1000),
            Err(ApiKeyError::InvalidSecret)
        );

        // 4) تدوير بلا توقف: نافذة سماح 300 ثانية (1000 -> 1300) يعمل فيها المفتاحان معًا
        let key_v2 = store
            .rotate_with_grace("k01", "k02", &entropy_v2, 1000, 300)
            .unwrap();
        assert!(store
            .verify(key_v1.expose_once(), "invoices:read", 1200)
            .is_ok());
        assert!(store
            .verify(key_v2.expose_once(), "invoices:read", 1200)
            .is_ok());

        // 5) بعد انتهاء نافذة السماح (1300): ينتهي k01 ويبقى k02 نشطًا
        assert_eq!(
            store.verify(key_v1.expose_once(), "invoices:read", 1300),
            Err(ApiKeyError::Expired)
        );
        assert!(store
            .verify(key_v2.expose_once(), "invoices:read", 1300)
            .is_ok());

        // 6) الإلغاء الفوري لـ k02
        store.revoke("k02").unwrap();
        assert_eq!(
            store.verify(key_v2.expose_once(), "invoices:read", 1301),
            Err(ApiKeyError::Revoked)
        );
    }

    #[test]
    fn debug_output_redacts_secrets_and_pepper() {
        let pepper = ApiKeyPepper::new([0x99; 32]);
        assert_eq!(format!("{pepper:?}"), "ApiKeyPepper([REDACTED])");
        let mut store = ApiKeyStore::new(pepper);
        let key = store
            .issue("sk_test", "t1", "ci-bot", &[0x55; 32], &["read"], None)
            .unwrap();
        assert_eq!(format!("{key:?}"), "IssuedApiKey([REDACTED])");
    }
}
