//! وحدة الدرس 20.8: الطوابير الموثوقة (`Queues`/`DLQ`)، محرّك سير العمل الدائم (`Workflows`/`Saga`)،
//! وتخزين الكائنات (`S3 Object Storage` + توقيع `SigV4` المسبق).
//!
//! تتضمن:
//! - طابور رسائل مع مهلة ظهور (`Visibility Timeout`)، إقرار/رفض (`Ack`/`Nack`)، حدّ إعادة محاولة،
//!   عزل الرسائل السامة في طابور الرسائل الميتة (`DLQ`)، ومنع التكرار بمفتاح عدم التكرار.
//! - محرّك سير عمل دائم (`Workflow`) بسجل خطوات مكرّر الحتمية (`Deterministic Replay`)،
//!   وتراجع أسيّ مع تشويش (`Exponential Backoff + Jitter`)، وتعويض عكسي بنمط `Saga`.
//! - مخزن كائنات بنمط `S3` مع مساحة أسماء مسطّحة وبادئة `/`، إصدارات الكائنات، رفع متعدد الأجزاء (`Multipart`)،
//!   سلامة المحتوى عبر `SHA-256`، حظر الوصول العام (`Public Access Block`)، وموقّع/مدقّق روابط `SigV4`
//!   مسبقة التوقيع عبر `HMAC-SHA256` بزمن ثابت.

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

/// أخطاء الطوابير وسير العمل وتخزين الكائنات `S3`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum CloudPrimitivesError {
    #[error("message {msg_id} not leased or lease expired")]
    InvalidLease { msg_id: u64 },
    #[error("queue capacity ({capacity}) reached (backpressure)")]
    QueueFull { capacity: usize },
    #[error("S3 bucket '{bucket}' blocks public access")]
    PublicAccessBlocked { bucket: Arc<str> },
    #[error("S3 multipart upload {upload_id} missing or has invalid part order")]
    InvalidMultipartUpload { upload_id: u64 },
    #[error("S3 content SHA-256 digest mismatch")]
    ContentDigestMismatch,
    #[error("S3 presigned request expired at {expires_at} (now={now})")]
    PresignedExpired { expires_at: u64, now: u64 },
    #[error("S3 presigned SigV4 signature verification failed")]
    InvalidPresignedSignature,
}

/// رسالة داخل الطابور الدائم.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueMessage {
    pub id: u64,
    pub idempotency_key: String,
    pub payload: Vec<u8>,
    pub attempts: u32,
    pub visible_at: u64,
}

/// طابور رسائل في الذاكرة بمهلة ظهور، ضغط عكسي، عدم تكرار، وطابور رسائل ميتة (`DLQ`).
#[derive(Debug, Clone)]
pub struct EdgeQueue {
    capacity: usize,
    max_attempts: u32,
    visibility_timeout: u64,
    next_id: u64,
    ready: Vec<QueueMessage>,
    dlq: Vec<QueueMessage>,
    acked_keys: BTreeSet<String>,
}

impl EdgeQueue {
    pub fn new(capacity: usize, max_attempts: u32, visibility_timeout: u64) -> Self {
        Self {
            capacity: capacity.max(1),
            max_attempts: max_attempts.max(1),
            visibility_timeout: visibility_timeout.max(1),
            next_id: 1,
            ready: Vec::new(),
            dlq: Vec::new(),
            acked_keys: BTreeSet::new(),
        }
    }

    pub fn enqueue(
        &mut self,
        idempotency_key: &str,
        payload: Vec<u8>,
        now: u64,
    ) -> Result<Option<u64>, CloudPrimitivesError> {
        if self.acked_keys.contains(idempotency_key)
            || self
                .ready
                .iter()
                .any(|m| m.idempotency_key == idempotency_key)
        {
            return Ok(None);
        }
        if self.ready.len() >= self.capacity {
            return Err(CloudPrimitivesError::QueueFull {
                capacity: self.capacity,
            });
        }
        let id = self.next_id;
        self.next_id += 1;
        self.ready.push(QueueMessage {
            id,
            idempotency_key: idempotency_key.to_string(),
            payload,
            attempts: 0,
            visible_at: now,
        });
        Ok(Some(id))
    }

    /// يستأجر أول رسالة مرئية، أو ينقلها تلقائيًا إلى `DLQ` إذا استنفدت `max_attempts`.
    pub fn lease_next(&mut self, now: u64) -> Option<&QueueMessage> {
        let mut idx = 0;
        let leased_idx = loop {
            if idx >= self.ready.len() {
                return None;
            }
            if self.ready[idx].visible_at <= now {
                if self.ready[idx].attempts >= self.max_attempts {
                    let poison = self.ready.remove(idx);
                    self.dlq.push(poison);
                    continue;
                }
                let msg = &mut self.ready[idx];
                msg.attempts += 1;
                msg.visible_at = now.saturating_add(self.visibility_timeout);
                break idx;
            }
            idx += 1;
        };
        self.ready.get(leased_idx)
    }

    pub fn ack(&mut self, msg_id: u64) -> Result<(), CloudPrimitivesError> {
        let Some(pos) = self.ready.iter().position(|m| m.id == msg_id) else {
            return Err(CloudPrimitivesError::InvalidLease { msg_id });
        };
        let msg = self.ready.remove(pos);
        self.acked_keys.insert(msg.idempotency_key);
        Ok(())
    }

    pub fn nack(&mut self, msg_id: u64, now: u64) -> Result<bool, CloudPrimitivesError> {
        let Some(pos) = self.ready.iter().position(|m| m.id == msg_id) else {
            return Err(CloudPrimitivesError::InvalidLease { msg_id });
        };
        if self.ready[pos].attempts >= self.max_attempts {
            let poison = self.ready.remove(pos);
            self.dlq.push(poison);
            return Ok(true);
        }
        self.ready[pos].visible_at = now;
        Ok(false)
    }

    pub fn dlq(&self) -> &[QueueMessage] {
        &self.dlq
    }
}

/// يحسب التراجع الأسيّ مع تشويش حتمي (`Exponential Backoff + Jitter`) بصفر تخصيص.
pub fn compute_backoff_ms(attempt: u32, base_ms: u64, cap_ms: u64, jitter_seed: u64) -> u64 {
    let shift = attempt.min(16);
    let exp = base_ms.saturating_mul(1u64 << shift).min(cap_ms);
    let jitter_span = (exp / 4).max(1);
    let jitter = jitter_seed % jitter_span;
    exp.saturating_add(jitter).min(cap_ms)
}

/// نتيجة خطوة مخزّنة في سجل سير العمل الدائم.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowStepRecord {
    pub step_key: String,
    pub output: Arc<str>,
    pub compensation_action: String,
}

/// محرّك سير عمل في الذاكرة يتيح إعادة التشغيل الحتمية (`Deterministic Replay`) وتعويض `Saga` بالعكس.
#[derive(Debug, Default, Clone)]
pub struct WorkflowEngine {
    completed: BTreeMap<String, WorkflowStepRecord>,
    order: Vec<String>,
    compensated: Vec<String>,
}

impl WorkflowEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// ينفّذ خطوة بمفتاح عدم تكرار؛ إذا سبق تسجيلها يُعيد النتيجة المخزّنة فورًا دون إعادة التنفيذ.
    pub fn run_step<F>(
        &mut self,
        step_key: &str,
        compensation_action: &str,
        action: F,
    ) -> Result<Arc<str>, &'static str>
    where
        F: FnOnce() -> Result<String, &'static str>,
    {
        if let Some(existing) = self.completed.get(step_key) {
            return Ok(Arc::clone(&existing.output));
        }
        let output: Arc<str> = Arc::from(action()?);
        self.completed.insert(
            step_key.to_string(),
            WorkflowStepRecord {
                step_key: step_key.to_string(),
                output: Arc::clone(&output),
                compensation_action: compensation_action.to_string(),
            },
        );
        self.order.push(step_key.to_string());
        Ok(output)
    }

    /// يُنفّذ إجراءات التعويض (`Saga Compensation`) بالترتيب العكسي لجميع الخطوات المكتملة.
    pub fn compensate_all(&mut self) -> &[String] {
        let start = self.compensated.len();
        while let Some(step_key) = self.order.pop() {
            if let Some(rec) = self.completed.remove(&step_key) {
                self.compensated.push(rec.compensation_action);
            }
        }
        &self.compensated[start..]
    }

    pub fn compensated_history(&self) -> &[String] {
        &self.compensated
    }
}

/// نسخة محفوظة من كائن داخل مخزن `S3`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3ObjectVersion {
    pub version_id: u64,
    pub sha256_hex: String,
    pub bytes: Vec<u8>,
}

/// يحسب بصمة `SHA-256` سداسية عشرية لسلامة محتوى كائن `S3`.
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// مخزن كائنات `S3` مصغّر يدعم مساحة الأسماء المسطّحة، الإصدارات، الرفع متعدد الأجزاء، وحظر الوصول العام.
#[derive(Debug, Clone)]
pub struct S3BucketStore {
    bucket_name: Arc<str>,
    public_access_blocked: bool,
    next_version: u64,
    next_upload_id: u64,
    objects: BTreeMap<String, Vec<S3ObjectVersion>>,
    multipart: BTreeMap<u64, (String, BTreeMap<u16, Vec<u8>>)>,
}

impl S3BucketStore {
    pub fn new(bucket_name: &str, public_access_blocked: bool) -> Self {
        Self {
            bucket_name: Arc::from(bucket_name),
            public_access_blocked,
            next_version: 1,
            next_upload_id: 1,
            objects: BTreeMap::new(),
            multipart: BTreeMap::new(),
        }
    }

    pub fn put_object(
        &mut self,
        key: &str,
        bytes: Vec<u8>,
        expected_sha256: Option<&str>,
        public_read: bool,
    ) -> Result<&S3ObjectVersion, CloudPrimitivesError> {
        if public_read && self.public_access_blocked {
            return Err(CloudPrimitivesError::PublicAccessBlocked {
                bucket: Arc::clone(&self.bucket_name),
            });
        }
        let digest = sha256_hex(&bytes);
        if let Some(expected) = expected_sha256
            && !bool::from(digest.as_bytes().ct_eq(expected.as_bytes()))
        {
            return Err(CloudPrimitivesError::ContentDigestMismatch);
        }
        let version = S3ObjectVersion {
            version_id: self.next_version,
            sha256_hex: digest,
            bytes,
        };
        self.next_version += 1;
        let versions = self.objects.entry(key.to_string()).or_default();
        versions.push(version);
        versions
            .last()
            .ok_or(CloudPrimitivesError::ContentDigestMismatch)
    }

    pub fn begin_multipart(&mut self, key: &str) -> u64 {
        let id = self.next_upload_id;
        self.next_upload_id += 1;
        self.multipart
            .insert(id, (key.to_string(), BTreeMap::new()));
        id
    }

    pub fn upload_part(
        &mut self,
        upload_id: u64,
        part_number: u16,
        bytes: Vec<u8>,
    ) -> Result<(), CloudPrimitivesError> {
        if part_number == 0 {
            return Err(CloudPrimitivesError::InvalidMultipartUpload { upload_id });
        }
        let Some((_, parts)) = self.multipart.get_mut(&upload_id) else {
            return Err(CloudPrimitivesError::InvalidMultipartUpload { upload_id });
        };
        parts.insert(part_number, bytes);
        Ok(())
    }

    pub fn complete_multipart(
        &mut self,
        upload_id: u64,
    ) -> Result<&S3ObjectVersion, CloudPrimitivesError> {
        let Some((key, parts)) = self.multipart.remove(&upload_id) else {
            return Err(CloudPrimitivesError::InvalidMultipartUpload { upload_id });
        };
        if parts.is_empty() {
            return Err(CloudPrimitivesError::InvalidMultipartUpload { upload_id });
        }
        let mut combined = Vec::new();
        for (_, chunk) in parts {
            combined.extend_from_slice(&chunk);
        }
        self.put_object(&key, combined, None, false)
    }

    pub fn list_prefix(&self, prefix: &str) -> Vec<&str> {
        self.objects
            .keys()
            .filter(|k| k.starts_with(prefix))
            .map(String::as_str)
            .collect()
    }

    pub fn latest_version(&self, key: &str) -> Option<&S3ObjectVersion> {
        self.objects.get(key).and_then(|v| v.last())
    }
}

/// طلب رابط مسبق التوقيع بنمط `AWS SigV4` (`Presigned URL`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresignedS3Request {
    pub method: String,
    pub bucket: String,
    pub key: String,
    pub expires_at: u64,
    pub signature: [u8; 32],
}

/// يوقّع طلب `S3` مسبق التوقيع عبر اشتقاق مفتاح `SigV4` و`HMAC-SHA256`.
pub fn sign_presigned_s3_request(
    secret_key: &[u8; 32],
    date_scope: &str,
    region: &str,
    method: &str,
    bucket: &str,
    key: &str,
    expires_at: u64,
) -> PresignedS3Request {
    let sig = compute_sigv4_mac(
        secret_key, date_scope, region, method, bucket, key, expires_at,
    );
    PresignedS3Request {
        method: method.to_string(),
        bucket: bucket.to_string(),
        key: key.to_string(),
        expires_at,
        signature: sig,
    }
}

/// يتحقق من رابط `S3` مسبق التوقيع: الصلاحية الزمنية، تطابق الطريقة والدلو والمفتاح، والتوقيع بزمن ثابت.
#[allow(clippy::too_many_arguments)]
pub fn verify_presigned_s3_request(
    secret_key: &[u8; 32],
    date_scope: &str,
    region: &str,
    req: &PresignedS3Request,
    target_method: &str,
    target_bucket: &str,
    target_object_path: &str,
    now: u64,
) -> Result<(), CloudPrimitivesError> {
    if req.expires_at <= now {
        return Err(CloudPrimitivesError::PresignedExpired {
            expires_at: req.expires_at,
            now,
        });
    }
    if req.method != target_method || req.bucket != target_bucket || req.key != target_object_path {
        return Err(CloudPrimitivesError::InvalidPresignedSignature);
    }
    let expected = compute_sigv4_mac(
        secret_key,
        date_scope,
        region,
        &req.method,
        &req.bucket,
        &req.key,
        req.expires_at,
    );
    if !bool::from(req.signature.ct_eq(&expected)) {
        return Err(CloudPrimitivesError::InvalidPresignedSignature);
    }
    Ok(())
}

fn compute_sigv4_mac(
    secret_key: &[u8; 32],
    date_scope: &str,
    region: &str,
    method: &str,
    bucket: &str,
    key: &str,
    expires_at: u64,
) -> [u8; 32] {
    let Ok(mut k_date) = HmacSha256::new_from_slice(secret_key) else {
        return [0u8; 32];
    };
    k_date.update(b"AWS4");
    k_date.update(date_scope.as_bytes());
    let k_date_bytes = k_date.finalize().into_bytes();

    let Ok(mut k_region) = HmacSha256::new_from_slice(&k_date_bytes) else {
        return [0u8; 32];
    };
    k_region.update(region.as_bytes());
    let k_region_bytes = k_region.finalize().into_bytes();

    let Ok(mut k_service) = HmacSha256::new_from_slice(&k_region_bytes) else {
        return [0u8; 32];
    };
    k_service.update(b"s3/aws4_request");
    let signing_key = k_service.finalize().into_bytes();

    let Ok(mut sig) = HmacSha256::new_from_slice(&signing_key) else {
        return [0u8; 32];
    };
    sig.update(method.as_bytes());
    sig.update(b"\n");
    sig.update(bucket.as_bytes());
    sig.update(b"\n");
    sig.update(key.as_bytes());
    sig.update(b"\n");
    sig.update(&expires_at.to_be_bytes());
    let digest = sig.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}
