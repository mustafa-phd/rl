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

use secret_primitives::hmac_framing::{
    compute_hs256_mac_length_prefixed, finalize_hmac_digest, init_hmac_sha256,
};
use secret_primitives::{CtDigest32, SecretKeyBytes, constant_time_eq};
use sha2::digest::Update as _;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use thiserror::Error;
use ttl_store::{BoundedTtlStore, OverflowPolicy};

const DEFAULT_DLQ_CAPACITY: usize = 256;
const DEFAULT_ACKED_KEYS_CAPACITY: usize = 4_096;
const DEFAULT_S3_MAX_OBJECTS: usize = 1_024;
const DEFAULT_S3_MAX_VERSIONS: usize = 16;
const DEFAULT_S3_MAX_MULTIPART: usize = 128;
const DEFAULT_S3_MAX_PARTS: usize = 1_000;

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
    #[error("S3 bucket capacity ({max_entries}) exceeded")]
    BucketCapacityExceeded { max_entries: usize },
    #[error("S3 multipart upload {upload_id} missing or has invalid part order")]
    InvalidMultipartUpload { upload_id: u64 },
    #[error("S3 content SHA-256 digest mismatch")]
    ContentDigestMismatch,
    #[error("S3 SigV4 input contains forbidden CR/LF control characters")]
    InvalidSigV4Input,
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

/// طابور رسائل محدود السعة بمهلة ظهور، ضغط عكسي، `DLQ` محدود، وسجل `acked_keys` عبر `BoundedTtlStore`.
#[derive(Debug, Clone)]
pub struct EdgeQueue {
    capacity: usize,
    max_attempts: u32,
    visibility_timeout: u64,
    dlq_capacity: usize,
    next_id: u64,
    ack_seq: u64,
    ready: Vec<QueueMessage>,
    dlq: VecDeque<QueueMessage>,
    acked_keys: BoundedTtlStore<String, ()>,
}

impl EdgeQueue {
    pub fn new(capacity: usize, max_attempts: u32, visibility_timeout: u64) -> Self {
        Self::with_limits(
            capacity,
            max_attempts,
            visibility_timeout,
            DEFAULT_DLQ_CAPACITY,
            DEFAULT_ACKED_KEYS_CAPACITY,
        )
    }

    pub fn with_limits(
        capacity: usize,
        max_attempts: u32,
        visibility_timeout: u64,
        dlq_capacity: usize,
        max_acked_keys: usize,
    ) -> Self {
        Self {
            capacity: capacity.max(1),
            max_attempts: max_attempts.max(1),
            visibility_timeout: visibility_timeout.max(1),
            dlq_capacity: dlq_capacity.max(1),
            next_id: 1,
            ack_seq: 0,
            ready: Vec::new(),
            dlq: VecDeque::new(),
            acked_keys: BoundedTtlStore::new(max_acked_keys.max(1), OverflowPolicy::EvictSoonest),
        }
    }

    fn push_dlq(&mut self, msg: QueueMessage) {
        if self.dlq.len() >= self.dlq_capacity {
            let _ = self.dlq.pop_front();
        }
        self.dlq.push_back(msg);
    }

    pub fn enqueue(
        &mut self,
        idempotency_key: &str,
        payload: Vec<u8>,
        now: u64,
    ) -> Result<Option<u64>, CloudPrimitivesError> {
        if self.acked_keys.get(idempotency_key).is_some()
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

    /// يستأجر أول رسالة مرئية، أو ينقلها تلقائيًا إلى `DLQ` المحدود إذا استنفدت `max_attempts`.
    pub fn lease_next(&mut self, now: u64) -> Option<&QueueMessage> {
        let mut idx = 0;
        let leased_idx = loop {
            if idx >= self.ready.len() {
                return None;
            }
            if self.ready[idx].visible_at <= now {
                if self.ready[idx].attempts >= self.max_attempts {
                    let poison = self.ready.remove(idx);
                    self.push_dlq(poison);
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
        self.ack_seq = self.ack_seq.saturating_add(1);
        let _ = self
            .acked_keys
            .insert(msg.idempotency_key, (), self.ack_seq, 0);
        Ok(())
    }

    pub fn nack(&mut self, msg_id: u64, now: u64) -> Result<bool, CloudPrimitivesError> {
        let Some(pos) = self.ready.iter().position(|m| m.id == msg_id) else {
            return Err(CloudPrimitivesError::InvalidLease { msg_id });
        };
        if self.ready[pos].attempts >= self.max_attempts {
            let poison = self.ready.remove(pos);
            self.push_dlq(poison);
            return Ok(true);
        }
        self.ready[pos].visible_at = now;
        Ok(false)
    }

    pub fn dlq(&self) -> &VecDeque<QueueMessage> {
        &self.dlq
    }

    pub fn acked_keys_len(&self) -> usize {
        self.acked_keys.len()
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
    pub step_key: Arc<str>,
    pub output: Arc<str>,
    pub compensation_action: String,
}

/// محرّك سير عمل في الذاكرة يتيح إعادة التشغيل الحتمية (`Deterministic Replay`) وتعويض `Saga` بالعكس.
#[derive(Debug, Default, Clone)]
pub struct WorkflowEngine {
    completed: BTreeMap<Arc<str>, WorkflowStepRecord>,
    order: Vec<Arc<str>>,
    compensated: Vec<String>,
}

impl WorkflowEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// ينفّذ خطوة بمفتاح عدم تكرار؛ عند الإعادة يعيد النتيجة المخزّنة بصفر تخصيص.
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
        let shared_key: Arc<str> = Arc::from(step_key);
        self.completed.insert(
            Arc::clone(&shared_key),
            WorkflowStepRecord {
                step_key: Arc::clone(&shared_key),
                output: Arc::clone(&output),
                compensation_action: compensation_action.to_string(),
            },
        );
        self.order.push(shared_key);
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

#[derive(Debug, Clone)]
struct S3ObjectBucketEntry {
    key: Arc<str>,
    versions: Vec<S3ObjectVersion>,
}

/// مخزن كائنات `S3` محدود السعة عبر `BoundedTtlStore` للإصدارات والرفع متعدد الأجزاء.
#[derive(Debug, Clone)]
pub struct S3BucketStore {
    bucket_name: Arc<str>,
    public_access_blocked: bool,
    next_version: u64,
    next_upload_id: u64,
    max_versions_per_key: usize,
    max_parts_per_upload: usize,
    objects: BoundedTtlStore<String, S3ObjectBucketEntry>,
    multipart: BoundedTtlStore<u64, (String, BTreeMap<u16, Vec<u8>>)>,
}

impl S3BucketStore {
    pub fn new(bucket_name: &str, public_access_blocked: bool) -> Self {
        Self::with_limits(
            bucket_name,
            public_access_blocked,
            DEFAULT_S3_MAX_OBJECTS,
            DEFAULT_S3_MAX_VERSIONS,
            DEFAULT_S3_MAX_MULTIPART,
            DEFAULT_S3_MAX_PARTS,
        )
    }

    pub fn with_limits(
        bucket_name: &str,
        public_access_blocked: bool,
        max_objects: usize,
        max_versions_per_key: usize,
        max_multipart_uploads: usize,
        max_parts_per_upload: usize,
    ) -> Self {
        Self {
            bucket_name: Arc::from(bucket_name),
            public_access_blocked,
            next_version: 1,
            next_upload_id: 1,
            max_versions_per_key: max_versions_per_key.max(1),
            max_parts_per_upload: max_parts_per_upload.max(1),
            objects: BoundedTtlStore::new(max_objects.max(1), OverflowPolicy::RejectOnFull),
            multipart: BoundedTtlStore::new(
                max_multipart_uploads.max(1),
                OverflowPolicy::RejectOnFull,
            ),
        }
    }

    pub fn object_count(&self) -> usize {
        self.objects.len()
    }

    pub fn multipart_count(&self) -> usize {
        self.multipart.len()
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
            && !constant_time_eq(digest.as_bytes(), expected.as_bytes())
        {
            return Err(CloudPrimitivesError::ContentDigestMismatch);
        }
        let version = S3ObjectVersion {
            version_id: self.next_version,
            sha256_hex: digest,
            bytes,
        };
        self.next_version += 1;

        if let Some(entry) = self.objects.get_mut(key) {
            if entry.versions.len() >= self.max_versions_per_key {
                let _ = entry.versions.remove(0);
            }
            entry.versions.push(version);
        } else {
            let max_entries = self.objects.max_entries();
            let entry = S3ObjectBucketEntry {
                key: Arc::from(key),
                versions: vec![version],
            };
            self.objects
                .insert_permanent(key.to_string(), entry)
                .map_err(|_| CloudPrimitivesError::BucketCapacityExceeded { max_entries })?;
        }
        self.objects
            .get(key)
            .and_then(|e| e.versions.last())
            .ok_or(CloudPrimitivesError::ContentDigestMismatch)
    }

    pub fn begin_multipart(&mut self, key: &str) -> Result<u64, CloudPrimitivesError> {
        let id = self.next_upload_id;
        self.multipart
            .insert_permanent(id, (key.to_string(), BTreeMap::new()))
            .map_err(|_| CloudPrimitivesError::BucketCapacityExceeded {
                max_entries: self.multipart.max_entries(),
            })?;
        self.next_upload_id += 1;
        Ok(id)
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
        if !parts.contains_key(&part_number) && parts.len() >= self.max_parts_per_upload {
            return Err(CloudPrimitivesError::BucketCapacityExceeded {
                max_entries: self.max_parts_per_upload,
            });
        }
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
        let mut out: Vec<&str> = self
            .objects
            .values()
            .filter(|e| e.key.starts_with(prefix))
            .map(|e| e.key.as_ref())
            .collect();
        out.sort_unstable();
        out
    }

    pub fn latest_version(&self, key: &str) -> Option<&S3ObjectVersion> {
        self.objects.get(key).and_then(|e| e.versions.last())
    }
}

/// موقّع ومُدقّق `AWS SigV4` يحفظ المفتاح السري داخل `SecretKeyBytes<32>` بالتصفير وحجب `Debug`.
#[derive(Debug)]
pub struct SigV4Signer {
    secret_key: SecretKeyBytes<32>,
}

impl SigV4Signer {
    pub const fn new(secret_key: [u8; 32]) -> Self {
        Self {
            secret_key: SecretKeyBytes::new(secret_key),
        }
    }

    fn compute_mac(
        &self,
        date_scope: &str,
        region: &str,
        method: &str,
        bucket: &str,
        key: &str,
        expires_at: u64,
    ) -> Result<CtDigest32, CloudPrimitivesError> {
        for field in [date_scope, region, method, bucket, key] {
            if field.as_bytes().iter().any(|&b| b == b'\r' || b == b'\n') {
                return Err(CloudPrimitivesError::InvalidSigV4Input);
            }
        }

        let mut k_date = init_hmac_sha256(self.secret_key.as_slice());
        k_date.update(b"AWS4");
        k_date.update(date_scope.as_bytes());
        let k_date_bytes = SecretKeyBytes::new(*finalize_hmac_digest(k_date).as_bytes());

        let mut k_region = init_hmac_sha256(k_date_bytes.as_slice());
        k_region.update(region.as_bytes());
        let k_region_bytes = SecretKeyBytes::new(*finalize_hmac_digest(k_region).as_bytes());

        let mut k_service = init_hmac_sha256(k_region_bytes.as_slice());
        k_service.update(b"s3/aws4_request");
        let signing_key = SecretKeyBytes::new(*finalize_hmac_digest(k_service).as_bytes());

        let exp = expires_at.to_be_bytes();
        Ok(compute_hs256_mac_length_prefixed(
            signing_key.as_slice(),
            &[method.as_bytes(), bucket.as_bytes(), key.as_bytes(), &exp],
        ))
    }
}

/// طلب رابط مسبق التوقيع بنمط `AWS SigV4` بحقول خاصة وتوقيع محجوب في `Debug`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresignedS3Request {
    method: String,
    bucket: String,
    key: String,
    expires_at: u64,
    signature: CtDigest32,
}

impl PresignedS3Request {
    pub fn from_wire_parts(
        method: impl Into<String>,
        bucket: impl Into<String>,
        key: impl Into<String>,
        expires_at: u64,
        signature: [u8; 32],
    ) -> Self {
        Self {
            method: method.into(),
            bucket: bucket.into(),
            key: key.into(),
            expires_at,
            signature: CtDigest32::new(signature),
        }
    }

    pub fn method(&self) -> &str {
        &self.method
    }

    pub fn bucket(&self) -> &str {
        &self.bucket
    }

    pub fn key(&self) -> &str {
        &self.key
    }

    pub const fn expires_at(&self) -> u64 {
        self.expires_at
    }

    pub fn signature_bytes(&self) -> &[u8; 32] {
        self.signature.as_bytes()
    }
}

/// يوقّع طلب `S3` مسبق التوقيع عبر [`SigV4Signer`] مع رفض محارف `CR`/`LF` وتصفير المفاتيح الوسطية.
pub fn sign_presigned_s3_request(
    signer: &SigV4Signer,
    date_scope: &str,
    region: &str,
    method: &str,
    bucket: &str,
    key: &str,
    expires_at: u64,
) -> Result<PresignedS3Request, CloudPrimitivesError> {
    let signature = signer.compute_mac(date_scope, region, method, bucket, key, expires_at)?;
    Ok(PresignedS3Request {
        method: method.to_string(),
        bucket: bucket.to_string(),
        key: key.to_string(),
        expires_at,
        signature,
    })
}

/// يتحقق من رابط `S3` مسبق التوقيع بالترتيب الآمن: التوقيع التشفيري أولًا، ثم النطاق، ثم الانتهاء.
#[allow(clippy::too_many_arguments)]
pub fn verify_presigned_s3_request(
    signer: &SigV4Signer,
    date_scope: &str,
    region: &str,
    req: &PresignedS3Request,
    target_method: &str,
    target_bucket: &str,
    target_object_path: &str,
    now: u64,
) -> Result<(), CloudPrimitivesError> {
    let expected = signer.compute_mac(
        date_scope,
        region,
        &req.method,
        &req.bucket,
        &req.key,
        req.expires_at,
    )?;
    if req.signature != expected {
        return Err(CloudPrimitivesError::InvalidPresignedSignature);
    }
    if req.method != target_method || req.bucket != target_bucket || req.key != target_object_path {
        return Err(CloudPrimitivesError::InvalidPresignedSignature);
    }
    if req.expires_at <= now {
        return Err(CloudPrimitivesError::PresignedExpired {
            expires_at: req.expires_at,
            now,
        });
    }
    Ok(())
}
