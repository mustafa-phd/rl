//! وحدة الدرس 20.8: الطوابير الموثوقة (`Queues`/`DLQ`)، محرّك سير العمل الدائم (`Workflows`/`Saga`)،
//! وتخزين الكائنات (`S3 Object Storage` + توقيع `SigV4` المسبق).

use sha2::{Digest, Sha256};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::Arc;
use thiserror::Error;
use ttl_store::{BoundedTtlStore, MonotonicWatermark, OverflowPolicy};

const DEFAULT_DLQ_CAPACITY: usize = 256;
const DEFAULT_ACKED_KEYS_CAPACITY: usize = 4_096;
const DEFAULT_WORKFLOW_MAX_STEPS: usize = 1_024;
const DEFAULT_WORKFLOW_MAX_COMPENSATED: usize = 1_024;
const DEFAULT_WORKFLOW_MAX_PAYLOAD_BYTES: usize = 64 * 1024;
const DEFAULT_S3_MAX_OBJECTS: usize = 1_024;
const DEFAULT_S3_MAX_VERSIONS: usize = 16;
const DEFAULT_S3_MAX_MULTIPART: usize = 128;
const DEFAULT_S3_MAX_PARTS: usize = 1_000;
const DEFAULT_S3_MAX_PART_BYTES: usize = 5 * 1024 * 1024;
const DEFAULT_S3_MAX_MULTIPART_TOTAL_BYTES: usize = 32 * 1024 * 1024;

/// اسم دلو `S3` مخزَّن على المكدس (حتى 64 بايت) بصفر تخصيص على الكومة للاستخدام في مسارات الخطأ.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InlineBucketName {
    buf: [u8; 64],
    len: u8,
}

impl InlineBucketName {
    pub fn from_str_truncated(name: &str) -> Self {
        let mut buf = [0u8; 64];
        let copy_len = name.floor_char_boundary(name.len().min(buf.len()));
        buf[..copy_len].copy_from_slice(&name.as_bytes()[..copy_len]);
        Self {
            buf,
            len: copy_len as u8,
        }
    }

    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf[..usize::from(self.len)]).unwrap_or("")
    }
}

impl fmt::Debug for InlineBucketName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Display for InlineBucketName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// أخطاء الطوابير وسير العمل وتخزين الكائنات `S3`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum CloudPrimitivesError {
    #[error("message {msg_id} not leased, stale lease token, or lease expired")]
    InvalidLease { msg_id: u64 },
    #[error("queue capacity ({capacity}) reached (backpressure)")]
    QueueFull { capacity: usize },
    #[error("workflow step limit ({max_steps}) exceeded")]
    WorkflowStepLimitExceeded { max_steps: usize },
    #[error("workflow step payload ({size} B) exceeds limit ({max_bytes} B)")]
    WorkflowPayloadTooLarge { size: usize, max_bytes: usize },
    #[error("workflow step action failed: {detail}")]
    WorkflowActionFailed { detail: &'static str },
    #[error("S3 bucket '{bucket}' blocks public access")]
    PublicAccessBlocked { bucket: InlineBucketName },
    #[error("S3 bucket capacity ({max_entries}) exceeded")]
    BucketCapacityExceeded { max_entries: usize },
    #[error("S3 multipart upload {upload_id} missing or has invalid part order")]
    InvalidMultipartUpload { upload_id: u64 },
    #[error("S3 multipart part size ({size} B) exceeds limit ({max_bytes} B)")]
    MultipartPartTooLarge { size: usize, max_bytes: usize },
    #[error("S3 multipart total size ({size} B) exceeds limit ({max_bytes} B)")]
    MultipartTotalTooLarge { size: usize, max_bytes: usize },
    #[error("S3 content SHA-256 digest mismatch")]
    ContentDigestMismatch,
    #[error("S3 SigV4 input contains forbidden CR/LF/NUL control characters")]
    InvalidSigV4Input,
    #[error("S3 presigned duration ({duration_secs}s) exceeds maximum ({max_secs}s)")]
    PresignedExpirationTooLong { duration_secs: u64, max_secs: u64 },
    #[error("S3 presigned request expired at {expires_at} (now={now})")]
    PresignedExpired { expires_at: u64, now: u64 },
    #[error("S3 presigned SigV4 signature verification failed")]
    InvalidPresignedSignature,
}

/// رسالة داخل الطابور الدائم مع رمز إيجار رتيب (`lease_token`) للحماية من التنازع.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueMessage {
    pub id: u64,
    pub idempotency_key: Arc<str>,
    pub payload: Vec<u8>,
    pub attempts: u32,
    pub visible_at: u64,
    pub lease_token: u64,
}

/// طابور رسائل محدود السعة بمهلة ظهور، رمز إيجار رتيب، `DLQ` محدود، وسجل `acked_keys`.
#[derive(Debug, Clone)]
pub struct EdgeQueue {
    capacity: usize,
    max_attempts: u32,
    visibility_timeout: u64,
    dlq_capacity: usize,
    next_id: u64,
    next_lease_token: u64,
    ack_seq: u64,
    clock: MonotonicWatermark,
    messages: HashMap<u64, QueueMessage>,
    ready_heap: BinaryHeap<Reverse<(u64, u64)>>,
    dlq: VecDeque<QueueMessage>,
    idempotency_index: HashSet<Arc<str>>,
    acked_keys: BoundedTtlStore<Arc<str>, ()>,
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
            next_lease_token: 0,
            ack_seq: 0,
            clock: MonotonicWatermark::new(),
            messages: HashMap::new(),
            ready_heap: BinaryHeap::new(),
            dlq: VecDeque::new(),
            idempotency_index: HashSet::new(),
            acked_keys: BoundedTtlStore::new(max_acked_keys.max(1), OverflowPolicy::EvictSoonest),
        }
    }

    fn push_dlq(&mut self, msg: QueueMessage) {
        if self.dlq.len() >= self.dlq_capacity
            && let Some(evicted) = self.dlq.pop_front()
        {
            self.idempotency_index.remove(&evicted.idempotency_key);
        }
        self.dlq.push_back(msg);
    }

    /// يُدرج رسالة جديدة مع منع التكرار عبر الرسائل النشطة والمُقرّة وطابور `DLQ`.
    pub fn enqueue(
        &mut self,
        idempotency_key: &str,
        payload: Vec<u8>,
        now: u64,
    ) -> Result<Option<u64>, CloudPrimitivesError> {
        if self.acked_keys.get(idempotency_key).is_some()
            || self.idempotency_index.contains(idempotency_key)
        {
            return Ok(None);
        }
        if self.messages.len() >= self.capacity {
            return Err(CloudPrimitivesError::QueueFull {
                capacity: self.capacity,
            });
        }
        let visible_at = self.clock.current().map_or(now, |wm| wm.max(now));
        let id = self.next_id;
        self.next_id += 1;
        let shared_key: Arc<str> = Arc::from(idempotency_key);
        self.idempotency_index.insert(Arc::clone(&shared_key));
        self.messages.insert(
            id,
            QueueMessage {
                id,
                idempotency_key: shared_key,
                payload,
                attempts: 0,
                visible_at,
                lease_token: 0,
            },
        );
        self.ready_heap.push(Reverse((visible_at, id)));
        Ok(Some(id))
    }

    fn validate(&mut self, id: u64, tok: u64, now: u64) -> Result<u64, CloudPrimitivesError> {
        let eff = self.clock.current().map_or(now, |wm| wm.max(now));
        let ok = self.messages.get(&id).is_some_and(|m| {
            m.attempts > 0 && tok != 0 && m.lease_token == tok && eff < m.visible_at
        });
        ok.then(|| self.clock.observe(now))
            .ok_or(CloudPrimitivesError::InvalidLease { msg_id: id })
    }

    /// يستأجر أول رسالة مرئية برمز إيجار رتيب جديد، أو ينقلها إلى `DLQ` عند استنفاد `max_attempts`.
    pub fn lease_next(&mut self, now: u64) -> Option<&QueueMessage> {
        let now = self.clock.observe(now);
        let mut leased_id = None;
        while let Some(&Reverse((vis, id))) = self.ready_heap.peek() {
            if vis > now {
                break;
            }
            self.ready_heap.pop();
            let Some(msg) = self.messages.get_mut(&id).filter(|m| m.visible_at == vis) else {
                continue;
            };
            if msg.attempts >= self.max_attempts {
                if let Some(poison) = self.messages.remove(&id) {
                    self.push_dlq(poison);
                }
                continue;
            }
            self.next_lease_token = self.next_lease_token.wrapping_add(1).max(1);
            msg.attempts += 1;
            msg.lease_token = self.next_lease_token;
            msg.visible_at = now.saturating_add(self.visibility_timeout);
            self.ready_heap.push(Reverse((msg.visible_at, id)));
            leased_id = Some(id);
            break;
        }
        if self.ready_heap.len() > self.capacity.saturating_mul(4) {
            self.ready_heap.retain(|&Reverse((vis, id))| {
                self.messages.get(&id).is_some_and(|m| m.visible_at == vis)
            });
        }
        leased_id.and_then(|id| self.messages.get(&id))
    }

    /// يُقرّ معالجة رسالة فقط إذا كان الإيجار نشطًا، ورمز الإيجار مطابقًا، ولم تنتهِ مهلة الظهور.
    pub fn ack(
        &mut self,
        msg_id: u64,
        lease_token: u64,
        now: u64,
    ) -> Result<(), CloudPrimitivesError> {
        self.validate(msg_id, lease_token, now)?;
        if let Some(msg) = self.messages.remove(&msg_id) {
            self.idempotency_index.remove(&msg.idempotency_key);
            self.ack_seq = self.ack_seq.saturating_add(1);
            let _ = self
                .acked_keys
                .insert(msg.idempotency_key, (), self.ack_seq, 0);
        }
        Ok(())
    }

    /// يرفض رسالة مستأجرة بعد التحقق من رمز الإيجار النشط وعدم انتهاء مهلة الظهور.
    pub fn nack(
        &mut self,
        msg_id: u64,
        lease_token: u64,
        now: u64,
    ) -> Result<bool, CloudPrimitivesError> {
        let now = self.validate(msg_id, lease_token, now)?;
        if self
            .messages
            .get(&msg_id)
            .is_some_and(|m| m.attempts >= self.max_attempts)
        {
            if let Some(poison) = self.messages.remove(&msg_id) {
                self.push_dlq(poison);
            }
            return Ok(true);
        }
        if let Some(m) = self.messages.get_mut(&msg_id) {
            m.visible_at = now;
            m.lease_token = 0;
            self.ready_heap.push(Reverse((now, msg_id)));
        }
        Ok(false)
    }

    pub fn dlq(&self) -> &VecDeque<QueueMessage> {
        &self.dlq
    }

    pub fn acked_keys_len(&self) -> usize {
        self.acked_keys.len()
    }

    pub fn idempotency_index_len(&self) -> usize {
        self.idempotency_index.len()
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

/// حدود الموارد الصارمة لمحرّك سير العمل الدائم (`WorkflowEngine`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkflowLimits {
    max_steps: usize,
    max_compensated_history: usize,
    max_payload_bytes: usize,
}

impl WorkflowLimits {
    pub fn new(max_steps: usize, max_compensated_history: usize, max_payload_bytes: usize) -> Self {
        Self {
            max_steps: max_steps.max(1),
            max_compensated_history: max_compensated_history.max(1),
            max_payload_bytes: max_payload_bytes.max(1),
        }
    }

    pub const fn max_steps(&self) -> usize {
        self.max_steps
    }
    pub const fn max_compensated_history(&self) -> usize {
        self.max_compensated_history
    }
    pub const fn max_payload_bytes(&self) -> usize {
        self.max_payload_bytes
    }
}

impl Default for WorkflowLimits {
    fn default() -> Self {
        Self {
            max_steps: DEFAULT_WORKFLOW_MAX_STEPS,
            max_compensated_history: DEFAULT_WORKFLOW_MAX_COMPENSATED,
            max_payload_bytes: DEFAULT_WORKFLOW_MAX_PAYLOAD_BYTES,
        }
    }
}

/// نتيجة خطوة مخزّنة في سجل سير العمل الدائم.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowStepRecord {
    pub step_key: Arc<str>,
    pub output: Arc<str>,
    pub compensation_action: String,
}

/// محرّك سير عمل محدود الموارد يتيح إعادة التشغيل الحتمية (`Deterministic Replay`) وتعويض `Saga`.
#[derive(Debug, Clone)]
pub struct WorkflowEngine {
    limits: WorkflowLimits,
    completed: BTreeMap<Arc<str>, WorkflowStepRecord>,
    order: Vec<Arc<str>>,
    compensated: Vec<String>,
}

impl Default for WorkflowEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl WorkflowEngine {
    pub fn new() -> Self {
        Self::with_limits(WorkflowLimits::default())
    }

    pub fn with_limits(limits: WorkflowLimits) -> Self {
        Self {
            limits: WorkflowLimits {
                max_steps: limits.max_steps.max(1),
                max_compensated_history: limits.max_compensated_history.max(1),
                max_payload_bytes: limits.max_payload_bytes.max(1),
            },
            completed: BTreeMap::new(),
            order: Vec::new(),
            compensated: Vec::new(),
        }
    }

    pub const fn limits(&self) -> WorkflowLimits {
        self.limits
    }

    /// ينفّذ خطوة بمفتاح عدم تكرار مع فرض `WorkflowLimits`؛ عند الإعادة يعيد النتيجة المخزّنة بصفر تخصيص.
    pub fn run_step<F>(
        &mut self,
        step_key: &str,
        compensation_action: &str,
        action: F,
    ) -> Result<Arc<str>, CloudPrimitivesError>
    where
        F: FnOnce() -> Result<String, &'static str>,
    {
        if let Some(existing) = self.completed.get(step_key) {
            return Ok(Arc::clone(&existing.output));
        }
        if self.completed.len() >= self.limits.max_steps
            || self.order.len() >= self.limits.max_steps
        {
            return Err(CloudPrimitivesError::WorkflowStepLimitExceeded {
                max_steps: self.limits.max_steps,
            });
        }
        let max_bytes = self.limits.max_payload_bytes;
        let check_budget = |size: usize| {
            (size <= max_bytes)
                .then_some(())
                .ok_or(CloudPrimitivesError::WorkflowPayloadTooLarge { size, max_bytes })
        };
        let metadata_bytes = step_key.len().saturating_add(compensation_action.len());
        check_budget(metadata_bytes)?;
        let raw_output =
            action().map_err(|detail| CloudPrimitivesError::WorkflowActionFailed { detail })?;
        check_budget(metadata_bytes.saturating_add(raw_output.len()))?;
        let output: Arc<str> = Arc::from(raw_output);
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

    /// يُنفّذ إجراءات التعويض (`Saga Compensation`) بالترتيب العكسي مع تقييد السجل بـ `max_compensated_history`.
    pub fn compensate_all(&mut self) -> &[String] {
        let mut added = 0usize;
        while let Some(step_key) = self.order.pop() {
            if let Some(rec) = self.completed.remove(&step_key) {
                self.compensated.push(rec.compensation_action);
                added += 1;
            }
        }
        if self.compensated.len() > self.limits.max_compensated_history {
            let excess = self.compensated.len() - self.limits.max_compensated_history;
            self.compensated.drain(..excess);
        }
        let start = self.compensated.len().saturating_sub(added);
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

/// يحسب بصمة `SHA-256` سداسية عشرية داخل مخزن مكدس `[u8; 64]` بصفر تخصيص على الكومة.
pub(crate) fn sha256_hex_bytes(data: &[u8]) -> [u8; 64] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 64];
    for (i, &b) in Sha256::digest(data).iter().enumerate() {
        out[i * 2] = HEX[usize::from(b >> 4)];
        out[i * 2 + 1] = HEX[usize::from(b & 0x0F)];
    }
    out
}

/// يحسب بصمة `SHA-256` سداسية عشرية لسلامة محتوى كائن `S3`.
pub fn sha256_hex(data: &[u8]) -> String {
    String::from_utf8(sha256_hex_bytes(data).to_vec()).unwrap_or_default()
}

#[derive(Debug, Clone)]
struct S3ObjectBucketEntry {
    key: Arc<str>,
    versions: VecDeque<S3ObjectVersion>,
}

#[derive(Debug, Clone)]
struct MultipartUpload {
    key: String,
    parts: BTreeMap<u16, Vec<u8>>,
    total_bytes: usize,
}

/// مخزن كائنات `S3` محدود السعة عبر `BoundedTtlStore` مع سقوف بايتات لكل جزء وللرفع المتعدد الأجزاء.
#[derive(Debug, Clone)]
pub struct S3BucketStore {
    bucket_name: InlineBucketName,
    public_access_blocked: bool,
    next_version: u64,
    next_upload_id: u64,
    max_versions_per_key: usize,
    max_parts_per_upload: usize,
    max_part_bytes: usize,
    max_multipart_total_bytes: usize,
    objects: BoundedTtlStore<String, S3ObjectBucketEntry>,
    multipart: BoundedTtlStore<u64, MultipartUpload>,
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
        Self::with_byte_limits(
            bucket_name,
            public_access_blocked,
            max_objects,
            max_versions_per_key,
            max_multipart_uploads,
            max_parts_per_upload,
            DEFAULT_S3_MAX_PART_BYTES,
            DEFAULT_S3_MAX_MULTIPART_TOTAL_BYTES,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_byte_limits(
        bucket_name: &str,
        public_access_blocked: bool,
        max_objects: usize,
        max_versions_per_key: usize,
        max_multipart_uploads: usize,
        max_parts_per_upload: usize,
        max_part_bytes: usize,
        max_multipart_total_bytes: usize,
    ) -> Self {
        Self {
            bucket_name: InlineBucketName::from_str_truncated(bucket_name),
            public_access_blocked,
            next_version: 1,
            next_upload_id: 1,
            max_versions_per_key: max_versions_per_key.max(1),
            max_parts_per_upload: max_parts_per_upload.max(1),
            max_part_bytes: max_part_bytes.max(1),
            max_multipart_total_bytes: max_multipart_total_bytes.max(1),
            objects: BoundedTtlStore::new(max_objects.max(1), OverflowPolicy::RejectOnFull),
            multipart: BoundedTtlStore::new(
                max_multipart_uploads.max(1),
                OverflowPolicy::RejectOnFull,
            ),
        }
    }

    pub fn multipart_count(&self) -> usize {
        self.multipart.len()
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
        self.objects.get(key).and_then(|e| e.versions.back())
    }
}

mod sigv4;
pub use sigv4::{
    MAX_SIGV4_EXPIRES_SECS, PresignedS3Request, S3PresignedEnvelope, SigV4Signer, SigV4State,
    UnsignedS3Request, VerifiedS3Request, sign_presigned_s3_request, verify_presigned_s3_request,
};
