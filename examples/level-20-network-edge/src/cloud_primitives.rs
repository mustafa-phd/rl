//! وحدة الدرس 20.8: الطوابير الموثوقة (`Queues`/`DLQ`)، محرّك سير العمل الدائم (`Workflows`/`Saga`)،
//! وتخزين الكائنات (`S3 Object Storage` + توقيع `SigV4` المسبق).

use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use thiserror::Error;
use ttl_store::{BoundedTtlStore, OverflowPolicy};

const DEFAULT_DLQ_CAPACITY: usize = 256;
const DEFAULT_ACKED_KEYS_CAPACITY: usize = 4_096;
const DEFAULT_WORKFLOW_MAX_STEPS: usize = 1_024;
const DEFAULT_WORKFLOW_MAX_COMPENSATED: usize = 1_024;
const DEFAULT_WORKFLOW_MAX_PAYLOAD_BYTES: usize = 64 * 1024;

/// أخطاء الطوابير وسير العمل وتخزين الكائنات `S3`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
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
    PublicAccessBlocked { bucket: Arc<str> },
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
    pub idempotency_key: String,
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
            next_lease_token: 0,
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

    /// يُدرج رسالة جديدة مع منع التكرار عبر الرسائل النشطة والمُقرّة وطابور `DLQ`.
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
            || self
                .dlq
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
            lease_token: 0,
        });
        Ok(Some(id))
    }

    /// يستأجر أول رسالة مرئية برمز إيجار رتيب جديد، أو ينقلها إلى `DLQ` عند استنفاد `max_attempts`.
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
                self.next_lease_token = self.next_lease_token.wrapping_add(1).max(1);
                let msg = &mut self.ready[idx];
                msg.attempts += 1;
                msg.lease_token = self.next_lease_token;
                msg.visible_at = now.saturating_add(self.visibility_timeout);
                break idx;
            }
            idx += 1;
        };
        self.ready.get(leased_idx)
    }

    /// يُقرّ معالجة رسالة فقط إذا كان الإيجار نشطًا، ورمز الإيجار مطابقًا، ولم تنتهِ مهلة الظهور.
    pub fn ack(
        &mut self,
        msg_id: u64,
        lease_token: u64,
        now: u64,
    ) -> Result<(), CloudPrimitivesError> {
        let Some(pos) = self.ready.iter().position(|m| m.id == msg_id) else {
            return Err(CloudPrimitivesError::InvalidLease { msg_id });
        };
        let m = &self.ready[pos];
        if m.attempts == 0
            || lease_token == 0
            || m.lease_token != lease_token
            || now >= m.visible_at
        {
            return Err(CloudPrimitivesError::InvalidLease { msg_id });
        }
        let msg = self.ready.remove(pos);
        self.ack_seq = self.ack_seq.saturating_add(1);
        let _ = self
            .acked_keys
            .insert(msg.idempotency_key, (), self.ack_seq, 0);
        Ok(())
    }

    /// يرفض رسالة مستأجرة بعد التحقق من رمز الإيجار النشط وعدم انتهاء مهلة الظهور.
    pub fn nack(
        &mut self,
        msg_id: u64,
        lease_token: u64,
        now: u64,
    ) -> Result<bool, CloudPrimitivesError> {
        let Some(pos) = self.ready.iter().position(|m| m.id == msg_id) else {
            return Err(CloudPrimitivesError::InvalidLease { msg_id });
        };
        let m = &self.ready[pos];
        if m.attempts == 0
            || lease_token == 0
            || m.lease_token != lease_token
            || now >= m.visible_at
        {
            return Err(CloudPrimitivesError::InvalidLease { msg_id });
        }
        if self.ready[pos].attempts >= self.max_attempts {
            let poison = self.ready.remove(pos);
            self.push_dlq(poison);
            return Ok(true);
        }
        self.ready[pos].visible_at = now;
        self.ready[pos].lease_token = 0;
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

/// حدود الموارد الصارمة لمحرّك سير العمل الدائم (`WorkflowEngine`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkflowLimits {
    pub max_steps: usize,
    pub max_compensated_history: usize,
    pub max_payload_bytes: usize,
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
        let raw_output =
            action().map_err(|detail| CloudPrimitivesError::WorkflowActionFailed { detail })?;
        if raw_output.len() > self.limits.max_payload_bytes {
            return Err(CloudPrimitivesError::WorkflowPayloadTooLarge {
                size: raw_output.len(),
                max_bytes: self.limits.max_payload_bytes,
            });
        }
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

mod s3;
pub use s3::S3BucketStore;

mod sigv4;
pub use sigv4::{
    MAX_SIGV4_EXPIRES_SECS, PresignedS3Request, S3PresignedEnvelope, SigV4Signer, SigV4State,
    UnsignedS3Request, VerifiedS3Request, sign_presigned_s3_request, verify_presigned_s3_request,
};
