//! وحدة الدرس 20.8: الطوابير الموثوقة (`Queues`/`DLQ`)، محرّك سير العمل الدائم (`Workflows`/`Saga`)،
//! وتخزين الكائنات (`S3 Object Storage` + توقيع `SigV4` المسبق).

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::Arc;
use thiserror::Error;
use ttl_store::{
    BoundedTtlStore, CheckedMonotonicCounter, FutureDeadline, MonotonicWatermark, OverflowPolicy,
};

const DEFAULT_DLQ_CAPACITY: usize = 256;
const DEFAULT_ACKED_KEYS_CAPACITY: usize = 4_096;
const DEFAULT_QUEUE_MAX_PAYLOAD_BYTES: usize = 64 * 1024;
const DEFAULT_QUEUE_MAX_KEY_BYTES: usize = 256;
const DEFAULT_WORKFLOW_MAX_STEPS: usize = 1_024;
const DEFAULT_WORKFLOW_MAX_COMPENSATED: usize = 1_024;
const DEFAULT_WORKFLOW_MAX_PAYLOAD_BYTES: usize = 64 * 1024;
const DEFAULT_S3_MAX_OBJECTS: usize = 1_024;
const DEFAULT_S3_MAX_VERSIONS: usize = 16;
const DEFAULT_S3_MAX_MULTIPART: usize = 128;
const DEFAULT_S3_MAX_PARTS: usize = 1_000;
const DEFAULT_S3_MAX_PART_BYTES: usize = 5 * 1024 * 1024;
const DEFAULT_S3_MAX_MULTIPART_TOTAL_BYTES: usize = 32 * 1024 * 1024;
const DEFAULT_S3_MAX_OBJECT_BYTES: usize = 32 * 1024 * 1024;
const DEFAULT_S3_MAX_TOTAL_BYTES: usize = 128 * 1024 * 1024;

/// اسم دلو `S3` مخزَّن على المكدس (حتى 64 بايت) بصفر تخصيص على الكومة للاستخدام في مسارات الخطأ.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InlineBucketName {
    buf: [u8; 64],
    len: u8,
}

impl InlineBucketName {
    pub fn from_str_truncated(name: &str) -> Self {
        let mut buf = [0u8; 64];
        let len = name.floor_char_boundary(name.len().min(buf.len()));
        buf[..len].copy_from_slice(&name.as_bytes()[..len]);
        Self {
            buf,
            len: len as u8,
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
    #[error("queue payload ({size} B) exceeds limit ({max_bytes} B)")]
    QueuePayloadTooLarge { size: usize, max_bytes: usize },
    #[error("queue idempotency key ({size} B) exceeds limit ({max_bytes} B)")]
    QueueIdempotencyKeyTooLarge { size: usize, max_bytes: usize },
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
    #[error("S3 object size ({size} B) exceeds per-object limit ({max_bytes} B)")]
    ObjectTooLarge { size: usize, max_bytes: usize },
    #[error("S3 bucket total size ({size} B) exceeds byte limit ({max_bytes} B)")]
    BucketByteLimitExceeded { size: usize, max_bytes: usize },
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
    #[error("clock timestamp or deadline overflowed u64::MAX")]
    ClockOverflow,
}

/// رسالة داخل الطابور الدائم دون كشف رمز الإيجار الداخلي للعملاء.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueMessage {
    pub id: u64,
    pub idempotency_key: Arc<str>,
    pub payload: Vec<u8>,
    pub attempts: u32,
    pub visible_at: u64,
}

/// مقبض إيجار خطّي أحادي الاستخدام (`Affine Handle`) يحمل معرّف الرسالة ورمز الإيجار داخليًا.
/// لا يشتق `Copy` ولا `Clone`، ويُستهلك بالملكية في [`EdgeQueue::ack`] و[`EdgeQueue::nack`]
/// لمنع الإقرار المكرر أو التزوير وقت الترجمة.
///
/// ```compile_fail,E0382
/// use level_20_network_edge::cloud_primitives::EdgeQueue;
///
/// let mut queue = EdgeQueue::new(4, 2, 10);
/// queue.enqueue("order-1", b"pay".to_vec(), 0).unwrap();
/// let lease = queue.lease_next(0).unwrap();
/// queue.ack(lease, 1).unwrap();
/// // ❌ لا يُترجم: استُهلك مقبض الإيجار في الإقرار الأول ولا يمكن إقراره مرتين
/// let _ = queue.ack(lease, 2);
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct QueueLease {
    msg_id: u64,
    lease_token: u64,
}

impl QueueLease {
    /// يعيد معرّف الرسالة المرتبطة بهذا الإيجار (للقراءة فقط).
    pub const fn msg_id(&self) -> u64 {
        self.msg_id
    }
}

#[derive(Debug, Clone)]
struct StoredQueueEntry {
    message: QueueMessage,
    lease_token: u64,
}

/// طابور رسائل محدود السعة بمهلة ظهور، مقبض إيجار أحادي الاستخدام، `DLQ` محدود، وسجل `acked_keys`.
#[derive(Debug, Clone)]
pub struct EdgeQueue {
    capacity: usize,
    max_attempts: u32,
    visibility_timeout: u64,
    dlq_capacity: usize,
    max_payload_bytes: usize,
    max_idempotency_key_bytes: usize,
    next_id: CheckedMonotonicCounter,
    next_lease_token: CheckedMonotonicCounter,
    ack_seq: CheckedMonotonicCounter,
    clock: MonotonicWatermark,
    messages: HashMap<u64, StoredQueueEntry>,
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
            max_payload_bytes: DEFAULT_QUEUE_MAX_PAYLOAD_BYTES,
            max_idempotency_key_bytes: DEFAULT_QUEUE_MAX_KEY_BYTES,
            next_id: CheckedMonotonicCounter::new(1),
            next_lease_token: CheckedMonotonicCounter::new(1),
            ack_seq: CheckedMonotonicCounter::new(1),
            clock: MonotonicWatermark::new(),
            messages: HashMap::new(),
            ready_heap: BinaryHeap::new(),
            dlq: VecDeque::new(),
            idempotency_index: HashSet::new(),
            acked_keys: BoundedTtlStore::new(max_acked_keys.max(1), OverflowPolicy::EvictSoonest),
        }
    }

    pub fn with_max_payload_bytes(mut self, max_bytes: usize) -> Self {
        self.max_payload_bytes = max_bytes.max(1);
        self
    }
    pub fn with_max_idempotency_key_bytes(mut self, max_bytes: usize) -> Self {
        self.max_idempotency_key_bytes = max_bytes.max(1);
        self
    }
    pub fn len(&self) -> usize {
        self.messages.len()
    }
    pub fn is_empty(&self) -> bool {
        self.messages.is_empty()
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
        if idempotency_key.len() > self.max_idempotency_key_bytes {
            return Err(CloudPrimitivesError::QueueIdempotencyKeyTooLarge {
                size: idempotency_key.len(),
                max_bytes: self.max_idempotency_key_bytes,
            });
        }
        if payload.len() > self.max_payload_bytes {
            return Err(CloudPrimitivesError::QueuePayloadTooLarge {
                size: payload.len(),
                max_bytes: self.max_payload_bytes,
            });
        }
        let visible_at = self.clock.effective_now(now);
        FutureDeadline::after(visible_at, self.visibility_timeout)
            .ok_or(CloudPrimitivesError::ClockOverflow)?;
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
        let id = self
            .next_id
            .try_next()
            .map_err(|_| CloudPrimitivesError::ClockOverflow)?;
        if self.clock.current().is_some() {
            self.clock.observe(now);
        }
        let shared_key: Arc<str> = Arc::from(idempotency_key);
        self.idempotency_index.insert(Arc::clone(&shared_key));
        self.messages.insert(
            id,
            StoredQueueEntry {
                message: QueueMessage {
                    id,
                    idempotency_key: shared_key,
                    payload,
                    attempts: 0,
                    visible_at,
                },
                lease_token: 0,
            },
        );
        self.ready_heap.push(Reverse((visible_at, id)));
        Ok(Some(id))
    }

    fn is_active_lease_entry(e: &StoredQueueEntry, l: &QueueLease) -> bool {
        e.message.attempts > 0 && l.lease_token != 0 && e.lease_token == l.lease_token
    }
    /// يعيد مرجعًا للرسالة النشطة المرتبطة بمقبض الإيجار دون نقله.
    pub fn leased_message(&self, lease: &QueueLease) -> Option<&QueueMessage> {
        let entry = self.messages.get(&lease.msg_id)?;
        let active = Self::is_active_lease_entry(entry, lease)
            && self
                .clock
                .current()
                .is_none_or(|wm| wm < entry.message.visible_at);
        active.then_some(&entry.message)
    }
    fn ensure_active_lease(
        &mut self,
        l: &QueueLease,
        now: u64,
    ) -> Result<(), CloudPrimitivesError> {
        let eff = self.clock.effective_now(now);
        let ok = self
            .messages
            .get(&l.msg_id)
            .is_some_and(|e| Self::is_active_lease_entry(e, l) && eff < e.message.visible_at);
        ok.then_some(())
            .ok_or(CloudPrimitivesError::InvalidLease { msg_id: l.msg_id })
    }

    /// يستأجر أول رسالة مرئية ويعيد مقبض إيجار أحادي الاستخدام ([`QueueLease`])، أو يرفض بفشل مغلق
    /// ([`CloudPrimitivesError::ClockOverflow`]) عند فيضان المهلة أو استنفاد رموز الإيجار دون تعديل الحالة.
    pub fn try_lease_next(&mut self, now: u64) -> Result<Option<QueueLease>, CloudPrimitivesError> {
        let effective_now = self.clock.effective_now(now);
        let deadline = FutureDeadline::after(effective_now, self.visibility_timeout)
            .ok_or(CloudPrimitivesError::ClockOverflow)?;
        self.next_lease_token
            .try_peek_next()
            .map_err(|_| CloudPrimitivesError::ClockOverflow)?;
        let now = self.clock.observe(now);
        let mut lease = None;
        while let Some(&Reverse((vis, id))) = self.ready_heap.peek() {
            if vis > now {
                break;
            }
            self.ready_heap.pop();
            let Some(entry) = self
                .messages
                .get_mut(&id)
                .filter(|entry| entry.message.visible_at == vis)
            else {
                continue;
            };
            if entry.message.attempts >= self.max_attempts {
                if let Some(poison) = self.messages.remove(&id) {
                    self.push_dlq(poison.message);
                }
                continue;
            }
            let lease_token = self
                .next_lease_token
                .try_next()
                .map_err(|_| CloudPrimitivesError::ClockOverflow)?;
            entry.message.attempts += 1;
            entry.lease_token = lease_token;
            entry.message.visible_at = deadline.as_unix();
            self.ready_heap
                .push(Reverse((entry.message.visible_at, id)));
            lease = Some(QueueLease {
                msg_id: id,
                lease_token,
            });
            break;
        }
        if self.ready_heap.len() > self.capacity.saturating_mul(4) {
            self.ready_heap.retain(|&Reverse((vis, id))| {
                self.messages
                    .get(&id)
                    .is_some_and(|entry| entry.message.visible_at == vis)
            });
        }
        Ok(lease)
    }

    /// يستأجر أول رسالة مرئية ويعيد مقبض إيجار أحادي الاستخدام ([`QueueLease`])، أو ينقلها إلى `DLQ`.
    pub fn lease_next(&mut self, now: u64) -> Option<QueueLease> {
        self.try_lease_next(now).ok().flatten()
    }

    /// يُقرّ معالجة رسالة باستهلاك مقبض الإيجار بالملكية فقط إذا كان نشطًا ولم تنتهِ مهلة الظهور.
    pub fn ack(&mut self, lease: QueueLease, now: u64) -> Result<(), CloudPrimitivesError> {
        self.ensure_active_lease(&lease, now)?;
        let seq = self
            .ack_seq
            .try_next()
            .map_err(|_| CloudPrimitivesError::ClockOverflow)?;
        self.clock.observe(now);
        if let Some(entry) = self.messages.remove(&lease.msg_id) {
            self.idempotency_index
                .remove(&entry.message.idempotency_key);
            let _ = self
                .acked_keys
                .insert(entry.message.idempotency_key, (), seq, 0);
        }
        Ok(())
    }

    /// يرفض رسالة مستأجرة باستهلاك مقبض الإيجار بالملكية بعد التحقق من نشاط الإيجار وعدم انتهاء مهلة الظهور.
    pub fn nack(&mut self, lease: QueueLease, now: u64) -> Result<bool, CloudPrimitivesError> {
        self.ensure_active_lease(&lease, now)?;
        let now = self.clock.observe(now);
        if self
            .messages
            .get(&lease.msg_id)
            .is_some_and(|e| e.message.attempts >= self.max_attempts)
        {
            if let Some(poison) = self.messages.remove(&lease.msg_id) {
                self.push_dlq(poison.message);
            }
            return Ok(true);
        }
        if let Some(entry) = self.messages.get_mut(&lease.msg_id) {
            entry.message.visible_at = now;
            entry.lease_token = 0;
            self.ready_heap.push(Reverse((now, lease.msg_id)));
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
        Self::new(
            DEFAULT_WORKFLOW_MAX_STEPS,
            DEFAULT_WORKFLOW_MAX_COMPENSATED,
            DEFAULT_WORKFLOW_MAX_PAYLOAD_BYTES,
        )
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
            limits: WorkflowLimits::new(
                limits.max_steps,
                limits.max_compensated_history,
                limits.max_payload_bytes,
            ),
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

pub use token_primitives::sha256_hex;
/// يحسب بصمة `SHA-256` سداسية عشرية لسلامة محتوى كائن `S3`.
pub(crate) use token_primitives::sha256_hex_bytes;

mod multipart;
pub use multipart::{MultipartUploadGuard, S3BucketStore, S3ObjectVersion};

mod sigv4;
pub use sigv4::{
    MAX_SIGNED_HEADERS, MAX_SIGNED_HEADERS_BYTES, MAX_SIGV4_EXPIRES_SECS, PresignedS3Request,
    S3PresignedEnvelope, SigV4Signer, SigV4State, UnsignedS3Request, VerifiedS3Request,
    canonicalize_signed_headers_into, sign_presigned_s3_request, sign_presigned_s3_signature_into,
    verify_presigned_s3_request,
};
