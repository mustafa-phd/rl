//! أنواع مظروف `gRPC` وحالاته وحدّ حجم الحمولة الافتراضي.

use super::RpcMqttError;

/// الحد الأقصى الافتراضي لحجم حمولة مظروف `gRPC` (4 ميبيبايت).
pub const MAX_GRPC_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

/// رموز حالة `gRPC` القياسية.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrpcStatus {
    Ok = 0,
    InvalidArgument = 3,
    DeadlineExceeded = 4,
    PermissionDenied = 7,
    Unavailable = 14,
}

/// مظروف طلب `gRPC` مختوم الحقول مع نشر الموعد النهائي (`grpc-timeout`) ومفتاح عدم التكرار.
///
/// يمنع إخفاء الحقول تزوير `service_method` أو `idempotency_key` أو تجاوز سقف الحمولة بعد البناء:
///
/// ```compile_fail,E0451
/// use level_20_network_edge::rpc_mqtt::GrpcEnvelope;
/// let _ = GrpcEnvelope {
///     service_method: String::new(),
///     deadline_ms: 1000,
///     idempotency_key: Some("   ".to_string()),
///     payload: Vec::new(),
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcEnvelope {
    service_method: String,
    deadline_ms: u64,
    idempotency_key: Option<String>,
    payload: Vec<u8>,
}

impl GrpcEnvelope {
    /// ينشئ مظروف `gRPC` بعد التحقق من اسم الطريقة ومفتاح عدم التكرار وحدّ الحمولة الافتراضي.
    pub fn try_new(
        service_method: impl Into<String>,
        deadline_ms: u64,
        idempotency_key: Option<String>,
        payload: Vec<u8>,
    ) -> Result<Self, RpcMqttError> {
        Self::try_new_with_max_payload(
            service_method,
            deadline_ms,
            idempotency_key,
            payload,
            MAX_GRPC_PAYLOAD_BYTES,
        )
    }

    /// ينشئ مظروف `gRPC` بسقف مخصّص لحجم الحمولة بالبايت.
    pub fn try_new_with_max_payload(
        service_method: impl Into<String>,
        deadline_ms: u64,
        idempotency_key: Option<String>,
        payload: Vec<u8>,
        max_payload_bytes: usize,
    ) -> Result<Self, RpcMqttError> {
        let service_method = service_method.into();
        if service_method.trim().is_empty() {
            return Err(RpcMqttError::EmptyServiceMethod);
        }
        if let Some(ref key) = idempotency_key
            && key.trim().is_empty()
        {
            return Err(RpcMqttError::InvalidIdempotencyKey);
        }
        if payload.len() > max_payload_bytes {
            return Err(RpcMqttError::GrpcPayloadTooLarge {
                actual: payload.len(),
                max_bytes: max_payload_bytes,
            });
        }
        Ok(Self {
            service_method,
            deadline_ms,
            idempotency_key,
            payload,
        })
    }

    /// اسم الخدمة والطريقة المستدعاة في `gRPC`.
    pub fn service_method(&self) -> &str {
        &self.service_method
    }

    /// الموعد النهائي للطلب بالميلي ثانية.
    pub const fn deadline_ms(&self) -> u64 {
        self.deadline_ms
    }

    /// مفتاح عدم التكرار المُتحقَّق منه وقت البناء إن وُجد.
    pub fn idempotency_key(&self) -> Option<&str> {
        self.idempotency_key.as_deref()
    }

    /// حمولة `Protobuf` الثنائية للمظروف.
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// يتحقق من الموعد النهائي ويحسب الميزانية المتبقية لنشرها للخدمات الخلفية.
    pub fn remaining_budget_ms(&self, now_ms: u64) -> Result<u64, RpcMqttError> {
        if now_ms >= self.deadline_ms {
            return Err(RpcMqttError::GrpcDeadlineExceeded {
                deadline_ms: self.deadline_ms,
                now_ms,
            });
        }
        Ok(self.deadline_ms - now_ms)
    }

    /// هل يجوز إعادة المحاولة تلقائيًا عند خطأ عابر (`Unavailable`)؟
    ///
    /// يعتمد على ثوابت [`Self::try_new`] التي تضمن أن أي `Some(key)` غير فارغ وخالٍ من الفراغ الخالص.
    pub fn is_safe_to_retry(&self, status: GrpcStatus, now_ms: u64) -> bool {
        status == GrpcStatus::Unavailable
            && self.idempotency_key.is_some()
            && self.remaining_budget_ms(now_ms).is_ok()
    }
}
