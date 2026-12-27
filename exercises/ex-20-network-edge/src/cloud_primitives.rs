//! تمارين الدرس 20.8: قرار الطابور و`DLQ`، تعويض `Saga`، وحارس صلاحية روابط `S3` المسبقة التوقيع.

/// أخطاء تمارين الطوابير وسير العمل وتخزين الكائنات `S3`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloudDrillError {
    /// انتهت صلاحية رابط `S3` مسبق التوقيع.
    PresignedExpired,
    /// طريقة `HTTP` أو الدلو أو المفتاح لا يطابق الرابط الموقّع.
    ScopeMismatch,
}

impl core::fmt::Display for CloudDrillError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::PresignedExpired => f.write_str("S3 presigned URL has expired"),
            Self::ScopeMismatch => f.write_str("S3 presigned URL method/bucket/key mismatch"),
        }
    }
}

impl core::error::Error for CloudDrillError {}

/// قرار جدولة رسالة في طابور موثوق.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueDisposition {
    /// الرسالة ما زالت مخفية داخل مهلة الظهور (`Visibility Timeout`).
    StillHidden,
    /// استأجر الرسالة للمعالجة.
    LeaseNow,
    /// استنفدت المحاولات ويجب عزلها في طابور الرسائل الميتة (`DLQ`).
    MoveToDlq,
}

/// التمرين 24 (درس 20.8): حدّد مصير رسالة في الطابور بصفر تخصيص:
/// - إذا كان `visible_at > now` أعد `QueueDisposition::StillHidden`.
/// - وإلا إذا كان `attempts >= max_attempts` أعد `QueueDisposition::MoveToDlq`.
/// - وإلا أعد `QueueDisposition::LeaseNow`.
pub fn decide_queue_disposition(
    _attempts: u32,
    _max_attempts: u32,
    _visible_at: u64,
    _now: u64,
) -> QueueDisposition {
    todo!("حدّد مصير رسالة الطابور بين الإخفاء والاستئجار والعزل في DLQ")
}

/// التمرين 25 (درس 20.8): ابنِ خطة تعويض `Saga` للخطوات المكتملة قبل الفشل:
/// - أعد متجهًا بأسماء إجراءات التعويض بالترتيب العكسي لـ `completed_compensations`.
pub fn build_saga_compensation_plan(_completed_compensations: &[&str]) -> Vec<String> {
    todo!("أعد إجراءات تعويض Saga بالترتيب العكسي")
}

/// التمرين 26 (درس 20.8): تحقّق من نطاق وصلاحية رابط `S3` مسبق التوقيع بصفر تخصيص:
/// - إذا كان `expires_at <= now` أعد `Err(CloudDrillError::PresignedExpired)`.
/// - إذا لم يتطابق `signed_method == req_method` أو `signed_bucket == req_bucket`
///   أو `signed_key == req_key` أعد `Err(CloudDrillError::ScopeMismatch)`.
/// - وإلا أعد `Ok(())`.
#[allow(clippy::too_many_arguments)]
pub fn check_s3_presigned_scope(
    _signed_method: &str,
    _signed_bucket: &str,
    _signed_key: &str,
    _expires_at: u64,
    _req_method: &str,
    _req_bucket: &str,
    _req_key: &str,
    _now: u64,
) -> Result<(), CloudDrillError> {
    todo!("تحقّق من انتهاء الصلاحية وتطابق النطاق لرابط S3 مسبق التوقيع")
}

#[cfg(test)]
#[path = "cloud_primitives_tests.rs"]
mod tests;
