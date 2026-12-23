//! تمارين درس 7.5: فحص حدود شرائح FFI ضد الفيضان والتتبع المهيكَل (`AuditSpan`)
//! مع حجب الأسرار لمنع تسريبها في السجلات.

/// اقتطع شريحة فرعية من `buf` تبدأ عند `offset` بطول `len` بحماية كاملة ضد فيضان الجمع.
///
/// العقد المطلوب:
/// - إذا فاض `offset + len` أو خرج النطاق عن حدود `buf`، أعد `None` دون `panic!`.
/// - خلاف ذلك أعد الشريحة الفرعية المرتبطة بعمر `buf`.
#[expect(unused_variables, reason = "غير مستخدم حتى إكمال التمرين")]
pub fn checked_ffi_slice(buf: &[u8], offset: usize, len: usize) -> Option<&[u8]> {
    todo!("تحقق من عدم فيضان النهاية ومن حدود الشريحة")
}

/// سياق تتبع مهيكَل (`Span`) يربط كل حدث باسم العملية ومعرّف الطلب مع حجب الحقول السرية.
pub struct AuditSpan<'a> {
    op: &'a str,
    req_id: u64,
}

impl<'a> AuditSpan<'a> {
    /// أنشئ سياق تتبع جديد باسم العملية `op` ومعرّف الطلب `req_id`.
    pub const fn new(op: &'a str, req_id: u64) -> Self {
        Self { op, req_id }
    }

    /// سجّل حدثًا مهيكَلًا بصيغة JSON مع **حجب** `secret_token` بالكامل.
    ///
    /// الصيغة المطلوبة:
    /// `{"op":"<op>","req_id":<req_id>,"ok":<ok>,"detail":"<detail>","secret":"[REDACTED]","secret_len":<len>}`
    /// حيث `<len>` هو طول `secret_token` بالبايت دون طباعة أي حرف من محتواه.
    pub fn record_redacted(&self, ok: bool, detail: &str, secret_token: &str) -> String {
        // مكسور عمدًا في المختبر: يسرّب السر الخام داخل السجل بدل حجبه.
        format!(
            "{{\"op\":\"{}\",\"req_id\":{},\"ok\":{},\"detail\":\"{}\",\"secret\":\"{}\",\"secret_len\":{}}}",
            self.op,
            self.req_id,
            ok,
            detail,
            secret_token,
            secret_token.len()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_ffi_slice_handles_valid_bounds_and_rejects_overflow() {
        let packet = [0x10u8, 0x20, 0x30, 0x40];
        assert_eq!(checked_ffi_slice(&packet, 1, 2), Some(&[0x20u8, 0x30][..]));
        assert_eq!(checked_ffi_slice(&packet, 4, 0), Some(&[][..]));
        assert_eq!(checked_ffi_slice(&packet, 5, 0), None);
        assert_eq!(checked_ffi_slice(&packet, 3, 2), None);
        assert_eq!(checked_ffi_slice(&packet, usize::MAX, 1), None);
        assert_eq!(checked_ffi_slice(&packet, 1, usize::MAX), None);
        assert_eq!(checked_ffi_slice(&[], 0, 0), Some(&[][..]));
        assert_eq!(checked_ffi_slice(&[], 0, 1), None);
    }

    #[test]
    fn audit_span_records_structured_json_and_redacts_secret() {
        let span = AuditSpan::new("ffi_decode", 9042);
        let secret = "top-secret-api-token-9988";
        let log = span.record_redacted(true, "slice_verified", secret);

        assert!(log.contains("\"op\":\"ffi_decode\""));
        assert!(log.contains("\"req_id\":9042"));
        assert!(log.contains("\"ok\":true"));
        assert!(log.contains("\"detail\":\"slice_verified\""));
        assert!(log.contains("\"secret\":\"[REDACTED]\""));
        assert!(log.contains(&format!("\"secret_len\":{}", secret.len())));
        assert!(
            !log.contains(secret),
            "ممنوع تسريب قيمة السر الخام في السجلات المهيكلة"
        );

        let err_log = span.record_redacted(false, "auth_failed", "");
        assert!(err_log.contains("\"ok\":false"));
        assert!(err_log.contains("\"secret\":\"[REDACTED]\""));
        assert!(err_log.contains("\"secret_len\":0"));
    }
}
