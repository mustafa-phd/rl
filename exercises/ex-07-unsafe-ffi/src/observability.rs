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

    /// سجّل حدثًا مهيكَلًا بصيغة JSON صالحة (RFC 8259) مع **حجب** `secret_token` بالكامل.
    ///
    /// العقد المطلوب:
    /// - الصيغة الدقيقة:
    ///   `{"op":"<escaped_op>","req_id":<req_id>,"ok":<ok>,"detail":"<escaped_detail>","secret":"[REDACTED]","secret_len":<len>}`
    /// - يجب تهريب سلاسل `self.op` و`detail` وفق JSON (`\"`، `\\`، `\n`، `\r`، `\t`، وبقية محارف التحكم `< 0x20` بصيغة `\u00XX`)
    ///   لمنع كسر بنية JSON أو حقن سجلات (`Log Injection`).
    /// - يجب أن تكون قيمة `"secret"` دائمًا السلسلة المقتبسة `"[REDACTED]"`، وأن يعرض `"secret_len"` طول `secret_token` بالبايت
    ///   دون طباعة أي حرف من محتواه الخام.
    pub fn record_redacted(&self, ok: bool, detail: &str, secret_token: &str) -> String {
        // مكسور عمدًا في المختبر: يسرّب السر الخام ولا يهرّب المحارف الخاصة في JSON.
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

        assert_eq!(
            log,
            format!(
                "{{\"op\":\"ffi_decode\",\"req_id\":9042,\"ok\":true,\"detail\":\"slice_verified\",\"secret\":\"[REDACTED]\",\"secret_len\":{}}}",
                secret.len()
            )
        );
        assert!(
            !log.contains(secret),
            "ممنوع تسريب قيمة السر الخام في السجلات المهيكلة"
        );

        let err_log = span.record_redacted(false, "auth_failed", "");
        assert_eq!(
            err_log,
            "{\"op\":\"ffi_decode\",\"req_id\":9042,\"ok\":false,\"detail\":\"auth_failed\",\"secret\":\"[REDACTED]\",\"secret_len\":0}"
        );

        // التحقق من صحة تهريب JSON ضد علامات الاقتباس والشرطة المائلة ومحارف التحكم (Log Injection)
        let tricky_span = AuditSpan::new("ffi\"op\\path\x07", 7);
        let tricky_detail = "bad \"quote\" \\ line1\nline2\r\t\x00end";
        let escaped_log = tricky_span.record_redacted(false, tricky_detail, "s3cr3t");
        assert!(
            !escaped_log.contains("s3cr3t"),
            "ممنوع تسريب السر عند وجود محارف خاصة في op/detail"
        );
        assert!(
            !escaped_log.bytes().any(|b| b < 0x20),
            "يجب تهريب جميع محارف التحكم (< 0x20) داخل مخرج JSON"
        );
        assert_eq!(
            escaped_log,
            "{\"op\":\"ffi\\\"op\\\\path\\u0007\",\"req_id\":7,\"ok\":false,\"detail\":\"bad \\\"quote\\\" \\\\ line1\\nline2\\r\\t\\u0000end\",\"secret\":\"[REDACTED]\",\"secret_len\":6}"
        );
    }
}
