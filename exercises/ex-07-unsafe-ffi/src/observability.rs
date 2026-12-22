//! تمارين درس 7.5: فحص حدود شرائح FFI ضد الفيضان (`checked_add`) والتتبع المهيكَل
//! (`AuditSpan`) مع حجب الأسرار لمنع تسريبها في السجلات.

/// اقتطع شريحة فرعية من `buf` تبدأ عند `offset` بطول `len` بحماية كاملة ضد فيضان الجمع.
///
/// ملاحظة عن مدد الصلاحية (Lifetime Elision):
/// يربط المترجم تلقائيًا مدة صلاحية الشريحة المُعادة بمدة صلاحية `buf` نفسها
/// (`fn checked_ffi_slice<'a>(buf: &'a [u8], ...) -> Option<&'a [u8]>`).
///
/// القواعد المطلوبة:
/// - احسب `let end = offset.checked_add(len)?;` لمنع فيضان `usize::MAX + 1` إلى `0` في وضع `release`.
/// - أعد `buf.get(offset..end)`.
#[allow(unused_variables)]
pub fn checked_ffi_slice(buf: &[u8], offset: usize, len: usize) -> Option<&[u8]> {
    todo!("احسب end عبر offset.checked_add(len)? ثم أعد buf.get(offset..end)")
}

/// سياق تتبع مهيكَل (`Span`) يربط كل حدث باسم العملية ومعرّف الطلب مع حجب الحقول السرية.
///
/// شرح مدة الصلاحية `'a`:
/// يستعير `AuditSpan<'a>` اسم العملية `op: &'a str` دون نسخ `String`، لذا يجب ألا يتجاوز
/// عمر الـ `AuditSpan` عمر النص المُستعار منه.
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
    /// حيث `<len>` هو `secret_token.len()` دون طباعة أي حرف من `secret_token` نفسه.
    pub fn record_redacted(&self, ok: bool, detail: &str, secret_token: &str) -> String {
        // ثابت مكسور عمدًا: يسرّب `secret_token` الخام داخل السجل بدل حجبه!
        // أصلحه ليكتب `"secret":"[REDACTED]"` مع `"secret_len":secret_token.len()`.
        // تنبيه أمني: بناء JSON عبر `format!` هنا للتبسيط التعليمي بصفر تبعيات فقط،
        // وهو عرضة لحقن JSON / السجلات (JSON / Log Injection) إذا حوى `detail` المحارف `"` أو `\` أو `\n`؛
        // في الإنتاج استخدم `serde_json` أو `tracing-subscriber` لتهريب المحارف بأمان.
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
        assert_eq!(checked_ffi_slice(&packet, 3, 2), None);
        assert_eq!(checked_ffi_slice(&packet, usize::MAX, 1), None);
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
    }
}
