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
#[path = "observability_tests.rs"]
mod tests;
