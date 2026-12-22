//! الدرس 11.5: المراقبة الموزَّعة وتحليل ترويسة **W3C Trace Context Level 1 (`traceparent`)**
//! ونشر المقاطع الفرعية (`child_traceparent`) بلا `panic!` تحت `#![forbid(unsafe_code)]`.
//!
//! **القاعدة الجوهرية:** تتبع ترويسة `traceparent` الصيغة الصارمة
//! `00-<32-lower-hex-trace-id>-<16-lower-hex-parent-id>-<2-lower-hex-flags>`،
//! مع رفض أي `trace-id` أو `parent-id` صفري بالكامل أو أي أحرف ست عشرية كبيرة (`A-F`).

/// سياق تتبّع موزَّع وفق معيار **W3C Trace Context Level 1 (`traceparent`)**.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceContext {
    pub trace_id: String,
    pub parent_id: String,
    pub flags: String,
}

#[inline]
fn is_lower_hex_len(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[inline]
fn is_non_zero_hex(s: &str) -> bool {
    s.bytes().any(|b| b != b'0')
}

/// يحلّل ترويسة W3C `traceparent` بصيغة `00-<trace-id>-<parent-id>-<flags>` دون `panic!`.
///
/// شروط الصحة الصارمة:
/// - 4 أجزاء بالضبط مفصولة بـ `'-'` (لا أجزاء ناقصة ولا إضافية).
/// - الإصدار يساوي `"00"`.
/// - `trace-id`: 32 محرفًا ست عشريًا صغيرًا (`0-9` أو `a-f`) وليست جميعها أصفارًا.
/// - `parent-id`: 16 محرفًا ست عشريًا صغيرًا (`0-9` أو `a-f`) وليست جميعها أصفارًا.
/// - `flags`: محرفان ست عشريان صغيران (`0-9` أو `a-f`).
pub fn parse_traceparent(header: &str) -> Option<TraceContext> {
    let mut parts = header.split('-');
    let version = parts.next()?;
    let trace_id = parts.next()?;
    let parent_id = parts.next()?;
    let flags = parts.next()?;
    if parts.next().is_some() {
        return None;
    }

    if version != "00" {
        return None;
    }
    if !is_lower_hex_len(trace_id, 32) || !is_non_zero_hex(trace_id) {
        return None;
    }
    if !is_lower_hex_len(parent_id, 16) || !is_non_zero_hex(parent_id) {
        return None;
    }
    if !is_lower_hex_len(flags, 2) {
        return None;
    }

    Some(TraceContext {
        trace_id: trace_id.to_owned(),
        parent_id: parent_id.to_owned(),
        flags: flags.to_owned(),
    })
}

impl TraceContext {
    /// ينشئ ترويسة `traceparent` لمقطع فرعي جديد يحافظ على `trace_id` و `flags`
    /// ويستبدل `parent_id` بمعرّف المقطع الفرعي `child_span_id`.
    ///
    /// يعيد `None` إذا لم يكن `child_span_id` بطول 16 محرفًا ست عشريًا صغيرًا غير صفري.
    pub fn child_traceparent(&self, child_span_id: &str) -> Option<String> {
        if !is_lower_hex_len(child_span_id, 16) || !is_non_zero_hex(child_span_id) {
            return None;
        }
        Some(format!(
            "00-{}-{}-{}",
            self.trace_id, child_span_id, self.flags
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traceparent_parses_w3c_header_and_propagates_child_span() {
        let valid = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let ctx = parse_traceparent(valid).expect("ترويسة W3C صالحة");
        assert_eq!(ctx.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(ctx.parent_id, "00f067aa0ba902b7");
        assert_eq!(ctx.flags, "01");

        // نشر المقطع الفرعي يحافظ على trace_id و flags ويحدّث parent_id
        assert_eq!(
            ctx.child_traceparent("b7ad6b7169203331").as_deref(),
            Some("00-4bf92f3577b34da6a3ce929d0e0e4736-b7ad6b7169203331-01")
        );

        // ترويسة غير مأخوذة كعينة (flags = "00") صالحة وتُحافظ على "00" عند النشر
        let unsampled = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00";
        let unsampled_ctx =
            parse_traceparent(unsampled).expect("ترويسة W3C غير مأخوذة كعينة صالحة");
        assert_eq!(unsampled_ctx.flags, "00");
        assert_eq!(
            unsampled_ctx
                .child_traceparent("b7ad6b7169203331")
                .as_deref(),
            Some("00-4bf92f3577b34da6a3ce929d0e0e4736-b7ad6b7169203331-00")
        );

        // رفض معرّف مقطع فرعي صفري أو بأحرف كبيرة أو غير ست عشرية أو بطول خاطئ
        assert_eq!(ctx.child_traceparent("0000000000000000"), None);
        assert_eq!(ctx.child_traceparent("B7AD6B7169203331"), None);
        assert_eq!(ctx.child_traceparent("b7ad6b716920333g"), None);
        assert_eq!(ctx.child_traceparent("short"), None);

        // حالات مرفوضة وفق W3C Trace Context Level 1
        assert_eq!(parse_traceparent(""), None);
        assert_eq!(
            parse_traceparent(" 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
            None
        );
        assert_eq!(
            parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01 "),
            None
        );
        assert_eq!(
            parse_traceparent("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
            None
        );
        assert_eq!(
            parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7"),
            None
        );
        assert_eq!(
            parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra"),
            None
        );
        assert_eq!(
            parse_traceparent("00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01"),
            None
        );
        assert_eq!(
            parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00F067AA0BA902B7-01"),
            None
        );
        assert_eq!(
            parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e473z-00f067aa0ba902b7-01"),
            None
        );
        assert_eq!(
            parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0F"),
            None
        );
        assert_eq!(
            parse_traceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01"),
            None
        );
        assert_eq!(
            parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01"),
            None
        );
    }
}
