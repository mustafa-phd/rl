//! الدرس 11.5: المراقبة الموزَّعة وتحليل ترويسة **W3C Trace Context Level 1 (`traceparent`)**
//! ونشر المقاطع الفرعية (`child_traceparent`) بلا `panic!` تحت `#![forbid(unsafe_code)]`.
//!
//! **القاعدة الجوهرية:** تتبع ترويسة `traceparent` الصيغة الصارمة
//! `00-<32-lower-hex-trace-id>-<16-lower-hex-parent-id>-<2-lower-hex-flags>`،
//! مع رفض أي `trace-id` أو `parent-id` صفري بالكامل أو أي أحرف ست عشرية كبيرة (`A-F`).

use core::fmt;
use core::ops::Deref;

/// ترويسة `traceparent` بطول ثابت (55 بايت ASCII) محفوظة بالكامل على المكدّس دون تخصيص كومة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceparentHeader([u8; 55]);

impl TraceparentHeader {
    /// يعيد الترويسة كشريحة نصية `&str` بصفر تخصيص وبلا `unsafe`.
    #[inline]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.0).expect("validated ASCII W3C traceparent header")
    }
}

impl AsRef<str> for TraceparentHeader {
    #[inline]
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Deref for TraceparentHeader {
    type Target = str;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl fmt::Display for TraceparentHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl PartialEq<&str> for TraceparentHeader {
    #[inline]
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

/// سياق تتبّع موزَّع وفق معيار **W3C Trace Context Level 1 (`traceparent`)** محفوظ بالكامل على المكدّس (`Copy`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceContext {
    trace_id: [u8; 32],
    parent_id: [u8; 16],
    flags: [u8; 2],
}

#[inline]
fn is_lower_hex_len(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[inline]
fn is_non_zero_hex(s: &str) -> bool {
    s.bytes().any(|b| b != b'0')
}

/// يحلّل ترويسة W3C `traceparent` بصيغة `00-<trace-id>-<parent-id>-<flags>` دون `panic!`
/// ودون أي تخصيص على الكومة.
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

    let trace_id_bytes: [u8; 32] = trace_id.as_bytes().try_into().ok()?;
    let parent_id_bytes: [u8; 16] = parent_id.as_bytes().try_into().ok()?;
    let flags_bytes: [u8; 2] = flags.as_bytes().try_into().ok()?;

    Some(TraceContext {
        trace_id: trace_id_bytes,
        parent_id: parent_id_bytes,
        flags: flags_bytes,
    })
}

impl TraceContext {
    /// يعيد معرّف التتبّع (`trace-id`) كشريحة `&str` بطول 32 محرفًا دون تخصيص.
    #[inline]
    pub fn trace_id(&self) -> &str {
        core::str::from_utf8(&self.trace_id).expect("validated ASCII lowercase hex trace_id")
    }

    /// يعيد معرّف المقطع الأب (`parent-id`) كشريحة `&str` بطول 16 محرفًا دون تخصيص.
    #[inline]
    pub fn parent_id(&self) -> &str {
        core::str::from_utf8(&self.parent_id).expect("validated ASCII lowercase hex parent_id")
    }

    /// يعيد أعلام التتبّع (`trace-flags`) كشريحة `&str` بطول محرفين دون تخصيص.
    #[inline]
    pub fn flags(&self) -> &str {
        core::str::from_utf8(&self.flags).expect("validated ASCII lowercase hex flags")
    }

    /// ينشئ ترويسة `traceparent` لمقطع فرعي جديد على المكدّس ([`TraceparentHeader`])
    /// يحافظ على `trace_id` و `flags` ويستبدل `parent_id` بمعرّف المقطع الفرعي `child_span_id`.
    ///
    /// يعيد `None` إذا لم يكن `child_span_id` بطول 16 محرفًا ست عشريًا صغيرًا غير صفري.
    pub fn child_traceparent(&self, child_span_id: &str) -> Option<TraceparentHeader> {
        if !is_lower_hex_len(child_span_id, 16) || !is_non_zero_hex(child_span_id) {
            return None;
        }
        let mut buf = [0u8; 55];
        buf[0..3].copy_from_slice(b"00-");
        buf[3..35].copy_from_slice(&self.trace_id);
        buf[35] = b'-';
        buf[36..52].copy_from_slice(child_span_id.as_bytes());
        buf[52] = b'-';
        buf[53..55].copy_from_slice(&self.flags);
        Some(TraceparentHeader(buf))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traceparent_parses_w3c_header_and_propagates_child_span() {
        let valid = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let ctx = parse_traceparent(valid).expect("ترويسة W3C صالحة");
        let copied = ctx;
        assert_eq!(copied, ctx);
        assert_eq!(ctx.trace_id(), "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(ctx.parent_id(), "00f067aa0ba902b7");
        assert_eq!(ctx.flags(), "01");

        // نشر المقطع الفرعي يحافظ على trace_id و flags ويحدّث parent_id
        let child = ctx
            .child_traceparent("b7ad6b7169203331")
            .expect("مقطع فرعي صالح");
        let expected_child = "00-4bf92f3577b34da6a3ce929d0e0e4736-b7ad6b7169203331-01";
        assert_eq!(child, expected_child);
        assert_eq!(child.as_ref(), expected_child);
        assert_eq!(&*child, expected_child);
        assert_eq!(child.to_string(), expected_child);
        assert_eq!(
            ctx.child_traceparent("b7ad6b7169203331").as_deref(),
            Some(expected_child)
        );

        // ترويسة غير مأخوذة كعينة (flags = "00") صالحة وتُحافظ على "00" عند النشر
        let unsampled = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00";
        let unsampled_ctx =
            parse_traceparent(unsampled).expect("ترويسة W3C غير مأخوذة كعينة صالحة");
        assert_eq!(unsampled_ctx.flags(), "00");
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
