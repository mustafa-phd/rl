#![cfg(test)]

use level_11_security::telemetry::parse_traceparent;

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
    let unsampled_ctx = parse_traceparent(unsampled).expect("ترويسة W3C غير مأخوذة كعينة صالحة");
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
