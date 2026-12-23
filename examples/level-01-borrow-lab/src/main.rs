//! تطبيق عملي يشغّل خط أنابيب التدقيق الصفري النسخ متعدد الوحدات (المستوى 1).

#![forbid(unsafe_code)]

use level_01_borrow_lab::ingest_batch;
use level_01_borrow_lab::parser::Level;

fn main() {
    let raw_batch = "\
2026-12-21T12:00:00Z|INFO|gateway|بدء فحص الحزم الواردة 🦀
bad-line-no-pipes
2026-12-21T12:00:01Z|AUDIT|auth|مصادقة ناجحة token=sk_live_987654 للمشرف
2026-12-21T12:00:02Z|WARN|auth|محاولة متكررة من 192.0.2.10
2026-12-21T12:00:03Z|UNKNOWN|net|مستوى غير مدعوم";

    let session = ingest_batch(raw_batch);
    let auth_events = session.query_by_service("auth");
    let info_events = session.query_by_level(Level::Info);
    let preview = session.render_preview(0, 7).unwrap_or("");
    let metrics = session.metrics_snapshot();

    println!(
        "events={} rejected={} auth={} info={} preview=\"{preview}\"",
        session.events().len(),
        session.rejected().len(),
        auth_events.len(),
        info_events.len()
    );
    println!(
        "metrics: queries={} previews={} zero_copy={} redacted={}",
        metrics.queries_executed,
        metrics.previews_rendered,
        metrics.zero_copy_events,
        metrics.redacted_events
    );
    for err in session.rejected() {
        println!("recovered error -> {err}");
    }

    assert_eq!(session.events().len(), 3);
    assert_eq!(session.rejected().len(), 2);
    assert_eq!(auth_events.len(), 2);
    assert_eq!(metrics.zero_copy_events, 2);
    assert_eq!(metrics.redacted_events, 1);
    println!("level-01-borrow-lab: all checks passed.");
}
