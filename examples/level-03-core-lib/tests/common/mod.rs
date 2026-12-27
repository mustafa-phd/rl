//! دوال مساعدة مشتركة لاختبارات التكامل (لا يُترجم كملف اختبار مستقل).

pub use ttl_store::FixedClock;

pub fn sample_log() -> &'static [u8] {
    b"INFO boot\nERROR connection reset\nINFO retry\nERROR timeout\n"
}
