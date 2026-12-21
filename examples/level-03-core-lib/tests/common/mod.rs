//! دوال مساعدة مشتركة لاختبارات التكامل (لا يُترجم كملف اختبار مستقل).

use level_03_core_lib::Clock;

pub struct FixedClock(pub u64);

impl Clock for FixedClock {
    fn now_secs(&self) -> u64 {
        self.0
    }
}

pub fn sample_log() -> &'static [u8] {
    b"INFO boot\nERROR connection reset\nINFO retry\nERROR timeout\n"
}
