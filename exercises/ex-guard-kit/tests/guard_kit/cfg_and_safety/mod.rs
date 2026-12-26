//! اختبارات `cfg`/`cfg_attr` وتعليقات `SAFETY:` والزيارة الموحدة.

mod kleene_cfg_and_polarity;
mod safety_and_part2;
mod unified_visit_and_includes;

pub fn run() {
    safety_and_part2::run();
    kleene_cfg_and_polarity::run();
    unified_visit_and_includes::run();
}
