//! تدريب 02 — توافق كائنات السمات (`Dyn-Compatibility` / `E0038`) مع `where Self: Sized`.
//!
//! المهمة: السمة `Metric` تحوي دالة عامة `formatted_with<T>` تمنع بناء `&dyn Metric` (`E0038`).
//! استبعد الدالة العامة من `vtable` باستخدام قيد مناسب مع إبقائها قابلة للاستدعاء
//! على الأنواع الملموسة والحفاظ على جميع تأكيدات `main`.

use std::fmt::Display;

trait Metric {
    fn name(&self) -> &'static str;
    fn value(&self) -> u64;

    fn formatted_with<T: Display>(&self, unit: T) -> String {
        format!("{}={}{unit}", self.name(), self.value())
    }
}

struct Counter(&'static str, u64);
impl Metric for Counter {
    fn name(&self) -> &'static str {
        self.0
    }
    fn value(&self) -> u64 {
        self.1
    }
}

struct Gauge(&'static str, u64);
impl Metric for Gauge {
    fn name(&self) -> &'static str {
        self.0
    }
    fn value(&self) -> u64 {
        self.1
    }
}

fn sum_all(items: &[&dyn Metric]) -> u64 {
    items.iter().map(|m| m.value()).sum()
}

fn main() {
    let c = Counter("req", 30);
    let g = Gauge("cpu", 70);
    assert_eq!(sum_all(&[&c, &g]), 100);
    assert_eq!(c.formatted_with("ops"), "req=30ops");
    assert_eq!(g.formatted_with('%'), "cpu=70%");
}
