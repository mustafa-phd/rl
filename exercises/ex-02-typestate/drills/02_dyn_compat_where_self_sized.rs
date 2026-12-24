//! تدريب 02 — توافق كائنات السمات (`Dyn-Compatibility` / `E0038`).
//!
//! المهمة: السمة `Metric` تحوي دالة عامة `formatted_with<T>` تمنع بناء `&dyn Metric` (`E0038`).
//! استبعد الدالة العامة من `vtable` باستخدام قيد مناسب مع إبقائها قابلة للاستدعاء
//! على الأنواع الملموسة والحفاظ على توقيع `sum_all`.
#![crate_type = "lib"]

use std::fmt::Display;

pub trait Metric {
    fn name(&self) -> &'static str;
    fn value(&self) -> u64;

    fn formatted_with<T: Display>(&self, unit: T) -> String {
        format!("{}={}{unit}", self.name(), self.value())
    }
}

pub struct Counter(pub &'static str, pub u64);
impl Metric for Counter {
    fn name(&self) -> &'static str {
        self.0
    }
    fn value(&self) -> u64 {
        self.1
    }
}

pub struct Gauge(pub &'static str, pub u64);
impl Metric for Gauge {
    fn name(&self) -> &'static str {
        self.0
    }
    fn value(&self) -> u64 {
        self.1
    }
}

pub fn sum_all(items: &[&dyn Metric]) -> u64 {
    items.iter().map(|m| m.value()).sum()
}
