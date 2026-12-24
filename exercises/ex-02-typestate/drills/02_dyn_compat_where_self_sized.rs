//! تدريب 02 — تشخيص خطأ المترجم `E0038` في التوزيع الديناميكي.
//!
//! الهدف: أصلح تعريف `Metric` ليُترجم `sum_all` بتوقيعه الحالي (`&[&dyn Metric]`)
//! مع بقاء `formatted_with<T: Display>` قابلة للاستدعاء على `Counter` و`Gauge` وأي نوع خارجي يطبّق `Metric`.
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
