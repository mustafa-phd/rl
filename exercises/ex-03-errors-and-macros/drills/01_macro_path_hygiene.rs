//! تدريب 01 — نظافة المسارات في الماكروز التصريحية (`E0425`: غياب مسار جذر الحزمة).
//!
//! المهمة: أصلح الماكرو المصدَّر `format_metric!` بحيث يعمل عند استدعائه من داخل الوحدة الفرعية
//! `caller` ومن الحزم الخارجية عبر `$crate` دون استيراد `render_metric` داخل `caller`،
//! مع الحفاظ على نظافة المتغيرات المحلية.
#![crate_type = "lib"]

pub fn render_metric(name: &str, value: u64) -> String {
    format!("{name}={value}")
}

#[macro_export]
macro_rules! format_metric {
    ($name:expr, $val:expr) => {{
        let out = render_metric($name, $val);
        out
    }};
}

pub mod caller {
    pub fn run() -> String {
        let out = "caller_local";
        let rendered = format_metric!("rps", 42);
        assert_eq!(out, "caller_local");
        rendered
    }
}
