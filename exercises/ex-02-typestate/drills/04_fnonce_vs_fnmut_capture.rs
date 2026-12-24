//! تدريب 04 — تشخيص خطأ المترجم `E0507` مع الدوال المغلقة.
//!
//! الهدف: أصلح `collect_tagged_events` لتستدعي `apply_twice` (مع الإبقاء على توقيعها كما هو)
//! وتعيد المتجه `["{tag}:first", "{tag}:second"]`.
#![crate_type = "lib"]

pub fn apply_twice<F>(mut f: F)
where
    F: FnMut(&str),
{
    f("first");
    f("second");
}

pub fn collect_tagged_events(tag: String) -> Vec<String> {
    let mut events = Vec::new();

    apply_twice(|item| {
        let mut line = tag;
        line.push(':');
        line.push_str(item);
        events.push(line);
    });

    events
}
