//! تدريب 04 — الفرق بين `FnOnce` و `FnMut` عند التقاط البيئة (`E0507`).
//!
//! المهمة: الدالة `apply_twice` تتطلب دالة مغلقة تحقق `FnMut` لاستدعائها مرتين،
//! لكن الإغلاق الحالي داخل `collect_tagged_events` يستهلك `tag` بالملكية فيرفض المترجم
//! النقل من داخل `FnMut` (`E0507`). أصلح الإغلاق ليلتقط `tag` دون استهلاكه.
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
