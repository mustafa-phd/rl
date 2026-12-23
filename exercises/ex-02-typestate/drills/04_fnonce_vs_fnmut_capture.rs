//! تدريب 04 — الفرق بين `FnOnce` و `FnMut` عند التقاط البيئة (`E0507`).
//!
//! المهمة: الدالة `apply_twice` تتطلب دالة مغلقة تحقق `FnMut` لاستدعائها مرتين،
//! لكن الإغلاق الحالي يستهلك `tag` بالملكية فيرفض المترجم النقل من داخل `FnMut` (`E0507`).
//! أصلح الإغلاق في `main` ليلتقط `tag` دون استهلاكه ويحقق جميع التأكيدات.

fn apply_twice<F>(mut f: F)
where
    F: FnMut(&str),
{
    f("first");
    f("second");
}

fn main() {
    let mut events = Vec::new();
    let tag = String::from("audit");

    apply_twice(|item| {
        let mut line = tag;
        line.push(':');
        line.push_str(item);
        events.push(line);
    });

    assert_eq!(events, vec!["audit:first", "audit:second"]);
}
