//! سجلّ خطافات الإضافات (`Plugin Hook Registry`: `add_action` / `add_filter`).
//!
//! يوضّح متى يكون التوزيع الديناميكي `Box<dyn Fn...>` / `Box<dyn FnMut...>` داخل `HashMap`
//! هو الاختيار المعماري السليم: تخزين ردود نداء غير متجانسة تُسجَّل ديناميكيًا وقت التشغيل
//! (على غرار نظام خطافات WordPress: إجراءات جانبية `Actions` وفلاتر تحويل متسلسلة `Filters`).

use std::collections::HashMap;
use std::fmt;

/// سياق خفيف يُمرَّر إلى ردود نداء الإجراءات (`Actions`) عند إطلاق خطاف معيّن.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookContext<'a> {
    pub event: &'a str,
    pub subject: &'a str,
}

type ActionCallback = Box<dyn FnMut(&HookContext<'_>)>;
type FilterCallback = Box<dyn Fn(String) -> String>;

/// سجلّ خطافات ديناميكي يفصل بين الإجراءات (`FnMut` لتعديل الحالة) والفلاتر (`Fn` للتحويل المتسلسل).
#[derive(Default)]
pub struct HookRegistry {
    actions: HashMap<String, Vec<ActionCallback>>,
    filters: HashMap<String, Vec<FilterCallback>>,
}

impl fmt::Debug for HookRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HookRegistry")
            .field("action_hooks", &self.actions.len())
            .field("filter_hooks", &self.filters.len())
            .finish()
    }
}

impl HookRegistry {
    /// ينشئ سجلّ خطافات فارغًا.
    pub fn new() -> Self {
        Self::default()
    }

    /// يسجّل إجراءً (`FnMut`) يُستدعى بالترتيب عند إطلاق الخطاف `hook`.
    pub fn add_action<F>(&mut self, hook: impl Into<String>, callback: F)
    where
        F: FnMut(&HookContext<'_>) + 'static,
    {
        self.actions
            .entry(hook.into())
            .or_default()
            .push(Box::new(callback));
    }

    /// يطلق جميع الإجراءات المسجَّلة تحت `hook` ويعيد عدد الإجراءات التي نُفِّذت.
    pub fn do_action(&mut self, hook: &str, ctx: &HookContext<'_>) -> usize {
        let Some(callbacks) = self.actions.get_mut(hook) else {
            return 0;
        };
        for cb in callbacks.iter_mut() {
            cb(ctx);
        }
        callbacks.len()
    }

    /// يسجّل فلترًا (`Fn`) يحوّل القيمة النصية ويمرّر ناتجه إلى الفلتر التالي في السلسلة.
    pub fn add_filter<F>(&mut self, hook: impl Into<String>, callback: F)
    where
        F: Fn(String) -> String + 'static,
    {
        self.filters
            .entry(hook.into())
            .or_default()
            .push(Box::new(callback));
    }

    /// يمرّر `initial` بالتتابع عبر جميع الفلاتر المسجَّلة تحت `hook`.
    pub fn apply_filters(&self, hook: &str, initial: String) -> String {
        let Some(callbacks) = self.filters.get(hook) else {
            return initial;
        };
        callbacks.iter().fold(initial, |acc, cb| cb(acc))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    #[test]
    fn actions_run_in_registration_order_and_mutate_state() {
        let mut hooks = HookRegistry::new();
        let trace = Rc::new(RefCell::new(Vec::<String>::new()));

        let t1 = Rc::clone(&trace);
        let mut count = 0usize;
        hooks.add_action("post:published", move |ctx| {
            count += 1;
            t1.borrow_mut()
                .push(format!("a1#{count}:{}:{}", ctx.event, ctx.subject));
        });

        let t2 = Rc::clone(&trace);
        hooks.add_action("post:published", move |ctx| {
            t2.borrow_mut().push(format!("a2:{}", ctx.subject));
        });

        let ctx = HookContext {
            event: "post:published",
            subject: "rust-2024",
        };
        assert_eq!(hooks.do_action("post:published", &ctx), 2);
        assert_eq!(hooks.do_action("unknown", &ctx), 0);
        assert_eq!(
            *trace.borrow(),
            vec!["a1#1:post:published:rust-2024", "a2:rust-2024"]
        );
    }

    #[test]
    fn filters_compose_linearly_without_losing_data() {
        let mut hooks = HookRegistry::new();
        hooks.add_filter("post:title", |s| s.trim().to_owned());
        hooks.add_filter("post:title", |s| s.replace("  ", " "));
        hooks.add_filter("post:title", |s| format!("[SEC] {s}"));

        let result = hooks.apply_filters("post:title", "  Rust  2024  ".into());
        assert_eq!(result, "[SEC] Rust 2024");
        assert_eq!(hooks.apply_filters("unregistered", "plain".into()), "plain");
    }
}
