//! حدّ التوسعة عبر سمات Rust الأصلية (`ContentHook`) — قوالب البدء للمرحلة 5.
//!
//! تُعاد تصدير سمة التوسعة المشتركة وأنواع سياق دورة الحياة من [`mini_cms_core::hooks`]؛
//! أكمل [`HookRegistry`] و[`ForbiddenTermHook`] هنا في المرحلة 5.

use std::sync::Arc;

pub use mini_cms_core::hooks::{ContentHook, HookError, PublishHookContext};

/// سجل آمن عبر الخيوط لتنفيذات [`ContentHook`] الأصلية.
#[derive(Default, Clone)]
pub struct HookRegistry {
    hooks: Vec<Arc<dyn ContentHook>>,
}

impl HookRegistry {
    /// ينشئ سجل مُعترِضات فارغًا.
    pub fn new() -> Self {
        Self::default()
    }

    /// يسجّل مُعترِض محتوى أصليًا في Rust.
    pub fn register(&mut self, hook: Arc<dyn ContentHook>) {
        let _ = hook;
        todo!("المرحلة 5: أضف المُعترِض إلى قائمة `HookRegistry`")
    }

    /// يشغّل جميع مُعترِضات `on_before_publish` المسجَّلة بترتيب التسجيل،
    /// ويتوقف فورًا عند أول رفض.
    pub fn run_before_publish(&self, ctx: &PublishHookContext) -> Result<(), HookError> {
        let _ = ctx;
        todo!("المرحلة 5: استدعِ `on_before_publish` على كل مُعترِض مسجَّل مع التوقف عند أول رفض")
    }

    /// يشغّل جميع مُعترِضات `on_after_publish` المسجَّلة بترتيب التسجيل.
    pub fn run_after_publish(&self, ctx: &PublishHookContext) {
        let _ = ctx;
        todo!("المرحلة 5: استدعِ `on_after_publish` على كل مُعترِض مسجَّل بترتيب التسجيل")
    }

    /// يعيد عدد المُعترِضات المسجَّلة.
    pub fn len(&self) -> usize {
        self.hooks.len()
    }

    /// يعيد `true` إذا لم تُسجَّل أي مُعترِضات.
    pub fn is_empty(&self) -> bool {
        self.hooks.is_empty()
    }
}

/// مُعترِض مدمج يمنع نشر أي محتوى يتضمن مصطلحات محظورة.
pub struct ForbiddenTermHook {
    forbidden_terms: Vec<String>,
}

impl ForbiddenTermHook {
    /// ينشئ مُعترِضًا يحظر أي عنوان أو متن Markdown يحتوي على المصطلحات المحدَّدة (دون حساسية لحالة الأحرف).
    pub fn new(terms: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            forbidden_terms: terms
                .into_iter()
                .map(|t| t.into().to_ascii_lowercase())
                .collect(),
        }
    }
}

impl ContentHook for ForbiddenTermHook {
    fn name(&self) -> &'static str {
        "forbidden-term-guard"
    }

    fn on_before_publish(&self, ctx: &PublishHookContext) -> Result<(), HookError> {
        let _ = (&self.forbidden_terms, ctx);
        todo!(
            "المرحلة 5: ارفض العنوان أو `body_md` إذا احتوى على أي مصطلح محظور دون حساسية لحالة الأحرف"
        )
    }
}
