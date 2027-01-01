//! حدّ التوسعة عبر سمات Rust الأصلية (`ContentHook`) — قوالب البدء للمرحلة 5.
//!
//! تُعاد تصدير سمة التوسعة المشتركة وأنواع سياق دورة الحياة من [`mini_cms_core::hooks`]؛
//! أكمل [`HookRegistry`] و[`ForbiddenTermHook`] هنا في المرحلة 5.

use std::sync::Arc;

pub use mini_cms_core::hooks::{ContentHook, HookError, PublishHookContext};

/// سجل آمن عبر الخيوط لتنفيذات [`ContentHook`] الأصلية بسقف سعة صريح.
#[derive(Clone)]
pub struct HookRegistry {
    hooks: Vec<Arc<dyn ContentHook>>,
    max_hooks: usize,
}

impl Default for HookRegistry {
    fn default() -> Self {
        Self::with_max_hooks(Self::DEFAULT_MAX_HOOKS)
    }
}

impl HookRegistry {
    /// السقف الافتراضي لعدد المُعترِضات المسموح بتسجيلها في [`HookRegistry`].
    const DEFAULT_MAX_HOOKS: usize = 64;

    /// ينشئ سجل مُعترِضات فارغًا بالسقف الافتراضي ([`Self::DEFAULT_MAX_HOOKS`]).
    pub fn new() -> Self {
        Self::default()
    }

    /// ينشئ سجل مُعترِضات فارغًا بسقف سعة صريح (`max_hooks`).
    pub fn with_max_hooks(max_hooks: usize) -> Self {
        Self {
            hooks: Vec::new(),
            max_hooks: max_hooks.max(1),
        }
    }

    /// يعيد السقف الأقصى لعدد المُعترِضات المسموح بتسجيلها.
    pub const fn max_hooks(&self) -> usize {
        self.max_hooks
    }

    /// يسجّل مُعترِض محتوى أصليًا في Rust مع فشل مغلق عند بلوغ `max_hooks`.
    pub fn try_register(&mut self, hook: Arc<dyn ContentHook>) -> Result<(), HookError> {
        let _ = hook;
        todo!("المرحلة 5: تحقّق من `self.hooks.len() >= self.max_hooks` ثم أضف المُعترِض")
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
