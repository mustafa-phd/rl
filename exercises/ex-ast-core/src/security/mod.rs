//! المصنّفات الأمنية الموحّدة على مستوى `syn` 2 AST لمساحة عمل `exercises/`.
//!
//! تجمع هذه الوحدة منطق كشف:
//! - تسريب السمات المختومة عبر `pub use` (`sealed`)
//! - أنواع الأسرار الخام ومغلّفات الحجب المحلية مقابل القياسية (`secret`)
//! - المؤشرات الخام (`*const`/`*mut`/`NonNull`/`AtomicPtr`) و`unsafe fn` داخل البنى (`pointer`)
//! - ماكروهات التنسيق القانونية ومطابقة أسمائها المستعارة (`format_macro`)

pub mod format_macro;
pub mod pointer;
pub mod sealed;
pub mod secret;

pub use format_macro::{CANONICAL_FORMAT_MACROS, macro_is_format};
pub use pointer::{TypeCapabilityScanner, TypeResolutionCtx};
pub use sealed::{
    ScopeSealedLeakCheck, SealedTraitGuard, file_publicly_reexports_sealed, use_tree_leaks_sealed,
};
pub use secret::{REDACTED_SECRET_WRAPPERS, SecretTypeClassifier, TRANSPARENT_SECRET_CONTAINERS};
