//! المصنّفات الأمنية الموحّدة على مستوى `syn` 2 AST لمساحة عمل `exercises/`.
//!
//! تجمع هذه الوحدة منطق كشف:
//! - تسريب السمات المختومة عبر `pub use` (`sealed`)
//! - أنواع الأسرار الخام ومغلّفات الحجب المحلية مقابل القياسية (`secret`)
//! - المؤشرات الخام (`*const`/`*mut`/`NonNull`/`AtomicPtr`) و`unsafe fn` داخل البنى (`pointer`)
//! - ماكروهات التنسيق القانونية ومطابقة أسمائها المستعارة (`format_macro`)

#[cfg(feature = "cli")]
pub mod format_macro;
#[cfg(any(feature = "safety", feature = "cli"))]
pub mod pointer;
#[cfg(any(feature = "verifier-audit", feature = "cli"))]
pub mod sealed;
#[cfg(any(feature = "verifier-audit", feature = "cli"))]
pub mod secret;

#[cfg(feature = "cli")]
pub use format_macro::{CANONICAL_FORMAT_MACROS, macro_is_format};
#[cfg(any(feature = "safety", feature = "cli"))]
pub use pointer::{TypeCapabilityScanner, TypeResolutionCtx};
#[cfg(any(feature = "verifier-audit", feature = "cli"))]
pub use sealed::{
    ScopeSealedLeakCheck, SealedTraitGuard, file_publicly_reexports_sealed, use_tree_leaks_sealed,
};
#[cfg(any(feature = "verifier-audit", feature = "cli"))]
pub use secret::{REDACTED_SECRET_WRAPPERS, SecretTypeClassifier, TRANSPARENT_SECRET_CONTAINERS};
