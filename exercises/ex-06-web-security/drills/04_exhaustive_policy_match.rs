//! تدريب 04 — نقص التغطية الشاملة (`Exhaustive Match`) لسياسة أمنية (`E0004`).
//!
//! المهمة: أُضيفت حالتان أمنيتان جديدتان إلى `FetchSite` (`SameSite` و `Unknown`).
//! أصلح `evaluate_mutation_policy` بحيث تعالج **جميع** حالات `FetchSite` بوضوح وبسياسة
//! **الفشل المغلق (`Fail-Closed`)** دون أي ذراع شاملة (`_`) أو ربط عام:
//! - يُسمح بطلب تعديل الحالة (`POST`/`PUT`/`DELETE`) فقط عند `FetchSite::SameOrigin`.
//! - تُرفض كل الحالات الأخرى (`SameSite`, `CrossSite`, `NoneHeader`, `Unknown`) صراحةً.
#![crate_type = "lib"]

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchSite {
    SameOrigin,
    SameSite,
    CrossSite,
    NoneHeader,
    Unknown,
}

pub fn evaluate_mutation_policy(site: FetchSite) -> bool {
    match site {
        FetchSite::SameOrigin => true,
        FetchSite::CrossSite | FetchSite::NoneHeader => false,
    }
}
