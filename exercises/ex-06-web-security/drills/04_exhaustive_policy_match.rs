//! تدريب 04 — نقص التغطية الشاملة (`Exhaustive Match`) لسياسة أمنية (`E0004`).
//!
//! المهمة: أُضيفت حالتان أمنيتان جديدتان إلى `FetchSite` (`SameSite` و `Unknown`).
//! أصلح `evaluate_mutation_policy` بحيث تعالج **جميع** حالات `FetchSite` بوضوح وبسياسة
//! **الفشل المغلق (`Fail-Closed`)** دون أي ذراع شاملة (`_`) أو ربط عام:
//! - يُسمح بطلب تعديل الحالة (`POST`/`PUT`/`DELETE`) فقط عند `FetchSite::SameOrigin`.
//! - تُرفض كل الحالات الأخرى (`SameSite`, `CrossSite`, `NoneHeader`, `Unknown`) صراحةً.

#[cfg(not(test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchSite {
    SameOrigin,
    SameSite,
    CrossSite,
    NoneHeader,
    Unknown,
}

#[cfg(test)]
use crate::FetchSite;

pub fn evaluate_mutation_policy(site: FetchSite) -> bool {
    // خطأ مقصود (E0004): `match` غير شامل لا يغطي `SameSite` و `Unknown`!
    match site {
        FetchSite::SameOrigin => true,
        FetchSite::CrossSite | FetchSite::NoneHeader => false,
    }
}

#[cfg(not(test))]
fn main() {
    assert!(evaluate_mutation_policy(FetchSite::SameOrigin));
    assert!(!evaluate_mutation_policy(FetchSite::SameSite));
    assert!(!evaluate_mutation_policy(FetchSite::CrossSite));
    assert!(!evaluate_mutation_policy(FetchSite::NoneHeader));
    assert!(!evaluate_mutation_policy(FetchSite::Unknown));
}
