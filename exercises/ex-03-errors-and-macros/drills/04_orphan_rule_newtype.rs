//! تدريب 04 — قاعدة اليتيم والتماسك (`E0117`: Orphan Rule / Coherence).
//!
//! المهمة: أصلح خطأ قاعدة اليتيم عبر نوع غلاف محلي (Newtype) يطبّق `fmt::Display`
//! وأعد النص المنسّق من `format_tags` بصيغة `"alpha | beta | gamma"`.
#![crate_type = "lib"]

use std::collections::BTreeSet;
use std::fmt;

impl fmt::Display for BTreeSet<&'static str> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, tag) in self.iter().enumerate() {
            if i > 0 {
                write!(f, " | ")?;
            }
            write!(f, "{tag}")?;
        }
        Ok(())
    }
}

pub fn format_tags(tags: BTreeSet<&'static str>) -> String {
    tags.to_string()
}
