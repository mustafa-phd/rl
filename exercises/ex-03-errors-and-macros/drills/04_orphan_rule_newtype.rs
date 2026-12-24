//! تدريب 04 — قاعدة اليتيم والتماسك (`E0117`: Orphan Rule / Coherence).
//!
//! المهمة: أصلح خطأ قاعدة اليتيم دون تعديل دلالة الإخراج النهائي (`"alpha | beta | gamma"`).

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

fn main() {
    let tags = BTreeSet::from(["gamma", "alpha", "beta"]);
    assert_eq!(tags.to_string(), "alpha | beta | gamma");
}
