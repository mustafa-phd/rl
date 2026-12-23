//! تدريب 04 — قاعدة اليتيم والتماسك (`E0117`: Orphan Rule / Coherence).
//!
//! المهمة: أصلح خطأ قاعدة اليتيم دون تعديل دلالة الإخراج النهائي (`"8080,8443"`):
//! غلّف `Vec<u16>` في نوع محلي (`Newtype`) وطبّق `fmt::Display` عليه لطباعة المنافذ مفصولة بفاصلة.

use std::fmt;

// خطأ مقصود (E0117): لا يجوز تطبيق سمة أجنبية (Display) على نوع أجنبي (Vec<u16>)!
impl fmt::Display for Vec<u16> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, port) in self.iter().enumerate() {
            if i > 0 {
                write!(f, ",")?;
            }
            write!(f, "{port}")?;
        }
        Ok(())
    }
}

fn main() {
    let ports = vec![8080u16, 8443];
    assert_eq!(ports.to_string(), "8080,8443");
}
