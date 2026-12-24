//! تدريب 05 — تشخيص خطأ المترجم `E0597` في توقيعات الأعمار.
//!
//! الهدف: أصلح `inspect_local_frame` لتطبّع الشريحة `raw` محليًا ثم تتحقق من الناتج عبر `validator`،
//! مع الإبقاء على `SliceValidator<'a>` و`AsciiPrefixValidator` كما هما.
#![crate_type = "lib"]

pub trait SliceValidator<'a> {
    fn validate(&self, frame: &'a [u8]) -> Result<usize, &'static str>;
}

pub struct AsciiPrefixValidator {
    pub prefix: &'static [u8],
}

impl<'a> SliceValidator<'a> for AsciiPrefixValidator {
    fn validate(&self, frame: &'a [u8]) -> Result<usize, &'static str> {
        if !frame.starts_with(self.prefix) {
            return Err("بادئة الإطار غير صالحة");
        }
        Ok(frame.len() - self.prefix.len())
    }
}

pub fn inspect_local_frame<'a, V>(raw: &[u8], validator: &V) -> Result<usize, &'static str>
where
    V: SliceValidator<'a>,
{
    let normalized: Vec<u8> = raw
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .map(|b| b.to_ascii_lowercase())
        .collect();
    validator.validate(&normalized)
}
