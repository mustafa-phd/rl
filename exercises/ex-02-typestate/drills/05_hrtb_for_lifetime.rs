//! تدريب 05 — القيود عالية الرتبة على الأعمار (`HRTB` / `E0597`).
//!
//! المهمة: رفع العمر `'a` إلى رأس الدالة `inspect_local_frame<'a, V>` يجعل المستدعي يختار `'a`
//! بحيث يمتد لما بعد جسم الدالة، فيفشل استعارة المخزن المحلي `normalized` (`E0597`).
//! أصلح توقيع `inspect_local_frame` بحيث يقبل `validator` استعارة المخزن المحلي `normalized`
//! لأي مدة صلاحية محلية دون تعديل `main`.

trait SliceValidator<'a> {
    fn validate(&self, frame: &'a [u8]) -> Result<usize, &'static str>;
}

struct AsciiPrefixValidator {
    prefix: &'static [u8],
}

impl<'a> SliceValidator<'a> for AsciiPrefixValidator {
    fn validate(&self, frame: &'a [u8]) -> Result<usize, &'static str> {
        if !frame.starts_with(self.prefix) {
            return Err("بادئة الإطار غير صالحة");
        }
        Ok(frame.len() - self.prefix.len())
    }
}

fn inspect_local_frame<'a, V>(raw: &[u8], validator: &V) -> Result<usize, &'static str>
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

fn main() {
    let validator = AsciiPrefixValidator { prefix: b"hdr:" };
    assert_eq!(inspect_local_frame(b"  HDR: payload  ", &validator), Ok(7));
    assert_eq!(
        inspect_local_frame(b"BAD: data", &validator),
        Err("بادئة الإطار غير صالحة")
    );
}
