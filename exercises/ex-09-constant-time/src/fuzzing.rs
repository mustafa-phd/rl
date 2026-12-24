//! # درس 9.4: الاختبار العشوائي (`Fuzzing`) والمحلّلات المقاومة للانهيار (`Panic-Free`)
//!
//! الهدف: بناء دالة هدف اختبار عشوائي (`Fuzz Target Helper`) لتحليل تيار سجلات `TLV`
//! من أي شريحة بايتات اعتباطية `&'a [u8]` دون `panic!` ودون فيضان ودون استنزاف ذاكرة (`OOM`).
//!
//! ## شرح سريع لبنية Rust في هذا التمرين
//! - **`TlvRecord<'a>`:** سجل صفري النسخ يستعير شريحة `value: &'a [u8]` مباشرةً من
//!   المدخل الأصلي، فلا ينسخ بيانات كل حقل على الكومة.
//! - **`split_at_checked(n)`:** تعيد `None` بأمان عندما تكون الشريحة أقصر من `n` بدل
//!   إحداث `panic! (index out of bounds)` الذي يلتقطه `cargo-fuzz` كثغرة DoS فورية.

/// الحد الأقصى لعدد سجلات `TLV` المسموح بتحليلها في نداء واحد (حماية ضد استنزاف الذاكرة).
pub const MAX_TLV_RECORDS: usize = 64;

/// سجل `TLV` (`Tag-Length-Value`) صفري النسخ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlvRecord<'a> {
    pub tag: u8,
    pub value: &'a [u8],
}

/// أخطاء تحليل تيار سجلات `TLV`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlvError {
    /// ترويسة السجل (`3` بايتات) أو حمولته مقطوعة قبل اكتمالها.
    Truncated,
    /// تجاوز تيار المدخلات السقف الأمني [`MAX_TLV_RECORDS`].
    TooManyRecords,
}

/// حلّل تيارًا من سجلات `TLV` بصيغة `[tag: u8][len: u16 Big-Endian][value: len bytes]`
/// من أي مدخل غير موثوق دون `panic!` أو فيضان أو تخصيص غير محدود.
///
/// ## الثوابت الأمنية وأولوية الأخطاء:
/// - المدخل الفارغ يُعيد `Ok(Vec::new())`.
/// - افحص بلوغ سقف السجلات [`MAX_TLV_RECORDS`] قبل قراءة ترويسة السجل التالي
///   (بحيث يُعيد أي تيار يتجاوز 64 سجلًا `Err(TlvError::TooManyRecords)` حتى لو كانت البايتات التالية مبتورة).
/// - أي ترويسة مقطوعة (`< 3` بايتات) أو حمولة أقصر من الطول المعلَن تُعيد `Err(TlvError::Truncated)`.
/// - كل سجل ناتج يستعير شريحته `value: &'a [u8]` صفرية النسخ من `input`.
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
#[allow(clippy::needless_lifetimes)]
pub fn fuzz_parse_tlv<'a>(input: &'a [u8]) -> Result<Vec<TlvRecord<'a>>, TlvError> {
    todo!("نفّذ محلّل تيار TLV صفري النسخ وبسقف MAX_TLV_RECORDS دون panic!")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fuzz_parse_tlv_decodes_empty_and_multi_record_streams() {
        let ast = ex_guard_kit::ParsedSource::parse(include_str!("fuzzing.rs"))
            .expect("fuzzing.rs must parse cleanly");
        ast.assert_non_exhaustive("src/fuzzing.rs", &["TlvError"])
            .expect("حارس #[non_exhaustive] على TlvError");

        assert_eq!(fuzz_parse_tlv(b""), Ok(Vec::new()));

        // سجلان: (0x0A, [0xCA, 0xFE]) ثم (0x0B, [])
        let stream = [0x0A, 0x00, 0x02, 0xCA, 0xFE, 0x0B, 0x00, 0x00];
        assert_eq!(
            fuzz_parse_tlv(&stream),
            Ok(vec![
                TlvRecord {
                    tag: 0x0A,
                    value: &[0xCA, 0xFE],
                },
                TlvRecord {
                    tag: 0x0B,
                    value: &[],
                },
            ])
        );

        // سجل بطول >= 256 بايت (300 = 0x012C بترتيب Big-Endian) متبوعًا بسجل لاحق لمنع اقتطاع الطول لبايت واحد
        let big_payload = [0xABu8; 300];
        let mut big_stream = Vec::with_capacity(3 + big_payload.len() + 4);
        big_stream.push(0x0C);
        big_stream.extend_from_slice(&(big_payload.len() as u16).to_be_bytes());
        big_stream.extend_from_slice(&big_payload);
        big_stream.extend_from_slice(&[0x0D, 0x00, 0x01, 0x42]);
        assert_eq!(
            fuzz_parse_tlv(&big_stream),
            Ok(vec![
                TlvRecord {
                    tag: 0x0C,
                    value: &big_payload,
                },
                TlvRecord {
                    tag: 0x0D,
                    value: &[0x42],
                },
            ])
        );
    }

    #[test]
    fn fuzz_parse_tlv_regression_corpus_rejects_truncated_and_overflowing_inputs() {
        // عينات تراجع مماثلة لملفات fuzz/artifacts/crash-*
        let crash_samples: &[&[u8]] = &[
            &[0x01],                         // ترويسة من بايت واحد
            &[0x01, 0x00],                   // ترويسة من بايتين
            &[0x01, 0xFF, 0xFF, 0xAA],       // طول u16::MAX (65535) مع بايت واحد فقط
            &[0x01, 0x00, 0x01, 0xAA, 0x02], // سجل أول سليم يتبعه سجل ثانٍ مقطوع
        ];
        for sample in crash_samples {
            assert_eq!(fuzz_parse_tlv(sample), Err(TlvError::Truncated));
        }
    }

    #[test]
    fn fuzz_parse_tlv_enforces_max_records_bound() {
        let mut ok_64 = Vec::with_capacity(MAX_TLV_RECORDS * 3);
        for i in 0..MAX_TLV_RECORDS {
            ok_64.extend_from_slice(&[i as u8, 0x00, 0x00]);
        }
        assert_eq!(fuzz_parse_tlv(&ok_64).unwrap().len(), MAX_TLV_RECORDS);

        // السجل 65 يُرفض بسقف TooManyRecords لمنع استنزاف الذاكرة
        let mut too_many = ok_64.clone();
        too_many.extend_from_slice(&[0xFF, 0x00, 0x00]);
        assert_eq!(fuzz_parse_tlv(&too_many), Err(TlvError::TooManyRecords));

        // حتى مع ترويسة ناقصة (1 أو 2 بايت) بعد 64 سجلًا سليمًا، يسبق TooManyRecords خطأ Truncated
        let mut trailing_one = ok_64.clone();
        trailing_one.push(0xFF);
        assert_eq!(fuzz_parse_tlv(&trailing_one), Err(TlvError::TooManyRecords));

        let mut trailing_two = ok_64;
        trailing_two.extend_from_slice(&[0xFF, 0x00]);
        assert_eq!(fuzz_parse_tlv(&trailing_two), Err(TlvError::TooManyRecords));
    }
}
