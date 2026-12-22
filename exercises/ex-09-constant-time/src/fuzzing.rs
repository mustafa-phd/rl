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
/// ## القواعد الإلزامية:
/// 1. إذا كان `input` فارغًا، أعد `Ok(Vec::new())`.
/// 2. في كل دورة ما دامت الشريحة المتبقية غير فارغة:
///    - تحقق أولًا: إذا بلغ عدد السجلات [`MAX_TLV_RECORDS`]، أعد `Err(TlvError::TooManyRecords)`.
///    - افصل أول `3` بايتات عبر `rest.split_at_checked(3)`؛ إن كانت ناقصة أعد `Err(TlvError::Truncated)`.
///    - احسب `tag = hdr[0]` و `len = u16::from_be_bytes([hdr[1], hdr[2]])`.
///    - افصل `usize::from(len)` بايت عبر `after_hdr.split_at_checked(usize::from(len))`؛
///      إن كانت ناقصة أعد `Err(TlvError::Truncated)`.
///    - أضف `TlvRecord { tag, value }` وتابع على الباقي.
#[allow(unused_variables, clippy::needless_lifetimes)]
pub fn fuzz_parse_tlv<'a>(input: &'a [u8]) -> Result<Vec<TlvRecord<'a>>, TlvError> {
    todo!("حلّل تيار TLV بأمان عبر split_at_checked وبسقف MAX_TLV_RECORDS دون panic!")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// محلّل مرجعي بسيط جدًا (`Reference Oracle`) للاختبار التفاضلي.
    fn oracle_parse_tlv(input: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, TlvError> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos < input.len() {
            if out.len() == MAX_TLV_RECORDS {
                return Err(TlvError::TooManyRecords);
            }
            let hdr_end = pos.checked_add(3).ok_or(TlvError::Truncated)?;
            if hdr_end > input.len() {
                return Err(TlvError::Truncated);
            }
            let tag = input[pos];
            let len = usize::from(u16::from_be_bytes([input[pos + 1], input[pos + 2]]));
            let val_end = hdr_end.checked_add(len).ok_or(TlvError::Truncated)?;
            if val_end > input.len() {
                return Err(TlvError::Truncated);
            }
            out.push((tag, input[hdr_end..val_end].to_vec()));
            pos = val_end;
        }
        Ok(out)
    }

    #[test]
    fn fuzz_parse_tlv_decodes_empty_and_multi_record_streams() {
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

    #[test]
    fn fuzz_parse_tlv_matches_reference_oracle_on_pseudo_random_corpus() {
        // محاكاة حتمية لـ 256 عينة عشوائية (xorshift64 بصفر تبعيات) للتحقق التفاضلي
        let mut state = 0x5EED_CAFE_1234_5678u64;
        let mut next_u8 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state & 0xFF) as u8
        };

        for case in 0..256 {
            let len = (case % 32) as usize;
            let buf: Vec<u8> = (0..len).map(|_| next_u8()).collect();
            let actual = fuzz_parse_tlv(&buf).map(|recs| {
                recs.into_iter()
                    .map(|r| (r.tag, r.value.to_vec()))
                    .collect()
            });
            let expected = oracle_parse_tlv(&buf);
            assert_eq!(actual, expected, "differential mismatch on case {case}");
        }
    }
}
