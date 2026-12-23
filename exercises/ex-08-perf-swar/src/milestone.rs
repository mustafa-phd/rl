//! # مشروع المرحلة للمستوى 8: محرّك فحص وتجميع القياسات الصفري التخصيص (`milestone`)
//!
//! يجمع هذا المشروع غير المحلول ركائز المستوى 8 الخمس بصفر تبعيات خارجية وتحت `#[forbid(unsafe_code)]`:
//! 1. **عزل سطر الكاش (`ShardMetrics`):** عدّادات ذرّية لكل شريحة تنفيذ بمحاذاة `64` بايت لمنع `False Sharing`.
//! 2. **تخطيط `SoA` والتجميع المقطّع (`SampleBatchSoa`):** تحويل `AoS -> SoA`، تجميع أزمنة الاستجابة بكتل 8 عناصر
//!    مع معالجة الذيل، وعدّ أعلام الأخطاء بمسح `SWAR` متوازٍ على 8 بايتات دون لمس الحقول الباردة.
//! 3. **خط أنابيب فحص الإطارات (`inspect_telemetry_frame`):** التحقق من `UTF-8` بمسار `ASCII` السريع،
//!    عدّ الفواصل الهيكلية خارج النصوص مع احترام التهريب بـ `\` وكشف النصوص غير المغلقة، وحساب مجموع تحقق مقطّع
//!    مع تحديث [`ShardMetrics`] ذرّيًا.

use std::sync::atomic::{AtomicU64, Ordering};

/// عدّادات ذرّية خاصة بشريحة معالجة واحدة (`Shard`) لمنع التشارك الزائف (`False Sharing`).
///
/// العقد المطلوب:
/// - يجب أن تكون محاذاة [`ShardMetrics`] وحجمها `64` بايت بالضبط (سطر كاش كامل).
/// - يجب أن تفصل مسافة لا تقل عن `64` بايت بين أي عنصرَين متجاورَين داخل `[ShardMetrics; N]`.
#[derive(Debug)]
pub struct ShardMetrics {
    pub frames: AtomicU64,
    pub bytes: AtomicU64,
    pub errors: AtomicU64,
}

impl ShardMetrics {
    pub const fn new() -> Self {
        Self {
            frames: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            errors: AtomicU64::new(0),
        }
    }

    /// أعد لقطة `(frames, bytes, errors)` الحالية بقراءة ذرّية متسقة.
    pub fn snapshot(&self) -> (u64, u64, u64) {
        (
            self.frames.load(Ordering::Relaxed),
            self.bytes.load(Ordering::Relaxed),
            self.errors.load(Ordering::Relaxed),
        )
    }
}

impl Default for ShardMetrics {
    fn default() -> Self {
        Self::new()
    }
}

/// عيّنة قياس واحدة بنمط `AoS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SampleAos {
    pub timestamp_ns: u64,
    pub latency_ns: u32,
    pub error_flag: u8,
}

/// دفعة قياسات منظّمة بنمط `SoA` لعزل الأعمدة الساخنة عن الحقول الباردة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SampleBatchSoa {
    pub timestamps_ns: Vec<u64>,
    pub latencies_ns: Vec<u32>,
    pub error_flags: Vec<u8>,
}

impl SampleBatchSoa {
    /// حوّل شريحة [`SampleAos`] إلى دفعة [`SampleBatchSoa`] مع حجز السعة مسبقًا لكل عمود.
    #[expect(
        unused_variables,
        reason = "معامل غير مستخدم في قالب البداية حتى يكتمل الحل"
    )]
    pub fn from_aos(samples: &[SampleAos]) -> Self {
        todo!("حوّل شريحة SampleAos إلى أعمدة SampleBatchSoa")
    }

    /// احسب مجموع `latencies_ns` كـ `u64` (بلا فيضان `u32`) باستخدام تجميع مقطّع بكتل 8 عناصر + ذيل.
    pub fn sum_latencies_chunked(&self) -> u64 {
        todo!("اجمع latencies_ns بكتل 8 عناصر ومعالجة الذيل إلى u64")
    }

    /// عدّ القيم المساوية لـ `1` في عمود `error_flags` بكتل 8 بايت (`SWAR`) مع تقنيع الذيل
    /// دون قراءة `timestamps_ns` أو `latencies_ns`.
    pub fn count_error_flags_swar(&self) -> usize {
        todo!("عدّ أعلام الخطأ (== 1) عبر مسح SWAR بكتل 8 بايت وتقنيع الذيل")
    }
}

/// أخطاء فحص إطار القياس في خط الأنابيب.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// الإطار يحتوي تسلسل `UTF-8` غير صالح (Overlong أو Surrogate أو مبتور).
    InvalidUtf8,
    /// الإطار ينتهي بعلامة اقتباس `"` غير مغلقة.
    UnterminatedString,
}

/// ملخّص نتيجة فحص إطار قياس صالح.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameSummary {
    pub bytes: usize,
    pub structural_commas: usize,
    pub checksum: u64,
    pub ascii_fast_path: bool,
}

/// افحص إطار قياس نصّيًا (JSON/CSV-like) وحدّث عدّادات الشريحة [`ShardMetrics`]:
///
/// العقد المطلوب:
/// 1. تحقّق من صلاحية `UTF-8` (مع رصد `ascii_fast_path = true` إذا كانت جميع بايتات الإطار `< 0x80`).
///    عند الفشل، زِد `metrics.errors` بمقدار `1` وأعد `Err(FrameError::InvalidUtf8)`.
/// 2. احسب عدد الفواصل الهيكلية `,` الواقعة **خارج** النصوص المحصورة بين `"..."` مع احترام سلاسل التهريب
///    بـ `\` (الفردية والزوجية) عبر حدود الكتل. إذا بقي اقتباس غير مغلق عند نهاية الإطار، زِد
///    `metrics.errors` بمقدار `1` وأعد `Err(FrameError::UnterminatedString)`.
/// 3. احسب `checksum` كمجموع `u64` الملتفّ لقيم جميع بايتات `frame` (مقسّمًا إلى 8 مسارات عمودية + ذيل).
/// 4. عند النجاح، زِد `metrics.frames` بمقدار `1` و `metrics.bytes` بمقدار `frame.len() as u64`.
#[expect(
    unused_variables,
    reason = "معامل غير مستخدم في قالب البداية حتى يكتمل الحل"
)]
pub fn inspect_telemetry_frame(
    frame: &[u8],
    metrics: &ShardMetrics,
) -> Result<FrameSummary, FrameError> {
    todo!("نفّذ خط أنابيب فحص الإطار: UTF-8 + SWAR للفواصل والتهريب + checksum + تحديث ShardMetrics")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, size_of};

    #[test]
    fn shard_metrics_aligned_to_64_byte_cache_line() {
        let shards = [ShardMetrics::new(), ShardMetrics::new()];
        assert_eq!(align_of::<ShardMetrics>(), 64);
        assert_eq!(size_of::<ShardMetrics>(), 64);

        let a0 = (&raw const shards[0]) as usize;
        let a1 = (&raw const shards[1]) as usize;
        assert_eq!(a0 % 64, 0);
        assert_eq!(a1 % 64, 0);
        assert!(a1.saturating_sub(a0) >= 64);
    }

    #[test]
    fn sample_batch_soa_aggregates_latencies_without_u32_overflow() {
        let mut samples = Vec::new();
        for i in 0..19u64 {
            samples.push(SampleAos {
                timestamp_ns: 1_000 + i,
                latency_ns: u32::MAX - 10,
                error_flag: u8::from(i % 4 == 0),
            });
        }
        let batch = SampleBatchSoa::from_aos(&samples);
        assert_eq!(batch.timestamps_ns.len(), 19);
        assert_eq!(batch.latencies_ns.len(), 19);
        assert_eq!(batch.error_flags.len(), 19);

        let expected_sum: u64 = 19u64 * u64::from(u32::MAX - 10);
        assert_eq!(batch.sum_latencies_chunked(), expected_sum);

        let empty = SampleBatchSoa::from_aos(&[]);
        assert_eq!(empty.sum_latencies_chunked(), 0);

        // فحص ثوابت المصدر: اشتراط تجميع مقطّع بكتل 8 عناصر ومسارات تجميع متعددة بدل حلقة قياسية مفردة
        let prod_src = strip_comments_and_tests(include_str!("milestone.rs"));
        let sum_body = extract_fn_body(&prod_src, "sum_latencies_chunked")
            .expect("يجب أن تبقى الدالة sum_latencies_chunked معرّفة في milestone.rs");
        assert!(
            uses_chunked_8_lanes(sum_body, "u32"),
            "يجب أن تستخدم sum_latencies_chunked تقطيع 8 عناصر (chunks_exact(8) أو as_chunks::<8>()) مع تجميع متعدد المسارات (مثل [0u64; 8]) بدل حلقة قياسية مفردة"
        );
    }

    #[test]
    fn sample_batch_soa_counts_error_flags_via_swar_with_tails() {
        let flags = [
            1u8, 0, 2, 1, 0, 0xFF, 1, 0, // كتلة 0: ثلاثة أعلام == 1
            0, 1, 0, 1, 0x02, // ذيل 5 بايت: علمان == 1
        ];
        let samples: Vec<SampleAos> = flags
            .iter()
            .enumerate()
            .map(|(i, &f)| SampleAos {
                timestamp_ns: i as u64,
                latency_ns: 100,
                error_flag: f,
            })
            .collect();
        let batch = SampleBatchSoa::from_aos(&samples);
        assert_eq!(batch.count_error_flags_swar(), 5);

        let empty = SampleBatchSoa::from_aos(&[]);
        assert_eq!(empty.count_error_flags_swar(), 0);

        // فحص ثوابت المصدر: اشتراط مسح SWAR بكتل 8 بايت دون لمس الحقول الباردة
        let prod_src = strip_comments_and_tests(include_str!("milestone.rs"));
        let swar_body = extract_fn_body(&prod_src, "count_error_flags_swar")
            .expect("يجب أن تبقى الدالة count_error_flags_swar معرّفة في milestone.rs");
        assert!(
            uses_swar_error_flag_scan(swar_body),
            "يجب أن تستخدم count_error_flags_swar مسح SWAR بكتل 8 بايت (عبر eq_mask_u64 أو تحميل كلمات u64 مع count_ones) بدل حلقة بايت ببايت ساذجة"
        );
        assert!(
            !swar_body.contains("timestamps_ns") && !swar_body.contains("latencies_ns"),
            "يجب أن تقرأ count_error_flags_swar عمود error_flags فقط دون لمس timestamps_ns أو latencies_ns"
        );
    }

    #[test]
    fn inspect_telemetry_frame_handles_ascii_utf8_escapes_and_metrics() {
        let metrics = ShardMetrics::new();

        let ascii = br##"{"node":"s1,s2","note":"a\"b\\","vals":[-1,-2]}"##;
        let s1 = inspect_telemetry_frame(ascii, &metrics).expect("إطار ASCII صالح");
        assert!(s1.ascii_fast_path);
        assert_eq!(s1.bytes, ascii.len());
        assert_eq!(s1.structural_commas, 3);
        assert_eq!(
            s1.checksum,
            ascii.iter().map(|&b| u64::from(b)).sum::<u64>()
        );

        let utf8 = "مرحبا,\"أ,ب\",🚀,1".as_bytes();
        let s2 = inspect_telemetry_frame(utf8, &metrics).expect("إطار UTF-8 صالح");
        assert!(!s2.ascii_fast_path);
        assert_eq!(s2.bytes, utf8.len());
        assert_eq!(s2.structural_commas, 3);
        assert_eq!(s2.checksum, utf8.iter().map(|&b| u64::from(b)).sum::<u64>());

        assert_eq!(
            metrics.snapshot(),
            (2, (ascii.len() + utf8.len()) as u64, 0)
        );

        // فحص ثوابت المصدر: منع str::from_utf8 واشتراط بدائيات 3-LUT و SWAR وتجميع checksum بـ 8 مسارات
        let prod_src = strip_comments_and_tests(include_str!("milestone.rs"));
        assert!(
            !prod_src.contains("from_utf8"),
            "يُمنع استخدام str::from_utf8 في milestone.rs؛ يجب استخدام validate_utf8_3lut"
        );
        let inspect_body = extract_fn_body(&prod_src, "inspect_telemetry_frame")
            .expect("يجب أن تبقى الدالة inspect_telemetry_frame معرّفة في milestone.rs");
        for required in [
            "validate_utf8_3lut",
            "eq_mask_u64",
            "prefix_xor",
            "compute_escaped_mask_u64",
        ] {
            assert!(
                inspect_body.contains(required),
                "يجب أن تعتمد inspect_telemetry_frame على `{required}` من وحدة swar_parsers بدل مسار قياسي مختصر"
            );
        }
        assert!(
            uses_chunked_8_lanes(inspect_body, "u8"),
            "يجب أن تحسب inspect_telemetry_frame مجموع checksum بتقطيع 8 بايتات (chunks_exact(8) أو as_chunks::<8>()) ومسارات تجميع متعددة"
        );
    }

    #[test]
    fn inspect_telemetry_frame_rejects_invalid_utf8_and_unterminated_strings() {
        let metrics = ShardMetrics::new();

        let bad_utf8 = &[b'{', b'"', 0xED, 0xA0, 0x80, b'"', b'}'];
        assert_eq!(
            inspect_telemetry_frame(bad_utf8, &metrics),
            Err(FrameError::InvalidUtf8)
        );

        let overlong = &[0xC0, 0x80];
        assert_eq!(
            inspect_telemetry_frame(overlong, &metrics),
            Err(FrameError::InvalidUtf8)
        );

        let unterminated = br#"{"k":"unclosed\"#;
        assert_eq!(
            inspect_telemetry_frame(unterminated, &metrics),
            Err(FrameError::UnterminatedString)
        );

        assert_eq!(metrics.snapshot(), (0, 0, 3));
    }

    fn compact_whitespace(src: &str) -> String {
        src.chars().filter(|c| !c.is_whitespace()).collect()
    }

    fn uses_chunked_8_lanes(body: &str, elem_ty: &str) -> bool {
        let compact = compact_whitespace(body);
        let typed_chunks = format!("[{elem_ty};8]");
        let has_chunk_8 = compact.contains("chunks_exact(8)")
            || compact.contains("as_chunks::<8>()")
            || (compact.contains("as_chunks()") && compact.contains(&typed_chunks));
        let has_multi_lane =
            compact.contains(";8]") || (compact.contains("[0]") && compact.contains("[7]"));
        has_chunk_8 && has_multi_lane
    }

    fn uses_swar_error_flag_scan(body: &str) -> bool {
        if body.contains("eq_mask_u64") {
            return true;
        }
        let compact = compact_whitespace(body);
        let has_word_load = body.contains("from_le_bytes")
            || body.contains("from_ne_bytes")
            || body.contains("from_be_bytes");
        let has_8_byte_chunks = compact.contains("chunks_exact(8)")
            || compact.contains("as_chunks::<8>()")
            || compact.contains("chunks(8)")
            || (compact.contains("as_chunks()") && compact.contains("[u8;8]"));
        has_word_load && has_8_byte_chunks && body.contains("count_ones")
    }

    fn strip_comments_and_tests(src: &str) -> String {
        let head = src.split("#[cfg(test)]").next().unwrap_or(src);
        let bytes = head.as_bytes();
        let mut out = String::with_capacity(head.len());
        let mut i = 0;
        let mut block_depth = 0usize;
        let mut in_string = false;

        while i < bytes.len() {
            if block_depth > 0 {
                if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    block_depth += 1;
                    i += 2;
                } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    block_depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if in_string {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    in_string = false;
                }
                i += 1;
                continue;
            }
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_depth = 1;
                i += 2;
                continue;
            }
            if bytes[i] == b'\'' {
                if i + 3 < bytes.len() && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'' {
                    out.push(' ');
                    i += 4;
                    continue;
                }
                if i + 2 < bytes.len() && bytes[i + 1] != b'\'' && bytes[i + 2] == b'\'' {
                    out.push(' ');
                    i += 3;
                    continue;
                }
            }
            if bytes[i] == b'"' {
                in_string = true;
                out.push('"');
                i += 1;
                continue;
            }
            let ch = head[i..].chars().next().expect("valid utf-8 char");
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    fn extract_fn_body<'a>(src: &'a str, fn_name: &str) -> Option<&'a str> {
        let needle = format!("fn {fn_name}");
        let start = src.find(&needle)?;
        let rest = &src[start + needle.len()..];
        let open_rel = rest.find('{')?;
        let body_start = start + needle.len() + open_rel;
        let mut depth = 0usize;
        for (offset, ch) in src[body_start..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(&src[body_start..=body_start + offset]);
                    }
                }
                _ => {}
            }
        }
        None
    }
}
