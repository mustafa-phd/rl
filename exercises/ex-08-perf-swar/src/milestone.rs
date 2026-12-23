//! # مشروع المرحلة للمستوى 8: محرّك فحص وتجميع القياسات الصفري التخصيص (`milestone`)
//!
//! يجمع هذا المشروع غير المحلول ركائز المستوى 8 الخمس بصفر تبعيات خارجية وتحت `#[forbid(unsafe_code)]`:
//! 1. **عزل سطر الكاش (`ShardMetrics`):** عدّادات ذرّية لكل شريحة تنفيذ بمحاذاة `64` بايت لمنع `False Sharing`.
//! 2. **تخطيط `SoA` والتجميع المقطّع (`SampleBatchSoa`):** تحويل `AoS -> SoA`، تجميع أزمنة الاستجابة بكتل 8 عناصر
//!    مع معالجة الذيل، وعدّ أعلام الأخطاء بمسح `SWAR` متوازٍ على 8 بايتات دون لمس الحقول الباردة.
//! 3. **خط أنابيب فحص الإطارات (`inspect_telemetry_frame`):** التحقق من رمز الترويسة (`RFC 9110`) بجدولَي Nibble
//!    عبر `validate_http_token_2lut`، تقنيع التعليقات السطرية `#...\n` عبر `comment_span_mask_u64`،
//!    عدّ الفواصل الهيكلية خارج التعليقات والنصوص عبر `delim_pair_mask_u64`، وحساب مجموع تحقق مقطّع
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
    /// غياب فاصل الترويسة `:` أو فشل رمز الترويسة أمام `:` في التحقق وفق `RFC 9110` (`validate_http_token_2lut`).
    InvalidHeaderToken,
    /// الإطار ينتهي بعلامة اقتباس `"` غير مغلقة خارج التعليقات.
    UnterminatedString,
}

/// ملخّص نتيجة فحص إطار قياس صالح.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameSummary {
    pub bytes: usize,
    pub structural_commas: usize,
    pub comment_bytes: usize,
    pub checksum: u64,
}

/// افحص إطار قياس نصّيًا بصيغة `header-token:payload` وحدّث عدّادات الشريحة [`ShardMetrics`]:
///
/// العقد المطلوب:
/// 1. استخرج رمز الترويسة قبل أول `:` وتحقّق منه عبر [`crate::swar_parsers::validate_http_token_2lut`].
///    إذا غاب `:` أو فشل التحقق، زِد `metrics.errors` بمقدار `1` وأعد `Err(FrameError::InvalidHeaderToken)`.
/// 2. امسح الإطار بكتل 64 بايت (8 كلمات `u64` عبر [`crate::swar_parsers::delim_pair_mask_u64`]) لحساب:
///    - قناع نطاق التعليقات السطرية `#...\n` عبر [`crate::swar_parsers::comment_span_mask_u64`]،
///      وسجّل عدد بايتات التعليقات في `comment_bytes`.
///    - عدد الفواصل الهيكلية `,` الواقعة **خارج** التعليقات (`#...\n`) و**خارج** النصوص المحصورة بين `"..."`
///      (تُتجاهل علامات `"` الواقعة داخل التعليقات). إذا بقي اقتباس غير مغلق عند نهاية الإطار، زِد
///      `metrics.errors` بمقدار `1` وأعد `Err(FrameError::UnterminatedString)`.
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
    todo!(
        "نفّذ خط أنابيب فحص الإطار: 2-LUT للترويسة + SWAR للتعليقات والفواصل + checksum + تحديث ShardMetrics"
    )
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
            "يجب أن تستخدم count_error_flags_swar مسح SWAR بكتل 8 بايت (عبر delim_pair_mask_u64 أو تحميل كلمات u64 مع count_ones) بدل حلقة بايت ببايت ساذجة"
        );
        assert!(
            !swar_body.contains("timestamps_ns") && !swar_body.contains("latencies_ns"),
            "يجب أن تقرأ count_error_flags_swar عمود error_flags فقط دون لمس timestamps_ns أو latencies_ns"
        );
    }

    #[test]
    fn inspect_telemetry_frame_handles_tokens_comments_quotes_and_metrics() {
        let metrics = ShardMetrics::new();

        let frame1 = b"x-node-1:k1=\"a,b\",k2=2 # comment,with,\"quote\"\nk3=3,k4=4";
        let s1 = inspect_telemetry_frame(frame1, &metrics).expect("إطار قياس صالح");
        assert_eq!(s1.bytes, frame1.len());
        assert_eq!(s1.structural_commas, 2);
        assert_eq!(s1.comment_bytes, b"# comment,with,\"quote\"".len());
        assert_eq!(
            s1.checksum,
            frame1.iter().map(|&b| u64::from(b)).sum::<u64>()
        );

        // إطار يتجاوز 64 بايت مع تعليق يمتد عبر حد 64 بايت
        let mut frame2 = b"metric_v2:a=1,b=2,".to_vec();
        frame2.extend_from_slice(&[b'x'; 42]);
        frame2.extend_from_slice(b"#long,comment,crossing,64,byte,boundary\nc=3,d=\"e,f\"");
        let s2 = inspect_telemetry_frame(&frame2, &metrics).expect("إطار متعدد الكتل صالح");
        assert_eq!(s2.bytes, frame2.len());
        assert_eq!(s2.structural_commas, 3);
        assert_eq!(
            s2.comment_bytes,
            b"#long,comment,crossing,64,byte,boundary".len()
        );
        assert_eq!(
            s2.checksum,
            frame2.iter().map(|&b| u64::from(b)).sum::<u64>()
        );

        assert_eq!(
            metrics.snapshot(),
            (2, (frame1.len() + frame2.len()) as u64, 0)
        );

        // فحص ثوابت المصدر: اشتراط بدائيات 2-LUT و SWAR وتجميع checksum بـ 8 مسارات
        let prod_src = strip_comments_and_tests(include_str!("milestone.rs"));
        for forbidden_helper in ["is_ascii_alphanumeric", "is_ascii_graphic"] {
            assert!(
                !prod_src.contains(forbidden_helper),
                "يُمنع استخدام `{forbidden_helper}` في milestone.rs؛ يجب استخدام validate_http_token_2lut"
            );
        }
        let inspect_body = extract_fn_body(&prod_src, "inspect_telemetry_frame")
            .expect("يجب أن تبقى الدالة inspect_telemetry_frame معرّفة في milestone.rs");
        for required in [
            "validate_http_token_2lut",
            "delim_pair_mask_u64",
            "comment_span_mask_u64",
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
    fn inspect_telemetry_frame_rejects_invalid_header_tokens_and_unterminated_strings() {
        let metrics = ShardMetrics::new();

        let bad_space = b"bad header:k=1";
        assert_eq!(
            inspect_telemetry_frame(bad_space, &metrics),
            Err(FrameError::InvalidHeaderToken)
        );

        let missing_colon = b"no-colon-here";
        assert_eq!(
            inspect_telemetry_frame(missing_colon, &metrics),
            Err(FrameError::InvalidHeaderToken)
        );

        let empty_header = b":k=1";
        assert_eq!(
            inspect_telemetry_frame(empty_header, &metrics),
            Err(FrameError::InvalidHeaderToken)
        );

        let unterminated = b"x-node:k=\"unclosed";
        assert_eq!(
            inspect_telemetry_frame(unterminated, &metrics),
            Err(FrameError::UnterminatedString)
        );

        assert_eq!(metrics.snapshot(), (0, 0, 4));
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
        if body.contains("delim_pair_mask_u64") {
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
