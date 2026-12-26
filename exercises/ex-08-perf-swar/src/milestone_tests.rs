use super::*;
use std::mem::{align_of, size_of};

fn parsed_milestone_source() -> ex_guard_kit::ParsedSource {
    ex_guard_kit::ParsedSource::parse_cached_or_panic(include_str!("milestone.rs"))
}

#[test]
fn shard_metrics_aligned_to_64_byte_cache_line() {
    let ast = parsed_milestone_source();
    ast.assert_non_exhaustive("src/milestone.rs", &["FrameError"])
        .expect("حارس #[non_exhaustive] على FrameError");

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
    let parsed = parsed_milestone_source();
    let sum_body = parsed
        .fn_body("sum_latencies_chunked")
        .expect("يجب أن تبقى الدالة sum_latencies_chunked معرّفة في milestone.rs");
    assert!(
        uses_chunked_8_lanes(&sum_body, "u32"),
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
    let parsed = parsed_milestone_source();
    let swar_body = parsed
        .fn_body("count_error_flags_swar")
        .expect("يجب أن تبقى الدالة count_error_flags_swar معرّفة في milestone.rs");
    assert!(
        uses_swar_error_flag_scan(&swar_body),
        "يجب أن تستخدم count_error_flags_swar مسح SWAR بكتل 8 بايت (عبر delim_pair_mask_u64 أو تحميل كلمات u64 مع count_ones) بدل حلقة بايت ببايت ساذجة"
    );
    assert!(
        !swar_body.contains_ident("timestamps_ns") && !swar_body.contains_ident("latencies_ns"),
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
    let parsed = parsed_milestone_source();
    for forbidden_helper in ["is_ascii_alphanumeric", "is_ascii_graphic"] {
        assert!(
            !parsed.contains_call(forbidden_helper),
            "يُمنع استخدام `{forbidden_helper}` في milestone.rs؛ يجب استخدام validate_http_token_2lut"
        );
    }
    let inspect_body = parsed
        .fn_body("inspect_telemetry_frame")
        .expect("يجب أن تبقى الدالة inspect_telemetry_frame معرّفة في milestone.rs");
    for required in [
        "validate_http_token_2lut",
        "delim_pair_mask_u64",
        "comment_span_mask_u64",
    ] {
        assert!(
            inspect_body.contains_call(required),
            "يجب أن تعتمد inspect_telemetry_frame على `{required}` من وحدة swar_parsers بدل مسار قياسي مختصر"
        );
    }
    assert!(
        uses_chunked_8_lanes(&inspect_body, "u8"),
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

fn uses_chunked_8_lanes(body: &ex_guard_kit::FnBody<'_>, elem_ty: &str) -> bool {
    let has_chunk_8 = body.has_call_with_int_arg("chunks_exact", 8)
        || body.has_call_with_const_int_generic("as_chunks", 8)
        || (body.contains_method_or_path_call("as_chunks") && body.has_array_type_len(elem_ty, 8));
    let has_multi_lane =
        body.has_array_len_const(8) || (body.has_index_by_int(0) && body.has_index_by_int(7));
    has_chunk_8 && has_multi_lane
}

fn uses_swar_error_flag_scan(body: &ex_guard_kit::FnBody<'_>) -> bool {
    if body.contains_call("delim_pair_mask_u64") {
        return true;
    }
    let has_word_load = body.contains_call("from_le_bytes")
        || body.contains_call("from_ne_bytes")
        || body.contains_call("from_be_bytes");
    let has_8_byte_chunks = body.has_call_with_int_arg("chunks_exact", 8)
        || body.has_call_with_const_int_generic("as_chunks", 8)
        || body.has_call_with_int_arg("chunks", 8)
        || (body.contains_method_or_path_call("as_chunks") && body.has_array_type_len("u8", 8));
    has_word_load && has_8_byte_chunks && body.contains_call("count_ones")
}
