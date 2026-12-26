use super::*;

fn default_test_limits() -> GrpcWebDecodeLimits {
    GrpcWebDecodeLimits::new(1024, 16, 4096).unwrap()
}

fn data_frame(bytes: &[u8]) -> GrpcWebFrame {
    GrpcWebFrame::Data(bytes.to_vec())
}

fn ok_trailers_frame() -> GrpcWebFrame {
    GrpcWebFrame::Trailers(vec![("grpc-status".into(), "0".into())])
}

fn valid_cors_policy() -> GrpcWebCorsPolicy {
    GrpcWebCorsPolicy::try_new(
        "https://app.example.com",
        CorsCredentialsMode::AllowCredentials,
        &["POST", "OPTIONS"],
        &["x-grpc-web", "content-type", "x-user-agent", "grpc-timeout"],
        &["grpc-status", "grpc-message", "grpc-status-details-bin"],
    )
    .expect("default test CORS policy should be valid")
}

#[test]
fn grpc_web_roundtrip_data_and_trailers_frames() {
    let frames = vec![
        GrpcWebFrame::Data(vec![0x08, 0x2a, 0x12, 0x04, b'r', b'u', b's', b't']),
        GrpcWebFrame::Trailers(vec![
            ("grpc-status".into(), "0".into()),
            ("grpc-message".into(), "ok".into()),
        ]),
    ];

    let wire = encode_grpc_web_frames(&frames).unwrap();
    assert_eq!(wire[0], GRPC_WEB_DATA_FLAG);
    let decoded = decode_grpc_web_frames(&wire, default_test_limits()).unwrap();
    assert_eq!(decoded, frames);

    // اختبار الوضع النصي (grpc-web-text) بـ Base64 القياسي المبطَّن
    let text_wire = encode_grpc_web_text_demo(&frames).unwrap();
    assert_eq!(
        decode_grpc_web_text_demo(&text_wire, default_test_limits()).unwrap(),
        frames
    );
}

#[test]
fn grpc_web_text_uses_standard_padded_base64_and_rejects_base64url() {
    // بايتات تُنتج المحرفين '+' و'/' بالإضافة إلى الحشو '=' في Base64 القياسي (RFC 4648).
    let frames = vec![GrpcWebFrame::Data(vec![0xfb, 0xff, 0xbf, 0x3e, 0x3f])];
    let encoded = encode_grpc_web_text_demo(&frames).unwrap();
    assert!(
        encoded.contains('+'),
        "expected '+' in standard Base64: {encoded}"
    );
    assert!(
        encoded.contains('/'),
        "expected '/' in standard Base64: {encoded}"
    );
    assert!(
        encoded.ends_with('='),
        "expected '=' padding in standard Base64: {encoded}"
    );
    assert_eq!(
        decode_grpc_web_text_demo(&encoded, default_test_limits()).unwrap(),
        frames
    );

    // رفض محارف base64url ('-' و'_') ورفض السلاسل غير المبطَّنة
    let as_base64url = encoded
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_string();
    assert_eq!(
        decode_grpc_web_text_demo(&as_base64url, default_test_limits()),
        Err(GrpcWebError::InvalidBase64)
    );
    let padded_base64url = encoded.replace('+', "-").replace('/', "_");
    assert_eq!(
        decode_grpc_web_text_demo(&padded_base64url, default_test_limits()),
        Err(GrpcWebError::InvalidBase64)
    );

    // دعم كتل Base64 قياسية مبطَّنة متلاصقة (كما يسمح بروتوكول grpc-web-text)
    let data_frame = GrpcWebFrame::Data(vec![0x01, 0x02]);
    let trailers_frame = GrpcWebFrame::Trailers(vec![("grpc-status".into(), "0".into())]);
    let chunk1 = encode_grpc_web_text_demo(std::slice::from_ref(&data_frame)).unwrap();
    let chunk2 = encode_grpc_web_text_demo(std::slice::from_ref(&trailers_frame)).unwrap();
    assert!(chunk1.ends_with('='));
    let concatenated = format!("{chunk1}{chunk2}");
    assert_eq!(
        decode_grpc_web_text_demo(&concatenated, default_test_limits()).unwrap(),
        vec![data_frame, trailers_frame]
    );
}

#[test]
fn grpc_web_rejects_trailer_crlf_colon_and_nul_injection() {
    // رفض مفتاح فارغ أو يحتوي على ':' أو مسافة أو CRLF
    for bad_key in ["", "grpc:status", "grpc status", "x-a\r\nx-b", "x-a\nx-b"] {
        let err =
            encode_grpc_web_frames(&[GrpcWebFrame::Trailers(vec![(bad_key.into(), "0".into())])])
                .unwrap_err();
        assert_eq!(err, GrpcWebError::InvalidTrailerKey(bad_key.into()));
    }

    // رفض قيمة تحتوي على حقن CRLF أو CR/LF منفرد أو NUL
    for bad_val in ["ok\r\ngrpc-status: 0", "ok\rbad", "ok\nbad", "ok\0bad"] {
        let err = encode_grpc_web_frames(&[GrpcWebFrame::Trailers(vec![(
            "grpc-message".into(),
            bad_val.into(),
        )])])
        .unwrap_err();
        assert_eq!(
            err,
            GrpcWebError::InvalidTrailerValue("grpc-message".into())
        );
    }

    // رفض LF منفرد أو CR منفرد أو مفتاح تذييل غير صالح أثناء فك الترميز
    let raw_trailer = |payload: &[u8]| -> Vec<u8> {
        let mut buf = vec![GRPC_WEB_TRAILER_FLAG];
        buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        buf.extend_from_slice(payload);
        buf
    };

    assert!(matches!(
        decode_grpc_web_frames(
            &raw_trailer(b"grpc-status: 0\ngrpc-message: ok\n"),
            default_test_limits()
        ),
        Err(GrpcWebError::MalformedTrailerLine(_))
    ));
    assert!(matches!(
        decode_grpc_web_frames(
            &raw_trailer(b"grpc-status: 0\rgrpc-message: ok\r\n"),
            default_test_limits()
        ),
        Err(GrpcWebError::MalformedTrailerLine(_))
    ));
    assert_eq!(
        decode_grpc_web_frames(&raw_trailer(b"bad key: 0\r\n"), default_test_limits()),
        Err(GrpcWebError::InvalidTrailerKey("bad key".into()))
    );
    assert_eq!(
        decode_grpc_web_frames(&raw_trailer(b"grpc-status: 0\0\r\n"), default_test_limits()),
        Err(GrpcWebError::InvalidTrailerValue("grpc-status".into()))
    );
}

#[test]
fn grpc_web_enforces_terminal_trailer_framing() {
    let data = data_frame(&[1, 2, 3]);
    let trailers = ok_trailers_frame();

    // عدة إطارات بيانات يتبعها إطار تذييل واحد: صالح (Server Streaming)
    let valid_stream = vec![
        data_frame(&[1, 2, 3]),
        data_frame(&[1, 2, 3]),
        ok_trailers_frame(),
    ];
    let wire = encode_grpc_web_frames(&valid_stream).unwrap();
    assert_eq!(
        decode_grpc_web_frames(&wire, default_test_limits()).unwrap(),
        valid_stream
    );

    // رفض إطار بيانات بعد التذييل عند الترميز
    assert_eq!(
        encode_grpc_web_frames(&[ok_trailers_frame(), data_frame(&[1, 2, 3])]),
        Err(GrpcWebError::FrameAfterTrailers)
    );
    // رفض تذييل مكرر عند الترميز
    assert_eq!(
        encode_grpc_web_frames(&[ok_trailers_frame(), ok_trailers_frame()]),
        Err(GrpcWebError::DuplicateTrailers)
    );

    // رفض إطار بيانات بعد التذييل عند فك الترميز
    let mut wire_data_after_trailers =
        encode_grpc_web_frames(std::slice::from_ref(&trailers)).unwrap();
    wire_data_after_trailers
        .extend_from_slice(&encode_grpc_web_frames(std::slice::from_ref(&data)).unwrap());
    assert_eq!(
        decode_grpc_web_frames(&wire_data_after_trailers, default_test_limits()),
        Err(GrpcWebError::FrameAfterTrailers)
    );

    // رفض تذييل مكرر عند فك الترميز
    let mut wire_dup_trailers = encode_grpc_web_frames(std::slice::from_ref(&trailers)).unwrap();
    wire_dup_trailers
        .extend_from_slice(&encode_grpc_web_frames(std::slice::from_ref(&trailers)).unwrap());
    assert_eq!(
        decode_grpc_web_frames(&wire_dup_trailers, default_test_limits()),
        Err(GrpcWebError::DuplicateTrailers)
    );
}

#[test]
fn grpc_web_decoder_enforces_limits_and_validates_flags() {
    let oversized = encode_grpc_web_frames(&[GrpcWebFrame::Data(vec![0u8; 128])]).unwrap();
    assert_eq!(
        decode_grpc_web_frames(&oversized, GrpcWebDecodeLimits::new(64, 16, 1024).unwrap()),
        Err(GrpcWebError::FrameTooLarge { len: 128, max: 64 })
    );

    let bad_flag = [0x01, 0x00, 0x00, 0x00, 0x00];
    assert_eq!(
        decode_grpc_web_frames(&bad_flag, GrpcWebDecodeLimits::new(64, 16, 1024).unwrap()),
        Err(GrpcWebError::UnsupportedFlag(0x01))
    );

    // إغراق إطارات صغيرة يتجاوز max_frames
    let many_small = vec![GrpcWebFrame::Data(vec![1]); 5];
    let wire = encode_grpc_web_frames(&many_small).unwrap();
    assert_eq!(
        decode_grpc_web_frames(&wire, GrpcWebDecodeLimits::new(64, 4, 1024).unwrap()),
        Err(GrpcWebError::TooManyFrames { max: 4 })
    );

    // تجاوز الميزانية الكلية max_total_bytes في الوضع الثنائي والنصي
    assert_eq!(
        decode_grpc_web_frames(&wire, GrpcWebDecodeLimits::new(64, 16, 16).unwrap()),
        Err(GrpcWebError::TotalBytesExceeded {
            total: wire.len(),
            max: 16
        })
    );
    let text_wire = encode_grpc_web_text_demo(&many_small).unwrap();
    assert_eq!(
        decode_grpc_web_text_demo(&text_wire, GrpcWebDecodeLimits::new(64, 16, 16).unwrap()),
        Err(GrpcWebError::TotalBytesExceeded {
            total: wire.len(),
            max: 16
        })
    );
}

#[test]
fn grpc_web_content_type_and_cors_policy_validation() {
    assert_eq!(
        GrpcWebContentType::parse("application/grpc-web+proto"),
        Ok(GrpcWebContentType::Proto)
    );
    assert_eq!(
        GrpcWebContentType::parse("application/grpc-web-text; charset=utf-8"),
        Ok(GrpcWebContentType::Text)
    );
    assert!(GrpcWebContentType::parse("application/json").is_err());

    let valid_policy = valid_cors_policy();
    assert_eq!(validate_grpc_web_cors(&valid_policy), Ok(()));
    assert_eq!(
        valid_policy.allow_credentials(),
        CorsCredentialsMode::AllowCredentials
    );
    assert_eq!(
        valid_policy.allow_origin().to_string(),
        "https://app.example.com"
    );
    assert_eq!(
        valid_policy
            .validate_allow_origin()
            .unwrap()
            .unwrap()
            .host(),
        authority_primitives::AuthorityHost::parse_bare("app.example.com").unwrap()
    );

    let default_methods = ["POST", "OPTIONS"];
    let default_headers = ["x-grpc-web", "content-type", "x-user-agent", "grpc-timeout"];
    let default_expose = ["grpc-status", "grpc-message", "grpc-status-details-bin"];

    assert_eq!(
        GrpcWebCorsPolicy::try_new(
            "https://app.example.com",
            CorsCredentialsMode::AllowCredentials,
            &["GET", "OPTIONS"],
            &default_headers,
            &default_expose,
        ),
        Err(GrpcWebError::MissingAllowedMethod("POST"))
    );
    assert_eq!(
        GrpcWebCorsPolicy::try_new(
            "https://app.example.com",
            CorsCredentialsMode::AllowCredentials,
            &default_methods,
            &["content-type"],
            &default_expose,
        ),
        Err(GrpcWebError::MissingAllowedHeader("x-grpc-web"))
    );
    assert_eq!(
        GrpcWebCorsPolicy::try_new(
            "https://app.example.com",
            CorsCredentialsMode::AllowCredentials,
            &default_methods,
            &["x-grpc-web"],
            &default_expose,
        ),
        Err(GrpcWebError::MissingAllowedHeader("content-type"))
    );
    assert_eq!(
        GrpcWebCorsPolicy::try_new(
            "https://app.example.com",
            CorsCredentialsMode::AllowCredentials,
            &default_methods,
            &default_headers,
            &["grpc-message"],
        ),
        Err(GrpcWebError::MissingExposedHeader("grpc-status"))
    );
    assert_eq!(
        GrpcWebCorsPolicy::try_new(
            "https://app.example.com",
            CorsCredentialsMode::AllowCredentials,
            &default_methods,
            &default_headers,
            &["grpc-status"],
        ),
        Err(GrpcWebError::MissingExposedHeader("grpc-message"))
    );
    assert_eq!(
        GrpcWebCorsPolicy::try_new(
            "*",
            CorsCredentialsMode::AllowCredentials,
            &default_methods,
            &default_headers,
            &default_expose,
        ),
        Err(GrpcWebError::WildcardWithCredentials)
    );
    assert_eq!(
        GrpcWebCorsPolicy::try_new(
            "https://app.example.com",
            CorsCredentialsMode::AllowCredentials,
            &default_methods,
            &["*", "x-grpc-web", "content-type"],
            &default_expose,
        ),
        Err(GrpcWebError::WildcardAllowHeaderWithCredentials)
    );
}

#[test]
fn grpc_web_cors_policy_handles_wildcard_without_creds_and_rejects_bad_origins() {
    let default_methods = ["POST", "OPTIONS"];
    let default_headers = ["x-grpc-web", "content-type", "x-user-agent", "grpc-timeout"];
    let default_expose = ["grpc-status", "grpc-message", "grpc-status-details-bin"];

    // البدل '*' مسموح فقط عند تعطيل بيانات الاعتماد
    let wildcard_no_creds = GrpcWebCorsPolicy::try_new(
        "*",
        CorsCredentialsMode::DisallowCredentials,
        &default_methods,
        &default_headers,
        &default_expose,
    )
    .expect("wildcard origin without credentials should be accepted");
    assert_eq!(validate_grpc_web_cors(&wildcard_no_creds), Ok(()));
    assert_eq!(wildcard_no_creds.allow_origin(), &CorsAllowOrigin::Wildcard);
    assert_eq!(wildcard_no_creds.validate_allow_origin(), Ok(None));

    // رفض الأصول الفارغة و"null" وjavascript: وحقن CRLF والمسارات والقوائم متعددة الأصول
    for bad_origin in [
        "",
        "   ",
        "null",
        "NULL",
        "javascript:alert(1)",
        "https://app.example.com\r\nX-Injected: 1",
        "https://app.example.com/path",
        "https://a.example.com, https://b.example.com",
        "https://a.example.com,https://b.example.com",
        "https://user@app.example.com",
    ] {
        assert_eq!(
            GrpcWebCorsPolicy::try_new(
                bad_origin,
                CorsCredentialsMode::AllowCredentials,
                &default_methods,
                &default_headers,
                &default_expose,
            ),
            Err(GrpcWebError::InvalidAllowOrigin(bad_origin.into())),
            "expected invalid CORS allow_origin to fail: {bad_origin:?}"
        );
        assert_eq!(
            GrpcWebCorsPolicy::try_new(
                bad_origin,
                CorsCredentialsMode::DisallowCredentials,
                &default_methods,
                &default_headers,
                &default_expose,
            ),
            Err(GrpcWebError::InvalidAllowOrigin(bad_origin.into())),
            "expected invalid CORS allow_origin to fail without creds: {bad_origin:?}"
        );
    }
}

#[test]
fn grpc_web_text_enforces_exact_decoded_len_before_decoding() {
    // مدخل غير مبطَّن بطول 4 * max_total_bytes يتجاوز الحد الأدنى السريع (len / 4)
    // لكن طوله المفكّك الفعلي هو 3 * max_total_bytes فيُرفض قبل أي تخصيص.
    let max_total_bytes = 16;
    let limits = GrpcWebDecodeLimits::new(64, 16, max_total_bytes).unwrap();
    let amplified = "A".repeat(4 * max_total_bytes);
    assert_eq!(
        decode_grpc_web_text_demo(&amplified, limits),
        Err(GrpcWebError::TotalBytesExceeded {
            total: 3 * max_total_bytes,
            max: max_total_bytes,
        })
    );

    // كتل Base64 مبطَّنة متلاصقة تتجاوز max_total_bytes عند الكتلة الثانية.
    let frame1 = GrpcWebFrame::Data(vec![0x01, 0x02]); // 7 bytes wire -> ends with "=="
    let frame2 = GrpcWebFrame::Data(vec![0x03, 0x04]); // 7 bytes wire -> ends with "=="
    let chunk1 = encode_grpc_web_text_demo(std::slice::from_ref(&frame1)).unwrap();
    let chunk2 = encode_grpc_web_text_demo(std::slice::from_ref(&frame2)).unwrap();
    assert!(chunk1.ends_with("=="));
    assert!(chunk2.ends_with("=="));
    let multi_block = format!("{chunk1}{chunk2}");
    assert_eq!(
        decode_grpc_web_text_demo(&multi_block, GrpcWebDecodeLimits::new(64, 16, 10).unwrap()),
        Err(GrpcWebError::TotalBytesExceeded { total: 14, max: 10 })
    );

    // حدود مطابقة تمامًا (exact-limit boundary) لجميع أنماط الحشو: 0 و1 و2 ومتعدد الكتل وفارغ.
    assert_eq!(
        decode_grpc_web_text_demo("", GrpcWebDecodeLimits::new(1, 1, 1).unwrap()),
        Ok(Vec::new())
    );

    let exact_no_pad_frame = vec![GrpcWebFrame::Data(vec![0xaa])]; // 6 bytes wire -> no '='
    let exact_no_pad = encode_grpc_web_text_demo(&exact_no_pad_frame).unwrap();
    assert!(!exact_no_pad.ends_with('='));
    assert_eq!(
        decode_grpc_web_text_demo(&exact_no_pad, GrpcWebDecodeLimits::new(64, 16, 6).unwrap()),
        Ok(exact_no_pad_frame)
    );
    assert_eq!(
        decode_grpc_web_text_demo(&exact_no_pad, GrpcWebDecodeLimits::new(64, 16, 5).unwrap()),
        Err(GrpcWebError::TotalBytesExceeded { total: 6, max: 5 })
    );

    let exact_one_pad_frame = vec![GrpcWebFrame::Data(vec![1, 2, 3])]; // 8 bytes wire -> '='
    let exact_one_pad = encode_grpc_web_text_demo(&exact_one_pad_frame).unwrap();
    assert!(exact_one_pad.ends_with('=') && !exact_one_pad.ends_with("=="));
    assert_eq!(
        decode_grpc_web_text_demo(&exact_one_pad, GrpcWebDecodeLimits::new(64, 16, 8).unwrap()),
        Ok(exact_one_pad_frame)
    );
    assert_eq!(
        decode_grpc_web_text_demo(&exact_one_pad, GrpcWebDecodeLimits::new(64, 16, 7).unwrap()),
        Err(GrpcWebError::TotalBytesExceeded { total: 8, max: 7 })
    );

    let exact_two_pad_frame = vec![data_frame(&[0x01, 0x02])]; // 7 bytes wire -> "=="
    assert_eq!(
        decode_grpc_web_text_demo(&chunk1, GrpcWebDecodeLimits::new(64, 16, 7).unwrap()),
        Ok(exact_two_pad_frame)
    );
    assert_eq!(
        decode_grpc_web_text_demo(&chunk1, GrpcWebDecodeLimits::new(64, 16, 6).unwrap()),
        Err(GrpcWebError::TotalBytesExceeded { total: 7, max: 6 })
    );

    assert_eq!(
        decode_grpc_web_text_demo(&multi_block, GrpcWebDecodeLimits::new(64, 16, 14).unwrap()),
        Ok(vec![frame1, frame2])
    );
    assert_eq!(
        decode_grpc_web_text_demo(&multi_block, GrpcWebDecodeLimits::new(64, 16, 13).unwrap()),
        Err(GrpcWebError::TotalBytesExceeded { total: 14, max: 13 })
    );
}

#[test]
fn grpc_web_text_rejects_malformed_base64_padding_quanta() {
    assert_eq!(exact_base64_decoded_len(b""), Ok(0));
    assert_eq!(exact_base64_decoded_len(b"AAAA"), Ok(3));
    assert_eq!(exact_base64_decoded_len(b"AAA="), Ok(2));
    assert_eq!(exact_base64_decoded_len(b"AA=="), Ok(1));
    assert_eq!(
        exact_base64_decoded_len(b"AAA"),
        Err(GrpcWebError::InvalidBase64)
    );

    for malformed in [
        "====", "AA=A", "A===", "=AAA", "A=AA", "AAAA====", "AAAAAA=A",
    ] {
        assert_eq!(
            exact_base64_decoded_len(malformed.as_bytes()),
            Err(GrpcWebError::InvalidBase64),
            "expected InvalidBase64 from exact_base64_decoded_len for {malformed}"
        );
        assert_eq!(
            decode_grpc_web_text_demo(malformed, default_test_limits()),
            Err(GrpcWebError::InvalidBase64),
            "expected InvalidBase64 from decode_grpc_web_text_demo for {malformed}"
        );
    }
}

#[test]
fn grpc_web_frame_iter_borrows_data_and_supports_case_insensitive_trailer_lookup() {
    let mut wire =
        encode_grpc_web_frames(&[GrpcWebFrame::Data(vec![0xDE, 0xAD, 0xBE, 0xEF])]).unwrap();
    let trailer_payload = b"Grpc-Status: 0\r\nX-Custom-Header:\t hello \r\n";
    wire.push(GRPC_WEB_TRAILER_FLAG);
    wire.extend_from_slice(&(trailer_payload.len() as u32).to_be_bytes());
    wire.extend_from_slice(trailer_payload);

    let mut iter = GrpcWebFrameIter::new(&wire, default_test_limits()).unwrap();
    let first = iter.next().unwrap().unwrap();
    assert_eq!(first, GrpcWebFrameRef::Data(&[0xDE, 0xAD, 0xBE, 0xEF]));

    let second = iter.next().unwrap().unwrap();
    match second {
        GrpcWebFrameRef::Trailers(trailers) => {
            assert!(!trailers.is_empty());
            assert_eq!(trailers.get("grpc-status"), Some("0"));
            assert_eq!(trailers.get("GRPC-STATUS"), Some("0"));
            assert_eq!(trailers.get("x-custom-header"), Some("hello"));
            assert_eq!(trailers.get("missing"), None);
            let pairs: Vec<_> = trailers.iter().collect();
            assert_eq!(
                pairs,
                vec![("Grpc-Status", "0"), ("X-Custom-Header", "hello")]
            );
        }
        other => panic!("expected trailers frame, got {other:?}"),
    }
    assert!(iter.next().is_none());
}

#[test]
fn grpc_web_decode_limits_rejects_zero_and_oversized_bounds() {
    assert_eq!(
        GrpcWebDecodeLimits::new(0, 16, 1024),
        Err(GrpcWebError::ZeroMaxFrameBytes)
    );
    assert_eq!(
        GrpcWebDecodeLimits::new(64, 0, 1024),
        Err(GrpcWebError::ZeroMaxFrames)
    );
    assert_eq!(
        GrpcWebDecodeLimits::new(64, 16, 0),
        Err(GrpcWebError::ZeroMaxTotalBytes)
    );
    assert_eq!(
        GrpcWebDecodeLimits::new(usize::MAX, 16, 1024),
        Err(GrpcWebError::DecodeLimitTooLarge {
            field: "max_frame_bytes",
            value: usize::MAX,
            max: MAX_ALLOWED_FRAME_BYTES,
        })
    );
    assert_eq!(
        GrpcWebDecodeLimits::new(64, usize::MAX, 1024),
        Err(GrpcWebError::DecodeLimitTooLarge {
            field: "max_frames",
            value: usize::MAX,
            max: MAX_ALLOWED_FRAMES,
        })
    );
    assert_eq!(
        GrpcWebDecodeLimits::new(64, 16, usize::MAX),
        Err(GrpcWebError::DecodeLimitTooLarge {
            field: "max_total_bytes",
            value: usize::MAX,
            max: MAX_ALLOWED_TOTAL_BYTES,
        })
    );

    let ok = GrpcWebDecodeLimits::new(1024, 32, 8192).unwrap();
    assert_eq!(ok.max_frame_bytes(), 1024);
    assert_eq!(ok.max_frames(), 32);
    assert_eq!(ok.max_total_bytes(), 8192);
}
