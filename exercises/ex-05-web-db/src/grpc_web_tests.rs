use super::*;

fn default_test_limits() -> GrpcWebDecodeLimits {
    GrpcWebDecodeLimits::new(1024, 16, 4096).expect("valid test decode limits")
}

#[test]
fn grpc_web_decode_limits_rejects_invalid_and_inverted_bounds() {
    assert_eq!(
        GrpcWebDecodeLimits::new(0, 16, 4096),
        Err(GrpcWebError::ZeroMaxFrameBytes)
    );
    assert_eq!(
        GrpcWebDecodeLimits::new(1024, 0, 4096),
        Err(GrpcWebError::ZeroMaxFrames)
    );
    assert_eq!(
        GrpcWebDecodeLimits::new(1024, 16, 0),
        Err(GrpcWebError::ZeroMaxTotalBytes)
    );
    assert_eq!(
        GrpcWebDecodeLimits::new(4096, 16, 1024),
        Err(GrpcWebError::FrameLimitExceedsTotal {
            max_frame_bytes: 4096,
            max_total_bytes: 1024,
        })
    );
    assert_eq!(
        GrpcWebDecodeLimits::new(MAX_ALLOWED_FRAME_BYTES + 1, 16, MAX_ALLOWED_TOTAL_BYTES),
        Err(GrpcWebError::DecodeLimitTooLarge {
            field: "max_frame_bytes",
            value: MAX_ALLOWED_FRAME_BYTES + 1,
            max: MAX_ALLOWED_FRAME_BYTES,
        })
    );
    assert_eq!(
        GrpcWebDecodeLimits::new(1024, MAX_ALLOWED_FRAMES + 1, 4096),
        Err(GrpcWebError::DecodeLimitTooLarge {
            field: "max_frames",
            value: MAX_ALLOWED_FRAMES + 1,
            max: MAX_ALLOWED_FRAMES,
        })
    );
    assert_eq!(
        GrpcWebDecodeLimits::new(1024, 16, MAX_ALLOWED_TOTAL_BYTES + 1),
        Err(GrpcWebError::DecodeLimitTooLarge {
            field: "max_total_bytes",
            value: MAX_ALLOWED_TOTAL_BYTES + 1,
            max: MAX_ALLOWED_TOTAL_BYTES,
        })
    );

    let limits = GrpcWebDecodeLimits::new(1024, 16, 4096).expect("valid limits");
    assert_eq!(limits.max_frame_bytes(), 1024);
    assert_eq!(limits.max_frames(), 16);
    assert_eq!(limits.max_total_bytes(), 4096);
    let wire = encode_grpc_web_frames(&[
        GrpcWebFrame::Data(b"ping".to_vec()),
        GrpcWebFrame::Trailers(vec![("grpc-status".into(), "0".into())]),
    ])
    .expect("valid frames");
    assert!(decode_grpc_web_frames(&wire, limits).is_ok());
}

#[test]
fn grpc_web_roundtrip_data_and_terminal_trailers_frames() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("grpc_web.rs"))
        .expect("grpc_web.rs must parse cleanly");
    ast.assert_non_exhaustive("src/grpc_web.rs", &["GrpcWebError"])
        .expect("حارس #[non_exhaustive] على GrpcWebError");

    let frames = vec![
        GrpcWebFrame::Data(vec![0x08, 0x2a, 0x12, 0x04, b'r', b'u', b's', b't']),
        GrpcWebFrame::Trailers(vec![
            ("grpc-status".into(), "0".into()),
            ("grpc-message".into(), "ok".into()),
        ]),
    ];

    let wire = encode_grpc_web_frames(&frames).unwrap();
    assert_eq!(wire[0], GRPC_WEB_DATA_FLAG);
    let decoded = decode_grpc_web_frames(&wire, GrpcWebDecodeLimits::default()).unwrap();
    assert_eq!(decoded, frames);
}

#[test]
fn grpc_web_rejects_trailer_injection_and_non_terminal_framing() {
    // 1) رفض مفاتيح تذييل خارج RFC 9110 tchar
    for bad_key in ["", "grpc:status", "grpc status", "x-a\r\nx-b", "x-a\nx-b"] {
        assert_eq!(
            encode_grpc_web_frames(&[GrpcWebFrame::Trailers(vec![(bad_key.into(), "0".into(),)])]),
            Err(GrpcWebError::InvalidTrailerKey(bad_key.into()))
        );
    }

    // 2) رفض قيم تذييل تحتوي CR/LF/NUL أو محرف تحكم غير مسموح
    for bad_val in [
        "ok\r\ngrpc-status: 0",
        "ok\rbad",
        "ok\nbad",
        "ok\0bad",
        "ok\x01bad",
        "ok\x7fbad",
    ] {
        assert_eq!(
            encode_grpc_web_frames(&[GrpcWebFrame::Trailers(vec![(
                "Grpc-Message".into(),
                bad_val.into(),
            )])]),
            Err(GrpcWebError::InvalidTrailerValue("grpc-message".into()))
        );
    }

    // 3) رفض إطار بيانات بعد التذييلات أو تذييل مكرر عند الترميز وفك الترميز
    let data_frame = || GrpcWebFrame::Data(vec![0x01, 0x02]);
    let trailers_frame = || GrpcWebFrame::Trailers(vec![("grpc-status".into(), "0".into())]);
    assert_eq!(
        encode_grpc_web_frames(&[trailers_frame(), data_frame()]),
        Err(GrpcWebError::FrameAfterTrailers)
    );
    assert_eq!(
        encode_grpc_web_frames(&[trailers_frame(), trailers_frame()]),
        Err(GrpcWebError::DuplicateTrailers)
    );

    let data = data_frame();
    let trailers = trailers_frame();
    let mut wire_after = encode_grpc_web_frames(std::slice::from_ref(&trailers)).unwrap();
    wire_after.extend_from_slice(&encode_grpc_web_frames(std::slice::from_ref(&data)).unwrap());
    assert_eq!(
        decode_grpc_web_frames(&wire_after, default_test_limits()),
        Err(GrpcWebError::FrameAfterTrailers)
    );

    let mut wire_dup = encode_grpc_web_frames(std::slice::from_ref(&trailers)).unwrap();
    wire_dup.extend_from_slice(&encode_grpc_web_frames(std::slice::from_ref(&trailers)).unwrap());
    assert_eq!(
        decode_grpc_web_frames(&wire_dup, default_test_limits()),
        Err(GrpcWebError::DuplicateTrailers)
    );
}

#[test]
fn grpc_web_decoder_enforces_max_frame_size_flags_and_trailer_validation() {
    // 1) تجاوز السقف الأقصى لحجم الإطار
    let oversized = encode_grpc_web_frames(&[GrpcWebFrame::Data(vec![0u8; 128])]).unwrap();
    assert_eq!(
        decode_grpc_web_frames(&oversized, GrpcWebDecodeLimits::new(64, 16, 1024).unwrap()),
        Err(GrpcWebError::FrameTooLarge { len: 128, max: 64 })
    );

    // 2) علم غير مدعوم
    let bad_flag = [0x01, 0x00, 0x00, 0x00, 0x00];
    assert_eq!(
        decode_grpc_web_frames(&bad_flag, GrpcWebDecodeLimits::new(64, 16, 1024).unwrap()),
        Err(GrpcWebError::UnsupportedFlag(0x01))
    );

    // 3) إغراق إطارات صغيرة يتجاوز max_frames
    let many_small = vec![GrpcWebFrame::Data(vec![1]); 5];
    let flood_wire = encode_grpc_web_frames(&many_small).unwrap();
    assert_eq!(
        decode_grpc_web_frames(&flood_wire, GrpcWebDecodeLimits::new(64, 4, 1024).unwrap()),
        Err(GrpcWebError::TooManyFrames { max: 4 })
    );

    // 4) تجاوز الميزانية الكلية max_total_bytes
    assert_eq!(
        decode_grpc_web_frames(&flood_wire, GrpcWebDecodeLimits::new(16, 16, 16).unwrap()),
        Err(GrpcWebError::TotalBytesExceeded {
            total: flood_wire.len(),
            max: 16,
        })
    );

    // 5) رفض أسطر ومفاتيح وقيم التذييلات الفاسدة أثناء فك الترميز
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
    assert_eq!(
        decode_grpc_web_frames(&raw_trailer(b": missing-name\r\n"), default_test_limits()),
        Err(GrpcWebError::InvalidTrailerKey(String::new()))
    );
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

    let default_methods = || vec!["post".into(), "OPTIONS".into()];
    let default_headers = || {
        vec![
            "X-Grpc-Web".into(),
            " content-type ".into(),
            "x-user-agent".into(),
            "grpc-timeout".into(),
        ]
    };
    let default_expose = || {
        vec![
            "Grpc-Status".into(),
            " grpc-message ".into(),
            "grpc-status-details-bin".into(),
        ]
    };

    let valid = GrpcWebCorsPolicy::try_new(
        "https://app.example.com",
        true,
        default_methods(),
        default_headers(),
        default_expose(),
    )
    .expect("valid CORS policy should construct");
    assert_eq!(validate_grpc_web_cors(&valid), Ok(()));
    assert_eq!(valid.allow_origin(), "https://app.example.com");
    assert!(valid.allow_credentials());

    assert_eq!(
        GrpcWebCorsPolicy::try_new(
            "https://app.example.com",
            true,
            vec!["GET".into(), "OPTIONS".into()],
            default_headers(),
            default_expose(),
        ),
        Err(GrpcWebError::MissingAllowedMethod("POST"))
    );

    assert_eq!(
        GrpcWebCorsPolicy::try_new(
            "https://app.example.com",
            true,
            default_methods(),
            vec!["content-type".into()],
            default_expose(),
        ),
        Err(GrpcWebError::MissingAllowedHeader("x-grpc-web"))
    );

    assert_eq!(
        GrpcWebCorsPolicy::try_new(
            "https://app.example.com",
            true,
            default_methods(),
            vec!["x-grpc-web".into()],
            default_expose(),
        ),
        Err(GrpcWebError::MissingAllowedHeader("content-type"))
    );

    assert_eq!(
        GrpcWebCorsPolicy::try_new(
            "https://app.example.com",
            true,
            default_methods(),
            vec!["*".into(), "x-grpc-web".into(), "content-type".into()],
            default_expose(),
        ),
        Err(GrpcWebError::WildcardAllowHeaderWithCredentials)
    );

    assert_eq!(
        GrpcWebCorsPolicy::try_new(
            "https://app.example.com",
            true,
            default_methods(),
            default_headers(),
            vec!["grpc-message".into()],
        ),
        Err(GrpcWebError::MissingExposedHeader("grpc-status"))
    );

    assert_eq!(
        GrpcWebCorsPolicy::try_new(
            "*",
            true,
            default_methods(),
            default_headers(),
            default_expose(),
        ),
        Err(GrpcWebError::WildcardWithCredentials)
    );

    let wildcard_no_creds = GrpcWebCorsPolicy::try_new(
        "*",
        false,
        default_methods(),
        default_headers(),
        default_expose(),
    )
    .expect("wildcard origin without credentials should be accepted");
    assert_eq!(validate_grpc_web_cors(&wildcard_no_creds), Ok(()));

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
    ] {
        assert_eq!(
            GrpcWebCorsPolicy::try_new(
                bad_origin,
                true,
                default_methods(),
                default_headers(),
                default_expose(),
            ),
            Err(GrpcWebError::InvalidAllowOrigin(bad_origin.into())),
            "expected invalid allow_origin to fail: {bad_origin:?}"
        );
    }
}
