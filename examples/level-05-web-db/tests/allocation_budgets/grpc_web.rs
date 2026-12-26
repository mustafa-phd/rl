use level_05_web_db::grpc_web::{
    CorsCredentialsMode, GRPC_WEB_TRAILER_FLAG, GrpcWebContentType, GrpcWebCorsPolicy,
    GrpcWebDecodeLimits, GrpcWebError, GrpcWebFrame, GrpcWebFrameIter, GrpcWebFrameRef,
    decode_grpc_web_frames, decode_grpc_web_text_into, encode_grpc_web_frames,
    encode_grpc_web_text_demo, validate_grpc_web_cors,
};
use rl_alloc_counter::{AllocDelta, assert_exact_allocs, assert_zero_allocs};

use super::ALLOC;

pub(crate) fn assert_content_type_parse_zero_allocs() {
    let cases = [
        ("application/grpc-web", GrpcWebContentType::Proto),
        (
            "  Application/gRPC-Web+Proto ; charset=utf-8",
            GrpcWebContentType::Proto,
        ),
        ("application/grpc-web-text", GrpcWebContentType::Text),
        (
            "APPLICATION/GRPC-WEB-TEXT+PROTO; charset=utf-8",
            GrpcWebContentType::Text,
        ),
    ];

    for (header, expected) in cases {
        let res = assert_zero_allocs(&ALLOC, "GrpcWebContentType::parse", || {
            GrpcWebContentType::parse(header)
        });
        assert_eq!(res, Ok(expected));
    }
}

pub(crate) fn assert_cors_validation_zero_allocs() {
    let policy = GrpcWebCorsPolicy::try_new(
        "https://app.example.com",
        CorsCredentialsMode::AllowCredentials,
        &[" options ", " post "],
        &[
            " X-GRPC-WEB ",
            "Content-Type",
            "X-User-Agent",
            "Grpc-Timeout",
        ],
        &["Grpc-Status", "GRPC-MESSAGE", "grpc-status-details-bin"],
    )
    .expect("valid CORS policy should construct");

    let origin_res = assert_zero_allocs(&ALLOC, "GrpcWebCorsPolicy::validate_allow_origin", || {
        policy.validate_allow_origin()
    });
    assert!(origin_res.expect("valid origin").is_some());

    let res = assert_zero_allocs(&ALLOC, "validate_grpc_web_cors", || {
        validate_grpc_web_cors(&policy)
    });
    assert_eq!(res, Ok(()));
}

pub(crate) fn assert_encode_grpc_web_frames_single_buffer() {
    let one_alloc = AllocDelta {
        allocs: 1,
        reallocs: 0,
    };

    let small_frames = vec![
        GrpcWebFrame::Data(vec![0x08, 0x2a, 0x12, 0x04, b'r', b'u', b's', b't']),
        GrpcWebFrame::Trailers(vec![
            ("Grpc-Status".into(), "0".into()),
            ("GRPC-MESSAGE".into(), "ok".into()),
        ]),
    ];

    let small_wire =
        assert_exact_allocs(&ALLOC, "encode_grpc_web_frames (small)", one_alloc, || {
            encode_grpc_web_frames(&small_frames)
        })
        .expect("small frames should encode");

    let many_trailers: Vec<(String, String)> = (0..12)
        .map(|i| (format!("X-Custom-Trailer-{i}"), format!("value-{i}")))
        .chain([
            ("Grpc-Status".into(), "0".into()),
            ("Grpc-Message".into(), "all-good".into()),
        ])
        .collect();
    let large_frames = vec![
        GrpcWebFrame::Data(vec![0xaa; 64]),
        GrpcWebFrame::Data(vec![0xbb; 32]),
        GrpcWebFrame::Trailers(many_trailers),
    ];

    let large_wire = assert_exact_allocs(
        &ALLOC,
        "encode_grpc_web_frames (14 trailers)",
        one_alloc,
        || encode_grpc_web_frames(&large_frames),
    )
    .expect("large frames should encode");

    let decoded = decode_grpc_web_frames(&small_wire, GrpcWebDecodeLimits::default())
        .expect("encoded small frames should decode");
    assert_eq!(
        decoded,
        vec![
            GrpcWebFrame::Data(vec![0x08, 0x2a, 0x12, 0x04, b'r', b'u', b's', b't']),
            GrpcWebFrame::Trailers(vec![
                ("grpc-status".into(), "0".into()),
                ("grpc-message".into(), "ok".into()),
            ]),
        ]
    );
    assert!(!large_wire.is_empty());

    // Invalid frame order or trailer syntax must reject with zero heap allocations.
    let trailing_data = [
        GrpcWebFrame::Trailers(vec![("grpc-status".into(), "0".into())]),
        GrpcWebFrame::Data(vec![0xaa; 64]),
    ];
    let res = assert_zero_allocs(
        &ALLOC,
        "encode_grpc_web_frames (trailing data rejection)",
        || encode_grpc_web_frames(&trailing_data),
    );
    assert_eq!(res, Err(GrpcWebError::FrameAfterTrailers));

    let duplicate_trailers = [
        GrpcWebFrame::Trailers(vec![("grpc-status".into(), "0".into())]),
        GrpcWebFrame::Trailers(vec![("grpc-message".into(), "dup".into())]),
    ];
    let res = assert_zero_allocs(
        &ALLOC,
        "encode_grpc_web_frames (duplicate trailers rejection)",
        || encode_grpc_web_frames(&duplicate_trailers),
    );
    assert_eq!(res, Err(GrpcWebError::DuplicateTrailers));

    let bad_trailer_value = [GrpcWebFrame::Trailers(vec![(
        "grpc-message".into(),
        "bad\r\nvalue".into(),
    )])];
    let res = assert_zero_allocs(
        &ALLOC,
        "encode_grpc_web_frames (invalid trailer value rejection)",
        || encode_grpc_web_frames(&bad_trailer_value),
    );
    assert_eq!(
        res,
        Err(GrpcWebError::InvalidTrailerValue("grpc-message".into()))
    );
}

pub(crate) fn assert_grpc_web_frame_iter_zero_allocs() {
    let mut wire = encode_grpc_web_frames(&[
        GrpcWebFrame::Data(vec![0x08, 0x2a, 0x12, 0x04, b'r', b'u', b's', b't']),
        GrpcWebFrame::Data(vec![0xaa; 32]),
    ])
    .expect("data frames should encode");
    let trailer_payload = b"Grpc-Status: 0\r\nGrpc-Message: ok\r\nX-Trace-Id: abc-123\r\n";
    wire.push(GRPC_WEB_TRAILER_FLAG);
    wire.extend_from_slice(&(trailer_payload.len() as u32).to_be_bytes());
    wire.extend_from_slice(trailer_payload);

    let limits = GrpcWebDecodeLimits::default();
    let (data_frames, status, message) =
        assert_zero_allocs(&ALLOC, "GrpcWebFrameIter and trailer lookups", || {
            let mut data_frames = 0usize;
            let mut status = None;
            let mut message = None;
            let iter = GrpcWebFrameIter::new(&wire, limits).expect("valid stream");
            for frame in iter {
                match frame.expect("valid frame") {
                    GrpcWebFrameRef::Data(payload) => {
                        assert!(!payload.is_empty());
                        data_frames += 1;
                    }
                    GrpcWebFrameRef::Trailers(trailers) => {
                        status = trailers.get("GRPC-STATUS");
                        message = trailers.get("grpc-message");
                    }
                }
            }
            (data_frames, status, message)
        });

    assert_eq!(data_frames, 2);
    assert_eq!(status, Some("0"));
    assert_eq!(message, Some("ok"));
}

pub(crate) fn assert_decode_grpc_web_text_into_budgets() {
    let limits = GrpcWebDecodeLimits::default();
    let one_alloc = AllocDelta {
        allocs: 1,
        reallocs: 0,
    };

    // 1. Single-block grpc-web-text payload.
    let single_frames = vec![
        GrpcWebFrame::Data(vec![0x08, 0x2a, 0x12, 0x04, b'r', b'u', b's', b't']),
        GrpcWebFrame::Trailers(vec![
            ("grpc-status".into(), "0".into()),
            ("grpc-message".into(), "ok".into()),
        ]),
    ];
    let single_encoded = encode_grpc_web_text_demo(&single_frames).unwrap();

    let mut fresh_single_buf = Vec::new();
    let (single_data_count, single_status) = assert_exact_allocs(
        &ALLOC,
        "single-block decode_grpc_web_text_into (fresh Vec)",
        one_alloc,
        || {
            let mut data_count = 0usize;
            let mut status = None;
            for frame in decode_grpc_web_text_into(&single_encoded, limits, &mut fresh_single_buf)
                .expect("valid single-block grpc-web-text")
            {
                match frame.expect("valid frame") {
                    GrpcWebFrameRef::Data(payload) => {
                        assert_eq!(payload, &[0x08, 0x2a, 0x12, 0x04, b'r', b'u', b's', b't']);
                        data_count += 1;
                    }
                    GrpcWebFrameRef::Trailers(trailers) => {
                        status = trailers.get("grpc-status").map(|s| s == "0");
                    }
                }
            }
            (data_count, status)
        },
    );
    assert_eq!(single_data_count, 1);
    assert_eq!(single_status, Some(true));

    let reused_single_count = assert_zero_allocs(
        &ALLOC,
        "single-block decode_grpc_web_text_into (reused buffer)",
        || {
            decode_grpc_web_text_into(&single_encoded, limits, &mut fresh_single_buf)
                .expect("valid single-block reuse")
                .count()
        },
    );
    assert_eq!(reused_single_count, 2);

    // 2. Multi-block concatenated padded Base64 grpc-web-text payload (3 blocks).
    let block1 = encode_grpc_web_text_demo(&[GrpcWebFrame::Data(vec![0x01, 0x02])]).unwrap();
    let block2 = encode_grpc_web_text_demo(&[GrpcWebFrame::Data(vec![0xaa; 17])]).unwrap();
    let block3 = encode_grpc_web_text_demo(&[GrpcWebFrame::Trailers(vec![(
        "grpc-status".into(),
        "0".into(),
    )])])
    .unwrap();
    assert!(block1.ends_with('='));
    assert!(block2.ends_with('='));
    let multi_encoded = format!("{block1}{block2}{block3}");

    let mut fresh_multi_buf = Vec::new();
    let (multi_data_count, multi_status) = assert_exact_allocs(
        &ALLOC,
        "multi-block decode_grpc_web_text_into (fresh Vec)",
        one_alloc,
        || {
            let mut data_count = 0usize;
            let mut status = None;
            for frame in decode_grpc_web_text_into(&multi_encoded, limits, &mut fresh_multi_buf)
                .expect("valid multi-block grpc-web-text")
            {
                match frame.expect("valid frame") {
                    GrpcWebFrameRef::Data(_) => data_count += 1,
                    GrpcWebFrameRef::Trailers(trailers) => {
                        status = trailers.get("grpc-status").map(|s| s == "0");
                    }
                }
            }
            (data_count, status)
        },
    );
    assert_eq!(multi_data_count, 2);
    assert_eq!(multi_status, Some(true));

    let reused_multi_count = assert_zero_allocs(
        &ALLOC,
        "multi-block decode_grpc_web_text_into (reused buffer)",
        || {
            decode_grpc_web_text_into(&multi_encoded, limits, &mut fresh_multi_buf)
                .expect("valid multi-block reuse")
                .count()
        },
    );
    assert_eq!(reused_multi_count, 3);
}
