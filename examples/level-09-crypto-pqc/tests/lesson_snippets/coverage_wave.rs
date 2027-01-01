use std::io::{ErrorKind, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use super::*;

#[test]
fn l91_wire_len_cursor_endian_and_deadline_reader_verify_exact_outputs() {
    assert_eq!(l91_wire_len_be::run(), "be=256");

    l91_cursor_take_bytes::run();
    let payload = [0x10u8, 0x20, 0x30, 0x40, 0x50];
    let mut cursor = l91_cursor_take_bytes::Cursor { buf: &payload };
    assert_eq!(cursor.take_bytes(2), Some(&[0x10, 0x20][..]));
    assert_eq!(cursor.take_bytes(3), Some(&[0x30, 0x40, 0x50][..]));
    assert_eq!(cursor.take_bytes(1), None);

    let (be, le, line) = l91_be_le_u16::run();
    assert_eq!(be, 258);
    assert_eq!(le, 513);
    assert_eq!(line, "BE=258 | LE=513");

    l91_read_exact_deadline::run();
    let past = Instant::now()
        .checked_sub(Duration::from_millis(5))
        .expect("past instant");
    assert_eq!(
        l91_read_exact_deadline::remaining_budget(past)
            .unwrap_err()
            .kind(),
        ErrorKind::TimedOut
    );
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let server = thread::spawn(move || {
        let (mut peer, _) = listener.accept().expect("accept");
        peer.write_all(b"OK42").expect("write");
    });
    let mut client = TcpStream::connect(addr).expect("connect");
    let mut dst = [0u8; 4];
    l91_read_exact_deadline::read_exact_with_deadline(
        &mut client,
        &mut dst,
        Instant::now() + Duration::from_secs(2),
    )
    .expect("read exact within deadline");
    assert_eq!(&dst, b"OK42");
    server.join().expect("server thread");
}

#[test]
fn l92_volatile_drop_kms_handle_and_redacted_debug_invariants() {
    l92_secret_word_drop::run();
    let word = l92_secret_word_drop::SecretWord(0xCAFE_BABE);
    assert_eq!(word.0, 0xCAFE_BABE);
    drop(word);

    l92_kms_kek_handle::run();
    assert_eq!(
        l92_kms_kek_handle::kms::KekHandle::new(0, 1),
        Err(l92_kms_kek_handle::kms::KekHandleError::ZeroSlotId)
    );
    assert_eq!(
        l92_kms_kek_handle::kms::KekHandle::new(3, 0),
        Err(l92_kms_kek_handle::kms::KekHandleError::ZeroKeyVersion)
    );
    let valid_handle = l92_kms_kek_handle::kms::KekHandle::new(3, 7).expect("valid handle");
    assert_eq!(
        format!("{valid_handle:?}"),
        "KekHandle { slot_id: 3, key_version: 7 }"
    );

    l92_gateway_config_debug::run();
    let cfg = l92_gateway_config_debug::GatewayConfig {
        endpoint: "https://api.internal",
        timeout_ms: 2_500,
        bearer_secret: "sk_live_999".into(),
    };
    let rendered = format!("{:?}", cfg);
    assert!(!rendered.contains("sk_live_999"));
    assert!(rendered.contains("https://api.internal"));
    assert!(rendered.contains("2500"));

    l92_secret_key_words_drop::run();
    let key_words = l92_secret_key_words_drop::SecretKeyWords(vec![11, 22, 33]);
    let rendered_keys = format!("{:?}", key_words);
    assert_eq!(rendered_keys, "SecretKeyWords { word_count: 3, .. }");
    drop(key_words);
}

#[test]
fn l93_l94_pqc_math_share_sizes_and_tlv_fast_parser() {
    l93_toy_lwe_public_b::run();
    assert_eq!(
        l93_toy_lwe_public_b::lwe_public_b([[3, 5], [7, 2]], [4, 6], [1, -1]),
        [9, 5]
    );
    assert_eq!(
        l93_toy_lwe_public_b::lwe_public_b([[1, 0], [0, 1]], [0, 0], [-1, 17]),
        [16, 0]
    );

    let (client_share, server_share, summary) = l93_mlkem768_share_sizes::run();
    assert_eq!(client_share, 1_216);
    assert_eq!(server_share, 1_120);
    assert_eq!(summary, "client_share=1216B server_share=1120B");

    l93_post_quantum_symmetric_bits::run();
    assert_eq!(
        l93_post_quantum_symmetric_bits::post_quantum_symmetric_bits(128),
        64
    );
    assert_eq!(
        l93_post_quantum_symmetric_bits::post_quantum_symmetric_bits(256),
        128
    );

    l94_parse_tlv_fast::run();
    assert_eq!(l94_parse_tlv_fast::parse_tlv_fast(&[0x01, 200, 0xAA]), None);
    assert_eq!(
        l94_parse_tlv_fast::parse_tlv_fast(&[0x07, 2, 0xDE, 0xAD, 0xFF]),
        Some((0x07, &[0xDE, 0xAD][..]))
    );
}

#[test]
fn l91_l92b_companion_host_invariants_for_external_zerocopy_and_jwt_blocks() {
    // In-process behavioral test for 01-binary-protocols blk#8 (zerocopy WireHeader).
    let wire = [0x02u8, 0x05, 0x01, 0x00, b'o', b'k'];
    let (hdr, rest) =
        l91_ext_zerocopy_wire_header::parse_header_zerocopy(&wire).expect("valid WireHeader");
    assert_eq!(hdr.version, 2);
    assert_eq!(hdr.flags, 5);
    assert_eq!(hdr.len.get(), 256);
    assert_eq!(rest, b"ok");
    assert!(l91_ext_zerocopy_wire_header::parse_header_zerocopy(&wire[..3]).is_none());

    // Companion host-side behavioral check for 02b-cryptographic-token-security blk#12 (jsonwebtoken).
    let bad_kid = "../etc/passwd";
    let kid_valid = |kid: &str| {
        (1..=128).contains(&kid.len())
            && kid != "."
            && !kid.contains("..")
            && kid
                .bytes()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'-' | b'_' | b'.'))
    };
    assert!(!kid_valid(bad_kid));
    assert!(!kid_valid("."));
    assert!(kid_valid("ed25519-key-2026_01.v2"));
}
