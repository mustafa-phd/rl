use super::*;

#[test]
fn bgp_selection_filters_loops_and_rpki_invalid() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("routing_dns_edge.rs"))
        .expect("routing_dns_edge.rs must parse cleanly");
    ast.assert_non_exhaustive("src/routing_dns_edge.rs", &["EdgeProtocolError"])
        .expect("حارس #[non_exhaustive] على EdgeProtocolError");
    ast.assert_newtype_private("src/routing_dns_edge.rs", "Asn")
        .expect("حارس خصوصية الحقل الداخلي في Asn");

    assert_eq!(Asn::new(0), None);
    let local = Asn::new(65_001).expect("non-zero ASN");
    let routes = vec![
        BgpCandidate {
            local_pref: 200,
            as_path: vec![64_512],
            med: 10,
            rpki: RpkiStatus::Invalid,
            next_hop_id: 1,
        },
        BgpCandidate {
            local_pref: 150,
            as_path: vec![64_513, 65_001], // loop with local ASN
            med: 5,
            rpki: RpkiStatus::Valid,
            next_hop_id: 2,
        },
        BgpCandidate {
            local_pref: 120,
            as_path: vec![64_514, 64_515],
            med: 20,
            rpki: RpkiStatus::Valid,
            next_hop_id: 3,
        },
        BgpCandidate {
            local_pref: 120,
            as_path: vec![64_514],
            med: 30,
            rpki: RpkiStatus::NotFound,
            next_hop_id: 4,
        },
    ];
    assert_eq!(select_bgp_best_route(local, &routes), Some(3));

    // Higher local_pref must win even when a competing valid route has a shorter AS-PATH and lower MED
    let local_pref_wins = vec![
        BgpCandidate {
            local_pref: 110,
            as_path: vec![64_510],
            med: 5,
            rpki: RpkiStatus::Valid,
            next_hop_id: 1,
        },
        BgpCandidate {
            local_pref: 180,
            as_path: vec![64_520, 64_521, 64_522],
            med: 90,
            rpki: RpkiStatus::Valid,
            next_hop_id: 9,
        },
    ];
    assert_eq!(select_bgp_best_route(local, &local_pref_wins), Some(1));

    // Tie-break on MED when local_pref and as_path.len() are equal
    let med_tie = vec![
        BgpCandidate {
            local_pref: 100,
            as_path: vec![64_510, 64_511],
            med: 50,
            rpki: RpkiStatus::Valid,
            next_hop_id: 1,
        },
        BgpCandidate {
            local_pref: 100,
            as_path: vec![64_520, 64_521],
            med: 15,
            rpki: RpkiStatus::Valid,
            next_hop_id: 9,
        },
    ];
    assert_eq!(select_bgp_best_route(local, &med_tie), Some(1));

    // Tie-break on lowest next_hop_id when local_pref, as_path.len(), and MED are equal
    let nexthop_tie = vec![
        BgpCandidate {
            local_pref: 100,
            as_path: vec![64_510],
            med: 10,
            rpki: RpkiStatus::Valid,
            next_hop_id: 42,
        },
        BgpCandidate {
            local_pref: 100,
            as_path: vec![64_520],
            med: 10,
            rpki: RpkiStatus::Valid,
            next_hop_id: 7,
        },
    ];
    assert_eq!(select_bgp_best_route(local, &nexthop_tie), Some(1));
    assert_eq!(select_bgp_best_route(local, &[]), None);
}

#[test]
fn dns_name_decoder_handles_compression_and_blocks_loops() {
    // packet: offset 0 -> 3,"org",0 ; offset 5 -> 4,"rust",0xC0,0x00
    let valid_pkt = [
        3, b'o', b'r', b'g', 0, 4, b'r', b'u', b's', b't', 0xC0, 0x00,
    ];
    assert_eq!(
        decode_dns_name_bounded(&valid_pkt, 5, 4),
        Ok("rust.org".to_string())
    );
    assert_eq!(decode_dns_name_bounded(&[0], 0, 4), Ok(String::new()));
    assert_eq!(
        decode_dns_name_bounded(&valid_pkt, 5, 0),
        Err(EdgeProtocolError::CompressionLoop)
    );

    // Self-loop pointer at offset 0 -> 0xC0 0x00, and 2-node compression cycle (0 -> 2 -> 0)
    let loop_pkt = [0xC0, 0x00];
    assert_eq!(
        decode_dns_name_bounded(&loop_pkt, 0, 4),
        Err(EdgeProtocolError::CompressionLoop)
    );
    let two_node_cycle = [0xC0, 0x02, 0xC0, 0x00];
    assert_eq!(
        decode_dns_name_bounded(&two_node_cycle, 0, 4),
        Err(EdgeProtocolError::CompressionLoop)
    );

    // Truncated label, truncated 1-byte pointer 0xC0, and out-of-bounds pointer
    assert_eq!(
        decode_dns_name_bounded(&[5, b'a', b'b'], 0, 4),
        Err(EdgeProtocolError::TruncatedName)
    );
    assert_eq!(
        decode_dns_name_bounded(&[0xC0], 0, 4),
        Err(EdgeProtocolError::TruncatedName)
    );
    assert_eq!(
        decode_dns_name_bounded(&[0xC0, 0x3F], 0, 4),
        Err(EdgeProtocolError::TruncatedName)
    );
    // Invalid UTF-8 bytes inside a label must be rejected cleanly with InvalidLabel
    assert_eq!(
        decode_dns_name_bounded(&[2, 0xFF, 0xFE, 0], 0, 4),
        Err(EdgeProtocolError::InvalidLabel)
    );

    // Label length 64 (> 63) or reserved label bits (0x40 / 0x80) rejected
    let mut too_long_label = vec![64u8];
    too_long_label.extend_from_slice(&[b'a'; 64]);
    too_long_label.push(0);
    assert_eq!(
        decode_dns_name_bounded(&too_long_label, 0, 4),
        Err(EdgeProtocolError::NameTooLong)
    );
    // RFC 1035 reserved label bits 0x80 (10xxxxxx) must not be treated as a compression pointer
    let mut reserved_0x80_pkt = vec![3, b'o', b'r', b'g', 0, 0x80, 0x00];
    reserved_0x80_pkt.extend_from_slice(&[b'a'; 127]);
    reserved_0x80_pkt.push(0);
    assert_eq!(
        decode_dns_name_bounded(&reserved_0x80_pkt, 5, 4),
        Err(EdgeProtocolError::NameTooLong)
    );

    // Exact 253-character DNS name (3 x 63-byte labels + 61-byte label + 3 dots = 253 chars) must succeed
    let mut exact_253_name = Vec::with_capacity(256);
    for _ in 0..3 {
        exact_253_name.push(63u8);
        exact_253_name.extend_from_slice(&[b'a'; 63]);
    }
    exact_253_name.push(61u8);
    exact_253_name.extend_from_slice(&[b'b'; 61]);
    exact_253_name.push(0u8);
    let expected_253 = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "a".repeat(63),
        "a".repeat(63),
        "b".repeat(61)
    );
    assert_eq!(expected_253.len(), 253);
    assert_eq!(
        decode_dns_name_bounded(&exact_253_name, 0, 4),
        Ok(expected_253)
    );

    // Exact 254-character DNS name (3 x 63-byte labels + 62-byte label + 3 dots = 254 chars) must be rejected
    let mut exact_254_name = Vec::with_capacity(257);
    for _ in 0..3 {
        exact_254_name.push(63u8);
        exact_254_name.extend_from_slice(&[b'a'; 63]);
    }
    exact_254_name.push(62u8);
    exact_254_name.extend_from_slice(&[b'b'; 62]);
    exact_254_name.push(0u8);
    assert_eq!(
        decode_dns_name_bounded(&exact_254_name, 0, 4),
        Err(EdgeProtocolError::NameTooLong)
    );

    // Total DNS name exceeding 253 decoded bytes (4 x 63-byte labels + 1-byte label = 257 chars) rejected
    let mut too_long_total_name = Vec::with_capacity(260);
    for _ in 0..4 {
        too_long_total_name.push(63u8);
        too_long_total_name.extend_from_slice(&[b'a'; 63]);
    }
    too_long_total_name.push(1u8);
    too_long_total_name.push(b'b');
    too_long_total_name.push(0u8);
    assert_eq!(
        decode_dns_name_bounded(&too_long_total_name, 0, 4),
        Err(EdgeProtocolError::NameTooLong)
    );

    // 14-bit compression pointer (0xC1 0x00 -> offset 256) with decoy at offset 0
    let mut pkt_14bit = vec![0u8; 267];
    pkt_14bit[0..5].copy_from_slice(&[3, b'c', b'o', b'm', 0]);
    pkt_14bit[256..261].copy_from_slice(&[3, b'o', b'r', b'g', 0]);
    pkt_14bit[261..267].copy_from_slice(&[3, b'a', b'p', b'i', 0xC1, 0x00]);
    assert_eq!(
        decode_dns_name_bounded(&pkt_14bit, 261, 4),
        Ok("api.org".to_string())
    );

    // Unterminated label sequence at EOF and out-of-bounds / empty packet start_offset
    assert_eq!(
        decode_dns_name_bounded(&[3, b'o', b'r', b'g'], 0, 4),
        Err(EdgeProtocolError::TruncatedName)
    );
    assert_eq!(
        decode_dns_name_bounded(&[], 0, 4),
        Err(EdgeProtocolError::TruncatedName)
    );
    assert_eq!(
        decode_dns_name_bounded(&valid_pkt, valid_pkt.len(), 4),
        Err(EdgeProtocolError::TruncatedName)
    );
    assert_eq!(
        decode_dns_name_bounded(&valid_pkt, valid_pkt.len() + 10, 4),
        Err(EdgeProtocolError::TruncatedName)
    );
    assert_dns_name_decoder_forward_ptrs_reserved_bits_and_bad_labels();
}

fn assert_dns_name_decoder_forward_ptrs_reserved_bits_and_bad_labels() {
    // Forward compression pointer (offset 0 -> offset 2) must be rejected per RFC 1035 §4.1.4
    let forward_ptr_pkt = [0xC0, 0x02, 3, b'o', b'r', b'g', 0];
    assert_eq!(
        decode_dns_name_bounded(&forward_ptr_pkt, 0, 4),
        Err(EdgeProtocolError::CompressionLoop)
    );

    // 0x40 (01xxxxxx) reserved pointer bits must be rejected (both short 2-byte and full-length forms)
    let reserved_0x40_short = [0x40, 0x00];
    assert_eq!(
        decode_dns_name_bounded(&reserved_0x40_short, 0, 4),
        Err(EdgeProtocolError::NameTooLong)
    );
    let mut reserved_0x41_pkt = vec![0x41u8];
    reserved_0x41_pkt.extend_from_slice(&[b'a'; 65]);
    reserved_0x41_pkt.push(0);
    assert_eq!(
        decode_dns_name_bounded(&reserved_0x41_pkt, 0, 4),
        Err(EdgeProtocolError::NameTooLong)
    );

    // Embedded dot or NUL byte inside a DNS label must be rejected
    let embedded_dot = [5, b'a', b'.', b'b', b'c', b'd', 0];
    assert_eq!(
        decode_dns_name_bounded(&embedded_dot, 0, 4),
        Err(EdgeProtocolError::InvalidLabel)
    );
    let embedded_nul = [3, b'a', 0x00, b'b', 0];
    assert_eq!(
        decode_dns_name_bounded(&embedded_nul, 0, 4),
        Err(EdgeProtocolError::InvalidLabel)
    );
    // ASCII control bytes (0x01..=0x1F and 0x7F) inside a DNS label must be rejected
    for ctrl in (0x01u8..=0x1F).chain(core::iter::once(0x7F)) {
        let embedded_ctrl = [3, b'a', ctrl, b'b', 0];
        assert_eq!(
            decode_dns_name_bounded(&embedded_ctrl, 0, 4),
            Err(EdgeProtocolError::InvalidLabel),
            "DNS label containing ASCII control byte 0x{ctrl:02X} must fail with InvalidLabel"
        );
    }
}

#[test]
fn cdn_cache_action_respects_private_and_swr_window() {
    assert_eq!(
        evaluate_cdn_cache_action(10, 60, 120, true),
        CacheAction::BypassPrivate
    );
    assert_eq!(
        evaluate_cdn_cache_action(59, 60, 120, false),
        CacheAction::ServeFresh
    );
    assert_eq!(
        evaluate_cdn_cache_action(60, 60, 120, false),
        CacheAction::ServeStaleAndRevalidate
    );
    assert_eq!(
        evaluate_cdn_cache_action(179, 60, 120, false),
        CacheAction::ServeStaleAndRevalidate
    );
    assert_eq!(
        evaluate_cdn_cache_action(180, 60, 120, false),
        CacheAction::RevalidateWithOrigin
    );
    // Exercise max_age.saturating_add(stale_while_revalidate) with age_secs >= max_age
    assert_eq!(
        evaluate_cdn_cache_action(u32::MAX - 5, u32::MAX - 10, 20, false),
        CacheAction::ServeStaleAndRevalidate
    );
    assert_eq!(
        evaluate_cdn_cache_action(u32::MAX, u32::MAX - 10, 20, false),
        CacheAction::RevalidateWithOrigin
    );
}
