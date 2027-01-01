use super::{
    l202_classify_dns_label_byte, l202_prefers_first_route, l203_cwnd_reno_vs_cubic,
    l203_decode_varint_len, l203_early_data_status, l203_quic_stream_deliverable,
    l203_remaining_amp_credit, l203_tcp_handshake_isn,
};

#[test]
fn l202_extracted_prefers_first_route_enforces_origin_and_same_as_med() {
    use l202_prefers_first_route::{BgpCandidate, Origin, prefers_first_route};

    l202_prefers_first_route::run();

    let igp_high_med = BgpCandidate {
        origin: Origin::Igp,
        neighbor_asn: 64_512,
        med: 500,
    };
    let egp_low_med = BgpCandidate {
        origin: Origin::Egp,
        neighbor_asn: 64_512,
        med: 1,
    };
    let incomplete_zero_med = BgpCandidate {
        origin: Origin::Incomplete,
        neighbor_asn: 64_512,
        med: 0,
    };

    // Origin tie-breaker strictly precedes MED: IGP < EGP < Incomplete.
    assert!(prefers_first_route(&igp_high_med, &egp_low_med));
    assert!(!prefers_first_route(&egp_low_med, &igp_high_med));
    assert!(prefers_first_route(&egp_low_med, &incomplete_zero_med));
    assert!(!prefers_first_route(&incomplete_zero_med, &egp_low_med));
    assert!(prefers_first_route(&igp_high_med, &incomplete_zero_med));

    // Same origin + same neighbor ASN compares MED strictly.
    let same_as_better = BgpCandidate {
        origin: Origin::Igp,
        neighbor_asn: 64_512,
        med: 10,
    };
    let same_as_worse = BgpCandidate {
        origin: Origin::Igp,
        neighbor_asn: 64_512,
        med: 20,
    };
    assert!(prefers_first_route(&same_as_better, &same_as_worse));
    assert!(!prefers_first_route(&same_as_worse, &same_as_better));
    assert!(!prefers_first_route(&same_as_better, &same_as_better));

    // Same origin + different neighbor ASN must NOT compare MED (RFC 4271 Same-AS scope).
    let cross_as_worse_med = BgpCandidate {
        origin: Origin::Igp,
        neighbor_asn: 64_513,
        med: 999,
    };
    assert!(!prefers_first_route(&same_as_better, &cross_as_worse_med));
}

#[test]
fn l202_extracted_classify_dns_label_byte_handles_all_rfc1035_prefixes() {
    use l202_classify_dns_label_byte::{DnsLabelPrefix, classify_dns_label_byte};

    l202_classify_dns_label_byte::run();

    assert_eq!(classify_dns_label_byte(0), DnsLabelPrefix::RootTerminator);
    assert_eq!(classify_dns_label_byte(1), DnsLabelPrefix::NormalLabel(1));
    assert_eq!(classify_dns_label_byte(63), DnsLabelPrefix::NormalLabel(63));
    assert_eq!(
        classify_dns_label_byte(0xC0),
        DnsLabelPrefix::CompressionPointer
    );
    assert_eq!(
        classify_dns_label_byte(0xFF),
        DnsLabelPrefix::CompressionPointer
    );
    assert_eq!(
        classify_dns_label_byte(0x40),
        DnsLabelPrefix::ReservedInvalid
    );
    assert_eq!(
        classify_dns_label_byte(0x7F),
        DnsLabelPrefix::ReservedInvalid
    );
    assert_eq!(
        classify_dns_label_byte(0x80),
        DnsLabelPrefix::ReservedInvalid
    );
    assert_eq!(
        classify_dns_label_byte(0xBF),
        DnsLabelPrefix::ReservedInvalid
    );
}

#[test]
fn l203_extracted_remaining_amp_credit_saturates_on_overflow_and_underflow() {
    use l203_remaining_amp_credit::remaining_amp_credit;

    l203_remaining_amp_credit::run();

    assert_eq!(remaining_amp_credit(0, 0), 0);
    assert_eq!(remaining_amp_credit(1_200, 0), 3_600);
    assert_eq!(remaining_amp_credit(1_200, 3_600), 0);
    // Underflow saturates at 0 when already_sent exceeds 3x received.
    assert_eq!(remaining_amp_credit(1_200, 5_000), 0);
    // Multiplication overflow saturates at usize::MAX instead of wrapping.
    assert_eq!(remaining_amp_credit(usize::MAX, 0), usize::MAX);
    assert_eq!(remaining_amp_credit(usize::MAX, 10), usize::MAX - 10);
    assert_eq!(remaining_amp_credit(usize::MAX, usize::MAX), 0);
}

#[test]
fn l203_extracted_decode_varint_len_covers_all_four_two_bit_prefixes() {
    use l203_decode_varint_len::decode_varint_len;

    l203_decode_varint_len::run();

    // 0b00xx_xxxx -> 1 byte
    assert_eq!(decode_varint_len(0x00), 1);
    assert_eq!(decode_varint_len(0x3F), 1);
    // 0b01xx_xxxx -> 2 bytes
    assert_eq!(decode_varint_len(0x40), 2);
    assert_eq!(decode_varint_len(0x7F), 2);
    // 0b10xx_xxxx -> 4 bytes
    assert_eq!(decode_varint_len(0x80), 4);
    assert_eq!(decode_varint_len(0xBF), 4);
    // 0b11xx_xxxx -> 8 bytes
    assert_eq!(decode_varint_len(0xC0), 8);
    assert_eq!(decode_varint_len(0xFF), 8);
}

#[test]
fn l203_extracted_early_data_status_enforces_rfc8470_425_on_mutating_methods() {
    use l203_early_data_status::early_data_status;

    l203_early_data_status::run();

    assert_eq!(early_data_status("GET", true), 200);
    assert_eq!(early_data_status("HEAD", true), 200);
    assert_eq!(early_data_status("POST", true), 425);
    assert_eq!(early_data_status("DELETE", true), 425);

    assert_eq!(early_data_status("GET", false), 200);
    assert_eq!(early_data_status("HEAD", false), 200);
    assert_eq!(early_data_status("POST", false), 200);
    assert_eq!(early_data_status("DELETE", false), 200);
}

#[test]
fn l203_extracted_transport_core_snippets_verify_handshake_cwnd_and_streams() {
    assert_eq!(
        l203_tcp_handshake_isn::run_captured(),
        vec!["syn_ack=(5000, 1001) established=true"]
    );
    assert_eq!(l203_cwnd_reno_vs_cubic::run(), (50, 70));
    assert_eq!(l203_quic_stream_deliverable::run(), 1);
}
