use rl_snippet_harness::SnippetSpec;

pub(crate) fn specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l202_prefers_first_route",
            "02-routing-dns-and-edge.md",
            &["fn prefers_first_route("],
        )
        .with_replacements(&[
            ("enum Origin {", "pub(crate) enum Origin {"),
            ("struct BgpCandidate {", "pub(crate) struct BgpCandidate {"),
            ("origin: Origin,", "pub(crate) origin: Origin,"),
            ("neighbor_asn: u32,", "pub(crate) neighbor_asn: u32,"),
            ("med: u32,", "pub(crate) med: u32,"),
            (
                "fn prefers_first_route(",
                "pub(crate) fn prefers_first_route(",
            ),
        ])
        .with_module_and_run_from("let route_alpha ="),
        SnippetSpec::new(
            "l202_classify_dns_label_byte",
            "02-routing-dns-and-edge.md",
            &["fn classify_dns_label_byte("],
        )
        .with_replacements(&[
            ("enum DnsLabelPrefix {", "pub(crate) enum DnsLabelPrefix {"),
            (
                "fn classify_dns_label_byte(",
                "pub(crate) fn classify_dns_label_byte(",
            ),
        ])
        .with_module_and_run_from("println!("),
        SnippetSpec::new(
            "l203_remaining_amp_credit",
            "03-transport-tcp-udp-and-quic.md",
            &["fn remaining_amp_credit("],
        )
        .with_replacements(&[(
            "fn remaining_amp_credit(",
            "pub(crate) fn remaining_amp_credit(",
        )])
        .with_module_and_run_from("let credit_before ="),
        SnippetSpec::new(
            "l203_decode_varint_len",
            "03-transport-tcp-udp-and-quic.md",
            &["fn decode_varint_len("],
        )
        .with_replacements(&[("fn decode_varint_len(", "pub(crate) fn decode_varint_len(")])
        .with_module_and_run_from("println!("),
        SnippetSpec::new(
            "l203_early_data_status",
            "03-transport-tcp-udp-and-quic.md",
            &["fn early_data_status("],
        )
        .with_replacements(&[("fn early_data_status(", "pub(crate) fn early_data_status(")])
        .with_module_and_run_from("println!("),
    ]
}
