#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;

use rl_snippet_harness::{SnippetSpec, emit_snippet_modules};

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let lessons_dir = manifest_dir.join("../../level-20-network-edge-and-protocols");

    let mut specs = core_specs();
    specs.extend(extended_specs());
    emit_snippet_modules(&lessons_dir, &out_dir, &specs);
}

fn core_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l201_ipv4_prefix_count",
            "01-ip-link-and-addressing.md",
            &["fn ipv4_prefix_address_count("],
        )
        .with_replacements(&[
            (
                "fn ipv4_prefix_address_count(",
                "pub(crate) fn ipv4_prefix_address_count(",
            ),
            (
                "fn ipv4_usable_host_count(",
                "pub(crate) fn ipv4_usable_host_count(",
            ),
        ])
        .with_module_and_run_from("let slash_24_total ="),
        SnippetSpec::new(
            "l202_rrsig_window",
            "02-routing-dns-and-edge.md",
            &["fn rrsig_window_ok("],
        )
        .with_replacements(&[("fn rrsig_window_ok(", "pub(crate) fn rrsig_window_ok(")])
        .with_module_and_run_from("let inception ="),
        SnippetSpec::new(
            "l202_accepts_brotli",
            "02-routing-dns-and-edge.md",
            &["fn accepts_brotli("],
        )
        .with_replacements(&[("fn accepts_brotli(", "pub(crate) fn accepts_brotli(")])
        .with_module_and_run_from("let brotli_key ="),
        SnippetSpec::new(
            "l203_tcp_fsm",
            "03-transport-tcp-udp-and-quic.md",
            &["mod tcp_fsm {"],
        )
        .with_replacements(&[("mod tcp_fsm {", "pub(crate) mod tcp_fsm {")])
        .with_module_and_run_from("let listener ="),
        SnippetSpec::new(
            "l203_quic_migration",
            "03-transport-tcp-udp-and-quic.md",
            &["mod quic_migration {"],
        )
        .with_replacements(&[("mod quic_migration {", "pub(crate) mod quic_migration {")])
        .with_module_and_run_from("let streams ="),
        SnippetSpec::new(
            "l203_zero_rtt_endpoint",
            "03-transport-tcp-udp-and-quic.md",
            &["fn allow_zero_rtt_endpoint("],
        )
        .with_replacements(&[(
            "fn allow_zero_rtt_endpoint(",
            "pub(crate) fn allow_zero_rtt_endpoint(",
        )])
        .with_module_and_run_from("let first_get ="),
        SnippetSpec::new(
            "l203_effective_send_window",
            "03-transport-tcp-udp-and-quic.md",
            &["fn effective_send_window("],
        )
        .with_replacements(&[
            ("struct MigratedPath {", "pub(crate) struct MigratedPath {"),
            ("initial_cwnd: usize,", "pub(crate) initial_cwnd: usize,"),
            (
                "received_on_new_path: usize,",
                "pub(crate) received_on_new_path: usize,",
            ),
            ("path_validated: bool,", "pub(crate) path_validated: bool,"),
            (
                "fn effective_send_window(",
                "pub(crate) fn effective_send_window(",
            ),
        ])
        .with_module_and_run_from("let unvalidated_cellular ="),
        SnippetSpec::new(
            "l204_trim_http_ows",
            "04-http-proxies-and-load-balancing.md",
            &["fn trim_http_ows("],
        )
        .with_replacements(&[("fn trim_http_ows(", "pub(crate) fn trim_http_ows(")])
        .with_module_and_run_from("let clean_ows ="),
        SnippetSpec::new(
            "l205_tcp_mss_from_mtu",
            "05-tls-pqc-and-tunnels.md",
            &["fn tcp_mss_from_mtu("],
        )
        .with_replacements(&[("fn tcp_mss_from_mtu(", "pub(crate) fn tcp_mss_from_mtu(")])
        .with_module_and_run_from("println!("),
        SnippetSpec::new(
            "l205_evaluate_handshake",
            "05-tls-pqc-and-tunnels.md",
            &["fn evaluate_handshake("],
        )
        .with_replacements(&[(
            "fn evaluate_handshake(",
            "pub(crate) fn evaluate_handshake(",
        )])
        .with_module_and_run_from("let clean_v12 ="),
        SnippetSpec::new(
            "l206_double_encoding",
            "06-zero-trust-firewall-waf-and-gateway.md",
            &["fn double_encoding_detected("],
        )
        .with_replacements(&[(
            "fn double_encoding_detected(",
            "pub(crate) fn double_encoding_detected(",
        )])
        .with_module_and_run_from("let probe ="),
        SnippetSpec::new(
            "l206_scan_signatures_mask",
            "06-zero-trust-firewall-waf-and-gateway.md",
            &["fn scan_signatures_mask("],
        )
        .with_replacements(&[(
            "fn scan_signatures_mask(",
            "pub(crate) fn scan_signatures_mask(",
        )])
        .with_module_and_run_from("let hit_mask ="),
        SnippetSpec::new(
            "l207_should_retry_rpc",
            "07-rpc-grpc-xmlrpc-and-mqtt.md",
            &["fn should_retry_rpc("],
        )
        .with_replacements(&[("fn should_retry_rpc(", "pub(crate) fn should_retry_rpc(")])
        .with_module_and_run_from("let safe ="),
    ]
}

fn extended_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l201_effective_v6_path_mtu",
            "01-ip-link-and-addressing.md",
            &["fn effective_v6_path_mtu("],
        )
        .with_replacements(&[(
            "fn effective_v6_path_mtu(",
            "pub(crate) fn effective_v6_path_mtu(",
        )])
        .with_module_and_run_from("let ok = effective_v6_path_mtu("),
        SnippetSpec::new(
            "l201_lease_needs_renewal",
            "01-ip-link-and-addressing.md",
            &["fn lease_needs_renewal("],
        )
        .with_replacements(&[(
            "fn lease_needs_renewal(",
            "pub(crate) fn lease_needs_renewal(",
        )])
        .with_module_and_run_from("println!("),
        SnippetSpec::new(
            "l201_count_active_sessions",
            "01-ip-link-and-addressing.md",
            &["fn count_active_sessions("],
        )
        .with_replacements(&[(
            "fn count_active_sessions(",
            "pub(crate) fn count_active_sessions(",
        )])
        .with_module_and_run_from("let session_expiries ="),
        SnippetSpec::new(
            "l201_clamp_path_mtu",
            "01-ip-link-and-addressing.md",
            &["fn clamp_path_mtu("],
        )
        .with_replacements(&[("fn clamp_path_mtu(", "pub(crate) fn clamp_path_mtu(")])
        .with_module_and_run_from("let v4_tight ="),
        SnippetSpec::new(
            "l202_pick_pop",
            "02-routing-dns-and-edge.md",
            &["fn pick_pop<"],
        )
        .with_replacements(&[("fn pick_pop<", "pub(crate) fn pick_pop<")])
        .with_module_and_run_from("let pops ="),
        SnippetSpec::new(
            "l202_has_poisoning_header",
            "02-routing-dns-and-edge.md",
            &["fn has_poisoning_header("],
        )
        .with_replacements(&[(
            "fn has_poisoning_header(",
            "pub(crate) fn has_poisoning_header(",
        )])
        .with_module_and_run_from("let incoming_headers ="),
        SnippetSpec::new(
            "l202_resolve_cname_ttl",
            "02-routing-dns-and-edge.md",
            &["fn resolve_cname_ttl("],
        )
        .with_replacements(&[("fn resolve_cname_ttl(", "pub(crate) fn resolve_cname_ttl(")])
        .with_module_and_run_from("let short_chain ="),
        SnippetSpec::new(
            "l203_rwnd_send_budget",
            "03-transport-tcp-udp-and-quic.md",
            &["let rwnd_bytes = 32_768u32;"],
        )
        .with_run_fn(),
        SnippetSpec::new(
            "l203_is_in_time_wait",
            "03-transport-tcp-udp-and-quic.md",
            &["fn is_in_time_wait(", "fn verify_syn_cookie("],
        )
        .with_replacements(&[
            ("fn is_in_time_wait(", "pub(crate) fn is_in_time_wait("),
            ("fn verify_syn_cookie(", "pub(crate) fn verify_syn_cookie("),
        ])
        .with_module_and_run_from("let still_waiting ="),
        SnippetSpec::new(
            "l208_retry_delay_ms",
            "08-cloud-edge-queues-workflows-and-s3.md",
            &["fn retry_delay_ms("],
        )
        .with_replacements(&[("fn retry_delay_ms(", "pub(crate) fn retry_delay_ms(")])
        .with_module_and_run_from("let attempt_0_ms ="),
    ]
}
