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
    specs.extend(protocol_and_edge_specs());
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
        .with_run_fn_return("send_budget", "u32"),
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
    ]
}

fn protocol_and_edge_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l204_ready_h3_streams",
            "04-http-proxies-and-load-balancing.md",
            &["fn ready_h3_streams(stream_states: &[(u64, bool, bool)]) -> usize {"],
        )
        .with_run_fn_return("ready_h3_streams(&streams)", "usize"),
        SnippetSpec::new(
            "l204_can_strip_header",
            "04-http-proxies-and-load-balancing.md",
            &["fn can_strip_header(header_name: &str) -> bool {"],
        )
        .with_run_fn_return("(attacker_attempt, standard_hop_header)", "(bool, bool)"),
        SnippetSpec::new(
            "l204_accepts_new_traffic",
            "04-http-proxies-and-load-balancing.md",
            &["fn accepts_new_traffic(healthy: bool, draining: bool, err_streak: u32) -> bool {"],
        )
        .with_run_fn_return("(ready, maint, bad)", "(bool, bool, bool)"),
        SnippetSpec::new(
            "l205_handshake_round_trips",
            "05-tls-pqc-and-tunnels.md",
            &["fn handshake_round_trips(tls_version: u16) -> Option<u8> {"],
        )
        .with_run_fn_return(
            "(handshake_round_trips(0x0304), handshake_round_trips(0x0303), handshake_round_trips(0x0301))",
            "(Option<u8>, Option<u8>, Option<u8>)",
        ),
        SnippetSpec::new(
            "l205_select_openvpn_transport",
            "05-tls-pqc-and-tunnels.md",
            &["fn select_openvpn_transport(udp_reachable: bool, allow_tcp_fallback: bool)"],
        )
        .with_run_fn_return(
            "(select_openvpn_transport(true, true), select_openvpn_transport(false, true), select_openvpn_transport(false, false))",
            "(&'static str, &'static str, &'static str)",
        ),
        SnippetSpec::new(
            "l207_xml_depth_within",
            "07-rpc-grpc-xmlrpc-and-mqtt.md",
            &["fn xml_depth_within(tags: &[i32], max_depth: i32) -> bool {"],
        )
        .with_run_fn_return(
            "(xml_depth_within(&[1, 1, -1, -1], 2), xml_depth_within(&[1, 1, 1], 2))",
            "(bool, bool)",
        ),
        SnippetSpec::new(
            "l207_mqtt_packets_per_publish",
            "07-rpc-grpc-xmlrpc-and-mqtt.md",
            &["fn mqtt_packets_per_publish(qos: u8) -> u8 {"],
        )
        .with_run_fn_return("(qos0_packets, qos1_packets, qos2_packets)", "(u8, u8, u8)"),
        SnippetSpec::new(
            "l207_remaining_deadline",
            "07-rpc-grpc-xmlrpc-and-mqtt.md",
            &["fn remaining_deadline(deadline_ms: u64, now_ms: u64) -> Option<u64> {"],
        )
        .with_run_fn_return("(ok, late)", "(Option<u64>, Option<u64>)"),
        SnippetSpec::new(
            "l208_backpressure_triggered",
            "08-cloud-edge-queues-workflows-and-s3.md",
            &["let backpressure_triggered = queued >= capacity;"],
        )
        .with_run_fn_return("backpressure_triggered", "bool"),
        SnippetSpec::new(
            "l208_replay_or_run",
            "08-cloud-edge-queues-workflows-and-s3.md",
            &["fn replay_or_run<'a>(history: &[(&'a str, &'a str)], step: &str) -> &'a str {"],
        )
        .with_run_fn_return("(first_step, third_step)", "(&'static str, &'static str)"),
        SnippetSpec::new(
            "l208_count_steps_to_rollback",
            "08-cloud-edge-queues-workflows-and-s3.md",
            &["fn count_steps_to_rollback(outcomes: &[(&str, bool)]) -> usize {"],
        )
        .with_run_fn_return(
            "(count_steps_to_rollback(&partial_fail), count_steps_to_rollback(&all_ok))",
            "(usize, usize)",
        ),
        SnippetSpec::new(
            "l208_retry_delay_ms",
            "08-cloud-edge-queues-workflows-and-s3.md",
            &["fn retry_delay_ms("],
        )
        .with_replacements(&[("fn retry_delay_ms(", "pub(crate) fn retry_delay_ms(")])
        .with_module_and_run_from("let attempt_0_ms ="),
    ]
}
