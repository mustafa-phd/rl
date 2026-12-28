#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;

use rl_snippet_harness::{SnippetSpec, emit_snippet_modules};

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let lessons_dir = manifest_dir.join("../../level-20-network-edge-and-protocols");

    let specs = [
        SnippetSpec::new(
            "l201_ipv4_prefix_count",
            "01-ip-link-and-addressing.md",
            &["fn ipv4_prefix_address_count("],
        ),
        SnippetSpec::new(
            "l202_rrsig_window",
            "02-routing-dns-and-edge.md",
            &["fn rrsig_window_ok("],
        ),
        SnippetSpec::new(
            "l202_accepts_brotli",
            "02-routing-dns-and-edge.md",
            &["fn accepts_brotli("],
        ),
        SnippetSpec::new(
            "l203_zero_rtt_endpoint",
            "03-transport-tcp-udp-and-quic.md",
            &["fn allow_zero_rtt_endpoint("],
        ),
        SnippetSpec::new(
            "l203_effective_send_window",
            "03-transport-tcp-udp-and-quic.md",
            &["fn effective_send_window("],
        ),
        SnippetSpec::new(
            "l204_trim_http_ows",
            "04-http-proxies-and-load-balancing.md",
            &["fn trim_http_ows("],
        ),
        SnippetSpec::new(
            "l205_tcp_mss_from_mtu",
            "05-tls-pqc-and-tunnels.md",
            &["fn tcp_mss_from_mtu("],
        ),
        SnippetSpec::new(
            "l205_evaluate_handshake",
            "05-tls-pqc-and-tunnels.md",
            &["fn evaluate_handshake("],
        ),
        SnippetSpec::new(
            "l206_double_encoding",
            "06-zero-trust-firewall-waf-and-gateway.md",
            &["fn double_encoding_detected("],
        ),
        SnippetSpec::new(
            "l207_should_retry_rpc",
            "07-rpc-grpc-xmlrpc-and-mqtt.md",
            &["fn should_retry_rpc("],
        ),
        SnippetSpec::new(
            "l208_retry_delay_ms",
            "08-cloud-edge-queues-workflows-and-s3.md",
            &["fn retry_delay_ms("],
        ),
    ];

    emit_snippet_modules(&lessons_dir, &out_dir, &specs);
}
