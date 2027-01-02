#![cfg(test)]
#![forbid(unsafe_code)]

//! اختبارات انحدار مترجمة داخل العملية لمقتطفات دروس المستوى 20 المستخرجة عبر `rl-snippet-harness`.

use std::net::Ipv4Addr;

use level_20_network_edge::{ip_link::Ipv4Cidr, transport::TcpConnection as CrateTcpConn};

include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));

#[path = "lesson_snippets/companion_parity.rs"]
mod companion_parity;
#[path = "lesson_snippets/coverage_wave.rs"]
mod coverage_wave;
#[path = "lesson_snippets/edge_and_cloud_workflows.rs"]
mod edge_and_cloud_workflows;
#[path = "lesson_snippets/http_tls_and_security.rs"]
mod http_tls_and_security;
#[path = "lesson_snippets/ip_dns_and_transport.rs"]
mod ip_dns_and_transport;
#[path = "lesson_snippets/protocol_helpers.rs"]
mod protocol_helpers;
