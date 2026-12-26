#![forbid(unsafe_code)]

use std::io::{self, ErrorKind};

use level_03_core_lib::{ConfigError, ServiceConfig, filter_lines_bounded, parse_port};
use level_03_derive::TypeName;
use rl_alloc_counter::{AllocDelta, CountingAllocator};

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

#[derive(TypeName)]
struct CliReportMarker;

#[test]
fn level_03_cli_pipeline_zero_allocation_budgets() {
    let type_name = ALLOC.assert_zero_allocs("TypeName::type_name", CliReportMarker::type_name);
    assert_eq!(type_name, "CliReportMarker");

    let bad_port = ALLOC.assert_zero_allocs("parse_port(invalid port)", || parse_port("0"));
    assert!(matches!(bad_port, Err(ConfigError::OutOfRange(0))));

    let cfg = ALLOC
        .assert_exact_allocs(
            "ServiceConfig::new(host String only)",
            AllocDelta::new(1, 0),
            || ServiceConfig::new("127.0.0.1", "8080"),
        )
        .expect("valid ServiceConfig");
    assert_eq!(cfg.port(), 8080);

    let oversized = ALLOC
        .assert_zero_allocs("filter_lines_bounded(oversized line)", || {
            filter_lines_bounded(
                b"ERROR: oversized-line\n".as_slice(),
                io::sink(),
                "ERROR",
                8,
            )
        })
        .unwrap_err();
    assert_eq!(oversized.kind(), ErrorKind::InvalidData);
}
