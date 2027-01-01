use super::*;

#[test]
fn l20_wave42_to_45_lessons_02_to_05_behave_correctly() {
    // 20.2 build_key_into (zero-alloc scratch reuse)
    l202_build_key_into::run();
    let mut scratch = String::with_capacity(128);
    let cap = scratch.capacity();
    assert_eq!(
        l202_build_key_into::build_key_into("CDN.Example", "/app.js", "br", &mut scratch),
        "11:cdn.example|7:/app.js|enc=br"
    );
    assert_eq!(
        l202_build_key_into::build_key_into("CDN.Example", "/style.css", "gzip", &mut scratch),
        "11:cdn.example|10:/style.css|enc=gzip"
    );
    assert_eq!(scratch.capacity(), cap);

    // 20.4 ConnResetGuard (windowed + rollback-resistant), L4/L7 routing, P2C, EWMA quiz
    assert_eq!(l204_conn_reset_guard::run(), (0, false, true, false));
    l204_route_l4_bucket::run();
    assert_eq!(l204_route_l4_bucket::route_l4_bucket(51_420, 4), 0);
    assert_eq!(l204_route_l4_bucket::route_l7_pool("/api/v1/x"), "api-pool");
    assert_eq!(
        l204_route_l4_bucket::route_l7_pool("/img/a.png"),
        "static-pool"
    );
    assert_eq!(l204_p2c_candidate::run(), "app-2");
    assert_eq!(l204_ewma_quiz::run(), ("app-fast", true, false));

    // 20.5 LPM bucket lookup, IPsec NAT-T port, WARP transport & routing
    l205_lpm_bucket_lookup::run();
    let mut buckets: [&[(u32, &str)]; 33] = [&[]; 33];
    buckets[16] = &[(0x0A14_0000, "peer-16")];
    buckets[24] = &[(0x0A14_0500, "peer-24")];
    assert_eq!(
        l205_lpm_bucket_lookup::lpm_bucket_lookup(&buckets, 0x0A14_0509),
        Some("peer-24")
    );
    assert_eq!(
        l205_lpm_bucket_lookup::lpm_bucket_lookup(&buckets, 0x0A14_6301),
        Some("peer-16")
    );
    assert_eq!(
        l205_lpm_bucket_lookup::lpm_bucket_lookup(&buckets, 0xC000_0201),
        None
    );
    l205_ipsec_udp_port::run();
    assert_eq!(l205_ipsec_udp_port::ipsec_udp_port(false), 500);
    assert_eq!(l205_ipsec_udp_port::ipsec_udp_port(true), 4_500);
    l205_select_warp_transport::run();
    assert_eq!(
        l205_select_warp_transport::select_warp_transport(true, true),
        "wireguard"
    );
    assert_eq!(
        l205_select_warp_transport::select_warp_transport(false, true),
        "masque-connect-ip"
    );
    assert_eq!(
        l205_select_warp_transport::select_warp_transport(false, false),
        "unreachable"
    );
    l205_route_warp::run();
    let pop_ip = [162, 159, 192, 1];
    assert_eq!(l205_route_warp::route_warp(pop_ip, pop_ip, true), "bypass");
    assert_eq!(
        l205_route_warp::route_warp([192, 168, 1, 5], pop_ip, true),
        "bypass"
    );
    assert_eq!(
        l205_route_warp::route_warp([93, 184, 216, 34], pop_ip, true),
        "tunnel"
    );
    assert_eq!(
        l205_route_warp::route_warp([93, 184, 216, 34], pop_ip, false),
        "bypass"
    );
}

#[test]
fn l20_wave42_to_45_lessons_06_to_08_behave_correctly() {
    use std::collections::BTreeMap;
    use std::num::NonZeroU16;

    // 20.6 VerifiedPermit, egress target validation, AccessClaim, assertion_window_valid quiz
    assert_eq!(
        l206_verified_permit::run(),
        (false, "eng-42:ops".to_string())
    );
    l206_is_valid_egress_target::run();
    assert!(l206_is_valid_egress_target::is_valid_egress_target(
        "api.corp.internal.",
        443
    ));
    assert!(l206_is_valid_egress_target::is_valid_egress_target(
        "dns.corp.internal",
        853
    ));
    assert!(!l206_is_valid_egress_target::is_valid_egress_target(
        "example.com...",
        443
    ));
    assert!(!l206_is_valid_egress_target::is_valid_egress_target(
        "api.corp.internal",
        80
    ));
    assert_eq!(l206_access_claim::run(), (true, false, false));
    l206_assertion_window_quiz::run();
    assert!(l206_assertion_window_quiz::assertion_window_valid(
        997, 1_000, 1_300, 5
    ));
    assert!(!l206_assertion_window_quiz::assertion_window_valid(
        1_305, 1_000, 1_300, 5
    ));
    assert!(!l206_assertion_window_quiz::assertion_window_valid(
        1_100, 1_300, 1_000, 5
    ));

    // 20.7 match_single_level, device_can_publish, MqttRole ACL quiz
    l207_match_single_level::run();
    assert!(l207_match_single_level::match_single_level(
        &["factory", "+", "temp"],
        &["factory", "line1", "temp"]
    ));
    assert!(!l207_match_single_level::match_single_level(
        &["factory", "+", "temp"],
        &["factory", "line1", "pressure"]
    ));
    l207_device_can_publish::run();
    assert!(l207_device_can_publish::device_can_publish(
        "dev-07",
        "devices/dev-07/temp"
    ));
    assert!(!l207_device_can_publish::device_can_publish(
        "dev-1",
        "devices/dev-10/temp"
    ));
    assert_eq!(l207_mqtt_acl_quiz::run(), (true, false, false, true));

    // 20.8 S3 byte limits, MultipartSlotGuard, MultipartUploadGuard, VerifiedObjectOp, SigV4 quiz
    assert_eq!(l208_s3_byte_limits::run(), (1_024, 32 * 1024 * 1024));
    assert_eq!(l208_multipart_slot_guard::run(), 0);
    l208_multipart_upload_guard::run();
    {
        use l208_multipart_upload_guard::{CloudPrimitivesError, MultipartUploadGuard};
        let mut active = 1usize;
        let mut committed = None;
        let mut guard = MultipartUploadGuard {
            active_multiparts: Some(&mut active),
            committed: Some(&mut committed),
            max_part_bytes: 4,
            max_object_bytes: 6,
            parts: BTreeMap::new(),
        };
        assert_eq!(
            guard.upload_part(NonZeroU16::new(1).unwrap(), vec![0u8; 5]),
            Err(CloudPrimitivesError::PartTooLarge)
        );
        guard
            .upload_part(NonZeroU16::new(1).unwrap(), b"abcd".to_vec())
            .unwrap();
        guard
            .upload_part(NonZeroU16::new(2).unwrap(), b"efg".to_vec())
            .unwrap();
        assert_eq!(guard.complete(), Err(CloudPrimitivesError::ObjectTooLarge));
        assert_eq!(active, 0);
    }
    assert_eq!(
        l208_verified_object_op::run(),
        (false, false, "s3://edge-artifacts/v1.bin".to_string())
    );
    l208_canonical_query_quiz::run();
    assert_eq!(
        l208_canonical_query_quiz::canonical_query_and_ttl(
            &[
                ("X-Amz-Expires", "300"),
                ("X-Amz-Algorithm", "AWS4-HMAC-SHA256")
            ],
            300,
        ),
        Some("X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Expires=300".to_string())
    );
    assert!(l208_canonical_query_quiz::canonical_query_and_ttl(&[("a", "1")], 604_800).is_some());
    assert!(l208_canonical_query_quiz::canonical_query_and_ttl(&[("a", "1")], 604_801).is_none());
    assert!(l208_canonical_query_quiz::canonical_query_and_ttl(&[("a", "1")], 0).is_none());
}
