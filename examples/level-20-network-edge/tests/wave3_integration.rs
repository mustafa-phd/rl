#![forbid(unsafe_code)]

use level_20_network_edge::cloud_primitives::{
    CloudPrimitivesError, EdgeQueue, PresignedS3Request, S3BucketStore, SigV4Signer,
    WorkflowEngine, compute_backoff_ms, sha256_hex, sign_presigned_s3_request,
    verify_presigned_s3_request,
};
use level_20_network_edge::ip_link::{FiveTuple, Ipv4Cidr, TransportProto};
use level_20_network_edge::rpc_mqtt::{
    GrpcEnvelope, GrpcStatus, MqttAclRule, MqttQos, MqttQosStage, MqttQosTracker, ProtoField,
    RpcMqttError, XmlRpcValue, authorize_mqtt_topic, decode_proto_field, encode_proto_field,
    mqtt_topic_matches, parse_xmlrpc_bounded,
};
use level_20_network_edge::zero_trust_security::{
    AuditSink, BoundedRingAuditSink, DevicePosture, DomainCategory, FirewallAction, FirewallRule,
    GatewayAuditRecord, OutboundGateway, PacketMeta, SignedAccessRequest, StatefulFirewall,
    TrafficDirection, ZeroTrustError, ZeroTrustVerifier, evaluate_zero_trust_access,
    inspect_waf_request, issue_access_assertion,
};
use std::net::Ipv4Addr;

#[test]
fn stateful_firewall_enforces_default_deny_and_tracks_return_traffic() {
    let https_cidr = Ipv4Cidr::new(Ipv4Addr::new(93, 184, 216, 0), 24).expect("valid CIDR");
    let mut fw = StatefulFirewall::new(
        vec![FirewallRule {
            direction: TrafficDirection::Egress,
            proto: TransportProto::Tcp,
            dst_cidr: https_cidr,
            dst_port: 443,
            action: FirewallAction::Allow,
        }],
        60,
    );

    let outbound = FiveTuple {
        src_ip: Ipv4Addr::new(10, 0, 1, 5),
        src_port: 50_000,
        dst_ip: Ipv4Addr::new(93, 184, 216, 34),
        dst_port: 443,
        proto: TransportProto::Tcp,
    };
    let reply = FiveTuple {
        src_ip: outbound.dst_ip,
        src_port: outbound.dst_port,
        dst_ip: outbound.src_ip,
        dst_port: outbound.src_port,
        proto: TransportProto::Tcp,
    };

    // حزمة ACK عشوائية بدون SYN تُرفض فورًا (لا يوجد اتصال مسجل).
    assert_eq!(
        fw.evaluate(
            PacketMeta {
                direction: TrafficDirection::Egress,
                tuple: outbound,
                tcp_syn: false,
                tcp_ack: true,
                tcp_fin_or_rst: false,
            },
            10,
        ),
        FirewallAction::Deny
    );

    // حزمة SYN مسموحة تُنشئ مدخل Conntrack.
    assert_eq!(
        fw.evaluate(
            PacketMeta {
                direction: TrafficDirection::Egress,
                tuple: outbound,
                tcp_syn: true,
                tcp_ack: false,
                tcp_fin_or_rst: false,
            },
            10,
        ),
        FirewallAction::Allow
    );
    assert_eq!(fw.active_connections(), 1);

    // حزمة الرد العائدة تُسمح تلقائيًا عبر جدول الحالة رغم عدم وجود قاعدة Ingress.
    assert_eq!(
        fw.evaluate(
            PacketMeta {
                direction: TrafficDirection::Ingress,
                tuple: reply,
                tcp_syn: true,
                tcp_ack: true,
                tcp_fin_or_rst: false,
            },
            12,
        ),
        FirewallAction::Allow
    );

    // منفذ SSH غير مدرج يُرفض افتراضيًا.
    let mut ssh = outbound;
    ssh.dst_port = 22;
    assert_eq!(
        fw.evaluate(
            PacketMeta {
                direction: TrafficDirection::Egress,
                tuple: ssh,
                tcp_syn: true,
                tcp_ack: false,
                tcp_fin_or_rst: false,
            },
            15,
        ),
        FirewallAction::Deny
    );
    assert_eq!(fw.prune_expired(100), 1);
}

#[test]
fn waf_canonicalizer_catches_double_encoded_traversal_sqli_and_null_bytes() {
    let clean = inspect_waf_request("/api/v1/orders?page=2", 5, 2048).expect("clean");
    assert!(!clean.blocked);
    assert_eq!(clean.anomaly_score, 0);

    let traversal =
        inspect_waf_request("/files/%252e%252e%252fetc/passwd", 5, 2048).expect("parsed");
    assert!(traversal.blocked);
    assert!(traversal.matched_rules.contains(&"PATH_TRAVERSAL"));
    assert!(traversal.matched_rules.contains(&"DOUBLE_ENCODING"));

    let sqli = inspect_waf_request("/search?q=1' OR 1=1--", 5, 2048).expect("parsed");
    assert!(sqli.blocked);
    assert!(sqli.matched_rules.contains(&"SQLI_SIGNATURE"));

    assert_eq!(
        inspect_waf_request("/files/a%00.png", 5, 2048),
        Err(ZeroTrustError::MalformedEncoding)
    );
}

#[test]
fn zero_trust_access_verifies_hmac_expiry_posture_and_outbound_gateway() {
    let verifier = ZeroTrustVerifier::new([0x5Au8; 32]);
    let assertion = issue_access_assertion(&verifier, "eng-42", "sre", "prod-admin", 200);
    let healthy = DevicePosture {
        disk_encrypted: true,
        os_patch_current: true,
        mtls_cert_valid: true,
    };

    assert_eq!(
        evaluate_zero_trust_access(&verifier, &assertion, healthy, "prod-admin", &["sre"], 150),
        Ok(())
    );

    // تلاعب بالدور يُبطل التوقيع فورًا (الحقول خاصة فلا يمكن تعديلها إلا عبر تزييف السلك).
    let forged = SignedAccessRequest::from_wire_parts(
        assertion.principal(),
        "root",
        assertion.audience(),
        assertion.expires_at(),
        *assertion.signature_bytes(),
    );
    assert_eq!(
        evaluate_zero_trust_access(&verifier, &forged, healthy, "prod-admin", &["root"], 150),
        Err(ZeroTrustError::InvalidAssertionSignature)
    );

    // انتهاء الصلاحية وجهاز غير سليم يُرفضان.
    assert!(matches!(
        evaluate_zero_trust_access(&verifier, &assertion, healthy, "prod-admin", &["sre"], 200),
        Err(ZeroTrustError::AssertionExpired { .. })
    ));
    let unhealthy = DevicePosture {
        disk_encrypted: false,
        ..healthy
    };
    assert!(matches!(
        evaluate_zero_trust_access(
            &verifier,
            &assertion,
            unhealthy,
            "prod-admin",
            &["sre"],
            150
        ),
        Err(ZeroTrustError::UnhealthyDevice { .. })
    ));

    let mut gw = OutboundGateway::new(
        vec!["evil.example".to_string()],
        vec![443],
        BoundedRingAuditSink::new(16),
    );
    let src = Ipv4Addr::new(10, 20, 0, 9);
    assert!(gw.evaluate_egress(
        1,
        src,
        "api.corp.example.",
        443,
        DomainCategory::CorporateAllowed
    ));
    assert!(!gw.evaluate_egress(
        2,
        src,
        "sub.evil.example",
        443,
        DomainCategory::CorporateAllowed
    ));
    assert!(!gw.evaluate_egress(
        3,
        src,
        "api.corp.example",
        80,
        DomainCategory::CorporateAllowed
    ));
    assert!(!gw.evaluate_egress(4, src, "drop.test", 443, DomainCategory::MalwareC2));
    assert_eq!(gw.audit_sink().len(), 4);
}

#[test]
fn xmlrpc_rejects_xxe_and_grpc_protobuf_roundtrips_with_deadlines() {
    let valid_xml = "<methodCall><methodName>edge.ping</methodName><params>\
        <param><value><int>42</int></value></param>\
        <param><value><boolean>1</boolean></value></param>\
        <param><value><string>ok</string></value></param>\
        </params></methodCall>";
    let call = parse_xmlrpc_bounded(valid_xml, 4096).expect("valid xmlrpc");
    assert_eq!(call.method_name, "edge.ping");
    assert_eq!(
        call.params,
        vec![
            XmlRpcValue::Int(42),
            XmlRpcValue::Bool(true),
            XmlRpcValue::String("ok".to_string()),
        ]
    );

    let xxe = "<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]>\
        <methodCall><methodName>x</methodName></methodCall>";
    assert_eq!(
        parse_xmlrpc_bounded(xxe, 4096),
        Err(RpcMqttError::XxeOrDtdForbidden)
    );

    let mut wire = Vec::new();
    encode_proto_field(
        ProtoField::Varint {
            field_number: 1,
            value: 300,
        },
        &mut wire,
    );
    encode_proto_field(
        ProtoField::Bytes {
            field_number: 2,
            data: b"grpc-edge",
        },
        &mut wire,
    );
    let (f1, n1) = decode_proto_field(&wire).expect("field 1");
    assert_eq!(
        f1,
        ProtoField::Varint {
            field_number: 1,
            value: 300
        }
    );
    let (f2, n2) = decode_proto_field(&wire[n1..]).expect("field 2");
    assert_eq!(
        f2,
        ProtoField::Bytes {
            field_number: 2,
            data: b"grpc-edge"
        }
    );
    assert_eq!(n1 + n2, wire.len());

    let env = GrpcEnvelope {
        service_method: "/edge.v1.Router/Dispatch".to_string(),
        deadline_ms: 5_000,
        idempotency_key: Some("req-99".to_string()),
        payload: wire,
    };
    assert_eq!(env.remaining_budget_ms(4_200), Ok(800));
    assert!(env.is_safe_to_retry(GrpcStatus::Unavailable, 4_200));
    assert!(!env.is_safe_to_retry(GrpcStatus::PermissionDenied, 4_200));
    assert!(matches!(
        env.remaining_budget_ms(5_000),
        Err(RpcMqttError::GrpcDeadlineExceeded { .. })
    ));
}

#[test]
fn mqtt_wildcards_sys_guard_qos_and_acl_behave_per_spec() {
    assert_eq!(
        mqtt_topic_matches("sensors/+/temp", "sensors/r1/temp"),
        Ok(true)
    );
    assert_eq!(
        mqtt_topic_matches("sensors/+/temp", "sensors/r1/a/temp"),
        Ok(false)
    );
    assert_eq!(
        mqtt_topic_matches("sensors/#", "sensors/r1/a/temp"),
        Ok(true)
    );
    assert_eq!(mqtt_topic_matches("#", "$SYS/broker/load"), Ok(false));
    assert_eq!(
        mqtt_topic_matches("+/broker/load", "$SYS/broker/load"),
        Ok(false)
    );
    assert_eq!(mqtt_topic_matches("$SYS/#", "$SYS/broker/load"), Ok(true));

    let mut qos = MqttQosTracker::new();
    assert_eq!(
        qos.publish(1, MqttQos::AtMostOnce0),
        Ok(MqttQosStage::Delivered)
    );
    assert_eq!(
        qos.publish(2, MqttQos::AtLeastOnce1),
        Ok(MqttQosStage::AwaitingPubAck)
    );
    assert_eq!(qos.on_puback(2), Ok(MqttQosStage::Delivered));

    assert_eq!(
        qos.publish(3, MqttQos::ExactlyOnce2),
        Ok(MqttQosStage::AwaitingPubRec)
    );
    assert_eq!(qos.on_pubrec(3), Ok(MqttQosStage::AwaitingPubComp));
    assert_eq!(qos.on_pubcomp(3), Ok(MqttQosStage::Delivered));
    assert_eq!(qos.inflight_count(), 0);

    let acl = [MqttAclRule {
        client_id: "sensor-1".to_string(),
        topic_filter: "factory/line1/+".to_string(),
        can_publish: true,
        can_subscribe: false,
    }];
    assert_eq!(
        authorize_mqtt_topic(&acl, "sensor-1", "factory/line1/temp", true),
        Ok(true)
    );
    assert_eq!(
        authorize_mqtt_topic(&acl, "sensor-1", "factory/line1/temp", false),
        Ok(false)
    );
    assert_eq!(
        authorize_mqtt_topic(&acl, "sensor-1", "$SYS/clients", true),
        Ok(false)
    );
}

#[test]
fn durable_queue_workflow_saga_and_s3_sigv4_work_end_to_end() {
    let mut q = EdgeQueue::new(4, 2, 30);
    let m1 = q
        .enqueue("ord-1", b"charge".to_vec(), 0)
        .expect("enq")
        .expect("id");
    assert_eq!(q.enqueue("ord-1", b"charge".to_vec(), 1), Ok(None));

    let leased = q.lease_next(0).expect("lease 1");
    assert_eq!(leased.id, m1);
    assert_eq!(leased.attempts, 1);
    assert!(q.lease_next(10).is_none()); // لا يزال مخفيًا ضمن مهلة الظهور.
    assert_eq!(q.nack(m1, 15), Ok(false));
    let leased2 = q.lease_next(15).expect("lease 2");
    assert_eq!(leased2.attempts, 2);
    assert_eq!(q.nack(m1, 20), Ok(true)); // انتقلت الرسالة السامة إلى DLQ.
    assert_eq!(q.dlq().len(), 1);

    let mut wf = WorkflowEngine::new();
    let mut calls = 0u32;
    let r1 = wf
        .run_step("reserve_stock", "release_stock", || {
            calls += 1;
            Ok("res-77".to_string())
        })
        .expect("step 1");
    let r1_replay = wf
        .run_step("reserve_stock", "release_stock", || {
            calls += 1;
            Ok("should-not-run".to_string())
        })
        .expect("replay");
    assert_eq!(r1, r1_replay);
    assert_eq!(calls, 1);
    wf.run_step("charge_card", "refund_card", || Ok("pay-9".to_string()))
        .expect("step 2");
    assert_eq!(wf.compensate_all(), vec!["refund_card", "release_stock"]);
    assert!(compute_backoff_ms(3, 100, 2_000, 17) >= 800);

    let mut s3 = S3BucketStore::new("edge-artifacts", true);
    let payload = b"hello-s3-object".to_vec();
    let digest = sha256_hex(&payload);
    assert!(matches!(
        s3.put_object("logs/a.txt", payload.clone(), Some(&digest), true),
        Err(CloudPrimitivesError::PublicAccessBlocked { .. })
    ));
    let v1 = s3
        .put_object("logs/a.txt", payload, Some(&digest), false)
        .expect("private put");
    assert_eq!(v1.version_id, 1);

    let uid = s3.begin_multipart("releases/v1.bin").expect("begin");
    s3.upload_part(uid, 2, b"-part2".to_vec()).expect("p2");
    s3.upload_part(uid, 1, b"part1".to_vec()).expect("p1");
    let assembled = s3.complete_multipart(uid).expect("complete");
    assert_eq!(assembled.bytes, b"part1-part2");
    assert_eq!(s3.list_prefix("releases/"), vec!["releases/v1.bin"]);

    let signer = SigV4Signer::new([0xA5u8; 32]);
    let presigned = sign_presigned_s3_request(
        &signer,
        "20261227",
        "eu-central-1",
        "GET",
        "edge-artifacts",
        "releases/v1.bin",
        1_000,
    )
    .expect("valid sigv4");
    assert_eq!(
        verify_presigned_s3_request(
            &signer,
            "20261227",
            "eu-central-1",
            &presigned,
            "GET",
            "edge-artifacts",
            "releases/v1.bin",
            999,
        ),
        Ok(())
    );
    assert!(matches!(
        verify_presigned_s3_request(
            &signer,
            "20261227",
            "eu-central-1",
            &presigned,
            "PUT",
            "edge-artifacts",
            "releases/v1.bin",
            999,
        ),
        Err(CloudPrimitivesError::InvalidPresignedSignature)
    ));
    assert!(matches!(
        verify_presigned_s3_request(
            &signer,
            "20261227",
            "eu-central-1",
            &presigned,
            "GET",
            "edge-artifacts",
            "releases/v1.bin",
            1_000,
        ),
        Err(CloudPrimitivesError::PresignedExpired { .. })
    ));
}

#[test]
fn framing_sigv4_crlf_mac_first_and_redacted_debug_are_enforced() {
    // 1) 64-bit length-prefixed framing prevents 65536-byte boundary collisions
    let verifier = ZeroTrustVerifier::new([0x33u8; 32]);
    let big_principal = "a".repeat(65_536);
    let a1 = verifier.issue(&big_principal, "r", "aud", 500);
    let a2 = verifier.issue("", &format!("{big_principal}r"), "aud", 500);
    assert_ne!(a1.signature_bytes(), a2.signature_bytes());
    let dbg_a1 = format!("{a1:?}");
    assert!(
        dbg_a1.contains("REDACTED") || !dbg_a1.contains(&format!("{:?}", a1.signature_bytes()))
    );

    // 2) SigV4 rejects embedded CR/LF in any field
    let signer = SigV4Signer::new([0x77u8; 32]);
    assert_eq!(
        sign_presigned_s3_request(&signer, "20261227", "eu-central-1", "GET", "b", "a\nb", 100),
        Err(CloudPrimitivesError::InvalidSigV4Input)
    );
    assert_eq!(
        sign_presigned_s3_request(&signer, "20261227", "eu-central-1", "GET\r", "b", "k", 100),
        Err(CloudPrimitivesError::InvalidSigV4Input)
    );

    // 3) MAC-first verification: tampered expired request MUST fail with InvalidPresignedSignature
    let valid = sign_presigned_s3_request(
        &signer,
        "20261227",
        "eu-central-1",
        "GET",
        "edge-artifacts",
        "releases/v1.bin",
        100,
    )
    .unwrap();
    let mut bad_sig = *valid.signature_bytes();
    bad_sig[0] ^= 0x01;
    let tampered_expired = PresignedS3Request::from_wire_parts(
        valid.method(),
        valid.bucket(),
        valid.key(),
        valid.expires_at(),
        bad_sig,
    );
    assert_eq!(
        verify_presigned_s3_request(
            &signer,
            "20261227",
            "eu-central-1",
            &tampered_expired,
            "GET",
            "edge-artifacts",
            "releases/v1.bin",
            999,
        ),
        Err(CloudPrimitivesError::InvalidPresignedSignature)
    );
    let dbg_pre = format!("{valid:?}");
    assert!(
        dbg_pre.contains("REDACTED")
            || !dbg_pre.contains(&format!("{:?}", valid.signature_bytes()))
    );
}

#[test]
fn firewall_mqtt_queue_s3_and_audit_sink_enforce_bounds_under_flood() {
    // 1) StatefulFirewall conntrack cap
    let cidr = Ipv4Cidr::new(Ipv4Addr::new(93, 184, 216, 0), 24).unwrap();
    let mut fw = StatefulFirewall::with_capacity(
        vec![FirewallRule {
            direction: TrafficDirection::Egress,
            proto: TransportProto::Tcp,
            dst_cidr: cidr,
            dst_port: 443,
            action: FirewallAction::Allow,
        }],
        60,
        2,
        ttl_store::OverflowPolicy::RejectOnFull,
    );
    for port in 50_000..50_005 {
        let meta = PacketMeta {
            direction: TrafficDirection::Egress,
            tuple: FiveTuple {
                src_ip: Ipv4Addr::new(10, 0, 1, 5),
                src_port: port,
                dst_ip: Ipv4Addr::new(93, 184, 216, 34),
                dst_port: 443,
                proto: TransportProto::Tcp,
            },
            tcp_syn: true,
            tcp_ack: false,
            tcp_fin_or_rst: false,
        };
        let _ = fw.evaluate(meta, 10);
    }
    assert!(fw.active_connections() <= 2);

    // 2) MqttQosTracker inflight cap
    let mut qos = MqttQosTracker::with_capacity(2);
    qos.publish(1, MqttQos::AtLeastOnce1).unwrap();
    qos.publish(2, MqttQos::ExactlyOnce2).unwrap();
    assert_eq!(
        qos.publish(3, MqttQos::AtLeastOnce1),
        Err(RpcMqttError::InflightLimitExceeded { max_inflight: 2 })
    );

    // 3) EdgeQueue bounds dlq and acked_keys
    let mut q = EdgeQueue::with_limits(4, 1, 10, 2, 2);
    for i in 0..4 {
        let id = q
            .enqueue(&format!("k-{i}"), b"p".to_vec(), 0)
            .unwrap()
            .unwrap();
        let _ = q.lease_next(0).unwrap();
        assert_eq!(q.nack(id, 1), Ok(true));
    }
    assert_eq!(q.dlq().len(), 2);

    // 4) S3BucketStore bounds objects and multipart uploads
    let mut s3 = S3BucketStore::with_limits("b", true, 2, 2, 2, 2);
    s3.put_object("a", b"1".to_vec(), None, false).unwrap();
    s3.put_object("b", b"2".to_vec(), None, false).unwrap();
    assert_eq!(
        s3.put_object("c", b"3".to_vec(), None, false),
        Err(CloudPrimitivesError::BucketCapacityExceeded { max_entries: 2 })
    );
    let _ = s3.begin_multipart("m1").unwrap();
    let _ = s3.begin_multipart("m2").unwrap();
    assert_eq!(
        s3.begin_multipart("m3"),
        Err(CloudPrimitivesError::BucketCapacityExceeded { max_entries: 2 })
    );

    // 5) OutboundGateway streams to AuditSink and BoundedRingAuditSink caps memory
    struct CountingSink(usize);
    impl AuditSink for CountingSink {
        fn record(&mut self, _entry: GatewayAuditRecord) {
            self.0 += 1;
        }
    }
    let mut gw_count = OutboundGateway::new(vec![], vec![443], CountingSink(0));
    let mut gw_ring = OutboundGateway::new(vec![], vec![443], BoundedRingAuditSink::new(2));
    for ts in 0..5 {
        let _ = gw_count.evaluate_egress(
            ts,
            Ipv4Addr::new(10, 0, 0, 1),
            "api.example",
            443,
            DomainCategory::CorporateAllowed,
        );
        let _ = gw_ring.evaluate_egress(
            ts,
            Ipv4Addr::new(10, 0, 0, 1),
            "api.example",
            443,
            DomainCategory::CorporateAllowed,
        );
    }
    assert_eq!(gw_count.audit_sink().0, 5);
    assert_eq!(gw_ring.audit_sink().len(), 2);
}
