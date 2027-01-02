#![cfg(test)]
#![forbid(unsafe_code)]

use level_20_network_edge::cloud_primitives::{
    CloudPrimitivesError, EdgeQueue, S3BucketStore, SigV4Signer, WorkflowEngine,
    compute_backoff_ms, sha256_hex, sign_presigned_s3_request, verify_presigned_s3_request,
};
use level_20_network_edge::cloud_primitives::{
    PresignedS3SignInput, PresignedS3Target, PresignedS3VerifyInput, SigV4Scope,
    SigV4ValidityWindow,
};
use level_20_network_edge::ip_link::{FiveTuple, Ipv4Cidr, TransportProto};
use level_20_network_edge::rpc_mqtt::{
    GrpcEnvelope, GrpcStatus, MqttAclRule, MqttQos, MqttQosStage, MqttQosTracker, ProtoField,
    RpcMqttError, XmlRpcValue, authorize_mqtt_topic, decode_proto_field, encode_proto_field,
    mqtt_topic_matches, parse_xmlrpc_bounded,
};
use level_20_network_edge::zero_trust_security::{AccessAssertionInput, SignedAccessWireParts};
use level_20_network_edge::zero_trust_security::{
    BoundedRingAuditSink, DevicePosture, DomainCategory, FirewallAction, FirewallRule,
    OutboundGateway, PacketMeta, SignedAccessRequest, StatefulFirewall, TrafficDirection,
    ZeroTrustError, ZeroTrustVerifier, evaluate_zero_trust_access, inspect_waf_request,
    issue_access_assertion,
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
    let mut verifier = ZeroTrustVerifier::new([0x5Au8; 32]);
    let healthy = DevicePosture {
        disk_encrypted: true,
        os_patch_current: true,
        mtls_cert_valid: true,
        cert_sha256: [0x11u8; 32],
    };
    let assertion = issue_access_assertion(
        &verifier,
        AccessAssertionInput {
            principal: "eng-42",
            role: "sre",
            audience: "prod-admin",
            nbf: 100,
            expires_at: 200,
            jti: [0xAA; 16],
            posture: healthy,
        },
    );

    let verified = evaluate_zero_trust_access(
        &mut verifier,
        &assertion,
        healthy,
        "prod-admin",
        &["sre"],
        150,
    )
    .expect("valid assertion");
    assert_eq!(verified.principal(), "eng-42");

    // تلاعب بالدور يُبطل التوقيع فورًا (الحقول خاصة فلا يمكن تعديلها إلا عبر تزييف السلك).
    let forged = SignedAccessRequest::from_wire_parts(SignedAccessWireParts {
        claims: AccessAssertionInput {
            principal: assertion.principal(),
            role: "root",
            audience: assertion.audience(),
            nbf: assertion.nbf(),
            expires_at: assertion.expires_at(),
            jti: [0xBB; 16],
            posture: assertion.posture(),
        },
        signature: *assertion.signature_bytes(),
    });
    assert_eq!(
        evaluate_zero_trust_access(
            &mut verifier,
            &forged,
            healthy,
            "prod-admin",
            &["root"],
            150
        ),
        Err(ZeroTrustError::InvalidAssertionSignature)
    );

    // انتهاء الصلاحية وجهاز غير سليم يُرفضان.
    let exp_assertion = issue_access_assertion(
        &verifier,
        AccessAssertionInput {
            principal: "eng-42",
            role: "sre",
            audience: "prod-admin",
            nbf: 100,
            expires_at: 200,
            jti: [0xCC; 16],
            posture: healthy,
        },
    );
    assert!(matches!(
        evaluate_zero_trust_access(
            &mut verifier,
            &exp_assertion,
            healthy,
            "prod-admin",
            &["sre"],
            200
        ),
        Err(ZeroTrustError::AssertionExpired { .. })
    ));
    let unhealthy = DevicePosture {
        disk_encrypted: false,
        ..healthy
    };
    assert!(matches!(
        evaluate_zero_trust_access(
            &mut verifier,
            &exp_assertion,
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

    let env = GrpcEnvelope::try_new(
        "/edge.v1.Router/Dispatch",
        5_000,
        Some("req-99".to_string()),
        wire.clone(),
    )
    .expect("valid GrpcEnvelope");
    assert_eq!(env.service_method(), "/edge.v1.Router/Dispatch");
    assert_eq!(env.deadline_ms(), 5_000);
    assert_eq!(env.idempotency_key(), Some("req-99"));
    assert_eq!(env.payload(), wire.as_slice());
    assert_eq!(env.remaining_budget_ms(4_200), Ok(800));
    assert!(env.is_safe_to_retry(GrpcStatus::Unavailable, 4_200));
    assert!(!env.is_safe_to_retry(GrpcStatus::PermissionDenied, 4_200));
    assert!(matches!(
        env.remaining_budget_ms(5_000),
        Err(RpcMqttError::GrpcDeadlineExceeded { .. })
    ));

    // Sealed constructor rejects blank method, blank idempotency key, and oversized payload.
    assert_eq!(
        GrpcEnvelope::try_new("   ", 5_000, Some("req-99".to_string()), Vec::new()),
        Err(RpcMqttError::EmptyServiceMethod)
    );
    assert_eq!(
        GrpcEnvelope::try_new(
            "/edge.v1.Router/Dispatch",
            5_000,
            Some(" \t ".to_string()),
            Vec::new()
        ),
        Err(RpcMqttError::InvalidIdempotencyKey)
    );
    assert_eq!(
        GrpcEnvelope::try_new_with_max_payload(
            "/edge.v1.Router/Dispatch",
            5_000,
            None,
            vec![0u8; 16],
            8
        ),
        Err(RpcMqttError::GrpcPayloadTooLarge {
            actual: 16,
            max_bytes: 8,
        })
    );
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
        qos.publish(0, MqttQos::AtMostOnce0),
        Ok(MqttQosStage::Delivered)
    );
    assert_eq!(
        qos.publish(2, MqttQos::AtLeastOnce1),
        Ok(MqttQosStage::AwaitingPubAck)
    );
    assert_eq!(qos.on_puback(2, 10), Ok(MqttQosStage::Delivered));

    assert_eq!(
        qos.publish(3, MqttQos::ExactlyOnce2),
        Ok(MqttQosStage::AwaitingPubRec)
    );
    assert_eq!(qos.on_pubrec(3, 10), Ok(MqttQosStage::AwaitingPubComp));
    assert_eq!(qos.on_pubcomp(3, 10), Ok(MqttQosStage::Delivered));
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

    let lease1 = q.lease_next(0).expect("lease 1");
    assert_eq!(lease1.msg_id(), m1);
    assert_eq!(q.leased_message(&lease1).unwrap().attempts, 1);
    assert!(q.lease_next(10).is_none()); // لا يزال مخفيًا ضمن مهلة الظهور.
    assert_eq!(q.nack(lease1, 15), Ok(false));
    let lease2 = q.lease_next(15).expect("lease 2");
    assert_eq!(q.leased_message(&lease2).unwrap().attempts, 2);
    assert_eq!(q.nack(lease2, 20), Ok(true)); // انتقلت الرسالة السامة إلى DLQ.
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

    let mut upload = s3.begin_multipart("releases/v1.bin").expect("begin");
    upload
        .upload_part(std::num::NonZeroU16::new(2).unwrap(), b"-part2".to_vec())
        .expect("p2");
    upload
        .upload_part(std::num::NonZeroU16::new(1).unwrap(), b"part1".to_vec())
        .expect("p1");
    let assembled = upload.complete().expect("complete");
    assert_eq!(assembled.bytes, b"part1-part2");
    assert_eq!(s3.list_prefix("releases/"), vec!["releases/v1.bin"]);

    let signer = SigV4Signer::new([0xA5u8; 32]);
    let presigned = sign_presigned_s3_request(
        &signer,
        PresignedS3SignInput {
            scope: SigV4Scope {
                date_scope: "20261227",
                region: "eu-central-1",
            },
            target: PresignedS3Target {
                method: "GET",
                bucket: "edge-artifacts",
                key: "releases/v1.bin",
                content_sha256: "UNSIGNED-PAYLOAD",
            },
            signed_headers: &["host"],
            validity: SigV4ValidityWindow {
                issued_at: 500,
                expires_at: 1_000,
            },
        },
    )
    .expect("valid sigv4");
    let verified_s3 = verify_presigned_s3_request(
        &signer,
        &presigned,
        PresignedS3VerifyInput {
            scope: SigV4Scope {
                date_scope: "20261227",
                region: "eu-central-1",
            },
            target: PresignedS3Target {
                method: "GET",
                bucket: "edge-artifacts",
                key: "releases/v1.bin",
                content_sha256: "UNSIGNED-PAYLOAD",
            },
            now: 999,
        },
    )
    .expect("verified s3");
    assert_eq!(verified_s3.authorized_key(), "releases/v1.bin");
    assert!(matches!(
        verify_presigned_s3_request(
            &signer,
            &presigned,
            PresignedS3VerifyInput {
                scope: SigV4Scope {
                    date_scope: "20261227",
                    region: "eu-central-1"
                },
                target: PresignedS3Target {
                    method: "PUT",
                    bucket: "edge-artifacts",
                    key: "releases/v1.bin",
                    content_sha256: "UNSIGNED-PAYLOAD"
                },
                now: 999
            }
        ),
        Err(CloudPrimitivesError::InvalidPresignedSignature)
    ));
    assert!(matches!(
        verify_presigned_s3_request(
            &signer,
            &presigned,
            PresignedS3VerifyInput {
                scope: SigV4Scope {
                    date_scope: "20261227",
                    region: "eu-central-1"
                },
                target: PresignedS3Target {
                    method: "GET",
                    bucket: "edge-artifacts",
                    key: "releases/v1.bin",
                    content_sha256: "UNSIGNED-PAYLOAD"
                },
                now: 1_000
            }
        ),
        Err(CloudPrimitivesError::PresignedExpired { .. })
    ));
}
