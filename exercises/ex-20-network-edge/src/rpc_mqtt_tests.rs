use super::*;

#[test]
fn xmlrpc_validator_rejects_doctype_entity_and_oversized_docs() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("rpc_mqtt.rs"))
        .expect("rpc_mqtt.rs must parse cleanly");
    ast.assert_non_exhaustive("src/rpc_mqtt.rs", &["RpcMqttError"])
        .expect("حارس #[non_exhaustive] على RpcMqttError");

    assert_eq!(
        validate_xmlrpc_no_xxe(
            "<methodCall><methodName>ping</methodName></methodCall>",
            256
        ),
        Ok(())
    );
    assert_eq!(validate_xmlrpc_no_xxe("<methodCall/>", 13), Ok(()));
    assert_eq!(
        validate_xmlrpc_no_xxe("<!doctype foo><methodCall/>", 256),
        Err(RpcMqttError::XxeForbidden)
    );
    assert_eq!(
        validate_xmlrpc_no_xxe("<!DOCTYPE foo><methodCall/>", 256),
        Err(RpcMqttError::XxeForbidden)
    );
    assert_eq!(
        validate_xmlrpc_no_xxe("<!ENTITY lol \"lol\">", 256),
        Err(RpcMqttError::XxeForbidden)
    );
    assert_eq!(
        validate_xmlrpc_no_xxe("<!entity x \"y\">", 256),
        Err(RpcMqttError::XxeForbidden)
    );
    assert_eq!(
        validate_xmlrpc_no_xxe("<!DoCtYpE foo><methodCall/>", 256),
        Err(RpcMqttError::XxeForbidden)
    );
    // XML comments, processing instructions, custom entity references, and NUL bytes must be rejected
    assert_eq!(
        validate_xmlrpc_no_xxe("<!-- comment --><methodCall/>", 256),
        Err(RpcMqttError::XxeForbidden)
    );
    assert_eq!(
        validate_xmlrpc_no_xxe("<?xml-stylesheet type=\"text/xsl\"?><methodCall/>", 256),
        Err(RpcMqttError::XxeForbidden)
    );
    assert_eq!(
        validate_xmlrpc_no_xxe(
            "<methodCall><methodName>&xxe;</methodName></methodCall>",
            256
        ),
        Err(RpcMqttError::XxeForbidden)
    );
    assert_eq!(
        validate_xmlrpc_no_xxe("<methodCall>\0</methodCall>", 256),
        Err(RpcMqttError::XxeForbidden)
    );
    assert_eq!(
        validate_xmlrpc_no_xxe("<methodCall/>", 4),
        Err(RpcMqttError::PayloadTooLarge)
    );
    // PayloadTooLarge takes precedence over <!DOCTYPE
    assert_eq!(
        validate_xmlrpc_no_xxe("<!DOCTYPE foo><methodCall/>", 8),
        Err(RpcMqttError::PayloadTooLarge)
    );
}

#[test]
fn protobuf_varint_decodes_multibyte_and_rejects_truncated() {
    assert_eq!(decode_proto_varint(&[0x01]), Ok((1, 1)));
    assert_eq!(decode_proto_varint(&[0xAC, 0x02]), Ok((300, 2)));
    // Trailing bytes after terminator must not be consumed
    assert_eq!(decode_proto_varint(&[0xAC, 0x02, 0xFF, 0x01]), Ok((300, 2)));
    assert_eq!(
        decode_proto_varint(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01]),
        Ok((u64::MAX, 10))
    );
    // Overlong 11-byte varint must be rejected
    assert_eq!(
        decode_proto_varint(&[0x80; 11]),
        Err(RpcMqttError::InvalidVarint)
    );
    // 10th byte > 1 overflows u64
    assert_eq!(
        decode_proto_varint(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02]),
        Err(RpcMqttError::InvalidVarint)
    );
    assert_eq!(
        decode_proto_varint(&[0x80]),
        Err(RpcMqttError::InvalidVarint)
    );
    assert_eq!(decode_proto_varint(&[]), Err(RpcMqttError::InvalidVarint));
}

#[test]
fn mqtt_topic_matcher_enforces_wildcards_and_sys_isolation() {
    assert_eq!(
        mqtt_topic_matches("sensors/r1/temp", "sensors/r1/temp"),
        Ok(true)
    );
    assert_eq!(
        mqtt_topic_matches("sensors/r1/temp", "sensors/r2/temp"),
        Ok(false)
    );
    // Strict-prefix and level-count mismatches (catches naive .zip() loops)
    assert_eq!(mqtt_topic_matches("sensors", "sensors/r1/temp"), Ok(false));
    assert_eq!(mqtt_topic_matches("sensors/r1/temp", "sensors"), Ok(false));
    assert_eq!(mqtt_topic_matches("sensors/+", "sensors"), Ok(false));
    assert_eq!(
        mqtt_topic_matches("sensors/+", "sensors/r1/temp"),
        Ok(false)
    );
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
    // Negative '#' prefix-mismatch and partial-segment prefix cases
    assert_eq!(mqtt_topic_matches("sensors/#", "alerts/r1"), Ok(false));
    assert_eq!(
        mqtt_topic_matches("sensors/#", "sensors_extra/r1"),
        Ok(false)
    );
    assert_eq!(
        mqtt_topic_matches("sensors/r1/#", "sensors/r2/temp"),
        Ok(false)
    );
    // MQTT 5.0 parent-level '#' matching and standalone '#' matching non-$ topics
    assert_eq!(mqtt_topic_matches("sensors/#", "sensors"), Ok(true));
    assert_eq!(mqtt_topic_matches("#", "sensors/r1/temp"), Ok(true));
    assert_eq!(mqtt_topic_matches("#", "$SYS/broker/uptime"), Ok(false));
    assert_eq!(
        mqtt_topic_matches("+/broker/uptime", "$SYS/broker/uptime"),
        Ok(false)
    );
    assert_eq!(mqtt_topic_matches("$SYS/#", "$SYS/broker/uptime"), Ok(true));
    assert_eq!(
        mqtt_topic_matches("sensors/#/temp", "sensors/r1/temp"),
        Err(RpcMqttError::InvalidMqttTopic)
    );
    assert_eq!(
        mqtt_topic_matches("", "sensors/r1/temp"),
        Err(RpcMqttError::InvalidMqttTopic)
    );
    assert_eq!(
        mqtt_topic_matches("sensors/+", ""),
        Err(RpcMqttError::InvalidMqttTopic)
    );
    assert_eq!(
        mqtt_topic_matches("sensors/+", "sensors/+/temp"),
        Err(RpcMqttError::InvalidMqttTopic)
    );
    assert_eq!(
        mqtt_topic_matches("sensors/#", "sensors/r1/#"),
        Err(RpcMqttError::InvalidMqttTopic)
    );
    assert_eq!(
        mqtt_topic_matches("sensors/a+b/temp", "sensors/a1b/temp"),
        Err(RpcMqttError::InvalidMqttTopic)
    );
    assert_eq!(
        mqtt_topic_matches("sensors/a#", "sensors/a1"),
        Err(RpcMqttError::InvalidMqttTopic)
    );
    // NUL bytes in filter or topic must be rejected
    assert_eq!(
        mqtt_topic_matches("sensors/\0/temp", "sensors/r1/temp"),
        Err(RpcMqttError::InvalidMqttTopic)
    );
    assert_eq!(
        mqtt_topic_matches("sensors/+/temp", "sensors/r1\0/temp"),
        Err(RpcMqttError::InvalidMqttTopic)
    );
}
