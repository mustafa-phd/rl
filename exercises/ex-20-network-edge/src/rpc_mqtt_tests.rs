use super::*;

#[test]
fn xmlrpc_validator_rejects_doctype_entity_and_oversized_docs() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("rpc_mqtt.rs"))
        .expect("rpc_mqtt.rs must parse cleanly");
    ast.assert_non_exhaustive("src/rpc_mqtt.rs", &["RpcMqttDrillError"])
        .expect("حارس #[non_exhaustive] على RpcMqttDrillError");

    assert_eq!(
        validate_xmlrpc_no_xxe(
            "<methodCall><methodName>ping</methodName></methodCall>",
            256
        ),
        Ok(())
    );
    assert_eq!(
        validate_xmlrpc_no_xxe("<!doctype foo><methodCall/>", 256),
        Err(RpcMqttDrillError::XxeForbidden)
    );
    assert_eq!(
        validate_xmlrpc_no_xxe("<!ENTITY lol \"lol\">", 256),
        Err(RpcMqttDrillError::XxeForbidden)
    );
    assert_eq!(
        validate_xmlrpc_no_xxe("<methodCall/>", 4),
        Err(RpcMqttDrillError::PayloadTooLarge)
    );
}

#[test]
fn protobuf_varint_decodes_multibyte_and_rejects_truncated() {
    assert_eq!(decode_proto_varint(&[0x01]), Ok((1, 1)));
    assert_eq!(decode_proto_varint(&[0xAC, 0x02]), Ok((300, 2)));
    assert_eq!(
        decode_proto_varint(&[0x80]),
        Err(RpcMqttDrillError::InvalidVarint)
    );
    assert_eq!(
        decode_proto_varint(&[]),
        Err(RpcMqttDrillError::InvalidVarint)
    );
}

#[test]
fn mqtt_topic_matcher_enforces_wildcards_and_sys_isolation() {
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
    assert_eq!(mqtt_topic_matches("#", "$SYS/broker/uptime"), Ok(false));
    assert_eq!(mqtt_topic_matches("$SYS/#", "$SYS/broker/uptime"), Ok(true));
    assert_eq!(
        mqtt_topic_matches("sensors/#/temp", "sensors/r1/temp"),
        Err(RpcMqttDrillError::InvalidMqttTopic)
    );
}
