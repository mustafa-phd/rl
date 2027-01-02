#![cfg(test)]

use level_11_security::vault::{HmacVault, RateLimitedVault, VaultError, VaultKeyRef};
use rl_test_utils::assert_send_sync;

#[test]
fn hmac_vault_keeps_secret_unexposed_and_verifies_mac_tags() {
    assert_send_sync::<HmacVault>();
    assert_send_sync::<VaultKeyRef>();

    let raw_secret = [0xCAu8; 32];
    assert_eq!(
        HmacVault::provision(1, "", raw_secret).unwrap_err(),
        VaultError::UnknownSlot
    );
    let (vault, handle) =
        HmacVault::provision(1, "tls-hmac-root", raw_secret).expect("valid provision must succeed");

    // 1. حجب المفتاح تمامًا في Debug وعدم وجود أي تسريب للبايتات السرّية
    let dbg = format!("{vault:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains("202")); // 0xCA == 202

    // 2. التوقيع بـ HMAC-SHA256 ينتج وسمًا بطول 32 بايت غير قابل للعكس
    let msg = b"certificate-verify-transcript-hash";
    let tag = vault.sign(&handle, msg).expect("valid slot must sign");
    assert_ne!(tag.as_bytes(), &raw_secret);
    assert_eq!(vault.verify(&handle, msg, tag.as_bytes()), Ok(true));

    // 3. رسالة مختلفة أو وسم معدَّل ببت واحد يفشل التحقق
    assert_eq!(
        vault.verify(&handle, b"tampered-message", tag.as_bytes()),
        Ok(false)
    );
    let mut bad_tag = *tag.as_bytes();
    bad_tag[0] ^= 0x01;
    assert_eq!(vault.verify(&handle, msg, &bad_tag), Ok(false));

    // 4. مقبض مصكوك من خزنة أخرى بفتحة أو تسمية غير مطابقة يُرفض فورًا
    let (_other_slot_vault, wrong_slot) =
        HmacVault::provision(2, "tls-hmac-root", [0x11u8; 32]).unwrap();
    assert_eq!(vault.sign(&wrong_slot, msg), Err(VaultError::UnknownSlot));
    assert_eq!(
        vault.verify(&wrong_slot, msg, tag.as_bytes()),
        Err(VaultError::UnknownSlot)
    );

    let (_other_label_vault, wrong_label) =
        HmacVault::provision(1, "other-key", [0x22u8; 32]).unwrap();
    assert_eq!(vault.sign(&wrong_label, msg), Err(VaultError::UnknownSlot));
    assert_eq!(
        vault.verify(&wrong_label, msg, tag.as_bytes()),
        Err(VaultError::UnknownSlot)
    );
}

#[test]
fn rate_limited_vault_blocks_signing_oracle_after_max_ops() {
    assert_send_sync::<RateLimitedVault>();

    let (inner, handle) = HmacVault::provision(1, "signing-key", [0x5Au8; 32]).unwrap();
    let mut vault = RateLimitedVault::new(inner, 2);

    let dbg = format!("{vault:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains("90")); // 0x5A == 90

    let tag1 = vault.sign(&handle, b"msg-1").expect("op 1 succeeds");
    let tag2 = vault.sign(&handle, b"msg-2").expect("op 2 succeeds");
    assert_eq!(vault.ops(), 2);
    assert_ne!(tag1.as_bytes(), tag2.as_bytes());

    // العملية الثالثة تُرفض لمنع استغلال الوحدة كـ Signing Oracle
    assert_eq!(
        vault.sign(&handle, b"msg-3"),
        Err(VaultError::RateLimitExceeded)
    );

    // التحقق لا يستهلك حصة التوقيع ويظل يعمل بعد بلوغ السقف
    assert_eq!(vault.verify(&handle, b"msg-1", tag1.as_bytes()), Ok(true));
    assert_eq!(vault.verify(&handle, b"msg-2", tag2.as_bytes()), Ok(true));
}
