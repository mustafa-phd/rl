//! اختبارات وحدة داخلية لمنشئات متجهات الاختبار (`#[cfg(any(test, feature = "test-vectors"))]`)
//! الخاصة بـ `OutboundNonce` و `AesGcmNonceCounter` بحيث تعمل حتى مع `--no-default-features`.

use crate::{AesGcmNonceCounter, AesGcmOutboundNonce, CsrfOutboundNonce, PasetoLocalOutboundNonce};
use subtle::ConstantTimeEq;

#[test]
fn outbound_nonce_test_vector_constructors_redact_compare_and_exhaust_counter() {
    let aes_a = AesGcmOutboundNonce::from_bytes([0x42u8; 12]);
    let aes_b = AesGcmOutboundNonce::try_from_writer::<&str>(|out| {
        out.fill(0x42);
        Ok(())
    })
    .unwrap();
    let aes_c = AesGcmOutboundNonce::try_from_writer::<&str>(|out| {
        out.fill(0x43);
        Ok(())
    })
    .unwrap();

    assert_eq!(aes_a.len(), 12);
    assert!(!aes_a.is_empty());
    assert!(bool::from(aes_a.ct_eq(&aes_b)));
    assert!(!bool::from(aes_a.ct_eq(&aes_c)));

    let rendered = format!("{aes_a:?}");
    assert_eq!(rendered, "OutboundNonce<AesGcmNonce>([REDACTED])");
    assert!(!rendered.contains("66"));
    assert!(!rendered.contains("42"));

    // OutboundNonce لا يطبّق Zeroize على القيم الحية لمنع تزوير [0u8; 12]؛ يُستهلك ببايتاته
    // الأصلية عبر consume_with ويُصفَّر حتميًا عند الاستهلاك أو الإسقاط (Drop + ZeroizeOnDrop).
    assert_eq!(aes_a.consume_with(|b| *b), [0x42u8; 12]);
    assert_eq!(aes_b.consume_with(|b| *b), [0x42u8; 12]);

    let paseto = PasetoLocalOutboundNonce::new([0x11u8; 32]);
    assert_eq!(paseto.len(), 32);
    assert_eq!(
        format!("{paseto:?}"),
        "OutboundNonce<PasetoLocalNonce>([REDACTED])"
    );
    assert_eq!(paseto.consume_with(|b| *b), [0x11u8; 32]);

    let csrf = CsrfOutboundNonce::new([0x22u8; 16]);
    assert_eq!(csrf.len(), 16);
    assert_eq!(format!("{csrf:?}"), "OutboundNonce<CsrfNonce>([REDACTED])");
    assert_eq!(csrf.consume_with(|b| *b), [0x22u8; 16]);

    let iv = [0x10u8; 12];
    let mut at_max = AesGcmNonceCounter::starting_at(iv, u64::MAX);
    assert_eq!(at_max.next_nonce().unwrap().1, u64::MAX);
    assert!(at_max.next_nonce().is_none());

    let err_res: Result<CsrfOutboundNonce, &str> = CsrfOutboundNonce::try_from_writer(|out| {
        out[0] = 0xFF;
        Err("rng failure")
    });
    assert_eq!(err_res.unwrap_err(), "rng failure");
}
