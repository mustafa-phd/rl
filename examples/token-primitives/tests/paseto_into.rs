#![cfg(test)]
#![forbid(unsafe_code)]

use token_primitives::{
    DEFAULT_MAX_PASETO_BODY_BYTES, DEFAULT_MAX_PASETO_FOOTER_BYTES, DEFAULT_MAX_PASETO_TOKEN_BYTES,
    PasetoLocalKey, PasetoLocalOutboundNonce, PrimitiveError, open_paseto_v4_local_into,
    seal_paseto_v4_local_into,
};

#[test]
fn paseto_v4_local_into_roundtrip_bounds_and_encrypt_then_mac() {
    let key = PasetoLocalKey::new([0x44u8; 32]);
    let wrong_key = PasetoLocalKey::new([0x55u8; 32]);
    let payload = br#"{"sub":"user-99","role":"ops"}"#;
    let footer = br#"{"kid":"k4.lid.9"}"#;
    let implicit = b"tenant=beta";

    let mut token_buf = [0u8; 512];
    let token = seal_paseto_v4_local_into(
        &key,
        PasetoLocalOutboundNonce::generate().unwrap(),
        payload,
        footer,
        implicit,
        &mut token_buf,
    )
    .expect("seal_paseto_v4_local_into should succeed");

    // OutputBufferTooSmall for seal_paseto_v4_local_into must fail without panicking.
    let mut tiny_token_buf = [0xCCu8; 16];
    let seal_err = seal_paseto_v4_local_into(
        &key,
        PasetoLocalOutboundNonce::generate().unwrap(),
        payload,
        footer,
        implicit,
        &mut tiny_token_buf,
    )
    .unwrap_err();
    assert_eq!(
        seal_err,
        PrimitiveError::OutputBufferTooSmall {
            required: token.len(),
            actual: tiny_token_buf.len(),
        }
    );
    assert_eq!(tiny_token_buf, [0xCCu8; 16]);

    // Encrypt-then-MAC: wrong key must fail without touching caller output buffers.
    let mut pt_buf = [0xDDu8; 128];
    let mut footer_buf = [0xEEu8; 64];
    assert_eq!(
        open_paseto_v4_local_into(
            &wrong_key,
            token.expose_secret(),
            implicit,
            &mut pt_buf,
            &mut footer_buf,
        ),
        Err(PrimitiveError::PasetoDecryptionFailed)
    );
    assert_eq!(pt_buf, [0xDDu8; 128]);
    assert_eq!(footer_buf, [0xEEu8; 64]);

    // OutputBufferTooSmall on plaintext_out and footer_out must leave buffers untouched.
    let mut tiny_pt = [0xAAu8; 4];
    assert_eq!(
        open_paseto_v4_local_into(
            &key,
            token.expose_secret(),
            implicit,
            &mut tiny_pt,
            &mut footer_buf,
        ),
        Err(PrimitiveError::OutputBufferTooSmall {
            required: payload.len(),
            actual: 4,
        })
    );
    assert_eq!(tiny_pt, [0xAAu8; 4]);
    assert_eq!(footer_buf, [0xEEu8; 64]);

    let mut tiny_footer = [0xBBu8; 4];
    assert_eq!(
        open_paseto_v4_local_into(
            &key,
            token.expose_secret(),
            implicit,
            &mut pt_buf,
            &mut tiny_footer,
        ),
        Err(PrimitiveError::OutputBufferTooSmall {
            required: footer.len(),
            actual: 4,
        })
    );
    assert_eq!(pt_buf, [0xDDu8; 128]);
    assert_eq!(tiny_footer, [0xBBu8; 4]);

    // Valid open_paseto_v4_local_into decrypts into caller buffers.
    let (pt, ft) = open_paseto_v4_local_into(
        &key,
        token.expose_secret(),
        implicit,
        &mut pt_buf,
        &mut footer_buf,
    )
    .expect("open_paseto_v4_local_into should succeed");
    assert_eq!(pt, payload);
    assert_eq!(ft, footer);

    // Large boundary token (49,088-byte plaintext + 3,072-byte footer) succeeds via heap fallback.
    let max_plaintext = vec![0xA5u8; (DEFAULT_MAX_PASETO_BODY_BYTES / 4) * 3 - 64];
    let max_footer = vec![0x5Au8; (DEFAULT_MAX_PASETO_FOOTER_BYTES / 4) * 3];
    let mut max_token_buf = vec![0u8; DEFAULT_MAX_PASETO_TOKEN_BYTES];
    let max_token = seal_paseto_v4_local_into(
        &key,
        PasetoLocalOutboundNonce::generate().unwrap(),
        &max_plaintext,
        &max_footer,
        b"max-ctx",
        &mut max_token_buf,
    )
    .expect("max boundary seal_paseto_v4_local_into should succeed");
    let mut max_pt_out = vec![0u8; max_plaintext.len()];
    let mut max_ft_out = vec![0u8; max_footer.len()];
    let (opened_pt, opened_ft) = open_paseto_v4_local_into(
        &key,
        max_token.expose_secret(),
        b"max-ctx",
        &mut max_pt_out,
        &mut max_ft_out,
    )
    .expect("max boundary open_paseto_v4_local_into should succeed");
    assert_eq!(opened_pt, max_plaintext.as_slice());
    assert_eq!(opened_ft, max_footer.as_slice());
}
