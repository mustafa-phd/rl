use rl_alloc_counter::AllocDelta;
use token_primitives::{
    DEFAULT_MAX_JWT_HS256_SIGNATURE_BYTES, Hs256Key, HttpsUrl, MinLenSecret,
    PASETO_V4_LOCAL_HEADER, PasetoLocalKey, PasetoLocalOutboundNonce, PrimitiveError,
    ValidatedAuthority, base64url_decode_fixed, base64url_decoded_len_validated, base64url_encode,
    compute_hs256_mac, compute_hs256_mac_framed, compute_hs256_mac_length_prefixed,
    compute_hs256_mac_pae, derive_pkce_s256_challenge, hex_encode_into, is_allowed_https_url,
    is_allowed_https_url_with_ports, open_paseto_v4_local, open_paseto_v4_local_into,
    seal_paseto_v4_local, seal_paseto_v4_local_into, verify_pkce_s256,
};

use super::ALLOC;

pub(crate) fn assert_streaming_macs_zero_allocs() {
    let key_32 = Hs256Key::new([0x42u8; 32]);
    let key_131 = MinLenSecret::<32>::try_new(vec![0xAAu8; 131]).unwrap();
    let pieces: [&[u8]; 4] = [b"v4.local.", b"nonce-bytes", b"ciphertext", b"footer"];
    let prefix = 1_760_000_000i64.to_be_bytes();

    let mac1 = ALLOC.assert_zero_allocs("compute_hs256_mac(key_32)", || {
        compute_hs256_mac(&key_32, b"header.payload")
    });
    let mac2 = ALLOC.assert_zero_allocs("compute_hs256_mac(key_131)", || {
        compute_hs256_mac(&key_131, b"header.payload")
    });
    assert_ne!(mac1, mac2);

    let _ = ALLOC.assert_zero_allocs("compute_hs256_mac_length_prefixed", || {
        compute_hs256_mac_length_prefixed(&key_32, &pieces)
    });
    let _ = ALLOC.assert_zero_allocs("compute_hs256_mac_pae", || {
        compute_hs256_mac_pae(&key_32, &pieces)
    });
    let _ = ALLOC.assert_zero_allocs("compute_hs256_mac_framed", || {
        compute_hs256_mac_framed(&key_32, &prefix, &pieces)
    });
}

pub(crate) fn assert_base64url_decode_fixed_zero_allocs() {
    let raw = [0x5Au8; 32];
    let encoded = base64url_encode(&raw);

    assert_eq!(
        ALLOC.assert_zero_allocs("base64url_decode_fixed(ok)", || {
            base64url_decode_fixed::<32>(&encoded)
        }),
        Ok(raw)
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("base64url_decode_fixed(wrong_len)", || {
            base64url_decode_fixed::<32>("AAAA")
        }),
        Err(PrimitiveError::InvalidBase64UrlLength {
            expected: 32,
            actual: 3,
        })
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("base64url_decode_fixed(invalid)", || {
            base64url_decode_fixed::<32>("not!base64url")
        }),
        Err(PrimitiveError::InvalidBase64Url)
    );

    let one_mib = "A".repeat(1024 * 1024);
    assert_eq!(
        ALLOC.assert_zero_allocs("base64url_decode_fixed(1MiB)", || {
            base64url_decode_fixed::<32>(&one_mib)
        }),
        Err(PrimitiveError::InvalidBase64UrlLength {
            expected: 32,
            actual: (1024 * 1024 / 4) * 3,
        })
    );
}

fn assert_paseto_v4_local_into_zero_allocs(
    key: &PasetoLocalKey,
    nonce: [u8; 32],
    payload: &[u8],
    footer: &[u8],
    implicit: &[u8],
    expected_no_footer: &str,
    expected_with_footer: &str,
) {
    let mut tok_buf_no_footer = [0u8; 512];
    let sealed_no_footer_len = ALLOC
        .assert_zero_allocs("seal_paseto_v4_local_into(no footer)", || {
            seal_paseto_v4_local_into(
                key,
                PasetoLocalOutboundNonce::from_bytes(nonce),
                payload,
                b"",
                implicit,
                &mut tok_buf_no_footer,
            )
            .map(|tok| tok.len())
        })
        .expect("seal_paseto_v4_local_into without footer should succeed");
    let sealed_no_footer_str =
        std::str::from_utf8(&tok_buf_no_footer[..sealed_no_footer_len]).unwrap();
    assert_eq!(sealed_no_footer_str, expected_no_footer);

    let mut tok_buf_with_footer = [0u8; 512];
    let sealed_with_footer_len = ALLOC
        .assert_zero_allocs("seal_paseto_v4_local_into(with footer)", || {
            seal_paseto_v4_local_into(
                key,
                PasetoLocalOutboundNonce::from_bytes(nonce),
                payload,
                footer,
                implicit,
                &mut tok_buf_with_footer,
            )
            .map(|tok| tok.len())
        })
        .expect("seal_paseto_v4_local_into with footer should succeed");
    let sealed_with_footer_str =
        std::str::from_utf8(&tok_buf_with_footer[..sealed_with_footer_len]).unwrap();
    assert_eq!(sealed_with_footer_str, expected_with_footer);

    let mut pt_out = [0u8; 256];
    let mut ft_out = [0u8; 128];
    let (pt_len, ft_len) = ALLOC
        .assert_zero_allocs("open_paseto_v4_local_into(no footer)", || {
            open_paseto_v4_local_into(
                key,
                sealed_no_footer_str,
                implicit,
                &mut pt_out,
                &mut ft_out,
            )
            .map(|(pt, ft)| (pt.len(), ft.len()))
        })
        .expect("open_paseto_v4_local_into without footer should succeed");
    assert_eq!(&pt_out[..pt_len], payload);
    assert_eq!(ft_len, 0);

    let (pt_len, ft_len) = ALLOC
        .assert_zero_allocs("open_paseto_v4_local_into(with footer)", || {
            open_paseto_v4_local_into(
                key,
                sealed_with_footer_str,
                implicit,
                &mut pt_out,
                &mut ft_out,
            )
            .map(|(pt, ft)| (pt.len(), ft.len()))
        })
        .expect("open_paseto_v4_local_into with footer should succeed");
    assert_eq!(&pt_out[..pt_len], payload);
    assert_eq!(&ft_out[..ft_len], footer);

    let wrong_key = PasetoLocalKey::new([0x88u8; 32]);
    let bad_into_res = ALLOC.assert_zero_allocs("open_paseto_v4_local_into(wrong key)", || {
        open_paseto_v4_local_into(
            &wrong_key,
            sealed_with_footer_str,
            implicit,
            &mut pt_out,
            &mut ft_out,
        )
        .map(|(pt, ft)| (pt.len(), ft.len()))
    });
    assert_eq!(bad_into_res, Err(PrimitiveError::PasetoDecryptionFailed));
}

pub(crate) fn assert_paseto_v4_local_constant_allocs() {
    let key = PasetoLocalKey::new([0x77u8; 32]);
    let nonce = [0x12u8; 32];
    let payload = br#"{"sub":"user-42","scope":"read:orders"}"#;
    let footer = br#"{"kid":"k4.lid.1"}"#;
    let implicit = b"tenant=acme";

    let tok_no_footer = ALLOC
        .assert_exact_allocs(
            "seal_paseto_v4_local(no footer)",
            AllocDelta::new(1, 0),
            || {
                seal_paseto_v4_local(
                    &key,
                    PasetoLocalOutboundNonce::from_bytes(nonce),
                    payload,
                    b"",
                    implicit,
                )
            },
        )
        .expect("seal without footer should succeed");

    let tok_with_footer = ALLOC
        .assert_exact_allocs(
            "seal_paseto_v4_local(with footer)",
            AllocDelta::new(1, 0),
            || {
                seal_paseto_v4_local(
                    &key,
                    PasetoLocalOutboundNonce::from_bytes(nonce),
                    payload,
                    footer,
                    implicit,
                )
            },
        )
        .expect("seal with footer should succeed");

    let (pt_no_footer, f_no_footer) = ALLOC
        .assert_exact_allocs(
            "open_paseto_v4_local(no footer)",
            AllocDelta::new(1, 0),
            || open_paseto_v4_local(&key, tok_no_footer.as_str(), implicit),
        )
        .expect("open without footer should succeed");
    assert_eq!(pt_no_footer.as_bytes(), payload);
    assert!(f_no_footer.is_empty());

    let (pt_with_footer, f_with_footer) = ALLOC
        .assert_exact_allocs(
            "open_paseto_v4_local(with footer)",
            AllocDelta::new(2, 0),
            || open_paseto_v4_local(&key, tok_with_footer.as_str(), implicit),
        )
        .expect("open with footer should succeed");
    assert_eq!(pt_with_footer.as_bytes(), payload);
    assert_eq!(f_with_footer, footer);

    assert_paseto_v4_local_into_zero_allocs(
        &key,
        nonce,
        payload,
        footer,
        implicit,
        tok_no_footer.as_str(),
        tok_with_footer.as_str(),
    );
}

pub(crate) fn assert_open_paseto_v4_local_pre_auth_zero_allocs() {
    let key = PasetoLocalKey::new([0x77u8; 32]);
    let wrong_key = PasetoLocalKey::new([0x88u8; 32]);
    let nonce = [0x34u8; 32];
    let payload = br#"{"sub":"user-42","scope":"read:orders"}"#;
    let footer = br#"{"kid":"k4.lid.1"}"#;
    let implicit = b"tenant=acme";

    let valid_token = seal_paseto_v4_local(
        &key,
        PasetoLocalOutboundNonce::from_bytes(nonce),
        payload,
        footer,
        implicit,
    )
    .expect("seal_paseto_v4_local should succeed");

    let forged_token = format!(
        "{PASETO_V4_LOCAL_HEADER}{}",
        base64url_encode(&[0xEEu8; 96])
    );
    assert_eq!(
        ALLOC
            .assert_zero_allocs("forged PASETO token", || {
                open_paseto_v4_local(&key, &forged_token, implicit)
            })
            .unwrap_err(),
        PrimitiveError::PasetoDecryptionFailed
    );

    assert_eq!(
        ALLOC
            .assert_zero_allocs("wrong-key PASETO token", || {
                open_paseto_v4_local(&wrong_key, valid_token.as_str(), implicit)
            })
            .unwrap_err(),
        PrimitiveError::PasetoDecryptionFailed
    );

    let short_63 = format!(
        "{PASETO_V4_LOCAL_HEADER}{}",
        base64url_encode(&[0x11u8; 63])
    );
    assert_eq!(
        ALLOC
            .assert_zero_allocs("short-body PASETO token", || {
                open_paseto_v4_local(&key, &short_63, implicit)
            })
            .unwrap_err(),
        PrimitiveError::PasetoPayloadTooShort
    );

    let rest = valid_token
        .as_str()
        .strip_prefix(PASETO_V4_LOCAL_HEADER)
        .unwrap();
    let (body_b64, footer_b64) = rest.split_once('.').unwrap();
    let mut tampered_body_bytes = body_b64.as_bytes().to_vec();
    tampered_body_bytes[45] = if tampered_body_bytes[45] == b'A' {
        b'B'
    } else {
        b'A'
    };
    let tampered_body_token = format!(
        "{PASETO_V4_LOCAL_HEADER}{}.{footer_b64}",
        std::str::from_utf8(&tampered_body_bytes).unwrap()
    );
    assert_eq!(
        ALLOC
            .assert_zero_allocs("tampered-body PASETO token", || {
                open_paseto_v4_local(&key, &tampered_body_token, implicit)
            })
            .unwrap_err(),
        PrimitiveError::PasetoDecryptionFailed
    );

    let tampered_footer_token = format!(
        "{PASETO_V4_LOCAL_HEADER}{body_b64}.{}",
        base64url_encode(br#"{"kid":"k4.lid.2"}"#)
    );
    assert_eq!(
        ALLOC
            .assert_zero_allocs("tampered-footer PASETO token", || {
                open_paseto_v4_local(&key, &tampered_footer_token, implicit)
            })
            .unwrap_err(),
        PrimitiveError::PasetoDecryptionFailed
    );

    let bad_len_body = format!("{PASETO_V4_LOCAL_HEADER}{}", "A".repeat(89));
    let bad_chars_body = format!("{PASETO_V4_LOCAL_HEADER}{}!!!!", "A".repeat(84));
    let bad_footer = format!("{PASETO_V4_LOCAL_HEADER}{body_b64}.not!b64");
    for (label, tok, expected) in [
        (
            "bad_len_body",
            bad_len_body.as_str(),
            PrimitiveError::InvalidBase64Url,
        ),
        (
            "bad_chars_body",
            bad_chars_body.as_str(),
            PrimitiveError::InvalidBase64Url,
        ),
        (
            "bad_footer",
            bad_footer.as_str(),
            PrimitiveError::InvalidBase64Url,
        ),
        (
            "bad_header",
            "v2.local.AAAA",
            PrimitiveError::InvalidPasetoHeader,
        ),
        (
            "extra_dot",
            "v4.local.AAAA.BBBB.CCCC",
            PrimitiveError::MalformedToken,
        ),
    ] {
        assert_eq!(
            ALLOC
                .assert_zero_allocs(label, || open_paseto_v4_local(&key, tok, implicit))
                .unwrap_err(),
            expected
        );
    }
}

pub(crate) fn assert_https_url_allowlist_zero_allocs() {
    let hosts = ["auth.example.com", "[2001:db8::1]"];
    let ports = [443u16, 8443];

    assert!(
        ALLOC.assert_zero_allocs("is_allowed_https_url_with_ports(host)", || {
            is_allowed_https_url_with_ports(
                "https://auth.example.com:8443/jwks.json",
                &hosts,
                &ports,
            )
        })
    );
    assert!(
        ALLOC.assert_zero_allocs("is_allowed_https_url_with_ports(ipv6)", || {
            is_allowed_https_url_with_ports("https://[2001:0db8::1]:443/jwks.json", &hosts, &ports)
        })
    );
    assert!(
        !ALLOC.assert_zero_allocs("is_allowed_https_url_with_ports(port)", || {
            is_allowed_https_url_with_ports(
                "https://auth.example.com:9443/jwks.json",
                &hosts,
                &ports,
            )
        })
    );

    let prevalidated = [
        ValidatedAuthority::<HttpsUrl>::parse_authority("auth.example.com").unwrap(),
        ValidatedAuthority::<HttpsUrl>::parse_authority("[2001:db8::1]").unwrap(),
    ];
    assert!(
        ALLOC.assert_zero_allocs("is_allowed_https_url(prevalidated)", || {
            is_allowed_https_url("https://auth.example.com/jwks.json", &prevalidated)
        })
    );
}

pub(crate) fn assert_pkce_hex_and_base64url_len_zero_allocs() {
    assert_eq!(DEFAULT_MAX_JWT_HS256_SIGNATURE_BYTES, 43);

    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = derive_pkce_s256_challenge(verifier).unwrap();
    assert_eq!(
        ALLOC.assert_zero_allocs("verify_pkce_s256", || verify_pkce_s256(
            verifier, &challenge
        )),
        Ok(true)
    );

    let b64 = base64url_encode(&[0xABu8; 80]);
    assert_eq!(
        ALLOC.assert_zero_allocs("base64url_decoded_len_validated(ok)", || {
            base64url_decoded_len_validated(&b64)
        }),
        Ok(80)
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("base64url_decoded_len_validated(non_canon)", || {
            base64url_decoded_len_validated("AB")
        }),
        Err(PrimitiveError::InvalidBase64Url)
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("base64url_decoded_len_validated(padded)", || {
            base64url_decoded_len_validated("AAAA=")
        }),
        Err(PrimitiveError::InvalidBase64Url)
    );

    let mut hex_buf = [0u8; 32];
    let hex_res = ALLOC.assert_zero_allocs("hex_encode_into", || {
        hex_encode_into(
            &[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
            &mut hex_buf,
        )
        .map(str::len)
    });
    assert_eq!(hex_res, Ok(16));
    assert_eq!(&hex_buf[..16], b"0123456789abcdef");
}
