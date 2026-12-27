#[test]
fn lesson_6_5b_atomic_withdraw_cas_and_markdown_parity() {
    use std::path::Path;
    use std::sync::{
        Arc, Barrier,
        atomic::{AtomicU64, Ordering},
    };
    use std::thread;

    fn atomic_withdraw(balance: &AtomicU64, amount: u64) -> Result<u64, &'static str> {
        if amount == 0 {
            return Err("amount must be positive");
        }
        let mut cur = balance.load(Ordering::Acquire);
        loop {
            let next = cur.checked_sub(amount).ok_or("insufficient funds")?;
            match balance.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Ok(next),
                Err(obs) => cur = obs,
            }
        }
    }

    let balance = Arc::new(AtomicU64::new(100));
    assert_eq!(atomic_withdraw(&balance, 0), Err("amount must be positive"));
    assert_eq!(atomic_withdraw(&balance, 150), Err("insufficient funds"));
    assert_eq!(balance.load(Ordering::Acquire), 100);

    let barrier = Arc::new(Barrier::new(8));
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let (b, bar) = (Arc::clone(&balance), Arc::clone(&barrier));
            thread::spawn(move || {
                bar.wait();
                atomic_withdraw(&b, 30)
            })
        })
        .collect();

    let mut succeeded = 0usize;
    let mut rejected = 0usize;
    for h in handles {
        match h.join().expect("worker thread must not panic") {
            Ok(_) => succeeded += 1,
            Err("insufficient funds") => rejected += 1,
            Err(other) => panic!("unexpected error: {other}"),
        }
    }

    assert_eq!(succeeded, 3);
    assert_eq!(rejected, 5);
    assert_eq!(balance.load(Ordering::Acquire), 10);

    let lesson_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../level-06-web-and-application-security/05b-cache-poisoning-and-race-conditions.md",
    );
    let lesson_src =
        std::fs::read_to_string(&lesson_path).expect("Lesson 6.5b markdown file must exist");
    assert!(
        lesson_src.contains("fn atomic_withdraw(balance: &AtomicU64, amount: u64)"),
        "Lesson 6.5b must define atomic_withdraw taking &AtomicU64"
    );
    assert!(
        lesson_src
            .contains("compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)"),
        "Lesson 6.5b must use compare_exchange_weak with AcqRel/Acquire"
    );
}

#[test]
fn lesson_6_5c_webhook_verifier_hmac_length_prefix_and_markdown_parity() {
    use hmac::{KeyInit, Mac};
    use level_06_web_security::protocol::{WebhookError, WebhookVerifier};
    use std::path::Path;
    use token_primitives::{HmacSha256, hex_encode};

    fn reference_webhook_hmac_hex(
        secret: &[u8],
        timestamp: i64,
        nonce: &str,
        raw_body: &[u8],
    ) -> String {
        let mut mac = HmacSha256::new_from_slice(secret).expect("valid HMAC key");
        mac.update(&timestamp.to_be_bytes());
        mac.update(&(nonce.len() as u64).to_be_bytes());
        mac.update(nonce.as_bytes());
        mac.update(&(raw_body.len() as u64).to_be_bytes());
        mac.update(raw_body);
        let bytes = mac.finalize().into_bytes();
        hex_encode(&bytes)
    }

    let secret = [0x3Cu8; 32];
    let verifier = WebhookVerifier::try_new(secret.to_vec()).expect("valid 32-byte secret");
    let ts = 1_760_000_000i64;
    let body = br#"{"event":"invoice.paid","amount":500}"#;

    let expected_hex = reference_webhook_hmac_hex(&secret, ts, "evt_1", body);
    let verifier_hex = verifier.sign(ts, "evt_1", body).expect("sign must succeed");
    assert_eq!(verifier_hex, expected_hex);

    assert_eq!(
        verifier.verify(ts + 20, ts, "evt_1", body, &expected_hex),
        Ok(())
    );
    assert_eq!(
        verifier.verify(ts + 25, ts, "evt_1", body, &expected_hex),
        Err(WebhookError::ReplayedNonce)
    );
    assert_eq!(
        verifier.verify(ts + 26, ts, "evt_forged", body, &expected_hex),
        Err(WebhookError::InvalidSignature)
    );
    assert_eq!(
        verifier.verify(ts + 400, ts, "evt_2", body, &expected_hex),
        Err(WebhookError::StaleTimestamp)
    );
    let extreme_ts = ts.wrapping_sub(i64::MIN);
    let extreme_hex = reference_webhook_hmac_hex(&secret, extreme_ts, "evt_3", body);
    assert_eq!(
        verifier.verify(ts, extreme_ts, "evt_3", body, &extreme_hex),
        Err(WebhookError::StaleTimestamp)
    );
    assert_eq!(verifier.sign(ts, "", body), Err(WebhookError::EmptyNonce));
    let empty_nonce_hex = reference_webhook_hmac_hex(&secret, ts, "", body);
    assert_eq!(
        verifier.verify(ts + 20, ts, "", body, &empty_nonce_hex),
        Err(WebhookError::EmptyNonce)
    );

    let lesson_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md",
    );
    let lesson_src =
        std::fs::read_to_string(&lesson_path).expect("Lesson 6.5c markdown file must exist");
    assert!(
        lesson_src.contains("examples/level-06-web-security/src/protocol/webhook.rs"),
        "Lesson 6.5c must reference examples/level-06-web-security/src/protocol/webhook.rs"
    );
    assert!(
        lesson_src.contains("WebhookVerifier"),
        "Lesson 6.5c must point learners to WebhookVerifier"
    );
    assert!(
        lesson_src.contains("nonce.is_empty()") || lesson_src.contains("n.is_empty()"),
        "Lesson 6.5c verify_webhook must reject empty nonces"
    );
    assert!(
        lesson_src.contains("now_unix.abs_diff("),
        "Lesson 6.5c must use abs_diff for timestamp freshness window"
    );
    assert!(
        lesson_src.contains("let nonce_len = (nonce.len() as u64).to_be_bytes();"),
        "Lesson 6.5c must length-prefix nonce in big-endian bytes"
    );
}

#[test]
fn lesson_6_6_caa_critical_flag_and_markdown_parity() {
    use std::path::Path;

    struct CaaRecord<'a> {
        flags: u8,
        tag: &'a str,
        value: &'a str,
    }

    fn is_ca_authorized(ca_domain: &str, records: &[CaaRecord<'_>]) -> bool {
        let ca = ca_domain.trim();
        if ca.is_empty() {
            return false;
        }

        let mut has_issue_policy = false;
        let mut matched_issue = false;
        for rec in records {
            let is_issue = rec.tag.eq_ignore_ascii_case("issue");
            let is_known_tag = is_issue
                || rec.tag.eq_ignore_ascii_case("issuewild")
                || rec.tag.eq_ignore_ascii_case("iodef");
            if !is_known_tag {
                if rec.flags & 0x80 != 0 {
                    return false;
                }
                continue;
            }
            if !is_issue {
                continue;
            }
            has_issue_policy = true;
            let issuer = rec.value.split(';').next().unwrap_or("").trim();
            if !issuer.is_empty() && issuer.eq_ignore_ascii_case(ca) {
                matched_issue = true;
            }
        }

        !has_issue_policy || matched_issue
    }

    // 1. Default allow when no issue records exist (including critical known tags)
    let known_critical = [
        CaaRecord {
            flags: 0x80,
            tag: "iodef",
            value: "mailto:sec@example.com",
        },
        CaaRecord {
            flags: 0x80,
            tag: "issuewild",
            value: ";",
        },
    ];
    assert!(is_ca_authorized("letsencrypt.org", &[]));
    assert!(is_ca_authorized("letsencrypt.org", &known_critical));

    // 2. Explicit deny-all via issue ";"
    let deny_all = [CaaRecord {
        flags: 0,
        tag: "issue",
        value: ";",
    }];
    assert!(!is_ca_authorized("letsencrypt.org", &deny_all));

    // 3. Recognized critical issue tag allows matching CA and blocks others
    let critical_issue = [CaaRecord {
        flags: 0x80,
        tag: "issue",
        value: "letsencrypt.org; validationmethods=dns-01",
    }];
    assert!(is_ca_authorized("LETSENCRYPT.ORG", &critical_issue));
    assert!(!is_ca_authorized("rogue-ca.example", &critical_issue));

    // 4. Unknown tag with Issuer Critical Flag (flags & 0x80 != 0) must fail closed
    // even when a matching issue record precedes or follows it.
    let critical_after_match = [
        CaaRecord {
            flags: 0,
            tag: "issue",
            value: "letsencrypt.org",
        },
        CaaRecord {
            flags: 0x80,
            tag: "futureext",
            value: "strict=1",
        },
    ];
    let critical_with_extra_bits = [
        CaaRecord {
            flags: 0x81,
            tag: "futureext",
            value: "strict=1",
        },
        CaaRecord {
            flags: 0,
            tag: "issue",
            value: "letsencrypt.org",
        },
    ];
    let non_critical_unknown = [
        CaaRecord {
            flags: 0,
            tag: "issue",
            value: "letsencrypt.org",
        },
        CaaRecord {
            flags: 0x00,
            tag: "futureext",
            value: "hint=1",
        },
    ];
    assert!(!is_ca_authorized("letsencrypt.org", &critical_after_match));
    assert!(!is_ca_authorized(
        "letsencrypt.org",
        &critical_with_extra_bits
    ));
    assert!(is_ca_authorized("letsencrypt.org", &non_critical_unknown));

    let lesson_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../level-06-web-and-application-security/06-infrastructure-dos-and-patch-bypass.md",
    );
    let lesson_src =
        std::fs::read_to_string(&lesson_path).expect("Lesson 6.6 markdown file must exist");
    assert!(
        lesson_src.contains("flags: u8"),
        "Lesson 6.6 CaaRecord must define flags: u8"
    );
    assert!(
        lesson_src.contains("flags & 0x80 != 0"),
        "Lesson 6.6 must check RFC 8659 Issuer Critical Flag (flags & 0x80 != 0)"
    );
    assert!(
        lesson_src.contains("issuewild"),
        "Lesson 6.6 must clarify non-wildcard issue vs issuewild scope"
    );
    assert!(
        lesson_src.contains("rfc8659"),
        "Lesson 6.6 must link RFC 8659 in sources footer"
    );
}

#[test]
fn lesson_6_1_to_6_1c_markdown_and_api_parity() {
    use std::path::Path;

    let level_dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../level-06-web-and-application-security");

    let l61 = std::fs::read_to_string(level_dir.join("01-authentication-identity-and-ato.md"))
        .expect("Lesson 6.1 must exist");
    assert!(
        l61.contains("verify_otp_ct") && l61.contains("subtle::ConstantTimeEq"),
        "Lesson 6.1 must teach constant-time OTP verification"
    );
    assert!(
        l61.contains("Validation::new")
            && l61.contains("leeway = 60")
            && l61.contains("leeway <= 30")
            && l61.contains("src/auth/jwt.rs"),
        "Lesson 6.1 must distinguish Validation::new defaults from explicit JWT checks in src/auth/jwt.rs"
    );

    let l61b =
        std::fs::read_to_string(level_dir.join("01b-passkeys-argon2id-and-mfa-hardening.md"))
            .expect("Lesson 6.1b must exist");
    assert!(
        l61b.contains("TotpReplayGuard::accept_step") && !l61b.contains("record_totp_slot"),
        "Lesson 6.1b must cite real TotpReplayGuard::accept_step and not phantom record_totp_slot"
    );
    assert!(
        !l61b.contains("OtpWindowTracker") && !l61b.contains("record_slot"),
        "Lesson 6.1b must not reference nonexistent OtpWindowTracker or record_slot"
    );

    let l61c =
        std::fs::read_to_string(level_dir.join("01c-account-recovery-and-enterprise-identity.md"))
            .expect("Lesson 6.1c must exist");
    assert!(
        !l61c.contains("CorsCredentialsMode") && !l61c.contains("split_jwt_parts"),
        "Lesson 6.1c must not prematurely introduce CorsCredentialsMode or split_jwt_parts"
    );
}

#[test]
fn lesson_6_2_jpeg_exif_stripper_matches_companion_crate_on_real_jpeg() {
    use level_06_web_security::injection::strip_jpeg_exif_metadata;
    use std::path::Path;

    fn scan_entropy_data(data: &[u8], mut i: usize) -> Result<usize, &'static str> {
        while i < data.len() {
            if data[i] != 0xFF {
                i += 1;
                continue;
            }
            let ff_start = i;
            while i < data.len() && data[i] == 0xFF {
                i += 1;
            }
            let next = *data.get(i).ok_or("truncated scan data")?;
            if next == 0x00 || (0xD0..=0xD7).contains(&next) {
                i += 1;
                continue;
            }
            return Ok(ff_start);
        }
        Err("missing marker after SOS")
    }

    fn strip_jpeg_app1_segments(data: &[u8]) -> Result<Vec<u8>, &'static str> {
        if data.len() < 4 || data[..2] != [0xFF, 0xD8] {
            return Err("not a JPEG");
        }
        let (mut out, mut pos) = (vec![0xFF, 0xD8], 2usize);
        while pos < data.len() {
            let start = pos;
            if data[pos] != 0xFF {
                return Err("corrupt marker");
            }
            while pos < data.len() && data[pos] == 0xFF {
                pos += 1;
            }
            let marker = *data.get(pos).ok_or("truncated marker")?;
            pos += 1;
            if marker == 0x00 || marker == 0xD8 {
                return Err("invalid marker");
            }
            if marker == 0xD9 {
                if pos != data.len() {
                    return Err("trailing bytes after EOI");
                }
                out.extend_from_slice(&data[start..pos]);
                return Ok(out);
            }
            if marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
                out.extend_from_slice(&data[start..pos]);
                continue;
            }
            if pos + 2 > data.len() {
                return Err("truncated segment");
            }
            let len = usize::from(u16::from_be_bytes([data[pos], data[pos + 1]]));
            let end = pos.checked_add(len).ok_or("length overflow")?;
            if len < 2 || end > data.len() {
                return Err("corrupt segment length");
            }
            if marker == 0xDA {
                let next_pos = scan_entropy_data(data, end)?;
                out.extend_from_slice(&data[start..next_pos]);
                pos = next_pos;
                continue;
            }
            if marker != 0xE1 {
                out.extend_from_slice(&data[start..end]);
            }
            pos = end;
        }
        Err("missing EOI")
    }

    // Real JPEG structure: SOI + APP1/EXIF + SOF0 (1x1) + TEM + SOS + 0xFF 0x00 stuffing + RST0 + 0xFF fill + EOI
    let real_jpeg = [
        0xFF, 0xD8, // SOI
        0xFF, 0xE1, 0x00, 0x0A, b'E', b'x', b'i', b'f', 0, 0, b'G', b'P', // APP1/EXIF
        0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11,
        0x00, // SOF0 1x1
        0xFF, 0x01, // standalone TEM
        0xFF, 0xDA, 0x00, 0x04, 0x01, 0x00, // SOS header
        0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD0, 0x56, // entropy scan w/ byte stuffing + RST0
        0xFF, 0xFF, 0xD9, // 0xFF fill byte + EOI
    ];
    let lesson_stripped = strip_jpeg_app1_segments(&real_jpeg).expect("real JPEG must strip");
    let crate_stripped =
        strip_jpeg_exif_metadata(&real_jpeg).expect("companion crate must strip real JPEG");
    assert_eq!(lesson_stripped, crate_stripped);
    assert!(strip_jpeg_app1_segments(&[0xFF, 0xD8, 0xFF, 0xD9, b'X']).is_err());

    let lesson_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../level-06-web-and-application-security/02-authorization-idor-and-data-exposure.md",
    );
    let lesson_src = std::fs::read_to_string(&lesson_path).expect("Lesson 6.2 must exist");
    assert!(
        lesson_src.contains("strip_jpeg_app1_segments")
            && lesson_src.contains("0xDA")
            && lesson_src.contains("0xD0..=0xD7")
            && lesson_src.contains("0xFF 0x00"),
        "Lesson 6.2 must document and implement SOS, RST0..=RST7, and 0xFF 0x00 stuffing"
    );
}

#[test]
fn lesson_6_3_csrf_guard_mac_binding_and_cors_delegation_parity() {
    use authority_primitives::CorsCredentialsMode;
    use level_06_web_security::csrf::{
        CsrfError, CsrfTokenManager, validate_cors_policy_with_mode,
    };
    use secret_primitives::MinLenSecret;
    use std::path::Path;
    use token_primitives::compute_hs256_mac_length_prefixed;

    let secret_bytes = b"k_prod_32byte_csrf_hmac_secret!!".to_vec();
    let hmac_key = MinLenSecret::<32>::try_new(secret_bytes.clone())
        .expect("32-byte CSRF key must satisfy MinLenSecret<32>");

    // Length-prefixed HMAC-SHA256 prevents delimiter ambiguity across fields
    let mac_a = compute_hs256_mac_length_prefixed(&hmac_key, &[b"a|b", b"c"]);
    let mac_b = compute_hs256_mac_length_prefixed(&hmac_key, &[b"a", b"b|c"]);
    assert_ne!(mac_a, mac_b);

    // Production CsrfTokenManager parity: session-bound HMAC-SHA256 double-submit verification
    let manager =
        CsrfTokenManager::try_new(secret_bytes).expect("CsrfTokenManager must accept 32-byte key");
    let valid = manager
        .issue_token("sess-victim")
        .expect("issue_token must succeed");
    let valid_str = valid.as_str();
    assert_eq!(
        manager.verify_double_submit("sess-victim", valid_str, valid_str),
        Ok(())
    );

    // Subdomain Cookie Tossing: forged matching cookie + header must fail HMAC verification
    let tossed = format!("{}.{}", "a".repeat(32), "0".repeat(64));
    assert_eq!(
        manager.verify_double_submit("sess-victim", &tossed, &tossed),
        Err(CsrfError::InvalidSignature)
    );

    // Cross-session replay must fail HMAC verification
    assert_eq!(
        manager.verify_double_submit("sess-other", valid_str, valid_str),
        Err(CsrfError::InvalidSignature)
    );

    // Mismatched cookie and header tokens must fail constant-time comparison
    assert_eq!(
        manager.verify_double_submit("sess-victim", valid_str, &tossed),
        Err(CsrfError::TokenMismatch)
    );

    // Companion crate CORS delegation parity
    assert_eq!(
        validate_cors_policy_with_mode("*", CorsCredentialsMode::AllowCredentials),
        Err(CsrfError::InsecureCorsWildcardWithCredentials)
    );
    assert!(validate_cors_policy_with_mode("*", CorsCredentialsMode::DisallowCredentials).is_ok());
    assert_eq!(
        validate_cors_policy_with_mode(" null ", CorsCredentialsMode::AllowCredentials),
        Err(CsrfError::UntrustedOrigin)
    );

    let lesson_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../level-06-web-and-application-security/03-csrf-clickjacking-cors-and-cswsh.md");
    let lesson_src = std::fs::read_to_string(&lesson_path).expect("Lesson 6.3 must exist");
    assert!(
        lesson_src.contains("frame_csrf_payload")
            && lesson_src.contains("MacVerifier")
            && lesson_src.contains("allowed_origin: &'a str")
            && lesson_src.contains("CorsCredentialsMode"),
        "Lesson 6.3 must define length-prefixed framing, MacVerifier CsrfGuard<'a, M>, and CorsCredentialsMode"
    );
    assert!(
        !lesson_src.contains("compute_mac"),
        "Lesson 6.3 must not define legacy FNV-1a compute_mac"
    );
}
