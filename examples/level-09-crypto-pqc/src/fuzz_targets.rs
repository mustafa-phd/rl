//! الدرس 9.4: أهداف الاختبار العشوائي الخام (`&[u8]`) والواعي بالبنية (`#[derive(Arbitrary)]`)
//! مع اختبارات تراجع حتمية (Corpus Regression Tests) تعمل تحت `cargo test` على Rust المستقر
//! دون الحاجة إلى `libfuzzer-sys` أو Nightly.
//!
//! **ملاحظات تشغيلية لـ `cargo-fuzz`:**
//! - تُبنى أهداف `cargo-fuzz` افتراضيًا مع `overflow-checks = true` حتى في ملفات البناء المُحسَّنة،
//!   مما يحوّل أي فيضان عددي غير مقصود إلى `panic!` يُسجَّل فورًا كعطل.
//! - `cargo-fuzz` (المبني على `libFuzzer` و `ASan`) **لا يكتشف سباقات البيانات (`Data Races`)**؛
//!   لاكتشاف سباقات التزامن استخدم `TSan` (`-Z sanitizer=thread`) أو الفحص الشامل بـ `loom`.

use crate::aead;
use crate::binary_vm;
use crate::framing::{self, MAX_PAYLOAD};
use crate::pqc;
use crate::tokens;
use arbitrary::{Arbitrary, Unstructured};
use std::io::{Cursor, ErrorKind};
use std::time::{Duration, Instant};

fn take_bounded_bytes<'a>(u: &mut Unstructured<'a>, max_len: usize) -> arbitrary::Result<&'a [u8]> {
    let bound = u.len().min(max_len);
    let len = u.int_in_range(0..=bound)?;
    u.bytes(len)
}

fn take_bounded_string(u: &mut Unstructured<'_>, max_len: usize) -> arbitrary::Result<String> {
    let raw = take_bounded_bytes(u, max_len)?;
    Ok(String::from_utf8_lossy(raw).into_owned())
}

/// رمز عملية بروتوكول يُولَّد آليًا عبر `#[derive(Arbitrary)]`.
#[derive(Arbitrary, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Opcode {
    Ping,
    Data,
    Close,
}

/// رسالة بروتوكول مهيكَلة لاختبار منطق الحالات العميقة دون التعثر عند رفض الترويسات الخام.
#[derive(Arbitrary, Debug, Clone, PartialEq, Eq)]
pub struct ProtocolMsg {
    pub op: Opcode,
    pub seq: u16,
    pub payload: Vec<u8>,
}

/// مواصفة إطار ثنائي مضمونة الحدود تُطبّق السمة `Arbitrary<'a>` **يدويًا** عبر `Unstructured<'a>`
/// بحيث تستعير الحمولة صفري النسخ (`&'a [u8]`) من شريحة الـ Fuzzer مباشرة وتفرض سقف `MAX_PAYLOAD`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundedFrameSpec<'a> {
    pub flags: u8,
    pub payload: &'a [u8],
}

impl<'a> Arbitrary<'a> for BoundedFrameSpec<'a> {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let flags = u.arbitrary::<u8>()?;
        let max_len = u.len().min(usize::from(MAX_PAYLOAD));
        let len = u.int_in_range(0..=max_len)?;
        let payload = u.bytes(len)?;
        Ok(Self { flags, payload })
    }
}

/// هدف اختبار عشوائي يستخدم التنفيذ اليدوي لـ `Arbitrary<'a>` للتحقق من ثبات جولة الترميز والتحليل
/// (`encode_frame` -> `parse_frame`) دون أي تخصيصات غير محدودة أو `panic!`.
pub fn fuzz_bounded_frame_spec(data: &[u8]) {
    let mut u = Unstructured::new(data);
    if let Ok(spec) = BoundedFrameSpec::arbitrary(&mut u) {
        assert!(spec.payload.len() <= usize::from(MAX_PAYLOAD));
        let wire = framing::encode_frame(framing::PROTOCOL_VERSION, spec.flags, spec.payload)
            .expect("BoundedFrameSpec always obeys PROTOCOL_VERSION and MAX_PAYLOAD");
        let (decoded, tail) = framing::parse_frame(&wire).expect("encoded frame must roundtrip");
        assert!(tail.is_empty());
        assert_eq!(decoded.flags, spec.flags);
        assert_eq!(decoded.payload, spec.payload);
    }
}

/// أخطاء معالجة رسالة البروتوكول المهيكَلة (دون أي `panic!`).
#[derive(Debug, PartialEq, Eq)]
pub enum ProtocolError {
    PayloadTooLarge(usize),
    CloseWithNonEmptyPayload,
}

/// معالج بروتوكول محصَّن ضد الانهيار يستقبل رسالة مهيكَلة ويطبّق حدود الأمان.
pub fn handle_protocol_msg(msg: &ProtocolMsg) -> Result<usize, ProtocolError> {
    if msg.payload.len() > usize::from(MAX_PAYLOAD) {
        return Err(ProtocolError::PayloadTooLarge(msg.payload.len()));
    }
    match msg.op {
        Opcode::Ping => Ok(0),
        Opcode::Data => Ok(msg.payload.len()),
        Opcode::Close => {
            if !msg.payload.is_empty() {
                return Err(ProtocolError::CloseWithNonEmptyPayload);
            }
            Ok(0)
        }
    }
}

/// دالة هدف Fuzzing على بايتات خام `&[u8]` (قابلة للاستدعاء مباشرة من `fuzz_target!`).
pub fn fuzz_parse_raw(data: &[u8]) {
    if let Ok((frame, _tail)) = framing::parse_frame(data) {
        // خاصية ثابتة: أي إطار ناجح يجب أن يحترم سقف الحمولة والإصدار دائمًا
        assert_eq!(frame.version, framing::PROTOCOL_VERSION);
        assert!(frame.payload.len() <= usize::from(MAX_PAYLOAD));
    }
    let _ = framing::parse_tlv(data);
    if let Ok((val, rest)) = framing::decode_quic_varint(data) {
        assert!(val <= framing::QUIC_VARINT_MAX);
        let consumed = data.len() - rest.len();
        let reencoded = framing::encode_quic_varint(val)
            .expect("decoded QUIC varint must re-encode canonically");
        assert_eq!(reencoded.as_slice(), &data[..consumed]);
    }
}

/// دالة هدف Fuzzing متدفّقة لآلة الحالة [`framing::FrameDecoder`] بدفعات ذات أحجام عشوائية
/// تتحقق من ثبات `buffered_len() <= max_buf()` وحدود `version` و `MAX_PAYLOAD` لكل إطار مستخرج.
pub fn fuzz_frame_decoder(data: &[u8]) {
    let mut decoder = framing::FrameDecoder::new();
    let mut offset = 0usize;
    let mut step = 1usize;
    while offset < data.len() {
        let end = (offset + step).min(data.len());
        let _ = decoder.push(&data[offset..end]);
        assert!(decoder.buffered_len() <= decoder.max_buf());
        while let Ok(Some(frame)) = decoder.next_frame() {
            assert_eq!(frame.version, framing::PROTOCOL_VERSION);
            assert!(frame.payload.len() <= usize::from(MAX_PAYLOAD));
            assert!(decoder.buffered_len() <= decoder.max_buf());
        }
        assert!(decoder.buffered_len() <= decoder.max_buf());
        offset = end;
        step = (step % 7) + 1;
    }
    let was_idle = decoder.is_idle();
    let expected = if was_idle {
        Ok(())
    } else {
        Err(framing::DecodeError::Truncated)
    };
    assert_eq!(decoder.finish(), expected);
    assert!(decoder.is_idle());
    assert_eq!(decoder.buffered_len(), 0);

    let mut u = Unstructured::new(data);
    if let Ok(cap_hint) = u.arbitrary::<u16>() {
        let mut structured = framing::FrameDecoder::with_capacity(usize::from(cap_hint));
        while !u.is_empty() {
            let remaining = u.len();
            let Ok(chunk_len) = u.int_in_range(0..=remaining) else {
                break;
            };
            let Ok(chunk) = u.bytes(chunk_len) else {
                break;
            };
            let _ = structured.push(chunk);
            assert!(structured.buffered_len() <= structured.max_buf());
            while let Ok(Some(frame)) = structured.next_frame() {
                assert_eq!(frame.version, framing::PROTOCOL_VERSION);
                assert!(frame.payload.len() <= usize::from(MAX_PAYLOAD));
                assert!(structured.buffered_len() <= structured.max_buf());
            }
            assert!(structured.buffered_len() <= structured.max_buf());
        }
        let structured_was_idle = structured.is_idle();
        let expected_structured = if structured_was_idle {
            Ok(())
        } else {
            Err(framing::DecodeError::Truncated)
        };
        assert_eq!(structured.finish(), expected_structured);
        assert!(structured.is_idle());
        assert_eq!(structured.buffered_len(), 0);
    }
}

/// دالة هدف Fuzzing لقارئي الإطارات المحدودين بالتدفّق ([`framing::read_bounded_frame`]
/// و [`framing::read_bounded_frame_with_deadline`]) فوق `std::io::Cursor` دون أي `thread::sleep`.
///
/// تتحقق من ثبات سقف `MAX_FRAME_LEN` وصحة `framing::parse_frame(&buf)` عند النجاح،
/// وإفراغ `buf` عند الخطأ، وصفر تخصيص (`buf.capacity() == 0`) مع `ErrorKind::TimedOut`
/// عند تمرير مهلة منقضية مسبقًا.
pub fn fuzz_read_bounded_frame(data: &[u8]) {
    let mut cursor = Cursor::new(data);
    let mut buf = Vec::new();
    match framing::read_bounded_frame(&mut cursor, &mut buf) {
        Ok(()) => {
            assert!(buf.len() <= framing::MAX_FRAME_LEN);
            let (frame, tail) =
                framing::parse_frame(&buf).expect("read_bounded_frame output must parse cleanly");
            assert!(tail.is_empty());
            assert_eq!(frame.version, framing::PROTOCOL_VERSION);
            assert!(frame.payload.len() <= usize::from(MAX_PAYLOAD));
        }
        Err(_) => {
            assert!(buf.is_empty());
        }
    }

    let mut future_cursor = Cursor::new(data);
    let mut future_buf = Vec::new();
    let future_deadline = Instant::now() + Duration::from_secs(60);
    match framing::read_bounded_frame_with_deadline(
        &mut future_cursor,
        &mut future_buf,
        future_deadline,
    ) {
        Ok(()) => {
            assert!(future_buf.len() <= framing::MAX_FRAME_LEN);
            let (frame, tail) = framing::parse_frame(&future_buf)
                .expect("read_bounded_frame_with_deadline output must parse cleanly");
            assert!(tail.is_empty());
            assert_eq!(frame.version, framing::PROTOCOL_VERSION);
            assert!(frame.payload.len() <= usize::from(MAX_PAYLOAD));
        }
        Err(_) => {
            assert!(future_buf.is_empty());
        }
    }

    let mut expired_cursor = Cursor::new(data);
    let mut expired_buf = Vec::new();
    let expired_deadline = Instant::now()
        .checked_sub(Duration::from_millis(1))
        .unwrap_or_else(Instant::now);
    let err = framing::read_bounded_frame_with_deadline(
        &mut expired_cursor,
        &mut expired_buf,
        expired_deadline,
    )
    .expect_err("already-expired deadline must fail with TimedOut");
    assert_eq!(err.kind(), ErrorKind::TimedOut);
    assert!(expired_buf.is_empty());
    assert_eq!(expired_buf.capacity(), 0);
}

/// دالة هدف Fuzzing لاشتقاق المفاتيح الهجينة ما بعد الكمّية ([`pqc::derive_hybrid_session_key`]
/// و [`pqc::derive_hybrid_session_key_with_roles`] و [`pqc::combine_hybrid_sha256`]
/// و [`pqc::SecP256r1PublicKey::try_from_sec1_bytes`]) عبر مدخلات `Unstructured` محدودة السقف.
///
/// تتحقق من أخطاء `EmptyDomainLabel` و `EmptyCiphertext` و `InvalidSecP256r1PublicKey` الدقيقة،
/// ومن الحتمية عبر `aead::constant_time_eq`، ومن فصل المجموعات (`SuiteId`) وربط الأدوار عند
/// المدخلات الصالحة.
pub fn fuzz_pqc_kdf(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(suite_bit) = u.arbitrary::<bool>() else {
        return;
    };
    let (suite, other_suite) = if suite_bit {
        (
            pqc::SuiteId::X25519MlKem768,
            pqc::SuiteId::SecP256r1MlKem768,
        )
    } else {
        (
            pqc::SuiteId::SecP256r1MlKem768,
            pqc::SuiteId::X25519MlKem768,
        )
    };
    let Ok(classical_shared) = u.arbitrary::<[u8; 32]>() else {
        return;
    };
    let Ok(pqc_shared) = u.arbitrary::<[u8; 32]>() else {
        return;
    };
    let Ok(kem_ciphertext) = take_bounded_bytes(&mut u, 1280) else {
        return;
    };
    let Ok(domain_label) = take_bounded_bytes(&mut u, 128) else {
        return;
    };
    let Ok(info) = take_bounded_bytes(&mut u, 256) else {
        return;
    };

    // فحص ثوابت تأطير SEC1 على مدخلات عشوائية غير موثوقة.
    let raw_sec1_candidate = take_bounded_bytes(&mut u, 70).unwrap_or(info);
    match pqc::SecP256r1PublicKey::try_from_sec1_bytes(raw_sec1_candidate) {
        Ok(pk) => {
            let bytes = pk.as_bytes();
            assert!(
                (bytes.len() == 33 && matches!(bytes[0], 0x02 | 0x03))
                    || (bytes.len() == 65 && bytes[0] == 0x04)
            );
        }
        Err(err) => {
            assert_eq!(err, pqc::PqcError::InvalidSecP256r1PublicKey);
        }
    }

    let hkdf_res = pqc::derive_hybrid_session_key(
        suite,
        &classical_shared,
        &pqc_shared,
        kem_ciphertext,
        domain_label,
        info,
    );
    let raw_hkdf_pair = if domain_label.is_empty() {
        assert_eq!(hkdf_res.unwrap_err(), pqc::PqcError::EmptyDomainLabel);
        None
    } else if kem_ciphertext.is_empty() {
        assert_eq!(hkdf_res.unwrap_err(), pqc::PqcError::EmptyCiphertext);
        None
    } else {
        let key1 = hkdf_res.expect("valid HKDF inputs must derive a hybrid session key");
        let key2 = pqc::derive_hybrid_session_key(
            suite,
            &classical_shared,
            &pqc_shared,
            kem_ciphertext,
            domain_label,
            info,
        )
        .expect("repeated HKDF derivation must succeed");
        let key_other_suite = pqc::derive_hybrid_session_key(
            other_suite,
            &classical_shared,
            &pqc_shared,
            kem_ciphertext,
            domain_label,
            info,
        )
        .expect("alternate SuiteId HKDF derivation must succeed");
        assert!(aead::constant_time_eq(key1.as_bytes(), key2.as_bytes()));
        assert!(!aead::constant_time_eq(
            key1.as_bytes(),
            key_other_suite.as_bytes()
        ));
        Some(if suite_bit {
            (key1, key_other_suite)
        } else {
            (key_other_suite, key1)
        })
    };

    // تمرين derive_hybrid_session_key_with_roles لكلا المتغيرَين (X25519MlKem768 و SecP256r1MlKem768).
    let initiator_x25519 = u.arbitrary::<[u8; 32]>().unwrap_or(classical_shared);
    let responder_x25519 = u.arbitrary::<[u8; 32]>().unwrap_or(pqc_shared);
    let x25519_binding = pqc::HybridKeyBinding::X25519MlKem768 {
        initiator_public: &initiator_x25519,
        responder_public: &responder_x25519,
        kem_ciphertext,
        transcript_context: info,
    };
    assert_eq!(x25519_binding.suite_id(), pqc::SuiteId::X25519MlKem768);

    let mut p256_init_buf = [0u8; 33];
    p256_init_buf[0] = if suite_bit { 0x02 } else { 0x03 };
    p256_init_buf[1..].copy_from_slice(&initiator_x25519);
    let mut p256_resp_buf = [0u8; 65];
    p256_resp_buf[0] = 0x04;
    p256_resp_buf[1..33].copy_from_slice(&responder_x25519);
    p256_resp_buf[33..].copy_from_slice(&pqc_shared);
    let p256_init_pk = pqc::SecP256r1PublicKey::try_from_sec1_bytes(&p256_init_buf)
        .expect("33-byte 0x02/0x03 SEC1 key must be accepted");
    let p256_resp_pk = pqc::SecP256r1PublicKey::try_from_sec1_bytes(&p256_resp_buf)
        .expect("65-byte 0x04 SEC1 key must be accepted");
    let p256_binding = pqc::HybridKeyBinding::SecP256r1MlKem768 {
        initiator_public: p256_init_pk,
        responder_public: p256_resp_pk,
        kem_ciphertext,
        transcript_context: info,
    };
    assert_eq!(p256_binding.suite_id(), pqc::SuiteId::SecP256r1MlKem768);

    let role_x25519_res = pqc::derive_hybrid_session_key_with_roles(
        &classical_shared,
        &pqc_shared,
        domain_label,
        x25519_binding,
    );
    let role_p256_res = pqc::derive_hybrid_session_key_with_roles(
        &classical_shared,
        &pqc_shared,
        domain_label,
        p256_binding,
    );
    if domain_label.is_empty() {
        assert_eq!(
            role_x25519_res.unwrap_err(),
            pqc::PqcError::EmptyDomainLabel
        );
        assert_eq!(role_p256_res.unwrap_err(), pqc::PqcError::EmptyDomainLabel);
    } else if kem_ciphertext.is_empty() {
        assert_eq!(role_x25519_res.unwrap_err(), pqc::PqcError::EmptyCiphertext);
        assert_eq!(role_p256_res.unwrap_err(), pqc::PqcError::EmptyCiphertext);
    } else {
        let kx1 = role_x25519_res.expect("valid X25519 role-pinned derivation must succeed");
        let kx2 = pqc::derive_hybrid_session_key_with_roles(
            &classical_shared,
            &pqc_shared,
            domain_label,
            x25519_binding,
        )
        .expect("repeated X25519 role-pinned derivation must succeed");
        let kp1 = role_p256_res.expect("valid SecP256r1 role-pinned derivation must succeed");
        let kp2 = pqc::derive_hybrid_session_key_with_roles(
            &classical_shared,
            &pqc_shared,
            domain_label,
            p256_binding,
        )
        .expect("repeated SecP256r1 role-pinned derivation must succeed");
        assert!(aead::constant_time_eq(kx1.as_bytes(), kx2.as_bytes()));
        assert!(aead::constant_time_eq(kp1.as_bytes(), kp2.as_bytes()));
        assert!(!aead::constant_time_eq(kx1.as_bytes(), kp1.as_bytes()));
        if let Some((ref raw_x25519, ref raw_p256)) = raw_hkdf_pair {
            assert!(!aead::constant_time_eq(
                kx1.as_bytes(),
                raw_x25519.as_bytes()
            ));
            assert!(!aead::constant_time_eq(kp1.as_bytes(), raw_p256.as_bytes()));
        }
        if initiator_x25519 != responder_x25519 {
            let kx_swapped = pqc::derive_hybrid_session_key_with_roles(
                &classical_shared,
                &pqc_shared,
                domain_label,
                pqc::HybridKeyBinding::X25519MlKem768 {
                    initiator_public: &responder_x25519,
                    responder_public: &initiator_x25519,
                    kem_ciphertext,
                    transcript_context: info,
                },
            )
            .expect("swapped X25519 role-pinned derivation must succeed");
            assert!(!aead::constant_time_eq(
                kx1.as_bytes(),
                kx_swapped.as_bytes()
            ));
        }
    }

    let sha_res = pqc::combine_hybrid_sha256(
        suite,
        &classical_shared,
        &pqc_shared,
        kem_ciphertext,
        domain_label,
    );
    if domain_label.is_empty() {
        assert_eq!(sha_res.unwrap_err(), pqc::PqcError::EmptyDomainLabel);
    } else if kem_ciphertext.is_empty() {
        assert_eq!(sha_res.unwrap_err(), pqc::PqcError::EmptyCiphertext);
    } else {
        let sha1 = sha_res.expect("valid SHA-256 combiner inputs must derive a hybrid key");
        let sha2 = pqc::combine_hybrid_sha256(
            suite,
            &classical_shared,
            &pqc_shared,
            kem_ciphertext,
            domain_label,
        )
        .expect("repeated SHA-256 hybrid derivation must succeed");
        let sha_other_suite = pqc::combine_hybrid_sha256(
            other_suite,
            &classical_shared,
            &pqc_shared,
            kem_ciphertext,
            domain_label,
        )
        .expect("alternate SuiteId SHA-256 derivation must succeed");
        assert!(aead::constant_time_eq(sha1.as_bytes(), sha2.as_bytes()));
        assert!(!aead::constant_time_eq(
            sha1.as_bytes(),
            sha_other_suite.as_bytes()
        ));
    }
}

/// دالة هدف Fuzzing لمحلّلات الرموز (`JWS HS256` و `PASETO v4.local` و `PKCE S256`
/// و `PAE` وبدائيات `token_primitives::jwt`) على مدخلات خام ومهيكَلة عبر `Unstructured` دون `panic!`.
pub fn fuzz_tokens(data: &[u8]) {
    let _ = fuzz_tokens_with_outcomes(data);
}

fn fuzz_tokens_with_outcomes(data: &[u8]) -> Option<Result<tokens::JwtClaims, tokens::TokenError>> {
    const PINNED_KID: &str = "hs256-key-2026-q1";
    let jws_key = tokens::Hs256Key::new([0x5Au8; 32]);
    let policy = tokens::JwtValidationPolicy::strict(
        "https://auth.example.internal",
        "billing-api",
        None,
        1_750_000_100,
        30,
        Some(tokens::DEFAULT_JWT_MAX_TOKEN_AGE_SECS),
    )
    .with_pinned_kid(PINNED_KID);
    let paseto_key = tokens::PasetoLocalKey::new([0x77u8; 32]);

    let text = String::from_utf8_lossy(data);

    if let Ok(claims) = tokens::verify_jws_hs256_with_typ(&text, &jws_key, &policy, None) {
        assert_eq!(claims.iss, policy.expected_iss);
        assert!(claims.aud.contains(policy.expected_aud));
        if let Some(iat) = claims.iat {
            assert!(iat < claims.exp);
            assert!(iat <= policy.now_unix.saturating_add(policy.iat_leeway_secs));
            if let Some(max_age) = policy.max_token_age_secs {
                assert!(claims.exp.saturating_sub(iat) <= max_age);
                assert!(policy.now_unix.saturating_sub(iat) <= max_age);
            }
        }
        assert!(policy.now_unix < claims.exp.saturating_add(policy.exp_nbf_leeway_secs));
        if let Some(nbf) = claims.nbf {
            assert!(nbf < claims.exp);
            assert!(policy.now_unix.saturating_add(policy.exp_nbf_leeway_secs) >= nbf);
        }
    }
    let _ = tokens::verify_jws_hs256_with_typ(&text, &jws_key, &policy, Some("at+jwt"));

    let _ = tokens::open_paseto_v4_local(&paseto_key, &text, b"");
    let _ = tokens::open_paseto_v4_local(&paseto_key, &text, data);

    if let Ok(matched) = tokens::verify_pkce_s256(&text, &text) {
        assert!(
            (tokens::PKCE_MIN_VERIFIER_LEN..=tokens::PKCE_MAX_VERIFIER_LEN).contains(&text.len())
        );
        if matched {
            assert_eq!(
                tokens::derive_pkce_s256_challenge(&text).ok().as_deref(),
                Some(text.as_ref())
            );
        }
    }
    if let Some((verifier, challenge)) = text.split_once(':') {
        let _ = tokens::verify_pkce_s256(verifier, challenge);
    }

    // بدائيات token_primitives::jwt المشتركة (الروابط، المنافذ، typ، kid، وترويسات JWT)
    let allowed_hosts = [
        "auth.example.com".to_string(),
        "auth.example.com:8443".to_string(),
        "[2001:db8::1]".to_string(),
        "[2001:db8::1]:8443".to_string(),
    ];
    if token_primitives::is_allowed_https_url(&text, &allowed_hosts) {
        assert!(text.starts_with("https://"));
        assert!(!text.chars().any(|c| c.is_control() || c.is_whitespace()));
    }

    if let Some(port) = token_primitives::parse_strict_port(&text) {
        assert!(port > 0);
        assert_eq!(text.as_ref(), port.to_string());
    }

    if let Some(norm_typ) = token_primitives::jwt::normalize_jwt_typ(&text) {
        assert!(!norm_typ.is_empty());
        assert!(!norm_typ.contains('/'));
    }

    if token_primitives::validate_safe_kid(&text).is_ok() {
        assert!(!text.is_empty() && text.as_ref() != "." && text.len() <= 128);
        assert!(!text.contains(".."));
    }

    let allowlist_policy = token_primitives::JwtHeaderPolicy {
        algorithm_policy: token_primitives::AlgorithmPolicy::AllowList(&["HS256", "EdDSA"]),
        expected_typ: Some("at+jwt"),
        allowed_jku_hosts: &allowed_hosts,
        validate_kid_chars: true,
    };
    let empty_allowlist_policy = token_primitives::JwtHeaderPolicy::with_allowlist(&[], None);

    let raw_b64 = tokens::base64url_encode(data);
    let first_part = token_primitives::split_jwt_parts(&text, false)
        .ok()
        .map(|parts| parts.header_b64);
    for candidate in [Some(text.as_ref()), Some(raw_b64.as_str()), first_part]
        .into_iter()
        .flatten()
    {
        if let Ok(hdr) = token_primitives::decode_jwt_header(candidate) {
            assert!(token_primitives::validate_jwt_header(&hdr, &empty_allowlist_policy).is_err());
            if token_primitives::validate_jwt_header(&hdr, &allowlist_policy).is_ok() {
                assert!(!hdr.alg.trim().eq_ignore_ascii_case("none"));
                assert!(!hdr.alg.is_empty());
                assert!(!hdr.alg.chars().any(|c| c.is_whitespace() || c.is_control()));
                assert!(hdr.crit.is_none());
            }
        }
    }

    // 1) مسار JWS HS256 الواعي بالبنية عبر Unstructured: يوقّع بمفتاح الاختبار لتجاوز جدار MAC
    // والوصول مباشرةً إلى تحليل JwtClaims و deserialize_non_null_u64 وفحوصات السياسة الزمنية.
    let mut structured_jws_outcome = None;
    let mut u_jws = Unstructured::new(data);
    if let (
        Ok(alg_sel),
        Ok(kid_sel),
        Ok(typ_sel),
        Ok(crit_sel),
        Ok(expected_typ_sel),
        Ok(now_unix),
        Ok(leeway_in_bounds),
        Ok(raw_leeway),
        Ok(max_age_in_bounds),
        Ok(raw_max_age),
        Ok(use_structured_claims),
    ) = (
        u_jws.arbitrary::<u8>(),
        u_jws.arbitrary::<u8>(),
        u_jws.arbitrary::<u8>(),
        u_jws.arbitrary::<u8>(),
        u_jws.arbitrary::<u8>(),
        u_jws.arbitrary::<u64>(),
        u_jws.arbitrary::<bool>(),
        u_jws.arbitrary::<u64>(),
        u_jws.arbitrary::<bool>(),
        u_jws.arbitrary::<u64>(),
        u_jws.arbitrary::<bool>(),
    ) {
        let alg = match alg_sel % 4 {
            0 | 1 => "HS256".to_string(),
            2 => "none".to_string(),
            _ => take_bounded_string(&mut u_jws, 16).unwrap_or_default(),
        };
        let kid = match kid_sel % 3 {
            0 | 1 => PINNED_KID.to_string(),
            _ => take_bounded_string(&mut u_jws, 32).unwrap_or_default(),
        };
        let typ = match typ_sel % 4 {
            0 => None,
            1 => Some("at+jwt".to_string()),
            2 => Some("JWT".to_string()),
            _ => Some(take_bounded_string(&mut u_jws, 24).unwrap_or_default()),
        };
        let crit = match crit_sel % 4 {
            0..=2 => None,
            _ => Some(vec![
                take_bounded_string(&mut u_jws, 16).unwrap_or_default(),
            ]),
        };
        let expected_typ = match expected_typ_sel % 3 {
            0 => None,
            1 => Some("at+jwt"),
            _ => Some("JWT"),
        };
        let leeway_secs = if leeway_in_bounds {
            raw_leeway % (tokens::DEFAULT_JWT_MAX_LEEWAY_SECS + 1)
        } else {
            raw_leeway
        };
        let max_token_age_secs = if max_age_in_bounds {
            raw_max_age % (tokens::DEFAULT_JWT_MAX_TOKEN_AGE_SECS + 1)
        } else {
            raw_max_age
        };
        let fuzzed_policy = tokens::JwtValidationPolicy::strict(
            policy.expected_iss,
            policy.expected_aud,
            expected_typ,
            now_unix,
            leeway_secs,
            Some(max_token_age_secs),
        )
        .with_pinned_kid(PINNED_KID);

        let header = tokens::JwtHeader {
            alg,
            kid: Some(kid),
            typ,
            jku: None,
            x5u: None,
            crit,
        };
        let claims_bytes: Vec<u8> = if use_structured_claims {
            let iss = if u_jws.arbitrary::<bool>().unwrap_or(true) {
                fuzzed_policy.expected_iss.to_string()
            } else {
                take_bounded_string(&mut u_jws, 32).unwrap_or_default()
            };
            let aud = match u_jws.arbitrary::<u8>().unwrap_or(0) % 4 {
                0 => tokens::JwtAudience::Single(fuzzed_policy.expected_aud.to_string()),
                1 => tokens::JwtAudience::Multiple(vec![
                    take_bounded_string(&mut u_jws, 16).unwrap_or_default(),
                    fuzzed_policy.expected_aud.to_string(),
                ]),
                2 => tokens::JwtAudience::Multiple(Vec::new()),
                _ => tokens::JwtAudience::Single(
                    take_bounded_string(&mut u_jws, 32).unwrap_or_default(),
                ),
            };
            let sub = take_bounded_string(&mut u_jws, 32).unwrap_or_default();
            let iat = Some(u_jws.arbitrary::<u64>().unwrap_or(0));
            let exp = u_jws.arbitrary::<u64>().unwrap_or(0);
            let nbf = if u_jws.arbitrary::<bool>().unwrap_or(false) {
                Some(u_jws.arbitrary::<u64>().unwrap_or(0))
            } else {
                None
            };
            let claims = tokens::JwtClaims {
                sub,
                iss,
                aud,
                iat,
                exp,
                nbf,
                jti: None,
            };
            serde_json::to_vec(&claims).unwrap_or_default()
        } else {
            take_bounded_bytes(&mut u_jws, 512).unwrap_or(&[]).to_vec()
        };

        if let Ok(header_json) = serde_json::to_vec(&header) {
            let header_b64 = tokens::base64url_encode(&header_json);
            let claims_b64 = tokens::base64url_encode(&claims_bytes);
            let signing_input = format!("{header_b64}.{claims_b64}");
            let mac = tokens::compute_hs256_mac(jws_key.as_bytes(), signing_input.as_bytes());
            let sig_b64 = tokens::base64url_encode(&mac);
            let signed_token = format!("{signing_input}.{sig_b64}");

            let outcome = tokens::verify_jws_hs256_with_typ(
                &signed_token,
                &jws_key,
                &fuzzed_policy,
                expected_typ,
            );
            if let Ok(claims) = &outcome {
                assert!(fuzzed_policy.exp_nbf_leeway_secs <= tokens::DEFAULT_JWT_MAX_LEEWAY_SECS);
                assert_eq!(claims.iss, fuzzed_policy.expected_iss);
                assert!(claims.aud.contains(fuzzed_policy.expected_aud));
                if let Some(iat) = claims.iat {
                    assert!(iat < claims.exp);
                    assert!(
                        iat <= fuzzed_policy
                            .now_unix
                            .saturating_add(fuzzed_policy.iat_leeway_secs)
                    );
                    if let Some(max_age) = fuzzed_policy.max_token_age_secs {
                        assert!(claims.exp.saturating_sub(iat) <= max_age);
                        assert!(fuzzed_policy.now_unix.saturating_sub(iat) <= max_age);
                    }
                }
                assert!(
                    fuzzed_policy.now_unix
                        < claims.exp.saturating_add(fuzzed_policy.exp_nbf_leeway_secs)
                );
                if let Some(nbf) = claims.nbf {
                    assert!(nbf < claims.exp);
                    assert!(
                        fuzzed_policy
                            .now_unix
                            .saturating_add(fuzzed_policy.exp_nbf_leeway_secs)
                            >= nbf
                    );
                }
            }
            structured_jws_outcome = Some(outcome);
        }
    }

    // 2) مسار PASETO v4.local الواعي بالبنية عبر Unstructured: يختم ويفتح ثم يتحقق من رفض العبث.
    let mut u_paseto = Unstructured::new(data);
    if let Ok(nonce) = u_paseto.arbitrary::<[u8; tokens::PASETO_V4_LOCAL_NONCE_LEN]>()
        && let (Ok(plaintext), Ok(footer), Ok(implicit_assertion)) = (
            take_bounded_bytes(&mut u_paseto, 256),
            take_bounded_bytes(&mut u_paseto, 128),
            take_bounded_bytes(&mut u_paseto, 128),
        )
        && let Ok(sealed) =
            tokens::seal_paseto_v4_local(&paseto_key, &nonce, plaintext, footer, implicit_assertion)
    {
        let (opened_pt, opened_footer) =
            tokens::open_paseto_v4_local(&paseto_key, &sealed, implicit_assertion)
                .expect("sealed PASETO v4.local token must open with matching assertion");
        assert_eq!(opened_pt.as_slice(), plaintext);
        assert_eq!(opened_footer.as_slice(), footer);

        let mut tampered_assertion = implicit_assertion.to_vec();
        tampered_assertion.push(0xFF);
        assert_eq!(
            tokens::open_paseto_v4_local(&paseto_key, &sealed, &tampered_assertion).unwrap_err(),
            tokens::PrimitiveError::PasetoDecryptionFailed
        );
    }

    // 3) اختبار ترميز PAE القياسي والتحقق من صيغة الطول الدقيقة: 8 + sum(8 + piece.len()).
    let mut u_pae = Unstructured::new(data);
    if let Ok(piece_count) = u_pae.int_in_range(0..=8usize) {
        let mut pieces = Vec::with_capacity(piece_count);
        for _ in 0..piece_count {
            let Ok(piece) = take_bounded_bytes(&mut u_pae, 128) else {
                break;
            };
            pieces.push(piece);
        }
        let encoded =
            tokens::pae_encode(&pieces).expect("bounded PAE pieces cannot overflow encoded length");
        let expected_len: usize = 8 + pieces.iter().map(|p| 8 + p.len()).sum::<usize>();
        assert_eq!(encoded.len(), expected_len);
        assert_eq!(&encoded[..8], &(pieces.len() as u64).to_le_bytes());
    }

    // 4) اختبار حساب لحظة الاحتفاظ بإلغاء JWT وحدود هامش الساعة المشبع.
    let mut u_rev = Unstructured::new(data);
    if let (Ok(exp), Ok(raw_leeway), Ok(in_bounds)) = (
        u_rev.arbitrary::<u64>(),
        u_rev.arbitrary::<u64>(),
        u_rev.arbitrary::<bool>(),
    ) {
        let leeway_secs = if in_bounds {
            raw_leeway % (tokens::DEFAULT_JWT_MAX_LEEWAY_SECS + 1)
        } else {
            raw_leeway
        };
        let res = token_primitives::jwt::revocation_retain_until_unix(exp, leeway_secs);
        if leeway_secs > tokens::DEFAULT_JWT_MAX_LEEWAY_SECS {
            assert_eq!(
                res,
                Err(tokens::JwtError::ExcessiveLeeway {
                    leeway_secs,
                    max_leeway_secs: tokens::DEFAULT_JWT_MAX_LEEWAY_SECS,
                })
            );
        } else {
            assert_eq!(res, Ok(exp.saturating_add(leeway_secs)));
        }
    }

    structured_jws_outcome
}

/// دالة هدف Fuzzing لفك التشفير المصادَق `AES-256-GCM` ([`aead::open_aes_256_gcm`])
/// على مدخلات خام ومهيكَلة عبر `Unstructured` مع التحقق من ثبات جولة التشفير عند أي فك ناجح.
pub fn fuzz_aead_open(data: &[u8]) {
    let fixed_key = aead::SecretKey::new([0x42u8; 32]);
    let fixed_nonce = [0x01u8; 12];

    if let Ok(pt) = aead::open_aes_256_gcm(&fixed_key, &fixed_nonce, b"", data) {
        let re_sealed = aead::seal_aes_256_gcm(&fixed_key, &fixed_nonce, b"", pt.as_slice())
            .expect("decrypted AES-256-GCM plaintext must re-seal");
        assert_eq!(re_sealed.as_slice(), data);
    }
    let _ = aead::open_aes_256_gcm(&fixed_key, &fixed_nonce, data, data);

    let mut u = Unstructured::new(data);
    if let (Ok(key_bytes), Ok(nonce)) = (u.arbitrary::<[u8; 32]>(), u.arbitrary::<[u8; 12]>()) {
        let remaining = u.len();
        if let Ok(aad_len) = u.int_in_range(0..=remaining)
            && let Ok(aad) = u.bytes(aad_len)
        {
            let ct_len = u.len();
            if let Ok(ciphertext) = u.bytes(ct_len) {
                let key = aead::SecretKey::new(key_bytes);
                if let Ok(pt) = aead::open_aes_256_gcm(&key, &nonce, aad, ciphertext) {
                    let re_sealed = aead::seal_aes_256_gcm(&key, &nonce, aad, pt.as_slice())
                        .expect("decrypted AES-256-GCM plaintext must re-seal");
                    assert_eq!(re_sealed.as_slice(), ciphertext);
                }
            }
        }
    }
}

/// دالة هدف Fuzzing واعية بالبنية باستخدام `arbitrary::Unstructured`
/// تتحقق من كل ثوابت `handle_protocol_msg` بدل تجاهل نتيجتها.
pub fn fuzz_protocol_msg(data: &[u8]) {
    let mut unstructured = Unstructured::new(data);
    if let Ok(msg) = ProtocolMsg::arbitrary(&mut unstructured) {
        let res = handle_protocol_msg(&msg);
        if msg.payload.len() > usize::from(MAX_PAYLOAD) {
            assert_eq!(res, Err(ProtocolError::PayloadTooLarge(msg.payload.len())));
        } else {
            match msg.op {
                Opcode::Ping => assert_eq!(res, Ok(0)),
                Opcode::Data => assert_eq!(res, Ok(msg.payload.len())),
                Opcode::Close if !msg.payload.is_empty() => {
                    assert_eq!(res, Err(ProtocolError::CloseWithNonEmptyPayload));
                }
                Opcode::Close => assert_eq!(res, Ok(0)),
            }
        }
    }
}

/// محلّل مرجعي مبسّط لترويسة `ELF64` للاختبار التفاضلي (`Differential Oracle`).
fn elf64_header_oracle(raw: &[u8]) -> Option<binary_vm::Elf64Header> {
    if raw.len() < binary_vm::ELF64_HEADER_LEN {
        return None;
    }
    if &raw[0..4] != b"\x7fELF" || raw[4] != 2 || raw[6] != 1 {
        return None;
    }
    let is_le = match raw[5] {
        1 => true,
        2 => false,
        _ => return None,
    };
    let u16_at = |off: usize| {
        let b = [raw[off], raw[off + 1]];
        if is_le {
            u16::from_le_bytes(b)
        } else {
            u16::from_be_bytes(b)
        }
    };
    let u32_at = |off: usize| {
        let b = [raw[off], raw[off + 1], raw[off + 2], raw[off + 3]];
        if is_le {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        }
    };
    let u64_at = |off: usize| {
        let b = [
            raw[off],
            raw[off + 1],
            raw[off + 2],
            raw[off + 3],
            raw[off + 4],
            raw[off + 5],
            raw[off + 6],
            raw[off + 7],
        ];
        if is_le {
            u64::from_le_bytes(b)
        } else {
            u64::from_be_bytes(b)
        }
    };

    if u32_at(20) != 1 || u16_at(52) != binary_vm::ELF64_HEADER_LEN as u16 {
        return None;
    }

    let hdr = binary_vm::Elf64Header {
        is_little_endian: is_le,
        e_type: u16_at(16),
        machine: u16_at(18),
        entry_point: u64_at(24),
        e_phoff: u64_at(32),
        e_phentsize: u16_at(54),
        e_phnum: u16_at(56),
        e_shoff: u64_at(40),
        e_shentsize: u16_at(58),
        e_shnum: u16_at(60),
        e_shstrndx: u16_at(62),
    };

    if hdr.e_shstrndx != 0 && hdr.e_shstrndx >= hdr.e_shnum {
        return None;
    }

    if hdr.e_phnum > 0 {
        if hdr.e_phoff < binary_vm::ELF64_HEADER_LEN as u64
            || hdr.e_phentsize < binary_vm::ELF64_PHDR_MIN_SIZE
        {
            return None;
        }
        let ph_bytes = u64::from(hdr.e_phnum).checked_mul(u64::from(hdr.e_phentsize))?;
        let ph_end = hdr.e_phoff.checked_add(ph_bytes)?;
        let start = usize::try_from(hdr.e_phoff).ok()?;
        let end = usize::try_from(ph_end).ok()?;
        raw.get(start..end)?;
    }

    Some(hdr)
}

/// محلّل مرجعي مبسّط لترويسة `PE/COFF` للاختبار التفاضلي (`Differential Oracle`).
fn pe_coff_oracle(raw: &[u8]) -> Option<binary_vm::PeCoffHeader> {
    if raw.len() < binary_vm::PE_DOS_HEADER_MIN_LEN || &raw[0..2] != b"MZ" {
        return None;
    }
    let pe_off = usize::try_from(u32::from_le_bytes([raw[60], raw[61], raw[62], raw[63]])).ok()?;
    if pe_off < binary_vm::PE_DOS_HEADER_MIN_LEN {
        return None;
    }
    let pe_end = pe_off.checked_add(4)?;
    if raw.get(pe_off..pe_end)? != b"PE\0\0" {
        return None;
    }
    let coff_end = pe_end.checked_add(binary_vm::PE_COFF_HEADER_LEN)?;
    let coff = raw.get(pe_end..coff_end)?;
    let number_of_sections = u16::from_le_bytes([coff[2], coff[3]]);
    if number_of_sections > binary_vm::PE_MAX_SECTIONS {
        return None;
    }
    Some(binary_vm::PeCoffHeader {
        pe_offset: pe_off,
        machine: u16::from_le_bytes([coff[0], coff[1]]),
        number_of_sections,
        size_of_optional_header: u16::from_le_bytes([coff[16], coff[17]]),
    })
}

/// محلّل مرجعي مبسّط لجدول ترويسات البرنامج `ELF64` (`Elf64_Phdr`) للاختبار التفاضلي
/// (`Differential Oracle`) يتحقق من `p_filesz <= p_memsz`، ومحاذاة `PT_LOAD`، وعزل صفحات 4 KiB
/// (مع تجاهل `p_memsz == 0`)، وسياسة `W^X`، وحدود الملف.
fn elf64_program_headers_oracle(
    raw: &[u8],
    hdr: &binary_vm::Elf64Header,
) -> Option<Vec<binary_vm::Elf64ProgramHeader>> {
    if hdr.e_phnum == 0 {
        return Some(Vec::new());
    }
    if hdr.e_phoff < binary_vm::ELF64_HEADER_LEN as u64
        || hdr.e_phentsize < binary_vm::ELF64_PHDR_MIN_SIZE
    {
        return None;
    }
    let table_bytes = u64::from(hdr.e_phnum).checked_mul(u64::from(hdr.e_phentsize))?;
    let table_start = usize::try_from(hdr.e_phoff).ok()?;
    let table_len = usize::try_from(table_bytes).ok()?;
    let table_end = table_start.checked_add(table_len)?;
    let table = raw.get(table_start..table_end)?;

    let is_le = hdr.is_little_endian;
    let read_u32 = |entry: &[u8], off: usize| -> Option<u32> {
        let bytes: [u8; 4] = entry.get(off..off + 4)?.try_into().ok()?;
        Some(if is_le {
            u32::from_le_bytes(bytes)
        } else {
            u32::from_be_bytes(bytes)
        })
    };
    let read_u64 = |entry: &[u8], off: usize| -> Option<u64> {
        let bytes: [u8; 8] = entry.get(off..off + 8)?.try_into().ok()?;
        Some(if is_le {
            u64::from_le_bytes(bytes)
        } else {
            u64::from_be_bytes(bytes)
        })
    };

    let entry_size = usize::from(hdr.e_phentsize);
    let mut out = Vec::with_capacity(usize::from(hdr.e_phnum));
    let mut load_pages: Vec<(u64, u64)> = Vec::new();

    for entry in table.chunks_exact(entry_size) {
        let phdr = binary_vm::Elf64ProgramHeader {
            p_type: read_u32(entry, 0)?,
            p_flags: read_u32(entry, 4)?,
            p_offset: read_u64(entry, 8)?,
            p_vaddr: read_u64(entry, 16)?,
            p_paddr: read_u64(entry, 24)?,
            p_filesz: read_u64(entry, 32)?,
            p_memsz: read_u64(entry, 40)?,
            p_align: read_u64(entry, 48)?,
        };

        if phdr.p_filesz > phdr.p_memsz {
            return None;
        }
        let vaddr_end = phdr.p_vaddr.checked_add(phdr.p_memsz)?;

        if phdr.p_type == binary_vm::PT_LOAD {
            let page_congruent = (phdr.p_offset % binary_vm::ELF64_PAGE_SIZE)
                == (phdr.p_vaddr % binary_vm::ELF64_PAGE_SIZE);
            let align_valid = phdr.p_align <= 1
                || (phdr.p_align.is_power_of_two()
                    && (phdr.p_offset % phdr.p_align) == (phdr.p_vaddr % phdr.p_align));
            if !page_congruent || !align_valid {
                return None;
            }
            if phdr.p_memsz > 0 {
                let page_start = phdr.p_vaddr & !(binary_vm::ELF64_PAGE_SIZE - 1);
                let page_end = vaddr_end.checked_next_multiple_of(binary_vm::ELF64_PAGE_SIZE)?;
                load_pages.push((page_start, page_end));
            }
        }

        let rwx = (phdr.p_flags & (binary_vm::PF_W | binary_vm::PF_X))
            == (binary_vm::PF_W | binary_vm::PF_X)
            || (phdr.p_type == binary_vm::PT_GNU_STACK && (phdr.p_flags & binary_vm::PF_X) != 0);
        if rwx {
            return None;
        }

        if phdr.p_filesz > 0 {
            let seg_start = usize::try_from(phdr.p_offset).ok()?;
            let seg_len = usize::try_from(phdr.p_filesz).ok()?;
            let seg_end = seg_start.checked_add(seg_len)?;
            raw.get(seg_start..seg_end)?;
        }

        out.push(phdr);
    }

    load_pages.sort_unstable();
    for pair in load_pages.windows(2) {
        if pair[1].0 < pair[0].1 {
            return None;
        }
    }

    Some(out)
}

/// محلّل مرجعي مبسّط لجدول مقاطع `PE/COFF` (`Section Table`) للاختبار التفاضلي (`Differential Oracle`).
fn pe_section_table_oracle<'a>(raw: &'a [u8], coff: &binary_vm::PeCoffHeader) -> Option<&'a [u8]> {
    if coff.pe_offset < binary_vm::PE_DOS_HEADER_MIN_LEN
        || coff.number_of_sections > binary_vm::PE_MAX_SECTIONS
    {
        return None;
    }
    let headers_end = coff
        .pe_offset
        .checked_add(4)?
        .checked_add(binary_vm::PE_COFF_HEADER_LEN)?
        .checked_add(usize::from(coff.size_of_optional_header))?;
    raw.get(..headers_end)?;
    if coff.number_of_sections == 0 {
        return Some(&[]);
    }
    let table_len =
        usize::from(coff.number_of_sections).checked_mul(binary_vm::PE_SECTION_HEADER_LEN)?;
    let table_end = headers_end.checked_add(table_len)?;
    raw.get(headers_end..table_end)
}

/// هدف اختبار تفاضلي (`Differential Fuzzing`) يقارن محلّلات `ELF64` و `PE/COFF`
/// (بما في ذلك جداول `Program Headers` و `Section Table`) بالمحلّلات المرجعية المبسّطة
/// لاكتشاف أي خطأ منطقي صامت بلا `panic!`.
pub fn fuzz_differential_binary(data: &[u8]) {
    let elf_hdr = binary_vm::parse_elf64_header(data).ok();
    assert_eq!(
        elf_hdr,
        elf64_header_oracle(data),
        "ELF64 differential mismatch"
    );
    if let Some(hdr) = elf_hdr {
        assert_eq!(
            binary_vm::parse_elf64_program_headers(data, &hdr).ok(),
            elf64_program_headers_oracle(data, &hdr),
            "ELF64 program headers differential mismatch"
        );
    }

    let pe_coff = binary_vm::parse_pe_coff_header(data).ok();
    assert_eq!(
        pe_coff,
        pe_coff_oracle(data),
        "PE/COFF differential mismatch"
    );
    if let Some(coff) = pe_coff {
        assert_eq!(
            coff.section_table(data).ok(),
            pe_section_table_oracle(data, &coff),
            "PE/COFF section table differential mismatch"
        );
    }
}

/// دالة هدف Fuzzing على بايتات خام `&[u8]` لمحلّلات الصيغ الثنائية (`ELF64` و `PE/COFF`).
pub fn fuzz_parse_binary(data: &[u8]) {
    if let Ok(hdr) = binary_vm::parse_elf64_header(data) {
        assert!(data.len() >= binary_vm::ELF64_HEADER_LEN);
        assert_eq!(data.get(0..4), Some(b"\x7fELF".as_slice()));
        assert_eq!(data.get(6), Some(&1));
        if hdr.e_phnum > 0 {
            assert!(hdr.e_phoff >= binary_vm::ELF64_HEADER_LEN as u64);
        }
        assert!(hdr.e_shstrndx == 0 || hdr.e_shstrndx < hdr.e_shnum);
        assert!(hdr.program_table(data).is_ok());
        if let Ok(phdrs) = binary_vm::parse_elf64_program_headers(data, &hdr) {
            assert_eq!(phdrs.len(), usize::from(hdr.e_phnum));
            assert!(phdrs.iter().all(|phdr| !phdr.is_rwx()));
            let mut load_pages: Vec<(u64, u64)> = phdrs
                .iter()
                .filter(|phdr| phdr.p_type == binary_vm::PT_LOAD && phdr.p_memsz > 0)
                .map(|phdr| {
                    let page_start = phdr.p_vaddr & !(binary_vm::ELF64_PAGE_SIZE - 1);
                    let vaddr_end = phdr
                        .p_vaddr
                        .checked_add(phdr.p_memsz)
                        .expect("validated PT_LOAD vaddr_end");
                    let page_end = vaddr_end
                        .checked_next_multiple_of(binary_vm::ELF64_PAGE_SIZE)
                        .expect("validated PT_LOAD page_end");
                    (page_start, page_end)
                })
                .collect();
            load_pages.sort_unstable();
            for pair in load_pages.windows(2) {
                assert!(
                    pair[1].0 >= pair[0].1,
                    "validated PT_LOAD page ranges must not overlap"
                );
            }
        }
        let _ = hdr.section_table(data);
    }
    if let Ok(pe_off) = binary_vm::parse_pe_signature(data) {
        assert!(pe_off >= binary_vm::PE_DOS_HEADER_MIN_LEN);
        let pe_end = pe_off.checked_add(4).expect("validated PE offset");
        assert_eq!(data.get(pe_off..pe_end), Some(b"PE\0\0".as_slice()));
    }
    if let Ok(coff) = binary_vm::parse_pe_coff_header(data) {
        assert_eq!(binary_vm::parse_pe_signature(data), Ok(coff.pe_offset));
        let min_end = coff
            .pe_offset
            .checked_add(4 + binary_vm::PE_COFF_HEADER_LEN)
            .expect("validated COFF end");
        assert!(min_end <= data.len());
        let _ = coff.optional_header_format(data);
        let _ = coff.section_table(data);
    }
    fuzz_differential_binary(data);
}

/// دالة هدف Fuzzing على بايتات خام `&[u8]` لآلة البايت كود بميزانية وقود محدودة
/// تحت كل من غياب الصلاحيات (`0`) ومنح `CAP_EMIT`.
pub fn fuzz_run_vm(data: &[u8]) {
    const FUZZ_VM_FUEL: u32 = 256;
    let unprivileged = binary_vm::run_vm(data, FUZZ_VM_FUEL, 0);
    let privileged = binary_vm::run_vm(data, FUZZ_VM_FUEL, binary_vm::CAP_EMIT);

    // خاصية ثابتة: التشغيل الممنوح الصلاحية لا يمكن أن يتجاوز سقف مخرجات المضيف MAX_EMIT.
    if let Ok((_, ref emitted)) = privileged {
        assert!(emitted.len() <= binary_vm::MAX_EMIT);
    }

    // خاصية ثابتة: التشغيل بلا صلاحيات لا يمكن أن يصدر أي قيم مضيف،
    // وإذا نجح بلا صلاحيات وجب أن يتطابق تمامًا مع التشغيل الممنوح الصلاحية.
    if let Ok((val, emitted)) = unprivileged {
        assert!(emitted.is_empty());
        assert_eq!(privileged, Ok((val, Vec::new())));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// عينات عطل حدودية (تحاكي ملفات `fuzz/artifacts/crash-*`) تُحفظ كاختبار تراجع دائم.
    const RAW_REGRESSION_CORPUS: &[&[u8]] = &[
        &[],
        &[0x01],
        &[0x01, 0x00, 0x00],
        &[0x01, 0x00, 0x00, 0x05, 0xAA, 0xBB], // حمولة مقطوعة
        &[0x01, 0x00, 0x04, 0x01, 0xFF],       // طول 1025 > MAX_PAYLOAD
        &[0xFF, 0xFF, 0xFF, 0xFF],             // إصدار غير مدعوم + طول أقصى
        &[0x01, 0x04, 0x00, 0x03, b'o', b'k', b'!'],
        &[0x0A, 0x02, 0xCA, 0xFE],
        // عينات QUIC Varint حدودية (قياسية، غير قياسية، ومقطوعة)
        &[0x00],
        &[0x3F],
        &[0x40, 0x40],
        &[0x7F, 0xFF],
        &[0x80, 0x00, 0x40, 0x00],
        &[0xC0, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00],
        &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
        &[0x40, 0x3F],                                     // غير قياسي (NonCanonical)
        &[0x80, 0x00, 0x3F, 0xFF],                         // غير قياسي (NonCanonical)
        &[0xC0, 0x00, 0x00, 0x00, 0x3F, 0xFF, 0xFF, 0xFF], // غير قياسي (NonCanonical)
        &[0x80, 0x01, 0x02],                               // مقطوع
    ];

    /// عينات حدودية لمحلّلات الرموز (بايتات غير صالحة UTF-8، وتنسيقات JWS/PASETO/PKCE مشوّهة).
    const TOKEN_REGRESSION_CORPUS: &[&[u8]] = &[
        &[],
        &[0xFF, 0xFE, b'.', 0x80, b'.', 0xC0],
        b"..",
        b"a.b",
        b"a.b.c.d",
        b"eyJhbGciOiJub25lIiwia2lkIjoiaHMifQ.e30.",
        b"v4.local.",
        b"v2.local.abc",
        b"v4.local.AAAA.BBBB",
        b"too-short:challenge",
        b"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk:E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        b"https://[2001:db8::1]/jwks.json",
        b"https://[2001:db8::1]:8443/jwks.json",
        b"https://[2001:db8::1/jwks.json",
        b"443",
        b"0443",
        b"application/at+jwt",
        br#"{"alg":" none ","typ":"JWT"}"#,
        br#"{"alg":"","typ":"JWT"}"#,
        br#"{"alg":"EdDSA","typ":"at+jwt","kid":"key-1","jku":"https://[2001:db8::1]/jwks.json"}"#,
    ];

    /// عينات حدودية لمحلّلات ELF64/PE وآلة البايت كود (تشمل الحلقات اللانهائية والفيضان).
    const BINARY_AND_VM_CORPUS: &[&[u8]] = &[
        &[],
        b"\x7fELF",
        b"MZ\x00\x00",
        &[binary_vm::OP_HALT],
        &[binary_vm::OP_JMP, 0], // حلقة لا نهائية يوقفها سقف الوقود
        &[
            binary_vm::OP_PUSH_U8,
            10,
            binary_vm::OP_PUSH_U8,
            32,
            binary_vm::OP_ADD,
            binary_vm::OP_HALT,
        ],
        &[
            binary_vm::OP_PUSH_I64,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0x7F,
            binary_vm::OP_PUSH_U8,
            1,
            binary_vm::OP_ADD,
            binary_vm::OP_HALT,
        ],
        &[binary_vm::OP_PUSH_U8], // معامل مقطوع
        &[
            binary_vm::OP_PUSH_U8,
            42,
            binary_vm::OP_STORE,
            0,
            binary_vm::OP_LOAD,
            0,
            binary_vm::OP_HOST_EMIT,
            binary_vm::OP_LOAD,
            0,
            binary_vm::OP_HALT,
        ],
        &[binary_vm::OP_LOAD, 200, binary_vm::OP_HALT], // خارج حدود MAX_MEM
    ];

    #[test]
    fn raw_corpus_regression_never_panics() {
        for sample in RAW_REGRESSION_CORPUS {
            fuzz_parse_raw(sample);
            fuzz_frame_decoder(sample);
        }

        // إطاران ملتصقان صالحان لاختبار مسار فك التجميع التراكمي في FrameDecoder
        let mut coalesced = framing::encode_frame(framing::PROTOCOL_VERSION, 0x01, b"hi").unwrap();
        coalesced.extend_from_slice(
            &framing::encode_frame(framing::PROTOCOL_VERSION, 0x02, b"ok").unwrap(),
        );
        fuzz_frame_decoder(&coalesced);

        for sample in TOKEN_REGRESSION_CORPUS {
            fuzz_tokens(sample);
            fuzz_aead_open(sample);
        }

        // عينات AEAD صالحة ومشوَّهة لاختبار مسار النجاح والفشل في fuzz_aead_open
        let aead_key = aead::SecretKey::new([0x42u8; 32]);
        let aead_nonce = [0x01u8; 12];
        let valid_aead = aead::seal_aes_256_gcm(&aead_key, &aead_nonce, b"", b"hello").unwrap();
        fuzz_aead_open(&valid_aead);
        let mut tampered_aead = valid_aead;
        tampered_aead[0] ^= 0x01;
        fuzz_aead_open(&tampered_aead);

        // عينات رموز صالحة (JWS HS256 و PASETO v4.local) للتأكد من مسار النجاح في fuzz_tokens
        let jws_key = tokens::Hs256Key::new([0x5Au8; 32]);
        let claims = tokens::JwtClaims {
            sub: "user-42".to_string(),
            iss: "https://auth.example.internal".to_string(),
            aud: tokens::JwtAudience::from("billing-api"),
            iat: Some(1_750_000_000),
            exp: 1_750_000_600,
            nbf: Some(1_750_000_000),
            jti: None,
        };
        let valid_jws =
            tokens::sign_jws_hs256_with_typ(&jws_key, "hs256-key-2026-q1", Some("at+jwt"), &claims)
                .unwrap();
        fuzz_tokens(valid_jws.as_bytes());

        let paseto_key = tokens::PasetoLocalKey::new([0x77u8; 32]);
        let valid_paseto =
            tokens::seal_paseto_v4_local(&paseto_key, &[0x12u8; 32], b"payload", b"footer", b"")
                .unwrap();
        fuzz_tokens(valid_paseto.as_bytes());

        for sample in BINARY_AND_VM_CORPUS {
            fuzz_parse_binary(sample);
            fuzz_run_vm(sample);
        }

        // عينات ELF64 و PE/COFF صالحة ومشوَّهة للتأكد من تطابق الاختبار التفاضلي
        let mut valid_elf = vec![0u8; 120];
        valid_elf[0..4].copy_from_slice(b"\x7fELF");
        valid_elf[4] = 2;
        valid_elf[5] = 1;
        valid_elf[6] = 1;
        valid_elf[16..18].copy_from_slice(&3u16.to_le_bytes());
        valid_elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        valid_elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        valid_elf[52..54].copy_from_slice(&(binary_vm::ELF64_HEADER_LEN as u16).to_le_bytes());
        valid_elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        valid_elf[56..58].copy_from_slice(&1u16.to_le_bytes());
        fuzz_parse_binary(&valid_elf);

        let mut bad_elf_ver = valid_elf.clone();
        bad_elf_ver[6] = 0;
        fuzz_parse_binary(&bad_elf_ver);

        // عينة ELF64 يتداخل فيها e_phoff مع الترويسة الثابتة (< 64) يجب أن تتطابق مع المحلّل المرجعي
        let mut overlap_phoff_elf = valid_elf;
        overlap_phoff_elf[32..40].copy_from_slice(&8u64.to_le_bytes());
        assert_eq!(
            binary_vm::parse_elf64_header(&overlap_phoff_elf),
            Err(binary_vm::BinaryParseError::OverlappingHeaderRegion)
        );
        fuzz_parse_binary(&overlap_phoff_elf);

        let mut valid_pe = vec![0u8; 128];
        valid_pe[0..2].copy_from_slice(b"MZ");
        valid_pe[60..64].copy_from_slice(&80u32.to_le_bytes());
        valid_pe[80..84].copy_from_slice(b"PE\0\0");
        valid_pe[84..86].copy_from_slice(&0x8664u16.to_le_bytes());
        fuzz_parse_binary(&valid_pe);
        fuzz_parse_binary(&valid_pe[..96]); // ترويسة COFF مقطوعة

        // عينة PE يتداخل فيها e_lfanew مع ترويسة DOS (< 64) يجب أن يرفضها المحلّل والمرجع معًا
        for bad_lfanew in [16usize, 63usize] {
            let mut overlap_pe = vec![0u8; 128];
            overlap_pe[0..2].copy_from_slice(b"MZ");
            overlap_pe[bad_lfanew..bad_lfanew + 4].copy_from_slice(b"PE\0\0");
            overlap_pe[60..64].copy_from_slice(&(bad_lfanew as u32).to_le_bytes());
            assert_eq!(
                binary_vm::parse_pe_coff_header(&overlap_pe),
                Err(binary_vm::BinaryParseError::OverlappingHeaderRegion)
            );
            fuzz_parse_binary(&overlap_pe);
        }
    }

    #[test]
    fn structured_arbitrary_corpus_regression_is_deterministic_and_panic_free() {
        // توليد حتمي لـ 256 عينة بايتات (xorshift64 ثابت البذرة) لتشغيلها في cargo test العادي
        let mut seed: u64 = 0x5EED_CAFE_1234_5678;
        let mut buf = [0u8; 128];

        for case in 0..256usize {
            let len = case % buf.len();
            for byte in &mut buf[..len] {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                *byte = (seed & 0xFF) as u8;
            }
            fuzz_parse_raw(&buf[..len]);
            fuzz_frame_decoder(&buf[..len]);
            fuzz_read_bounded_frame(&buf[..len]);
            fuzz_pqc_kdf(&buf[..len]);
            fuzz_tokens(&buf[..len]);
            fuzz_aead_open(&buf[..len]);
            fuzz_protocol_msg(&buf[..len]);
            fuzz_bounded_frame_spec(&buf[..len]);
            fuzz_parse_binary(&buf[..len]);
            fuzz_run_vm(&buf[..len]);
        }
    }

    #[test]
    fn manual_arbitrary_bounded_frame_spec_borrows_zero_copy_and_roundtrips() {
        let backing = [0x07u8, 0x03, b'r', b'u', b's', b't', 0xFF];
        let mut u = Unstructured::new(&backing);
        let spec = BoundedFrameSpec::arbitrary(&mut u).expect("valid manual arbitrary");
        assert!(spec.payload.len() <= usize::from(MAX_PAYLOAD));
        // تحقق أن الحمولة مستعارة مباشرة من شريحة backing دون نسخ
        let backing_range = backing.as_ptr_range();
        if !spec.payload.is_empty() {
            assert!(backing_range.contains(&spec.payload.as_ptr()));
        }
        fuzz_bounded_frame_spec(&backing);
    }

    #[test]
    fn protocol_msg_rejects_oversized_and_non_empty_close() {
        let oversized = ProtocolMsg {
            op: Opcode::Data,
            seq: 1,
            payload: vec![0u8; usize::from(MAX_PAYLOAD) + 1],
        };
        assert_eq!(
            handle_protocol_msg(&oversized),
            Err(ProtocolError::PayloadTooLarge(usize::from(MAX_PAYLOAD) + 1))
        );

        let bad_close = ProtocolMsg {
            op: Opcode::Close,
            seq: 2,
            payload: vec![1, 2],
        };
        assert_eq!(
            handle_protocol_msg(&bad_close),
            Err(ProtocolError::CloseWithNonEmptyPayload)
        );

        let ok_close = ProtocolMsg {
            op: Opcode::Close,
            seq: 3,
            payload: Vec::new(),
        };
        assert_eq!(handle_protocol_msg(&ok_close), Ok(0));
    }

    #[test]
    fn fuzz_parse_binary_exercises_multi_phdr_elf64_regression_corpus() {
        let mut elf = vec![0u8; 4096];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[6] = 1;
        elf[16..18].copy_from_slice(&3u16.to_le_bytes());
        elf[18..20].copy_from_slice(&0x3Eu16.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[52..54].copy_from_slice(&(binary_vm::ELF64_HEADER_LEN as u16).to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&3u16.to_le_bytes());

        let write_phdr = |buf: &mut [u8],
                          idx: usize,
                          p_type: u32,
                          p_flags: u32,
                          p_offset: u64,
                          p_vaddr: u64,
                          p_filesz: u64,
                          p_memsz: u64,
                          p_align: u64| {
            let base = 64 + idx * 56;
            buf[base..base + 4].copy_from_slice(&p_type.to_le_bytes());
            buf[base + 4..base + 8].copy_from_slice(&p_flags.to_le_bytes());
            buf[base + 8..base + 16].copy_from_slice(&p_offset.to_le_bytes());
            buf[base + 16..base + 24].copy_from_slice(&p_vaddr.to_le_bytes());
            buf[base + 32..base + 40].copy_from_slice(&p_filesz.to_le_bytes());
            buf[base + 40..base + 48].copy_from_slice(&p_memsz.to_le_bytes());
            buf[base + 48..base + 56].copy_from_slice(&p_align.to_le_bytes());
        };

        // عينة صالحة متعددة الشرائح: PT_LOAD (R+X)، PT_LOAD (R+W)، PT_GNU_STACK (R+W)
        write_phdr(
            &mut elf,
            0,
            binary_vm::PT_LOAD,
            binary_vm::PF_R | binary_vm::PF_X,
            0x200,
            0x40_0200,
            64,
            64,
            0x1000,
        );
        write_phdr(
            &mut elf,
            1,
            binary_vm::PT_LOAD,
            binary_vm::PF_R | binary_vm::PF_W,
            0x400,
            0x40_1400,
            64,
            128,
            0x1000,
        );
        write_phdr(
            &mut elf,
            2,
            binary_vm::PT_GNU_STACK,
            binary_vm::PF_R | binary_vm::PF_W,
            0,
            0,
            0,
            0,
            0,
        );
        let hdr = binary_vm::parse_elf64_header(&elf).unwrap();
        assert_eq!(
            binary_vm::parse_elf64_program_headers(&elf, &hdr)
                .unwrap()
                .len(),
            3
        );
        fuzz_parse_binary(&elf);

        // عينة PT_GNU_STACK قابلة للتنفيذ فقط (PF_X) تُرفض بلا panic
        let mut exec_stack = elf.clone();
        write_phdr(
            &mut exec_stack,
            2,
            binary_vm::PT_GNU_STACK,
            binary_vm::PF_X,
            0,
            0,
            0,
            0,
            0,
        );
        fuzz_parse_binary(&exec_stack);

        // عينة شرائح PT_LOAD متداخلة بالبايت تُرفض بلا panic
        let mut overlapping = elf.clone();
        write_phdr(
            &mut overlapping,
            1,
            binary_vm::PT_LOAD,
            binary_vm::PF_R | binary_vm::PF_W,
            0x200,
            0x40_0220,
            64,
            64,
            0x1000,
        );
        fuzz_parse_binary(&overlapping);

        // عينة صالحة لشريحتين PT_LOAD بمحاذاة 2 MiB ومنفصلتين على مستوى صفحات 4 KiB
        let mut two_mib_elf = vec![0u8; 0x3000];
        two_mib_elf[..64].copy_from_slice(&elf[..64]);
        two_mib_elf[56..58].copy_from_slice(&2u16.to_le_bytes());
        write_phdr(
            &mut two_mib_elf,
            0,
            binary_vm::PT_LOAD,
            binary_vm::PF_R | binary_vm::PF_X,
            0x1000,
            0x40_1000,
            64,
            0x1000,
            0x20_0000,
        );
        write_phdr(
            &mut two_mib_elf,
            1,
            binary_vm::PT_LOAD,
            binary_vm::PF_R | binary_vm::PF_W,
            0x2000,
            0x40_2000,
            64,
            0x1000,
            0x20_0000,
        );
        let hdr_2m = binary_vm::parse_elf64_header(&two_mib_elf).unwrap();
        assert_eq!(
            binary_vm::parse_elf64_program_headers(&two_mib_elf, &hdr_2m)
                .unwrap()
                .len(),
            2
        );
        fuzz_parse_binary(&two_mib_elf);

        // عينة شريحتين PT_LOAD منفصلتين بالبايت لكن على نفس صفحة 4 KiB (R+X و R+W) تُرفض بلا panic
        let mut same_page_wx = elf;
        write_phdr(
            &mut same_page_wx,
            1,
            binary_vm::PT_LOAD,
            binary_vm::PF_R | binary_vm::PF_W,
            0x300,
            0x40_0300,
            64,
            64,
            0x1000,
        );
        let hdr = binary_vm::parse_elf64_header(&same_page_wx).unwrap();
        assert_eq!(
            binary_vm::parse_elf64_program_headers(&same_page_wx, &hdr),
            Err(binary_vm::PhdrError::OverlappingLoadSegments {
                first_index: 0,
                second_index: 1,
            })
        );
        fuzz_parse_binary(&same_page_wx);
    }

    #[test]
    fn fuzz_tokens_structured_branches_cover_jws_paseto_pae_and_revocation() {
        // مدخلات حتمية تضمن تغطية مسار JWS المهيكَل (ترويسة صالحة ومشوَّهة، مطالبات خام JSON
        // تشمل nbf: null، ومطالبات مهيكَلة صالحة مع nbf و exp)، ومسار PASETO مع وبدون footer،
        // ومسار pae_encode، ومسار revocation_retain_until_unix داخل السقف وخارجه وعند u64::MAX.
        let nbf_null_json = br#"{"sub":"u","iss":"https://auth.example.internal","aud":"billing-api","iat":1,"exp":9999999,"nbf":null}"#;
        let mut raw_jws_case = Vec::new();
        // alg_sel=0 ("HS256"), kid_sel=0 (pinned), typ_sel=1 ("at+jwt"), crit_sel=0 (None),
        // expected_typ_sel=1 (Some("at+jwt")), now_unix=0, leeway_in_bounds=1, raw_leeway=10,
        // max_age_in_bounds=1, raw_max_age=DEFAULT_JWT_MAX_TOKEN_AGE_SECS, use_structured_claims=0
        raw_jws_case.extend_from_slice(&[0, 0, 1, 0, 1]);
        raw_jws_case.extend_from_slice(&0u64.to_le_bytes()); // now_unix
        raw_jws_case.push(1); // leeway_in_bounds = true
        raw_jws_case.extend_from_slice(&10u64.to_le_bytes()); // raw_leeway -> 10
        raw_jws_case.push(1); // max_age_in_bounds = true
        raw_jws_case.extend_from_slice(&tokens::DEFAULT_JWT_MAX_TOKEN_AGE_SECS.to_le_bytes()); // raw_max_age
        raw_jws_case.push(0); // use_structured_claims = false (raw claims bytes)
        raw_jws_case.push(nbf_null_json.len() as u8);
        raw_jws_case.extend_from_slice(nbf_null_json);
        assert_eq!(
            fuzz_tokens_with_outcomes(&raw_jws_case),
            Some(Err(tokens::TokenError::Jwt(tokens::JwtError::InvalidJson)))
        );

        // عينة مهيكَلة بـ use_structured_claims=1 تضمن بلوغ Ok(claims) مع nbf: Some(...) و exp صالح
        let mut valid_structured_case = Vec::new();
        valid_structured_case.extend_from_slice(&[0, 0, 1, 0, 1]); // HS256, pinned kid, at+jwt, crit=None, expected=at+jwt
        valid_structured_case.extend_from_slice(&1_750_000_100u64.to_le_bytes()); // now_unix
        valid_structured_case.push(1); // leeway_in_bounds = true
        valid_structured_case.extend_from_slice(&15u64.to_le_bytes()); // raw_leeway -> 15
        valid_structured_case.push(1); // max_age_in_bounds = true
        valid_structured_case.extend_from_slice(&3_600u64.to_le_bytes()); // raw_max_age -> 3600
        valid_structured_case.push(1); // use_structured_claims = true
        valid_structured_case.push(1); // iss = expected_iss
        valid_structured_case.push(0); // aud = JwtAudience::Single(expected_aud)
        valid_structured_case.push(4); // sub len
        valid_structured_case.extend_from_slice(b"u-42");
        valid_structured_case.extend_from_slice(&1_750_000_000u64.to_le_bytes()); // iat
        valid_structured_case.extend_from_slice(&1_750_000_600u64.to_le_bytes()); // exp
        valid_structured_case.push(1); // nbf = Some(...)
        valid_structured_case.extend_from_slice(&1_750_000_050u64.to_le_bytes()); // nbf
        assert_eq!(
            fuzz_tokens_with_outcomes(&valid_structured_case),
            Some(Ok(tokens::JwtClaims {
                sub: "u-42".to_string(),
                iss: "https://auth.example.internal".to_string(),
                aud: tokens::JwtAudience::Single("billing-api".to_string()),
                iat: Some(1_750_000_000),
                exp: 1_750_000_600,
                nbf: Some(1_750_000_050),
                jti: None,
            }))
        );

        // عينة مهيكَلة بـ aud = 1 لتغطية JwtAudience::Multiple
        let mut valid_multi_aud_case = Vec::new();
        valid_multi_aud_case.extend_from_slice(&[0, 0, 1, 0, 1]);
        valid_multi_aud_case.extend_from_slice(&1_750_000_100u64.to_le_bytes()); // now_unix
        valid_multi_aud_case.push(1); // leeway_in_bounds = true
        valid_multi_aud_case.extend_from_slice(&15u64.to_le_bytes()); // raw_leeway -> 15
        valid_multi_aud_case.push(1); // max_age_in_bounds = true
        valid_multi_aud_case.extend_from_slice(&3_600u64.to_le_bytes()); // raw_max_age -> 3600
        valid_multi_aud_case.push(1); // use_structured_claims = true
        valid_multi_aud_case.push(1); // iss = expected_iss
        valid_multi_aud_case.push(1); // aud = JwtAudience::Multiple([extra, expected_aud])
        valid_multi_aud_case.push(5); // extra aud len
        valid_multi_aud_case.extend_from_slice(b"other");
        valid_multi_aud_case.push(4); // sub len
        valid_multi_aud_case.extend_from_slice(b"u-42");
        valid_multi_aud_case.extend_from_slice(&1_750_000_000u64.to_le_bytes()); // iat
        valid_multi_aud_case.extend_from_slice(&1_750_000_600u64.to_le_bytes()); // exp
        valid_multi_aud_case.push(1); // nbf = Some(...)
        valid_multi_aud_case.extend_from_slice(&1_750_000_050u64.to_le_bytes()); // nbf
        assert_eq!(
            fuzz_tokens_with_outcomes(&valid_multi_aud_case),
            Some(Ok(tokens::JwtClaims {
                sub: "u-42".to_string(),
                iss: "https://auth.example.internal".to_string(),
                aud: tokens::JwtAudience::Multiple(vec![
                    "other".to_string(),
                    "billing-api".to_string(),
                ]),
                iat: Some(1_750_000_000),
                exp: 1_750_000_600,
                nbf: Some(1_750_000_050),
                jti: None,
            }))
        );

        // عينة مهيكَلة تتجاوز max_token_age_secs (مع raw_max_age = 0 تحت max_age_in_bounds = true)
        let mut over_age_case = Vec::new();
        over_age_case.extend_from_slice(&[0, 0, 1, 0, 1]);
        over_age_case.extend_from_slice(&1_750_000_100u64.to_le_bytes()); // now_unix
        over_age_case.push(1); // leeway_in_bounds = true
        over_age_case.extend_from_slice(&15u64.to_le_bytes()); // raw_leeway -> 15
        over_age_case.push(1); // max_age_in_bounds = true
        over_age_case.extend_from_slice(&0u64.to_le_bytes()); // raw_max_age -> 0
        over_age_case.push(1); // use_structured_claims = true
        over_age_case.push(1); // iss = expected_iss
        over_age_case.push(0); // aud = JwtAudience::Single(expected_aud)
        over_age_case.push(4); // sub len
        over_age_case.extend_from_slice(b"u-42");
        over_age_case.extend_from_slice(&1_750_000_000u64.to_le_bytes()); // iat
        over_age_case.extend_from_slice(&1_750_000_600u64.to_le_bytes()); // exp
        over_age_case.push(1); // nbf = Some(...)
        over_age_case.extend_from_slice(&1_750_000_050u64.to_le_bytes()); // nbf
        assert!(matches!(
            fuzz_tokens_with_outcomes(&over_age_case),
            Some(Err(tokens::TokenError::Jwt(
                tokens::JwtError::TokenLifetimeExceeded {
                    lifetime_secs: 600,
                    max_token_age_secs: 0,
                }
            )))
        ));

        // مدخل قصير لا يُسبّب panic! (Unstructured يملأ القراءات البدائية بأصفار وينتج رمزًا مشوَّهًا)
        assert_eq!(
            fuzz_tokens_with_outcomes(&[0u8; 10]),
            Some(Err(tokens::TokenError::Jwt(
                tokens::JwtError::MalformedToken
            )))
        );

        // عينة تغطي PASETO v4.local بحمولة و footer و implicit_assertion غير فارغة + pae_encode
        let mut paseto_and_pae_case = vec![0x33u8; tokens::PASETO_V4_LOCAL_NONCE_LEN];
        paseto_and_pae_case.extend_from_slice(&[
            5, b'h', b'e', b'l', b'l', b'o', // plaintext
            3, b'k', b'i', b'd', // footer
            4, b'b', b'i', b'n', b'd', // implicit_assertion
        ]);
        fuzz_tokens(&paseto_and_pae_case);

        // عينات تراجع مباشرة لحالات revocation_retain_until_unix الحدودية (u64::MAX و ExcessiveLeeway)
        let mut rev_saturating = Vec::new();
        rev_saturating.extend_from_slice(&u64::MAX.to_le_bytes()); // exp = u64::MAX
        rev_saturating.extend_from_slice(&30u64.to_le_bytes()); // leeway = 30
        rev_saturating.push(1); // in_bounds = true
        fuzz_tokens(&rev_saturating);

        let mut rev_excessive = Vec::new();
        rev_excessive.extend_from_slice(&1_750_000_000u64.to_le_bytes());
        rev_excessive.extend_from_slice(&(tokens::DEFAULT_JWT_MAX_LEEWAY_SECS + 1).to_le_bytes());
        rev_excessive.push(0); // in_bounds = false -> 31 > 30
        fuzz_tokens(&rev_excessive);
    }

    #[test]
    fn fuzz_read_bounded_frame_covers_valid_truncated_oversized_and_expired() {
        for sample in RAW_REGRESSION_CORPUS {
            fuzz_read_bounded_frame(sample);
        }

        let empty_payload_frame =
            framing::encode_frame(framing::PROTOCOL_VERSION, 0x00, b"").unwrap();
        fuzz_read_bounded_frame(&empty_payload_frame);

        let max_payload = vec![0xABu8; usize::from(MAX_PAYLOAD)];
        let max_frame =
            framing::encode_frame(framing::PROTOCOL_VERSION, 0x0F, &max_payload).unwrap();
        fuzz_read_bounded_frame(&max_frame);

        // إطار صالح متبوع ببايتات زائدة: يجب أن يقرأ الإطار الأول فقط دون خطأ
        let mut with_trailing =
            framing::encode_frame(framing::PROTOCOL_VERSION, 0x05, b"bounded").unwrap();
        with_trailing.extend_from_slice(b"extra-tail");
        fuzz_read_bounded_frame(&with_trailing);
    }

    #[test]
    fn fuzz_pqc_kdf_covers_empty_errors_determinism_and_suite_separation() {
        // 1) مدخل فارغ -> domain_label فارغ -> EmptyDomainLabel
        fuzz_pqc_kdf(&[]);

        // 2) kem_ciphertext فارغ مع domain_label غير فارغ -> EmptyCiphertext
        let mut empty_ct = vec![1u8]; // suite_bit = true (X25519MlKem768)
        empty_ct.extend_from_slice(&[0x11u8; 32]); // classical_shared
        empty_ct.extend_from_slice(&[0x22u8; 32]); // pqc_shared
        empty_ct.push(0); // kem_ciphertext len = 0
        empty_ct.push(3); // domain_label len = 3
        empty_ct.extend_from_slice(b"dom");
        fuzz_pqc_kdf(&empty_ct);

        // 3) مدخل صالح بالكامل لكلا معرّفي SuiteId مع مفاتيح مبادر/مستجيب مختلفة ومتساوية
        for suite_bit in [0u8, 1u8] {
            for equal_roles in [false, true] {
                let mut valid = vec![suite_bit];
                valid.extend_from_slice(&[0x11u8; 32]); // classical_shared
                valid.extend_from_slice(&[0x22u8; 32]); // pqc_shared
                valid.push(8); // kem_ciphertext len = 8
                valid.extend_from_slice(b"mlkem-ct");
                valid.push(6); // domain_label len = 6
                valid.extend_from_slice(b"pqc-v1");
                valid.push(4); // info len = 4
                valid.extend_from_slice(b"info");
                valid.push(33); // raw_sec1_candidate len = 33 (compressed SEC1)
                valid.push(0x02);
                valid.extend_from_slice(&[0x33u8; 32]);
                valid.extend_from_slice(&[0x44u8; 32]); // initiator_x25519
                valid.extend_from_slice(if equal_roles {
                    &[0x44u8; 32]
                } else {
                    &[0x55u8; 32]
                }); // responder_x25519
                fuzz_pqc_kdf(&valid);
            }
        }
    }

    #[test]
    fn fuzz_differential_binary_covers_elf64_phdr_and_pe_section_table_oracles() {
        let make_elf = |phnum: u16, total_len: usize| -> Vec<u8> {
            let mut elf = vec![0u8; total_len];
            elf[0..4].copy_from_slice(b"\x7fELF");
            elf[4] = 2;
            elf[5] = 1;
            elf[6] = 1;
            elf[16..18].copy_from_slice(&3u16.to_le_bytes());
            elf[18..20].copy_from_slice(&0x3Eu16.to_le_bytes());
            elf[20..24].copy_from_slice(&1u32.to_le_bytes());
            elf[32..40].copy_from_slice(&64u64.to_le_bytes());
            elf[52..54].copy_from_slice(&(binary_vm::ELF64_HEADER_LEN as u16).to_le_bytes());
            elf[54..56].copy_from_slice(&56u16.to_le_bytes());
            elf[56..58].copy_from_slice(&phnum.to_le_bytes());
            elf
        };
        let write_phdr = |buf: &mut [u8],
                          idx: usize,
                          p_type: u32,
                          p_flags: u32,
                          p_offset: u64,
                          p_vaddr: u64,
                          p_filesz: u64,
                          p_memsz: u64,
                          p_align: u64| {
            let base = 64 + idx * 56;
            buf[base..base + 4].copy_from_slice(&p_type.to_le_bytes());
            buf[base + 4..base + 8].copy_from_slice(&p_flags.to_le_bytes());
            buf[base + 8..base + 16].copy_from_slice(&p_offset.to_le_bytes());
            buf[base + 16..base + 24].copy_from_slice(&p_vaddr.to_le_bytes());
            buf[base + 32..base + 40].copy_from_slice(&p_filesz.to_le_bytes());
            buf[base + 40..base + 48].copy_from_slice(&p_memsz.to_le_bytes());
            buf[base + 48..base + 56].copy_from_slice(&p_align.to_le_bytes());
        };

        // 1) ELF64 صالحة تتضمن PT_LOAD بحجم p_memsz == 0 (تُتجاهل في فحص تداخل الصفحات)
        let mut valid_with_zero_memsz = make_elf(2, 0x2000);
        write_phdr(
            &mut valid_with_zero_memsz,
            0,
            binary_vm::PT_LOAD,
            binary_vm::PF_R | binary_vm::PF_X,
            0x1000,
            0x40_1000,
            64,
            64,
            0x1000,
        );
        write_phdr(
            &mut valid_with_zero_memsz,
            1,
            binary_vm::PT_LOAD,
            binary_vm::PF_R | binary_vm::PF_W,
            0x1000,
            0x40_1000,
            0,
            0,
            0x1000,
        );
        let hdr = binary_vm::parse_elf64_header(&valid_with_zero_memsz).unwrap();
        assert!(binary_vm::parse_elf64_program_headers(&valid_with_zero_memsz, &hdr).is_ok());
        fuzz_differential_binary(&valid_with_zero_memsz);

        // 2) ELF64 غير محاذية على صفحة 4 KiB (حتى عند p_align == 0)
        let mut misaligned_page = make_elf(1, 0x2000);
        write_phdr(
            &mut misaligned_page,
            0,
            binary_vm::PT_LOAD,
            binary_vm::PF_R | binary_vm::PF_X,
            0x1004,
            0x40_1000,
            64,
            64,
            0,
        );
        let hdr = binary_vm::parse_elf64_header(&misaligned_page).unwrap();
        assert!(matches!(
            binary_vm::parse_elf64_program_headers(&misaligned_page, &hdr),
            Err(binary_vm::PhdrError::InvalidLoadAlignment { .. })
        ));
        fuzz_differential_binary(&misaligned_page);

        // 3) ELF64 بـ p_align ليست قوة للعدد 2
        let mut non_pow2_align = make_elf(1, 0x2000);
        write_phdr(
            &mut non_pow2_align,
            0,
            binary_vm::PT_LOAD,
            binary_vm::PF_R | binary_vm::PF_X,
            0x1000,
            0x40_1000,
            64,
            64,
            0x3000,
        );
        let hdr = binary_vm::parse_elf64_header(&non_pow2_align).unwrap();
        assert!(matches!(
            binary_vm::parse_elf64_program_headers(&non_pow2_align, &hdr),
            Err(binary_vm::PhdrError::InvalidLoadAlignment { .. })
        ));
        fuzz_differential_binary(&non_pow2_align);

        // 4) ELF64 بانتهاك W^X (PF_W | PF_X) على PT_LOAD
        let mut rwx_load = make_elf(1, 0x2000);
        write_phdr(
            &mut rwx_load,
            0,
            binary_vm::PT_LOAD,
            binary_vm::PF_R | binary_vm::PF_W | binary_vm::PF_X,
            0x1000,
            0x40_1000,
            64,
            64,
            0x1000,
        );
        let hdr = binary_vm::parse_elf64_header(&rwx_load).unwrap();
        assert!(matches!(
            binary_vm::parse_elf64_program_headers(&rwx_load, &hdr),
            Err(binary_vm::PhdrError::WritableExecutableSegment { .. })
        ));
        fuzz_differential_binary(&rwx_load);

        // 5) PE/COFF بجدول مقاطع صالح (0 مقاطع ومقطعين مع OptionalHeader) وجدول مبتور
        let make_pe = |num_sections: u16, opt_len: u16, total_len: usize| -> Vec<u8> {
            let mut pe = vec![0u8; total_len];
            pe[0..2].copy_from_slice(b"MZ");
            pe[60..64].copy_from_slice(&80u32.to_le_bytes());
            pe[80..84].copy_from_slice(b"PE\0\0");
            pe[84..86].copy_from_slice(&0x8664u16.to_le_bytes());
            pe[86..88].copy_from_slice(&num_sections.to_le_bytes());
            pe[100..102].copy_from_slice(&opt_len.to_le_bytes());
            pe
        };

        // headers_end = 80 + 4 + 20 + 112 = 216; 2 sections = 80 bytes -> 296 bytes
        let valid_pe_sections = make_pe(2, 112, 296);
        let coff = binary_vm::parse_pe_coff_header(&valid_pe_sections).unwrap();
        assert_eq!(coff.section_table(&valid_pe_sections).unwrap().len(), 80);
        fuzz_differential_binary(&valid_pe_sections);

        // جدول مقاطع مبتور ببايت واحد
        let truncated_pe_sections = &valid_pe_sections[..295];
        assert_eq!(
            coff.section_table(truncated_pe_sections),
            Err(binary_vm::BinaryParseError::OutOfBounds)
        );
        fuzz_differential_binary(truncated_pe_sections);

        // 0 مقاطع مع OptionalHeader مكتمل ومع OptionalHeader مبتور
        let zero_sec_ok = make_pe(0, 112, 216);
        let coff_zero = binary_vm::parse_pe_coff_header(&zero_sec_ok).unwrap();
        assert_eq!(coff_zero.section_table(&zero_sec_ok), Ok(&[][..]));
        fuzz_differential_binary(&zero_sec_ok);
        fuzz_differential_binary(&zero_sec_ok[..200]);
    }

    #[test]
    fn fuzz_differential_and_parse_binary_enforce_zero_shnum_shstrndx() {
        let mut zero_shnum_elf = vec![0u8; binary_vm::ELF64_HEADER_LEN];
        zero_shnum_elf[0..4].copy_from_slice(b"\x7fELF");
        zero_shnum_elf[4] = 2; // ELFCLASS64
        zero_shnum_elf[5] = 1; // Little-Endian
        zero_shnum_elf[6] = 1; // EI_VERSION = 1
        zero_shnum_elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        zero_shnum_elf[18..20].copy_from_slice(&0x3Eu16.to_le_bytes()); // x86_64
        zero_shnum_elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version = 1
        zero_shnum_elf[52..54].copy_from_slice(&(binary_vm::ELF64_HEADER_LEN as u16).to_le_bytes());
        // e_shnum = 0, e_shstrndx = 0 (SHN_UNDEF)
        assert!(binary_vm::parse_elf64_header(&zero_shnum_elf).is_ok());
        fuzz_differential_binary(&zero_shnum_elf);
        fuzz_parse_binary(&zero_shnum_elf);

        for invalid_shstrndx in [1u16, 0xFFFFu16] {
            let mut bad_elf = zero_shnum_elf.clone();
            bad_elf[62..64].copy_from_slice(&invalid_shstrndx.to_le_bytes());
            assert_eq!(
                binary_vm::parse_elf64_header(&bad_elf),
                Err(binary_vm::BinaryParseError::InvalidSectionStringIndex {
                    shstrndx: invalid_shstrndx,
                    shnum: 0,
                })
            );
            fuzz_differential_binary(&bad_elf);
            fuzz_parse_binary(&bad_elf);
        }
    }
}
