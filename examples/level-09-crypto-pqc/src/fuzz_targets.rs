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
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::{Cursor, ErrorKind};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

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
        let flags = u.arbitrary::<u8>()? & framing::ALLOWED_FLAGS_MASK;
        let max_len = u.len().min(usize::from(MAX_PAYLOAD));
        let len = u.int_in_range(0..=max_len)?;
        let payload = u.bytes(len)?;
        Ok(Self { flags, payload })
    }
}

/// هدف اختبار عشوائي يستخدم التنفيذ اليدوي لـ `Arbitrary<'a>` للتحقق من ثبات جولة الترميز والتحليل
/// (`encode_frame` -> `parse_frame`) ورفض بتّات الأعلام المحجوزة دون أي تخصيصات غير محدودة أو `panic!`.
pub fn fuzz_bounded_frame_spec(data: &[u8]) {
    let mut u = Unstructured::new(data);
    if let Ok(spec) = BoundedFrameSpec::arbitrary(&mut u) {
        assert_eq!(spec.flags & !framing::ALLOWED_FLAGS_MASK, 0);
        assert!(spec.payload.len() <= usize::from(MAX_PAYLOAD));
        let wire = framing::encode_frame(framing::PROTOCOL_VERSION, spec.flags, spec.payload)
            .expect("BoundedFrameSpec always obeys PROTOCOL_VERSION, flags mask, and MAX_PAYLOAD");
        let (decoded, tail) = framing::parse_frame(&wire).expect("encoded frame must roundtrip");
        assert!(tail.is_empty());
        assert_eq!(decoded.flags, spec.flags);
        assert_eq!(decoded.payload, spec.payload);

        let reserved_flags = spec.flags | !framing::ALLOWED_FLAGS_MASK;
        assert_eq!(
            framing::encode_frame(framing::PROTOCOL_VERSION, reserved_flags, spec.payload),
            Err(framing::ParseError::InvalidFlags(reserved_flags))
        );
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
        // خاصية ثابتة: أي إطار ناجح يجب أن يحترم سقف الحمولة والإصدار وقناع الأعلام دائمًا
        assert_eq!(frame.version, framing::PROTOCOL_VERSION);
        assert_eq!(frame.flags & !framing::ALLOWED_FLAGS_MASK, 0);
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

fn drive_frame_decoder_chunk(decoder: &mut framing::FrameDecoder, chunk: &[u8]) {
    let was_poisoned = decoder.is_poisoned();
    let push_res = decoder.push(chunk);
    if was_poisoned {
        assert_eq!(push_res, Err(framing::DecodeError::Poisoned));
        assert!(!decoder.is_idle());
        assert_eq!(decoder.buffered_len(), 0);
        assert_eq!(decoder.next_frame(), Err(framing::DecodeError::Poisoned));
        return;
    }
    assert!(decoder.buffered_len() <= decoder.max_buf());
    loop {
        match decoder.next_frame() {
            Ok(Some(frame)) => {
                assert_eq!(frame.version, framing::PROTOCOL_VERSION);
                assert_eq!(frame.flags & !framing::ALLOWED_FLAGS_MASK, 0);
                assert!(frame.payload.len() <= usize::from(MAX_PAYLOAD));
            }
            Ok(None) => break,
            Err(_) => {
                assert!(decoder.is_poisoned());
                assert!(!decoder.is_idle());
                assert_eq!(decoder.buffered_len(), 0);
                assert_eq!(decoder.next_frame(), Err(framing::DecodeError::Poisoned));
                assert_eq!(decoder.push(&[0x01]), Err(framing::DecodeError::Poisoned));
                break;
            }
        }
        assert!(decoder.buffered_len() <= decoder.max_buf());
    }
    assert!(decoder.buffered_len() <= decoder.max_buf());
}

fn finish_frame_decoder_and_check(decoder: &mut framing::FrameDecoder) {
    if decoder.is_poisoned() {
        assert!(!decoder.is_idle());
        assert_eq!(decoder.finish(), Err(framing::DecodeError::Poisoned));
        assert!(decoder.is_poisoned());
    } else if decoder.is_idle() {
        assert_eq!(decoder.finish(), Ok(()));
        assert!(decoder.is_idle());
        assert!(!decoder.is_poisoned());
    } else {
        assert_eq!(decoder.finish(), Err(framing::DecodeError::Truncated));
        assert!(decoder.is_poisoned());
        assert!(!decoder.is_idle());
        assert_eq!(decoder.finish(), Err(framing::DecodeError::Poisoned));
    }
    assert_eq!(decoder.buffered_len(), 0);
}

/// دالة هدف Fuzzing متدفّقة لآلة الحالة [`framing::FrameDecoder`] بدفعات ذات أحجام عشوائية
/// تتحقق من ثبات `buffered_len() <= max_buf()` وحدود `version` و `ALLOWED_FLAGS_MASK`
/// و `MAX_PAYLOAD` وسلوك الإغلاق الآمن في الحالة الطرفية `Poisoned`.
pub fn fuzz_frame_decoder(data: &[u8]) {
    let mut decoder = framing::FrameDecoder::new();
    let mut offset = 0usize;
    let mut step = 1usize;
    while offset < data.len() {
        let end = (offset + step).min(data.len());
        drive_frame_decoder_chunk(&mut decoder, &data[offset..end]);
        offset = end;
        step = (step % 7) + 1;
    }
    finish_frame_decoder_and_check(&mut decoder);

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
            drive_frame_decoder_chunk(&mut structured, chunk);
        }
        finish_frame_decoder_and_check(&mut structured);
    }
}

/// دالة هدف Fuzzing لقارئي الإطارات المحدودين بالتدفّق ([`framing::read_bounded_frame`]
/// و [`framing::read_bounded_frame_with_deadline`]) فوق `std::io::Cursor` دون أي `thread::sleep`.
///
/// تتحقق من ثبات سقف `MAX_FRAME_LEN` وصحة `framing::parse_frame(&buf)` وقناع `ALLOWED_FLAGS_MASK` عند النجاح،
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
            assert_eq!(frame.flags & !framing::ALLOWED_FLAGS_MASK, 0);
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
            assert_eq!(frame.flags & !framing::ALLOWED_FLAGS_MASK, 0);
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
/// و [`pqc::MlKem768Ciphertext::try_from_bytes`] و [`pqc::SecP256r1PublicKey::try_from_sec1_bytes`])
/// عبر مدخلات `Unstructured` محدودة السقف.
///
/// تتحقق من أخطاء `EmptyDomainLabel` و `InvalidCiphertextLength` و `InvalidSecP256r1PublicKey`
/// الدقيقة، ومن الحتمية عبر `aead::constant_time_eq`، ومن فصل المجموعات (`SuiteId`) وربط الأدوار
/// عند المدخلات الصالحة ذات النص المغلّف القياسي (`1088` بايت).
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

    // فحص ثوابت طول النص المغلّف لـ ML-KEM-768 (1088 بايت بالضبط) على مدخلات عشوائية غير موثوقة.
    match pqc::MlKem768Ciphertext::try_from_bytes(kem_ciphertext) {
        Ok(ct) => {
            assert_eq!(kem_ciphertext.len(), pqc::ML_KEM_768_CIPHERTEXT_LEN);
            assert_eq!(ct.as_bytes().as_slice(), kem_ciphertext);
        }
        Err(err) => {
            assert_ne!(kem_ciphertext.len(), pqc::ML_KEM_768_CIPHERTEXT_LEN);
            assert_eq!(
                err,
                pqc::PqcError::InvalidCiphertextLength {
                    expected: pqc::ML_KEM_768_CIPHERTEXT_LEN,
                    actual: kem_ciphertext.len(),
                }
            );
        }
    }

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

    // التحقق من رفض الطول غير القياسي أو التسمية الفارغة أو السرّ الصفري لـ X25519 في derive_hybrid_session_key.
    let zero_32 = [0u8; 32];
    let raw_hkdf_res = pqc::derive_hybrid_session_key(
        suite,
        &classical_shared,
        &pqc_shared,
        kem_ciphertext,
        domain_label,
        info,
    );
    if domain_label.is_empty() {
        assert_eq!(raw_hkdf_res.unwrap_err(), pqc::PqcError::EmptyDomainLabel);
    } else if suite == pqc::SuiteId::X25519MlKem768 && classical_shared == zero_32 {
        assert_eq!(raw_hkdf_res.unwrap_err(), pqc::PqcError::AllZeroX25519Input);
    } else if kem_ciphertext.len() != pqc::ML_KEM_768_CIPHERTEXT_LEN {
        assert_eq!(
            raw_hkdf_res.unwrap_err(),
            pqc::PqcError::InvalidCiphertextLength {
                expected: pqc::ML_KEM_768_CIPHERTEXT_LEN,
                actual: kem_ciphertext.len(),
            }
        );
    } else {
        assert!(raw_hkdf_res.is_ok());
    }

    // التحقق من رفض الطول غير القياسي أو السياق الفارغ في combine_hybrid_sha256 على الشريحة الخام.
    let raw_sha_res = pqc::combine_hybrid_sha256(
        suite,
        &classical_shared,
        &pqc_shared,
        kem_ciphertext,
        domain_label,
    );
    if domain_label.is_empty() {
        assert_eq!(raw_sha_res.unwrap_err(), pqc::PqcError::EmptyDomainLabel);
    } else if kem_ciphertext.len() != pqc::ML_KEM_768_CIPHERTEXT_LEN {
        assert_eq!(
            raw_sha_res.unwrap_err(),
            pqc::PqcError::InvalidCiphertextLength {
                expected: pqc::ML_KEM_768_CIPHERTEXT_LEN,
                actual: kem_ciphertext.len(),
            }
        );
    } else {
        assert!(raw_sha_res.is_ok());
    }

    // بناء نص مغلّف صالح بطول 1088 بايت لتمرين مسارات الاشتقاق الحقيقية دائمًا.
    let mut valid_kem_ct = [0u8; pqc::ML_KEM_768_CIPHERTEXT_LEN];
    if kem_ciphertext.len() == pqc::ML_KEM_768_CIPHERTEXT_LEN {
        valid_kem_ct.copy_from_slice(kem_ciphertext);
    } else {
        for (idx, dst) in valid_kem_ct.iter_mut().enumerate() {
            *dst = kem_ciphertext
                .get(idx)
                .copied()
                .unwrap_or_else(|| classical_shared[idx % 32] ^ pqc_shared[(idx + 7) % 32]);
        }
    }
    let typed_kem_ct = pqc::MlKem768Ciphertext::from_array(&valid_kem_ct);

    let hkdf_res = pqc::derive_hybrid_session_key(
        suite,
        &classical_shared,
        &pqc_shared,
        &valid_kem_ct,
        domain_label,
        info,
    );
    let raw_hkdf_pair = if domain_label.is_empty() {
        assert_eq!(hkdf_res.unwrap_err(), pqc::PqcError::EmptyDomainLabel);
        None
    } else if suite == pqc::SuiteId::X25519MlKem768 && classical_shared == zero_32 {
        assert_eq!(hkdf_res.unwrap_err(), pqc::PqcError::AllZeroX25519Input);
        None
    } else {
        let key1 = hkdf_res.expect("valid 1088-byte HKDF inputs must derive a hybrid session key");
        let key2 = pqc::derive_hybrid_session_key(
            suite,
            &classical_shared,
            &pqc_shared,
            &valid_kem_ct,
            domain_label,
            info,
        )
        .expect("repeated HKDF derivation must succeed");
        assert!(aead::constant_time_eq(key1.as_bytes(), key2.as_bytes()));
        if other_suite == pqc::SuiteId::X25519MlKem768 && classical_shared == zero_32 {
            assert_eq!(
                pqc::derive_hybrid_session_key(
                    other_suite,
                    &classical_shared,
                    &pqc_shared,
                    &valid_kem_ct,
                    domain_label,
                    info,
                )
                .unwrap_err(),
                pqc::PqcError::AllZeroX25519Input
            );
            None
        } else {
            let key_other_suite = pqc::derive_hybrid_session_key(
                other_suite,
                &classical_shared,
                &pqc_shared,
                &valid_kem_ct,
                domain_label,
                info,
            )
            .expect("alternate SuiteId HKDF derivation must succeed");
            assert!(!aead::constant_time_eq(
                key1.as_bytes(),
                key_other_suite.as_bytes()
            ));
            Some(if suite_bit {
                (key1, key_other_suite)
            } else {
                (key_other_suite, key1)
            })
        }
    };

    // تمرين derive_hybrid_session_key_with_roles لكلا المتغيرَين (X25519MlKem768 و SecP256r1MlKem768).
    let initiator_x25519 = u.arbitrary::<[u8; 32]>().unwrap_or(classical_shared);
    let responder_x25519 = u.arbitrary::<[u8; 32]>().unwrap_or(pqc_shared);
    let x25519_binding = pqc::HybridKeyBinding::X25519MlKem768 {
        initiator_public: &initiator_x25519,
        responder_public: &responder_x25519,
        kem_ciphertext: typed_kem_ct,
        transcript_context: info,
    };
    assert_eq!(x25519_binding.suite_id(), pqc::SuiteId::X25519MlKem768);

    // نقاط قياسية صالحة على منحنى NIST P-256 (المولّد G و 2G) لتمرير فحص عضوية المنحنى.
    const P256_GX: [u8; 32] = [
        0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42, 0x47, 0xF8, 0xBC, 0xE6, 0xE5, 0x63, 0xA4, 0x40,
        0xF2, 0x77, 0x03, 0x7D, 0x81, 0x2D, 0xEB, 0x33, 0xA0, 0xF4, 0xA1, 0x39, 0x45, 0xD8, 0x98,
        0xC2, 0x96,
    ];
    const P256_2GX: [u8; 32] = [
        0x7C, 0xF2, 0x7B, 0x18, 0x8D, 0x03, 0x4F, 0x7E, 0x8A, 0x52, 0x38, 0x03, 0x04, 0xB5, 0x1A,
        0xC3, 0xC0, 0x89, 0x69, 0xE2, 0x77, 0xF2, 0x1B, 0x35, 0xA6, 0x0B, 0x48, 0xFC, 0x47, 0x66,
        0x99, 0x78,
    ];
    const P256_2GY: [u8; 32] = [
        0x07, 0x77, 0x55, 0x10, 0xDB, 0x8E, 0xD0, 0x40, 0x29, 0x3D, 0x9A, 0xC6, 0x9F, 0x74, 0x30,
        0xDB, 0xBA, 0x7D, 0xAD, 0xE6, 0x3C, 0xE9, 0x82, 0x29, 0x9E, 0x04, 0xB7, 0x9D, 0x22, 0x78,
        0x73, 0xD1,
    ];
    let mut p256_init_buf = [0u8; 33];
    p256_init_buf[0] = if suite_bit { 0x02 } else { 0x03 };
    p256_init_buf[1..].copy_from_slice(&P256_GX);
    let mut p256_resp_buf = [0u8; 65];
    p256_resp_buf[0] = 0x04;
    p256_resp_buf[1..33].copy_from_slice(&P256_2GX);
    p256_resp_buf[33..].copy_from_slice(&P256_2GY);
    let p256_init_pk = pqc::SecP256r1PublicKey::try_from_sec1_bytes(&p256_init_buf)
        .expect("valid on-curve compressed P-256 generator must be accepted");
    let p256_resp_pk = pqc::SecP256r1PublicKey::try_from_sec1_bytes(&p256_resp_buf)
        .expect("valid on-curve uncompressed P-256 2G point must be accepted");
    let p256_binding = pqc::HybridKeyBinding::SecP256r1MlKem768 {
        initiator_public: p256_init_pk,
        responder_public: p256_resp_pk,
        kem_ciphertext: typed_kem_ct,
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
    let any_zero_x25519 =
        classical_shared == zero_32 || initiator_x25519 == zero_32 || responder_x25519 == zero_32;
    if domain_label.is_empty() {
        assert_eq!(
            role_x25519_res.unwrap_err(),
            pqc::PqcError::EmptyDomainLabel
        );
        assert_eq!(role_p256_res.unwrap_err(), pqc::PqcError::EmptyDomainLabel);
    } else {
        let kp1 = role_p256_res.expect("valid SecP256r1 role-pinned derivation must succeed");
        let kp2 = pqc::derive_hybrid_session_key_with_roles(
            &classical_shared,
            &pqc_shared,
            domain_label,
            p256_binding,
        )
        .expect("repeated SecP256r1 role-pinned derivation must succeed");
        assert!(aead::constant_time_eq(kp1.as_bytes(), kp2.as_bytes()));
        if let Some((_, ref raw_p256)) = raw_hkdf_pair {
            assert!(!aead::constant_time_eq(kp1.as_bytes(), raw_p256.as_bytes()));
        }

        if any_zero_x25519 {
            assert_eq!(
                role_x25519_res.unwrap_err(),
                pqc::PqcError::AllZeroX25519Input
            );
        } else {
            let kx1 = role_x25519_res.expect("valid X25519 role-pinned derivation must succeed");
            let kx2 = pqc::derive_hybrid_session_key_with_roles(
                &classical_shared,
                &pqc_shared,
                domain_label,
                x25519_binding,
            )
            .expect("repeated X25519 role-pinned derivation must succeed");
            assert!(aead::constant_time_eq(kx1.as_bytes(), kx2.as_bytes()));
            assert!(!aead::constant_time_eq(kx1.as_bytes(), kp1.as_bytes()));
            if let Some((ref raw_x25519, _)) = raw_hkdf_pair {
                assert!(!aead::constant_time_eq(
                    kx1.as_bytes(),
                    raw_x25519.as_bytes()
                ));
            }
            if initiator_x25519 != responder_x25519 {
                let kx_swapped = pqc::derive_hybrid_session_key_with_roles(
                    &classical_shared,
                    &pqc_shared,
                    domain_label,
                    pqc::HybridKeyBinding::X25519MlKem768 {
                        initiator_public: &responder_x25519,
                        responder_public: &initiator_x25519,
                        kem_ciphertext: typed_kem_ct,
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
    }

    let sha_res = pqc::combine_hybrid_sha256(
        suite,
        &classical_shared,
        &pqc_shared,
        &valid_kem_ct,
        domain_label,
    );
    if domain_label.is_empty() {
        assert_eq!(sha_res.unwrap_err(), pqc::PqcError::EmptyDomainLabel);
    } else {
        let sha1 = sha_res.expect("valid 1088-byte SHA-256 combiner inputs must derive a key");
        let sha2 = pqc::combine_hybrid_sha256(
            suite,
            &classical_shared,
            &pqc_shared,
            &valid_kem_ct,
            domain_label,
        )
        .expect("repeated SHA-256 hybrid derivation must succeed");
        let sha_other_suite = pqc::combine_hybrid_sha256(
            other_suite,
            &classical_shared,
            &pqc_shared,
            &valid_kem_ct,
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
    // والوصول مباشرةً إلى تحليل JwtClaims و deserialize_non_null_u64 وفحوصات jku/x5u و kid
    // والسياسة الزمنية (بما في ذلك iat: None و max_token_age_secs: None و with_separate_leeways).
    let mut structured_jws_outcome = None;
    let mut u_jws = Unstructured::new(data);
    if let (
        Ok(alg_sel),
        Ok(kid_sel),
        Ok(typ_sel),
        Ok(jku_sel),
        Ok(x5u_sel),
        Ok(crit_sel),
        Ok(expected_typ_sel),
        Ok(pin_kid),
        Ok(allow_jku_hosts),
        Ok(now_unix),
        Ok(leeway_in_bounds),
        Ok(raw_leeway),
        Ok(use_separate_leeways),
        Ok(iat_leeway_in_bounds),
        Ok(raw_iat_leeway),
        Ok(has_max_age),
        Ok(max_age_in_bounds),
        Ok(raw_max_age),
        Ok(use_structured_claims),
    ) = (
        u_jws.arbitrary::<u8>(),
        u_jws.arbitrary::<u8>(),
        u_jws.arbitrary::<u8>(),
        u_jws.arbitrary::<u8>(),
        u_jws.arbitrary::<u8>(),
        u_jws.arbitrary::<u8>(),
        u_jws.arbitrary::<u8>(),
        u_jws.arbitrary::<bool>(),
        u_jws.arbitrary::<bool>(),
        u_jws.arbitrary::<u64>(),
        u_jws.arbitrary::<bool>(),
        u_jws.arbitrary::<u64>(),
        u_jws.arbitrary::<bool>(),
        u_jws.arbitrary::<bool>(),
        u_jws.arbitrary::<u64>(),
        u_jws.arbitrary::<bool>(),
        u_jws.arbitrary::<bool>(),
        u_jws.arbitrary::<u64>(),
        u_jws.arbitrary::<bool>(),
    ) {
        let alg = match alg_sel % 4 {
            0 | 1 => "HS256".to_string(),
            2 => "none".to_string(),
            _ => take_bounded_string(&mut u_jws, 16).unwrap_or_default(),
        };
        let kid = match kid_sel % 5 {
            0 => None,
            1 | 2 => Some(PINNED_KID.to_string()),
            3 => Some("../../etc/passwd".to_string()),
            _ => Some(take_bounded_string(&mut u_jws, 32).unwrap_or_default()),
        };
        let typ = match typ_sel % 4 {
            0 => None,
            1 => Some("at+jwt".to_string()),
            2 => Some("JWT".to_string()),
            _ => Some(take_bounded_string(&mut u_jws, 24).unwrap_or_default()),
        };
        let jku = match jku_sel % 8 {
            0..=2 => None,
            3 => Some("https://auth.example.com/jwks.json".to_string()),
            4 => Some("https://[2001:db8::1]:8443/jwks.json".to_string()),
            5 => Some("https://169.254.169.254/latest/meta-data/".to_string()),
            6 => Some("http://auth.example.com/jwks.json".to_string()),
            _ => Some(take_bounded_string(&mut u_jws, 64).unwrap_or_default()),
        };
        let x5u = match x5u_sel % 7 {
            0..=2 => None,
            3 => Some("https://auth.example.com:8443/cert.pem".to_string()),
            4 => Some("https://[2001:db8::1]/cert.pem".to_string()),
            5 => Some("https://evil.example/cert.pem".to_string()),
            _ => Some(take_bounded_string(&mut u_jws, 64).unwrap_or_default()),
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
        let iat_leeway_secs = if iat_leeway_in_bounds {
            raw_iat_leeway % (tokens::DEFAULT_JWT_MAX_LEEWAY_SECS + 1)
        } else {
            raw_iat_leeway
        };
        let max_token_age_secs = if has_max_age {
            Some(if max_age_in_bounds {
                raw_max_age % (tokens::DEFAULT_JWT_MAX_TOKEN_AGE_SECS + 1)
            } else {
                raw_max_age
            })
        } else {
            None
        };
        let mut fuzzed_policy = tokens::JwtValidationPolicy::strict(
            policy.expected_iss,
            policy.expected_aud,
            expected_typ,
            now_unix,
            leeway_secs,
            max_token_age_secs,
        );
        if pin_kid {
            fuzzed_policy = fuzzed_policy.with_pinned_kid(PINNED_KID);
        }
        if allow_jku_hosts {
            fuzzed_policy = fuzzed_policy.with_allowed_jku_hosts(&allowed_hosts);
        }
        if use_separate_leeways {
            fuzzed_policy = fuzzed_policy.with_separate_leeways(leeway_secs, iat_leeway_secs);
        }

        let header = tokens::JwtHeader {
            alg,
            kid,
            typ,
            jku,
            x5u,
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
            let iat = if u_jws.arbitrary::<bool>().unwrap_or(true) {
                Some(u_jws.arbitrary::<u64>().unwrap_or(0))
            } else {
                None
            };
            let exp = u_jws.arbitrary::<u64>().unwrap_or(0);
            let nbf = if u_jws.arbitrary::<bool>().unwrap_or(false) {
                Some(u_jws.arbitrary::<u64>().unwrap_or(0))
            } else {
                None
            };
            let jti = if u_jws.arbitrary::<bool>().unwrap_or(false) {
                Some(take_bounded_string(&mut u_jws, 32).unwrap_or_default())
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
                jti,
            };
            serde_json::to_vec(&claims).unwrap_or_default()
        } else {
            take_bounded_bytes(&mut u_jws, 512).unwrap_or(&[]).to_vec()
        };

        if let Ok(header_json) = serde_json::to_vec(&header) {
            let header_b64 = tokens::base64url_encode(&header_json);
            let claims_b64 = tokens::base64url_encode(&claims_bytes);
            let signing_input = format!("{header_b64}.{claims_b64}");
            let mac = tokens::compute_hs256_mac(&jws_key, signing_input.as_bytes());
            let sig_b64 = tokens::base64url_encode(mac.as_slice());
            let signed_token = format!("{signing_input}.{sig_b64}");

            let outcome = tokens::verify_jws_hs256_with_typ(
                &signed_token,
                &jws_key,
                &fuzzed_policy,
                expected_typ,
            );
            if let Ok(claims) = &outcome {
                assert!(fuzzed_policy.exp_nbf_leeway_secs <= tokens::DEFAULT_JWT_MAX_LEEWAY_SECS);
                assert!(fuzzed_policy.iat_leeway_secs <= tokens::DEFAULT_JWT_MAX_LEEWAY_SECS);
                if let Some(pinned) = fuzzed_policy.pinned_kid {
                    assert_eq!(header.kid.as_deref(), Some(pinned));
                }
                if let Some(ref url) = header.jku {
                    assert!(token_primitives::is_allowed_https_url(
                        url,
                        fuzzed_policy.allowed_jku_hosts
                    ));
                }
                if let Some(ref url) = header.x5u {
                    assert!(token_primitives::is_allowed_https_url(
                        url,
                        fuzzed_policy.allowed_jku_hosts
                    ));
                }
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
                } else if let Some(max_age) = fuzzed_policy.max_token_age_secs {
                    assert!(claims.exp.saturating_sub(fuzzed_policy.now_unix) <= max_age);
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
        && let Ok(sealed) = tokens::seal_paseto_v4_local(
            &paseto_key,
            tokens::PasetoLocalOutboundNonce::try_from_writer(|out| {
                out.copy_from_slice(&nonce);
                Ok::<(), std::convert::Infallible>(())
            })
            .expect("infallible nonce writer"),
            plaintext,
            footer,
            implicit_assertion,
        )
    {
        let (opened_pt, opened_footer) =
            tokens::open_paseto_v4_local(&paseto_key, sealed.as_str(), implicit_assertion)
                .expect("sealed PASETO v4.local token must open with matching assertion");
        assert_eq!(opened_pt.as_slice(), plaintext);
        assert_eq!(opened_footer.as_slice(), footer);

        let mut tampered_assertion = implicit_assertion.to_vec();
        tampered_assertion.push(0xFF);
        assert_eq!(
            tokens::open_paseto_v4_local(&paseto_key, sealed.as_str(), &tampered_assertion)
                .unwrap_err(),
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

/// دالة هدف Fuzzing لفك التشفير المصادَق `AES-256-GCM` ([`aead::open_aes_256_gcm`] و[`aead::AeadSession`])
/// على مدخلات خام ومهيكَلة عبر `Unstructured` مع التحقق من ثبات جولة التشفير عند أي فك ناجح.
pub fn fuzz_aead_open(data: &[u8]) {
    let fixed_key = aead::SecretKey::new([0x42u8; 32]);
    let fixed_nonce_bytes = [0x01u8; 12];
    let fixed_inbound = aead::AesGcmInboundNonce::from_bytes(fixed_nonce_bytes);

    if let Ok(pt) = aead::open_aes_256_gcm(&fixed_key, &fixed_inbound, b"", data) {
        let mut session =
            aead::AeadSession::new(aead::SecretKey::new([0x42u8; 32]), fixed_nonce_bytes);
        let (re_sealed, seq) = session
            .seal(b"", pt.as_slice())
            .expect("decrypted AES-256-GCM plaintext must re-seal");
        assert_eq!(seq, 0);
        assert_eq!(re_sealed.as_slice(), data);
    }
    let _ = aead::open_aes_256_gcm(&fixed_key, &fixed_inbound, data, data);

    let mut u = Unstructured::new(data);
    if let (Ok(key_bytes), Ok(nonce_bytes)) = (u.arbitrary::<[u8; 32]>(), u.arbitrary::<[u8; 12]>())
    {
        let remaining = u.len();
        if let Ok(aad_len) = u.int_in_range(0..=remaining)
            && let Ok(aad) = u.bytes(aad_len)
        {
            let ct_len = u.len();
            if let Ok(ciphertext) = u.bytes(ct_len) {
                let key = aead::SecretKey::new(key_bytes);
                let inbound = aead::AesGcmInboundNonce::from_bytes(nonce_bytes);
                if let Ok(pt) = aead::open_aes_256_gcm(&key, &inbound, aad, ciphertext) {
                    let mut session = aead::AeadSession::new(key, nonce_bytes);
                    let (re_sealed, seq) = session
                        .seal(aad, pt.as_slice())
                        .expect("decrypted AES-256-GCM plaintext must re-seal");
                    assert_eq!(seq, 0);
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

    let valid_shstrndx = hdr.e_shstrndx == 0
        || (hdr.e_shnum == 0 && hdr.e_shstrndx == 0xFFFF)
        || hdr.e_shstrndx < hdr.e_shnum;
    if !valid_shstrndx {
        return None;
    }

    if hdr.e_phnum > 0 {
        if hdr.e_phoff < binary_vm::ELF64_HEADER_LEN as u64 || hdr.e_phentsize != 56 {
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
    if hdr.e_phoff < binary_vm::ELF64_HEADER_LEN as u64 || hdr.e_phentsize != 56 {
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

/// محلّل مرجعي مبسّط لجدول ترويسات المقاطع `ELF64` (`Section Header Table`) للاختبار التفاضلي (`Differential Oracle`).
fn elf64_section_table_oracle<'a>(raw: &'a [u8], hdr: &binary_vm::Elf64Header) -> Option<&'a [u8]> {
    if hdr.e_shnum == 0 {
        return Some(&[]);
    }
    if hdr.e_shoff < binary_vm::ELF64_HEADER_LEN as u64
        || hdr.e_shentsize < binary_vm::ELF64_SHDR_MIN_SIZE
    {
        return None;
    }
    let table_bytes = u64::from(hdr.e_shnum).checked_mul(u64::from(hdr.e_shentsize))?;
    let start = usize::try_from(hdr.e_shoff).ok()?;
    let len = usize::try_from(table_bytes).ok()?;
    let end = start.checked_add(len)?;
    raw.get(start..end)
}

/// محلّل مرجعي مبسّط لصيغة الترويسة الاختيارية `PE` (`PE32` / `PE32+`) للاختبار التفاضلي (`Differential Oracle`).
fn pe_optional_header_format_oracle(
    raw: &[u8],
    coff: &binary_vm::PeCoffHeader,
) -> Option<binary_vm::PeFormat> {
    if coff.pe_offset < binary_vm::PE_DOS_HEADER_MIN_LEN {
        return None;
    }
    let opt_start = coff
        .pe_offset
        .checked_add(4)?
        .checked_add(binary_vm::PE_COFF_HEADER_LEN)?;
    let opt_len = usize::from(coff.size_of_optional_header);
    if opt_len < 2 {
        return None;
    }
    let opt_end = opt_start.checked_add(opt_len)?;
    let opt = raw.get(opt_start..opt_end)?;
    let magic = u16::from_le_bytes([opt[0], opt[1]]);
    match magic {
        binary_vm::PE32_OPTIONAL_MAGIC if opt_len >= binary_vm::PE32_OPTIONAL_HEADER_MIN_LEN => {
            Some(binary_vm::PeFormat::Pe32)
        }
        binary_vm::PE32_PLUS_OPTIONAL_MAGIC
            if opt_len >= binary_vm::PE32_PLUS_OPTIONAL_HEADER_MIN_LEN =>
        {
            Some(binary_vm::PeFormat::Pe32Plus)
        }
        _ => None,
    }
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

/// محلّل مرجعي مستقل لمداخل `IMAGE_SECTION_HEADER` (40 بايت) في `PE/COFF` للاختبار التفاضلي:
/// يتحقق من حدود البيانات الخام في الملف ويرفض أي مقطع يحمل `W^X` (`0xA000_0000`).
fn pe_section_headers_oracle(
    raw: &[u8],
    coff: &binary_vm::PeCoffHeader,
) -> Option<Vec<binary_vm::PeSectionHeader>> {
    const PE_SCN_WX: u32 = 0x8000_0000 | 0x2000_0000;
    let table = pe_section_table_oracle(raw, coff)?;
    if coff.number_of_sections == 0 {
        return Some(Vec::new());
    }
    let (entries, _) = table.as_chunks::<40>();
    let mut out = Vec::with_capacity(usize::from(coff.number_of_sections));
    for entry in entries {
        let name: [u8; 8] = entry[0..8].try_into().ok()?;
        let virtual_size = u32::from_le_bytes([entry[8], entry[9], entry[10], entry[11]]);
        let virtual_address = u32::from_le_bytes([entry[12], entry[13], entry[14], entry[15]]);
        let size_of_raw_data = u32::from_le_bytes([entry[16], entry[17], entry[18], entry[19]]);
        let pointer_to_raw_data = u32::from_le_bytes([entry[20], entry[21], entry[22], entry[23]]);
        let characteristics = u32::from_le_bytes([entry[36], entry[37], entry[38], entry[39]]);

        if (characteristics & PE_SCN_WX) == PE_SCN_WX {
            return None;
        }
        if size_of_raw_data > 0 {
            let start = usize::try_from(pointer_to_raw_data).ok()?;
            let len = usize::try_from(size_of_raw_data).ok()?;
            let end = start.checked_add(len)?;
            raw.get(start..end)?;
        }
        out.push(binary_vm::PeSectionHeader {
            name,
            virtual_size,
            virtual_address,
            size_of_raw_data,
            pointer_to_raw_data,
            characteristics,
        });
    }
    Some(out)
}

/// هدف اختبار تفاضلي (`Differential Fuzzing`) يقارن محلّلات `ELF64` و `PE/COFF`
/// (بما في ذلك جداول `Program Headers` و `Section Table` ومداخل مقاطع `PE` وصيغة `OptionalHeader`)
/// بالمحلّلات المرجعية المستقلة لاكتشاف أي خطأ منطقي صامت بلا `panic!`.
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
        assert_eq!(
            hdr.section_table(data).ok(),
            elf64_section_table_oracle(data, &hdr),
            "ELF64 section table differential mismatch"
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
            coff.optional_header_format(data).ok(),
            pe_optional_header_format_oracle(data, &coff),
            "PE/COFF optional header format differential mismatch"
        );
        assert_eq!(
            coff.section_table(data).ok(),
            pe_section_table_oracle(data, &coff),
            "PE/COFF section table differential mismatch"
        );
        assert_eq!(
            binary_vm::parse_pe_section_headers(data, &coff).ok(),
            pe_section_headers_oracle(data, &coff),
            "PE/COFF section headers differential mismatch"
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
            assert_eq!(hdr.e_phentsize, 56);
        }
        assert!(
            hdr.e_shstrndx == 0
                || (hdr.e_shnum == 0 && hdr.e_shstrndx == binary_vm::SHN_XINDEX)
                || hdr.e_shstrndx < hdr.e_shnum
        );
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
        if let Ok(sec_table) = hdr.section_table(data) {
            assert_eq!(
                sec_table.len(),
                usize::from(hdr.e_shnum) * usize::from(hdr.e_shentsize)
            );
            if hdr.e_shnum > 0 {
                assert!(hdr.e_shoff >= binary_vm::ELF64_HEADER_LEN as u64);
                assert!(hdr.e_shentsize >= binary_vm::ELF64_SHDR_MIN_SIZE);
            }
        }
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
        if let Ok(fmt) = coff.optional_header_format(data) {
            let opt_len = usize::from(coff.size_of_optional_header);
            match fmt {
                binary_vm::PeFormat::Pe32 => {
                    assert!(opt_len >= binary_vm::PE32_OPTIONAL_HEADER_MIN_LEN);
                }
                binary_vm::PeFormat::Pe32Plus => {
                    assert!(opt_len >= binary_vm::PE32_PLUS_OPTIONAL_HEADER_MIN_LEN);
                }
            }
        }
        if let Ok(sec_table) = coff.section_table(data) {
            assert_eq!(
                sec_table.len(),
                usize::from(coff.number_of_sections) * binary_vm::PE_SECTION_HEADER_LEN
            );
        }
        if let Ok(sections) = binary_vm::parse_pe_section_headers(data, &coff) {
            assert_eq!(sections.len(), usize::from(coff.number_of_sections));
            assert!(sections.iter().all(|s| !s.is_rwx()));
        }
    }
    fuzz_differential_binary(data);
}

/// دالة هدف Fuzzing لمولّد الـ `Nonce` الحتمي الرتيب ([`aead::NonceSequence`]):
/// تتحقق من رتابة أرقام التسلسل وتفرّد كل `Nonce` ومطابقة [`aead::derive_nonce`]
/// وسقف إعادة توليد المفتاح ([`aead::AeadError::RekeyRequired`]) ورفض فيضان العداد
/// ([`aead::AeadError::NonceOverflow`]).
pub fn fuzz_nonce_sequence(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(static_iv) = u.arbitrary::<[u8; 12]>() else {
        return;
    };
    let Ok(mode) = u.arbitrary::<u8>() else {
        return;
    };
    let steps = usize::from(u.arbitrary::<u8>().unwrap_or(8) % 48);

    let (mut seq_gen, mut expected_next_seq) = match mode % 3 {
        0 => {
            let limit = u64::from(u.arbitrary::<u8>().unwrap_or(4) % 32);
            (aead::NonceSequence::with_limit(static_iv, limit), Some(0))
        }
        #[cfg(any(test, feature = "test-vectors"))]
        1 => {
            let back = u64::from(u.arbitrary::<u8>().unwrap_or(2) % 16);
            let start = u64::MAX.saturating_sub(back);
            (
                aead::NonceSequence::starting_at(static_iv, start),
                Some(start),
            )
        }
        #[cfg(any(test, feature = "test-vectors"))]
        _ => {
            let start = u.arbitrary::<u64>().unwrap_or(0);
            (
                aead::NonceSequence::starting_at(static_iv, start),
                Some(start),
            )
        }
        #[cfg(not(any(test, feature = "test-vectors")))]
        _ => {
            let limit = u64::from(u.arbitrary::<u8>().unwrap_or(4) % 32);
            (aead::NonceSequence::with_limit(static_iv, limit), Some(0))
        }
    };

    let mut seen_nonces = HashSet::with_capacity(steps);
    let mut prev_seq: Option<u64> = None;
    let mut expected_emitted = 0u64;

    for _ in 0..steps {
        let res = seq_gen.next_nonce();
        if expected_emitted >= seq_gen.max_messages() {
            assert_eq!(res.unwrap_err(), aead::AeadError::RekeyRequired);
            assert_eq!(seq_gen.emitted(), expected_emitted);
        } else if let Some(exp_seq) = expected_next_seq {
            let (nonce, seq) = res.expect("NonceSequence below limit and u64::MAX must succeed");
            assert_eq!(seq, exp_seq);
            if let Some(prev) = prev_seq {
                assert!(seq > prev);
            }
            let nonce_bytes = *nonce.consume();
            assert_eq!(nonce_bytes, aead::derive_nonce(&static_iv, seq));
            assert!(
                seen_nonces.insert(nonce_bytes),
                "NonceSequence must never emit duplicate nonces"
            );
            prev_seq = Some(seq);
            expected_next_seq = seq.checked_add(1);
            expected_emitted += 1;
            assert_eq!(seq_gen.emitted(), expected_emitted);
        } else {
            assert_eq!(res.unwrap_err(), aead::AeadError::NonceOverflow);
            assert_eq!(seq_gen.emitted(), expected_emitted);
        }
    }
}

/// دالة هدف Fuzzing للتوقيع الرقمي ما بعد الكمّي `ML-DSA-65` ([`pqc::MlDsa65Signer`]
/// و [`pqc::verify_ml_dsa_65`]) مع تخزين زوج المفاتيح مؤقتًا في [`OnceLock`] لتسريع التكرارات.
///
/// تتحقق من جولة التوقيع والتحقق في الوضعين المُحصَّن والحتمي، ومن حد السياق القياسي (255 بايت
/// وفق FIPS 204)، ومن رفض العبث بالرسالة أو السياق.
pub fn fuzz_ml_dsa_65(data: &[u8]) {
    static SIGNER: OnceLock<pqc::MlDsa65Signer> = OnceLock::new();
    let signer = SIGNER.get_or_init(pqc::MlDsa65Signer::generate);
    let vk = signer.verifying_key();

    let mut u = Unstructured::new(data);
    let Ok(deterministic) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(message) = take_bounded_bytes(&mut u, 256) else {
        return;
    };
    let Ok(context) = take_bounded_bytes(&mut u, 300) else {
        return;
    };

    if context.len() > 255 {
        assert_eq!(
            signer.sign_with_context(message, context).unwrap_err(),
            pqc::PqcError::InvalidContextLength
        );
        assert_eq!(
            signer
                .sign_deterministic_with_context(message, context)
                .unwrap_err(),
            pqc::PqcError::InvalidContextLength
        );
        return;
    }

    let sig = if deterministic {
        let sig1 = signer
            .sign_deterministic_with_context(message, context)
            .expect("valid ML-DSA-65 deterministic signing must succeed");
        let sig2 = signer
            .sign_deterministic_with_context(message, context)
            .expect("repeated ML-DSA-65 deterministic signing must succeed");
        assert_eq!(sig1.encode(), sig2.encode());
        sig1
    } else {
        signer
            .sign_with_context(message, context)
            .expect("valid ML-DSA-65 hedged signing must succeed")
    };

    assert!(pqc::verify_ml_dsa_65(&vk, message, context, &sig));

    let mut tampered_msg = message.to_vec();
    if let Some(first) = tampered_msg.first_mut() {
        *first ^= 0x01;
    } else {
        tampered_msg.push(0x01);
    }
    assert!(!pqc::verify_ml_dsa_65(&vk, &tampered_msg, context, &sig));

    let mut tampered_ctx = context.to_vec();
    if tampered_ctx.len() < 255 {
        tampered_ctx.push(0x01);
    } else {
        tampered_ctx[0] ^= 0x01;
    }
    assert!(!pqc::verify_ml_dsa_65(&vk, message, &tampered_ctx, &sig));
}

/// طفرة مهيكَلة لتمرين التشفير المغلَّف ([`aead::seal_record`] و[`aead::open_record`])
/// وكسر جدار وسم GCM بطول 128 بت لاختبار ربط `wrapped_dek` و`slot_id` و`key_version` و`record_id`.
#[derive(Arbitrary, Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeMutation {
    None,
    FlipCiphertext(u16),
    FlipTag(u8),
    FlipNonce(u8),
    FlipWrappedDek(u8),
    WrongRecordId,
    WrongSlotId,
    WrongKeyVersion,
    TruncateMaxPlaintext,
    KmsWrapFailure,
    KmsUnwrapFailure,
}

/// مزوّد `KekProvider` حتمي داخل الذاكرة لأهداف الاختبار العشوائي لتشفير المظاريف.
struct FuzzKms {
    master_secret: [u8; 32],
    fail_wrap: bool,
    fail_unwrap: bool,
}

impl FuzzKms {
    fn keystream_and_mac(
        &self,
        kek: &aead::KekHandle,
        wrapped_ct: &[u8; 32],
    ) -> ([u8; 32], [u8; 32]) {
        let mut pad_h = Sha256::new();
        pad_h.update(b"fuzz-kms-pad-v1");
        pad_h.update(self.master_secret);
        pad_h.update(kek.slot_id.to_be_bytes());
        pad_h.update(kek.key_version.to_be_bytes());
        let pad: [u8; 32] = pad_h.finalize().into();

        let mut mac_h = Sha256::new();
        mac_h.update(b"fuzz-kms-mac-v1");
        mac_h.update(self.master_secret);
        mac_h.update(kek.slot_id.to_be_bytes());
        mac_h.update(kek.key_version.to_be_bytes());
        mac_h.update(wrapped_ct);
        let mac: [u8; 32] = mac_h.finalize().into();
        (pad, mac)
    }
}

impl aead::KekProvider for FuzzKms {
    fn wrap_dek(&self, kek: &aead::KekHandle, dek: &[u8; 32]) -> Result<Vec<u8>, &'static str> {
        if self.fail_wrap {
            return Err("simulated kms wrap failure");
        }
        let (pad, _) = self.keystream_and_mac(kek, &[0u8; 32]);
        let mut ct = [0u8; 32];
        for i in 0..32 {
            ct[i] = dek[i] ^ pad[i];
        }
        let (_, mac) = self.keystream_and_mac(kek, &ct);
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(&ct);
        out.extend_from_slice(&mac);
        Ok(out)
    }

    fn unwrap_dek(
        &self,
        kek: &aead::KekHandle,
        wrapped: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, &'static str> {
        if self.fail_unwrap {
            return Err("simulated kms unwrap failure");
        }
        if wrapped.len() != 64 {
            return Err("invalid wrapped dek length");
        }
        let ct: [u8; 32] = wrapped[..32].try_into().map_err(|_| "invalid slice")?;
        let tag = &wrapped[32..64];
        let (pad, expected_mac) = self.keystream_and_mac(kek, &ct);
        if !aead::constant_time_eq(tag, &expected_mac) {
            return Err("wrapped dek integrity check failed");
        }
        let mut dek = Zeroizing::new([0u8; 32]);
        for i in 0..32 {
            dek[i] = ct[i] ^ pad[i];
        }
        Ok(dek)
    }
}

/// هدف اختبار عشوائي واعي بالبنية للتشفير المغلَّف ([`aead::seal_record`] و[`aead::open_record`])
/// يتحقق من دورة الختم والفتح (Wrap-Before-Encrypt) ومن رفض كل طفرات العبث بالمظروف أو `KMS`.
pub fn fuzz_envelope_encryption(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(master_secret) = u.arbitrary::<[u8; 32]>() else {
        return;
    };
    let Ok(slot_id) = u.arbitrary::<u32>() else {
        return;
    };
    let Ok(key_version) = u.arbitrary::<u32>() else {
        return;
    };
    let Ok(mutation) = u.arbitrary::<EnvelopeMutation>() else {
        return;
    };
    let Ok(record_id) = take_bounded_bytes(&mut u, 128) else {
        return;
    };
    let Ok(plaintext) = take_bounded_bytes(&mut u, 512) else {
        return;
    };

    let kek = aead::KekHandle::new(slot_id, key_version);
    if mutation == EnvelopeMutation::KmsWrapFailure {
        let failing_kms = FuzzKms {
            master_secret,
            fail_wrap: true,
            fail_unwrap: false,
        };
        assert!(matches!(
            aead::seal_record(&failing_kms, &kek, record_id, plaintext),
            Err(aead::EnvelopeError::KmsFailed(_))
        ));
        return;
    }

    let kms = FuzzKms {
        master_secret,
        fail_wrap: false,
        fail_unwrap: false,
    };
    let env = aead::seal_record(&kms, &kek, record_id, plaintext)
        .expect("valid seal_record must succeed");
    assert_eq!(env.slot_id, slot_id);
    assert_eq!(env.key_version, key_version);
    assert_eq!(env.ciphertext.len(), plaintext.len() + 16);

    // الفتح السليم يعيد النص الواضح مطابقًا تمامًا
    let opened = aead::open_record(&kms, &kek, record_id, &env, plaintext.len())
        .expect("unmutated sealed envelope must open");
    assert_eq!(opened.as_slice(), plaintext);

    // تطبيق الطفرة المهيكَلة والتحقق من الخطأ المتوقع بدقة
    match mutation {
        EnvelopeMutation::None => {}
        EnvelopeMutation::FlipCiphertext(idx) => {
            let mut mutated = env;
            if !plaintext.is_empty() {
                let pos = usize::from(idx) % plaintext.len();
                mutated.ciphertext[pos] ^= 0x01;
            } else {
                mutated.ciphertext[0] ^= 0x01;
            }
            assert_eq!(
                aead::open_record(&kms, &kek, record_id, &mutated, plaintext.len()).unwrap_err(),
                aead::EnvelopeError::AuthenticationFailed
            );
        }
        EnvelopeMutation::FlipTag(idx) => {
            let mut mutated = env;
            let tag_start = plaintext.len();
            let pos = tag_start + (usize::from(idx) % 16);
            mutated.ciphertext[pos] ^= 0x80;
            assert_eq!(
                aead::open_record(&kms, &kek, record_id, &mutated, plaintext.len()).unwrap_err(),
                aead::EnvelopeError::AuthenticationFailed
            );
        }
        EnvelopeMutation::FlipNonce(idx) => {
            let mut mutated = env;
            let pos = usize::from(idx) % 12;
            mutated.nonce[pos] ^= 0x01;
            assert_eq!(
                aead::open_record(&kms, &kek, record_id, &mutated, plaintext.len()).unwrap_err(),
                aead::EnvelopeError::AuthenticationFailed
            );
        }
        EnvelopeMutation::FlipWrappedDek(idx) => {
            let mut mutated = env;
            let pos = usize::from(idx) % mutated.wrapped_dek.len();
            mutated.wrapped_dek[pos] ^= 0x01;
            assert!(matches!(
                aead::open_record(&kms, &kek, record_id, &mutated, plaintext.len()),
                Err(aead::EnvelopeError::KmsFailed(_) | aead::EnvelopeError::AuthenticationFailed)
            ));
        }
        EnvelopeMutation::WrongRecordId => {
            let mut alt_id = record_id.to_vec();
            alt_id.push(0xFF);
            assert_eq!(
                aead::open_record(&kms, &kek, &alt_id, &env, plaintext.len()).unwrap_err(),
                aead::EnvelopeError::AuthenticationFailed
            );
        }
        EnvelopeMutation::WrongSlotId => {
            let wrong_kek = aead::KekHandle::new(slot_id.wrapping_add(1), key_version);
            assert_eq!(
                aead::open_record(&kms, &wrong_kek, record_id, &env, plaintext.len()).unwrap_err(),
                aead::EnvelopeError::SlotIdMismatch {
                    kek_slot: slot_id.wrapping_add(1),
                    envelope_slot: slot_id,
                }
            );
        }
        EnvelopeMutation::WrongKeyVersion => {
            let wrong_kek = aead::KekHandle::new(slot_id, key_version.wrapping_add(1));
            assert_eq!(
                aead::open_record(&kms, &wrong_kek, record_id, &env, plaintext.len()).unwrap_err(),
                aead::EnvelopeError::KeyVersionMismatch {
                    kek_version: key_version.wrapping_add(1),
                    envelope_version: key_version,
                }
            );
        }
        EnvelopeMutation::TruncateMaxPlaintext => {
            if let Some(smaller) = plaintext.len().checked_sub(1) {
                assert_eq!(
                    aead::open_record(&kms, &kek, record_id, &env, smaller).unwrap_err(),
                    aead::EnvelopeError::CiphertextTooLarge {
                        ciphertext_len: env.ciphertext.len(),
                        max_ciphertext_len: smaller.saturating_add(16),
                    }
                );
            }
        }
        EnvelopeMutation::KmsUnwrapFailure => {
            let failing_kms = FuzzKms {
                master_secret,
                fail_wrap: false,
                fail_unwrap: true,
            };
            assert!(matches!(
                aead::open_record(&failing_kms, &kek, record_id, &env, plaintext.len()),
                Err(aead::EnvelopeError::KmsFailed(_))
            ));
        }
        EnvelopeMutation::KmsWrapFailure => {}
    }
}

/// طفرة مهيكَلة لتجاوز جدار وسم `AES-256-GCM` بطول 128 بت وتمرين مسار الختم والفتح والرفض.
#[derive(Arbitrary, Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeadMutation {
    FlipCiphertextByte(u16, u8),
    FlipTagByte(u8, u8),
    FlipNonceByte(u8, u8),
    FlipAadByte(u16, u8),
    AppendAadByte(u8),
    WrongKeyByte(u8, u8),
}

/// هدف اختبار عشوائي واعي بالبنية لدورة `AeadSession::seal` -> طفرة -> `open`
/// يعبُر جدار وسم 128 بت ويختبر كل طفرات النص المشفّر والوسم والـ `Nonce` والـ `AAD` والمفتاح.
pub fn fuzz_aead_roundtrip_mutation(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(key_bytes) = u.arbitrary::<[u8; 32]>() else {
        return;
    };
    let Ok(static_iv) = u.arbitrary::<[u8; 12]>() else {
        return;
    };
    let Ok(mutation) = u.arbitrary::<AeadMutation>() else {
        return;
    };
    let Ok(aad) = take_bounded_bytes(&mut u, 256) else {
        return;
    };
    let Ok(plaintext) = take_bounded_bytes(&mut u, 512) else {
        return;
    };

    let mut session = aead::AeadSession::new(aead::SecretKey::new(key_bytes), static_iv);
    let (ciphertext, seq) = session
        .seal(aad, plaintext)
        .expect("AeadSession::seal must succeed on fresh session");
    assert_eq!(seq, 0);
    assert_eq!(ciphertext.len(), plaintext.len() + 16);

    let inbound = session.derive_inbound_nonce(seq);
    let opened = session
        .open(&inbound, aad, &ciphertext)
        .expect("unmutated AeadSession ciphertext must open");
    assert_eq!(opened.as_slice(), plaintext);

    match mutation {
        AeadMutation::FlipCiphertextByte(idx, mask) => {
            let mut mutated_ct = ciphertext;
            let nonzero_mask = mask | 1;
            let pos = if plaintext.is_empty() {
                0
            } else {
                usize::from(idx) % plaintext.len()
            };
            mutated_ct[pos] ^= nonzero_mask;
            assert_eq!(
                session.open(&inbound, aad, &mutated_ct).unwrap_err(),
                aead::AeadError::AuthenticationFailed
            );
        }
        AeadMutation::FlipTagByte(idx, mask) => {
            let mut mutated_ct = ciphertext;
            let nonzero_mask = mask | 1;
            let pos = plaintext.len() + (usize::from(idx) % 16);
            mutated_ct[pos] ^= nonzero_mask;
            assert_eq!(
                session.open(&inbound, aad, &mutated_ct).unwrap_err(),
                aead::AeadError::AuthenticationFailed
            );
        }
        AeadMutation::FlipNonceByte(idx, mask) => {
            let mut mutated_nonce = *inbound.as_bytes();
            mutated_nonce[usize::from(idx) % 12] ^= mask | 1;
            let bad_inbound = aead::AesGcmInboundNonce::from_bytes(mutated_nonce);
            assert_eq!(
                session.open(&bad_inbound, aad, &ciphertext).unwrap_err(),
                aead::AeadError::AuthenticationFailed
            );
        }
        AeadMutation::FlipAadByte(idx, mask) => {
            let mut mutated_aad = aad.to_vec();
            if mutated_aad.is_empty() {
                mutated_aad.push(mask | 1);
            } else {
                let pos = usize::from(idx) % mutated_aad.len();
                mutated_aad[pos] ^= mask | 1;
            }
            assert_eq!(
                session
                    .open(&inbound, &mutated_aad, &ciphertext)
                    .unwrap_err(),
                aead::AeadError::AuthenticationFailed
            );
        }
        AeadMutation::AppendAadByte(byte) => {
            let mut mutated_aad = aad.to_vec();
            mutated_aad.push(byte);
            assert_eq!(
                session
                    .open(&inbound, &mutated_aad, &ciphertext)
                    .unwrap_err(),
                aead::AeadError::AuthenticationFailed
            );
        }
        AeadMutation::WrongKeyByte(idx, mask) => {
            let mut wrong_key_bytes = key_bytes;
            wrong_key_bytes[usize::from(idx) % 32] ^= mask | 1;
            let wrong_key = aead::SecretKey::new(wrong_key_bytes);
            assert_eq!(
                aead::open_aes_256_gcm(&wrong_key, &inbound, aad, &ciphertext).unwrap_err(),
                aead::AeadError::AuthenticationFailed
            );
        }
    }
}

/// تعليمة بايت كود مهيكَلة لتوليد برامج آلة البايت كود عبر `#[derive(Arbitrary)]`
/// وتجاوز الرفض المبكّر للبايتات العشوائية عند التحقق السكوني.
#[derive(Arbitrary, Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmInsn {
    Halt,
    PushU8(u8),
    PushI64(i64),
    Add,
    Sub,
    Mul,
    Div,
    Jmp(u8),
    Jz(u8),
    Jnz(u8),
    Store(u8),
    Load(u8),
    HostEmit,
}

impl VmInsn {
    const fn encoded_len(self) -> usize {
        match self {
            Self::Halt | Self::Add | Self::Sub | Self::Mul | Self::Div | Self::HostEmit => 1,
            Self::PushU8(_)
            | Self::Jmp(_)
            | Self::Jz(_)
            | Self::Jnz(_)
            | Self::Store(_)
            | Self::Load(_) => 2,
            Self::PushI64(_) => 9,
        }
    }
}

/// يرمّز تسلسل تعليمات [`VmInsn`] إلى بايت كود خام مع خيار تحويل أهداف القفز إلى إزاحات تعليمات
/// صالحة وخيار حصر معاملات الذاكرة ضمن `MAX_MEM` للوصول إلى مسارات التنفيذ العميقة.
pub fn encode_vm_program(insns: &[VmInsn], resolve_jumps: bool, clamp_slots: bool) -> Vec<u8> {
    let mut offsets = Vec::with_capacity(insns.len());
    let mut cur = 0usize;
    for &insn in insns {
        offsets.push(cur);
        cur += insn.encoded_len();
    }
    let valid_jump_offsets: Vec<u8> = offsets
        .iter()
        .copied()
        .filter_map(|off| u8::try_from(off).ok())
        .collect();

    let resolve_target = |raw: u8| -> u8 {
        if resolve_jumps && !valid_jump_offsets.is_empty() {
            valid_jump_offsets[usize::from(raw) % valid_jump_offsets.len()]
        } else {
            raw
        }
    };
    let resolve_slot = |raw: u8| -> u8 {
        if clamp_slots {
            raw % (binary_vm::MAX_MEM as u8)
        } else {
            raw
        }
    };

    let mut code = Vec::with_capacity(cur);
    for &insn in insns {
        match insn {
            VmInsn::Halt => code.push(binary_vm::OP_HALT),
            VmInsn::PushU8(v) => code.extend_from_slice(&[binary_vm::OP_PUSH_U8, v]),
            VmInsn::PushI64(v) => {
                code.push(binary_vm::OP_PUSH_I64);
                code.extend_from_slice(&v.to_le_bytes());
            }
            VmInsn::Add => code.push(binary_vm::OP_ADD),
            VmInsn::Sub => code.push(binary_vm::OP_SUB),
            VmInsn::Mul => code.push(binary_vm::OP_MUL),
            VmInsn::Div => code.push(binary_vm::OP_DIV),
            VmInsn::Jmp(t) => code.extend_from_slice(&[binary_vm::OP_JMP, resolve_target(t)]),
            VmInsn::Jz(t) => code.extend_from_slice(&[binary_vm::OP_JZ, resolve_target(t)]),
            VmInsn::Jnz(t) => code.extend_from_slice(&[binary_vm::OP_JNZ, resolve_target(t)]),
            VmInsn::Store(s) => code.extend_from_slice(&[binary_vm::OP_STORE, resolve_slot(s)]),
            VmInsn::Load(s) => code.extend_from_slice(&[binary_vm::OP_LOAD, resolve_slot(s)]),
            VmInsn::HostEmit => code.push(binary_vm::OP_HOST_EMIT),
        }
    }
    code
}

/// هدف اختبار عشوائي واعي بالبنية لآلة البايت كود يولّد تسلسلات [`VmInsn`]
/// ويختبرها عبر [`binary_vm::VerifiedProgram::verify`] ثم `execute` دون `panic!`.
pub fn fuzz_vm_structured(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(resolve_jumps) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(clamp_slots) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(count) = u.int_in_range(0..=48usize) else {
        return;
    };
    let mut insns = Vec::with_capacity(count);
    for _ in 0..count {
        let Ok(insn) = VmInsn::arbitrary(&mut u) else {
            break;
        };
        insns.push(insn);
    }

    let code = encode_vm_program(&insns, resolve_jumps, clamp_slots);
    let has_oob_slot = !clamp_slots
        && insns.iter().any(|insn| match *insn {
            VmInsn::Store(s) | VmInsn::Load(s) => usize::from(s) >= binary_vm::MAX_MEM,
            _ => false,
        });

    if resolve_jumps && !has_oob_slot && code.len() <= binary_vm::MAX_CODE_LEN {
        assert!(
            binary_vm::VerifiedProgram::verify(&code).is_ok(),
            "resolved structured VM program with in-bounds slots must verify"
        );
    } else if has_oob_slot && code.len() <= binary_vm::MAX_CODE_LEN {
        assert!(matches!(
            binary_vm::VerifiedProgram::verify(&code),
            Err(binary_vm::VmError::MemoryOutOfBounds | binary_vm::VmError::InvalidJumpTarget)
        ));
    }

    fuzz_run_vm(&code);
}

/// دالة هدف Fuzzing على بايتات خام `&[u8]` لآلة البايت كود بميزانية وقود محدودة
/// تحت كل من غياب الصلاحيات (`0`) ومنح `CAP_EMIT` بعد تحقق سكوني واحد عبر [`binary_vm::VerifiedProgram`].
pub fn fuzz_run_vm(data: &[u8]) {
    const FUZZ_VM_FUEL: u32 = 256;
    let Ok(program) = binary_vm::VerifiedProgram::verify(data) else {
        return;
    };
    let unprivileged = program.execute(FUZZ_VM_FUEL, 0);
    let privileged = program.execute(FUZZ_VM_FUEL, binary_vm::CAP_EMIT);

    // خاصية ثابتة: التشغيل الممنوح الصلاحية لا يمكن أن يتجاوز سقف مخرجات المضيف MAX_EMIT.
    if let Ok((_, ref emitted)) = privileged {
        assert!(emitted.len() <= binary_vm::MAX_EMIT);
    }

    // خاصية ثابتة: التشغيل بلا صلاحيات لا يمكن أن يصدر أي قيم مضيف،
    // وإذا نجح بلا صلاحيات وجب أن يتطابق تمامًا مع التشغيل الممنوح الصلاحية،
    // وإذا فشل بخطأ غير CapabilityDenied وجب أن يعيد التشغيل الممنوح الصلاحية الخطأ نفسه.
    match unprivileged {
        Ok((val, emitted)) => {
            assert!(emitted.is_empty());
            assert_eq!(privileged, Ok((val, binary_vm::VmOutput::new())));
        }
        Err(err) if err != binary_vm::VmError::CapabilityDenied => {
            assert_eq!(privileged, Err(err));
        }
        Err(_) => {}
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

        // اختبار تراجع للأعلام المحجوزة وفيضان الإطارات الفارغة في FrameDecoder
        fuzz_frame_decoder(&[framing::PROTOCOL_VERSION, 0x80, 0x00, 0x02, b'a', b'b']);
        let empty_frame = framing::encode_frame(framing::PROTOCOL_VERSION, 0x00, b"").unwrap();
        let mut empty_flood = Vec::new();
        for _ in 0..=framing::DEFAULT_MAX_CONSECUTIVE_EMPTY_FRAMES {
            empty_flood.extend_from_slice(&empty_frame);
        }
        fuzz_frame_decoder(&empty_flood);

        for sample in TOKEN_REGRESSION_CORPUS {
            fuzz_tokens(sample);
            fuzz_aead_open(sample);
        }

        // عينات AEAD صالحة ومشوَّهة لاختبار مسار النجاح والفشل في fuzz_aead_open
        let mut aead_session =
            aead::AeadSession::new(aead::SecretKey::new([0x42u8; 32]), [0x01u8; 12]);
        let (valid_aead, _) = aead_session.seal(b"", b"hello").unwrap();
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
        let valid_paseto = tokens::seal_paseto_v4_local(
            &paseto_key,
            tokens::PasetoLocalOutboundNonce::from_bytes([0x12u8; 32]),
            b"payload",
            b"footer",
            b"",
        )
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
            fuzz_aead_roundtrip_mutation(&buf[..len]);
            fuzz_envelope_encryption(&buf[..len]);
            fuzz_nonce_sequence(&buf[..len]);
            if case < 4 {
                fuzz_ml_dsa_65(&buf[..len]);
            }
            fuzz_protocol_msg(&buf[..len]);
            fuzz_bounded_frame_spec(&buf[..len]);
            fuzz_parse_binary(&buf[..len]);
            fuzz_run_vm(&buf[..len]);
            fuzz_vm_structured(&buf[..len]);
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

    #[allow(clippy::too_many_arguments)]
    fn build_structured_jws_fuzz_input(
        alg_sel: u8,
        kid_sel: u8,
        typ_sel: u8,
        jku_sel: u8,
        x5u_sel: u8,
        crit_sel: u8,
        expected_typ_sel: u8,
        pin_kid: bool,
        allow_jku_hosts: bool,
        now_unix: u64,
        leeway_in_bounds: bool,
        raw_leeway: u64,
        use_separate_leeways: bool,
        iat_leeway_in_bounds: bool,
        raw_iat_leeway: u64,
        has_max_age: bool,
        max_age_in_bounds: bool,
        raw_max_age: u64,
        use_structured_claims: bool,
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&[
            alg_sel,
            kid_sel,
            typ_sel,
            jku_sel,
            x5u_sel,
            crit_sel,
            expected_typ_sel,
            u8::from(pin_kid),
            u8::from(allow_jku_hosts),
        ]);
        buf.extend_from_slice(&now_unix.to_le_bytes());
        buf.push(u8::from(leeway_in_bounds));
        buf.extend_from_slice(&raw_leeway.to_le_bytes());
        buf.push(u8::from(use_separate_leeways));
        buf.push(u8::from(iat_leeway_in_bounds));
        buf.extend_from_slice(&raw_iat_leeway.to_le_bytes());
        buf.push(u8::from(has_max_age));
        buf.push(u8::from(max_age_in_bounds));
        buf.extend_from_slice(&raw_max_age.to_le_bytes());
        buf.push(u8::from(use_structured_claims));
        buf
    }

    #[allow(clippy::too_many_arguments)]
    fn append_structured_claims(
        buf: &mut Vec<u8>,
        match_iss: bool,
        aud_mode: u8,
        extra_aud: Option<&[u8]>,
        sub: &[u8],
        iat: Option<u64>,
        exp: u64,
        nbf: Option<u64>,
    ) {
        buf.push(u8::from(match_iss));
        buf.push(aud_mode);
        if let Some(extra) = extra_aud {
            buf.push(extra.len() as u8);
            buf.extend_from_slice(extra);
        }
        buf.push(sub.len() as u8);
        buf.extend_from_slice(sub);
        if let Some(iat_val) = iat {
            buf.push(1);
            buf.extend_from_slice(&iat_val.to_le_bytes());
        } else {
            buf.push(0);
        }
        buf.extend_from_slice(&exp.to_le_bytes());
        if let Some(nbf_val) = nbf {
            buf.push(1);
            buf.extend_from_slice(&nbf_val.to_le_bytes());
        } else {
            buf.push(0);
        }
    }

    #[test]
    fn fuzz_tokens_structured_branches_cover_jws_paseto_pae_and_revocation() {
        // مدخلات حتمية تضمن تغطية مسار JWS المهيكَل (ترويسة صالحة ومشوَّهة، مطالبات خام JSON
        // تشمل nbf: null، ومطالبات مهيكَلة صالحة مع nbf و exp، و jku/x5u، و iat: None،
        // و kid غير مثبّت/غائب، و max_token_age_secs: None، و with_separate_leeways)،
        // ومسار PASETO مع وبدون footer، ومسار pae_encode، ومسار revocation_retain_until_unix.
        let nbf_null_json = br#"{"sub":"u","iss":"https://auth.example.internal","aud":"billing-api","iat":1,"exp":9999999,"nbf":null}"#;
        let mut raw_jws_case = build_structured_jws_fuzz_input(
            0, // HS256
            1, // pinned kid
            1, // at+jwt
            0, // jku = None
            0, // x5u = None
            0, // crit = None
            1, // expected = at+jwt
            true,
            false,
            0,
            true,
            10,
            false,
            true,
            10,
            true,
            true,
            tokens::DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
            false,
        );
        raw_jws_case.push(nbf_null_json.len() as u8);
        raw_jws_case.extend_from_slice(nbf_null_json);
        assert_eq!(
            fuzz_tokens_with_outcomes(&raw_jws_case),
            Some(Err(tokens::TokenError::Jwt(tokens::JwtError::InvalidJson)))
        );

        // عينة مهيكَلة صالحة مع nbf: Some(...) و exp صالح
        let mut valid_structured_case = build_structured_jws_fuzz_input(
            0,
            1,
            1,
            0,
            0,
            0,
            1,
            true,
            false,
            1_750_000_100,
            true,
            15,
            false,
            true,
            15,
            true,
            true,
            3_600,
            true,
        );
        append_structured_claims(
            &mut valid_structured_case,
            true,
            0,
            None,
            b"u-42",
            Some(1_750_000_000),
            1_750_000_600,
            Some(1_750_000_050),
        );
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
        let mut valid_multi_aud_case = build_structured_jws_fuzz_input(
            0,
            1,
            1,
            0,
            0,
            0,
            1,
            true,
            false,
            1_750_000_100,
            true,
            15,
            false,
            true,
            15,
            true,
            true,
            3_600,
            true,
        );
        append_structured_claims(
            &mut valid_multi_aud_case,
            true,
            1,
            Some(b"other"),
            b"u-42",
            Some(1_750_000_000),
            1_750_000_600,
            Some(1_750_000_050),
        );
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

        // عينة مهيكَلة تتجاوز max_token_age_secs (مع raw_max_age = 0)
        let mut over_age_case = build_structured_jws_fuzz_input(
            0,
            1,
            1,
            0,
            0,
            0,
            1,
            true,
            false,
            1_750_000_100,
            true,
            15,
            false,
            true,
            15,
            true,
            true,
            0,
            true,
        );
        append_structured_claims(
            &mut over_age_case,
            true,
            0,
            None,
            b"u-42",
            Some(1_750_000_000),
            1_750_000_600,
            Some(1_750_000_050),
        );
        assert!(matches!(
            fuzz_tokens_with_outcomes(&over_age_case),
            Some(Err(tokens::TokenError::Jwt(
                tokens::JwtError::TokenLifetimeExceeded {
                    lifetime_secs: 600,
                    max_token_age_secs: 0,
                }
            )))
        ));

        // 1) jku و x5u مع with_allowed_jku_hosts (روابط IPv6 + منفذ مثبّت مسموحة) ورفض SSRF
        let mut allowed_jku_x5u_case = build_structured_jws_fuzz_input(
            0,
            1,
            1,
            4, // jku = https://[2001:db8::1]:8443/jwks.json
            4, // x5u = https://[2001:db8::1]/cert.pem
            0,
            1,
            true,
            true, // allow_jku_hosts = true
            1_750_000_100,
            true,
            15,
            false,
            true,
            15,
            true,
            true,
            3_600,
            true,
        );
        append_structured_claims(
            &mut allowed_jku_x5u_case,
            true,
            0,
            None,
            b"u-ipv6",
            Some(1_750_000_000),
            1_750_000_600,
            None,
        );
        assert!(matches!(
            fuzz_tokens_with_outcomes(&allowed_jku_x5u_case),
            Some(Ok(claims)) if claims.sub == "u-ipv6"
        ));

        let mut ssrf_jku_case = build_structured_jws_fuzz_input(
            0,
            1,
            1,
            5, // jku = https://169.254.169.254/latest/meta-data/
            0,
            0,
            1,
            true,
            true,
            1_750_000_100,
            true,
            15,
            false,
            true,
            15,
            true,
            true,
            3_600,
            true,
        );
        append_structured_claims(
            &mut ssrf_jku_case,
            true,
            0,
            None,
            b"u-ssrf",
            Some(1_750_000_000),
            1_750_000_600,
            None,
        );
        assert_eq!(
            fuzz_tokens_with_outcomes(&ssrf_jku_case),
            Some(Err(tokens::TokenError::Jwt(
                tokens::JwtError::UntrustedKeyUrl
            )))
        );

        let mut untrusted_x5u_case = build_structured_jws_fuzz_input(
            0,
            1,
            1,
            0,
            5, // x5u = https://evil.example/cert.pem
            0,
            1,
            true,
            true,
            1_750_000_100,
            true,
            15,
            false,
            true,
            15,
            true,
            true,
            3_600,
            true,
        );
        append_structured_claims(
            &mut untrusted_x5u_case,
            true,
            0,
            None,
            b"u-x5u",
            Some(1_750_000_000),
            1_750_000_600,
            None,
        );
        assert_eq!(
            fuzz_tokens_with_outcomes(&untrusted_x5u_case),
            Some(Err(tokens::TokenError::Jwt(
                tokens::JwtError::UntrustedKeyUrl
            )))
        );

        // 2) iat: None داخل السقف وخارجه
        let mut no_iat_ok_case = build_structured_jws_fuzz_input(
            0,
            1,
            1,
            0,
            0,
            0,
            1,
            true,
            false,
            1_750_000_100,
            true,
            15,
            false,
            true,
            15,
            true,
            true,
            3_600,
            true,
        );
        append_structured_claims(
            &mut no_iat_ok_case,
            true,
            0,
            None,
            b"u-noiat",
            None,
            1_750_000_600,
            None,
        );
        assert!(matches!(
            fuzz_tokens_with_outcomes(&no_iat_ok_case),
            Some(Ok(claims)) if claims.iat.is_none()
        ));

        let mut no_iat_over_age_case = build_structured_jws_fuzz_input(
            0,
            1,
            1,
            0,
            0,
            0,
            1,
            true,
            false,
            1_750_000_100,
            true,
            15,
            false,
            true,
            15,
            true,
            true,
            300,
            true,
        );
        append_structured_claims(
            &mut no_iat_over_age_case,
            true,
            0,
            None,
            b"u-noiat2",
            None,
            1_750_000_600,
            None,
        );
        assert!(matches!(
            fuzz_tokens_with_outcomes(&no_iat_over_age_case),
            Some(Err(tokens::TokenError::Jwt(
                tokens::JwtError::TokenLifetimeExceeded {
                    lifetime_secs: 500,
                    max_token_age_secs: 300,
                }
            )))
        ));

        // 3) kid غير مثبّت (pin_kid = false)، و header.kid = None، و kid غير آمن
        let mut unpinned_no_kid_case = build_structured_jws_fuzz_input(
            0,
            0, // header.kid = None
            1,
            0,
            0,
            0,
            1,
            false, // pin_kid = false
            false,
            1_750_000_100,
            true,
            15,
            false,
            true,
            15,
            true,
            true,
            3_600,
            true,
        );
        append_structured_claims(
            &mut unpinned_no_kid_case,
            true,
            0,
            None,
            b"u-nokid",
            Some(1_750_000_000),
            1_750_000_600,
            None,
        );
        assert!(matches!(
            fuzz_tokens_with_outcomes(&unpinned_no_kid_case),
            Some(Ok(claims)) if claims.sub == "u-nokid"
        ));

        let mut pinned_missing_kid_case = build_structured_jws_fuzz_input(
            0,
            0, // header.kid = None
            1,
            0,
            0,
            0,
            1,
            true, // pin_kid = true
            false,
            1_750_000_100,
            true,
            15,
            false,
            true,
            15,
            true,
            true,
            3_600,
            true,
        );
        append_structured_claims(
            &mut pinned_missing_kid_case,
            true,
            0,
            None,
            b"u-misskid",
            Some(1_750_000_000),
            1_750_000_600,
            None,
        );
        assert_eq!(
            fuzz_tokens_with_outcomes(&pinned_missing_kid_case),
            Some(Err(tokens::TokenError::Jwt(tokens::JwtError::MissingKeyId)))
        );

        let mut unpinned_unsafe_kid_case = build_structured_jws_fuzz_input(
            0,
            3, // header.kid = Some("../../etc/passwd")
            1,
            0,
            0,
            0,
            1,
            false, // pin_kid = false
            false,
            1_750_000_100,
            true,
            15,
            false,
            true,
            15,
            true,
            true,
            3_600,
            true,
        );
        append_structured_claims(
            &mut unpinned_unsafe_kid_case,
            true,
            0,
            None,
            b"u-badkid",
            Some(1_750_000_000),
            1_750_000_600,
            None,
        );
        assert_eq!(
            fuzz_tokens_with_outcomes(&unpinned_unsafe_kid_case),
            Some(Err(tokens::TokenError::Jwt(tokens::JwtError::UnsafeKid)))
        );

        // 4) max_token_age_secs = None مع عمر طويل للرمز
        let mut no_max_age_case = build_structured_jws_fuzz_input(
            0,
            1,
            1,
            0,
            0,
            0,
            1,
            true,
            false,
            1_750_000_100,
            true,
            15,
            false,
            true,
            15,
            false, // has_max_age = false
            true,
            0,
            true,
        );
        append_structured_claims(
            &mut no_max_age_case,
            true,
            0,
            None,
            b"u-long",
            Some(1_750_000_000),
            1_750_100_000,
            None,
        );
        assert!(matches!(
            fuzz_tokens_with_outcomes(&no_max_age_case),
            Some(Ok(claims)) if claims.sub == "u-long"
        ));

        // 5) with_separate_leeways: exp_nbf_leeway=5 و iat_leeway=25 (يقبل iat=now+20)
        // وحالة iat_leeway=31 تتجاوز السقف (ExcessiveLeeway)
        let mut sep_leeway_ok = build_structured_jws_fuzz_input(
            0,
            1,
            1,
            0,
            0,
            0,
            1,
            true,
            false,
            1_750_000_100,
            true,
            5,
            true, // separate leeways
            true,
            25,
            true,
            true,
            3_600,
            true,
        );
        append_structured_claims(
            &mut sep_leeway_ok,
            true,
            0,
            None,
            b"u-sep",
            Some(1_750_000_120),
            1_750_000_600,
            None,
        );
        assert!(matches!(
            fuzz_tokens_with_outcomes(&sep_leeway_ok),
            Some(Ok(claims)) if claims.sub == "u-sep"
        ));

        let mut sep_leeway_excessive = build_structured_jws_fuzz_input(
            0,
            1,
            1,
            0,
            0,
            0,
            1,
            true,
            false,
            1_750_000_100,
            true,
            5,
            true,  // separate leeways
            false, // iat_leeway out of bounds
            tokens::DEFAULT_JWT_MAX_LEEWAY_SECS + 1,
            true,
            true,
            3_600,
            true,
        );
        append_structured_claims(
            &mut sep_leeway_excessive,
            true,
            0,
            None,
            b"u-sep2",
            Some(1_750_000_000),
            1_750_000_600,
            None,
        );
        assert_eq!(
            fuzz_tokens_with_outcomes(&sep_leeway_excessive),
            Some(Err(tokens::TokenError::Jwt(
                tokens::JwtError::ExcessiveLeeway {
                    leeway_secs: tokens::DEFAULT_JWT_MAX_LEEWAY_SECS + 1,
                    max_leeway_secs: tokens::DEFAULT_JWT_MAX_LEEWAY_SECS,
                }
            )))
        );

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

        // إطار ببتّات أعلام محجوزة غير صفرية: يجب أن يُرفض مع إفراغ المخزن
        fuzz_read_bounded_frame(&[framing::PROTOCOL_VERSION, 0x80, 0x00, 0x02, b'n', b'o']);
    }

    #[test]
    fn fuzz_pqc_kdf_covers_empty_errors_determinism_and_suite_separation() {
        // 1) مدخل فارغ -> domain_label فارغ -> EmptyDomainLabel
        fuzz_pqc_kdf(&[]);

        // 2) kem_ciphertext فارغ مع domain_label غير فارغ -> InvalidCiphertextLength (actual=0)
        let mut empty_ct = vec![1u8]; // suite_bit = true (X25519MlKem768)
        empty_ct.extend_from_slice(&[0x11u8; 32]); // classical_shared
        empty_ct.extend_from_slice(&[0x22u8; 32]); // pqc_shared
        empty_ct.push(0); // kem_ciphertext len = 0
        empty_ct.push(3); // domain_label len = 3
        empty_ct.extend_from_slice(b"dom");
        fuzz_pqc_kdf(&empty_ct);

        // 3) تمرين أطوال نص مغلّف حدودية (1087، 1088، 1089) بالإضافة إلى شريحة قصيرة
        for ct_len in [8usize, 1087, 1088, 1089] {
            for suite_bit in [0u8, 1u8] {
                for equal_roles in [false, true] {
                    let mut case = vec![suite_bit];
                    case.extend_from_slice(&[0x11u8; 32]); // classical_shared
                    case.extend_from_slice(&[0x22u8; 32]); // pqc_shared
                    if ct_len <= 255 {
                        case.push(ct_len as u8);
                    } else {
                        case.extend_from_slice(&(ct_len as u16).to_le_bytes());
                    }
                    case.extend(std::iter::repeat_n(0xABu8, ct_len));
                    case.push(6); // domain_label len = 6
                    case.extend_from_slice(b"pqc-v1");
                    case.push(4); // info len = 4
                    case.extend_from_slice(b"info");
                    case.push(33); // raw_sec1_candidate len = 33 (compressed SEC1)
                    case.push(0x02);
                    case.extend_from_slice(&[0x33u8; 32]);
                    case.extend_from_slice(&[0x44u8; 32]); // initiator_x25519
                    case.extend_from_slice(if equal_roles {
                        &[0x44u8; 32]
                    } else {
                        &[0x55u8; 32]
                    }); // responder_x25519
                    fuzz_pqc_kdf(&case);
                }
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

        // 6) ELF64 section_table: جدول مقاطع صالح، متداخل مع الترويسة (<64)، صغير المدخل (<64)، ومبتور
        let mut elf_with_sections = make_elf(0, 256);
        elf_with_sections[40..48].copy_from_slice(&128u64.to_le_bytes()); // e_shoff = 128
        elf_with_sections[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize = 64
        elf_with_sections[60..62].copy_from_slice(&2u16.to_le_bytes()); // e_shnum = 2
        elf_with_sections[62..64].copy_from_slice(&1u16.to_le_bytes()); // e_shstrndx = 1 < 2
        let hdr_sec = binary_vm::parse_elf64_header(&elf_with_sections).unwrap();
        assert_eq!(
            hdr_sec.section_table(&elf_with_sections).unwrap().len(),
            128
        );
        fuzz_parse_binary(&elf_with_sections);

        let mut elf_overlap_shoff = elf_with_sections.clone();
        elf_overlap_shoff[40..48].copy_from_slice(&32u64.to_le_bytes());
        fuzz_parse_binary(&elf_overlap_shoff);

        let mut elf_small_shentsize = elf_with_sections.clone();
        elf_small_shentsize[58..60].copy_from_slice(&32u16.to_le_bytes());
        fuzz_parse_binary(&elf_small_shentsize);

        fuzz_parse_binary(&elf_with_sections[..255]);

        // 7) PE optional_header_format: PE32 (0x010B)، PE32+ (0x020B)، مبتور، و magic خاطئ
        let mut pe32 = make_pe(0, 96, 200);
        pe32[104..106].copy_from_slice(&binary_vm::PE32_OPTIONAL_MAGIC.to_le_bytes());
        assert_eq!(
            binary_vm::parse_pe_coff_header(&pe32)
                .unwrap()
                .optional_header_format(&pe32),
            Ok(binary_vm::PeFormat::Pe32)
        );
        fuzz_parse_binary(&pe32);

        let mut pe32_plus = make_pe(0, 112, 216);
        pe32_plus[104..106].copy_from_slice(&binary_vm::PE32_PLUS_OPTIONAL_MAGIC.to_le_bytes());
        assert_eq!(
            binary_vm::parse_pe_coff_header(&pe32_plus)
                .unwrap()
                .optional_header_format(&pe32_plus),
            Ok(binary_vm::PeFormat::Pe32Plus)
        );
        fuzz_parse_binary(&pe32_plus);

        let mut pe32_short = make_pe(0, 95, 200);
        pe32_short[104..106].copy_from_slice(&binary_vm::PE32_OPTIONAL_MAGIC.to_le_bytes());
        fuzz_parse_binary(&pe32_short);

        let mut pe_bad_magic = make_pe(0, 112, 216);
        pe_bad_magic[104..106].copy_from_slice(&0x030Bu16.to_le_bytes());
        fuzz_parse_binary(&pe_bad_magic);
    }

    #[test]
    fn fuzz_nonce_sequence_covers_monotonic_rekey_and_overflow() {
        // 1) mode=0 (with_limit): limit=0 و limit=3 مع 10 خطوات لتغطية RekeyRequired
        for limit in [0u8, 3u8] {
            let mut input = vec![0x11u8; 12]; // static_iv
            input.push(0); // mode = 0 (with_limit)
            input.push(10); // steps = 10
            input.push(limit); // limit
            fuzz_nonce_sequence(&input);
        }

        // 2) mode=1 (starting_at near u64::MAX): يبلغ u64::MAX ثم يطلق NonceOverflow
        let mut overflow_input = vec![0x22u8; 12];
        overflow_input.push(1); // mode = 1 (near u64::MAX)
        overflow_input.push(10); // steps = 10
        overflow_input.push(2); // start = u64::MAX - 2
        fuzz_nonce_sequence(&overflow_input);

        // 3) mode=2 (starting_at arbitrary) ومدخل قصير فارغ
        let mut arbitrary_start = vec![0x33u8; 12];
        arbitrary_start.push(2);
        arbitrary_start.push(6);
        arbitrary_start.extend_from_slice(&42u64.to_le_bytes());
        fuzz_nonce_sequence(&arbitrary_start);
        fuzz_nonce_sequence(&[]);
    }

    #[test]
    fn fuzz_ml_dsa_65_covers_hedged_deterministic_context_bounds_and_tamper() {
        // 1) الوضع المُحصَّن (deterministic=false) مع رسالة وسياق صالحَين
        let mut hedged = vec![0u8]; // deterministic = false
        hedged.push(5);
        hedged.extend_from_slice(b"hello");
        hedged.push(4);
        hedged.extend_from_slice(b"ctx1");
        fuzz_ml_dsa_65(&hedged);

        // 2) الوضع الحتمي (deterministic=true) مع رسالة فارغة وسياق بطول 255 بايت (الحد الأقصى القياسي)
        let mut max_ctx = vec![1u8]; // deterministic = true
        max_ctx.extend_from_slice(&0u16.to_le_bytes()); // message len = 0 (bound = 256 -> u16)
        max_ctx.extend_from_slice(&255u16.to_le_bytes()); // context len = 255 (bound = 300 -> u16)
        max_ctx.extend(std::iter::repeat_n(0x5Au8, 255));
        fuzz_ml_dsa_65(&max_ctx);

        // 3) سياق بطول 256 بايت (> 255) يجب أن يرفضه كلا وضعي التوقيع بـ InvalidContextLength
        let mut over_ctx = vec![0u8];
        over_ctx.extend_from_slice(&3u16.to_le_bytes());
        over_ctx.extend_from_slice(b"msg");
        over_ctx.extend_from_slice(&256u16.to_le_bytes());
        over_ctx.extend(std::iter::repeat_n(0xAAu8, 256));
        fuzz_ml_dsa_65(&over_ctx);

        // 4) مدخل فارغ لا يُسبّب panic
        fuzz_ml_dsa_65(&[]);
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
        // e_shnum = 0, e_shstrndx = 0 (SHN_UNDEF) و e_shstrndx = 0xFFFF (SHN_XINDEX) مقبولان
        assert!(binary_vm::parse_elf64_header(&zero_shnum_elf).is_ok());
        fuzz_differential_binary(&zero_shnum_elf);
        fuzz_parse_binary(&zero_shnum_elf);

        let mut xindex_elf = zero_shnum_elf.clone();
        xindex_elf[62..64].copy_from_slice(&binary_vm::SHN_XINDEX.to_le_bytes());
        assert_eq!(
            binary_vm::parse_elf64_header(&xindex_elf)
                .unwrap()
                .e_shstrndx,
            binary_vm::SHN_XINDEX
        );
        fuzz_differential_binary(&xindex_elf);
        fuzz_parse_binary(&xindex_elf);

        for invalid_shstrndx in [1u16, 0xFFFEu16] {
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

        // e_phentsize == 64 عندما e_phnum > 0 يُرفض في المحلّل والمرجع المستقل
        let mut oversized_phent = vec![0u8; 64 + 64];
        oversized_phent[..64].copy_from_slice(&zero_shnum_elf);
        oversized_phent[32..40].copy_from_slice(&64u64.to_le_bytes());
        oversized_phent[54..56].copy_from_slice(&64u16.to_le_bytes());
        oversized_phent[56..58].copy_from_slice(&1u16.to_le_bytes());
        assert_eq!(
            binary_vm::parse_elf64_header(&oversized_phent),
            Err(binary_vm::BinaryParseError::InvalidProgramHeaderSize(64))
        );
        fuzz_differential_binary(&oversized_phent);
        fuzz_parse_binary(&oversized_phent);
    }

    #[test]
    fn fuzz_envelope_aead_mutation_vm_structured_and_jti_regressions() {
        // 1) تغطية جميع طفرات التشفير المغلَّف (seal_record / open_record)
        for mut_variant in 0u8..=10u8 {
            let mut input = vec![0x42u8; 32]; // master_secret
            input.extend_from_slice(&7u32.to_le_bytes()); // slot_id
            input.extend_from_slice(&3u32.to_le_bytes()); // key_version
            input.push(mut_variant); // EnvelopeMutation variant
            input.push(6); // record_id len
            input.extend_from_slice(b"rec-01");
            input.push(11); // plaintext len
            input.extend_from_slice(b"secret-body");
            fuzz_envelope_encryption(&input);
        }

        // 2) تغطية جميع طفرات AEAD (نص مشفّر، وسم GCM، nonce، AAD، مفتاح خاطئ)
        for mut_variant in 0u8..=5u8 {
            let mut input = vec![0x24u8; 32]; // key_bytes
            input.extend_from_slice(&[0x11u8; 12]); // static_iv
            input.push(mut_variant); // AeadMutation variant
            input.extend_from_slice(&[0x03, 0x00, 0x05]); // index + mask bytes
            input.push(4); // aad len
            input.extend_from_slice(b"hdr1");
            input.push(10); // plaintext len
            input.extend_from_slice(b"hello-aead");
            fuzz_aead_roundtrip_mutation(&input);
        }

        // 3) تغطية تسلسلات VmInsn المهيكَلة (صالحة مع قفزات وعمليات حسابية، وخارجة عن حدود الذاكرة)
        let valid_insns = [
            VmInsn::PushU8(10),
            VmInsn::PushU8(32),
            VmInsn::Add,
            VmInsn::Store(0),
            VmInsn::Load(0),
            VmInsn::HostEmit,
            VmInsn::Load(0),
            VmInsn::Halt,
        ];
        let encoded_valid = encode_vm_program(&valid_insns, true, true);
        let prog = binary_vm::VerifiedProgram::verify(&encoded_valid).unwrap();
        let (top, out) = prog.execute(100, binary_vm::CAP_EMIT).unwrap();
        assert_eq!(top, 42);
        assert_eq!(out.as_slice(), &[42]);

        let oob_slot_insns = [VmInsn::PushU8(1), VmInsn::Store(99), VmInsn::Halt];
        let encoded_oob = encode_vm_program(&oob_slot_insns, true, false);
        assert_eq!(
            binary_vm::VerifiedProgram::verify(&encoded_oob),
            Err(binary_vm::VmError::MemoryOutOfBounds)
        );
        fuzz_vm_structured(&[1, 1, 8, 1, 5, 1, 7, 3, 10, 0, 11, 0, 12, 11, 0, 0]);
        fuzz_vm_structured(&[1, 0, 3, 1, 5, 10, 99, 0]);

        // 4) تغطية حقل jti مأهول في fuzz_tokens (إزالة jti: None الثابت)
        let mut jti_case = build_structured_jws_fuzz_input(
            0,
            1,
            1,
            0,
            0,
            0,
            1,
            true,
            false,
            1_750_000_100,
            true,
            15,
            false,
            true,
            15,
            true,
            true,
            3_600,
            true,
        );
        append_structured_claims(
            &mut jti_case,
            true,
            0,
            None,
            b"u-jti",
            Some(1_750_000_000),
            1_750_000_600,
            None,
        );
        jti_case.push(1); // jti = Some(...)
        jti_case.push(9); // len = 9
        jti_case.extend_from_slice(b"jti-42-ab");
        assert_eq!(
            fuzz_tokens_with_outcomes(&jti_case),
            Some(Ok(tokens::JwtClaims {
                sub: "u-jti".to_string(),
                iss: "https://auth.example.internal".to_string(),
                aud: tokens::JwtAudience::Single("billing-api".to_string()),
                iat: Some(1_750_000_000),
                exp: 1_750_000_600,
                nbf: None,
                jti: Some("jti-42-ab".to_string()),
            }))
        );

        // 5) اختبار تفاضلي لمداخل مقاطع PE (صالح، W^X مرفوض، وخارج حدود الملف)
        let build_pe_with_section = |raw_ptr: u32, raw_size: u32, chars: u32| -> Vec<u8> {
            let headers_end = 80 + 4 + 20 + 112;
            let mut pe = vec![0u8; headers_end + 40 + 64];
            pe[0..2].copy_from_slice(b"MZ");
            pe[60..64].copy_from_slice(&80u32.to_le_bytes());
            pe[80..84].copy_from_slice(b"PE\0\0");
            pe[84..86].copy_from_slice(&0x8664u16.to_le_bytes());
            pe[86..88].copy_from_slice(&1u16.to_le_bytes());
            pe[100..102].copy_from_slice(&112u16.to_le_bytes());
            pe[104..106].copy_from_slice(&binary_vm::PE32_PLUS_OPTIONAL_MAGIC.to_le_bytes());
            let s = headers_end;
            pe[s..s + 5].copy_from_slice(b".text");
            pe[s + 16..s + 20].copy_from_slice(&raw_size.to_le_bytes());
            pe[s + 20..s + 24].copy_from_slice(&raw_ptr.to_le_bytes());
            pe[s + 36..s + 40].copy_from_slice(&chars.to_le_bytes());
            pe
        };

        let valid_pe = build_pe_with_section(
            (80 + 4 + 20 + 112 + 40) as u32,
            32,
            binary_vm::IMAGE_SCN_MEM_READ | binary_vm::IMAGE_SCN_MEM_EXECUTE,
        );
        fuzz_parse_binary(&valid_pe);

        let rwx_pe = build_pe_with_section(
            (80 + 4 + 20 + 112 + 40) as u32,
            32,
            binary_vm::IMAGE_SCN_MEM_READ
                | binary_vm::IMAGE_SCN_MEM_WRITE
                | binary_vm::IMAGE_SCN_MEM_EXECUTE,
        );
        let rwx_coff = binary_vm::parse_pe_coff_header(&rwx_pe).unwrap();
        assert_eq!(
            binary_vm::parse_pe_section_headers(&rwx_pe, &rwx_coff),
            Err(binary_vm::PeSectionError::WritableExecutableSection { index: 0 })
        );
        fuzz_parse_binary(&rwx_pe);

        let oob_pe = build_pe_with_section(
            (80 + 4 + 20 + 112 + 40) as u32,
            128,
            binary_vm::IMAGE_SCN_MEM_READ,
        );
        let oob_coff = binary_vm::parse_pe_coff_header(&oob_pe).unwrap();
        assert_eq!(
            binary_vm::parse_pe_section_headers(&oob_pe, &oob_coff),
            Err(binary_vm::PeSectionError::SectionOutOfBounds { index: 0 })
        );
        fuzz_parse_binary(&oob_pe);
    }
}
