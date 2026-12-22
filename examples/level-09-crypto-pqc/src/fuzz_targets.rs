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
use crate::tokens;
use arbitrary::{Arbitrary, Unstructured};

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
    }
}

/// دالة هدف Fuzzing لمحلّلات الرموز (`JWS HS256` و `PASETO v4.local` و `PKCE S256`
/// وبدائيات `token_primitives::jwt`) على مدخلات UTF-8 اعتباطية دون `panic!`.
pub fn fuzz_tokens(data: &[u8]) {
    let jws_key = tokens::HmacSigningKey::new([0x5Au8; 32]);
    let policy = tokens::JwsValidationPolicy {
        expected_iss: "https://auth.example.internal".to_string(),
        expected_aud: "billing-api".to_string(),
        pinned_kid: "hs256-key-2026-q1".to_string(),
        now_unix: 1_750_000_100,
        leeway_secs: 30,
    };
    let paseto_key = tokens::PasetoLocalKey::new([0x77u8; 32]);

    let text = String::from_utf8_lossy(data);

    if let Ok(claims) = tokens::verify_jws_hs256_with_typ(&text, &jws_key, &policy, None) {
        assert_eq!(claims.iss, policy.expected_iss);
        assert_eq!(claims.aud, policy.expected_aud);
        assert!(policy.now_unix < claims.exp.saturating_add(policy.leeway_secs));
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
    let deferred_policy = token_primitives::JwtHeaderPolicy {
        algorithm_policy: token_primitives::AlgorithmPolicy::DeferredToKeyEntry,
        expected_typ: None,
        allowed_jku_hosts: &allowed_hosts,
        validate_kid_chars: true,
    };

    let raw_b64 = tokens::base64url_encode(data);
    let first_part = token_primitives::split_jwt_parts(&text, false)
        .ok()
        .map(|(hdr, _, _)| hdr);
    for candidate in [Some(text.as_ref()), Some(raw_b64.as_str()), first_part]
        .into_iter()
        .flatten()
    {
        if let Ok(hdr) = token_primitives::decode_jwt_header(candidate) {
            assert!(token_primitives::validate_jwt_header(&hdr, &empty_allowlist_policy).is_err());
            if token_primitives::validate_jwt_header(&hdr, &allowlist_policy).is_ok() {
                assert!(!hdr.alg.trim().eq_ignore_ascii_case("none"));
                assert!(hdr.crit.is_none());
            }
            if token_primitives::validate_jwt_header(&hdr, &deferred_policy).is_ok() {
                assert!(!hdr.alg.trim().eq_ignore_ascii_case("none"));
                assert!(!hdr.alg.is_empty());
                assert!(!hdr.alg.chars().any(|c| c.is_whitespace() || c.is_control()));
                assert!(hdr.crit.is_none());
            }
        }
    }
}

/// دالة هدف Fuzzing لفك التشفير المصادَق `AES-256-GCM` ([`aead::open_aes_256_gcm`])
/// على مدخلات خام ومهيكَلة عبر `Unstructured` مع التحقق من ثبات جولة التشفير عند أي فك ناجح.
pub fn fuzz_aead_open(data: &[u8]) {
    let fixed_key = aead::SecretKey::new([0x42u8; 32]);
    let fixed_nonce = [0x01u8; 12];

    if let Ok(pt) = aead::open_aes_256_gcm(&fixed_key, &fixed_nonce, b"", data) {
        let re_sealed = aead::seal_aes_256_gcm(&fixed_key, &fixed_nonce, b"", &pt)
            .expect("decrypted AES-256-GCM plaintext must re-seal");
        assert_eq!(re_sealed.as_slice(), data);
    }
    let _ = aead::open_aes_256_gcm(&fixed_key, &fixed_nonce, data, data);

    let mut u = Unstructured::new(data);
    if let (Ok(key_bytes), Ok(nonce)) = (u.arbitrary::<[u8; 32]>(), u.arbitrary::<[u8; 12]>()) {
        let remaining = u.len();
        if let Ok(aad_len) = u.int_in_range(0..=remaining) {
            if let Ok(aad) = u.bytes(aad_len) {
                let ct_len = u.len();
                if let Ok(ciphertext) = u.bytes(ct_len) {
                    let key = aead::SecretKey::new(key_bytes);
                    if let Ok(pt) = aead::open_aes_256_gcm(&key, &nonce, aad, ciphertext) {
                        let re_sealed = aead::seal_aes_256_gcm(&key, &nonce, aad, &pt)
                            .expect("decrypted AES-256-GCM plaintext must re-seal");
                        assert_eq!(re_sealed.as_slice(), ciphertext);
                    }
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

    if hdr.e_shnum > 0 && hdr.e_shstrndx >= hdr.e_shnum {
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

/// هدف اختبار تفاضلي (`Differential Fuzzing`) يقارن محلّلات `ELF64` و `PE/COFF`
/// بالمحلّل المرجعي المبسّط لاكتشاف أي خطأ منطقي صامت بلا `panic!`.
pub fn fuzz_differential_binary(data: &[u8]) {
    assert_eq!(
        binary_vm::parse_elf64_header(data).ok(),
        elf64_header_oracle(data),
        "ELF64 differential mismatch"
    );
    assert_eq!(
        binary_vm::parse_pe_coff_header(data).ok(),
        pe_coff_oracle(data),
        "PE/COFF differential mismatch"
    );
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
        let jws_key = tokens::HmacSigningKey::new([0x5Au8; 32]);
        let claims = tokens::JwtClaims {
            sub: "user-42".to_string(),
            iss: "https://auth.example.internal".to_string(),
            aud: "billing-api".to_string(),
            iat: 1_750_000_000,
            exp: 1_750_000_600,
            nbf: Some(1_750_000_000),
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
}
