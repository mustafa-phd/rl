//! مخازن مؤقتة قابلة لإعادة الاستخدام وهياكل ادّعاءات مستعارة (`BorrowedJwtClaims`)
//! لأهداف الاختبار العشوائي في `tokens.rs` لإلغاء تخصيصات الكومة لكل تكرار في الحالة المستقرة.

use crate::take_bounded_bytes;
use arbitrary::Unstructured;
use std::cell::RefCell;

pub(crate) enum BorrowedJwtAudience<'a> {
    Single(&'a str),
    Pair([&'a str; 2]),
    Empty,
}

pub(crate) struct BorrowedJwtClaims<'a> {
    pub(crate) sub: &'a str,
    pub(crate) iss: &'a str,
    pub(crate) aud: BorrowedJwtAudience<'a>,
    pub(crate) iat: Option<u64>,
    pub(crate) exp: u64,
    pub(crate) nbf: Option<u64>,
    pub(crate) jti: Option<&'a str>,
}

impl BorrowedJwtClaims<'_> {
    pub(crate) fn write_json(&self, out: &mut Vec<u8>) -> serde_json::Result<()> {
        out.clear();
        out.extend_from_slice(br#"{"sub":"#);
        serde_json::to_writer(&mut *out, self.sub)?;
        out.extend_from_slice(br#","iss":"#);
        serde_json::to_writer(&mut *out, self.iss)?;
        out.extend_from_slice(br#","aud":"#);
        match self.aud {
            BorrowedJwtAudience::Single(s) => serde_json::to_writer(&mut *out, s)?,
            BorrowedJwtAudience::Pair([a, b]) => {
                out.push(b'[');
                serde_json::to_writer(&mut *out, a)?;
                out.push(b',');
                serde_json::to_writer(&mut *out, b)?;
                out.push(b']');
            }
            BorrowedJwtAudience::Empty => out.extend_from_slice(b"[]"),
        }
        if let Some(iat) = self.iat {
            out.extend_from_slice(br#","iat":"#);
            serde_json::to_writer(&mut *out, &iat)?;
        }
        out.extend_from_slice(br#","exp":"#);
        serde_json::to_writer(&mut *out, &self.exp)?;
        if let Some(nbf) = self.nbf {
            out.extend_from_slice(br#","nbf":"#);
            serde_json::to_writer(&mut *out, &nbf)?;
        }
        if let Some(jti) = self.jti {
            out.extend_from_slice(br#","jti":"#);
            serde_json::to_writer(&mut *out, jti)?;
        }
        out.push(b'}');
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(crate) struct FuzzedJwsHeaderPresence {
    pub(crate) has_kid: bool,
    pub(crate) has_typ: bool,
    pub(crate) has_jku: bool,
    pub(crate) has_x5u: bool,
    pub(crate) has_crit: bool,
}

pub(crate) struct TokenFuzzScratch {
    pub(crate) text: String,
    pub(crate) raw_b64: Vec<u8>,
    pub(crate) header_json: Vec<u8>,
    pub(crate) claims_bytes: Vec<u8>,
    pub(crate) header_b64: Vec<u8>,
    pub(crate) claims_b64: Vec<u8>,
    pub(crate) signing_input: String,
    pub(crate) sig_b64: Vec<u8>,
    pub(crate) signed_token: String,
    pub(crate) tampered_assertion: Vec<u8>,
    pub(crate) paseto_body: Vec<u8>,
    pub(crate) paseto_body_b64: Vec<u8>,
    pub(crate) paseto_footer: Vec<u8>,
    pub(crate) paseto_footer_b64: Vec<u8>,
    pub(crate) paseto_mutated_token: String,
    pub(crate) hdr_alg: String,
    pub(crate) hdr_kid: String,
    pub(crate) hdr_typ: String,
    pub(crate) hdr_jku: String,
    pub(crate) hdr_x5u: String,
    pub(crate) hdr_crit: String,
    pub(crate) claims_sub: String,
    pub(crate) claims_iss: String,
    pub(crate) claims_aud_a: String,
    pub(crate) claims_jti: String,
    pub(crate) tampered_eddsa: Vec<u8>,
}

impl TokenFuzzScratch {
    pub(crate) const fn new() -> Self {
        Self {
            text: String::new(),
            raw_b64: Vec::new(),
            header_json: Vec::new(),
            claims_bytes: Vec::new(),
            header_b64: Vec::new(),
            claims_b64: Vec::new(),
            signing_input: String::new(),
            sig_b64: Vec::new(),
            signed_token: String::new(),
            tampered_assertion: Vec::new(),
            paseto_body: Vec::new(),
            paseto_body_b64: Vec::new(),
            paseto_footer: Vec::new(),
            paseto_footer_b64: Vec::new(),
            paseto_mutated_token: String::new(),
            hdr_alg: String::new(),
            hdr_kid: String::new(),
            hdr_typ: String::new(),
            hdr_jku: String::new(),
            hdr_x5u: String::new(),
            hdr_crit: String::new(),
            claims_sub: String::new(),
            claims_iss: String::new(),
            claims_aud_a: String::new(),
            claims_jti: String::new(),
            tampered_eddsa: Vec::new(),
        }
    }

    pub(crate) fn hdr_kid(&self, presence: FuzzedJwsHeaderPresence) -> Option<&str> {
        presence.has_kid.then_some(self.hdr_kid.as_str())
    }

    pub(crate) fn hdr_jku(&self, presence: FuzzedJwsHeaderPresence) -> Option<&str> {
        presence.has_jku.then_some(self.hdr_jku.as_str())
    }

    pub(crate) fn hdr_x5u(&self, presence: FuzzedJwsHeaderPresence) -> Option<&str> {
        presence.has_x5u.then_some(self.hdr_x5u.as_str())
    }
}

impl Drop for TokenFuzzScratch {
    fn drop(&mut self) {
        use sha2::digest::zeroize::Zeroize as _;
        let Self {
            text,
            raw_b64,
            header_json,
            claims_bytes,
            header_b64,
            claims_b64,
            signing_input,
            sig_b64,
            signed_token,
            tampered_assertion,
            paseto_body,
            paseto_body_b64,
            paseto_footer,
            paseto_footer_b64,
            paseto_mutated_token,
            hdr_alg,
            hdr_kid,
            hdr_typ,
            hdr_jku,
            hdr_x5u,
            hdr_crit,
            claims_sub,
            claims_iss,
            claims_aud_a,
            claims_jti,
            tampered_eddsa,
        } = self;
        text.zeroize();
        raw_b64.zeroize();
        header_json.zeroize();
        claims_bytes.zeroize();
        header_b64.zeroize();
        claims_b64.zeroize();
        signing_input.zeroize();
        sig_b64.zeroize();
        signed_token.zeroize();
        tampered_assertion.zeroize();
        paseto_body.zeroize();
        paseto_body_b64.zeroize();
        paseto_footer.zeroize();
        paseto_footer_b64.zeroize();
        paseto_mutated_token.zeroize();
        hdr_alg.zeroize();
        hdr_kid.zeroize();
        hdr_typ.zeroize();
        hdr_jku.zeroize();
        hdr_x5u.zeroize();
        hdr_crit.zeroize();
        claims_sub.zeroize();
        claims_iss.zeroize();
        claims_aud_a.zeroize();
        claims_jti.zeroize();
        tampered_eddsa.zeroize();
    }
}

thread_local! {
    pub(crate) static TOKEN_FUZZ_SCRATCH: RefCell<TokenFuzzScratch> =
        const { RefCell::new(TokenFuzzScratch::new()) };
}

pub(crate) fn utf8_lossy_into(data: &[u8], out: &mut String) {
    out.clear();
    out.reserve(data.len());
    for chunk in data.utf8_chunks() {
        out.push_str(chunk.valid());
        if !chunk.invalid().is_empty() {
            out.push('\u{FFFD}');
        }
    }
}

pub(crate) fn take_bounded_str_into(u: &mut Unstructured<'_>, max_len: usize, out: &mut String) {
    let bytes = take_bounded_bytes(u, max_len).unwrap_or(&[]);
    utf8_lossy_into(bytes, out);
}

pub(crate) fn set_str(out: &mut String, s: &str) {
    out.clear();
    out.push_str(s);
}

pub(crate) fn encode_base64url_into_buf<'a>(input: &[u8], buf: &'a mut Vec<u8>) -> &'a str {
    let encoded_len = token_primitives::base64url_encoded_len(input.len())
        .expect("fuzz input base64url length fits in usize");
    buf.resize(encoded_len, 0);
    token_primitives::base64url_encode_into(input, buf)
        .expect("resized buffer fits base64url output")
}

pub(crate) fn write_jws_header_json(
    out: &mut Vec<u8>,
    alg: &str,
    kid: Option<&str>,
    typ: Option<&str>,
    jku: Option<&str>,
    x5u: Option<&str>,
    crit: Option<&str>,
) -> serde_json::Result<()> {
    out.clear();
    out.extend_from_slice(br#"{"alg":"#);
    serde_json::to_writer(&mut *out, alg)?;
    for (field, val) in [("kid", kid), ("typ", typ), ("jku", jku), ("x5u", x5u)] {
        if let Some(v) = val {
            out.extend_from_slice(b",\"");
            out.extend_from_slice(field.as_bytes());
            out.extend_from_slice(b"\":");
            serde_json::to_writer(&mut *out, v)?;
        }
    }
    if let Some(item) = crit {
        out.extend_from_slice(br#","crit":["#);
        serde_json::to_writer(&mut *out, item)?;
        out.push(b']');
    }
    out.push(b'}');
    Ok(())
}

pub(crate) fn populate_fuzzed_jws_claims(
    u: &mut Unstructured<'_>,
    fuzzed_policy: &level_09_crypto_pqc::tokens::JwtValidationPolicy<'_>,
    use_structured_claims: bool,
    scratch: &mut TokenFuzzScratch,
) {
    scratch.claims_bytes.clear();
    if use_structured_claims {
        let iss: &str = if u.arbitrary::<bool>().unwrap_or(true) {
            fuzzed_policy.expected_iss()
        } else {
            take_bounded_str_into(u, 32, &mut scratch.claims_iss);
            scratch.claims_iss.as_str()
        };
        let aud = match u.arbitrary::<u8>().unwrap_or(0) % 4 {
            0 => BorrowedJwtAudience::Single(fuzzed_policy.expected_aud()),
            1 => {
                take_bounded_str_into(u, 16, &mut scratch.claims_aud_a);
                BorrowedJwtAudience::Pair([
                    scratch.claims_aud_a.as_str(),
                    fuzzed_policy.expected_aud(),
                ])
            }
            2 => BorrowedJwtAudience::Empty,
            _ => {
                take_bounded_str_into(u, 32, &mut scratch.claims_aud_a);
                BorrowedJwtAudience::Single(scratch.claims_aud_a.as_str())
            }
        };
        take_bounded_str_into(u, 32, &mut scratch.claims_sub);
        let iat = u
            .arbitrary::<bool>()
            .unwrap_or(true)
            .then(|| u.arbitrary::<u64>().unwrap_or(0));
        let exp = u.arbitrary::<u64>().unwrap_or(0);
        let nbf = u
            .arbitrary::<bool>()
            .unwrap_or(false)
            .then(|| u.arbitrary::<u64>().unwrap_or(0));
        let jti = if u.arbitrary::<bool>().unwrap_or(false) {
            take_bounded_str_into(u, 32, &mut scratch.claims_jti);
            Some(scratch.claims_jti.as_str())
        } else {
            None
        };
        let claims = BorrowedJwtClaims {
            sub: scratch.claims_sub.as_str(),
            iss,
            aud,
            iat,
            exp,
            nbf,
            jti,
        };
        let _ = claims.write_json(&mut scratch.claims_bytes);
    } else {
        scratch
            .claims_bytes
            .extend_from_slice(take_bounded_bytes(u, 512).unwrap_or(&[]));
    }
}

pub(crate) fn sign_fuzzed_jws_into_scratch(
    jws_key: &level_09_crypto_pqc::tokens::Hs256Key,
    presence: FuzzedJwsHeaderPresence,
    scratch: &mut TokenFuzzScratch,
) -> Option<()> {
    write_jws_header_json(
        &mut scratch.header_json,
        scratch.hdr_alg.as_str(),
        presence.has_kid.then_some(scratch.hdr_kid.as_str()),
        presence.has_typ.then_some(scratch.hdr_typ.as_str()),
        presence.has_jku.then_some(scratch.hdr_jku.as_str()),
        presence.has_x5u.then_some(scratch.hdr_x5u.as_str()),
        presence.has_crit.then_some(scratch.hdr_crit.as_str()),
    )
    .ok()?;

    let header_b64 = encode_base64url_into_buf(&scratch.header_json, &mut scratch.header_b64);
    let claims_b64 = encode_base64url_into_buf(&scratch.claims_bytes, &mut scratch.claims_b64);
    scratch.signing_input.clear();
    scratch.signing_input.push_str(header_b64);
    scratch.signing_input.push('.');
    scratch.signing_input.push_str(claims_b64);
    let mac =
        level_09_crypto_pqc::tokens::compute_hs256_mac(jws_key, scratch.signing_input.as_bytes());
    let sig_b64 = encode_base64url_into_buf(mac.as_slice(), &mut scratch.sig_b64);
    scratch.signed_token.clear();
    scratch.signed_token.push_str(&scratch.signing_input);
    scratch.signed_token.push('.');
    scratch.signed_token.push_str(sig_b64);
    Some(())
}

const MAX_FUZZ_PUBLIC_MSG_LEN: usize = 512;
const MAX_FUZZ_PUBLIC_FOOTER_LEN: usize = 256;
const MAX_FUZZ_PUBLIC_IMPLICIT_LEN: usize = 128;
const SCRATCH_TOKEN_CAP: usize = 2048;

struct PasetoPublicFuzzScratch {
    raw_text: String,
    token_buf: Vec<u8>,
    tampered_buf: Vec<u8>,
    msg_out: Vec<u8>,
    footer_out: Vec<u8>,
    alt_implicit: Vec<u8>,
}

impl PasetoPublicFuzzScratch {
    fn new() -> Self {
        Self {
            raw_text: String::with_capacity(SCRATCH_TOKEN_CAP),
            token_buf: vec![0u8; SCRATCH_TOKEN_CAP],
            tampered_buf: vec![0u8; SCRATCH_TOKEN_CAP],
            msg_out: vec![0u8; MAX_FUZZ_PUBLIC_MSG_LEN + 64],
            footer_out: vec![0u8; MAX_FUZZ_PUBLIC_FOOTER_LEN + 64],
            alt_implicit: Vec::with_capacity(MAX_FUZZ_PUBLIC_IMPLICIT_LEN + 1),
        }
    }
}

thread_local! {
    static PUBLIC_SCRATCH: RefCell<PasetoPublicFuzzScratch> =
        RefCell::new(PasetoPublicFuzzScratch::new());
}

/// هدف اختبار عشوائي خالٍ من الهلع لـ `PASETO v4.public` (`Ed25519` فوق `PAE([h, m, f, i])`)
/// يغطي المسار الخام غير الموثوق ودورة التوقيع والتحقق والعبث وفصل سياق الادعاء الضمني.
pub fn fuzz_paseto_v4_public(data: &[u8]) {
    PUBLIC_SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();
        fuzz_paseto_v4_public_with_scratch(data, &mut scratch);
    });
}

fn fuzz_paseto_v4_public_with_scratch(data: &[u8], scratch: &mut PasetoPublicFuzzScratch) {
    use ed25519_dalek::SigningKey;
    use level_09_crypto_pqc::tokens::{
        CanonicalEd25519Key, PASETO_V4_PUBLIC_HEADER, PrimitiveError, sign_paseto_v4_public_into,
        verify_paseto_v4_public_into,
    };

    utf8_lossy_into(
        &data[..data.len().min(SCRATCH_TOKEN_CAP)],
        &mut scratch.raw_text,
    );
    let fixed_vk = CanonicalEd25519Key::try_from_verifying_key(
        SigningKey::from_bytes(&[0x55u8; 32]).verifying_key(),
    )
    .expect("fixed Ed25519 verifying key is canonical");

    scratch.msg_out.fill(0xA5);
    scratch.footer_out.fill(0x5A);
    if verify_paseto_v4_public_into(
        &fixed_vk,
        &scratch.raw_text,
        b"",
        &mut scratch.msg_out,
        &mut scratch.footer_out,
    )
    .is_err()
    {
        assert!(scratch.msg_out.iter().all(|&b| b == 0xA5));
        assert!(scratch.footer_out.iter().all(|&b| b == 0x5A));
    }

    let mut u = Unstructured::new(data);
    let Ok(seed) = u.arbitrary::<[u8; 32]>() else {
        return;
    };
    let Ok(message) = take_bounded_bytes(&mut u, MAX_FUZZ_PUBLIC_MSG_LEN) else {
        return;
    };
    let Ok(footer) = take_bounded_bytes(&mut u, MAX_FUZZ_PUBLIC_FOOTER_LEN) else {
        return;
    };
    let Ok(implicit) = take_bounded_bytes(&mut u, MAX_FUZZ_PUBLIC_IMPLICIT_LEN) else {
        return;
    };
    let flip_idx = u.arbitrary::<u16>().unwrap_or(0) as usize;

    let signing_key = SigningKey::from_bytes(&seed);
    let Ok(verifying_key) =
        CanonicalEd25519Key::try_from_verifying_key(signing_key.verifying_key())
    else {
        return;
    };

    let signed_len = match sign_paseto_v4_public_into(
        &signing_key,
        message,
        footer,
        implicit,
        &mut scratch.token_buf,
    ) {
        Ok(tok) => {
            assert!(tok.expose_secret().starts_with(PASETO_V4_PUBLIC_HEADER));
            tok.expose_secret().len()
        }
        Err(_) => return,
    };
    let token_str = std::str::from_utf8(&scratch.token_buf[..signed_len])
        .expect("signed PASETO v4.public token must be valid UTF-8");

    let (v_msg, v_footer) = verify_paseto_v4_public_into(
        &verifying_key,
        token_str,
        implicit,
        &mut scratch.msg_out,
        &mut scratch.footer_out,
    )
    .expect("valid signed PASETO v4.public token must verify");
    assert_eq!(v_msg, message);
    assert_eq!(v_footer, footer);

    let mut wrong_seed = seed;
    wrong_seed[0] ^= 0x01;
    if let Ok(wrong_vk) = CanonicalEd25519Key::try_from_verifying_key(
        SigningKey::from_bytes(&wrong_seed).verifying_key(),
    ) {
        scratch.msg_out.fill(0xC3);
        scratch.footer_out.fill(0x3C);
        assert_eq!(
            verify_paseto_v4_public_into(
                &wrong_vk,
                token_str,
                implicit,
                &mut scratch.msg_out,
                &mut scratch.footer_out,
            ),
            Err(PrimitiveError::PasetoVerificationFailed)
        );
        assert!(scratch.msg_out.iter().all(|&b| b == 0xC3));
        assert!(scratch.footer_out.iter().all(|&b| b == 0x3C));
    }

    scratch.alt_implicit.clear();
    scratch.alt_implicit.extend_from_slice(implicit);
    scratch.alt_implicit.push(0x01);
    assert_eq!(
        verify_paseto_v4_public_into(
            &verifying_key,
            token_str,
            &scratch.alt_implicit,
            &mut scratch.msg_out,
            &mut scratch.footer_out,
        ),
        Err(PrimitiveError::PasetoVerificationFailed)
    );

    scratch.tampered_buf[..signed_len].copy_from_slice(&scratch.token_buf[..signed_len]);
    let pos = flip_idx % signed_len;
    scratch.tampered_buf[pos] = if scratch.tampered_buf[pos] == b'A' {
        b'B'
    } else {
        b'A'
    };
    if let Ok(tampered_str) = std::str::from_utf8(&scratch.tampered_buf[..signed_len]) {
        assert!(
            verify_paseto_v4_public_into(
                &verifying_key,
                tampered_str,
                implicit,
                &mut scratch.msg_out,
                &mut scratch.footer_out,
            )
            .is_err()
        );
    }

    let mut tiny = [0u8; 4];
    assert!(matches!(
        sign_paseto_v4_public_into(&signing_key, message, footer, implicit, &mut tiny),
        Err(PrimitiveError::OutputBufferTooSmall { .. })
    ));
}
