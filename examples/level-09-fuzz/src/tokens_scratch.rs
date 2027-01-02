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
            BorrowedJwtAudience::Single(single_aud) => {
                serde_json::to_writer(&mut *out, single_aud)?
            }
            BorrowedJwtAudience::Pair([first_aud, second_aud]) => {
                out.push(b'[');
                serde_json::to_writer(&mut *out, first_aud)?;
                out.push(b',');
                serde_json::to_writer(&mut *out, second_aud)?;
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

pub(crate) struct ForgedHeaderScratch {
    pub(crate) alg_hdr: level_09_crypto_pqc::tokens::JwtHeader,
    pub(crate) jku_hdr: level_09_crypto_pqc::tokens::JwtHeader,
    pub(crate) x5u_hdr: level_09_crypto_pqc::tokens::JwtHeader,
    pub(crate) crit_hdr: level_09_crypto_pqc::tokens::JwtHeader,
    pub(crate) kid_hdr: level_09_crypto_pqc::tokens::JwtHeader,
    pub(crate) typ_hdr: level_09_crypto_pqc::tokens::JwtHeader,
}

impl ForgedHeaderScratch {
    const fn empty_header() -> level_09_crypto_pqc::tokens::JwtHeader {
        level_09_crypto_pqc::tokens::JwtHeader {
            alg: String::new(),
            kid: None,
            typ: None,
            jku: None,
            x5u: None,
            crit: None,
        }
    }

    pub(crate) const fn new() -> Self {
        Self {
            alg_hdr: Self::empty_header(),
            jku_hdr: Self::empty_header(),
            x5u_hdr: Self::empty_header(),
            crit_hdr: Self::empty_header(),
            kid_hdr: Self::empty_header(),
            typ_hdr: Self::empty_header(),
        }
    }
}

const fn empty_jwt_claims_single() -> level_09_crypto_pqc::tokens::JwtClaims {
    level_09_crypto_pqc::tokens::JwtClaims {
        sub: String::new(),
        iss: String::new(),
        aud: level_09_crypto_pqc::tokens::JwtAudience::Single(String::new()),
        jti: None,
        iat: None,
        exp: 0,
        nbf: None,
    }
}

const fn empty_jwt_claims_multi() -> level_09_crypto_pqc::tokens::JwtClaims {
    level_09_crypto_pqc::tokens::JwtClaims {
        sub: String::new(),
        iss: String::new(),
        aud: level_09_crypto_pqc::tokens::JwtAudience::Multiple(Vec::new()),
        jti: None,
        iat: None,
        exp: 0,
        nbf: None,
    }
}

fn zeroize_jwt_claims(claims: &mut level_09_crypto_pqc::tokens::JwtClaims) {
    use sha2::digest::zeroize::Zeroize as _;
    claims.sub.zeroize();
    claims.iss.zeroize();
    match &mut claims.aud {
        level_09_crypto_pqc::tokens::JwtAudience::Single(single_aud) => single_aud.zeroize(),
        level_09_crypto_pqc::tokens::JwtAudience::Multiple(aud_list) => {
            for aud in aud_list.iter_mut() {
                aud.zeroize();
            }
        }
    }
    if let Some(jti) = &mut claims.jti {
        jti.zeroize();
    }
}

fn zeroize_jwt_header(hdr: &mut level_09_crypto_pqc::tokens::JwtHeader) {
    use sha2::digest::zeroize::Zeroize as _;
    hdr.alg.zeroize();
    if let Some(kid) = &mut hdr.kid {
        kid.zeroize();
    }
    if let Some(typ) = &mut hdr.typ {
        typ.zeroize();
    }
    if let Some(jku) = &mut hdr.jku {
        jku.zeroize();
    }
    if let Some(x5u) = &mut hdr.x5u {
        x5u.zeroize();
    }
    if let Some(crit) = &mut hdr.crit {
        for item in crit.iter_mut() {
            item.zeroize();
        }
    }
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
    // Reusable scratch for gated sub-harnesses (claims hooks, EdDSA/primitives roundtrips,
    // JWS signing roundtrip, forged headers, and encoding/SafeJwtHeader).
    pub(crate) hook_claims_single: level_09_crypto_pqc::tokens::JwtClaims,
    pub(crate) hook_claims_multi: level_09_crypto_pqc::tokens::JwtClaims,
    pub(crate) eddsa_claims: level_09_crypto_pqc::tokens::JwtClaims,
    pub(crate) eddsa_fuzzed_kid: String,
    pub(crate) eddsa_jku_header: level_09_crypto_pqc::tokens::JwtHeader,
    pub(crate) primitives_rt_claims: level_09_crypto_pqc::tokens::JwtClaims,
    pub(crate) signing_claims_with_jti: level_09_crypto_pqc::tokens::JwtClaims,
    pub(crate) signing_claims_no_jti: level_09_crypto_pqc::tokens::JwtClaims,
    pub(crate) signing_fuzzed_kid: String,
    pub(crate) signing_fuzzed_typ: String,
    pub(crate) forged_extra: String,
    pub(crate) forged_headers: ForgedHeaderScratch,
    pub(crate) enc_typ: String,
    pub(crate) enc_kid: String,
    pub(crate) enc_alg: String,
    pub(crate) enc_jku: String,
    pub(crate) enc_x5u: String,
    pub(crate) enc_crit: String,
    pub(crate) enc_b64_decoded: Vec<u8>,
    pub(crate) enc_b64_reencoded: Vec<u8>,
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
            hook_claims_single: empty_jwt_claims_single(),
            hook_claims_multi: empty_jwt_claims_multi(),
            eddsa_claims: empty_jwt_claims_single(),
            eddsa_fuzzed_kid: String::new(),
            eddsa_jku_header: ForgedHeaderScratch::empty_header(),
            primitives_rt_claims: empty_jwt_claims_single(),
            signing_claims_with_jti: empty_jwt_claims_single(),
            signing_claims_no_jti: empty_jwt_claims_single(),
            signing_fuzzed_kid: String::new(),
            signing_fuzzed_typ: String::new(),
            forged_extra: String::new(),
            forged_headers: ForgedHeaderScratch::new(),
            enc_typ: String::new(),
            enc_kid: String::new(),
            enc_alg: String::new(),
            enc_jku: String::new(),
            enc_x5u: String::new(),
            enc_crit: String::new(),
            enc_b64_decoded: Vec::new(),
            enc_b64_reencoded: Vec::new(),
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
            hook_claims_single,
            hook_claims_multi,
            eddsa_claims,
            eddsa_fuzzed_kid,
            eddsa_jku_header,
            primitives_rt_claims,
            signing_claims_with_jti,
            signing_claims_no_jti,
            signing_fuzzed_kid,
            signing_fuzzed_typ,
            forged_extra,
            forged_headers,
            enc_typ,
            enc_kid,
            enc_alg,
            enc_jku,
            enc_x5u,
            enc_crit,
            enc_b64_decoded,
            enc_b64_reencoded,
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
        zeroize_jwt_claims(hook_claims_single);
        zeroize_jwt_claims(hook_claims_multi);
        zeroize_jwt_claims(eddsa_claims);
        eddsa_fuzzed_kid.zeroize();
        zeroize_jwt_header(eddsa_jku_header);
        zeroize_jwt_claims(primitives_rt_claims);
        zeroize_jwt_claims(signing_claims_with_jti);
        zeroize_jwt_claims(signing_claims_no_jti);
        signing_fuzzed_kid.zeroize();
        signing_fuzzed_typ.zeroize();
        forged_extra.zeroize();
        zeroize_jwt_header(&mut forged_headers.alg_hdr);
        zeroize_jwt_header(&mut forged_headers.jku_hdr);
        zeroize_jwt_header(&mut forged_headers.x5u_hdr);
        zeroize_jwt_header(&mut forged_headers.crit_hdr);
        zeroize_jwt_header(&mut forged_headers.kid_hdr);
        zeroize_jwt_header(&mut forged_headers.typ_hdr);
        enc_typ.zeroize();
        enc_kid.zeroize();
        enc_alg.zeroize();
        enc_jku.zeroize();
        enc_x5u.zeroize();
        enc_crit.zeroize();
        enc_b64_decoded.zeroize();
        enc_b64_reencoded.zeroize();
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

pub(crate) fn take_bounded_str_into(
    unstructured: &mut Unstructured<'_>,
    max_len: usize,
    out: &mut String,
) {
    let bytes = take_bounded_bytes(unstructured, max_len).unwrap_or(&[]);
    utf8_lossy_into(bytes, out);
}

pub(crate) fn set_str(out: &mut String, value: &str) {
    out.clear();
    out.push_str(value);
}

pub(crate) fn encode_base64url_into_buf<'a>(input: &[u8], buf: &'a mut Vec<u8>) -> &'a str {
    let encoded_len = crate::assert_some(
        token_primitives::base64url_encoded_len(input.len()),
        "fuzz input base64url length fits in usize",
    );
    buf.resize(encoded_len, 0);
    crate::assert_ok(
        token_primitives::base64url_encode_into(input, buf),
        "resized buffer fits base64url output",
    )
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
        if let Some(value) = val {
            out.extend_from_slice(b",\"");
            out.extend_from_slice(field.as_bytes());
            out.extend_from_slice(b"\":");
            serde_json::to_writer(&mut *out, value)?;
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
    unstructured: &mut Unstructured<'_>,
    fuzzed_policy: &level_09_crypto_pqc::tokens::JwtValidationPolicy<'_>,
    use_structured_claims: bool,
    scratch: &mut TokenFuzzScratch,
) {
    scratch.claims_bytes.clear();
    if use_structured_claims {
        let iss: &str = if unstructured.arbitrary::<bool>().unwrap_or(true) {
            fuzzed_policy.expected_iss()
        } else {
            take_bounded_str_into(unstructured, 32, &mut scratch.claims_iss);
            scratch.claims_iss.as_str()
        };
        let aud = match unstructured.arbitrary::<u8>().unwrap_or(0) % 4 {
            0 => BorrowedJwtAudience::Single(fuzzed_policy.expected_aud()),
            1 => {
                take_bounded_str_into(unstructured, 16, &mut scratch.claims_aud_a);
                BorrowedJwtAudience::Pair([
                    scratch.claims_aud_a.as_str(),
                    fuzzed_policy.expected_aud(),
                ])
            }
            2 => BorrowedJwtAudience::Empty,
            _ => {
                take_bounded_str_into(unstructured, 32, &mut scratch.claims_aud_a);
                BorrowedJwtAudience::Single(scratch.claims_aud_a.as_str())
            }
        };
        take_bounded_str_into(unstructured, 32, &mut scratch.claims_sub);
        let iat = unstructured
            .arbitrary::<bool>()
            .unwrap_or(true)
            .then(|| unstructured.arbitrary::<u64>().unwrap_or(0));
        let exp = unstructured.arbitrary::<u64>().unwrap_or(0);
        let nbf = unstructured
            .arbitrary::<bool>()
            .unwrap_or(false)
            .then(|| unstructured.arbitrary::<u64>().unwrap_or(0));
        let jti = if unstructured.arbitrary::<bool>().unwrap_or(false) {
            take_bounded_str_into(unstructured, 32, &mut scratch.claims_jti);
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
            .extend_from_slice(take_bounded_bytes(unstructured, 512).unwrap_or(&[]));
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
