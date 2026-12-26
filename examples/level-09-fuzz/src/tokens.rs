//! أهداف الاختبار العشوائي لأمن الرموز (`JWS HS256`، `PASETO v4.local`، `PKCE S256`، و`PAE`).

use crate::{take_bounded_bytes, take_bounded_string};
use arbitrary::Unstructured;
use level_09_crypto_pqc::tokens;
use std::borrow::Cow;
use std::cell::RefCell;
use std::sync::OnceLock;

static ALLOWED_HOSTS: OnceLock<
    [token_primitives::ValidatedAuthority<'static, token_primitives::HttpsUrl>; 4],
> = OnceLock::new();

fn allowed_hosts()
-> &'static [token_primitives::ValidatedAuthority<'static, token_primitives::HttpsUrl>; 4] {
    ALLOWED_HOSTS.get_or_init(|| {
        [
            "auth.example.com",
            "auth.example.com:8443",
            "[2001:db8::1]",
            "[2001:db8::1]:8443",
        ]
        .map(|h| {
            token_primitives::ValidatedAuthority::<token_primitives::HttpsUrl>::parse_authority(h)
                .unwrap()
        })
    })
}

fn take_str(u: &mut Unstructured<'_>, max_len: usize) -> String {
    take_bounded_string(u, max_len).unwrap_or_default()
}

struct TokenFuzzScratch {
    text: String,
    raw_b64: Vec<u8>,
    header_json: Vec<u8>,
    claims_bytes: Vec<u8>,
    header_b64: Vec<u8>,
    claims_b64: Vec<u8>,
    signing_input: String,
    sig_b64: Vec<u8>,
    signed_token: String,
    tampered_assertion: Vec<u8>,
    paseto_body: Vec<u8>,
    paseto_body_b64: Vec<u8>,
    paseto_footer: Vec<u8>,
    paseto_footer_b64: Vec<u8>,
    paseto_mutated_token: String,
}

impl TokenFuzzScratch {
    const fn new() -> Self {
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
        }
    }
}

thread_local! {
    static TOKEN_FUZZ_SCRATCH: RefCell<TokenFuzzScratch> =
        const { RefCell::new(TokenFuzzScratch::new()) };
}

fn utf8_lossy_into(data: &[u8], out: &mut String) {
    out.clear();
    out.reserve(data.len());
    for chunk in data.utf8_chunks() {
        out.push_str(chunk.valid());
        if !chunk.invalid().is_empty() {
            out.push('\u{FFFD}');
        }
    }
}

fn encode_base64url_into_buf<'a>(input: &[u8], buf: &'a mut Vec<u8>) -> &'a str {
    let encoded_len = token_primitives::base64url_encoded_len(input.len())
        .expect("fuzz input base64url length fits in usize");
    buf.resize(encoded_len, 0);
    token_primitives::base64url_encode_into(input, buf)
        .expect("resized buffer fits base64url output")
}

fn write_jws_header_json(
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

fn assert_canonical_ed25519_invariant(candidate: &[u8; 32]) {
    let top = candidate[31] & 0x7F;
    let canonical_y =
        top < 0x7F || candidate[1..31].iter().any(|&b| b != 0xFF) || candidate[0] < 0xED;
    match token_primitives::CanonicalEd25519Key::try_from_bytes(candidate) {
        Ok(key) => {
            assert!(canonical_y);
            assert_eq!(key.as_bytes(), candidate);
            assert!(!key.verifying_key().is_weak());
            assert_eq!(
                token_primitives::CanonicalEd25519Key::try_from_verifying_key(*key.verifying_key()),
                Ok(key)
            );
        }
        Err(token_primitives::Ed25519KeyError::NonCanonicalEncoding) => {
            assert!(!canonical_y);
        }
        Err(
            token_primitives::Ed25519KeyError::InvalidCurvePoint
            | token_primitives::Ed25519KeyError::WeakKey,
        ) => {
            assert!(canonical_y);
        }
    }
}

fn fuzz_canonical_ed25519_key(data: &[u8]) {
    let mut u = Unstructured::new(data);
    if let Ok(raw_key) = u.arbitrary::<[u8; 32]>() {
        assert_canonical_ed25519_invariant(&raw_key);
    }

    // طفرات حدودية حتمية: y >= p غير قياسية ونقاط رتبة صغيرة/ضعيفة
    let mut k = [0xFFu8; 32];
    let expected_err = match data.first().copied().unwrap_or(0) % 5 {
        0 => {
            k[0] = 0xED;
            k[31] = 0x7F;
            token_primitives::Ed25519KeyError::NonCanonicalEncoding
        }
        1 => {
            k[0] = 0xED;
            token_primitives::Ed25519KeyError::NonCanonicalEncoding
        }
        2 => token_primitives::Ed25519KeyError::NonCanonicalEncoding,
        3 => {
            k = [0u8; 32];
            k[0] = 1;
            token_primitives::Ed25519KeyError::WeakKey
        }
        _ => {
            k = [0u8; 32];
            token_primitives::Ed25519KeyError::WeakKey
        }
    };
    assert_eq!(
        token_primitives::CanonicalEd25519Key::try_from_bytes(&k),
        Err(expected_err)
    );
}

/// دالة هدف Fuzzing لمحلّلات الرموز (`JWS HS256` و `PASETO v4.local` و `PKCE S256`
/// و `PAE` وبدائيات `token_primitives::jwt`) على مدخلات خام ومهيكَلة عبر `Unstructured` دون `panic!`.
pub fn fuzz_tokens(data: &[u8]) {
    let _ = fuzz_tokens_with_outcomes(data);
}

pub(crate) fn fuzz_tokens_with_outcomes(
    data: &[u8],
) -> Option<Result<tokens::JwtClaims, tokens::TokenError>> {
    TOKEN_FUZZ_SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();
        fuzz_tokens_with_scratch(data, &mut scratch)
    })
}

const PINNED_KID: &str = "hs256-key-2026-q1";

fn assert_verified_jwt_claims(
    claims: &tokens::JwtClaims,
    policy: &tokens::JwtValidationPolicy<'_>,
) {
    assert_eq!(claims.iss, policy.expected_iss());
    assert!(claims.aud.contains(policy.expected_aud()));
    if let Some(iat) = claims.iat {
        assert!(iat < claims.exp);
        assert!(iat <= policy.now_unix().saturating_add(policy.iat_leeway_secs()));
        if let Some(max_age) = policy.max_token_age_secs() {
            assert!(claims.exp.saturating_sub(iat) <= max_age);
            assert!(policy.now_unix().saturating_sub(iat) <= max_age);
        }
    } else if let Some(max_age) = policy.max_token_age_secs() {
        assert!(claims.exp.saturating_sub(policy.now_unix()) <= max_age);
    }
    assert!(policy.now_unix() < claims.exp.saturating_add(policy.exp_nbf_leeway_secs()));
    if let Some(nbf) = claims.nbf {
        assert!(nbf < claims.exp);
        assert!(
            policy
                .now_unix()
                .saturating_add(policy.exp_nbf_leeway_secs())
                >= nbf
        );
    }
}

fn assert_paseto_tampered_rejected(
    mutated_token: &mut String,
    paseto_key: &tokens::PasetoLocalKey,
    body_b64: &str,
    footer_b64: Option<&str>,
    implicit_assertion: &[u8],
) {
    mutated_token.clear();
    mutated_token.push_str(tokens::PASETO_V4_LOCAL_HEADER);
    mutated_token.push_str(body_b64);
    if let Some(fb64) = footer_b64 {
        mutated_token.push('.');
        mutated_token.push_str(fb64);
    }
    assert_eq!(
        tokens::open_paseto_v4_local(paseto_key, mutated_token, implicit_assertion).unwrap_err(),
        tokens::PrimitiveError::PasetoDecryptionFailed
    );
}

fn assert_paseto_body_flip_rejected(
    scratch: &mut TokenFuzzScratch,
    paseto_key: &tokens::PasetoLocalKey,
    footer_b64: Option<&str>,
    implicit_assertion: &[u8],
    pos: usize,
    mask: u8,
) {
    scratch.paseto_body[pos] ^= mask;
    let body_b64 = encode_base64url_into_buf(&scratch.paseto_body, &mut scratch.paseto_body_b64);
    assert_paseto_tampered_rejected(
        &mut scratch.paseto_mutated_token,
        paseto_key,
        body_b64,
        footer_b64,
        implicit_assertion,
    );
    scratch.paseto_body[pos] ^= mask;
}

fn assert_jws_roundtrip(
    token: &str,
    key: &tokens::Hs256Key,
    policy: &tokens::JwtValidationPolicy<'_>,
    expected_typ: Option<&str>,
    claims: &tokens::JwtClaims,
) {
    assert_eq!(
        tokens::verify_jws_hs256(token, key, policy)
            .expect("verify_jws_hs256 must accept signed token"),
        *claims
    );
    assert_eq!(
        tokens::verify_jws_hs256_with_typ(token, key, policy, expected_typ)
            .expect("verify_jws_hs256_with_typ must accept signed token"),
        *claims
    );
}

struct FuzzedJwsHeader {
    alg: Cow<'static, str>,
    kid: Option<Cow<'static, str>>,
    typ: Option<Cow<'static, str>>,
    jku: Option<Cow<'static, str>>,
    x5u: Option<Cow<'static, str>>,
    crit: Option<String>,
}

fn build_fuzzed_jws_header_and_policy<'a>(
    u: &mut Unstructured<'_>,
    policy: &tokens::JwtValidationPolicy<'a>,
) -> Option<(
    FuzzedJwsHeader,
    tokens::JwtValidationPolicy<'a>,
    Option<&'static str>,
    bool,
)> {
    let (
        Ok(
            [
                alg_sel,
                kid_sel,
                typ_sel,
                jku_sel,
                x5u_sel,
                crit_sel,
                expected_typ_sel,
            ],
        ),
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
        u.arbitrary::<[u8; 7]>(),
        u.arbitrary::<bool>(),
        u.arbitrary::<bool>(),
        u.arbitrary::<u64>(),
        u.arbitrary::<bool>(),
        u.arbitrary::<u64>(),
        u.arbitrary::<bool>(),
        u.arbitrary::<bool>(),
        u.arbitrary::<u64>(),
        u.arbitrary::<bool>(),
        u.arbitrary::<bool>(),
        u.arbitrary::<u64>(),
        u.arbitrary::<bool>(),
    )
    else {
        return None;
    };

    let header = FuzzedJwsHeader {
        alg: match alg_sel % 4 {
            0 | 1 => Cow::Borrowed("HS256"),
            2 => Cow::Borrowed("none"),
            _ => Cow::Owned(take_str(u, 16)),
        },
        kid: match kid_sel % 5 {
            0 => None,
            1 | 2 => Some(Cow::Borrowed(PINNED_KID)),
            3 => Some(Cow::Borrowed("../../etc/passwd")),
            _ => Some(Cow::Owned(take_str(u, 32))),
        },
        typ: match typ_sel % 4 {
            0 => None,
            1 => Some(Cow::Borrowed("at+jwt")),
            2 => Some(Cow::Borrowed("JWT")),
            _ => Some(Cow::Owned(take_str(u, 24))),
        },
        jku: match jku_sel % 8 {
            0..=2 => None,
            3 => Some(Cow::Borrowed("https://auth.example.com/jwks.json")),
            4 => Some(Cow::Borrowed("https://[2001:db8::1]:8443/jwks.json")),
            5 => Some(Cow::Borrowed("https://169.254.169.254/latest/meta-data/")),
            6 => Some(Cow::Borrowed("http://auth.example.com/jwks.json")),
            _ => Some(Cow::Owned(take_str(u, 64))),
        },
        x5u: match x5u_sel % 7 {
            0..=2 => None,
            3 => Some(Cow::Borrowed("https://auth.example.com:8443/cert.pem")),
            4 => Some(Cow::Borrowed("https://[2001:db8::1]/cert.pem")),
            5 => Some(Cow::Borrowed("https://evil.example/cert.pem")),
            _ => Some(Cow::Owned(take_str(u, 64))),
        },
        crit: (crit_sel % 4 == 3).then(|| take_str(u, 16)),
    };

    let expected_typ = [None, Some("at+jwt"), Some("JWT")][usize::from(expected_typ_sel % 3)];
    let clamp = |in_bounds: bool, raw: u64, cap: u64| if in_bounds { raw % (cap + 1) } else { raw };
    let leeway_secs = clamp(
        leeway_in_bounds,
        raw_leeway,
        tokens::DEFAULT_JWT_MAX_LEEWAY_SECS,
    );
    let iat_leeway_secs = clamp(
        iat_leeway_in_bounds,
        raw_iat_leeway,
        tokens::DEFAULT_JWT_MAX_LEEWAY_SECS,
    );
    let max_token_age_secs = has_max_age.then_some(clamp(
        max_age_in_bounds,
        raw_max_age,
        tokens::DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
    ));
    let mut fuzzed_policy = tokens::JwtValidationPolicy::strict(
        policy.expected_iss(),
        policy.expected_aud(),
        expected_typ,
        now_unix,
        leeway_secs,
        max_token_age_secs,
    );
    if pin_kid {
        fuzzed_policy = fuzzed_policy.with_pinned_kid(PINNED_KID);
    }
    if allow_jku_hosts {
        fuzzed_policy = fuzzed_policy.with_allowed_jku_hosts(allowed_hosts());
    }
    if use_separate_leeways {
        fuzzed_policy = fuzzed_policy.with_separate_leeways(leeway_secs, iat_leeway_secs);
    }
    Some((header, fuzzed_policy, expected_typ, use_structured_claims))
}

fn populate_fuzzed_jws_claims(
    u: &mut Unstructured<'_>,
    fuzzed_policy: &tokens::JwtValidationPolicy<'_>,
    use_structured_claims: bool,
    claims_bytes: &mut Vec<u8>,
) {
    claims_bytes.clear();
    if use_structured_claims {
        let iss = if u.arbitrary::<bool>().unwrap_or(true) {
            fuzzed_policy.expected_iss().to_string()
        } else {
            take_str(u, 32)
        };
        let aud = match u.arbitrary::<u8>().unwrap_or(0) % 4 {
            0 => tokens::JwtAudience::Single(fuzzed_policy.expected_aud().to_string()),
            1 => tokens::JwtAudience::Multiple(vec![
                take_str(u, 16),
                fuzzed_policy.expected_aud().to_string(),
            ]),
            2 => tokens::JwtAudience::Multiple(Vec::new()),
            _ => tokens::JwtAudience::Single(take_str(u, 32)),
        };
        let sub = take_str(u, 32);
        let iat = u
            .arbitrary::<bool>()
            .unwrap_or(true)
            .then(|| u.arbitrary::<u64>().unwrap_or(0));
        let exp = u.arbitrary::<u64>().unwrap_or(0);
        let nbf = u
            .arbitrary::<bool>()
            .unwrap_or(false)
            .then(|| u.arbitrary::<u64>().unwrap_or(0));
        let jti = u
            .arbitrary::<bool>()
            .unwrap_or(false)
            .then(|| take_str(u, 32));
        let claims = tokens::JwtClaims {
            sub,
            iss,
            aud,
            iat,
            exp,
            nbf,
            jti,
        };
        let _ = serde_json::to_writer(claims_bytes, &claims);
    } else {
        claims_bytes.extend_from_slice(take_bounded_bytes(u, 512).unwrap_or(&[]));
    }
}

fn sign_fuzzed_jws_into_scratch(
    jws_key: &tokens::Hs256Key,
    header: &FuzzedJwsHeader,
    scratch: &mut TokenFuzzScratch,
) -> Option<()> {
    write_jws_header_json(
        &mut scratch.header_json,
        header.alg.as_ref(),
        header.kid.as_deref(),
        header.typ.as_deref(),
        header.jku.as_deref(),
        header.x5u.as_deref(),
        header.crit.as_deref(),
    )
    .ok()?;

    let header_b64 = encode_base64url_into_buf(&scratch.header_json, &mut scratch.header_b64);
    let claims_b64 = encode_base64url_into_buf(&scratch.claims_bytes, &mut scratch.claims_b64);
    scratch.signing_input.clear();
    scratch.signing_input.push_str(header_b64);
    scratch.signing_input.push('.');
    scratch.signing_input.push_str(claims_b64);
    let mac = tokens::compute_hs256_mac(jws_key, scratch.signing_input.as_bytes());
    let sig_b64 = encode_base64url_into_buf(mac.as_slice(), &mut scratch.sig_b64);
    scratch.signed_token.clear();
    scratch.signed_token.push_str(&scratch.signing_input);
    scratch.signed_token.push('.');
    scratch.signed_token.push_str(sig_b64);
    Some(())
}

fn fuzz_structured_jws(
    data: &[u8],
    jws_key: &tokens::Hs256Key,
    policy: &tokens::JwtValidationPolicy<'_>,
    scratch: &mut TokenFuzzScratch,
) -> Option<Result<tokens::JwtClaims, tokens::TokenError>> {
    // 1) مسار JWS HS256 الواعي بالبنية عبر Unstructured: يوقّع بمفتاح الاختبار لتجاوز جدار MAC
    // والوصول مباشرةً إلى تحليل JwtClaims و deserialize_non_null_u64 وفحوصات jku/x5u و kid
    // والسياسة الزمنية (بما في ذلك iat: None و max_token_age_secs: None و with_separate_leeways).
    let mut u = Unstructured::new(data);
    let (header, fuzzed_policy, expected_typ, use_structured_claims) =
        build_fuzzed_jws_header_and_policy(&mut u, policy)?;
    populate_fuzzed_jws_claims(
        &mut u,
        &fuzzed_policy,
        use_structured_claims,
        &mut scratch.claims_bytes,
    );
    sign_fuzzed_jws_into_scratch(jws_key, &header, scratch)?;

    let outcome = tokens::verify_jws_hs256_with_typ(
        &scratch.signed_token,
        jws_key,
        &fuzzed_policy,
        expected_typ,
    );
    if let Ok(claims) = &outcome {
        assert!(fuzzed_policy.exp_nbf_leeway_secs() <= tokens::DEFAULT_JWT_MAX_LEEWAY_SECS);
        assert!(fuzzed_policy.iat_leeway_secs() <= tokens::DEFAULT_JWT_MAX_LEEWAY_SECS);
        if let Some(pinned) = fuzzed_policy.pinned_kid() {
            assert_eq!(header.kid.as_deref(), Some(pinned));
        }
        for url in [header.jku.as_deref(), header.x5u.as_deref()]
            .into_iter()
            .flatten()
        {
            assert!(token_primitives::is_allowed_https_url(
                url,
                fuzzed_policy.allowed_jku_hosts()
            ));
        }
        assert_verified_jwt_claims(claims, &fuzzed_policy);
    }
    Some(outcome)
}

fn fuzz_structured_paseto(
    data: &[u8],
    paseto_key: &tokens::PasetoLocalKey,
    scratch: &mut TokenFuzzScratch,
) {
    // 2) مسار PASETO v4.local الواعي بالبنية عبر Unstructured: يختم ويفتح ثم يتحقق من رفض العبث.
    let mut u = Unstructured::new(data);
    let (Ok(nonce), Ok(plaintext), Ok(footer), Ok(implicit_assertion)) = (
        u.arbitrary::<[u8; tokens::PASETO_V4_LOCAL_NONCE_LEN]>(),
        take_bounded_bytes(&mut u, 256),
        take_bounded_bytes(&mut u, 128),
        take_bounded_bytes(&mut u, 128),
    ) else {
        return;
    };
    let Ok(sealed) = tokens::seal_paseto_v4_local(
        paseto_key,
        tokens::PasetoLocalOutboundNonce::from_bytes(nonce),
        plaintext,
        footer,
        implicit_assertion,
    ) else {
        return;
    };
    let (opened_pt, opened_footer) =
        tokens::open_paseto_v4_local(paseto_key, sealed.as_str(), implicit_assertion)
            .expect("sealed PASETO v4.local token must open with matching assertion");
    assert_eq!(opened_pt.as_slice(), plaintext);
    assert_eq!(opened_footer.as_slice(), footer);

    scratch.tampered_assertion.clear();
    scratch
        .tampered_assertion
        .extend_from_slice(implicit_assertion);
    scratch.tampered_assertion.push(0xFF);
    assert_eq!(
        tokens::open_paseto_v4_local(paseto_key, sealed.as_str(), &scratch.tampered_assertion)
            .unwrap_err(),
        tokens::PrimitiveError::PasetoDecryptionFailed
    );

    // العبث ببايتات الـ nonce والنص المشفّر ووسم المصادقة والتذييل داخل رمز PASETO v4.local
    // مع إعادة استخدام مخازن TokenFuzzScratch لتحقيق صفر تخصيص إضافي في الحالة المستقرة.
    const PASETO_V4_LOCAL_TAG_LEN: usize = 32;
    let payload_and_footer = sealed
        .as_str()
        .strip_prefix(tokens::PASETO_V4_LOCAL_HEADER)
        .expect("sealed PASETO v4.local token must start with v4.local.");
    let (body_b64, footer_b64) = match payload_and_footer.split_once('.') {
        Some((b, f)) => (b, Some(f)),
        None => (payload_and_footer, None),
    };
    let expected_body_len =
        tokens::PASETO_V4_LOCAL_NONCE_LEN + plaintext.len() + PASETO_V4_LOCAL_TAG_LEN;
    let decoded_len = token_primitives::base64url_decoded_len_validated(body_b64)
        .expect("sealed PASETO v4.local body must have valid base64url length");
    assert_eq!(decoded_len, expected_body_len);
    scratch.paseto_body.resize(decoded_len, 0);
    let decoded_body = token_primitives::base64url_decode_into(body_b64, &mut scratch.paseto_body)
        .expect("sealed PASETO v4.local body must decode as base64url");
    assert_eq!(decoded_body.len(), expected_body_len);

    let mut_sel = u.arbitrary::<u8>().unwrap_or(0) % 4;
    let mut_idx = usize::from(u.arbitrary::<u8>().unwrap_or(0));
    if mut_sel < 3 {
        let (pos, mask) = match mut_sel {
            0 => (mut_idx % tokens::PASETO_V4_LOCAL_NONCE_LEN, 0x01),
            1 => (
                tokens::PASETO_V4_LOCAL_NONCE_LEN
                    + mut_idx
                        % if plaintext.is_empty() {
                            PASETO_V4_LOCAL_TAG_LEN
                        } else {
                            plaintext.len()
                        },
                0x01,
            ),
            _ => (
                tokens::PASETO_V4_LOCAL_NONCE_LEN
                    + plaintext.len()
                    + (mut_idx % PASETO_V4_LOCAL_TAG_LEN),
                0x80,
            ),
        };
        assert_paseto_body_flip_rejected(
            scratch,
            paseto_key,
            footer_b64,
            implicit_assertion,
            pos,
            mask,
        );
    } else {
        scratch.paseto_footer.clear();
        if !footer.is_empty() {
            scratch.paseto_footer.extend_from_slice(footer);
            let fpos = mut_idx % scratch.paseto_footer.len();
            scratch.paseto_footer[fpos] ^= 0x01;
        } else {
            scratch.paseto_footer.extend_from_slice(b"injected-footer");
        }
        let tampered_footer_b64 =
            encode_base64url_into_buf(&scratch.paseto_footer, &mut scratch.paseto_footer_b64);
        assert_paseto_tampered_rejected(
            &mut scratch.paseto_mutated_token,
            paseto_key,
            body_b64,
            Some(tampered_footer_b64),
            implicit_assertion,
        );
    }
}

fn fuzz_pae_and_revocation(data: &[u8]) {
    // 3) اختبار ترميز PAE القياسي والتحقق من صيغة الطول الدقيقة: 8 + sum(8 + piece.len()).
    let mut u_pae = Unstructured::new(data);
    if let Ok(piece_count) = u_pae.int_in_range(0..=8usize) {
        let mut pieces: [&[u8]; 8] = [&[]; 8];
        let mut actual_count = 0usize;
        for slot in pieces.iter_mut().take(piece_count) {
            let Ok(piece) = take_bounded_bytes(&mut u_pae, 128) else {
                break;
            };
            *slot = piece;
            actual_count += 1;
        }
        let pieces = &pieces[..actual_count];
        let encoded =
            tokens::pae_encode(pieces).expect("bounded PAE pieces cannot overflow encoded length");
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
}

fn fuzz_jws_signing_roundtrip(data: &[u8], policy: &tokens::JwtValidationPolicy<'_>) {
    // 5) تمرين واجهات التوقيع sign_jws_hs256 و sign_jwt_hs256 و sign_jws_compact
    // مع دورة تحقق كاملة عبر verify_jws_hs256 / verify_jws_hs256_with_typ وفحص رفض kid و typ غير الصالحين.
    let mut u = Unstructured::new(data);
    if u.len() < 40 {
        return;
    }
    let (
        Ok(sign_key_bytes),
        Ok(kid_sel),
        Ok(typ_sel),
        Ok(has_nbf),
        Ok(has_jti),
        Ok(iat_offset),
        Ok(raw_lifetime),
    ) = (
        u.arbitrary::<[u8; 32]>(),
        u.arbitrary::<u8>(),
        u.arbitrary::<u8>(),
        u.arbitrary::<bool>(),
        u.arbitrary::<bool>(),
        u.arbitrary::<u8>(),
        u.arbitrary::<u16>(),
    )
    else {
        return;
    };

    let sign_key = tokens::Hs256Key::new(sign_key_bytes);
    let sub = take_str(&mut u, 32);
    let jti = has_jti.then(|| take_str(&mut u, 24));
    let fuzzed_kid = take_str(&mut u, 32);
    let fuzzed_typ = take_str(&mut u, 24);

    let kid_str: &str = match kid_sel % 5 {
        0 => PINNED_KID,
        1 => "key-v2_01",
        2 => "../../etc/passwd",
        3 => "",
        _ => &fuzzed_kid,
    };
    let opt_kid = (kid_sel % 6 != 0).then_some(kid_str);
    let opt_typ: Option<&str> = match typ_sel % 6 {
        0 => None,
        1 => Some("JWT"),
        2 => Some("at+jwt"),
        3 => Some("application/at+jwt"),
        4 => Some("bad/typ/extra"),
        _ => Some(&fuzzed_typ),
    };

    let base_now = 1_750_000_100u64;
    let claims = tokens::JwtClaims {
        sub,
        iss: policy.expected_iss().to_string(),
        aud: tokens::JwtAudience::Single(policy.expected_aud().to_string()),
        iat: Some(base_now.saturating_sub(u64::from(iat_offset % 60))),
        exp: base_now.saturating_add(u64::from(raw_lifetime % 3_500) + 1),
        nbf: has_nbf.then_some(base_now.saturating_sub(u64::from(iat_offset % 30))),
        jti,
    };

    let make_policy = |expected_typ, pinned_kid| {
        let p = tokens::JwtValidationPolicy::strict(
            policy.expected_iss(),
            policy.expected_aud(),
            expected_typ,
            base_now,
            30,
            Some(tokens::DEFAULT_JWT_MAX_TOKEN_AGE_SECS),
        );
        match pinned_kid {
            Some(k) => p.with_pinned_kid(k),
            None => p,
        }
    };

    // 5a) tokens::sign_jws_hs256 (يثبّت typ = "JWT" ويتطلب kid آمنًا)
    let sign_jws_res = tokens::sign_jws_hs256(&sign_key, kid_str, &claims);
    if token_primitives::validate_safe_kid(kid_str).is_ok() {
        let signed = sign_jws_res.expect("sign_jws_hs256 must succeed for valid kid");
        let jwt_policy = make_policy(Some("JWT"), Some(kid_str));
        assert_jws_roundtrip(
            signed.as_str(),
            &sign_key,
            &jwt_policy,
            Some("JWT"),
            &claims,
        );
    } else {
        assert_eq!(
            sign_jws_res.unwrap_err(),
            tokens::TokenError::Jwt(tokens::JwtError::UnsafeKid)
        );
    }

    // 5b) tokens::sign_jwt_hs256 + token_primitives::sign_jws_compact
    let opt_kid_valid = opt_kid.is_none_or(|k| token_primitives::validate_safe_kid(k).is_ok());
    let opt_typ_valid =
        opt_typ.is_none_or(|t| token_primitives::jwt::normalize_jwt_typ(t).is_some());
    let sign_jwt_res = tokens::sign_jwt_hs256(&sign_key, opt_kid, opt_typ, &claims);
    if !opt_kid_valid {
        assert_eq!(sign_jwt_res.unwrap_err(), tokens::JwtError::UnsafeKid);
    } else if !opt_typ_valid {
        assert!(matches!(
            sign_jwt_res.unwrap_err(),
            tokens::JwtError::InvalidTokenType { .. }
        ));
    } else {
        let signed_jwt = sign_jwt_res.expect("sign_jwt_hs256 must succeed for valid kid and typ");
        let roundtrip_policy = make_policy(opt_typ, opt_kid);
        assert_jws_roundtrip(
            signed_jwt.as_str(),
            &sign_key,
            &roundtrip_policy,
            opt_typ,
            &claims,
        );

        let mut safe_header = tokens::SafeJwtHeader::hs256();
        if let Some(k) = opt_kid {
            safe_header = safe_header
                .with_kid(k)
                .expect("validated kid must be accepted by SafeJwtHeader::with_kid");
        }
        if let Some(t) = opt_typ {
            safe_header = safe_header
                .with_typ(t)
                .expect("validated typ must be accepted by SafeJwtHeader::with_typ");
        }
        let compact =
            token_primitives::sign_jws_compact::<32, _, _>(&safe_header, &claims, |input| {
                let mut tag = [0u8; 32];
                tag.copy_from_slice(tokens::compute_hs256_mac(&sign_key, input).as_slice());
                tag
            })
            .expect("sign_jws_compact must succeed for SafeJwtHeader");
        assert_eq!(compact.as_str(), signed_jwt.as_str());
        assert_eq!(
            tokens::verify_jws_hs256(compact.as_str(), &sign_key, &roundtrip_policy)
                .expect("verify_jws_hs256 must accept sign_jws_compact token"),
            claims
        );
    }
}

fn fuzz_encoding_and_safe_header(data: &[u8], text: &str) {
    // 1) hex_digit_value على البايتات الخام (مقيد بـ 64 بايت وبصفر تخصيصات)
    for &b in data.iter().take(64) {
        match token_primitives::hex_digit_value(b) {
            Some(v) => {
                assert!(v < 16);
                assert!(b.is_ascii_hexdigit());
            }
            None => assert!(!b.is_ascii_hexdigit()),
        }
    }

    // 2) hex_decode_fixed على النص الخام (بصفر تخصيصات)
    if let Some(decoded16) = token_primitives::hex_decode_fixed::<16>(text) {
        let mut buf = [0u8; 32];
        let reencoded = token_primitives::hex_encode_into(&decoded16, &mut buf)
            .expect("32-byte buffer must fit 16-byte lowercase hex");
        assert!(reencoded.eq_ignore_ascii_case(text));
    }
    if let Some(decoded32) = token_primitives::hex_decode_fixed::<32>(text) {
        let mut buf = [0u8; 64];
        let reencoded = token_primitives::hex_encode_into(&decoded32, &mut buf)
            .expect("64-byte buffer must fit 32-byte lowercase hex");
        assert!(reencoded.eq_ignore_ascii_case(text));
    }

    // 3) hex_encode_into و hex_decode_fixed على بايتات مقيدة عبر Unstructured
    let mut u = Unstructured::new(data);
    if let Ok(raw_bytes) = take_bounded_bytes(&mut u, 64) {
        let mut hex_dst = [0u8; 128];
        let encoded = token_primitives::hex_encode_into(raw_bytes, &mut hex_dst)
            .expect("128-byte stack buffer must fit up to 64 encoded bytes");
        assert_eq!(encoded.len(), raw_bytes.len() * 2);
        if !raw_bytes.is_empty() {
            let mut short_dst = [0u8; 127];
            assert_eq!(
                token_primitives::hex_encode_into(raw_bytes, &mut short_dst[..encoded.len() - 1]),
                Err(tokens::PrimitiveError::MalformedToken)
            );
        }
        if raw_bytes.len() == 16 {
            assert_eq!(
                token_primitives::hex_decode_fixed::<16>(encoded)
                    .as_ref()
                    .map(<[u8; 16]>::as_slice),
                Some(raw_bytes)
            );
        } else if raw_bytes.len() == 32 {
            assert_eq!(
                token_primitives::hex_decode_fixed::<32>(encoded)
                    .as_ref()
                    .map(<[u8; 32]>::as_slice),
                Some(raw_bytes)
            );
        }
    }

    // 4) base64url_decode على النص الخام والتحقق من دورة الذهاب والإياب
    if let Ok(decoded_b64) = token_primitives::base64url_decode(text) {
        assert_eq!(token_primitives::base64url_encode(&decoded_b64), text);
    }

    // 5) SafeJwtHeader::{with_typ, with_kid, try_from_header} على مدخلات مهيكَلة مقيدة
    if data.len() < 36 {
        return;
    }
    let mut u_hdr = Unstructured::new(data);
    let (Ok(alg_sel), Ok(flags)) = (u_hdr.arbitrary::<u8>(), u_hdr.arbitrary::<u8>()) else {
        return;
    };
    let fuzzed_typ = take_str(&mut u_hdr, 32);
    let fuzzed_kid = take_str(&mut u_hdr, 64);

    let typ_res = tokens::SafeJwtHeader::hs256().with_typ(fuzzed_typ.as_str());
    if token_primitives::jwt::normalize_jwt_typ(&fuzzed_typ).is_some() {
        assert_eq!(typ_res.unwrap().typ(), Some(fuzzed_typ.as_str()));
    } else {
        assert!(matches!(
            typ_res.unwrap_err(),
            tokens::JwtError::InvalidTokenType { .. }
        ));
    }

    let kid_res = tokens::SafeJwtHeader::hs256().with_kid(fuzzed_kid.as_str());
    if token_primitives::validate_safe_kid(&fuzzed_kid).is_ok() {
        assert_eq!(kid_res.unwrap().kid(), Some(fuzzed_kid.as_str()));
    } else {
        assert_eq!(kid_res.unwrap_err(), tokens::JwtError::UnsafeKid);
    }

    let alg = match alg_sel % 4 {
        0 | 1 => "HS256".to_string(),
        2 => "none".to_string(),
        _ => take_str(&mut u_hdr, 16),
    };
    let hdr = token_primitives::JwtHeader {
        alg,
        kid: (flags & 0x01 != 0).then_some(fuzzed_kid),
        typ: (flags & 0x02 != 0).then_some(fuzzed_typ),
        jku: (flags & 0x04 != 0).then(|| take_str(&mut u_hdr, 48)),
        x5u: (flags & 0x08 != 0).then(|| take_str(&mut u_hdr, 48)),
        crit: (flags & 0x10 != 0).then(|| vec![take_str(&mut u_hdr, 16)]),
    };
    let no_forbidden_fields = hdr.jku.is_none() && hdr.x5u.is_none() && hdr.crit.is_none();
    if let Ok(safe) = tokens::SafeJwtHeader::try_from_header(hdr) {
        assert_eq!(safe.alg(), "HS256");
        assert!(no_forbidden_fields);
        if let Some(k) = safe.kid() {
            assert!(token_primitives::validate_safe_kid(k).is_ok());
        }
        if let Some(t) = safe.typ() {
            assert!(token_primitives::jwt::normalize_jwt_typ(t).is_some());
        }
    }
}

fn fuzz_tokens_with_scratch(
    data: &[u8],
    scratch: &mut TokenFuzzScratch,
) -> Option<Result<tokens::JwtClaims, tokens::TokenError>> {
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

    utf8_lossy_into(data, &mut scratch.text);
    let text = scratch.text.as_str();

    if let Ok(claims) = tokens::verify_jws_hs256_with_typ(text, &jws_key, &policy, None) {
        assert_verified_jwt_claims(&claims, &policy);
    }
    let _ = tokens::verify_jws_hs256_with_typ(text, &jws_key, &policy, Some("at+jwt"));
    let _ = tokens::open_paseto_v4_local(&paseto_key, text, b"");
    let _ = tokens::open_paseto_v4_local(&paseto_key, text, data);

    if let Ok(matched) = tokens::verify_pkce_s256(text, text) {
        assert!(
            (tokens::PKCE_MIN_VERIFIER_LEN..=tokens::PKCE_MAX_VERIFIER_LEN).contains(&text.len())
        );
        if matched {
            assert_eq!(
                tokens::derive_pkce_s256_challenge(text).ok().as_deref(),
                Some(text)
            );
        }
    }
    if let Some((verifier, challenge)) = text.split_once(':') {
        let _ = tokens::verify_pkce_s256(verifier, challenge);
    }

    // بدائيات token_primitives::jwt المشتركة (الروابط، المنافذ، typ، kid، مفاتيح Ed25519، وترويسات JWT)
    let allowed_hosts = allowed_hosts();
    let assert_https_clean = |s: &str| {
        assert!(
            s.get(..8)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
        );
        assert!(!s.chars().any(|c| c.is_control() || c.is_whitespace()));
    };
    if token_primitives::is_allowed_https_url(text, allowed_hosts) {
        assert_https_clean(text);
    }

    const BARE_ALLOWED_HOSTS: &[&str] = &["auth.example.com", "[2001:db8::1]"];
    if token_primitives::is_allowed_https_url_with_ports(text, BARE_ALLOWED_HOSTS, &[443, 8443]) {
        assert_https_clean(text);
        for bad_ports in [&[0u16][..], &[]] {
            assert!(!token_primitives::is_allowed_https_url_with_ports(
                text,
                BARE_ALLOWED_HOSTS,
                bad_ports,
            ));
        }
    }

    fuzz_canonical_ed25519_key(data);

    if let Some(port) = token_primitives::parse_strict_port(text) {
        assert!(port > 0);
        assert_eq!(text.parse::<u16>().ok(), Some(port));
        assert!(!text.starts_with('0'));
    }
    if let Some(norm_typ) = token_primitives::jwt::normalize_jwt_typ(text) {
        assert!(!norm_typ.is_empty() && !norm_typ.contains('/'));
    }
    if token_primitives::validate_safe_kid(text).is_ok() {
        assert!(!text.is_empty() && text != "." && text.len() <= 128 && !text.contains(".."));
    }

    let allowlist_policy =
        token_primitives::JwtHeaderPolicy::with_allowlist(&["HS256", "EdDSA"], Some("at+jwt"))
            .with_allowed_jku_hosts(allowed_hosts);
    let empty_allowlist_policy = token_primitives::JwtHeaderPolicy::with_allowlist(&[], None);

    let raw_b64 = encode_base64url_into_buf(data, &mut scratch.raw_b64);
    let first_part =
        token_primitives::split_jwt_parts(text, token_primitives::SignatureRequirement::AllowEmpty)
            .ok()
            .map(|parts| parts.header_b64());
    for candidate in [Some(text), Some(raw_b64), first_part]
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
            if let Ok(safe) = tokens::SafeJwtHeader::try_from_header(hdr) {
                assert_eq!(safe.alg(), "HS256");
            }
        }
    }

    fuzz_encoding_and_safe_header(data, text);
    fuzz_token_primitives_extended(
        data,
        text,
        raw_b64,
        first_part,
        &jws_key,
        &policy,
        &allowlist_policy,
    );
    let structured_jws_outcome = fuzz_structured_jws(data, &jws_key, &policy, scratch);
    fuzz_structured_paseto(data, &paseto_key, scratch);
    fuzz_pae_and_revocation(data);
    fuzz_jws_signing_roundtrip(data, &policy);
    structured_jws_outcome
}

fn fuzz_token_primitives_extended(
    data: &[u8],
    text: &str,
    raw_b64: &str,
    first_part: Option<&str>,
    jws_key: &tokens::Hs256Key,
    policy: &tokens::JwtValidationPolicy<'_>,
    allowlist_policy: &token_primitives::JwtHeaderPolicy<'_>,
) {
    let bounded = &data[..data.len().min(64)];
    let (pae_mac, pae_sha, pieces) = fuzz_token_primitives_zero_alloc(data, text, bounded, jws_key);
    fuzz_token_primitives_jwt_and_temporal(
        data,
        text,
        raw_b64,
        first_part,
        jws_key,
        policy,
        allowlist_policy,
    );
    if data.len() >= 36 {
        fuzz_token_primitives_roundtrips(bounded, &pieces, pae_mac, pae_sha, jws_key, policy);
        fuzz_eddsa_jwt_roundtrips(data, policy);
    }
}

fn fuzz_token_primitives_zero_alloc<'a>(
    data: &[u8],
    text: &str,
    bounded: &'a [u8],
    jws_key: &tokens::Hs256Key,
) -> (token_primitives::CtDigest32, [u8; 32], [&'a [u8]; 2]) {
    use sha2::Digest;

    // 1) Zero-allocation base64_decode_into & base64url_decode_fixed on raw input
    let mut raw_b64_dec_buf = [0u8; 128];
    if let Ok(decoded_raw) = token_primitives::base64_decode_into(data, &mut raw_b64_dec_buf) {
        assert_eq!(
            token_primitives::base64_encode(decoded_raw).as_bytes(),
            data
        );
    }

    if let Ok(fixed32) = token_primitives::base64url_decode_fixed::<32>(text) {
        assert_eq!(
            token_primitives::base64url_decode(text).as_deref(),
            Ok(fixed32.as_slice())
        );
        assert_eq!(token_primitives::base64url_encode(&fixed32), text);
    }
    if data.len() >= 32 {
        let mut b64_32_buf = [0u8; 43];
        let enc32 = token_primitives::base64url_encode_into(&data[..32], &mut b64_32_buf)
            .expect("43-byte buffer fits 32-byte base64url");
        assert_eq!(
            token_primitives::base64url_decode_fixed::<32>(enc32),
            Ok(data[..32].try_into().unwrap())
        );
    }

    // 2) Zero-allocation compute_hs256_mac_{length_prefixed,framed,pae} & pae_update
    let split1 = bounded.len() / 3;
    let split2 = (bounded.len() * 2) / 3;
    let prefix = &bounded[..split1];
    let part_a = &bounded[split1..split2];
    let part_b = &bounded[split2..];
    let pieces: [&[u8]; 2] = [part_a, part_b];

    let lp_mac_1 = token_primitives::compute_hs256_mac_length_prefixed(jws_key, &pieces);
    let lp_mac_2 = token_primitives::compute_hs256_mac_length_prefixed(jws_key, &pieces);
    assert_eq!(lp_mac_1, lp_mac_2);

    let framed_mac_1 = token_primitives::compute_hs256_mac_framed(jws_key, prefix, &pieces);
    let framed_mac_2 = token_primitives::compute_hs256_mac_framed(jws_key, prefix, &pieces);
    assert_eq!(framed_mac_1, framed_mac_2);

    let pae_mac = token_primitives::compute_hs256_mac_pae(jws_key, &pieces);
    let mut sha = sha2::Sha256::new();
    token_primitives::pae_update(&mut sha, &pieces);
    let pae_sha: [u8; 32] = sha.finalize().into();

    // 3) constant_time_dummy_work & constant_time_dummy_digest_eq
    assert!(!token_primitives::constant_time_dummy_work(part_a));
    let mut digest_bytes = [0u8; 32];
    let copy_len = bounded.len().min(32);
    digest_bytes[..copy_len].copy_from_slice(&bounded[..copy_len]);
    assert!(!token_primitives::constant_time_dummy_digest_eq(
        &token_primitives::CtDigest32::new(digest_bytes)
    ));
    assert!(!token_primitives::constant_time_dummy_digest_eq(
        &token_primitives::CtDigest32::new([0u8; 32])
    ));

    // 4) validate_pkce_verifier parity with derive_pkce_s256_challenge
    assert_eq!(
        token_primitives::validate_pkce_verifier(text).is_ok(),
        token_primitives::derive_pkce_s256_challenge(text).is_ok()
    );

    (pae_mac, pae_sha, pieces)
}

fn fuzz_token_primitives_jwt_and_temporal(
    data: &[u8],
    text: &str,
    raw_b64: &str,
    first_part: Option<&str>,
    jws_key: &tokens::Hs256Key,
    policy: &tokens::JwtValidationPolicy<'_>,
    allowlist_policy: &token_primitives::JwtHeaderPolicy<'_>,
) {
    // 5) decode_jwt_header_into & validate_jwt_header_ref parity with owned decode/validate
    for candidate in [Some(text), Some(raw_b64), first_part]
        .into_iter()
        .flatten()
    {
        let mut hdr_buf = [0u8; token_primitives::MAX_DECODED_JWT_HEADER_BYTES];
        let borrowed = token_primitives::decode_jwt_header_into(candidate, &mut hdr_buf);
        let owned = token_primitives::decode_jwt_header(candidate);
        assert_eq!(borrowed.is_ok(), owned.is_ok());
        if let (Ok(hdr_ref), Ok(hdr_owned)) = (borrowed, owned) {
            assert_eq!(
                token_primitives::validate_jwt_header_ref(&hdr_ref, allowlist_policy).is_ok(),
                token_primitives::validate_jwt_header(&hdr_owned, allowlist_policy).is_ok()
            );
        }
    }

    // 6) decode_and_validate_jwt_claims, validate_jwt_leeway, validate_jwt_temporal_claims, verify_jwt_hs256
    let empty_iss_policy = policy.with_expected_iss("");
    let empty_aud_policy = policy.with_expected_aud("");
    for claims_candidate in [text, raw_b64] {
        if let Ok(claims) =
            token_primitives::decode_and_validate_jwt_claims(claims_candidate, policy)
        {
            assert_verified_jwt_claims(&claims, policy);
        }
        assert!(matches!(
            token_primitives::decode_and_validate_jwt_claims(claims_candidate, &empty_iss_policy),
            Err(token_primitives::JwtError::InvalidIssuer { .. })
        ));
        assert!(matches!(
            token_primitives::decode_and_validate_jwt_claims(claims_candidate, &empty_aud_policy),
            Err(token_primitives::JwtError::InvalidAudience { .. })
        ));
    }
    let mut u = Unstructured::new(data);
    if let (Ok(now), Ok(exp), Ok(exp_nbf_leeway), Ok(iat_leeway)) = (
        u.arbitrary::<u64>(),
        u.arbitrary::<u64>(),
        u.int_in_range(0..=35u64),
        u.int_in_range(0..=35u64),
    ) {
        let leeway_ok = token_primitives::validate_jwt_leeway(exp_nbf_leeway).is_ok();
        assert_eq!(
            leeway_ok,
            exp_nbf_leeway <= token_primitives::DEFAULT_JWT_MAX_LEEWAY_SECS
        );
        let iat = u.arbitrary::<Option<u64>>().ok().flatten();
        let nbf = u.arbitrary::<Option<u64>>().ok().flatten();
        let max_age = if u.arbitrary::<bool>().unwrap_or(false) {
            u.int_in_range(0..=token_primitives::DEFAULT_JWT_MAX_TOKEN_AGE_SECS + 5)
                .ok()
        } else {
            None
        };
        let temporal_claims = token_primitives::JwtTemporalClaims { iat, nbf, exp };
        if let Ok(temporal_policy) =
            token_primitives::JwtTemporalPolicy::new(now, exp_nbf_leeway, iat_leeway, max_age)
        {
            assert!(exp_nbf_leeway <= token_primitives::DEFAULT_JWT_MAX_LEEWAY_SECS);
            assert!(iat_leeway <= token_primitives::DEFAULT_JWT_MAX_LEEWAY_SECS);
            if let Some(cap) = max_age {
                assert!((1..=token_primitives::DEFAULT_JWT_MAX_TOKEN_AGE_SECS).contains(&cap));
            }
            if token_primitives::validate_jwt_temporal_claims(&temporal_claims, &temporal_policy)
                .is_ok()
            {
                assert!(now < exp.saturating_add(exp_nbf_leeway));
            }
            let _ = temporal_policy.with_max_token_age(max_age);
        }
        let _ = token_primitives::JwtTemporalPolicy::with_uniform_leeway(now, exp_nbf_leeway);
        let _ = token_primitives::JwtTemporalPolicy::strict_exp_nbf(now, iat_leeway);
        if let Ok(val_policy) = token_primitives::JwtValidationPolicy::try_strict(
            policy.expected_iss(),
            policy.expected_aud(),
            Some("JWT"),
            now,
            exp_nbf_leeway,
            max_age,
        ) {
            let _ = val_policy.try_with_separate_leeways(exp_nbf_leeway, iat_leeway);
            let _ = val_policy.try_with_max_token_age(max_age);
            let _ = val_policy.try_with_pinned_kid(PINNED_KID);
        }
    }
    if let Ok(claims) = token_primitives::verify_jwt_hs256(text, jws_key, policy) {
        assert_verified_jwt_claims(&claims, policy);
    }

    // 7) Zero-allocation EdDSA surface fuzzing on raw text (one-shot and split-step proof paths)
    let surface_key = ed25519_dalek::SigningKey::from_bytes(&[0x33u8; 32]).verifying_key();
    if let Ok(claims) = token_primitives::verify_jwt_eddsa(text, &surface_key, policy) {
        assert_verified_jwt_claims(&claims, policy);
    }
    if let Ok(parts) =
        token_primitives::split_jwt_parts(text, token_primitives::SignatureRequirement::Required)
        && let Ok(hdr) =
            token_primitives::ValidatedJwtHeader::validate_eddsa(parts.header_b64(), policy)
        && let Ok(claims) =
            token_primitives::verify_eddsa_signature_and_claims(parts, hdr, &surface_key, policy)
    {
        assert_verified_jwt_claims(&claims, policy);
    }
}

fn fuzz_eddsa_jwt_roundtrips(data: &[u8], policy: &tokens::JwtValidationPolicy<'_>) {
    let mut u = Unstructured::new(data);
    let Ok(sk_bytes) = u.arbitrary::<[u8; 32]>() else {
        return;
    };
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&sk_bytes);
    let verifying_key = signing_key.verifying_key();
    let mut wrong_sk_bytes = sk_bytes;
    wrong_sk_bytes[0] ^= 0x01;
    let wrong_verifying_key =
        ed25519_dalek::SigningKey::from_bytes(&wrong_sk_bytes).verifying_key();

    let sub = take_str(&mut u, 32);
    let fuzzed_kid = take_str(&mut u, 24);
    let flip_idx = u.arbitrary::<u8>().unwrap_or(0) as usize;

    let rt_claims = tokens::JwtClaims {
        sub,
        iss: policy.expected_iss().to_string(),
        aud: tokens::JwtAudience::Single(policy.expected_aud().to_string()),
        jti: Some("jti-eddsa-fuzz".to_string()),
        iat: Some(policy.now_unix().saturating_sub(10)),
        exp: policy.now_unix().saturating_add(300),
        nbf: Some(policy.now_unix().saturating_sub(5)),
    };
    let eddsa_policy = tokens::JwtValidationPolicy::strict(
        policy.expected_iss(),
        policy.expected_aud(),
        Some("JWT"),
        policy.now_unix(),
        30,
        Some(tokens::DEFAULT_JWT_MAX_TOKEN_AGE_SECS),
    );

    // 1) sign_jwt_eddsa roundtrip (one-shot + split-step ValidatedJwtHeader)
    let tok = token_primitives::sign_jwt_eddsa(&signing_key, &rt_claims)
        .expect("sign_jwt_eddsa must succeed for valid claims");
    assert_eq!(
        token_primitives::verify_jwt_eddsa(tok.as_str(), &verifying_key, &eddsa_policy)
            .expect("verify_jwt_eddsa must accept valid token"),
        rt_claims
    );
    let parts = token_primitives::split_jwt_parts(
        tok.as_str(),
        token_primitives::SignatureRequirement::Required,
    )
    .expect("signed EdDSA token must split cleanly");
    let proof =
        token_primitives::ValidatedJwtHeader::validate_eddsa(parts.header_b64(), &eddsa_policy)
            .expect("signed EdDSA header must validate");
    assert_eq!(
        token_primitives::verify_eddsa_signature_and_claims(
            parts,
            proof,
            &verifying_key,
            &eddsa_policy,
        )
        .expect("split-step EdDSA verification must succeed"),
        rt_claims
    );

    // 2) Wrong key, wrong typ, and tampered signature must fail closed
    assert_eq!(
        token_primitives::verify_jwt_eddsa(tok.as_str(), &wrong_verifying_key, &eddsa_policy),
        Err(token_primitives::JwtError::InvalidSignature)
    );
    let wrong_typ_policy = eddsa_policy.with_expected_typ(Some("at+jwt"));
    assert!(matches!(
        token_primitives::verify_jwt_eddsa(tok.as_str(), &verifying_key, &wrong_typ_policy),
        Err(token_primitives::JwtError::InvalidTokenType { .. })
    ));
    fuzz_eddsa_split_step_cross_policy(
        &signing_key,
        &verifying_key,
        &rt_claims,
        &eddsa_policy,
        parts,
    );
    let mut tampered = tok.as_str().as_bytes().to_vec();
    let sig_start = tok.as_str().rfind('.').map_or(0, |i| i + 1);
    if sig_start < tampered.len() {
        let pos = sig_start + (flip_idx % (tampered.len() - sig_start));
        tampered[pos] = if tampered[pos] == b'A' { b'B' } else { b'A' };
        if let Ok(tampered_str) = std::str::from_utf8(&tampered) {
            assert!(
                token_primitives::verify_jwt_eddsa(tampered_str, &verifying_key, &eddsa_policy)
                    .is_err()
            );
        }
    }

    // 3) sign_jwt_eddsa_with_kid roundtrip + pinned_kid enforcement + fuzzed kid validation
    let kid_tok = token_primitives::sign_jwt_eddsa_with_kid(&signing_key, PINNED_KID, &rt_claims)
        .expect("sign_jwt_eddsa_with_kid must succeed for safe kid");
    let pinned_policy = eddsa_policy.with_pinned_kid(PINNED_KID);
    assert_eq!(
        token_primitives::verify_jwt_eddsa(kid_tok.as_str(), &verifying_key, &pinned_policy)
            .expect("verify_jwt_eddsa must accept pinned kid"),
        rt_claims
    );
    assert_eq!(
        token_primitives::verify_jwt_eddsa(tok.as_str(), &verifying_key, &pinned_policy),
        Err(token_primitives::JwtError::MissingKeyId)
    );
    let other_pin = eddsa_policy.with_pinned_kid("other-kid");
    assert!(matches!(
        token_primitives::verify_jwt_eddsa(kid_tok.as_str(), &verifying_key, &other_pin),
        Err(token_primitives::JwtError::UnpinnedKeyId { .. })
    ));

    let fuzzed_kid_res =
        token_primitives::sign_jwt_eddsa_with_kid(&signing_key, &fuzzed_kid, &rt_claims);
    assert_eq!(
        fuzzed_kid_res.is_ok(),
        token_primitives::validate_safe_kid(&fuzzed_kid).is_ok()
    );
}

fn fuzz_eddsa_split_step_cross_policy(
    signing_key: &ed25519_dalek::SigningKey,
    verifying_key: &ed25519_dalek::VerifyingKey,
    rt_claims: &tokens::JwtClaims,
    eddsa_policy: &tokens::JwtValidationPolicy<'_>,
    parts: token_primitives::SplitJwtParts<'_>,
) {
    let wrong_typ_policy = eddsa_policy.with_expected_typ(Some("at+jwt"));
    let bootstrap_policy = eddsa_policy.with_expected_typ(None);
    let bootstrap_proof =
        token_primitives::ValidatedJwtHeader::validate_eddsa(parts.header_b64(), &bootstrap_policy)
            .expect("bootstrap header validation must succeed");
    assert_eq!(bootstrap_proof.typ(), Some("JWT"));
    assert!(matches!(
        token_primitives::verify_eddsa_signature_and_claims(
            parts,
            bootstrap_proof,
            verifying_key,
            &wrong_typ_policy,
        ),
        Err(token_primitives::JwtError::InvalidTokenType { .. })
    ));

    let allowed_jku = [
        token_primitives::ValidatedAuthority::<token_primitives::HttpsUrl>::parse_authority(
            "auth.example.internal",
        )
        .expect("static authority parses"),
    ];
    let jku_header = token_primitives::JwtHeader {
        alg: "EdDSA".to_string(),
        typ: Some("JWT".to_string()),
        kid: None,
        jku: Some("https://auth.example.internal/jwks.json".to_string()),
        x5u: None,
        crit: None,
    };
    let jku_tok = token_primitives::sign_jws_compact::<64, _, _>(&jku_header, rt_claims, |inp| {
        ed25519_dalek::Signer::sign(signing_key, inp).to_bytes()
    })
    .expect("sign_jws_compact with jku header must succeed");
    let jku_parts = token_primitives::split_jwt_parts(
        jku_tok.as_str(),
        token_primitives::SignatureRequirement::Required,
    )
    .expect("jku token must split cleanly");
    let jku_phase1_policy = eddsa_policy.with_allowed_jku_hosts(&allowed_jku);
    let jku_proof = token_primitives::ValidatedJwtHeader::validate_eddsa(
        jku_parts.header_b64(),
        &jku_phase1_policy,
    )
    .expect("phase-1 jku header must validate");
    assert_eq!(
        token_primitives::verify_eddsa_signature_and_claims(
            jku_parts,
            jku_proof,
            verifying_key,
            eddsa_policy,
        ),
        Err(token_primitives::JwtError::UntrustedKeyUrl)
    );
}

fn fuzz_token_primitives_roundtrips(
    bounded: &[u8],
    pieces: &[&[u8]; 2],
    pae_mac: token_primitives::CtDigest32,
    pae_sha: [u8; 32],
    jws_key: &tokens::Hs256Key,
    policy: &tokens::JwtValidationPolicy<'_>,
) {
    use sha2::Digest;

    let b64_std = token_primitives::base64_encode(bounded);
    let mut b64_dec_buf = [0u8; 64];
    let b64_dec = token_primitives::base64_decode_into(b64_std.as_bytes(), &mut b64_dec_buf)
        .expect("base64_decode_into must roundtrip base64_encode");
    assert_eq!(b64_dec, bounded);

    let hex_str = token_primitives::try_hex_encode(bounded)
        .expect("bounded slice must hex-encode within memory limits");
    assert_eq!(hex_str.len(), bounded.len() * 2);
    assert!(
        hex_str
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );

    let pae_bytes = token_primitives::pae_encode(pieces).expect("bounded PAE fits in usize");
    assert_eq!(
        pae_mac,
        token_primitives::compute_hs256_mac(jws_key, &pae_bytes)
    );
    assert_eq!(
        pae_sha.as_slice(),
        sha2::Sha256::digest(&pae_bytes).as_slice()
    );

    let safe_hdr = tokens::SafeJwtHeader::hs256()
        .with_kid(PINNED_KID)
        .expect("pinned kid is valid");
    let rt_claims = tokens::JwtClaims {
        sub: "fuzz-sub".to_string(),
        iss: policy.expected_iss().to_string(),
        aud: tokens::JwtAudience::Single(policy.expected_aud().to_string()),
        jti: None,
        iat: Some(policy.now_unix().saturating_sub(10)),
        exp: policy.now_unix().saturating_add(300),
        nbf: Some(policy.now_unix().saturating_sub(5)),
    };
    let signed = token_primitives::sign_jwt_hs256_with_header(jws_key, &safe_hdr, &rt_claims)
        .expect("sign_jwt_hs256_with_header must succeed for valid SafeJwtHeader");
    assert_eq!(
        token_primitives::verify_jwt_hs256(signed.as_str(), jws_key, policy)
            .expect("verify_jwt_hs256 must accept token signed by sign_jwt_hs256_with_header"),
        rt_claims
    );
}

#[cfg(test)]
#[path = "tokens_tests.rs"]
pub(crate) mod tests;
