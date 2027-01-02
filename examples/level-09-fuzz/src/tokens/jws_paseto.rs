//! أهداف الاختبار العشوائي المهيكَل لـ `JWS HS256` و`PASETO v4.local` و`PAE` والإبطال.

use super::allowed_hosts;
use super::scratch::{
    FuzzedJwsHeaderPresence, TokenFuzzScratch, encode_base64url_into_buf,
    populate_fuzzed_jws_claims, set_str, sign_fuzzed_jws_into_scratch, take_bounded_str_into,
};
use crate::{assert_ok, assert_some, take_bounded_bytes};
use arbitrary::Unstructured;
use level_09_crypto_pqc::tokens;

pub(super) const PINNED_KID: &str = "hs256-key-2026-q1";

pub(super) fn assert_verified_jwt_claims(
    claims: &tokens::JwtClaims,
    policy: &tokens::JwtValidationPolicy<'_>,
) {
    assert_eq!(claims.iss, policy.expected_iss());
    assert!(claims.aud.contains(policy.expected_aud()));
    let max_age = policy.max_token_age_secs();
    if let Some(iat) = claims.iat {
        assert!(iat < claims.exp);
        assert!(iat <= policy.now_unix().saturating_add(policy.iat_leeway_secs()));
        assert!(claims.exp.saturating_sub(iat) <= max_age);
        assert!(
            policy.now_unix().saturating_sub(iat)
                <= max_age.saturating_add(policy.exp_nbf_leeway_secs())
        );
    } else {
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
        tokens::open_paseto_v4_local(paseto_key, mutated_token, implicit_assertion).err(),
        Some(tokens::PrimitiveError::PasetoDecryptionFailed)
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
    if let Some(byte) = scratch.paseto_body.get_mut(pos) {
        *byte ^= mask;
    }
    let body_b64 = encode_base64url_into_buf(&scratch.paseto_body, &mut scratch.paseto_body_b64);
    assert_paseto_tampered_rejected(
        &mut scratch.paseto_mutated_token,
        paseto_key,
        body_b64,
        footer_b64,
        implicit_assertion,
    );
    if let Some(byte) = scratch.paseto_body.get_mut(pos) {
        *byte ^= mask;
    }
}

pub(super) fn assert_jws_roundtrip(
    token: &str,
    key: &tokens::Hs256Key,
    policy: &tokens::JwtValidationPolicy<'_>,
    expected_typ: Option<&str>,
    claims: &tokens::JwtClaims,
) {
    let verified = assert_ok(
        tokens::verify_jwt_hs256(token, key, policy),
        "verify_jwt_hs256",
    );
    assert_eq!(verified, *claims);
    let typ_policy = assert_ok(policy.try_with_expected_typ(expected_typ), "expected_typ");
    let verified_typ = assert_ok(
        tokens::verify_jwt_hs256(token, key, &typ_policy),
        "verify_jwt_hs256 typ",
    );
    assert_eq!(verified_typ, *claims);
}

fn populate_fuzzed_jws_header_fields(
    unstructured: &mut Unstructured<'_>,
    selectors: [u8; 6],
    scratch: &mut TokenFuzzScratch,
) -> FuzzedJwsHeaderPresence {
    let [alg_sel, kid_sel, typ_sel, jku_sel, x5u_sel, crit_sel] = selectors;
    match alg_sel % 4 {
        0 | 1 => set_str(&mut scratch.hdr_alg, "HS256"),
        2 => set_str(&mut scratch.hdr_alg, "none"),
        _ => take_bounded_str_into(unstructured, 16, &mut scratch.hdr_alg),
    }
    let has_kid = match kid_sel % 5 {
        0 => false,
        1 | 2 => {
            set_str(&mut scratch.hdr_kid, PINNED_KID);
            true
        }
        3 => {
            set_str(&mut scratch.hdr_kid, "../../etc/passwd");
            true
        }
        _ => {
            take_bounded_str_into(unstructured, 32, &mut scratch.hdr_kid);
            true
        }
    };
    let has_typ = match typ_sel % 4 {
        0 => false,
        1 => {
            set_str(&mut scratch.hdr_typ, "at+jwt");
            true
        }
        2 => {
            set_str(&mut scratch.hdr_typ, "JWT");
            true
        }
        _ => {
            take_bounded_str_into(unstructured, 24, &mut scratch.hdr_typ);
            true
        }
    };
    let has_jku = match jku_sel % 8 {
        0..=2 => false,
        3 => {
            set_str(&mut scratch.hdr_jku, "https://auth.example.com/jwks.json");
            true
        }
        4 => {
            set_str(&mut scratch.hdr_jku, "https://[2001:db8::1]:8443/jwks.json");
            true
        }
        5 => {
            set_str(
                &mut scratch.hdr_jku,
                "https://169.254.169.254/latest/meta-data/",
            );
            true
        }
        6 => {
            set_str(&mut scratch.hdr_jku, "http://auth.example.com/jwks.json");
            true
        }
        _ => {
            take_bounded_str_into(unstructured, 64, &mut scratch.hdr_jku);
            true
        }
    };
    let has_x5u = match x5u_sel % 7 {
        0..=2 => false,
        3 => {
            set_str(
                &mut scratch.hdr_x5u,
                "https://auth.example.com:8443/cert.pem",
            );
            true
        }
        4 => {
            set_str(&mut scratch.hdr_x5u, "https://[2001:db8::1]/cert.pem");
            true
        }
        5 => {
            set_str(&mut scratch.hdr_x5u, "https://evil.example/cert.pem");
            true
        }
        _ => {
            take_bounded_str_into(unstructured, 64, &mut scratch.hdr_x5u);
            true
        }
    };
    let has_crit = if crit_sel % 4 == 3 {
        take_bounded_str_into(unstructured, 16, &mut scratch.hdr_crit);
        true
    } else {
        false
    };
    FuzzedJwsHeaderPresence {
        has_kid,
        has_typ,
        has_jku,
        has_x5u,
        has_crit,
    }
}

type FuzzedJwsHeaderAndPolicy<'a> = (
    FuzzedJwsHeaderPresence,
    tokens::JwtValidationPolicy<'a>,
    bool,
);

fn build_fuzzed_jws_header_and_policy<'a>(
    unstructured: &mut Unstructured<'_>,
    policy: &tokens::JwtValidationPolicy<'a>,
    scratch: &mut TokenFuzzScratch,
) -> Option<Result<FuzzedJwsHeaderAndPolicy<'a>, tokens::JwtError>> {
    let [
        alg_sel,
        kid_sel,
        typ_sel,
        jku_sel,
        x5u_sel,
        crit_sel,
        expected_typ_sel,
    ] = unstructured.arbitrary::<[u8; 7]>().ok()?;
    let pin_kid = unstructured.arbitrary::<bool>().ok()?;
    let allow_jku_hosts = unstructured.arbitrary::<bool>().ok()?;
    let now_unix = unstructured.arbitrary::<u64>().ok()?;
    let leeway_in_bounds = unstructured.arbitrary::<bool>().ok()?;
    let raw_leeway = unstructured.arbitrary::<u64>().ok()?;
    let use_separate_leeways = unstructured.arbitrary::<bool>().ok()?;
    let iat_leeway_in_bounds = unstructured.arbitrary::<bool>().ok()?;
    let raw_iat_leeway = unstructured.arbitrary::<u64>().ok()?;
    let use_custom_max_age = unstructured.arbitrary::<bool>().ok()?;
    let max_age_in_bounds = unstructured.arbitrary::<bool>().ok()?;
    let raw_max_age = unstructured.arbitrary::<u64>().ok()?;
    let use_structured_claims = unstructured.arbitrary::<bool>().ok()?;

    let presence = populate_fuzzed_jws_header_fields(
        unstructured,
        [alg_sel, kid_sel, typ_sel, jku_sel, x5u_sel, crit_sel],
        scratch,
    );

    let expected_typ = match expected_typ_sel % 3 {
        0 => None,
        1 => Some("at+jwt"),
        _ => Some("JWT"),
    };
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
    let max_token_age_secs = if use_custom_max_age {
        clamp(
            max_age_in_bounds,
            raw_max_age,
            tokens::MAX_ALLOWED_JWT_TOKEN_AGE_SECS,
        )
    } else {
        tokens::MAX_ALLOWED_JWT_TOKEN_AGE_SECS
    };
    let mut fuzzed_policy = match tokens::JwtValidationPolicy::try_strict(
        policy.expected_iss(),
        policy.expected_aud(),
        expected_typ,
        now_unix,
        leeway_secs,
        max_token_age_secs,
    ) {
        Ok(pol) => pol,
        Err(err) => return Some(Err(err)),
    };
    if pin_kid {
        fuzzed_policy = match fuzzed_policy.try_with_pinned_kid(PINNED_KID) {
            Ok(pol) => pol,
            Err(err) => return Some(Err(err)),
        };
    }
    if allow_jku_hosts {
        fuzzed_policy = fuzzed_policy.with_allowed_jku_hosts(allowed_hosts());
    }
    if use_separate_leeways {
        fuzzed_policy = match fuzzed_policy.try_with_separate_leeways(leeway_secs, iat_leeway_secs)
        {
            Ok(pol) => pol,
            Err(err) => return Some(Err(err)),
        };
    }
    Some(Ok((presence, fuzzed_policy, use_structured_claims)))
}

pub(super) fn fuzz_structured_jws(
    data: &[u8],
    jws_key: &tokens::Hs256Key,
    policy: &tokens::JwtValidationPolicy<'_>,
    scratch: &mut TokenFuzzScratch,
) -> Option<Result<tokens::JwtClaims, tokens::JwtError>> {
    // 1) مسار JWS HS256 الواعي بالبنية عبر Unstructured: يوقّع بمفتاح الاختبار لتجاوز جدار MAC
    // والوصول مباشرةً إلى تحليل JwtClaims و deserialize_non_null_u64 وفحوصات jku/x5u و kid
    // والسياسة الزمنية (بما في ذلك iat: None و max_token_age_secs الإلزامي و try_with_separate_leeways).
    let mut unstructured = Unstructured::new(data);
    let (presence, fuzzed_policy, use_structured_claims) =
        match build_fuzzed_jws_header_and_policy(&mut unstructured, policy, scratch)? {
            Ok(built) => built,
            Err(err) => return Some(Err(err)),
        };
    populate_fuzzed_jws_claims(
        &mut unstructured,
        &fuzzed_policy,
        use_structured_claims,
        scratch,
    );
    sign_fuzzed_jws_into_scratch(jws_key, presence, scratch)?;

    let outcome = tokens::verify_jwt_hs256(&scratch.signed_token, jws_key, &fuzzed_policy);
    if let Ok(claims) = &outcome {
        assert!(fuzzed_policy.exp_nbf_leeway_secs() <= tokens::DEFAULT_JWT_MAX_LEEWAY_SECS);
        assert!(fuzzed_policy.iat_leeway_secs() <= tokens::DEFAULT_JWT_MAX_LEEWAY_SECS);
        if let Some(pinned) = fuzzed_policy.pinned_kid() {
            assert_eq!(scratch.hdr_kid(presence), Some(pinned));
        }
        for url in [scratch.hdr_jku(presence), scratch.hdr_x5u(presence)]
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

pub(super) fn fuzz_structured_paseto(
    data: &[u8],
    paseto_key: &tokens::PasetoLocalKey,
    scratch: &mut TokenFuzzScratch,
) {
    // 2) مسار PASETO v4.local الواعي بالبنية عبر Unstructured: يختم ويفتح ثم يتحقق من رفض العبث.
    let mut unstructured = Unstructured::new(data);
    let Ok(nonce) = unstructured.arbitrary::<[u8; tokens::PASETO_V4_LOCAL_NONCE_LEN]>() else {
        return;
    };
    let Ok(plaintext) = take_bounded_bytes(&mut unstructured, 256) else {
        return;
    };
    let Ok(footer) = take_bounded_bytes(&mut unstructured, 128) else {
        return;
    };
    let Ok(implicit_assertion) = take_bounded_bytes(&mut unstructured, 128) else {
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
    let (opened_pt, opened_footer) = assert_ok(
        tokens::open_paseto_v4_local(paseto_key, sealed.as_str(), implicit_assertion),
        "sealed PASETO v4.local token must open with matching assertion",
    );
    assert_eq!(opened_pt.as_slice(), plaintext);
    assert_eq!(opened_footer.as_slice(), footer);
    scratch.tampered_assertion.clear();
    scratch
        .tampered_assertion
        .extend_from_slice(implicit_assertion);
    scratch.tampered_assertion.push(0xFF);
    assert_eq!(
        tokens::open_paseto_v4_local(paseto_key, sealed.as_str(), &scratch.tampered_assertion)
            .err(),
        Some(tokens::PrimitiveError::PasetoDecryptionFailed)
    );

    // العبث ببايتات `nonce` والنص المشفّر ووسم المصادقة والتذييل داخل رمز PASETO v4.local
    // مع إعادة استخدام مخازن TokenFuzzScratch لتحقيق صفر تخصيص إضافي في الحالة المستقرة.
    const PASETO_V4_LOCAL_TAG_LEN: usize = 32;
    let payload_and_footer = assert_some(
        sealed.as_str().strip_prefix(tokens::PASETO_V4_LOCAL_HEADER),
        "sealed PASETO v4.local token must start with v4.local.",
    );
    let (body_b64, footer_b64) = match payload_and_footer.split_once('.') {
        Some((body_part, footer_part)) => (body_part, Some(footer_part)),
        None => (payload_and_footer, None),
    };
    let expected_body_len =
        tokens::PASETO_V4_LOCAL_NONCE_LEN + plaintext.len() + PASETO_V4_LOCAL_TAG_LEN;
    let decoded_len = assert_ok(
        token_primitives::base64url_decoded_len_validated(body_b64),
        "sealed PASETO v4.local body must have valid base64url length",
    );
    assert_eq!(decoded_len, expected_body_len);
    scratch.paseto_body.resize(decoded_len, 0);
    let decoded_body = assert_ok(
        token_primitives::base64url_decode_into(body_b64, &mut scratch.paseto_body),
        "sealed PASETO v4.local body must decode as base64url",
    );
    assert_eq!(decoded_body.len(), expected_body_len);

    let mut_sel = unstructured.arbitrary::<u8>().unwrap_or(0) % 4;
    let mut_idx = usize::from(unstructured.arbitrary::<u8>().unwrap_or(0));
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
            if let Some(byte) = scratch.paseto_footer.get_mut(fpos) {
                *byte ^= 0x01;
            }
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

pub(super) fn fuzz_pae_and_revocation(data: &[u8]) {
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
        let pieces = pieces.get(..actual_count).unwrap_or(&[]);
        let encoded = assert_ok(
            tokens::pae_encode(pieces),
            "bounded PAE pieces cannot overflow encoded length",
        );
        let expected_len: usize = 8 + pieces.iter().map(|piece| 8 + piece.len()).sum::<usize>();
        assert_eq!(encoded.len(), expected_len);
        assert_eq!(
            encoded.get(..8),
            Some((pieces.len() as u64).to_le_bytes().as_slice())
        );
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assert_verified_jwt_claims_accepts_max_age_token_within_exp_nbf_leeway() {
        let key = tokens::Hs256Key::new([0x33u8; 32]);
        let claims = tokens::JwtClaims {
            sub: "user-leeway".to_string(),
            iss: "https://auth.example.internal".to_string(),
            aud: tokens::JwtAudience::from("billing-api"),
            jti: Some("jti-leeway-01".to_string()),
            iat: Some(1_000),
            exp: 1_060,
            nbf: Some(1_000),
        };
        let token = tokens::sign_jwt_hs256(&key, Some(PINNED_KID), Some("JWT"), &claims)
            .expect("valid HS256 token must sign");

        // Elapsed age is 65s (> max_age=60s) but inside max_age + exp_nbf_leeway_secs (60 + 10 = 70s)
        // and still strictly before exp + leeway (1065 < 1070).
        let policy = tokens::JwtValidationPolicy::try_strict(
            "https://auth.example.internal",
            "billing-api",
            Some("JWT"),
            1_065,
            10,
            60,
        )
        .expect("valid policy")
        .try_with_pinned_kid(PINNED_KID)
        .expect("valid pinned kid");

        let verified = tokens::verify_jwt_hs256(token.as_str(), &key, &policy)
            .expect("token within exp_nbf_leeway_secs grace window must verify");
        assert_eq!(verified, claims);
        assert_verified_jwt_claims(&verified, &policy);

        // Exact upper grace second (now = 1069 < 1070) also passes both verifier and fuzz oracle.
        let last_grace_policy = tokens::JwtValidationPolicy::try_strict(
            "https://auth.example.internal",
            "billing-api",
            Some("JWT"),
            1_069,
            10,
            60,
        )
        .expect("valid boundary policy")
        .try_with_pinned_kid(PINNED_KID)
        .expect("valid pinned kid");
        let verified_boundary = tokens::verify_jwt_hs256(token.as_str(), &key, &last_grace_policy)
            .expect("last grace second must verify");
        assert_verified_jwt_claims(&verified_boundary, &last_grace_policy);

        // At now = 1070 (exp + leeway), token is rejected as expired.
        let expired_policy = tokens::JwtValidationPolicy::try_strict(
            "https://auth.example.internal",
            "billing-api",
            Some("JWT"),
            1_070,
            10,
            60,
        )
        .expect("valid expired policy")
        .try_with_pinned_kid(PINNED_KID)
        .expect("valid pinned kid");
        assert_eq!(
            tokens::verify_jwt_hs256(token.as_str(), &key, &expired_policy),
            Err(tokens::JwtError::TokenExpired {
                exp: 1_060,
                now: 1_070,
            })
        );
    }
}
