#![cfg(feature = "cli")]
#![forbid(unsafe_code)]

//! Integration tests for Wave 48 generalized AST anti-regression guards in `audit_level11_slsa_gate`:
//! 1. Unlinked `(payload, pae)` verifiers (`slsa_unlinked_pae`)
//! 2. Little-endian or unframed DSSE/canonical-field encoders (`dsse_encoder_framing`)
//! 3. Generic `SigningKey` wrappers with hardcoded `SignatureAlgorithm::*` (`generic_signing_key_hardcoded_alg`)
//! 4. Split `now_unix` + wall-clock `jsonwebtoken::decode` (`jwt_split_clock`)

use ex_guard_audit::{AuditContext, ParsedSource, audit_level11_slsa_gate};

#[test]
fn rejects_unlinked_payload_and_pae_verifier_and_accepts_internal_pae() {
    let bad = r#"
        fn verify_and_decode<'a>(
            verifying_key: &VerifyingKey,
            payload: &'a [u8],
            pae: &[u8],
            signature: &Signature,
        ) -> Result<&'a str, ProvenanceError> {
            verifying_key
                .verify_strict(pae, signature)
                .map_err(|_| ProvenanceError::InvalidSignature)?;
            std::str::from_utf8(payload).map_err(|_| ProvenanceError::InvalidUtf8)
        }
    "#;
    let parsed_bad = ParsedSource::parse_or_panic(bad);
    let findings = audit_level11_slsa_gate(&AuditContext::new(&parsed_bad));
    assert!(
        findings.iter().any(|f| f.kind == "slsa_unlinked_pae"),
        "expected slsa_unlinked_pae finding, got {findings:?}"
    );

    let good = r#"
        fn verify_and_decode<'a>(
            verifying_key: &VerifyingKey,
            payload: &'a [u8],
            signature: &Signature,
        ) -> Result<&'a str, ProvenanceError> {
            let pae = encode_dsse_pae("application/vnd.in-toto+json", payload);
            verifying_key
                .verify_strict(&pae, signature)
                .map_err(|_| ProvenanceError::InvalidSignature)?;
            std::str::from_utf8(payload).map_err(|_| ProvenanceError::InvalidUtf8)
        }
    "#;
    let parsed_good = ParsedSource::parse_or_panic(good);
    let good_findings = audit_level11_slsa_gate(&AuditContext::new(&parsed_good));
    assert!(
        good_findings.iter().all(|f| f.kind != "slsa_unlinked_pae"),
        "unexpected slsa_unlinked_pae finding: {good_findings:?}"
    );
}

#[test]
fn rejects_little_endian_or_unframed_dsse_encoder_and_accepts_be_dssev1() {
    let bad_le = r#"
        fn encode_canonical_fields(fields: &[&str]) -> Vec<u8> {
            let mut out = (fields.len() as u64).to_le_bytes().to_vec();
            for field in fields {
                out.extend_from_slice(&(field.len() as u64).to_le_bytes());
                out.extend_from_slice(field.as_bytes());
            }
            out
        }
    "#;
    let parsed_le = ParsedSource::parse_or_panic(bad_le);
    let le_findings = audit_level11_slsa_gate(&AuditContext::new(&parsed_le));
    assert!(
        le_findings.iter().any(|f| f.kind == "dsse_encoder_framing"),
        "expected dsse_encoder_framing finding for LE/unframed encoder, got {le_findings:?}"
    );

    let bad_unframed_be = r#"
        fn encode_canonical_fields(fields: &[&str]) -> Vec<u8> {
            let mut out = (fields.len() as u64).to_be_bytes().to_vec();
            for field in fields {
                out.extend_from_slice(&(field.len() as u64).to_be_bytes());
                out.extend_from_slice(field.as_bytes());
            }
            out
        }
    "#;
    let parsed_unframed = ParsedSource::parse_or_panic(bad_unframed_be);
    let unframed_findings = audit_level11_slsa_gate(&AuditContext::new(&parsed_unframed));
    assert!(
        unframed_findings
            .iter()
            .any(|f| f.kind == "dsse_encoder_framing"),
        "expected dsse_encoder_framing finding for unframed BE encoder, got {unframed_findings:?}"
    );

    let good = r#"
        fn encode_canonical_fields(fields: &[&str]) -> Vec<u8> {
            let mut payload = Vec::new();
            payload.extend_from_slice(&(fields.len() as u64).to_be_bytes());
            for field in fields {
                payload.extend_from_slice(&(field.len() as u64).to_be_bytes());
                payload.extend_from_slice(field.as_bytes());
            }
            let mut pae = Vec::new();
            pae.extend_from_slice(b"DSSEv1 ");
            pae.extend_from_slice(&payload);
            pae
        }
    "#;
    let parsed_good = ParsedSource::parse_or_panic(good);
    let good_findings = audit_level11_slsa_gate(&AuditContext::new(&parsed_good));
    assert!(
        good_findings
            .iter()
            .all(|f| f.kind != "dsse_encoder_framing"),
        "unexpected dsse_encoder_framing finding: {good_findings:?}"
    );
}

#[test]
fn rejects_generic_signing_key_with_hardcoded_ed25519_and_accepts_derived_or_concrete() {
    let bad_generic = r#"
        struct HsmSigningKey<S>(S);
        impl<S: Signer + Clone + 'static> SigningKey for HsmSigningKey<S> {
            fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
                offered.contains(&self.0.scheme())
                    .then(|| Box::new(self.0.clone()) as Box<dyn Signer>)
            }
            fn algorithm(&self) -> SignatureAlgorithm {
                SignatureAlgorithm::ED25519
            }
        }
    "#;
    let parsed_bad = ParsedSource::parse_or_panic(bad_generic);
    let findings = audit_level11_slsa_gate(&AuditContext::new(&parsed_bad));
    assert!(
        findings
            .iter()
            .any(|f| f.kind == "generic_signing_key_hardcoded_alg"),
        "expected generic_signing_key_hardcoded_alg finding, got {findings:?}"
    );

    let good_generic = r#"
        struct HsmSigningKey<S> { signer: S, algorithm: SignatureAlgorithm }
        impl<S: Signer + Clone + 'static> SigningKey for HsmSigningKey<S> {
            fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
                offered.contains(&self.signer.scheme())
                    .then(|| Box::new(self.signer.clone()) as Box<dyn Signer>)
            }
            fn algorithm(&self) -> SignatureAlgorithm {
                self.algorithm
            }
        }
    "#;
    let parsed_good_generic = ParsedSource::parse_or_panic(good_generic);
    assert!(
        audit_level11_slsa_gate(&AuditContext::new(&parsed_good_generic))
            .iter()
            .all(|f| f.kind != "generic_signing_key_hardcoded_alg")
    );

    let good_concrete = r#"
        struct VaultEd25519Key;
        impl SigningKey for VaultEd25519Key {
            fn choose_scheme(&self, _offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
                None
            }
            fn algorithm(&self) -> SignatureAlgorithm {
                SignatureAlgorithm::ED25519
            }
        }
    "#;
    let parsed_concrete = ParsedSource::parse_or_panic(good_concrete);
    assert!(
        audit_level11_slsa_gate(&AuditContext::new(&parsed_concrete))
            .iter()
            .all(|f| f.kind != "generic_signing_key_hardcoded_alg")
    );
}

#[test]
fn rejects_split_clock_jsonwebtoken_and_accepts_unified_now_unix() {
    let bad = r#"
        pub fn verify_eddsa_jwt(token: &str, key: &[u8], now_unix: u64) -> Result<Claims, Error> {
            let mut validation = Validation::new(Algorithm::EdDSA);
            validation.validate_nbf = true;
            let data = jsonwebtoken::decode::<Claims>(token, &DecodingKey::from_ed_der(key), &validation)?;
            if data.claims.iat > now_unix {
                return Err(Error::from(ErrorKind::InvalidToken));
            }
            Ok(data.claims)
        }
    "#;
    let parsed_bad = ParsedSource::parse_or_panic(bad);
    let findings = audit_level11_slsa_gate(&AuditContext::new(&parsed_bad));
    assert!(
        findings.iter().any(|f| f.kind == "jwt_split_clock"),
        "expected jwt_split_clock finding, got {findings:?}"
    );

    let good = r#"
        pub fn verify_eddsa_jwt(token: &str, key: &[u8], now_unix: u64) -> Result<Claims, Error> {
            let mut validation = Validation::new(Algorithm::EdDSA);
            validation.validate_exp = false;
            validation.validate_nbf = false;
            let data = jsonwebtoken::decode::<Claims>(token, &DecodingKey::from_ed_der(key), &validation)?;
            if now_unix >= data.claims.exp || data.claims.nbf > now_unix {
                return Err(Error::from(ErrorKind::InvalidToken));
            }
            Ok(data.claims)
        }
    "#;
    let parsed_good = ParsedSource::parse_or_panic(good);
    let good_findings = audit_level11_slsa_gate(&AuditContext::new(&parsed_good));
    assert!(
        good_findings.iter().all(|f| f.kind != "jwt_split_clock"),
        "unexpected jwt_split_clock finding: {good_findings:?}"
    );
}
