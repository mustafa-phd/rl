//! OAuth 2.0 PKCE S256 (RFC 7636 — مفوَّض إلى `token-primitives`).

use thiserror::Error;
use token_primitives::PrimitiveError;

/// أخطاء التحقق من `PKCE S256`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum PkceError {
    #[error(transparent)]
    Primitive(#[from] PrimitiveError),
    #[error("PKCE S256 challenge verification failed")]
    ChallengeMismatch,
}

/// يتحقق من مطابقة `code_verifier` لقيود RFC 7636 (الطول `43..=128` وأحرف `unreserved` فقط).
pub fn validate_pkce_verifier(verifier: &str) -> Result<(), PkceError> {
    Ok(token_primitives::validate_pkce_verifier(verifier)?)
}

/// يشتق `code_challenge = BASE64URL-UNPADDED(SHA256(code_verifier))` وفق `PKCE S256`.
pub fn derive_pkce_s256_challenge(verifier: &str) -> Result<String, PkceError> {
    Ok(token_primitives::derive_pkce_s256_challenge(verifier)?)
}

/// يتحقق من مطابقة `code_verifier` مع `expected_challenge` باستخدام مقارنة ثابتة الزمن (`subtle`).
pub fn verify_pkce_s256(verifier: &str, expected_challenge: &str) -> Result<(), PkceError> {
    if token_primitives::verify_pkce_s256(verifier, expected_challenge)? {
        Ok(())
    } else {
        Err(PkceError::ChallengeMismatch)
    }
}
