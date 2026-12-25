//! التحقق من تحدّي `PKCE S256` وفق RFC 7636 بمقارنة ثابتة الزمن على المكدس.

use crate::PrimitiveError;
use crate::encoding::{base64url_encode_into, base64url_encoded_len};
use sha2::{Digest as Sha2Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// الحد الأدنى لطول `code_verifier` وفق RFC 7636 القسم 4.1.
pub const PKCE_MIN_VERIFIER_LEN: usize = 43;

/// الحد الأقصى لطول `code_verifier` وفق RFC 7636 القسم 4.1.
pub const PKCE_MAX_VERIFIER_LEN: usize = 128;

/// يتحقق من مطابقة `code_verifier` لقيود RFC 7636 (الطول `43..=128` وأحرف `unreserved` فقط).
pub fn validate_pkce_verifier(verifier: &str) -> Result<(), PrimitiveError> {
    let len = verifier.len();
    if !(PKCE_MIN_VERIFIER_LEN..=PKCE_MAX_VERIFIER_LEN).contains(&len) {
        return Err(PrimitiveError::InvalidPkceVerifierLength(len));
    }

    for &byte in verifier.as_bytes() {
        let allowed = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        if !allowed {
            return Err(PrimitiveError::InvalidPkceVerifierChar(byte));
        }
    }

    Ok(())
}

const PKCE_S256_CHALLENGE_LEN: usize = match base64url_encoded_len(32) {
    Some(len) => len,
    None => panic!("32-byte SHA-256 digest Base64url length fits in usize"),
};

/// يشتق تحدي `PKCE S256` (`BASE64URL-NO-PAD(SHA256(ASCII(code_verifier)))`) وفق RFC 7636
/// مع تصفير مخزني التجزئة والترميز المؤقتين على المكدس عبر `Zeroizing`.
pub fn derive_pkce_s256_challenge(verifier: &str) -> Result<String, PrimitiveError> {
    validate_pkce_verifier(verifier)?;
    let digest: Zeroizing<[u8; 32]> = Zeroizing::new(Sha256::digest(verifier.as_bytes()).into());
    let mut encoded = Zeroizing::new([0u8; PKCE_S256_CHALLENGE_LEN]);
    let challenge = base64url_encode_into(digest.as_slice(), &mut *encoded)?;
    Ok(challenge.to_owned())
}

/// يتحقق من مطابقة `code_verifier` لتحدي `PKCE S256` المتوقَّع باستخدام مقارنة ثابتة الزمن (`subtle`)
/// على المكدس دون أي تخصيص كومة مع تصفير `digest` و`encoded` عند الإسقاط عبر `Zeroizing`.
pub fn verify_pkce_s256(verifier: &str, expected_challenge: &str) -> Result<bool, PrimitiveError> {
    validate_pkce_verifier(verifier)?;
    let digest: Zeroizing<[u8; 32]> = Zeroizing::new(Sha256::digest(verifier.as_bytes()).into());
    let mut encoded = Zeroizing::new([0u8; PKCE_S256_CHALLENGE_LEN]);
    let computed = base64url_encode_into(digest.as_slice(), &mut *encoded)?;
    Ok(bool::from(
        computed.as_bytes().ct_eq(expected_challenge.as_bytes()),
    ))
}
