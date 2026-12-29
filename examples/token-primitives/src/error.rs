//! أخطاء البدائيات السلكية التشفيرية المشتركة (`Base64url`، `PASETO v4.local`/`v4.public`، و `PKCE S256`).

use crate::pkce::{PKCE_MAX_VERIFIER_LEN, PKCE_MIN_VERIFIER_LEN};

/// أخطاء البدائيات السلكية التشفيرية المشتركة (`Base64url`، `PASETO v4.local`/`v4.public`، و `PKCE S256`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PrimitiveError {
    #[error("malformed token structure")]
    MalformedToken,
    #[error("encoded token segment length {actual} exceeds maximum allowed {max} bytes")]
    TokenTooLarge { actual: usize, max: usize },
    #[error("invalid unpadded base64url encoding")]
    InvalidBase64Url,
    #[error("decoded base64url length {actual} does not match expected {expected}")]
    InvalidBase64UrlLength { expected: usize, actual: usize },
    #[error("invalid PASETO v4 header")]
    InvalidPasetoHeader,
    #[error("PASETO v4 payload shorter than minimum cryptographic envelope")]
    PasetoPayloadTooShort,
    #[error("PASETO v4.local encryption failed")]
    PasetoEncryptionFailed,
    #[error("PASETO v4.local authentication or decryption failed")]
    PasetoDecryptionFailed,
    #[error("PASETO v4.public signing failed")]
    PasetoSigningFailed,
    #[error("PASETO v4.public signature verification failed")]
    PasetoVerificationFailed,
    #[error("PAE encoded length overflow")]
    PaeLengthOverflow,
    #[error("output buffer too small: required {required} bytes, got {actual}")]
    OutputBufferTooSmall { required: usize, actual: usize },
    #[error(
        "PKCE verifier length {0} outside RFC 7636 bounds ({PKCE_MIN_VERIFIER_LEN}..={PKCE_MAX_VERIFIER_LEN})"
    )]
    InvalidPkceVerifierLength(usize),
    #[error("PKCE verifier contains disallowed byte 0x{0:02x}")]
    InvalidPkceVerifierChar(u8),
}
