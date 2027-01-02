//! Stack-allocated Content-Security-Policy (`CSP`) nonce and header value types backed by
//! [`stack_buf_primitives::FixedAscii`] and [`stack_buf_primitives::FixedStr`].
//!
//! Both types guarantee valid UTF-8 by construction and expose `O(1)` panic-free `as_str()`
//! without heap allocations, `.expect()`, `.unwrap()`, or `unsafe` code in `capstones/`.

use std::fmt;
use std::ops::Deref;

use stack_buf_primitives::{FixedAscii, FixedStr};
use thiserror::Error;

/// Exact ASCII byte length of a 128-bit Base64url-encoded (unpadded) CSP nonce.
pub const CSP_NONCE_LEN: usize = 22;

const CSP_PREFIX: &str = "default-src 'self'; script-src 'nonce-";
const CSP_SUFFIX: &str = "'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'";

/// Exact ASCII byte length of the formatted strict `Content-Security-Policy` header
/// for a 22-byte [`CspNonce`].
pub const CSP_HEADER_LEN: usize = CSP_PREFIX.len() + CSP_NONCE_LEN + CSP_SUFFIX.len();

/// Error returned when validating a [`CspNonce`] from raw bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum CspNonceError {
    /// Input byte length does not equal [`CSP_NONCE_LEN`] (22 bytes).
    #[error("CSP nonce length mismatch: expected {expected} bytes, got {actual}")]
    LengthMismatch { expected: usize, actual: usize },
    /// Input contains a byte outside the strict Base64url alphabet (`A-Z`, `a-z`, `0-9`, `-`, `_`).
    #[error("invalid Base64url byte (0x{byte:02x}) in CSP nonce at index {index}")]
    InvalidByte { index: usize, byte: u8 },
}

const fn is_base64url_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
}

/// Stack-allocated 128-bit CSPRNG `CSP` nonce encoded as 22-byte unpadded Base64url.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CspNonce(FixedAscii<CSP_NONCE_LEN>);

impl CspNonce {
    /// Validates and constructs a [`CspNonce`] from a fixed 22-byte Base64url array.
    pub const fn from_array(bytes: [u8; CSP_NONCE_LEN]) -> Result<Self, CspNonceError> {
        let mut remaining: &[u8] = &bytes;
        let mut byte_idx = 0;
        while let [byte, rest @ ..] = remaining {
            if !is_base64url_byte(*byte) {
                return Err(CspNonceError::InvalidByte {
                    index: byte_idx,
                    byte: *byte,
                });
            }
            remaining = rest;
            byte_idx += 1;
        }
        match FixedAscii::from_array(bytes) {
            Ok(ascii) => Ok(Self(ascii)),
            Err(_) => Err(CspNonceError::InvalidByte {
                index: 0,
                byte: bytes[0],
            }),
        }
    }

    /// Validates and constructs a [`CspNonce`] from a 22-byte Base64url slice.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CspNonceError> {
        let array: [u8; CSP_NONCE_LEN] =
            bytes
                .try_into()
                .map_err(|_| CspNonceError::LengthMismatch {
                    expected: CSP_NONCE_LEN,
                    actual: bytes.len(),
                })?;
        Self::from_array(array)
    }

    /// Borrows the nonce as a UTF-8 ASCII string slice in `O(1)` without panicking.
    pub const fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Borrows the raw 22-byte ASCII nonce buffer.
    pub const fn as_bytes(&self) -> &[u8; CSP_NONCE_LEN] {
        self.0.as_bytes()
    }
}

impl Deref for CspNonce {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl AsRef<str> for CspNonce {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for CspNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Stack-allocated strict `Content-Security-Policy` header buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CspHeader(FixedStr<CSP_HEADER_LEN>);

impl CspHeader {
    /// Formats a strict `Content-Security-Policy` header for a validated [`CspNonce`] into a
    /// fixed stack buffer with zero heap allocations and no panic paths.
    pub fn from_nonce(nonce: &CspNonce) -> Self {
        let mut buf = FixedStr::new();
        // Statically guaranteed to fit: `CSP_HEADER_LEN == CSP_PREFIX.len() + CSP_NONCE_LEN + CSP_SUFFIX.len()`
        // and `CspNonce` enforces exact length `CSP_NONCE_LEN`.
        let _ = buf.push_str(CSP_PREFIX);
        let _ = buf.push_str(nonce.as_str());
        let _ = buf.push_str(CSP_SUFFIX);
        Self(buf)
    }

    /// Borrows the formatted CSP header as a UTF-8 string slice in `O(1)` without panicking.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Borrows the formatted CSP header bytes for zero-intermediate-`String` `HeaderValue::from_bytes`.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl From<&CspNonce> for CspHeader {
    fn from(nonce: &CspNonce) -> Self {
        Self::from_nonce(nonce)
    }
}

impl Deref for CspHeader {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl AsRef<str> for CspHeader {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for CspHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csp_nonce_validates_exact_length_and_base64url_alphabet() {
        let valid = *b"AZaz09-_0123456789abcd";
        let from_arr = CspNonce::from_array(valid).unwrap();
        let from_slice = CspNonce::from_bytes(&valid).unwrap();
        assert_eq!(from_arr, from_slice);
        assert_eq!(from_arr.as_str(), "AZaz09-_0123456789abcd");

        assert_eq!(
            CspNonce::from_bytes(b""),
            Err(CspNonceError::LengthMismatch {
                expected: CSP_NONCE_LEN,
                actual: 0,
            })
        );
        assert_eq!(
            CspNonce::from_bytes(b"too-short"),
            Err(CspNonceError::LengthMismatch {
                expected: CSP_NONCE_LEN,
                actual: 9,
            })
        );
        assert_eq!(
            CspNonce::from_bytes(b"AZaz09-_0123456789abcde"),
            Err(CspNonceError::LengthMismatch {
                expected: CSP_NONCE_LEN,
                actual: 23,
            })
        );

        let injection = *b"' unsafe-inline;evil12";
        assert_eq!(
            CspNonce::from_array(injection),
            Err(CspNonceError::InvalidByte {
                index: 0,
                byte: b'\'',
            })
        );
        for (bad_byte, label) in [
            (b' ', "space"),
            (b';', "semicolon"),
            (b'\'', "single quote"),
            (b'+', "standard base64 plus"),
            (b'/', "standard base64 slash"),
            (b'=', "base64 padding"),
            (0x00, "nul byte"),
            (0x80, "non-ascii"),
        ] {
            let mut candidate = valid;
            candidate[5] = bad_byte;
            assert_eq!(
                CspNonce::from_array(candidate),
                Err(CspNonceError::InvalidByte {
                    index: 5,
                    byte: bad_byte,
                }),
                "expected rejection for {label}"
            );
            assert_eq!(
                CspNonce::from_bytes(&candidate),
                Err(CspNonceError::InvalidByte {
                    index: 5,
                    byte: bad_byte,
                }),
                "expected slice rejection for {label}"
            );
        }

        let header = CspHeader::from_nonce(&from_arr);
        assert_eq!(header, CspHeader::from(&from_arr));
        assert_eq!(header.len(), CSP_HEADER_LEN);
        assert_eq!(
            header.as_str(),
            "default-src 'self'; script-src 'nonce-AZaz09-_0123456789abcd'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
        );
    }
}
