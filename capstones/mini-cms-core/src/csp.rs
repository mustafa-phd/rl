//! Stack-allocated Content-Security-Policy (`CSP`) nonce and header value types backed by
//! [`stack_buf_primitives::FixedAscii`] and [`stack_buf_primitives::FixedStr`].
//!
//! Both types guarantee valid UTF-8 by construction and expose `O(1)` panic-free `as_str()`
//! without heap allocations, `.expect()`, `.unwrap()`, or `unsafe` code in `capstones/`.

use std::fmt;
use std::ops::Deref;

use stack_buf_primitives::{BufFull, FixedAscii, FixedAsciiError, FixedStr};

/// Exact ASCII byte length of a 128-bit Base64url-encoded (unpadded) CSP nonce.
pub const CSP_NONCE_LEN: usize = 22;

const CSP_PREFIX: &str = "default-src 'self'; script-src 'nonce-";
const CSP_SUFFIX: &str = "'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'";

/// Exact ASCII byte length of the formatted strict `Content-Security-Policy` header
/// for a 22-byte [`CspNonce`].
pub const CSP_HEADER_LEN: usize = CSP_PREFIX.len() + CSP_NONCE_LEN + CSP_SUFFIX.len();

/// Stack-allocated 128-bit CSPRNG `CSP` nonce encoded as 22-byte unpadded Base64url.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CspNonce(FixedAscii<CSP_NONCE_LEN>);

impl CspNonce {
    /// Validates and constructs a [`CspNonce`] from a fixed 22-byte ASCII array.
    pub const fn from_array(bytes: [u8; CSP_NONCE_LEN]) -> Result<Self, FixedAsciiError> {
        match FixedAscii::from_array(bytes) {
            Ok(ascii) => Ok(Self(ascii)),
            Err(err) => Err(err),
        }
    }

    /// Validates and constructs a [`CspNonce`] from a 22-byte ASCII slice.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, FixedAsciiError> {
        FixedAscii::from_bytes(bytes).map(Self)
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
    /// Formats a strict `Content-Security-Policy` header for `nonce` into a fixed stack buffer
    /// with zero heap allocations, returning `Err(BufFull)` if `nonce.len() > CSP_NONCE_LEN`.
    pub fn try_from_nonce(nonce: &str) -> Result<Self, BufFull> {
        if nonce.len() > CSP_NONCE_LEN {
            return Err(BufFull);
        }
        let mut buf = FixedStr::new();
        buf.push_str(CSP_PREFIX)?;
        buf.push_str(nonce)?;
        buf.push_str(CSP_SUFFIX)?;
        Ok(Self(buf))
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
