//! رموز `PASETO v4.local` المتوافقة سلكيًا (مفوَّضة إلى `token-primitives`).

use token_primitives::{
    PASETO_V4_LOCAL_NONCE_LEN, PasetoLocalKey, PrimitiveError, SecretBuffer, SecretString,
};
pub use token_primitives::{PasetoLocalInboundNonce, PasetoLocalOutboundNonce};

/// طول الـ `nonce` القياسي لرموز `PASETO v4.local` (32 بايت = 256-bit، متوافق مع المستوى 9).
pub const PASETO_LOCAL_NONCE_LEN: usize = PASETO_V4_LOCAL_NONCE_LEN;

/// يشفّر حمولة في رمز محلي متوافق سلكيًا مع `PASETO v4.local` (32-byte affine outbound nonce
/// مع اشتقاق `BLAKE2b` المفتاحي و `XChaCha20` ووسم `BLAKE2b-256` فوق `PAE`) المفوَّض إلى `token-primitives`.
///
/// تستهلك الدالة [`PasetoLocalOutboundNonce`] بالملكية (`move`) لمنع إعادة استخدام الـ `nonce` وقت الترجمة.
pub fn seal_paseto_v4_local(
    key: &PasetoLocalKey,
    nonce: PasetoLocalOutboundNonce,
    plaintext: &[u8],
    footer: &[u8],
    implicit_assertion: &[u8],
) -> Result<SecretString, PrimitiveError> {
    token_primitives::seal_paseto_v4_local(key, nonce, plaintext, footer, implicit_assertion)
}

/// يفك تشفير رمز محلي متوافق سلكيًا مع `PASETO v4.local` ويتحقق من مصادقة الترويسة والتذييل والادعاء الضمني
/// عبر البناء القياسي المفوَّض إلى `token-primitives`.
pub fn open_paseto_v4_local(
    key: &PasetoLocalKey,
    token: &str,
    implicit_assertion: &[u8],
) -> Result<(SecretBuffer, Vec<u8>), PrimitiveError> {
    token_primitives::open_paseto_v4_local(key, token, implicit_assertion)
}
