//! رموز `PASETO v4.local` المتوافقة سلكيًا (مفوَّضة إلى `token-primitives`).

use token_primitives::PASETO_V4_LOCAL_NONCE_LEN;
pub use token_primitives::{
    PasetoLocalInboundNonce, PasetoLocalOutboundNonce, open_paseto_v4_local,
    open_paseto_v4_local_into, seal_paseto_v4_local, seal_paseto_v4_local_into,
};

/// طول الـ `nonce` القياسي لرموز `PASETO v4.local` (32 بايت = 256-bit، متوافق مع المستوى 9).
pub const PASETO_LOCAL_NONCE_LEN: usize = PASETO_V4_LOCAL_NONCE_LEN;
