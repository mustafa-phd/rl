//! الدرس 9.2: التشفير المصادَق (`AES-256-GCM`)، المقارنة ثابتة الزمن (`subtle`)،
//! وتصفير الأسرار تلقائيًا عند التحرير (`zeroize::ZeroizeOnDrop`).
//!
//! مقسَّمة إلى أربع وحدات فرعية متخصّصة وفق بنية Rust 2024:
//! - [`primitives`]: [`SecretKey`]، [`AeadError`]، [`NonceSequence`]، اشتقاق `Nonce`، والمقارنة ثابتة الزمن.
//! - [`session`]: القنوات الاتجاهية ([`AeadSealer`]، [`AeadOpener`]، [`SealerStep`]، [`derive_directional_channels`]).
//! - [`oneshot`]: دوال التشفير وفك التشفير أحادية اللقطة ([`seal_aes_256_gcm`]، [`open_aes_256_gcm`]،
//!   [`seal_aes_256_gcm_in_place`]، [`open_aes_256_gcm_in_place`]، [`SecretStackBuf`]).
//! - [`envelope`]: التشفير المغلَّف `CMT-4` ([`SealedEnvelope`]، [`KekProvider`]، [`seal_record`]، [`open_record`]).

pub mod envelope;
pub mod oneshot;
pub mod primitives;
pub mod session;

pub use envelope::{
    DEFAULT_MAX_RECORD_ID_LEN, DEFAULT_MAX_WRAPPED_DEK_LEN, EnvelopeError, KekHandle,
    KekHandleError, KekProvider, KmsError, SealedEnvelope, open_record, seal_record,
};
pub use oneshot::{
    SecretStackBuf, open_aes_256_gcm, open_aes_256_gcm_in_place, seal_aes_256_gcm,
    seal_aes_256_gcm_in_place,
};
pub use primitives::{
    AES_GCM_TAG_LEN, AeadError, AesGcmInboundNonce, AesGcmNonceCounter, AesGcmNonceDomain,
    AesGcmOutboundNonce, CtDigest32, DEFAULT_MAX_MESSAGES, InboundNonce, NonceDomain,
    NonceSequence, OutboundNonce, SecretBuffer, SecretKey, SecretKeyBytes, constant_time_eq,
    derive_inbound_nonce, derive_nonce,
};
pub use session::{
    Active, AeadOpener, AeadSealer, DEFAULT_MAX_PLAINTEXT_LEN, PeerRole, RekeyNeeded, ReplayWindow,
    SealerStep, SessionState, derive_directional_channels, derive_directional_channels_with_limit,
};
pub use stack_buf_primitives::FixedBuf;
