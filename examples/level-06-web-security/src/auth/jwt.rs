//! التحقق الصارم من ترويسة ومطالبات `JWT HS256` وتفويض البدائيات إلى `token-primitives`.

pub use token_primitives::{
    is_allowed_https_url_with_ports, sign_jwt_hs256_with_header as sign_jwt_hs256,
    validate_jwt_header, verify_jwt_hs256 as validate_jwt_hs256,
};
