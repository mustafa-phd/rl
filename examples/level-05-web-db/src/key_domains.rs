//! نطاقات مفاتيح `ttl-store` المحلية لحزمة المستوى 5 (`level-05-web-db`).

ttl_store::define_key_domains! {
    /// نطاق قائمة إلغاء رموز `JWT` (`jti`) في `level-05-web-db::auth::revocation`.
    pub(crate) JwtRevocationDomain => b"level05.auth.jwt_revocation",
    /// نطاق مفاتيح التكافؤ المركّبة `(tenant_id, idempotency_key)` في `level-05-web-db::rest_patterns`.
    #[doc(hidden)]
    pub IdempotencyKeyDomain => b"level05.rest.idempotency_key",
    /// نطاق معرّفات مفاتيح API (`key_id`) في `level-05-web-db::api_keys`.
    pub(crate) ApiKeyDomain => b"level05.api_keys.key_id",
    /// نطاق معرّفات الجلسات الخادمية (`session_id`) في `level-05-web-db::sessions`.
    pub(crate) SessionKeyDomain => b"level05.sessions.session_id",
}
