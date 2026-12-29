//! نطاقات مفاتيح `ttl-store` المحلية لحزمة المستوى 6 (`level-06-web-security`).

ttl_store::define_key_domains! {
    /// نطاق جلسات الفاعلين في `level-06-web-security::access`.
    #[doc(hidden)]
    pub AccessSessionDomain => b"level06.access.actor_session",
    /// نطاق قيم `nonce` لمدقّق `WebhookVerifier` في `level-06-web-security::protocol::webhook`.
    pub(crate) WebhookNonceDomain => b"level06.protocol.webhook_nonce",
    /// نطاق مفاتيح الحجز المتكافئ في `level-06-web-security::protocol::concurrency`.
    pub(crate) ReservationKeyDomain => b"level06.protocol.reservation_key",
    /// نطاق سجلات تحديد معدل محاولات الدخول على مستوى الحساب في `level-06-web-security::auth::rate_limit`.
    pub(crate) LoginAccountRateLimitDomain => b"level06.auth.login_account_rate_limit",
    /// نطاق سجلات تحديد معدل محاولات الدخول على مستوى `IP/Subnet` في `level-06-web-security::auth::rate_limit`.
    pub(crate) LoginIpRateLimitDomain => b"level06.auth.login_ip_rate_limit",
    /// نطاق تحدّيات `WebAuthn` المعلّقة في `level-06-web-security::modern_auth::webauthn`.
    pub(crate) WebAuthnChallengeDomain => b"level06.modern_auth.webauthn_challenge",
    /// نطاق معرّفات مفاتيح `WebAuthn` / `Passkeys` المسجّلة في `level-06-web-security::modern_auth::webauthn`.
    pub(crate) WebAuthnCredentialDomain => b"level06.modern_auth.webauthn_credential",
    /// نطاق حالات تدفق `OAuth` المعلّقة (`state`) في `level-06-web-security::modern_auth::oauth_mixup`.
    pub(crate) OAuthStateDomain => b"level06.modern_auth.oauth_state",
    /// نطاق معرّفات `selector` لجلسات «تذكّرني» في `level-06-web-security::modern_auth::remember_me`.
    pub(crate) RememberMeSelectorDomain => b"level06.modern_auth.remember_me_selector",
    /// نطاق الرموز المستهلَكة في خدمة استرداد الحسابات `level-06-web-security::modern_auth::recovery`.
    pub(crate) RecoveryUsedTokenDomain => b"level06.modern_auth.recovery_used_token",
    /// نطاق رموز تفعيل البريد النشطة في `level-06-web-security::modern_auth::recovery`.
    pub(crate) RecoveryEmailVerifyDomain => b"level06.modern_auth.recovery_email_verify",
    /// نطاق رموز إعادة تعيين كلمة المرور النشطة في `level-06-web-security::modern_auth::recovery`.
    pub(crate) RecoveryPasswordResetDomain => b"level06.modern_auth.recovery_password_reset",
    /// نطاق إصدارات الجلسة (`session_version`) في `level-06-web-security::modern_auth::recovery`.
    pub(crate) RecoverySessionVersionDomain => b"level06.modern_auth.recovery_session_version",
    /// نطاق حارس منع إعادة تشغيل رموز `TOTP` في `level-06-web-security::modern_auth::totp`.
    pub(crate) TotpReplayDomain => b"level06.modern_auth.totp_replay",
}
