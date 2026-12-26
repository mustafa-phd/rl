//! تدريب 02 — تجاوز غلاف `Newtype` المحصَّن للأصل (`VerifiedOrigin`) عند ترقية `WebSocket` (`E0308` / `E0423`).
//!
//! المهمة: أصلح دالة `upgrade_websocket_origin` بحيث يمرّ الأصل الخام عبر بوابة التحقق
//! المعتمدة قبل استدعاء `accept_websocket_upgrade` وإرجاع `Ok((verified, receipt))`،
//! **دون تعديل وحدة `origin_gate` أو جعل حقل `VerifiedOrigin` عامًا**.
#![crate_type = "lib"]

pub mod origin_gate {
    use std::sync::atomic::{AtomicUsize, Ordering};

    static UPGRADE_CALLS: AtomicUsize = AtomicUsize::new(0);

    #[derive(Debug, PartialEq, Eq)]
    pub struct VerifiedOrigin(String);

    impl VerifiedOrigin {
        pub fn parse(raw: &str, allowlist: &[&str]) -> Result<Self, &'static str> {
            if raw.chars().any(char::is_control) || raw.eq_ignore_ascii_case("null") {
                return Err("disallowed origin");
            }
            if allowlist.contains(&raw) {
                Ok(Self(raw.to_string()))
            } else {
                Err("origin not in allowlist")
            }
        }

        pub fn as_str(&self) -> &str {
            &self.0
        }
    }

    pub fn accept_websocket_upgrade(origin: &VerifiedOrigin) -> String {
        UPGRADE_CALLS.fetch_add(1, Ordering::SeqCst);
        format!("ws-upgraded:{}", origin.as_str())
    }

    pub fn upgrade_call_count() -> usize {
        UPGRADE_CALLS.load(Ordering::SeqCst)
    }
}

use origin_gate::{VerifiedOrigin, accept_websocket_upgrade};

pub fn upgrade_websocket_origin(
    raw_origin: &str,
    allowlist: &[&str],
) -> Result<(VerifiedOrigin, String), &'static str> {
    let _ = allowlist;
    let forged = VerifiedOrigin(raw_origin.to_string());

    let receipt = accept_websocket_upgrade(&raw_origin.to_string());

    Ok((forged, receipt))
}
