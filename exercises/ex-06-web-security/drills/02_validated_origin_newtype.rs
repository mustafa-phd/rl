//! تدريب 02 — تجاوز غلاف `Newtype` المحصَّن للأصل (`VerifiedOrigin`) عند ترقية `WebSocket` (`E0308` / `E0423`).
//!
//! المهمة: أصلح دالة `upgrade_websocket_origin` بحيث تمرّر الأصل الخام عبر بوابة التحقق
//! `VerifiedOrigin::parse` قبل استدعاء `accept_websocket_upgrade` وإرجاع `Ok((verified, receipt))`،
//! **دون تعديل وحدة `origin_gate` أو جعل حقل `VerifiedOrigin` عامًا**.

#[cfg(not(test))]
mod origin_gate {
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
        format!("ws-upgraded:{}", origin.as_str())
    }
}

#[cfg(not(test))]
use origin_gate::{VerifiedOrigin, accept_websocket_upgrade};
#[cfg(test)]
use crate::origin_gate::{VerifiedOrigin, accept_websocket_upgrade};

pub fn upgrade_websocket_origin(
    raw_origin: &str,
    allowlist: &[&str],
) -> Result<(VerifiedOrigin, String), &'static str> {
    let _ = allowlist;
    // خطأ مقصود 1 (E0423): محاولة بناء هيكل الصف مباشرة بحقله الخاص وتجاوز التحقق من قائمة السماح (CSWSH!).
    let forged = VerifiedOrigin(raw_origin.to_string());

    // خطأ مقصود 2 (E0308): تمرير سلسلة خام غير مفحوصة مكان `&VerifiedOrigin`.
    let receipt = accept_websocket_upgrade(&raw_origin.to_string());

    Ok((forged, receipt))
}

#[cfg(not(test))]
fn main() {
    let allowlist = ["https://app.example.com"];
    let (verified, receipt) =
        upgrade_websocket_origin("https://app.example.com", &allowlist).expect("allowed origin");
    assert_eq!(verified.as_str(), "https://app.example.com");
    assert_eq!(receipt, "ws-upgraded:https://app.example.com");
    assert!(upgrade_websocket_origin("https://evil.example", &allowlist).is_err());
    assert!(upgrade_websocket_origin("null", &allowlist).is_err());
}
