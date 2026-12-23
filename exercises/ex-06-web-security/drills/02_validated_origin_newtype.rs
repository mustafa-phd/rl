//! تدريب 02 — تجاوز غلاف `Newtype` المحصَّن للأصل (`VerifiedOrigin`) عند ترقية `WebSocket` (`E0308` / `E0423`).
//!
//! المهمة: أصلح دالة `main` بحيث تمرّر الأصل الخام عبر بوابة التحقق `VerifiedOrigin::parse`
//! (وتتحقق من رفض الأصل الخبيث `https://evil.example`) قبل استدعاء `accept_websocket_upgrade`،
//! **دون تعديل وحدة `origin_gate` أو جعل حقل `VerifiedOrigin` عامًا**.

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

use origin_gate::{VerifiedOrigin, accept_websocket_upgrade};

fn main() {
    let allowlist = ["https://app.example.com"];
    let raw_origin = String::from("https://app.example.com");

    // خطأ مقصود 1 (E0423): محاولة بناء هيكل الصف مباشرة بحقله الخاص وتجاوز التحقق من قائمة السماح (CSWSH!).
    let forged = VerifiedOrigin(raw_origin.clone());

    // خطأ مقصود 2 (E0308): تمرير سلسلة خام غير مفحوصة مكان `&VerifiedOrigin`.
    let receipt = accept_websocket_upgrade(&raw_origin);

    assert_eq!(forged.as_str(), "https://app.example.com");
    assert_eq!(receipt, "ws-upgraded:https://app.example.com");
    assert!(VerifiedOrigin::parse("https://evil.example", &allowlist).is_err());
    assert!(VerifiedOrigin::parse("null", &allowlist).is_err());
}
