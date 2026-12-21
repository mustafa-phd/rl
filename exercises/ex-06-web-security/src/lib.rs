//! # مختبر المستوى 6: أمن الويب وتطبيقات OWASP بلغة Rust (`Web & AppSec`)
//!
//! الهدف: تطبيق 6 ثوابت أمنية جوهرية من المستوى 6 بصفر تبعيات خارجية (`std` فقط) وتحت `#![forbid(unsafe_code)]`:
//! 1. **التمرين 1 (درس 6.3):** سياسة `Fetch Metadata` لمقاومة CSRF (`verify_fetch_metadata`).
//! 2. **التمرين 2 (درسا 6.1 و 6.3):** المقارنة ثابتة الزمن لرموز CSRF/HMAC (`constant_time_eq`).
//! 3. **التمرين 3 (درس 6.5):** حارس SSRF لمنع الشبكات الخاصة و `169.254.169.254` و IPv4-mapped IPv6 (`is_safe_ssrf_ip`).
//! 4. **التمرين 4 (درس 6.4):** حلّ المسارات الآمن ضد Path Traversal و Zip Slip (`safe_join_relative_path`).
//! 5. **التمرين 5 (درس 6.5):** التحقق من إعادة التوجيه الآمن ضد Open Redirect (`validate_safe_redirect`).
//! 6. **التمرين 6 (درس 6.2):** التحقق من عزل المستأجرين وملكية المورد ضد BOLA/IDOR (`authorize_tenant_resource`).
//!
//! شغّل الاختبارات من داخل مجلد `exercises/`:
//! ```text
//! cargo test -p ex-06-web-security
//! ```

#![forbid(unsafe_code)]

use std::net::IpAddr;
use std::path::{Path, PathBuf};

// ============================================================================
// التمرين 1 (درس 6.3): سياسة Fetch Metadata لمقاومة CSRF
// ============================================================================

/// قيّم ما إذا كان الطلب مسموحًا به وفق ترويسات `Fetch Metadata` (`Sec-Fetch-Site` و `Sec-Fetch-Mode`).
///
/// القواعد المطلوبة:
/// - اسمح دائمًا إذا كان `sec_fetch_site` هو `Some("same-origin")` أو `Some("none")`.
/// - إذا كان `sec_fetch_site` هو `Some("cross-site")` أو `Some("same-site")`:
///   اسمح **فقط** إذا كانت الطريقة آمنة (`"GET"` أو `"HEAD"` أو `"OPTIONS"`) وكان
///   `sec_fetch_mode == Some("navigate")`.
/// - إذا كان `sec_fetch_site` غائبًا (`None`): اسمح بالطرق الآمنة فقط (`GET`/`HEAD`/`OPTIONS`)
///   وارفض الطرق المغيِّرة للحالة (`POST`/`PUT`/`DELETE`/`PATCH`).
/// - أي قيمة أخرى غير معروفة لـ `sec_fetch_site` تُرفض (`false`).
pub fn verify_fetch_metadata(
    _method: &str,
    _sec_fetch_site: Option<&str>,
    _sec_fetch_mode: Option<&str>,
) -> bool {
    todo!("طبّق سياسة Sec-Fetch-Site و Sec-Fetch-Mode لمنع الطلبات العابرة للمواقع المغيِّرة للحالة")
}

// ============================================================================
// التمرين 2 (درسا 6.1 و 6.3): المقارنة ثابتة الزمن لرموز CSRF و HMAC
// ============================================================================

/// قارن شريحتَي بايتات بزمن ثابت لمنع تسريب توقيت التوقيعات ورموز CSRF/OTP.
///
/// القواعد المطلوبة:
/// - إذا اختلف الطولان (`a.len() != b.len()`), أعد `false`.
/// - عند تساوي الطولين، اجمع الفروق عبر عملية `XOR` و `OR` التراكمي (`diff |= x ^ y`)
///   دون أي توقّف مبكر (`return false` داخل الحلقة)، ثم أعد `diff == 0`.
pub fn constant_time_eq(_a: &[u8], _b: &[u8]) -> bool {
    todo!("قارن كل البايتات بتراكم diff |= x ^ y دون توقف مبكر وأعد diff == 0")
}

// ============================================================================
// التمرين 3 (درس 6.5): حارس SSRF (بما يشمل IMDS و IPv4-mapped IPv6)
// ============================================================================

/// أعد `true` فقط إذا كان عنوان `IpAddr` عامًا وآمنًا لطلبات الخادم الصادرة (منع SSRF).
///
/// يجب رفض (`false`):
/// - IPv4: العنوان الحلقي (`127.0.0.0/8`)، الخاص RFC1918 (`10/8`, `172.16/12`, `192.168/16`)،
///   المحلي للوصلة / سحابة IMDS (`169.254.0.0/16` بما فيها `169.254.169.254`)،
///   المشترك CGNAT (`100.64.0.0/10`)، غير المحدد (`0.0.0.0/8`)، البث (`255.255.255.255`)،
///   والمتعدد (`224.0.0.0/4`).
/// - IPv6:
///   - فكّ أولًا عناوين **IPv4-mapped IPv6** (`::ffff:169.254.169.254` و `::ffff:127.0.0.1`) عبر
///     `v6.to_ipv4_mapped()` وطبّق عليها قواعد IPv4.
///   - استخدم قائمة سماح **Global Unicast** (`2000::/3`، أي `(segs[0] & 0xe000) == 0x2000`)
///     بحيث تُرفض جميع النطاقات غير العالمية تلقائيًا (`::1`، `::`، ULA `fc00::/7`،
///     المحلي للوصلة `fe80::/10`، المحلي للموقع `fec0::/10`، المتعدد `ff00::/8`،
///     التجاهل `100::/64`، NAT64 `64:ff9b::/96` و `64:ff9b:1::/48`، IPv4-compatible `::/96`،
///     و **SIIT** `::ffff:0:0/96` مثل `::ffff:0:169.254.169.254`).
///   - استثنِ النطاقات الفرعية المحجوزة داخل `2000::/3`:
///     Teredo (`2001::/32`)، القياس المرجعي (`2001:2::/48`)، ORCHID/ORCHIDv2
///     (`2001:10::/28` و `2001:20::/28`)، التوثيق (`2001:db8::/32` و `3fff::/20`)، و 6to4 (`2002::/16`).
pub fn is_safe_ssrf_ip(_ip: IpAddr) -> bool {
    todo!(
        "ارفض نطاقات IPv4 غير العامة، وافحص v6.to_ipv4_mapped()، وطبّق قائمة السماح 2000::/3 مع استثناء النطاقات المحجوزة (Teredo/benchmarking/ORCHID/documentation/6to4) لرفض SIIT ::ffff:0:0/96 وغيرها"
    )
}

// ============================================================================
// التمرين 4 (درس 6.4): حلّ المسارات الآمن ضد Path Traversal و Zip Slip
// ============================================================================

/// ادمج مسارًا نسبيًا غير موثوق داخل `base_root` مع منع Path Traversal و Zip Slip.
///
/// القواعد المطلوبة:
/// - ارفض (`None`) المسار الفارغ أو الذي يحتوي على `\0` أو `\` أو يبدأ بـ `/`.
/// - افحص مكوّنات المسار عبر `Path::new(untrusted_rel).components()`:
///   اقبل `Component::Normal` (بعد التأكد من عدم وجود `:` كبادئة قرص) وتجاهل `Component::CurDir`،
///   وارفض (`None`) أي `Component::ParentDir` (`..`) أو `RootDir` أو `Prefix`.
/// - إذا لم يبقَ أي مكوّن عادي، أعد `None`.
/// - أعد `Some(base_root.join(clean_rel))` بعد التأكد من أن الناتج يبدأ بـ `base_root`.
pub fn safe_join_relative_path(_base_root: &Path, _untrusted_rel: &str) -> Option<PathBuf> {
    todo!("نظّف المكوّنات وارفض .. و / و \\ و \\0 ثم أعد Some(base_root.join(clean_rel))")
}

// ============================================================================
// التمرين 5 (درس 6.5): حارس Open Redirect
// ============================================================================

/// تحقق من أن هدف إعادة التوجيه مسار نسبي آمن أو رابط `https://` لمضيف في قائمة السماح.
///
/// القواعد المطلوبة:
/// - ارفض (`false`) الهدف الفارغ، أو المحتوي على أحرف تحكم/مسافات، أو المحتوي على `\`.
/// - **لماذا نرفض `%5c` و `%5C` و `%2f`؟** وفق معيار **WHATWG URL Standard** تطبّع المتصفحات
///   الشرطة المائلة العكسية `\` إلى `/` في مخططات الويب الخاصة (`http`/`https`)، فإذا فكّ وكيل
///   أو إطار عمل الترميز لاحقًا يتحول `/%5cevil.com` إلى `/\evil.com` ثم `//evil.com` (إعادة توجيه مفتوحة!).
/// - لذلك: فكّ الترميز النسبي `%XX` بشكل تكراري محدود (حتى 4 جولات مع رفض أي `%` مشوّه) وافحص
///   كل طبقة مفكّكة؛ ارفض إن ظهرت `\` أو أحرف تحكم (`< 0x20` أو `0x7f`) أو بادئة `//` أو مسافة
///   مباشرةً بعد `/` (مثال مرفوض: `//evil.com`، `/\evil.com`، `/%5cevil.com`، `/%5Cevil.com`،
///   `/%2f%2fevil.com`، `/%255cevil.com`، و`/%252f%252fevil.com`).
/// - إذا بدأ بـ `/`: اقبل فقط إذا نجح في فحوصات البادئة والترميز أعلاه.
/// - خلاف ذلك: اقبل فقط إذا بدأ بـ `"https://"`، ولم يحتوِ على `@` (خامًا أو مشفّرًا في السلطة)،
///   وبعد تقسيم السلطة على `/` و `?` و `#` كان اسم المضيف مطابقًا لأحد المضيفين في `allowed_hosts`
///   (دون حساسية لحالة الأحرف)، وإذا وُجد منفذ بعد `:` فيجب أن يكون رقميًا صالحًا ضمن `1..=65535`.
/// - ارفض `javascript:` و `http://` وأي مخطط غير `https://` وخدع `?`/`#` والمنافذ غير الصالحة.
pub fn validate_safe_redirect(_target: &str, _allowed_hosts: &[&str]) -> bool {
    todo!(
        "اقبل المسارات النسبية الآمنة أو مضيفي https المسموحين وارفض //evil.com و /\\evil.com و /%5cevil.com والترميز المزدوج و javascript:"
    )
}

// ============================================================================
// التمرين 6 (درس 6.2): تفويض عزل المستأجرين ضد BOLA / IDOR
// ============================================================================

/// دور المستخدم داخل المستأجر.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Member,
    Admin,
}

/// فحص عزل المستأجر وملكية المورد لمنع BOLA / IDOR.
///
/// القواعد المطلوبة:
/// - يجب أن يتطابق `actor_tenant_id == resource_tenant_id` دائمًا (حتى للمشرف `Role::Admin`!).
/// - داخل نفس المستأجر: اسمح (`true`) فقط إذا كان `actor_user_id == resource_owner_id`
///   أو `actor_role == Role::Admin`.
pub fn authorize_tenant_resource(
    _actor_tenant_id: u64,
    _actor_user_id: u64,
    _actor_role: Role,
    _resource_tenant_id: u64,
    _resource_owner_id: u64,
) -> bool {
    todo!("تحقق من تطابق tenant_id أولًا ثم ملكية المورد أو Role::Admin")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn test_verify_fetch_metadata() {
        assert!(verify_fetch_metadata(
            "POST",
            Some("same-origin"),
            Some("cors")
        ));
        assert!(verify_fetch_metadata("GET", Some("none"), Some("navigate")));
        assert!(verify_fetch_metadata(
            "GET",
            Some("cross-site"),
            Some("navigate")
        ));
        assert!(!verify_fetch_metadata(
            "POST",
            Some("cross-site"),
            Some("no-cors")
        ));
        assert!(!verify_fetch_metadata(
            "DELETE",
            Some("same-site"),
            Some("cors")
        ));
        assert!(!verify_fetch_metadata(
            "GET",
            Some("cross-site"),
            Some("no-cors")
        ));
        assert!(!verify_fetch_metadata(
            "POST",
            Some("cross-site"),
            Some("navigate")
        ));
        assert!(!verify_fetch_metadata(
            "GET",
            Some("bogus"),
            Some("navigate")
        ));
        assert!(!verify_fetch_metadata("POST", None, None));
        assert!(verify_fetch_metadata("GET", None, None));
    }

    #[test]
    fn test_constant_time_eq() {
        assert!(constant_time_eq(b"hmac-tag-1234", b"hmac-tag-1234"));
        assert!(!constant_time_eq(b"hmac-tag-1234", b"hmac-tag-1235"));
        assert!(!constant_time_eq(b"short", b"longer"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn test_is_safe_ssrf_ip() {
        let blocked = [
            "127.0.0.1",
            "10.0.0.5",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "0.1.2.3",
            "255.255.255.255",
            "224.0.0.1",
            "::1",
            "::",
            "fc00::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "2001:db8::1",
            "100::1",
            "::127.0.0.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::127.0.0.1",
            "2002:7f00:0001::1",
            "2001:0000::1",
            "::ffff:169.254.169.254",
            "::ffff:127.0.0.1",
            "::ffff:0:169.254.169.254",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "3fff::1",
        ];
        for raw in blocked {
            let ip = IpAddr::from_str(raw).expect("valid test IP");
            assert!(!is_safe_ssrf_ip(ip), "must block {raw}");
        }

        let allowed = [
            "93.184.216.34",
            "1.1.1.1",
            "2606:2800:220:1:248:1893:25c8:1946",
        ];
        for raw in allowed {
            let ip = IpAddr::from_str(raw).expect("valid test IP");
            assert!(is_safe_ssrf_ip(ip), "must allow {raw}");
        }
    }

    #[test]
    fn test_safe_join_relative_path() {
        let base = Path::new("/srv/uploads");
        assert_eq!(
            safe_join_relative_path(base, "avatars/u1/photo.png"),
            Some(PathBuf::from("/srv/uploads/avatars/u1/photo.png"))
        );
        assert_eq!(
            safe_join_relative_path(base, "./avatars/u1/photo.png"),
            Some(PathBuf::from("/srv/uploads/avatars/u1/photo.png"))
        );
        assert_eq!(safe_join_relative_path(base, "."), None);
        assert_eq!(safe_join_relative_path(base, "./."), None);
        assert_eq!(safe_join_relative_path(base, "C:evil.txt"), None);
        assert_eq!(safe_join_relative_path(base, "../../etc/passwd"), None);
        assert_eq!(
            safe_join_relative_path(base, "avatars/../../etc/passwd"),
            None
        );
        assert_eq!(safe_join_relative_path(base, "/etc/passwd"), None);
        assert_eq!(safe_join_relative_path(base, "a\\..\\b"), None);
        assert_eq!(safe_join_relative_path(base, "pic.png\0.txt"), None);
        assert_eq!(safe_join_relative_path(base, ""), None);
    }

    #[test]
    fn test_validate_safe_redirect() {
        let allowed = ["app.example.com", "docs.example.com"];
        assert!(validate_safe_redirect("/dashboard?tab=1", &allowed));
        assert!(validate_safe_redirect(
            "https://docs.example.com/security",
            &allowed
        ));
        assert!(validate_safe_redirect(
            "https://docs.example.com:443/security",
            &allowed
        ));
        assert!(validate_safe_redirect(
            "https://APP.EXAMPLE.COM/dashboard",
            &allowed
        ));
        assert!(!validate_safe_redirect("", &allowed));
        assert!(!validate_safe_redirect(
            "http://app.example.com/login",
            &allowed
        ));
        assert!(!validate_safe_redirect("//evil.com", &allowed));
        assert!(!validate_safe_redirect("/\\evil.com", &allowed));
        assert!(!validate_safe_redirect("/%5cevil.com", &allowed));
        assert!(!validate_safe_redirect("/%5Cevil.com", &allowed));
        assert!(!validate_safe_redirect("/%2f%2fevil.com", &allowed));
        assert!(!validate_safe_redirect("/%2fevil.com", &allowed));
        assert!(!validate_safe_redirect("/%2f%5cevil.com", &allowed));
        assert!(!validate_safe_redirect("/%255cevil.com", &allowed));
        assert!(!validate_safe_redirect("/%252f%252fevil.com", &allowed));
        assert!(!validate_safe_redirect("/%2525252561", &allowed));
        assert!(!validate_safe_redirect("/%5", &allowed));
        assert!(!validate_safe_redirect("/%ZZevil.com", &allowed));
        assert!(!validate_safe_redirect("/%20//evil.com", &allowed));
        assert!(!validate_safe_redirect("/%09/evil.com", &allowed));
        assert!(!validate_safe_redirect("/%0d%0aSet-Cookie:a=1", &allowed));
        assert!(validate_safe_redirect(
            "/search?q=rust%20security&next=%2Fhome",
            &allowed
        ));
        assert!(!validate_safe_redirect("javascript:alert(1)", &allowed));
        assert!(!validate_safe_redirect(
            "https://app.example.com@evil.com",
            &allowed
        ));
        assert!(!validate_safe_redirect(
            "https://app.example.com%40evil.com",
            &allowed
        ));
        assert!(!validate_safe_redirect(
            "https://app.example.com/%5cevil.com",
            &allowed
        ));
        assert!(!validate_safe_redirect(
            "https://app.example.com?@evil.com",
            &allowed
        ));
        assert!(!validate_safe_redirect(
            "https://evil.com?app.example.com",
            &allowed
        ));
        assert!(!validate_safe_redirect(
            "https://evil.com#app.example.com",
            &allowed
        ));
        assert!(!validate_safe_redirect(
            "https://app.example.com:notaport/login",
            &allowed
        ));
        assert!(!validate_safe_redirect(
            "https://app.example.com:99999/login",
            &allowed
        ));
        assert!(!validate_safe_redirect(
            "https://app.example.com:0/login",
            &allowed
        ));
        assert!(!validate_safe_redirect(
            "https://app.example.com:/login",
            &allowed
        ));
        assert!(!validate_safe_redirect(
            "https://app.example.com\t/login",
            &allowed
        ));
        assert!(!validate_safe_redirect("https://evil.com/login", &allowed));
    }

    #[test]
    fn test_authorize_tenant_resource() {
        // Owner in same tenant
        assert!(authorize_tenant_resource(10, 42, Role::Member, 10, 42));
        // Admin in same tenant
        assert!(authorize_tenant_resource(10, 99, Role::Admin, 10, 42));
        // Another member in same tenant (BOLA)
        assert!(!authorize_tenant_resource(10, 43, Role::Member, 10, 42));
        // Admin from another tenant (cross-tenant isolation)
        assert!(!authorize_tenant_resource(20, 99, Role::Admin, 10, 42));
    }
}
