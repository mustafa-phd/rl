mod sealed {
    pub trait Sealed {}
}

/// سمة سياسة مختومة (`Sealed Trait`) تحدّد السياق الأمني الذي حُلّلت ضمنه [`crate::ValidatedAuthority`].
///
/// لا يمكن تنفيذ هذه السمة خارج حزمة `authority-primitives`:
///
/// ```compile_fail,E0277
/// use authority_primitives::AuthorityPolicy;
///
/// struct CustomPolicy;
/// // ❌ خطأ ترجمة E0277: AuthorityPolicy سمة مختومة لا يمكن تنفيذها خارج الحزمة
/// impl AuthorityPolicy for CustomPolicy {
///     const POLICY_NAME: &'static str = "custom";
/// }
/// ```
pub trait AuthorityPolicy: sealed::Sealed {
    /// اسم وصفي للسياسة للاستخدام في التشخيص و `Debug`.
    const POLICY_NAME: &'static str;
}

/// سياسة ترويسة `Host` في HTTP/1.1 و HTTP/2 (`RFC 9110` `uri-host [ ":" port ]`).
///
/// ```compile_fail,E0423
/// use authority_primitives::HostHeader;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه خارجيًا
/// let _forged = HostHeader(());
/// ```
pub struct HostHeader(());

impl sealed::Sealed for HostHeader {}
impl AuthorityPolicy for HostHeader {
    const POLICY_NAME: &'static str = "HostHeader";
}

/// سياسة روابط `https://` وسلطات قوائم السماح الآمنة (المنفذ الفعلي الافتراضي `443`).
///
/// ```compile_fail,E0423
/// use authority_primitives::HttpsUrl;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه خارجيًا
/// let _forged = HttpsUrl(());
/// ```
pub struct HttpsUrl(());

impl sealed::Sealed for HttpsUrl {}
impl AuthorityPolicy for HttpsUrl {
    const POLICY_NAME: &'static str = "HttpsUrl";
}

/// سياسة أصول HTTP/HTTPS لترويسات `Origin` و `Referer` و `CORS` (المنفذ الافتراضي `443` لـ `https` و `80` لـ `http`).
///
/// ```compile_fail,E0423
/// use authority_primitives::HttpOrigin;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه خارجيًا
/// let _forged = HttpOrigin(());
/// ```
pub struct HttpOrigin(());

impl sealed::Sealed for HttpOrigin {}
impl AuthorityPolicy for HttpOrigin {
    const POLICY_NAME: &'static str = "HttpOrigin";
}
