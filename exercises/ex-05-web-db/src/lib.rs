//! # مختبر المستوى 5: واجهات الويب ووسيط `tower` وقواعد البيانات الآمنة (`Web & DB`)
//!
//! الهدف: بناء نواة نقية خالية من `unsafe` وبصفر تبعيات خارجية تُجسّد مبادئ المستوى 5:
//! 1. **التمرين 1 (درس 5.1):** استخراج المعرّف بالأنواع (`parse_user_id`)، الضغط العكسي (`admit_request`)،
//!    وفحوصات `/healthz` مقابل `/readyz` (`probe_status`).
//! 2. **التمرين 2 (درس 5.1 — الجاهزية السحابية):** حارس الأسرار `EnvSecret::from_non_empty` لرفض القيم الفارغة.
//! 3. **التمرين 3 (درس 5.1ب):** التراجع الأسي الآمن من الفيضان (`backoff_ms`) وسياسة الإعادة للمتكافئ فقط (`retry_idempotent`).
//! 4. **التمرين 4 (درس 5.2):** استعلام معلَّم آمن ضد حقن SQL (`PreparedQuery`) وباني `WHERE` (`build_where_filter`).
//! 5. **التمرين 5 (درس 5.2):** مجمّع اتصالات محدود السعة (`Pool::acquire` و `Pool::release`).
//! 6. **التمرين 6 (درس 5.3 — المصادقة والرموز):** قواعد `PKCE S256` (`validate_pkce_verifier` و `verify_pkce_challenge_ct`)،
//!    التحقق من `OIDC` (`validate_oidc_callback`)، حارس ترويسة `JWT` وتثبيت الخوارزمية (`guard_jwt_header`)،
//!    وإلغاء/تدوير رموز التحديث مع كشف إعادة الاستخدام (`RefreshTokenStore`).
//!
//! شغّل الاختبارات من داخل مجلد `exercises/`:
//! ```text
//! cargo test -p ex-05-web-db
//! ```

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};

// ============================================================================
// التمرين 1 (درس 5.1): استخراج المسار + الضغط العكسي + فحوصات الحياة والجاهزية
// ============================================================================

/// استخرج معرّف المستخدم الرقمي (`u64`) من مسار HTTP بالشكل `"/users/<id>"`.
///
/// - إذا لم يبدأ المسار بالبادئة `"/users/"`، أعد `Err(404)` (مسار غير موجود).
/// - إذا بدأ بها لكن الجزء التالي ليس عددًا صحيحًا غير سالب (`u64`)، أعد `Err(400)` (طلب فاسد).
/// - وإلا أعد `Ok(id)`.
///
/// تلميح: استخدم `path.strip_prefix("/users/")` ثم `rest.parse::<u64>().map_err(|_| 400)`.
pub fn parse_user_id(_path: &str) -> Result<u64, u16> {
    todo!("استخرج id بعد /users/؛ أعد Err(404) لمسار آخر و Err(400) لمعرّف غير صالح")
}

/// قرّر رمز حالة HTTP لطلب وارد مع فرض حد التزامن (`Backpressure`) قبل التوجيه.
///
/// ترتيب الفحص (مثل طبقات `tower` فوق `Axum`):
/// 1. إذا كان `in_flight >= max_concurrent` (بما في ذلك `max_concurrent == 0`)، ارفض فورًا بـ `503`.
/// 2. إذا كان الطلب `("GET", "/health")`, أعد `200`.
/// 3. إذا كان `method == "GET"` وبدأ `path` بـ `"/users/"`, فاعتمد على `parse_user_id(path)`:
///    أعد `200` عند `Ok(_)` أو رمز الخطأ (`400`) عند `Err(code)`.
/// 4. أي طريقة أو مسار آخر يعيد `404`.
///
/// تلميح: تحقق من `in_flight >= max_concurrent` أولًا لحماية الخادم من الانهيار المتسلسل.
pub fn admit_request(_in_flight: usize, _max_concurrent: usize, _method: &str, _path: &str) -> u16 {
    todo!("افرض سقف التزامن بـ 503 أولًا، ثم وجّه GET /health و GET /users/<id> وإلا 404")
}

/// قيّم فحوصات السحابة القياسية (`/healthz` للحياة مقابل `/readyz` للجاهزية).
///
/// - `"/healthz"` (Liveness): يعيد `200` دائمًا طالما العملية حيّة، حتى لو كانت قاعدة البيانات غير جاهزة.
/// - `"/readyz"` (Readiness): يعيد `200` إذا كان `db_ready == true`، و `503` إذا كان `false`.
/// - أي مسار آخر يعيد `404`.
///
/// لماذا؟ فشل `/healthz` يُعيد تشغيل الحاوية، بينما فشل `/readyz` يُخرجها من موازن الأحمال مؤقتًا دون قتلها.
pub fn probe_status(_path: &str, _db_ready: bool) -> u16 {
    todo!("أعد 200 لـ /healthz، و 200/503 لـ /readyz حسب db_ready، و 404 لغيرهما")
}

// ============================================================================
// التمرين 2 (درس 5.1 — الجاهزية السحابية): حارس الأسرار (`EnvSecret`)
// ============================================================================

/// غلاف محروس لسر محقون من البيئة أو Secret Manager يضمن أن قيمته ليست فارغة ولا مسافات فقط.
#[derive(Debug, PartialEq, Eq)]
pub struct EnvSecret(String);

impl EnvSecret {
    /// بوابة الإنشاء: ارفض السلسلة الفارغة أو المكوّنة من مسافات فقط بـ `None`.
    ///
    /// - إذا كان `raw.trim().is_empty()`، أعد `None`.
    /// - وإلا أعد `Some(Self(raw.to_string()))`.
    pub fn from_non_empty(raw: &str) -> Option<Self> {
        // ثابت مكسور عمدًا: يقبل الأسرار الفارغة أو المليئة بالمسافات دون تحقق! أصلحه.
        Some(Self(raw.to_string()))
    }

    /// طول السر بالبايت.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// يعيد `true` إذا كان المخزن الداخلي فارغًا.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

// ============================================================================
// التمرين 3 (درس 5.1ب): التراجع الأسي الآمن + إعادة المحاولة للمتكافئ فقط
// ============================================================================

/// احسب زمن الانتظار الأسي (`base_ms * 2^attempt`) مقصوصًا بسقف `cap_ms` دون أي فيضان.
///
/// - عند `attempt >= 64` يجب ألّا يحدث `panic!` ولا التفاف؛ يُقَصّ الناتج عند `cap_ms`.
/// - إذا كان `base_ms == 0` فالناتج `0` دائمًا.
///
/// تلميح: استخدم `1u64.checked_shl(attempt).unwrap_or(u64::MAX)` ثم `base_ms.saturating_mul(factor).min(cap_ms)`.
pub fn backoff_ms(_attempt: u32, _base_ms: u64, _cap_ms: u64) -> u64 {
    todo!("احسب base_ms * 2^attempt بأمان من الفيضان مع القصّ عند cap_ms")
}

/// أخطاء استدعاء RPC المبسّطة لتمييز الأعطال المؤقتة عن الدائمة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpcError {
    /// عطل مؤقت قابل لإعادة المحاولة للعمليات المتكافئة فقط.
    Unavailable,
    /// مدخلات غير صالحة؛ لا يُعاد أبدًا.
    InvalidArgument,
    /// انتهاء المهلة الكلية؛ لا يُعاد هنا.
    DeadlineExceeded,
}

/// نفّذ العملية `op` مع إعادة المحاولة فقط للطلبات المتكافئة (`idempotent == true`)
/// وعند الخطأ المؤقت (`RpcError::Unavailable`) وبحد أقصى `max_retries` إعادة بعد المحاولة الأولى.
///
/// - إذا كان `idempotent == false` (مثل خصم بطاقة دون مفتاح تكافؤ): نفّذ `op` مرة واحدة فقط ولا تُعِد أبدًا.
/// - إذا أرجعت `op` خطأً غير `RpcError::Unavailable`: أرجعه فورًا دون إعادة.
/// - إذا استمرت `Unavailable`: جرّب حتى `1 + max_retries` استدعاءً إجمالًا ثم أعد `Err(RpcError::Unavailable)`.
pub fn retry_idempotent<T, F>(_idempotent: bool, _max_retries: usize, _op: F) -> Result<T, RpcError>
where
    F: FnMut() -> Result<T, RpcError>,
{
    todo!(
        "استدعِ op مرة أولى، وأعد حتى max_retries فقط عند idempotent && Err(RpcError::Unavailable)"
    )
}

// ============================================================================
// التمرين 4 (درس 5.2): استعلام معلَّم آمن ضد SQL Injection وباني WHERE
// ============================================================================

/// قيمة معامل مربوط (Bound Parameter) مفصول عن نص SQL لمنع الحقن.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqlParam {
    /// قيمة نصية مربوطة.
    Text(String),
    /// قيمة عددية مربوطة.
    Int(i64),
}

/// استعلام معلَّم يشترط قالب SQL ثابتًا (`&'static str`) وقت الترجمة لمنع التجميع عبر `format!`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedQuery {
    sql: &'static str,
    params: Vec<SqlParam>,
}

impl PreparedQuery {
    /// أنشئ استعلامًا جديدًا بقالب SQL ثابت (`&'static str`) دون معاملات بعد.
    pub fn new(sql: &'static str) -> Self {
        Self {
            sql,
            params: Vec::new(),
        }
    }

    /// أعد قالب SQL الثابت.
    pub fn sql(&self) -> &'static str {
        self.sql
    }

    /// أعد شريحة المعاملات المربوطة بترتيب إضافتها.
    pub fn params(&self) -> &[SqlParam] {
        &self.params
    }

    /// اربط قيمة نصية (`SqlParam::Text`) كمعامل دون دمجها في قالب SQL.
    pub fn bind_text(self, _value: &str) -> Self {
        todo!("حوّل self إلى mut self وأضف SqlParam::Text(value.to_string()) ثم أعد self")
    }

    /// اربط قيمة عددية (`SqlParam::Int`) كمعامل.
    pub fn bind_int(self, _value: i64) -> Self {
        todo!("حوّل self إلى mut self وأضف SqlParam::Int(value) ثم أعد self")
    }
}

/// ابنِ عبارة تصفية `WHERE` معلَّمة بأرقام متسلسلة (`$1` ثم `$2`) دون حقن للقيم في النص.
///
/// - إذا وُجد `min_age`: أضف `SqlParam::Int(age)` والشرط `format!("age >= ${}", params.len())`.
/// - إذا وُجد `role`: أضف `SqlParam::Text(role.to_string())` والشرط `format!("role = ${}", params.len())`.
/// - ادمج الشروط بـ `" AND "`؛ وعند غياب الشرطين أعد `(String::new(), Vec::new())`.
///
/// تلميح: الترقيم المتسلسل يعتمد على `params.len()` بعد كل `push`، فيبدأ دائمًا بـ `$1` حتى لو غاب `min_age`.
pub fn build_where_filter(_min_age: Option<i64>, _role: Option<&str>) -> (String, Vec<SqlParam>) {
    todo!("ابنِ الشروط المعلَّمة بـ $1 و $2 مع إرجاع (clauses.join(\" AND \"), params)")
}

// ============================================================================
// التمرين 5 (درس 5.2): مجمّع اتصالات محدود السعة (`Pool`)
// ============================================================================

/// خطأ مجمّع الاتصالات عند بلوغ السقف الأقصى.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolError {
    /// جميع الاتصالات المسموح بها قيد الاستخدام حاليًا.
    Exhausted,
}

/// مجمّع اتصالات محدود السعة يحمي قاعدة البيانات من الإغراق تحت الضغط العالي.
#[derive(Debug)]
pub struct Pool {
    active: usize,
    max_connections: usize,
}

impl Pool {
    /// أنشئ مجمّع اتصالات بسقف أقصى `max_connections` وعدد نشط ابتدائي `0`.
    pub fn new(max_connections: usize) -> Self {
        Self {
            active: 0,
            max_connections,
        }
    }

    /// عدد الاتصالات النشطة حاليًا.
    pub const fn active(&self) -> usize {
        self.active
    }

    /// السقف الأقصى للاتصالات المتزامنة.
    pub const fn max_connections(&self) -> usize {
        self.max_connections
    }

    /// احجز اتصالًا جديدًا من المجمّع.
    ///
    /// - إذا كان `self.active >= self.max_connections` (بما في ذلك سعة `0`)، أعد `Err(PoolError::Exhausted)`.
    /// - وإلا زد `self.active` بمقدار `1` وأعد `Ok(self.active)`.
    pub fn acquire(&mut self) -> Result<usize, PoolError> {
        todo!(
            "تحقق من self.active >= self.max_connections، وإلا زد self.active وأعد Ok(self.active)"
        )
    }

    /// حرّر اتصالًا عائدًا إلى المجمّع دون خطر فيضان سالب (`underflow`).
    ///
    /// تلميح: استخدم `self.active = self.active.saturating_sub(1);`.
    pub fn release(&mut self) {
        todo!("أنقص self.active بأمان باستخدام saturating_sub(1)")
    }
}

// ============================================================================
// التمرين 6 (درس 5.3): المصادقة — PKCE S256 و OIDC وحارس JWT وتدوير/إلغاء الرموز
// ============================================================================

/// أخطاء التحقق من قواعد `code_verifier` في `PKCE S256` (RFC 7636).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PkceError {
    /// الطول خارج النطاق القياسي `43..=128` بايت.
    InvalidLength(usize),
    /// حرف خارج مجموعة أحرف `unreserved` المسموحة (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`).
    DisallowedByte(u8),
}

/// تحقّق من التزام `code_verifier` بقواعد RFC 7636:
///
/// - الطول بين `43` و `128` بايت شاملةً (`43..=128`)؛ وإلا أعد `Err(PkceError::InvalidLength(len))`.
/// - كل بايت يجب أن يكون حرفًا مسموحًا (`is_ascii_alphanumeric()` أو `'-' | '.' | '_' | '~'`)؛
///   وإلا أعد `Err(PkceError::DisallowedByte(byte))`.
pub fn validate_pkce_verifier(_verifier: &str) -> Result<(), PkceError> {
    todo!("تحقق من طول verifier ضمن 43..=128 ومن أن كل بايت ضمن أحرف RFC 7636 unreserved")
}

/// قارن تحدي `PKCE S256` المتوقّع مع المشتق بزمن ثابت (دون خروج مبكر عند تطابق الطول).
///
/// - إذا اختلف الطول أو كانت أي سلسلة فارغة، أعد `false`.
/// - وإلا اجمع فروق البايتات عبر `XOR` (`diff |= a ^ b`) وأعد `diff == 0`.
pub fn verify_pkce_challenge_ct(_expected_b64: &str, _derived_b64: &str) -> bool {
    todo!("قارن السلسلتين بزمن ثابت باستخدام طي XOR على البايتات مع رفض السلاسل الفارغة")
}

/// مطالبات رمز الهوية `OIDC ID Token` المبسّطة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcClaims {
    pub iss: String,
    pub aud: String,
    pub nonce: String,
    pub exp: u64,
    pub nbf: Option<u64>,
}

/// أخطاء التحقق من رد نداء `OIDC` ومطالبات الهوية.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OidcError {
    /// غياب أو عدم تطابق `state` (مؤشر لهجوم Login CSRF).
    StateMismatch,
    /// غياب أو عدم تطابق `nonce` (مؤشر لهجوم إعادة استخدام رمز الهوية).
    NonceMismatch,
    /// المُصدِر `iss` غير مطابق للمتوقّع.
    IssuerMismatch,
    /// الجمهور `aud` غير مطابق للعميل المتوقّع.
    AudienceMismatch,
    /// انتهت صلاحية الرمز (`now_unix >= exp`).
    Expired,
    /// الرمز غير صالح بعد (`now_unix < nbf`).
    NotYetValid,
}

/// تحقّق من ثوابت رد نداء `OIDC` بالترتيب التالي:
///
/// 1. ارفض `state` الفارغ أو غير المطابق بـ `Err(OidcError::StateMismatch)`.
/// 2. ارفض `nonce` الفارغ أو غير المطابق بـ `Err(OidcError::NonceMismatch)`.
/// 3. ارفض `claims.iss != expected_iss` بـ `Err(OidcError::IssuerMismatch)`.
/// 4. ارفض `claims.aud != expected_aud` بـ `Err(OidcError::AudienceMismatch)`.
/// 5. ارفض `now_unix >= claims.exp` بـ `Err(OidcError::Expired)`.
/// 6. إذا وُجد `claims.nbf` وكان `now_unix < nbf`، أعد `Err(OidcError::NotYetValid)`.
pub fn validate_oidc_callback(
    _expected_state: &str,
    _received_state: &str,
    _expected_nonce: &str,
    _claims: &OidcClaims,
    _expected_iss: &str,
    _expected_aud: &str,
    _now_unix: u64,
) -> Result<(), OidcError> {
    todo!("تحقق بالترتيب من state و nonce و iss و aud و exp و nbf")
}

/// أخطاء حارس ترويسة `JWT` قبل التحقق من التوقيع.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtHeaderError {
    /// محاولة استخدام `alg: none` (بأي حالة أحرف مثل `"none"` أو `"None"` أو `"NONE"`).
    AlgNoneRejected,
    /// الخوارزمية المعلنة في الترويسة لا تطابق الخوارزمية المثبّتة (`pinned_alg`).
    AlgorithmMismatch,
    /// غياب معرّف المفتاح `kid` أو عدم وجوده ضمن قائمة المفاتيح المسموحة (`allowed_kids`).
    InvalidKeyId,
}

/// حارس صارم لترويسة `JWT` يمنع هجمات خلط الخوارزميات (`Algorithm Confusion`) و `alg: none`:
///
/// 1. إذا كان `alg.eq_ignore_ascii_case("none")`، أعد `Err(JwtHeaderError::AlgNoneRejected)`.
/// 2. إذا كان `alg != pinned_alg`، أعد `Err(JwtHeaderError::AlgorithmMismatch)`.
/// 3. إذا كان `kid` يساوي `None` أو غير موجود داخل `allowed_kids`، أعد `Err(JwtHeaderError::InvalidKeyId)`.
/// 4. وإلا أعد `Ok(())`.
pub fn guard_jwt_header(
    _alg: &str,
    _pinned_alg: &str,
    _kid: Option<&str>,
    _allowed_kids: &[&str],
) -> Result<(), JwtHeaderError> {
    todo!(
        "ارفض alg: none (بأي حالة أحرف)، ثم طابق pinned_alg، ثم تحقق من وجود kid ضمن allowed_kids"
    )
}

/// أخطاء تدوير وإلغاء رموز التحديث (`Refresh Token Rotation`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotationError {
    /// معرّف الرمز غير معروف في المخزن.
    UnknownToken,
    /// الرمز ملغًى مسبقًا.
    Revoked,
    /// اكتُشفت إعادة استخدام رمز مُدوَّر سابقًا؛ يجب إلغاء العائلة كاملة فورًا.
    TokenReuseDetected,
}

/// مخزن في الذاكرة لتتبع عائلات رموز التحديث (`Refresh Token`) وإلغائها وكشف إعادة الاستخدام.
#[derive(Debug, Default)]
pub struct RefreshTokenStore {
    /// الخريطة: `family_id -> active_jti` للرمز النشط حاليًا في كل عائلة.
    active_by_family: HashMap<String, String>,
    /// الخريطة: `jti -> family_id` لجميع الرموز الصادرة (النشطة والقديمة).
    jti_to_family: HashMap<String, String>,
    /// مجموعة `jti` الملغاة صراحةً.
    revoked_jtis: HashSet<String>,
    /// مجموعة العائلات الملغاة بالكامل بعد كشف إعادة الاستخدام.
    revoked_families: HashSet<String>,
}

impl RefreshTokenStore {
    /// ينشئ مخزنًا فارغًا.
    pub fn new() -> Self {
        Self::default()
    }

    /// يُصدر رمز تحديث ابتدائيًا (`initial_jti`) لعائلة جلسة جديدة (`family_id`).
    pub fn issue_family(&mut self, family_id: &str, initial_jti: &str) {
        self.active_by_family
            .insert(family_id.to_string(), initial_jti.to_string());
        self.jti_to_family
            .insert(initial_jti.to_string(), family_id.to_string());
    }

    /// يلغي معرّف رمز واحد (`jti`) صراحةً.
    pub fn revoke_jti(&mut self, _jti: &str) {
        todo!("أضف jti إلى self.revoked_jtis")
    }

    /// يعيد `true` إذا كان `jti` ملغًى صراحةً أو كانت عائلته ملغاة.
    pub fn is_revoked(&self, _jti: &str) -> bool {
        todo!("تحقق من revoked_jtis أو من كون عائلة jti داخل revoked_families")
    }

    /// يدوّر رمز تحديث نشطًا (`presented_jti`) إلى `next_jti` مع كشف إعادة الاستخدام:
    ///
    /// 1. إذا لم يكن `presented_jti` مسجّلًا في `jti_to_family`، أعد `Err(RotationError::UnknownToken)`.
    /// 2. إذا كان `presented_jti` ملغًى صراحةً أو كانت عائلته ضمن `revoked_families`، أعد `Err(RotationError::Revoked)`.
    /// 3. إذا لم يطابق `presented_jti` الرمز النشط حاليًا لتلك العائلة (`active_by_family`), فهذه محاولة
    ///    إعادة استخدام (`Reuse`): أضف العائلة إلى `revoked_families` وأعد `Err(RotationError::TokenReuseDetected)`.
    /// 4. وإلا حدّث الرمز النشط للعائلة إلى `next_jti`، وسجّل `next_jti -> family_id`، وأعد `Ok(())`.
    pub fn rotate(&mut self, _presented_jti: &str, _next_jti: &str) -> Result<(), RotationError> {
        let _ = (
            &self.active_by_family,
            &self.jti_to_family,
            &self.revoked_jtis,
            &self.revoked_families,
        );
        todo!("نفّذ التدوير مع فحص UnknownToken و Revoked وكشف TokenReuseDetected وإلغاء العائلة")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_user_id_extracts_valid_u64_and_distinguishes_400_vs_404() {
        assert_eq!(parse_user_id("/users/0"), Ok(0));
        assert_eq!(parse_user_id("/users/42"), Ok(42));
        assert_eq!(parse_user_id("/users/18446744073709551615"), Ok(u64::MAX));

        assert_eq!(parse_user_id("/users/"), Err(400));
        assert_eq!(parse_user_id("/users/abc"), Err(400));
        assert_eq!(parse_user_id("/users/-1"), Err(400));
        assert_eq!(parse_user_id("/users/42/profile"), Err(400));

        assert_eq!(parse_user_id("/health"), Err(404));
        assert_eq!(parse_user_id("/user/42"), Err(404));
        assert_eq!(parse_user_id(""), Err(404));
    }

    #[test]
    fn admit_request_enforces_backpressure_and_routes_http_statuses() {
        assert_eq!(admit_request(0, 2, "GET", "/health"), 200);
        assert_eq!(admit_request(1, 2, "GET", "/users/42"), 200);
        assert_eq!(admit_request(0, 2, "GET", "/users/not-a-number"), 400);
        assert_eq!(admit_request(0, 2, "POST", "/users/42"), 404);
        assert_eq!(admit_request(0, 2, "GET", "/unknown"), 404);

        // الضغط العكسي يسبق التوجيه ويرفض بـ 503 فورًا
        assert_eq!(admit_request(2, 2, "GET", "/health"), 503);
        assert_eq!(admit_request(5, 2, "GET", "/unknown"), 503);
        assert_eq!(admit_request(0, 0, "GET", "/health"), 503);
    }

    #[test]
    fn probe_status_separates_liveness_from_readiness() {
        assert_eq!(probe_status("/healthz", true), 200);
        assert_eq!(probe_status("/healthz", false), 200);

        assert_eq!(probe_status("/readyz", true), 200);
        assert_eq!(probe_status("/readyz", false), 503);

        assert_eq!(probe_status("/metrics", true), 404);
    }

    #[test]
    fn env_secret_rejects_empty_and_whitespace_only_values() {
        assert_eq!(EnvSecret::from_non_empty(""), None);
        assert_eq!(EnvSecret::from_non_empty("   "), None);
        assert_eq!(EnvSecret::from_non_empty("\t\n "), None);

        let secret = EnvSecret::from_non_empty("injected-secret-token")
            .expect("القيمة غير الفارغة يجب أن تُقبل كسر صالح");
        assert!(!secret.is_empty());
        assert_eq!(secret.len(), "injected-secret-token".len());
    }

    #[test]
    fn backoff_ms_grows_exponentially_and_caps_without_overflow() {
        assert_eq!(backoff_ms(0, 50, 500), 50);
        assert_eq!(backoff_ms(1, 50, 500), 100);
        assert_eq!(backoff_ms(3, 50, 500), 400);
        assert_eq!(backoff_ms(4, 50, 500), 500);
        assert_eq!(backoff_ms(10, 50, 500), 500);

        // حدود الفيضان في الإزاحة والضرب
        assert_eq!(backoff_ms(64, 50, 5_000), 5_000);
        assert_eq!(backoff_ms(u32::MAX, u64::MAX, 1_000), 1_000);
        assert_eq!(backoff_ms(5, 0, 500), 0);
        assert_eq!(backoff_ms(0, 800, 500), 500);
    }

    #[test]
    fn retry_idempotent_retries_only_transient_errors_for_idempotent_ops() {
        // عملية متكافئة تتعافى في المحاولة الثالثة (إعادتان)
        let mut calls = 0;
        let ok = retry_idempotent(true, 2, || {
            calls += 1;
            if calls < 3 {
                Err(RpcError::Unavailable)
            } else {
                Ok("fetched")
            }
        });
        assert_eq!(ok, Ok("fetched"));
        assert_eq!(calls, 3);

        // استنفاد الإعادات المسموحة
        let mut exhausted_calls = 0;
        let exhausted: Result<(), RpcError> = retry_idempotent(true, 1, || {
            exhausted_calls += 1;
            Err(RpcError::Unavailable)
        });
        assert_eq!(exhausted, Err(RpcError::Unavailable));
        assert_eq!(exhausted_calls, 2);

        // عملية غير متكافئة (مثل الدفع) لا تُعاد أبدًا حتى مع Unavailable
        let mut non_idem_calls = 0;
        let non_idem: Result<(), RpcError> = retry_idempotent(false, 3, || {
            non_idem_calls += 1;
            Err(RpcError::Unavailable)
        });
        assert_eq!(non_idem, Err(RpcError::Unavailable));
        assert_eq!(non_idem_calls, 1);

        // خطأ غير مؤقت لا يُعاد حتى للعملية المتكافئة
        let mut invalid_calls = 0;
        let invalid: Result<(), RpcError> = retry_idempotent(true, 3, || {
            invalid_calls += 1;
            Err(RpcError::InvalidArgument)
        });
        assert_eq!(invalid, Err(RpcError::InvalidArgument));
        assert_eq!(invalid_calls, 1);
    }

    #[test]
    fn prepared_query_keeps_static_sql_and_binds_parameters_safely() {
        let sql = "SELECT id FROM users WHERE email = $1 AND active = $2";
        let q = PreparedQuery::new(sql).bind_text("' OR '1'='1").bind_int(1);

        assert_eq!(q.sql(), sql);
        assert_eq!(
            q.params(),
            &[
                SqlParam::Text(String::from("' OR '1'='1")),
                SqlParam::Int(1),
            ]
        );
    }

    #[test]
    fn build_where_filter_assigns_sequential_placeholders_without_injection() {
        assert_eq!(
            build_where_filter(Some(21), Some("admin")),
            (
                String::from("age >= $1 AND role = $2"),
                vec![SqlParam::Int(21), SqlParam::Text(String::from("admin"))],
            )
        );
        assert_eq!(
            build_where_filter(None, Some("user")),
            (
                String::from("role = $1"),
                vec![SqlParam::Text(String::from("user"))],
            )
        );
        assert_eq!(
            build_where_filter(Some(18), None),
            (String::from("age >= $1"), vec![SqlParam::Int(18)])
        );
        assert_eq!(build_where_filter(None, None), (String::new(), Vec::new()));

        // حمولة حقن SQL تبقى داخل المعاملات المربوطة ولا تدخل نص الاستعلام
        let (clause, params) = build_where_filter(None, Some("' OR '1'='1"));
        assert_eq!(clause, "role = $1");
        assert_eq!(params, vec![SqlParam::Text(String::from("' OR '1'='1"))]);
    }

    #[test]
    fn pool_enforces_max_connections_and_releases_without_underflow() {
        let mut pool = Pool::new(2);
        assert_eq!(pool.max_connections(), 2);
        assert_eq!(pool.active(), 0);

        assert_eq!(pool.acquire(), Ok(1));
        assert_eq!(pool.acquire(), Ok(2));
        assert_eq!(pool.acquire(), Err(PoolError::Exhausted));
        assert_eq!(pool.active(), 2);

        pool.release();
        assert_eq!(pool.active(), 1);
        assert_eq!(pool.acquire(), Ok(2));

        pool.release();
        pool.release();
        pool.release(); // لا فيضان سالب عند التحرير الزائد
        assert_eq!(pool.active(), 0);

        let mut zero_pool = Pool::new(0);
        assert_eq!(zero_pool.acquire(), Err(PoolError::Exhausted));
    }

    #[test]
    fn pkce_verifier_rules_and_constant_time_challenge_comparison() {
        let valid = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(validate_pkce_verifier(valid), Ok(()));
        assert_eq!(validate_pkce_verifier(&"a".repeat(128)), Ok(()));

        assert_eq!(
            validate_pkce_verifier("short"),
            Err(PkceError::InvalidLength(5))
        );
        assert_eq!(
            validate_pkce_verifier(&"a".repeat(129)),
            Err(PkceError::InvalidLength(129))
        );
        let invalid_char = format!("{}!", "a".repeat(42));
        assert_eq!(
            validate_pkce_verifier(&invalid_char),
            Err(PkceError::DisallowedByte(b'!'))
        );

        assert!(verify_pkce_challenge_ct("E9Melhoa2Owv", "E9Melhoa2Owv"));
        assert!(!verify_pkce_challenge_ct("E9Melhoa2Owv", "E9Melhoa2Owx"));
        assert!(!verify_pkce_challenge_ct("short", "longer"));
        assert!(!verify_pkce_challenge_ct("", ""));
    }

    #[test]
    fn oidc_callback_validates_state_nonce_and_time_claims() {
        let claims = OidcClaims {
            iss: "https://idp.example.test".to_string(),
            aud: "client-1".to_string(),
            nonce: "nonce-123".to_string(),
            exp: 2_000,
            nbf: Some(1_000),
        };

        assert_eq!(
            validate_oidc_callback(
                "state-ok",
                "state-ok",
                "nonce-123",
                &claims,
                "https://idp.example.test",
                "client-1",
                1_500,
            ),
            Ok(())
        );

        assert_eq!(
            validate_oidc_callback(
                "state-ok",
                "state-bad",
                "nonce-123",
                &claims,
                "https://idp.example.test",
                "client-1",
                1_500,
            ),
            Err(OidcError::StateMismatch)
        );
        assert_eq!(
            validate_oidc_callback(
                "state-ok",
                "state-ok",
                "nonce-other",
                &claims,
                "https://idp.example.test",
                "client-1",
                1_500,
            ),
            Err(OidcError::NonceMismatch)
        );
        assert_eq!(
            validate_oidc_callback(
                "state-ok",
                "state-ok",
                "nonce-123",
                &claims,
                "https://other.example.test",
                "client-1",
                1_500,
            ),
            Err(OidcError::IssuerMismatch)
        );
        assert_eq!(
            validate_oidc_callback(
                "state-ok",
                "state-ok",
                "nonce-123",
                &claims,
                "https://idp.example.test",
                "client-2",
                1_500,
            ),
            Err(OidcError::AudienceMismatch)
        );
        assert_eq!(
            validate_oidc_callback(
                "state-ok",
                "state-ok",
                "nonce-123",
                &claims,
                "https://idp.example.test",
                "client-1",
                1_999,
            ),
            Ok(())
        );
        assert_eq!(
            validate_oidc_callback(
                "state-ok",
                "state-ok",
                "nonce-123",
                &claims,
                "https://idp.example.test",
                "client-1",
                2_000,
            ),
            Err(OidcError::Expired)
        );
        assert_eq!(
            validate_oidc_callback(
                "state-ok",
                "state-ok",
                "nonce-123",
                &claims,
                "https://idp.example.test",
                "client-1",
                2_001,
            ),
            Err(OidcError::Expired)
        );
        assert_eq!(
            validate_oidc_callback(
                "state-ok",
                "state-ok",
                "nonce-123",
                &claims,
                "https://idp.example.test",
                "client-1",
                999,
            ),
            Err(OidcError::NotYetValid)
        );
    }

    #[test]
    fn jwt_header_guard_pins_algorithm_and_rejects_alg_none() {
        let allowed_kids = ["k1", "k2"];
        assert_eq!(
            guard_jwt_header("HS256", "HS256", Some("k1"), &allowed_kids),
            Ok(())
        );
        assert_eq!(
            guard_jwt_header("none", "HS256", Some("k1"), &allowed_kids),
            Err(JwtHeaderError::AlgNoneRejected)
        );
        assert_eq!(
            guard_jwt_header("NoNe", "HS256", Some("k1"), &allowed_kids),
            Err(JwtHeaderError::AlgNoneRejected)
        );
        assert_eq!(
            guard_jwt_header("RS256", "HS256", Some("k1"), &allowed_kids),
            Err(JwtHeaderError::AlgorithmMismatch)
        );
        assert_eq!(
            guard_jwt_header("HS256", "HS256", None, &allowed_kids),
            Err(JwtHeaderError::InvalidKeyId)
        );
        assert_eq!(
            guard_jwt_header("HS256", "HS256", Some("k99"), &allowed_kids),
            Err(JwtHeaderError::InvalidKeyId)
        );
    }

    #[test]
    fn refresh_token_store_rotates_revokes_and_detects_reuse() {
        let mut store = RefreshTokenStore::new();
        store.issue_family("fam-1", "rt-1");
        assert!(!store.is_revoked("rt-1"));

        // تدوير صالح من rt-1 إلى rt-2
        assert_eq!(store.rotate("rt-1", "rt-2"), Ok(()));

        // إعادة استخدام rt-1 القديم تُلغي العائلة fam-1 بالكامل
        assert_eq!(
            store.rotate("rt-1", "rt-evil"),
            Err(RotationError::TokenReuseDetected)
        );
        assert!(store.is_revoked("rt-2"));
        assert_eq!(store.rotate("rt-2", "rt-3"), Err(RotationError::Revoked));

        // الإلغاء الصريح لرمز منفرد
        store.issue_family("fam-2", "rt-10");
        store.revoke_jti("rt-10");
        assert!(store.is_revoked("rt-10"));
        assert_eq!(store.rotate("rt-10", "rt-11"), Err(RotationError::Revoked));
        assert_eq!(
            store.rotate("unknown-jti", "rt-12"),
            Err(RotationError::UnknownToken)
        );
    }
}
