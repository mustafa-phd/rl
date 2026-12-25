//! التمارين 1–2 (درس 5.1): مستخرجات HTTP والضغط العكسي وفحوصات الحياة والجاهزية وحارس الأسرار ().

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

// ============================================================================
// التمرين 1 (درس 5.1): استخراج المسار + الضغط العكسي + فحوصات الحياة والجاهزية
// ============================================================================

/// استخرج معرّف المستخدم الرقمي (`u64`) من مسار HTTP بالشكل `"/users/<id>"`.
///
/// - إذا لم يبدأ المسار بالبادئة `"/users/"`، أعد `Err(404)` (مسار غير موجود).
/// - إذا بدأ بها لكن الجزء التالي ليس عددًا صحيحًا غير سالب (`u64`)، أعد `Err(400)` (طلب فاسد).
/// - وإلا أعد `Ok(id)`.
pub fn parse_user_id(_path: &str) -> Result<u64, u16> {
    todo!("implement parse_user_id")
}

/// قرّر رمز حالة HTTP لطلب وارد مع عزل فحص الصحة (`GET /health`) قبل حد التزامن (`Backpressure`).
///
/// لماذا يسبق `GET /health` فحص السعة؟ لأن رفض مسبار الصحة بـ `503` تحت التشبع يدفع
/// Kubernetes لإعادة تشغيل حاوية حيّة لكنها مشغولة، فيُطلق عاصفة `CrashLoopBackOff`
/// (انظر عزل المسابير عبر `Router::merge` في `examples/level-05-web-db/src/web.rs`).
///
/// ترتيب الفحص:
/// 1. **فحص الصحة المعزول:** إذا كان الطلب `("GET", "/health")`، أعد `200` فورًا دون فحص السعة
///    (حتى لو كان `in_flight >= max_concurrent` أو `max_concurrent == 0`).
/// 2. **الضغط العكسي لبقية المسارات:** إذا كان `in_flight >= max_concurrent` (بما في ذلك `max_concurrent == 0`)،
///    ارفض فورًا بـ `503` — يشمل ذلك مسارات العمل والمسارات المجهولة وطلبات غير `GET` على `"/health"`.
/// 3. **توجيه المستخدمين:** إذا كان `method == "GET"` وبدأ `path` بـ `"/users/"`، فاعتمد على `parse_user_id(path)`:
///    أعد `200` عند `Ok(_)` أو رمز الخطأ (`400`) عند `Err(code)`.
/// 4. **غير ذلك:** أي طريقة أو مسار آخر (مثل `POST /health` دون تشبع) يعيد `404`.
pub fn admit_request(_in_flight: usize, _max_concurrent: usize, _method: &str, _path: &str) -> u16 {
    todo!("implement admit_request")
}

/// تصريح تزامن أحادي الملكية (`RAII`) يحرّر فتحة واحدة من [`ServerConcurrencyLimiter`] تلقائيًا عند الإسقاط (`Drop`).
#[derive(Debug)]
pub struct ConcurrencyPermit {
    in_flight: Arc<AtomicUsize>,
}

impl Drop for ConcurrencyPermit {
    fn drop(&mut self) {
        self.in_flight.fetch_sub(1, Ordering::Release);
    }
}

/// محدد تزامن على مستوى الخادم بالكامل (`Server-Wide Concurrency Limit`) مشترك عبر جميع المسارات (`Send + Sync`):
///
/// - مع سقف `max_concurrent = 1`: طلبان متزامنان على مسارين مختلفين (مثل `/users/1` و`/orders/42`)
///   **لا يمكن** أن يمرّا معًا — يمرّ واحد فقط ويُرفض الثاني فورًا بـ `503`.
/// - يُستثنى مسبار الصحة `("GET", "/health")` فقط ليبقى معزولًا عن الضغط العكسي.
#[derive(Debug, Clone)]
pub struct ServerConcurrencyLimiter {
    in_flight: Arc<AtomicUsize>,
    max_concurrent: usize,
}

impl ServerConcurrencyLimiter {
    /// ينشئ محدد تزامن على مستوى الخادم بالسقف الأقصى `max_concurrent`.
    pub fn new(max_concurrent: usize) -> Self {
        Self {
            in_flight: Arc::new(AtomicUsize::new(0)),
            max_concurrent,
        }
    }

    /// السقف الأقصى للطلبات المتزامنة على مستوى الخادم.
    pub const fn max_concurrent(&self) -> usize {
        self.max_concurrent
    }

    /// عدد الطلبات النشطة حاليًا عبر جميع مسارات الخادم.
    pub fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::Acquire)
    }

    /// يحجز فتحة تزامن ذرّيًا دون سباق بيانات (مثل `try_update`/`compare_exchange_weak`)
    /// إذا كان `in_flight < max_concurrent`، وإلا يعيد `None`.
    pub fn try_acquire(&self) -> Option<ConcurrencyPermit> {
        let _ = (&self.in_flight, self.max_concurrent);
        todo!("implement ServerConcurrencyLimiter::try_acquire atomically")
    }

    /// يقيّم طلبًا واردًا على مسار معيّن مقابل السقف المشترك على مستوى الخادم:
    ///
    /// - `("GET", "/health")` معزول عن الحد ويعيد `Ok(None)` حتى عند التشبع الكامل.
    /// - أي مسار آخر يحاول حجز تصريح عبر [`Self::try_acquire`]: يعيد `Ok(Some(permit))` عند توفر السعة،
    ///   أو `Err(503)` فورًا عند بلوغ السقف على مستوى الخادم (بغض النظر عن المسار الذي يشغل التصريح).
    pub fn admit_route(
        &self,
        _method: &str,
        _path: &str,
    ) -> Result<Option<ConcurrencyPermit>, u16> {
        let _ = (&self.in_flight, self.max_concurrent);
        todo!(
            "implement ServerConcurrencyLimiter::admit_route with isolated GET /health and server-wide limit"
        )
    }
}

/// قيّم فحوصات السحابة القياسية (`/healthz` للحياة مقابل `/readyz` للجاهزية).
///
/// - `"/healthz"` (Liveness): يعيد `200` دائمًا طالما العملية حيّة، حتى لو كانت قاعدة البيانات غير جاهزة.
/// - `"/readyz"` (Readiness): يعيد `200` إذا كان `db_ready == true`، و `503` إذا كان `false`.
/// - أي مسار آخر يعيد `404`.
///
/// لماذا؟ فشل `/healthz` يُعيد تشغيل الحاوية، بينما فشل `/readyz` يُخرجها من موازن الأحمال مؤقتًا دون قتلها.
pub fn probe_status(_path: &str, _db_ready: bool) -> u16 {
    todo!("implement probe_status")
}

// ============================================================================
// التمرين 2 (درس 5.1 — الجاهزية السحابية): حارس الأسرار (`EnvSecret`)
// ============================================================================

/// غلاف محروس لسر محقون من البيئة أو Secret Manager يضمن أن قيمته ليست فارغة ولا مسافات فقط،
/// ويحجب قيمته الخام عند تنسيق `Debug` لمنع تسريب الأسرار في السجلات أو رسائل الذعر،
/// ويحذف `PartialEq`/`Eq` المشتقين قصيري الدائرة ويصفّر المخزن عند الإسقاط (`Drop`).
///
/// محاولة بناء الحقل الداخلي مباشرةً من خارج الحزمة تفشل وقت الترجمة (`E0451`):
/// ```compile_fail,E0451
/// use ex_05_web_db::EnvSecret;
///
/// fn forge() -> EnvSecret {
///     EnvSecret { 0: Vec::new() }
/// }
/// ```
pub struct EnvSecret(Vec<u8>);

impl Drop for EnvSecret {
    /// تصفير تعليمي بصفر تبعيات لمخزن السرّ عند الإسقاط.
    ///
    /// > **ملاحظة إنتاجية:** `std::hint::black_box` مع حلقة تصفير عادية مسحٌ بأفضل جهد
    /// > مخصّص لهذا التمرين الخالي من التبعيات ولا يصفّر السعة الاحتياطية؛ في الإنتاج استخدم
    /// > `zeroize::ZeroizeOnDrop` / `secret_primitives::SecretString`.
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&self.0);
        self.0.clear();
    }
}

impl fmt::Debug for EnvSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EnvSecret([REDACTED])")
    }
}

impl EnvSecret {
    /// بوابة الإنشاء: ارفض السلسلة الفارغة أو المكوّنة من مسافات بيضاء فقط بإرجاع `None`،
    /// وإلا غلّف القيمة الأصلية داخل `EnvSecret`.
    pub fn from_non_empty(raw: &str) -> Option<Self> {
        // ثابت مكسور عمدًا: يقبل الأسرار الفارغة أو المليئة بالمسافات دون تحقق! أصلحه.
        Some(Self(raw.as_bytes().to_vec()))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_user_id_extracts_valid_u64_and_distinguishes_400_vs_404() {
        ex_guard_kit::ParsedSource::parse(include_str!("http_probes.rs"))
            .expect("http_probes.rs must parse cleanly")
            .assert_newtype_private("src/http_probes.rs", "EnvSecret")
            .expect("حارس خصوصية الحقل الداخلي في EnvSecret");
        ex_guard_kit::ParsedSource::parse(include_str!("retry.rs"))
            .expect("retry.rs must parse cleanly")
            .assert_non_exhaustive("src/retry.rs", &["RpcError"])
            .expect("حارس #[non_exhaustive] على RpcError");
        ex_guard_kit::ParsedSource::parse(include_str!("sql_pool.rs"))
            .expect("sql_pool.rs must parse cleanly")
            .assert_non_exhaustive("src/sql_pool.rs", &["PoolError"])
            .expect("حارس #[non_exhaustive] على PoolError");
        ex_guard_kit::ParsedSource::parse(include_str!("pkce_oidc.rs"))
            .expect("pkce_oidc.rs must parse cleanly")
            .assert_non_exhaustive("src/pkce_oidc.rs", &["PkceError", "OidcError"])
            .expect("حارس #[non_exhaustive] على تعدادات أخطاء pkce_oidc.rs");
        ex_guard_kit::ParsedSource::parse(include_str!("auth_tokens.rs"))
            .expect("auth_tokens.rs must parse cleanly")
            .assert_non_exhaustive(
                "src/auth_tokens.rs",
                &[
                    "JwtHeaderError",
                    "RotationError",
                    "JtiRevocationError",
                    "JwksResolveError",
                    "SignedTokenError",
                ],
            )
            .expect("حارس #[non_exhaustive] على تعدادات أخطاء auth_tokens.rs");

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
        assert_eq!(admit_request(0, 2, "POST", "/health"), 404);
        assert_eq!(admit_request(0, 2, "GET", "/unknown"), 404);

        // عزل مسبار الصحة: GET /health يعيد 200 حتى تحت التشبع أو عند max_concurrent == 0
        assert_eq!(admit_request(2, 2, "GET", "/health"), 200);
        assert_eq!(admit_request(0, 0, "GET", "/health"), 200);

        // الضغط العكسي يرفض مسارات العمل والمسارات المجهولة وطلبات غير GET على /health بـ 503 فورًا
        assert_eq!(admit_request(2, 2, "GET", "/users/42"), 503);
        assert_eq!(admit_request(0, 0, "GET", "/users/42"), 503);
        assert_eq!(admit_request(5, 2, "GET", "/unknown"), 503);
        assert_eq!(admit_request(2, 2, "POST", "/health"), 503);

        // حد التزامن على مستوى الخادم (Server-Wide Concurrency Limit = 1 عبر مسارين مختلفين):
        // طلبان متزامنان على /users/1 و /orders/42 لا يمكن أن يمرّا معًا!
        let limiter = ServerConcurrencyLimiter::new(1);
        assert_eq!(limiter.max_concurrent(), 1);
        assert_eq!(limiter.in_flight(), 0);

        let permit_users = limiter
            .admit_route("GET", "/users/1")
            .expect("first route request must be admitted")
            .expect("non-health route must hold a server-wide permit");
        assert_eq!(limiter.in_flight(), 1);

        // مسار ثانٍ مختلف (/orders/42) يُرفض فورًا بـ 503 ما دام تصريح الخادم مشغولًا
        assert_eq!(limiter.admit_route("GET", "/orders/42").unwrap_err(), 503);
        // بينما مسبار الصحة المعزول GET /health يمرّ دون حجز تصريح
        assert!(
            limiter
                .admit_route("GET", "/health")
                .expect("health probe must bypass server-wide concurrency limit")
                .is_none()
        );
        assert_eq!(limiter.in_flight(), 1);

        // تحرير التصريح عبر Drop يُعيد السعة ليمرّ /orders/42
        drop(permit_users);
        assert_eq!(limiter.in_flight(), 0);
        let permit_orders = limiter
            .admit_route("GET", "/orders/42")
            .expect("second route must succeed after first permit drops")
            .expect("orders route must hold permit");
        drop(permit_orders);
        assert_eq!(limiter.in_flight(), 0);

        // اختبار تزامن فعلي بين خيطين على مسارين مختلفين مع limit = 1: يمرّ واحد فقط ويُرفض الآخر بـ 503
        let barrier = std::sync::Barrier::new(2);
        let hold_barrier = std::sync::Barrier::new(2);
        let (r1, r2) = std::thread::scope(|s| {
            let l1 = &limiter;
            let b1 = &barrier;
            let hb1 = &hold_barrier;
            let t1 = s.spawn(move || {
                b1.wait();
                let res = l1.admit_route("GET", "/users/1");
                hb1.wait();
                res.is_ok()
            });
            let l2 = &limiter;
            let b2 = &barrier;
            let hb2 = &hold_barrier;
            let t2 = s.spawn(move || {
                b2.wait();
                let res = l2.admit_route("GET", "/orders/42");
                hb2.wait();
                res.is_ok()
            });
            (t1.join().unwrap(), t2.join().unwrap())
        });
        assert_eq!(
            usize::from(r1) + usize::from(r2),
            1,
            "with server-wide limit=1, 2 concurrent requests across 2 different routes cannot both pass"
        );
        assert_eq!(limiter.in_flight(), 0);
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
        assert!(EnvSecret::from_non_empty("").is_none());
        assert!(EnvSecret::from_non_empty("   ").is_none());
        assert!(EnvSecret::from_non_empty("\t\n ").is_none());

        let secret = EnvSecret::from_non_empty("injected-secret-token")
            .expect("القيمة غير الفارغة يجب أن تُقبل كسر صالح");
        assert!(!secret.is_empty());
        assert_eq!(secret.len(), "injected-secret-token".len());

        let debug_compact = format!("{secret:?}");
        let debug_pretty = format!("{secret:#?}");
        assert_eq!(debug_compact, "EnvSecret([REDACTED])");
        assert_eq!(debug_pretty, "EnvSecret([REDACTED])");
        assert!(!debug_compact.contains("injected-secret-token"));
        assert!(!debug_pretty.contains("injected-secret-token"));
    }
}
