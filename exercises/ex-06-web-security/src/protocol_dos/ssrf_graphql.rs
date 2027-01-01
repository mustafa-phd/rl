use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use ttl_store::keyed::{BlindedKey, KeyBlinder};
use ttl_store::{BoundedTtlStore, OverflowPolicy};
use zeroize::ZeroizeOnDrop;

ttl_store::define_key_domains! {
    /// نطاق مفاتيح الحجز المتكافئ في `ex-06-web-security::protocol_dos`.
    pub(crate) ReservationKeyDomain => b"ex06.protocol_dos.reservation_key",
}

const DEFAULT_MAX_SEEN_KEYS: usize = 10_000;

// ============================================================================
// التمرين 1 (درس 6.5): حارس SSRF (بما يشمل IMDS و IPv4-mapped IPv6)
// ============================================================================

/// أعد `true` فقط إذا كان عنوان `IpAddr` عامًا وآمنًا لطلبات الخادم الصادرة (منع SSRF).
///
/// يجب رفض (`false`):
/// - IPv4: العنوان الحلقي (`127.0.0.0/8`)، الخاص RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`)،
///   المحلي للوصلة / سحابة IMDS (`169.254.0.0/16` بما فيها `169.254.169.254`)،
///   المشترك CGNAT (`100.64.0.0/10`)، غير المحدد / هذه الشبكة (`0.0.0.0/8`)، البث (`255.255.255.255`)،
///   المتعدد (`224.0.0.0/4`)، التوثيق (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`)،
///   بروتوكول IETF (`192.0.0.0/24`)، القياس المرجعي (`198.18.0.0/15`)، والمحجوز (`240.0.0.0/4`).
/// - IPv6:
///   - فكّ أولًا عناوين **IPv4-mapped IPv6** (`::ffff:169.254.169.254`، `::ffff:127.0.0.1`،
///     و `::ffff:93.184.216.34`) وطبّق عليها قواعد IPv4
///     (تُرفض العناوين الخاصة/المحجوزة وتُقبل العامة مثل `::ffff:93.184.216.34`).
///   - استخدم قائمة سماح **Global Unicast** (`2000::/3`)
///     بحيث تُرفض جميع النطاقات غير العالمية تلقائيًا (`::1`، `::`، ULA `fc00::/7`،
///     المحلي للوصلة `fe80::/10`، المحلي للموقع `fec0::/10`، المتعدد `ff00::/8`،
///     التجاهل `100::/64`، NAT64 `64:ff9b::/96` و `64:ff9b:1::/48`، IPv4-compatible `::/96`،
///     و **SIIT** `::ffff:0:0/96` مثل `::ffff:0:169.254.169.254`).
///   - استثنِ النطاقات الفرعية المحجوزة داخل `2000::/3`:
///     Teredo (`2001::/32`)، القياس المرجعي (`2001:2::/48`)، ORCHID/ORCHIDv2
///     (`2001:10::/28` و `2001:20::/28`)، التوثيق (`2001:db8::/32` و `3fff::/20`)، و 6to4 (`2002::/16`).
pub fn is_safe_ssrf_ip(_ip: IpAddr) -> bool {
    todo!("أكمل is_safe_ssrf_ip وفق المواصفة")
}

/// يكشف صيغ `IPv4` الرقمية القديمة التي تُمرَّر كاسم مضيف للالتفاف على فلاتر `SSRF`
/// (مثل العشري المفرد `2130706433`، والست عشري `0x7f000001` أو `0X7F.0.0.1`،
/// والثماني البادئ بصفر `0177.0.0.1`، والمختصر `127.1` أو `127.0.1`، مع أو بدون نقطة ختامية `.`).
///
/// القواعد المطلوبة:
/// - أزل النقاط الختامية (`trim_end_matches('.')`) وأعد `false` إذا بقي النص فارغًا.
/// - قسّم على `.` دون تخصيص `Vec`: يجب أن يكون عدد المقاطع بين `1` و `4` وألا يكون أي مقطع فارغًا.
/// - كل مقطع يجب أن يكون إما أرقامًا ست عشرية غير فارغة بعد بادئة `0x`/`0X` أو أرقامًا عشرية ASCII فقط.
pub fn looks_like_legacy_numeric_ipv4(_host: &str) -> bool {
    todo!("أكمل looks_like_legacy_numeric_ipv4 وفق المواصفة")
}

/// أخطاء التحقق من عناوين `SSRF` الصادرة وتثبيت عناوين `IP`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SsrfError {
    /// عنوان IP مستهدف محظور ضمن نطاق خاص أو محلي أو سحابي أو صيغة رقمية قديمة لـ SSRF.
    BlockedIp,
    /// رابط Webhook مشوّه أو بمخطط أو منفذ غير مسموح.
    InvalidUrl,
    /// عنوان IP الحرفي في الرابط لا يطابق عنوان المقبس المثبَّت (`pinned`).
    PinnedIpMismatch,
}

impl fmt::Display for SsrfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BlockedIp => f.write_str(
                "SSRF target IP address is blocked (private, loopback, link-local, or reserved)",
            ),
            Self::InvalidUrl => {
                f.write_str("SSRF webhook URL is malformed or uses a disallowed scheme/host/port")
            }
            Self::PinnedIpMismatch => {
                f.write_str("SSRF numeric IP literal in URL does not match pinned socket address")
            }
        }
    }
}

impl std::error::Error for SsrfError {}

/// هدف `Webhook` مثبَّت ومحقَّق ضد `SSRF` وتجاوز تثبيت عناوين `IP` الرقمية (بحقول خاصة لمنع التزوير).
///
/// محاولة بناء الحقول مباشرةً من خارج الوحدة تفشل وقت الترجمة (`E0451`):
/// ```compile_fail,E0451
/// use ex_06_web_security::protocol_dos::PinnedWebhookTarget;
/// use std::net::{IpAddr, Ipv4Addr, SocketAddr};
///
/// let _forged = PinnedWebhookTarget {
///     url: "http://127.0.0.1/admin".to_string(),
///     host: "127.0.0.1".to_string(),
///     pinned_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 80),
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedWebhookTarget {
    url: String,
    host: String,
    pinned_addr: SocketAddr,
}

impl PinnedWebhookTarget {
    /// يعيد الرابط المُتحقَّق منه للقراءة فقط.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// يعيد اسم المضيف المستخرَج للقراءة فقط.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// يعيد عنوان `SocketAddr` المثبَّت والعام للقراءة فقط.
    pub const fn pinned_addr(&self) -> SocketAddr {
        self.pinned_addr
    }
}

/// يتحقق من رابط `Webhook` ومقبس `pinned` المثبَّت بعد حل DNS ضد تجاوز `SSRF` على مستوى اسم المضيف:
/// - اقبل مخطط `http://` (منفذ افتراضي `80`) أو `https://` (منفذ افتراضي `443`) فقط،
///   وارفض بـ [`SsrfError::InvalidUrl`] عند الفراغ أو أحرف التحكم/المسافات أو `@` أو `\`.
/// - ارفض بـ [`SsrfError::BlockedIp`] مضيفات `localhost` و `*.localhost` (دون حساسية لحالة الأحرف
///   ومع أو بدون نقطة ختامية مثل `LOCALHOST.` و `api.LocalHost.`) حتى لو كان `pinned` عنوانًا عامًا.
/// - ارفض بـ [`SsrfError::BlockedIp`] صيغ `IPv4` الرقمية القديمة عبر [`looks_like_legacy_numeric_ipv4`]
///   (مثل `2130706433` و `0x7f000001` و `0177.0.0.1` و `127.1`) حتى لو كان `pinned` عنوانًا عامًا.
/// - إذا كان مضيف الرابط عنوان `IP` حرفيًا (`127.0.0.1`، `169.254.169.254`، `[::1]`، `[::ffff:169.254.169.254]`):
///   - افحصه عبر [`is_safe_ssrf_ip`] وارفض غير العام بـ [`SsrfError::BlockedIp`].
///   - تحقّق من [`is_safe_ssrf_ip`]`(pinned.ip())` ومطابقة المنفذ (`pinned.port() == url_port && pinned.port() != 0`).
///   - إذا اختلف العنوان الحرفي العام عن `pinned.ip()` أعد [`SsrfError::PinnedIpMismatch`].
/// - للمضيفات النصية الصالحة: تحقّق من [`is_safe_ssrf_ip`]`(pinned.ip())` ومطابقة المنفذ وأعد `Ok(PinnedWebhookTarget { .. })`.
pub fn validate_pinned_webhook_target(
    _raw_url: &str,
    _pinned: SocketAddr,
) -> Result<PinnedWebhookTarget, SsrfError> {
    todo!("أكمل validate_pinned_webhook_target وفق المواصفة")
}

// ============================================================================
// التمرين 2 (درس 6.5ج): حارس Open Redirect
// ============================================================================

/// أخطاء التحقق من أهداف إعادة التوجيه (`Open Redirect`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedirectError {
    /// تم رفض هدف إعادة توجيه غير آمن.
    UnsafeRedirect,
}

impl fmt::Display for RedirectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsafeRedirect => f.write_str("unsafe redirect target rejected"),
        }
    }
}

impl std::error::Error for RedirectError {}

/// تحقق من أن هدف إعادة التوجيه مسار نسبي آمن أو رابط `https://` لمضيف في قائمة السماح.
///
/// القواعد المطلوبة:
/// - ارفض (`Err(RedirectError::UnsafeRedirect)`) الهدف الفارغ، أو المحتوي على أحرف تحكم/مسافات، أو المحتوي على `\`.
/// - **لماذا نرفض `%5c` و `%5C` وبادئة `/%2f` (مع السماح بـ `%2F` داخل قيم الاستعلام مثل `next=%2Fhome`)؟**
///   وفق معيار **WHATWG URL Standard** تطبّع المتصفحات الشرطة المائلة العكسية `\` إلى `/` في مخططات الويب الخاصة
///   (`http`/`https`)، فإذا فكّ وكيل أو إطار عمل الترميز لاحقًا يتحول `/%5cevil.com` إلى `/\evil.com` ثم `//evil.com`
///   كما تتحول بادئة `/%2f` إلى `//` (إعادة توجيه مفتوحة!)، بينما يبقى `%2F` داخل قيم الاستعلام آمنًا بعد اجتياز فحص البادئة.
/// - لذلك: فكّ الترميز النسبي `%XX` بشكل تكراري محدود (حتى 4 جولات مع رفض أي `%` مشوّه أو UTF-8 غير صالح،
///   وفشل مغلق بـ `Err(RedirectError::UnsafeRedirect)` إذا بقي `%XX` قابلًا للفك بعد 4 جولات مثل الترميز ذي 5 طبقات `/%2525252561`)
///   وافحص كل طبقة مفكّكة؛ ارفض إن ظهرت `\` أو أحرف تحكم ASCII أو Unicode (`char::is_control()`) أو أي
///   مسافة بيضاء Unicode غير المسافة العادية `' '` (`c.is_whitespace() && c != ' '`) — بما في ذلك
///   `%C2%85` (NEL U+0085) و `%C2%A0` (NBSP U+00A0) و `%E2%80%A8` (Line Separator U+2028) — أو بادئة `//`
///   أو مسافة مباشرةً بعد `/` (مثال مرفوض: `//evil.com`، `/\evil.com`، `/%5cevil.com`، `/%5Cevil.com`،
///   `/%2f%2fevil.com`، `/%255cevil.com`، `/%252f%252fevil.com`، `/%C2%85/evil.com`، `/%C2%A0/evil.com`، و`/%E2%80%A8/evil.com`).
/// - إذا بدأ بـ `/`: اقبل فقط إذا نجح في فحوصات البادئة والترميز أعلاه.
/// - خلاف ذلك: اقبل فقط إذا بدأ بـ `"https://"`، ولم يحتوِ على `@` خامًا في أي موضع من الهدف
///   (بما في ذلك سلاسل الاستعلام مثل `https://app.example.com?@evil.com`) أو مشفّرًا في السلطة (`%40`)،
///   وبعد استخراج السلطة قبل أول `/` أو `?` أو `#` حلّل المضيف والمنفذ الاختياري كالتالي:
///   - **عناوين IPv6 الحرفية بين قوسين مربعين** (`[host]` أو `[host]:443`): إذا بدأت السلطة بـ `[`،
///     ابحث عن `]` المطابق وتحقق من أن النص داخله عنوان `std::net::Ipv6Addr` صالح، واعتبر `[...]`
///     اسم المضيف (مطابقًا لأحد المضيفين في `allowed_hosts` دون حساسية لحالة الأحرف)؛ وما بعد `]`
///     يجب أن يكون فارغًا أو `:<port>` حيث `<port>` هو `443` فقط (فارفض `[::1` غير المغلق،
///     و`[not-ipv6]`، وأي نص زائد بعد `]` مثل `https://[::1]extra/home`، والمنافذ غير `443` مثل `[::1]:8080`).
///   - **المضيفون غير المحصورين بأقواس**: افصل المنفذ الاختياري بعد أول `:` (وبذلك يُرفض IPv6 غير
///     المحصور مثل `https://::1/home`)، وتحقق من مطابقة المضيف لـ `allowed_hosts` (دون حساسية لحالة الأحرف)،
///     وأن يكون المنفذ الاختياري عددًا عشريًا قياسيًا `443` فقط
///     (قائمة سماح منافذ HTTPS في `1..=65535` مع رفض الأصفار البادئة وإشارات `+`/`-` مثل `:0443` و`:00080` و`:+443`).
/// - ارفض `javascript:` و `http://` وأي مخطط غير `https://` وخدع `?`/`#` والمنافذ غير المسموحة (`:80`, `:8080`, `:8443`).
pub fn validate_safe_redirect<'a>(
    _target: &'a str,
    _allowed_hosts: &[&str],
) -> Result<&'a str, RedirectError> {
    todo!("أكمل validate_safe_redirect وفق المواصفة")
}

// ============================================================================
// التمرين 3 (درس 6.5ج): ميزانية استعلامات GraphQL (العمق والأسماء المستعارة)
// ============================================================================

/// أخطاء بروتوكول GraphQL والحجز المتكافئ.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    /// تجاوز استعلام GraphQL الحد الأقصى لعمق التداخل.
    GraphQlDepthExceeded { max_depth: usize },
    /// تجاوز استعلام GraphQL الحد الأقصى لعدد الأسماء المستعارة (`alias: field`).
    GraphQlAliasLimitExceeded { max_aliases: usize },
    /// استعلام GraphQL غير متوازن الأقواس أو يحتوي على نص غير مغلق.
    GraphQlMalformed,
    /// حدود ميزانية GraphQL غير صالحة (صفر أو `usize::MAX`).
    InvalidGraphQlLimits,
    /// مفتاح التكافؤ فارغ أو المبلغ يساوي صفرًا.
    InvalidReservation,
    /// إعادة استخدام نفس مفتاح التكافؤ بمبلغ مختلف.
    IdempotencyConflict,
    /// الرصيد المتبقي لا يكفي لتنفيذ الحجز.
    LimitOverrun,
    /// تسمّم قفل الحالة الداخلية (`Mutex` poisoned).
    StatePoisoned,
    /// مخالفة سياسة الذاكرة المخبأة (تسميم/خداع التخزين المؤقت أو ترويسة `Cache-Control`/`Vary` غير صالحة).
    CachePolicyViolation,
    /// عنوان IP مستهدف محظور ضمن نطاق خاص أو محلي أو سحابي أو صيغة رقمية قديمة لـ SSRF.
    SsrfBlockedIp,
    /// رابط Webhook مشوّه أو بمخطط أو منفذ غير مسموح.
    SsrfInvalidUrl,
    /// عنوان IP الحرفي في الرابط لا يطابق عنوان المقبس المثبَّت (`pinned`).
    SsrfPinnedIpMismatch,
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GraphQlDepthExceeded { max_depth } => {
                write!(
                    f,
                    "GraphQL query exceeds maximum nesting depth ({max_depth})"
                )
            }
            Self::GraphQlAliasLimitExceeded { max_aliases } => {
                write!(
                    f,
                    "GraphQL query exceeds maximum alias count ({max_aliases})"
                )
            }
            Self::GraphQlMalformed => f.write_str("GraphQL query is malformed"),
            Self::InvalidGraphQlLimits => {
                f.write_str("GraphQL limits must be non-zero and strictly less than usize::MAX")
            }
            Self::InvalidReservation => {
                f.write_str("reservation requires a non-empty idempotency key and amount > 0")
            }
            Self::IdempotencyConflict => {
                f.write_str("idempotency key reused with a different amount")
            }
            Self::LimitOverrun => f.write_str("insufficient balance for reservation"),
            Self::StatePoisoned => f.write_str("reservation state lock poisoned"),
            Self::CachePolicyViolation => {
                f.write_str("cache key or Cache-Control/Vary response policy violation")
            }
            Self::SsrfBlockedIp => {
                f.write_str("SSRF target IP or host is blocked (private, local, or legacy numeric)")
            }
            Self::SsrfInvalidUrl => {
                f.write_str("SSRF webhook URL is malformed or uses a disallowed scheme/port")
            }
            Self::SsrfPinnedIpMismatch => {
                f.write_str("SSRF numeric IP literal in URL does not match pinned socket address")
            }
        }
    }
}

impl std::error::Error for ProtocolError {}

/// حدود ميزانية استعلامات `GraphQL` ضد التداخل العميق و `Alias Batching`.
///
/// الحقول خاصة ويُفرض التحقق عبر [`GraphQlLimits::try_new`] لمنع الحدود الصفرية أو `usize::MAX`:
///
/// ```compile_fail,E0451
/// use ex_06_web_security::protocol_dos::GraphQlLimits;
///
/// // ❌ خطأ ترجمة E0451: حقول GraphQlLimits خاصة ولا يمكن بناؤها مباشرة لتجاوز التحقق
/// let _forged = GraphQlLimits {
///     max_depth: usize::MAX,
///     max_aliases: usize::MAX,
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphQlLimits {
    max_depth: usize,
    max_aliases: usize,
}

impl GraphQlLimits {
    /// ينشئ حدودًا محقَّقة لميزانية `GraphQL` (يرفض الصفر و`usize::MAX`).
    pub const fn try_new(max_depth: usize, max_aliases: usize) -> Result<Self, ProtocolError> {
        if max_depth == 0
            || max_aliases == 0
            || max_depth == usize::MAX
            || max_aliases == usize::MAX
        {
            return Err(ProtocolError::InvalidGraphQlLimits);
        }
        Ok(Self {
            max_depth,
            max_aliases,
        })
    }

    /// يعيد الحد الأقصى لعمق تداخل الاستعلام.
    pub const fn max_depth(&self) -> usize {
        self.max_depth
    }

    /// يعيد الحد الأقصى لعدد الأسماء المستعارة (`alias: field`).
    pub const fn max_aliases(&self) -> usize {
        self.max_aliases
    }
}

/// ملخص قياسات استعلام `GraphQL` بعد الفحص.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphQlStats {
    pub max_depth_seen: usize,
    pub aliases_seen: usize,
}

/// يفحص استعلام `GraphQL` للتحقق من عدم تجاوز عمق التداخل أو عدد الأسماء المستعارة (`alias: field`).
///
/// القواعد المطلوبة:
/// - تجاهل التعليقات (`# ...` حتى نهاية السطر)، والسلاسل النصية (`"..."` مع الهروب `\"`)،
///   والسلاسل الكتلية (`"""..."""` مع الهروب `\"""`).
/// - تتبّع عمق الأقواس الهلالية `(...)` (وسائط الحقول):
///   - داخل `(...)`: كل `{` يرفع عمق كائن الإدخال `input_obj_depth` ويجب ألا يتجاوز `limits.max_depth`.
///   - خارج `(...)`: كل `{` يرفع عمق التحديد `depth` ويسجّل `max_depth_seen` ويجب ألا يتجاوز `limits.max_depth`.
/// - احسب `:` كاسم مستعار (`aliases_seen`) فقط عندما يكون `depth > 0 && paren_depth == 0`
///   (حتى لا تُحتسب وسائط الحقول مثل `user(id: 1)` كأسماء مستعارة)، وارفض عند تجاوز `limits.max_aliases`.
/// - ارفض بـ [`ProtocolError::GraphQlMalformed`] عند عدم توازن `{}` أو `()` أو بقاء سلسلة غير مغلقة.
pub fn check_graphql_budget(
    _query: &str,
    _limits: GraphQlLimits,
) -> Result<GraphQlStats, ProtocolError> {
    todo!("أكمل check_graphql_budget وفق المواصفة")
}

// ============================================================================
// التمرين 4 (درس 6.5ب): حارس الحجز الذرّي المتكافئ (IdempotentReservationGuard)
// ============================================================================

/// أخطاء حارس الحجز الذرّي المتكافئ (`IdempotentReservationGuard`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReservationError {
    /// الرصيد المتبقي لا يكفي لتنفيذ الحجز.
    LimitOverrun,
    /// مفتاح التكافؤ فارغ أو المبلغ يساوي صفرًا.
    InvalidReservation,
    /// إعادة استخدام نفس مفتاح التكافؤ بمبلغ مختلف.
    IdempotencyConflict,
    /// تسمّم قفل الحالة الداخلية (`Mutex` poisoned).
    StatePoisoned,
    /// تعذّر الوصول إلى مولّد العشوائية الآمن في نظام التشغيل عند تهيئة الحارس.
    RngUnavailable,
}

impl fmt::Display for ReservationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LimitOverrun => f.write_str("insufficient balance or quota for reservation"),
            Self::InvalidReservation => {
                f.write_str("reservation requires a non-empty idempotency key and amount > 0")
            }
            Self::IdempotencyConflict => {
                f.write_str("idempotency key reused with a different amount")
            }
            Self::StatePoisoned => f.write_str("reservation state lock poisoned"),
            Self::RngUnavailable => {
                f.write_str("OS CSPRNG unavailable while initializing reservation guard")
            }
        }
    }
}

impl std::error::Error for ReservationError {}

/// نتيجة عملية الحجز الذرّي.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReservationOutcome {
    /// تم خصم المبلغ للمرة الأولى.
    Reserved { remaining: u64 },
    /// أُعيد الطلب بنفس مفتاح التكافؤ والمبلغ دون خصم مزدوج.
    Replayed { remaining: u64 },
}

#[derive(Debug)]
struct GuardState {
    #[allow(dead_code)]
    remaining: u64,
    #[allow(dead_code)]
    next_seq: u64,
    #[allow(dead_code)]
    seen_keys: BoundedTtlStore<BlindedKey<ReservationKeyDomain>, u64>,
}

/// حارس حجز ذرّي بمفتاح تكافؤ يمنع تجاوز الحد (`Limit Overrun`) وسباقات التزامن (`Single-Packet Race`).
///
/// القواعد المطلوبة:
/// - تُخزَّن مفاتيح التكافؤ معمّاةً عبر [`KeyBlinder`] داخل [`BoundedTtlStore`] بسقف `max_keys`
///   (الحد الأدنى 1) مع التصفير عند الإسقاط (`Drop` + `ZeroizeOnDrop`) وحجب الحالة في `Debug`.
/// - `reserve` يرفض بـ [`ReservationError::InvalidReservation`] إذا كان `idempotency_key` فارغًا أو `amount == 0`.
/// - إذا سبق رؤية `idempotency_key` (بعد تعميته عبر `self.blinder.blind(idempotency_key)`):
///   - بنفس المبلغ -> أعد `Ok(ReservationOutcome::Replayed { remaining })` دون خصم جديد.
///   - بمبلغ مختلف -> أعد `Err(ReservationError::IdempotencyConflict)`.
/// - إذا كان `amount > remaining` -> أعد `Err(ReservationError::LimitOverrun)`.
/// - التزم بسقف `max_keys` (الحد الأدنى 1) عبر إخلاء أقدم مفتاح (`OverflowPolicy::EvictSoonest`)
///   باستخدام رقم التسلسل الرتيب `next_seq` لمنع نمو الذاكرة بلا حد.
/// - **قيد FIFO في الإنتاج:** إخلاء المفاتيح القديمة عند امتلاء `max_keys` قد يسمح بخصم مزدوج عند
///   إعادة محاولة متأخرة؛ في الإنتاج يجب حفظ مفاتيح التكافؤ في قاعدة بيانات بقيد `UNIQUE` مع `TTL`
///   أطول من نافذة إعادة المحاولة للعميل.
pub struct IdempotentReservationGuard {
    #[allow(dead_code)]
    blinder: KeyBlinder<ReservationKeyDomain>,
    state: Mutex<GuardState>,
}

impl IdempotentReservationGuard {
    /// ينشئ حارسًا برصيد أولي وسقف افتراضي (`10_000`) لعدد مفاتيح التكافؤ المخزَّنة دون `panic!`.
    pub fn try_new(initial_balance: u64) -> Result<Self, ReservationError> {
        Self::try_with_max_keys(initial_balance, DEFAULT_MAX_SEEN_KEYS)
    }

    /// ينشئ حارسًا برصيد أولي وسقف صريح (`>= 1`) لعدد المفاتيح المخزَّنة دون `panic!`.
    pub fn try_with_max_keys(
        _initial_balance: u64,
        _max_keys: usize,
    ) -> Result<Self, ReservationError> {
        let _ = (
            KeyBlinder::<ReservationKeyDomain>::try_new,
            BoundedTtlStore::<BlindedKey<ReservationKeyDomain>, u64>::new,
            OverflowPolicy::EvictSoonest,
        );
        todo!(
            "أكمل IdempotentReservationGuard::try_with_max_keys بتعمية KeyBlinder وBoundedTtlStore"
        )
    }

    /// يحجز مبلغًا بشكل ذرّي مع ضمان التكافؤ ومنع الخصم المزدوج وتجاوز الحد.
    pub fn reserve(
        &self,
        _idempotency_key: &str,
        _amount: u64,
    ) -> Result<ReservationOutcome, ReservationError> {
        let _ = (&self.blinder, &self.state);
        todo!("أكمل IdempotentReservationGuard::reserve وفق المواصفة")
    }

    /// يعيد الرصيد المتبقي الحالي.
    pub fn remaining(&self) -> Result<u64, ReservationError> {
        todo!("أكمل IdempotentReservationGuard::remaining وفق المواصفة")
    }
}

impl ZeroizeOnDrop for IdempotentReservationGuard {}

impl Drop for IdempotentReservationGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.seen_keys.clear();
        }
    }
}

impl fmt::Debug for IdempotentReservationGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdempotentReservationGuard")
            .field("blinder", &"[REDACTED]")
            .field("state", &"[REDACTED]")
            .finish()
    }
}
