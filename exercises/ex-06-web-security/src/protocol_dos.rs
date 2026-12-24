//! # وحدة البروتوكولات و GraphQL والتزامن وحماية DoS وتجاوز الترقيعات (الدروس 6.5 و 6.5ب و 6.5ج و 6.6)
//!
//! تغطي هذه الوحدة 10 ثوابت أمنية أساسية بصفر تبعيات خارجية (`std` فقط):
//! 1. **حارس SSRF (`is_safe_ssrf_ip`):** منع الشبكات الخاصة و `169.254.169.254` و IPv4-mapped IPv6 و SIIT.
//! 2. **حارس Open Redirect (`validate_safe_redirect`):** صدّ `//evil.com` و `/\evil.com` والترميز النسبي المزدوج.
//! 3. **ميزانية GraphQL (`GraphQlLimits`, `GraphQlStats`, `check_graphql_budget`):** سقف العمق والأسماء المستعارة.
//! 4. **حارس الحجز المتكافئ (`IdempotentReservationGuard`):** منع سباقات التزامن و Limit Overrun.
//! 5. **محلّل الترويسات المحدود بلا `panic!` (`parse_bounded_header`):** منع Unauthenticated API Crash.
//! 6. **حارس قنابل فك الضغط (`check_decompression_budget`):** سقف الحجم المطلق ونسبة التضخّم.
//! 7. **تطبيع المسار ضد Patch Bypass (`is_admin_path`):** تجريد معاملات `;` قبل تطبيع `.`/`..` لصدّ `/public/..;/admin` و `/public/..%3b/admin`.
//! 8. **كشف سجلات CNAME المعلّقة (`detect_dangling_cname`):** منع Subdomain Takeover.
//! 9. **مطبّع مفتاح الكاش (`canonicalize_cache_key`):** صدّ `Unkeyed Headers` و `Fat GET/HEAD` و `Parameter Cloaking` و `Web Cache Deception`.
//! 10. **مدقّق ترويسات استجابة الكاش (`validate_cache_response_headers`):** تحليل `Cache-Control` وفق `RFC 9111 §5.2` و `Vary` وفق `RFC 9110 §12.5.5`.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::net::IpAddr;
use std::sync::Mutex;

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

// ============================================================================
// التمرين 2 (درس 6.5ج): حارس Open Redirect
// ============================================================================

/// تحقق من أن هدف إعادة التوجيه مسار نسبي آمن أو رابط `https://` لمضيف في قائمة السماح.
///
/// القواعد المطلوبة:
/// - ارفض (`false`) الهدف الفارغ، أو المحتوي على أحرف تحكم/مسافات، أو المحتوي على `\`.
/// - **لماذا نرفض `%5c` و `%5C` وبادئة `/%2f` (مع السماح بـ `%2F` داخل قيم الاستعلام مثل `next=%2Fhome`)؟**
///   وفق معيار **WHATWG URL Standard** تطبّع المتصفحات الشرطة المائلة العكسية `\` إلى `/` في مخططات الويب الخاصة
///   (`http`/`https`)، فإذا فكّ وكيل أو إطار عمل الترميز لاحقًا يتحول `/%5cevil.com` إلى `/\evil.com` ثم `//evil.com`
///   كما تتحول بادئة `/%2f` إلى `//` (إعادة توجيه مفتوحة!)، بينما يبقى `%2F` داخل قيم الاستعلام آمنًا بعد اجتياز فحص البادئة.
/// - لذلك: فكّ الترميز النسبي `%XX` بشكل تكراري محدود (حتى 4 جولات مع رفض أي `%` مشوّه أو UTF-8 غير صالح،
///   وفشل مغلق بـ `false` إذا بقي `%XX` قابلًا للفك بعد 4 جولات مثل الترميز ذي 5 طبقات `/%2525252561`)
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
pub fn validate_safe_redirect(_target: &str, _allowed_hosts: &[&str]) -> bool {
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
    /// مفتاح التكافؤ فارغ أو المبلغ يساوي صفرًا.
    InvalidReservation,
    /// إعادة استخدام نفس مفتاح التكافؤ بمبلغ مختلف.
    IdempotencyConflict,
    /// الرصيد المتبقي لا يكفي لتنفيذ الحجز.
    LimitOverrun,
    /// تسمّم قفل الحالة الداخلية (`Mutex` poisoned).
    StatePoisoned,
    /// مخالفة سياسة الذاكرة المخبأة (تسميم/خداع الكاش أو ترويسة `Cache-Control`/`Vary` غير صالحة).
    CachePolicyViolation,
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
        }
    }
}

impl std::error::Error for ProtocolError {}

/// حدود ميزانية استعلامات `GraphQL` ضد التداخل العميق و `Alias Batching`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphQlLimits {
    pub max_depth: usize,
    pub max_aliases: usize,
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
    max_keys: usize,
    #[allow(dead_code)]
    seen_keys: HashMap<String, u64>,
    #[allow(dead_code)]
    key_order: VecDeque<String>,
}

/// حارس حجز ذرّي بمفتاح تكافؤ يمنع تجاوز الحد (`Limit Overrun`) وسباقات التزامن (`Single-Packet Race`).
///
/// القواعد المطلوبة:
/// - `reserve` يرفض بـ [`ProtocolError::InvalidReservation`] إذا كان `idempotency_key` فارغًا أو `amount == 0`.
/// - إذا سبق رؤية `idempotency_key`:
///   - بنفس المبلغ -> أعد `Ok(ReservationOutcome::Replayed { remaining })` دون خصم جديد.
///   - بمبلغ مختلف -> أعد `Err(ProtocolError::IdempotencyConflict)`.
/// - إذا كان `amount > remaining` -> أعد `Err(ProtocolError::LimitOverrun)`.
/// - التزم بسقف `max_keys` (الحد الأدنى 1) عبر إخراج أقدم مفتاح من `key_order` عند الامتلاء لمنع نمو الذاكرة بلا حد.
/// - **قيد FIFO في الإنتاج:** إخلاء المفاتيح القديمة عند امتلاء `max_keys` قد يسمح بخصم مزدوج عند
///   إعادة محاولة متأخرة؛ في الإنتاج يجب حفظ مفاتيح التكافؤ في قاعدة بيانات بقيد `UNIQUE` مع `TTL`
///   أطول من نافذة إعادة المحاولة للعميل.
#[derive(Debug)]
pub struct IdempotentReservationGuard {
    #[allow(dead_code)]
    state: Mutex<GuardState>,
}

impl IdempotentReservationGuard {
    /// ينشئ حارسًا برصيد أولي وسقف افتراضي (`10_000`) لعدد مفاتيح التكافؤ المخزَّنة.
    pub fn new(_initial_balance: u64) -> Self {
        todo!("أكمل IdempotentReservationGuard::new وفق المواصفة")
    }

    /// ينشئ حارسًا برصيد أولي وسقف صريح (`>= 1`) لعدد المفاتيح المخزَّنة.
    pub fn with_max_keys(_initial_balance: u64, _max_keys: usize) -> Self {
        todo!("أكمل IdempotentReservationGuard::with_max_keys وفق المواصفة")
    }

    /// يحجز مبلغًا بشكل ذرّي مع ضمان التكافؤ ومنع الخصم المزدوج وتجاوز الحد.
    pub fn reserve(
        &self,
        _idempotency_key: &str,
        _amount: u64,
    ) -> Result<ReservationOutcome, ProtocolError> {
        todo!("أكمل IdempotentReservationGuard::reserve وفق المواصفة")
    }

    /// يعيد الرصيد المتبقي الحالي.
    pub fn remaining(&self) -> Result<u64, ProtocolError> {
        todo!("أكمل IdempotentReservationGuard::remaining وفق المواصفة")
    }
}

// ============================================================================
// التمرين 5 (درس 6.6): محلّل ترويسات محدود بلا panic! (No-Panic Parsing)
// ============================================================================

/// أخطاء حماية التوافر و DoS في الدرس 6.6.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DosError {
    /// الحزمة أقصر من 4 بايتات (ترويسة مبتورة).
    TruncatedHeader,
    /// الطول المصرَّح به في الترويسة يتجاوز `max_payload`.
    PayloadExceedsLimit,
    /// جسم الحزمة أقصر من الطول المصرَّح به في الترويسة.
    DeclaredLengthOutOfBounds,
    /// حجم المخرجات المفكوك ضغطها يتجاوز السقف المطلق `max_output`.
    OutputExceedsCap,
    /// نسبة التضخّم تتجاوز `max_ratio` (بحساب آمن من الفيض والقصّ العشري مع معاملة المدخل الصفري كمقام مساوٍ لـ `1`).
    RatioExceeded,
}

impl fmt::Display for DosError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedHeader => f.write_str("truncated header"),
            Self::PayloadExceedsLimit => f.write_str("payload exceeds limit"),
            Self::DeclaredLengthOutOfBounds => f.write_str("declared length out of bounds"),
            Self::OutputExceedsCap => f.write_str("decompressed output exceeds hard cap"),
            Self::RatioExceeded => f.write_str("decompression ratio bomb detected"),
        }
    }
}

impl std::error::Error for DosError {}

/// يحلّل حزمة ثنائية (ترويسة 4 بايتات Big-Endian: `kind: u16` ثم `declared_len: u16`)
/// بصفر نسخ ودون أي `unwrap()` أو فهرسة مباشرة تسبّب `panic!` (`Unauthenticated API Crash`).
///
/// القواعد المطلوبة:
/// - إذا كانت الحزمة أقصر من 4 بايتات أعد `Err(DosError::TruncatedHeader)`.
/// - اقرأ `kind` و `declared_len` بصيغة Big-Endian.
/// - إذا كان `declared_len > max_payload` أعد `Err(DosError::PayloadExceedsLimit)`.
/// - إذا كان جسم الحزمة أقصر من `declared_len` أعد `Err(DosError::DeclaredLengthOutOfBounds)`.
/// - أعد `Ok((kind, payload))` كشريحة مستعارة مباشرةً من `raw`.
pub fn parse_bounded_header(_raw: &[u8], _max_payload: usize) -> Result<(u16, &[u8]), DosError> {
    todo!("أكمل parse_bounded_header وفق المواصفة")
}

// ============================================================================
// التمرين 6 (درس 6.6): حارس قنابل فك الضغط (Zip / Gzip Bomb Guard)
// ============================================================================

/// يفرض سقفًا مطلقًا لحجم المخرجات المفكوك ضغطها وسقفًا لنسبة التضخّم لمنع `Zip/Gzip Bombs`.
///
/// القواعد المطلوبة:
/// - إذا كان `output_bytes > max_output` أعد `Err(DosError::OutputExceedsCap)`.
/// - عامل `compressed_bytes == 0` كمقام مساوٍ لـ `1` (لتفادي القسمة على صفر أو اعتبار النسبة صفرية).
/// - تحقّق من نسبة التضخّم بحساب آمن من الفيض والقصّ العشري (بحيث يُرفض `10_001` عند نسبة `100`
///   لمدخل `100` ولا يحدث فيض على `usize::MAX`)؛ عند التجاوز أعد `Err(DosError::RatioExceeded)`.
/// - خلاف ذلك أعد `Ok(())`.
pub fn check_decompression_budget(
    _compressed_bytes: usize,
    _output_bytes: usize,
    _max_output: usize,
    _max_ratio: usize,
) -> Result<(), DosError> {
    todo!("أكمل check_decompression_budget وفق المواصفة")
}

// ============================================================================
// التمرين 7 (درس 6.6): تطبيع المسار ضد Patch Bypass (بما فيها ; قبل ..)
// ============================================================================

/// يكتشف ما إذا كان المسار المطبَّع يستهدف نطاق `/admin` مع إغلاق متجهات `Patch Bypass`
/// وفق سياسة **الفشل المغلق (`Fail-Closed`)**.
///
/// القواعد المطلوبة (الترتيب حاسم أمنيًا!):
/// 1. أزل الاستعلام والمقطع اللاحق (`?` و `#`) قبل التطبيع.
/// 2. **فشل مغلق (`true`) على أحرف التحكم الخام:** إذا احتوى المسار على أي بايت تحكم ASCII
///    (`b < 0x20 || b == 0x7f`) أعد `true` فورًا.
/// 3. **فشل مغلق (`true`) على الترميز النسبي `%XX` المشوّه:** فكّ `%XX` لجولة واحدة بشكل آمن دون `panic!`،
///    وأعد `true` فورًا عند أي `%` مبتور (مثل `/%`)، أو أرقام غير ست عشرية (مثل `/%ZZ/ok` و `/admin%ZZ`)،
///    أو تسلسل UTF-8 غير صالح (مثل `/%FF` و `/admin%FF`)؛ بينما تُفكّ التسلسلات الصالحة مثل `%61` -> `a`، `%2e` -> `.`، `%3b` -> `;`.
/// 4. **فشل مغلق (`true`) على الترميز متعدد الطبقات:** إذا أدّت الجولة الأولى إلى فك ترميز واحد على الأقل
///    وكانت جولة ثانية ستفك ترميزًا إضافيًا (مثل `/%2561dmin` أو `/%252e%252e/admin`)، أعد `true` فورًا.
/// 5. **فشل مغلق (`true`) على الفواصل وأحرف التحكم المفكّكة:** إذا ظهر `?` أو `#` أو أي بايت تحكم ASCII
///    (`b < 0x20 || b == 0x7f`) بعد فك الترميز (مثل `/%3f/../admin`، `/%23/../admin`، `/admin%3fx=1`،
///    أو `/admin%00`)، أعد `true` فورًا لمنع بتر اجتياز `..` أو حقن البايت الصفري.
/// 6. قسّم المسار المفكّك على كلٍّ من `'/'` و `'\\'` لصدّ `/admin\users` و `/public\..\admin`، ولكل مقطع:
///    - **أولًا: جرّد معاملات المسار (`;...`) قبل تطبيع مقاطع النقاط `.` و `..`!**
///      *(لماذا؟ لأن `/public/..;/admin` و `/public/..%3b/admin` تتحولان بعد تجريد `;`
///      إلى `..` فتصعدان فوق `public` وتكشفان أن المقطع الجذري هو `admin`!)*
///    - ثانيًا: طبّع المقاطع بإهمال `""` و `"."`، والعودة خطوة عند `".."` دون `panic!`، والاحتفاظ بأي مقطع آخر.
/// 7. أعد `true` إذا كان أول مقطع مطبَّع مطابقًا لـ `"admin"` دون حساسية لحالة الأحرف.
pub fn is_admin_path(_raw_path: &str) -> bool {
    todo!("أكمل is_admin_path وفق المواصفة")
}

// ============================================================================
// التمرين 8 (درس 6.6): كشف سجلات CNAME المعلّقة (Subdomain Takeover)
// ============================================================================

/// يكشف ما إذا كان سجل `CNAME` معلّقًا (يشير إلى مورد سحابي غير نشط ومعرّض لـ `Subdomain Takeover`).
///
/// القواعد المطلوبة:
/// - طبّع أسماء DNS عبر إزالة المسافات الطرفية (`trim()`) وإزالة النقطة الختامية (`trim_end_matches('.')`)
///   والتحويل إلى أحرف ASCII صغيرة (`to_ascii_lowercase()`).
/// - إذا كان `cname_target` بعد التطبيع فارغًا أعد `true` (سجل مشوّه/معلّق).
/// - أعد `true` إذا لم يتطابق `cname_target` المطبَّع مع أي مورد في `active_cloud_resources` بعد تطبيعه،
///   وأعد `false` إذا تطابق مع مورد نشط.
pub fn detect_dangling_cname(_cname_target: &str, _active_cloud_resources: &[&str]) -> bool {
    todo!("أكمل detect_dangling_cname وفق المواصفة")
}

// ============================================================================
// التمرين 9 (درس 6.5ب): مطبّع مفتاح الكاش ضد التسميم والخداع (canonicalize_cache_key)
// ============================================================================

/// وصف طلب HTTP لبناء مفتاح كاش معياري محصَّن.
#[derive(Debug, Clone, Copy)]
pub struct CacheKeyRequest<'a> {
    pub method: &'a str,
    pub scheme: &'a str,
    pub canonical_host: &'a str,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub body_len: usize,
    pub headers: &'a [(&'a str, &'a str)],
}

/// سياسة تطبيع مفتاح الكاش ومنع التسميم (`Web Cache Poisoning`) والخداع (`Web Cache Deception`).
#[derive(Debug, Clone, Copy)]
pub struct CacheKeyPolicy<'a> {
    /// أسماء معاملات الاستعلام المسموح بدخولها في مفتاح الكاش فقط.
    pub allowed_query_params: &'a [&'a str],
    /// بادئات المسارات الحساسة/المصادَق عليها التي يُمنع خلطها بامتدادات ثابتة (Cache Deception).
    pub sensitive_prefixes: &'a [&'a str],
    /// هل الطلب قادم عبر وكيل عكسي موثوق؟ إذا `false` تُرفض ترويسات التسميم غير المفهرَسة.
    pub trusted_proxy: bool,
}

/// يبني مفتاح كاش معياريًا مسبوقًا بطريقة HTTP (`GET`/`HEAD`) ويصدّ متجهات **Web Cache Poisoning**
/// و **Web Cache Deception** بـ [`ProtocolError::CachePolicyViolation`].
///
/// القواعد المطلوبة:
/// 1. **الطرق المسموحة و `Fat GET/HEAD`:** اقبل `GET` و `HEAD` فقط (بعد `to_ascii_uppercase()`)،
///    وارفض أي طريقة أخرى أو أي طلب يحمل `body_len > 0`.
/// 2. **الترويسات غير المفهرَسة (`Unkeyed Headers`):** إذا كان `!policy.trusted_proxy` ارفض أي ترويسة
///    من القائمة (دون حساسية لحالة الأحرف): `forwarded`، `x-forwarded-host`، `x-forwarded-proto`،
///    `x-forwarded-port`، `x-original-url`، `x-rewrite-url`، `x-forwarded-scheme`، `x-host`،
///    `x-http-method-override`، `x-method-override`.
/// 3. **تطبيع المسار وفك الترميز لطبقة واحدة:**
///    - ارفض المسار الذي لا يبدأ بـ `/` أو يحتوي على `\` أو `#` أو `?` أو `;` أو `//` أو بايتات
///      التحكم أو المسافة ASCII (`b <= 0x20 || b == 0x7f`) أو مقاطع `.`/`..` (بعد تجريد `;`).
///    - فكّ `%XX` لكل مقطع بين `/` لجولة واحدة فقط مع رفض `%` المشوّه أو UTF-8 غير الصالح
///      أو الترميز متعدد الطبقات (مثل `%252ecss` أو `%252F`).
///    - بعد فك الترميز لكل مقطع: ارفض `\` و `#` و `?` و `;` و `//` وبايتات التحكم والمسافة ASCII
///      (`b <= 0x20 || b == 0x7f`) ومقاطع `.`/`..`، وأعد ترميز أي `/` مفكّكة داخل المقطع إلى `%2F`
///      في `canonical_path` (حتى يختلف `%2f` عن `/` الحرفي).
/// 4. **منع `Web Cache Deception`:** لأي بادئة غير فارغة في `policy.sensitive_prefixes` تطابق المسار
///    إما حرفيًا أو متبوعةً بأحد فواصل حدود البادئة (`/` أو `.` أو `;`) أو الجذر `/` عند تمرير `"/"`:
///    ارفض إذا احتوى المسار المفكّك على `;` أو انتهى (خامًا أو بعد إزالة `/` والمسافات الطرفية)
///    بامتداد ثابت مثل `.css`, `.js`, `.png`, `.jpg`, `.jpeg`, `.gif`, `.svg`, `.ico`, `.woff`,
///    `.woff2`, `.map`.
/// 5. **تطبيع معاملات الاستعلام (`Parameter Cloaking` و `HPP`):**
///    - ارفض `;` أو `#` أو بايتات التحكم في الاستعلام الخام أو بعد فك طبقة واحدة (مع رفض الترميز
///      متعدد الطبقات).
///    - أبقِ فقط المفاتيح الموجودة في `policy.allowed_query_params` داخل `BTreeMap` (للترتيب الحتمي)،
///      وارفض تكرار أي مفتاح مسموح (`HPP`).
///    - أعد ترميز كل مفتاح وقيمة (`percent-encode` لكل بايت غير `[A-Za-z0-9._~-]`) لمنع تصادم `&`/`=`.
/// 6. أعد `"{METHOD} {scheme}://{host}{canonical_path}"` (مع `?{query}` إذا وُجدت معاملات مسموحة)
///    بعد تحويل `scheme` و `canonical_host` إلى أحرف ASCII صغيرة.
pub fn canonicalize_cache_key(
    _req: &CacheKeyRequest<'_>,
    _policy: &CacheKeyPolicy<'_>,
) -> Result<String, ProtocolError> {
    todo!("أكمل canonicalize_cache_key وفق المواصفة")
}

// ============================================================================
// التمرين 10 (درس 6.5ب): مدقّق ترويسات استجابة الكاش (RFC 9111 §5.2 و RFC 9110 §12.5.5)
// ============================================================================

/// يتحقق من سياسة ترويسات استجابة الكاش (`Cache-Control` و `Vary`) ويعيد
/// [`ProtocolError::CachePolicyViolation`] عند أي مخالفة أو صيغة مشوّهة.
///
/// القواعد المطلوبة:
/// 1. **تحليل `Cache-Control` وفق `RFC 9111 §5.2`** (`cache-directive = token [ "=" ( token / quoted-string ) ]`):
///    - ارفض بايتات التحكم (`(b <= 0x1F && b != b'\t') || b == 0x7F`)؛ اسمح فقط بـ `OWS` (`' '` أو `'\t'`) حول الفواصل.
///    - تتبّع حدود السلاسل المقتبسة (`"..."`) وأزواج الهروب (`\` يليها بايت واحد) حتى لا يُخدَع المحلّل
///      بتوجيهات مهرَّبة داخل اقتباس مثل `no-cache="X-Foo, no-store, private, X-Bar"` أو `x-note="a\\", max-age=0`.
///    - ارفض الاقتباس غير المغلق، و`\` المعلّقة، والمسافات حول `=`، والقيمة الفارغة بعد `=`، والنص الزائد
///      بعد الإغلاق، والفواصل الفارغة/البادئة/الختامية، ورموز التوكن غير الصالحة وفق `RFC 9110 §5.6.2`.
/// 2. **تحليل `Vary` وفق `RFC 9110 §12.5.5`** (`Vary = #( "*" / field-name )`):
///    - عند وجود `vary = Some(raw)` (سواء كانت الاستجابة مصادَقًا عليها أم لا): ارفض بايتات التحكم،
///      والعناصر الفارغة أو المحتوية على `OWS` فقط، والفواصل البادئة/الختامية/المتتالية، وأي عنصر
///      ليس `*` ولا توكن HTTP صالحًا.
/// 3. **قواعد الاستجابة المصادَق عليها (`is_authenticated == true`):**
///    - يجب وجود توجيهات غير فارغة تشمل `no-store` و `private` **غير مقيَّدَين بقيمة** (`has_value == false`) معًا.
///    - ارفض أي ظهور لـ `private="..."` (مثل `private="Set-Cookie"`) أو `no-store=...` (حتى مع تكرار غير مقيّد)،
///      وارفض أي ظهور لـ `public` أو `s-maxage` أو `max-age` (بقيمة أو بدون قيمة).
/// 4. **قواعد الاستجابة غير المصادَق عليها (`is_authenticated == false`):**
///    - يجب أن تضم مجموعة رموز `Vary` (دون حساسية لحالة الأحرف) كل ترويسة واردة في `influencing_headers`، أو أن تحتوي على الرمز العام `*` (`Vary: *` أو `Vary: *, Accept-Encoding`) الذي يستوفي جميع الترويسات المؤثّرة وفق `RFC 9110 §12.5.5` و `RFC 9111 §4.1` بعد اجتياز تحليل `Vary` الصارم.
pub fn validate_cache_response_headers(
    _is_authenticated: bool,
    _cache_control: Option<&str>,
    _vary: Option<&str>,
    _influencing_headers: &[&str],
) -> Result<(), ProtocolError> {
    todo!("أكمل validate_cache_response_headers وفق المواصفة")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn test_is_safe_ssrf_ip() {
        let ast = ex_guard_kit::ParsedSource::parse(include_str!("protocol_dos.rs"))
            .expect("protocol_dos.rs must parse cleanly");
        ast.assert_non_exhaustive("src/protocol_dos.rs", &["ProtocolError", "DosError"])
            .expect("حارس #[non_exhaustive] على ProtocolError و DosError");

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
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "192.0.0.1",
            "198.18.0.1",
            "198.19.255.254",
            "240.0.0.1",
            "250.1.2.3",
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
            "::ffff:93.184.216.34",
        ];
        for raw in allowed {
            let ip = IpAddr::from_str(raw).expect("valid test IP");
            assert!(is_safe_ssrf_ip(ip), "must allow {raw}");
        }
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
        assert!(!validate_safe_redirect("/%C2%85/evil.com", &allowed));
        assert!(!validate_safe_redirect("/%C2%A0/evil.com", &allowed));
        assert!(!validate_safe_redirect("/%E2%80%A8/evil.com", &allowed));
        assert!(!validate_safe_redirect(
            "https://app.example.com/path%C2%85",
            &allowed
        ));
        assert!(!validate_safe_redirect(
            "https://app.example.com/path%C2%A0",
            &allowed
        ));
        assert!(!validate_safe_redirect(
            "https://app.example.com/path%E2%80%A8",
            &allowed
        ));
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
            "https://app.example.com:0443/login",
            &allowed
        ));
        assert!(!validate_safe_redirect(
            "https://app.example.com:00080/login",
            &allowed
        ));
        assert!(!validate_safe_redirect(
            "https://app.example.com:+443/login",
            &allowed
        ));
        assert!(!validate_safe_redirect(
            "https://app.example.com:8080/login",
            &allowed
        ));
        assert!(!validate_safe_redirect(
            "https://app.example.com:8443/login",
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

        // Bracketed IPv6 literals with implicit or explicit port 443
        let ipv6_allowed = ["[::1]", "[2001:db8::1]"];
        assert!(validate_safe_redirect("https://[::1]/home", &ipv6_allowed));
        assert!(validate_safe_redirect(
            "https://[2001:db8::1]:443/home",
            &ipv6_allowed
        ));
        for bad_ipv6 in [
            "https://[::1]:8080/home",
            "https://[::2]/home",
            "https://[not-ipv6]/home",
            "https://[::1/home",
            "https://[::1]extra/home",
            "https://::1/home",
        ] {
            assert!(
                !validate_safe_redirect(bad_ipv6, &ipv6_allowed),
                "expected invalid/disallowed IPv6 redirect to be rejected: {bad_ipv6}"
            );
        }
    }

    #[test]
    fn test_check_graphql_budget() {
        let limits = GraphQlLimits {
            max_depth: 3,
            max_aliases: 2,
        };

        let ok_query = r#"
            # comment with {{{ and : should be ignored
            query {
                u1: user(id: 1, note: "{not:depth}") {
                    profile { name }
                }
            }
        "#;
        let stats = check_graphql_budget(ok_query, limits).expect("valid query");
        assert_eq!(
            stats,
            GraphQlStats {
                max_depth_seen: 3,
                aliases_seen: 1,
            }
        );

        let too_deep = "{ a { b { c { d } } } }";
        assert_eq!(
            check_graphql_budget(too_deep, limits),
            Err(ProtocolError::GraphQlDepthExceeded { max_depth: 3 })
        );

        let too_deep_input_obj = "{ search(filter: { a: { b: { c: { d: 1 } } } }) { id } }";
        assert_eq!(
            check_graphql_budget(too_deep_input_obj, limits),
            Err(ProtocolError::GraphQlDepthExceeded { max_depth: 3 })
        );

        let bounded_input_obj = "query { user(filter: { a: { b: { c: 1 } } }) { name } }";
        assert_eq!(
            check_graphql_budget(bounded_input_obj, limits),
            Ok(GraphQlStats {
                max_depth_seen: 2,
                aliases_seen: 0,
            })
        );

        let escaped_quote_query = r#"{ user(note: "a\" {{{ : ") { id } }"#;
        assert_eq!(
            check_graphql_budget(escaped_quote_query, limits),
            Ok(GraphQlStats {
                max_depth_seen: 2,
                aliases_seen: 0,
            })
        );

        let escaped_backslash_too_deep = r#"{ user(note: "\\") { a { b { c { d } } } } }"#;
        assert_eq!(
            check_graphql_budget(escaped_backslash_too_deep, limits),
            Err(ProtocolError::GraphQlDepthExceeded { max_depth: 3 })
        );

        let block_string_query = r#"{ post(body: """hello \""" {{{ : }}} world""") { id } }"#;
        assert_eq!(
            check_graphql_budget(block_string_query, limits),
            Ok(GraphQlStats {
                max_depth_seen: 2,
                aliases_seen: 0,
            })
        );

        let too_many_aliases = "{ a: login b: login c: login }";
        assert_eq!(
            check_graphql_budget(too_many_aliases, limits),
            Err(ProtocolError::GraphQlAliasLimitExceeded { max_aliases: 2 })
        );

        for malformed in [
            "{ a { b }",
            "{ user(id: 1 { name } }",
            "{ user(id: 1)) { name } }",
            r#"{ user(name: "unterminated) { id } }"#,
            r#"{ user(bio: """unterminated) { id } }"#,
        ] {
            assert_eq!(
                check_graphql_budget(malformed, limits),
                Err(ProtocolError::GraphQlMalformed),
                "must reject malformed query: {malformed}"
            );
        }
    }

    #[test]
    fn test_idempotent_reservation_guard() {
        let guard = Arc::new(IdempotentReservationGuard::with_max_keys(100, 4));

        assert_eq!(
            guard.reserve("", 10),
            Err(ProtocolError::InvalidReservation)
        );
        assert_eq!(
            guard.reserve("k0", 0),
            Err(ProtocolError::InvalidReservation)
        );

        assert_eq!(
            guard.reserve("order-1", 60),
            Ok(ReservationOutcome::Reserved { remaining: 40 })
        );
        // Replay with same key & amount must not double-deduct
        assert_eq!(
            guard.reserve("order-1", 60),
            Ok(ReservationOutcome::Replayed { remaining: 40 })
        );
        // Reusing key with different amount must fail with conflict
        assert_eq!(
            guard.reserve("order-1", 20),
            Err(ProtocolError::IdempotencyConflict)
        );
        // Overrun must fail cleanly
        assert_eq!(
            guard.reserve("order-2", 50),
            Err(ProtocolError::LimitOverrun)
        );

        // Concurrent single-packet race simulation: only 1 of 4 threads can reserve remaining 40
        let mut handles = Vec::new();
        for idx in 0..4 {
            let g = Arc::clone(&guard);
            handles.push(thread::spawn(move || g.reserve(&format!("race-{idx}"), 40)));
        }
        let mut successes = 0usize;
        for h in handles {
            if matches!(
                h.join().expect("thread should not panic"),
                Ok(ReservationOutcome::Reserved { .. })
            ) {
                successes += 1;
            }
        }
        assert_eq!(successes, 1);
        assert_eq!(guard.remaining(), Ok(0));

        // FIFO max_keys eviction: oldest key is evicted when capacity is exceeded
        let fifo = IdempotentReservationGuard::with_max_keys(100, 2);
        assert_eq!(
            fifo.reserve("k1", 10),
            Ok(ReservationOutcome::Reserved { remaining: 90 })
        );
        assert_eq!(
            fifo.reserve("k2", 10),
            Ok(ReservationOutcome::Reserved { remaining: 80 })
        );
        assert_eq!(
            fifo.reserve("k3", 10),
            Ok(ReservationOutcome::Reserved { remaining: 70 })
        );
        // k2 is still tracked; k1 was evicted so re-submitting it reserves again
        assert_eq!(
            fifo.reserve("k2", 10),
            Ok(ReservationOutcome::Replayed { remaining: 70 })
        );
        assert_eq!(
            fifo.reserve("k1", 10),
            Ok(ReservationOutcome::Reserved { remaining: 60 })
        );

        // max_keys == 0 must clamp to 1
        let clamped = IdempotentReservationGuard::with_max_keys(100, 0);
        assert_eq!(
            clamped.reserve("a", 10),
            Ok(ReservationOutcome::Reserved { remaining: 90 })
        );
        assert_eq!(
            clamped.reserve("a", 10),
            Ok(ReservationOutcome::Replayed { remaining: 90 })
        );
        assert_eq!(
            clamped.reserve("b", 10),
            Ok(ReservationOutcome::Reserved { remaining: 80 })
        );
        assert_eq!(
            clamped.reserve("a", 10),
            Ok(ReservationOutcome::Reserved { remaining: 70 })
        );

        // Default constructor IdempotentReservationGuard::new
        let default_guard = IdempotentReservationGuard::new(50);
        assert_eq!(
            default_guard.reserve("d1", 20),
            Ok(ReservationOutcome::Reserved { remaining: 30 })
        );
        assert_eq!(
            default_guard.reserve("d1", 20),
            Ok(ReservationOutcome::Replayed { remaining: 30 })
        );
        assert_eq!(default_guard.remaining(), Ok(30));
    }

    #[test]
    fn test_parse_bounded_header() {
        let frame = [0u8, 7, 0, 2, b'O', b'K'];
        let (kind, payload) = parse_bounded_header(&frame, 64).expect("valid frame");
        assert_eq!((kind, payload), (7, b"OK".as_slice()));
        // التحقق من الاستعارة الصفرية النسخ مباشرة من شريحة المدخل
        let base = frame.as_ptr() as usize;
        let end = base + frame.len();
        assert!((base..=end).contains(&(payload.as_ptr() as usize)));

        assert_eq!(
            parse_bounded_header(&[0, 7, 0, 2, b'O', b'K', b'E', b'X', b'T', b'R', b'A'], 64),
            Ok((7, b"OK".as_slice()))
        );
        assert_eq!(
            parse_bounded_header(&[0, 9, 0, 0], 64),
            Ok((9, b"".as_slice()))
        );
        assert_eq!(
            parse_bounded_header(&[0, 1], 64),
            Err(DosError::TruncatedHeader)
        );
        assert_eq!(
            parse_bounded_header(&[0, 1, 0, 200, 9], 64),
            Err(DosError::PayloadExceedsLimit)
        );
        assert_eq!(
            parse_bounded_header(&[0, 1, 0, 10, b'A', b'B'], 64),
            Err(DosError::DeclaredLengthOutOfBounds)
        );
    }

    #[test]
    fn test_check_decompression_budget() {
        assert_eq!(
            check_decompression_budget(4096, 32 * 1024, 10 * 1024 * 1024, 100),
            Ok(())
        );
        assert_eq!(
            check_decompression_budget(1024, 50 * 1024 * 1024, 10 * 1024 * 1024, 100),
            Err(DosError::OutputExceedsCap)
        );
        assert_eq!(
            check_decompression_budget(100, 20_000, 10 * 1024 * 1024, 100),
            Err(DosError::RatioExceeded)
        );
        // Exact ratio boundary: 100 * 100 == 10_000 passes, 10_001 must fail (catches truncating integer division)
        assert_eq!(
            check_decompression_budget(100, 10_000, 10 * 1024 * 1024, 100),
            Ok(())
        );
        assert_eq!(
            check_decompression_budget(100, 10_001, 10 * 1024 * 1024, 100),
            Err(DosError::RatioExceeded)
        );
        // Zero compressed bytes must not divide by zero (denom = 1)
        assert_eq!(check_decompression_budget(0, 100, 1024, 100), Ok(()));
        assert_eq!(
            check_decompression_budget(0, 101, 1024, 100),
            Err(DosError::RatioExceeded)
        );
        assert_eq!(
            check_decompression_budget(0, 500, 1024, 100),
            Err(DosError::RatioExceeded)
        );
        // Overflow safety on usize::MAX inputs (must not panic or wrap)
        assert_eq!(
            check_decompression_budget(usize::MAX, 100, 1024, 100),
            Ok(())
        );
        assert_eq!(
            check_decompression_budget(usize::MAX, usize::MAX, usize::MAX, 2),
            Ok(())
        );
    }

    #[test]
    fn test_is_admin_path_patch_bypass() {
        for bypass in [
            "/admin",
            "//ADMIN/users",
            "/admin;v=1/panel",
            "/admin?x=1",
            "/admin%3fx=1",
            "/%3f/../admin",
            "/%23/../admin",
            "/admin%00",
            "/%2561dmin",
            "/%252e%252e/admin",
            r"/admin\users",
            r"/public\..\admin",
            "/public/\0/ok",
            "/public/\r\n/ok",
            "/public/\x7f/ok",
            "/public/../admin",
            "/../../../admin",
            "/%61dmin",
            "/public/%2e%2e/admin;v=1",
            "/public/..;/admin",
            "/public/..%3b/admin",
            "/public/..;jsessionid=abc/admin",
            "/public/%2e%2e%3b/ADMIN/settings",
            "/%",
            "/%ZZ/ok",
            "/%FF",
            "/admin%ZZ",
            "/admin%FF",
        ] {
            assert!(is_admin_path(bypass), "must detect admin bypass: {bypass}");
        }

        for safe in [
            "/",
            "/public/admin",
            "/users/profile",
            "/public/%61lpha/ok",
            "/public/../users/profile",
            "/users/profile?next=/admin",
            "/files;v=1/ok",
        ] {
            assert!(!is_admin_path(safe), "must not flag non-admin path: {safe}");
        }
    }

    #[test]
    fn test_detect_dangling_cname() {
        let active = [
            "docs-prod.s3-website.amazonaws.com",
            "app.azurewebsites.net.",
        ];
        assert!(!detect_dangling_cname(
            "DOCS-PROD.s3-website.amazonaws.com.",
            &active
        ));
        assert!(!detect_dangling_cname("  app.azurewebsites.net  ", &active));
        assert!(detect_dangling_cname(
            "old-campaign.s3-website.amazonaws.com.",
            &active
        ));
        assert!(detect_dangling_cname("", &active));
        assert!(detect_dangling_cname("   ", &active));
        assert!(detect_dangling_cname("...", &active));
    }

    #[test]
    fn test_canonicalize_cache_key() {
        let policy = CacheKeyPolicy {
            allowed_query_params: &["lang", "page"],
            sensitive_prefixes: &["/account", "/api/private"],
            trusted_proxy: false,
        };

        let ok_req = CacheKeyRequest {
            method: "GET",
            scheme: "HTTPS",
            canonical_host: "App.Example.com",
            path: "/docs/rust",
            query: Some("page=2&utm_source=ads&lang=ar"),
            body_len: 0,
            headers: &[("accept-encoding", "gzip")],
        };
        assert_eq!(
            canonicalize_cache_key(&ok_req, &policy).unwrap(),
            "GET https://app.example.com/docs/rust?lang=ar&page=2"
        );

        let head_req = CacheKeyRequest {
            method: "head",
            ..ok_req
        };
        assert_eq!(
            canonicalize_cache_key(&head_req, &policy).unwrap(),
            "HEAD https://app.example.com/docs/rust?lang=ar&page=2"
        );

        // Non-cacheable methods and Fat GET/HEAD must be rejected
        for bad_method in ["POST", "PUT", "DELETE", "OPTIONS"] {
            let req = CacheKeyRequest {
                method: bad_method,
                ..ok_req
            };
            assert_eq!(
                canonicalize_cache_key(&req, &policy),
                Err(ProtocolError::CachePolicyViolation)
            );
        }
        assert_eq!(
            canonicalize_cache_key(
                &CacheKeyRequest {
                    body_len: 16,
                    ..ok_req
                },
                &policy
            ),
            Err(ProtocolError::CachePolicyViolation)
        );

        // All 10 documented unkeyed poison headers (including mixed-case variants) rejected when trusted_proxy == false
        for bad_hdr in [
            ("forwarded", "host=evil.com"),
            ("Forwarded", "host=evil.com"),
            ("x-forwarded-host", "evil.com"),
            ("X-Forwarded-Host", "evil.com"),
            ("x-forwarded-proto", "http"),
            ("X-FoRwArDeD-PrOtO", "http"),
            ("x-forwarded-port", "8080"),
            ("X-Forwarded-Port", "8080"),
            ("x-original-url", "/admin"),
            ("X-Original-URL", "/admin"),
            ("x-rewrite-url", "/admin"),
            ("X-ReWrItE-UrL", "/admin"),
            ("x-forwarded-scheme", "http"),
            ("X-Forwarded-Scheme", "http"),
            ("x-host", "evil.com"),
            ("X-Host", "evil.com"),
            ("x-http-method-override", "POST"),
            ("X-HTTP-Method-Override", "POST"),
            ("x-method-override", "DELETE"),
            ("X-Method-Override", "DELETE"),
        ] {
            let poisoned = CacheKeyRequest {
                headers: &[bad_hdr],
                ..ok_req
            };
            assert_eq!(
                canonicalize_cache_key(&poisoned, &policy),
                Err(ProtocolError::CachePolicyViolation),
                "must reject unkeyed poison header {:?}",
                bad_hdr.0
            );
        }

        // Trusted reverse proxy: proxy headers are allowed without entering the canonical cache key
        let trusted_policy = CacheKeyPolicy {
            trusted_proxy: true,
            ..policy
        };
        let proxied_req = CacheKeyRequest {
            headers: &[
                ("X-Forwarded-Host", "evil.com"),
                ("X-Original-URL", "/admin"),
                ("Forwarded", "host=evil.com;proto=http"),
            ],
            ..ok_req
        };
        assert_eq!(
            canonicalize_cache_key(&proxied_req, &trusted_policy).unwrap(),
            "GET https://app.example.com/docs/rust?lang=ar&page=2"
        );

        // Parameter Cloaking, HPP duplicates, double-encoding, and delimiter collision prevention
        for bad_query in [
            "utm_content=1;callback=evil",
            "lang=ar%3bcallback=evil",
            "lang=ar&lang=en",
            "lang=ar%2526page=2",
        ] {
            let req = CacheKeyRequest {
                query: Some(bad_query),
                ..ok_req
            };
            assert_eq!(
                canonicalize_cache_key(&req, &policy),
                Err(ProtocolError::CachePolicyViolation),
                "must reject query {bad_query}"
            );
        }
        let encoded_delims = canonicalize_cache_key(
            &CacheKeyRequest {
                query: Some("lang=ar%26page%3d2"),
                ..ok_req
            },
            &policy,
        )
        .unwrap();
        let separate_params = canonicalize_cache_key(
            &CacheKeyRequest {
                query: Some("lang=ar&page=2"),
                ..ok_req
            },
            &policy,
        )
        .unwrap();
        assert_eq!(
            encoded_delims,
            "GET https://app.example.com/docs/rust?lang=ar%26page%3D2"
        );
        assert_ne!(encoded_delims, separate_params);

        // Web Cache Deception & path confusion
        for bad_path in [
            "/account/settings/nonexistent.css",
            "/account/settings/x.css%20",
            "/account%20/x.css",
            "/account%20.css",
            "/account /x.css",
            "/account/profile%2fstatic.js",
            "/account/settings;v=1.png",
            "/account.css",
            "/account.js",
            "/account;v=1.png",
            "/%61ccount/settings/x.css",
            "/static/..;/account/settings/x.css",
            "/docs/%252e%252e/secret",
        ] {
            let req = CacheKeyRequest {
                path: bad_path,
                query: None,
                ..ok_req
            };
            assert_eq!(
                canonicalize_cache_key(&req, &policy),
                Err(ProtocolError::CachePolicyViolation),
                "must reject deception/unsafe path {bad_path}"
            );
        }

        // Segment-boundary prefix check: sibling paths like /accountant/logo.css and /account-public/logo.css are NOT under /account
        for sibling_path in ["/accountant/logo.css", "/account-public/logo.css"] {
            assert_eq!(
                canonicalize_cache_key(
                    &CacheKeyRequest {
                        path: sibling_path,
                        query: None,
                        ..ok_req
                    },
                    &policy
                )
                .unwrap(),
                format!("GET https://app.example.com{sibling_path}")
            );
        }

        // Encoded slash (%2F) must stay distinct from literal '/'
        let enc_slash = canonicalize_cache_key(
            &CacheKeyRequest {
                path: "/files/a%2fb",
                query: None,
                ..ok_req
            },
            &policy,
        )
        .unwrap();
        let lit_slash = canonicalize_cache_key(
            &CacheKeyRequest {
                path: "/files/a/b",
                query: None,
                ..ok_req
            },
            &policy,
        )
        .unwrap();
        assert_eq!(enc_slash, "GET https://app.example.com/files/a%2Fb");
        assert_ne!(enc_slash, lit_slash);

        // Percent-encoded spaces in allowed query parameters remain accepted
        let spaced_query = canonicalize_cache_key(
            &CacheKeyRequest {
                query: Some("lang=en%20US"),
                ..ok_req
            },
            &policy,
        )
        .unwrap();
        assert_eq!(
            spaced_query,
            "GET https://app.example.com/docs/rust?lang=en%20US"
        );
    }

    #[test]
    fn test_validate_cache_response_headers() {
        // Valid authenticated responses
        assert!(
            validate_cache_response_headers(true, Some("no-store, private"), None, &[]).is_ok()
        );
        assert!(
            validate_cache_response_headers(
                true,
                Some(r#"no-store, private, x-note="a\"b, c""#),
                None,
                &[]
            )
            .is_ok()
        );
        assert!(
            validate_cache_response_headers(
                true,
                Some("NO-STORE,\tPRIVATE, x-note=\"a\tb\""),
                Some("Accept-Encoding, Accept-Language"),
                &[]
            )
            .is_ok()
        );

        // Invalid authenticated Cache-Control (missing, smuggled, field-qualified, conflicting, malformed)
        assert_eq!(
            validate_cache_response_headers(true, None, None, &[]),
            Err(ProtocolError::CachePolicyViolation)
        );
        for bad_auth_cc in [
            "",
            "   \t  ",
            "no-store",
            "private",
            "public, max-age=300",
            "no-store, private, s-maxage=3600",
            "no-store, private, s-maxage",
            "no-store, private, max-age=60",
            "no-store, private, public",
            // RFC 9111 §5.2 quoted-string smuggling
            r#"no-cache="X-Foo, no-store, private, X-Bar""#,
            // RFC 9111 §5.2.2.7 field-qualified private (alone & duplicated)
            r#"no-store, private="Set-Cookie""#,
            r#"no-store, private, private="Set-Cookie""#,
            // RFC 9111 §5.2.2.5 parameterized no-store
            "no-store=1, private",
            "no-store, no-store=1, private",
            // Escaped backslash before closing quote exposes max-age=0
            r#"no-store, private, x-note="a\\", max-age=0"#,
            // Malformed syntax & control bytes
            r#"no-store, private, x-note="unclosed"#,
            r#"no-store, private, x-note="dangling\"#,
            r#"no-store, private, x-note="ok"garbage"#,
            "no-store, private\r\n",
            "no-store, private, x-note=\"a\x00b\"",
            "no-store, private, x-ext =1",
            "no-store, private, x-ext=",
            "no-store, , private",
            ", no-store, private",
            "no-store, private,",
        ] {
            assert_eq!(
                validate_cache_response_headers(true, Some(bad_auth_cc), None, &[]),
                Err(ProtocolError::CachePolicyViolation),
                "expected authenticated Cache-Control rejection for {bad_auth_cc:?}"
            );
        }

        // Unauthenticated cacheable responses & Vary enforcement
        assert!(
            validate_cache_response_headers(
                false,
                Some("public, max-age=60"),
                Some(" \tAccept-Encoding\t , Accept-Language "),
                &["Accept-Encoding", "Accept-Language"]
            )
            .is_ok()
        );
        assert!(
            validate_cache_response_headers(false, Some("public, max-age=60"), Some("*"), &[])
                .is_ok()
        );
        // RFC 9110 §12.5.5 & RFC 9111 §4.1: Vary: * satisfies all influencing headers
        assert!(
            validate_cache_response_headers(
                false,
                Some("public, max-age=60"),
                Some("*"),
                &["Accept-Encoding", "Accept-Language"]
            )
            .is_ok()
        );
        assert!(
            validate_cache_response_headers(
                false,
                Some("public, max-age=60"),
                Some("*, Accept-Encoding"),
                &["Accept-Encoding", "X-Custom-Lang"]
            )
            .is_ok()
        );
        assert_eq!(
            validate_cache_response_headers(
                false,
                Some("public, max-age=60"),
                None,
                &["Accept-Encoding"]
            ),
            Err(ProtocolError::CachePolicyViolation)
        );
        assert_eq!(
            validate_cache_response_headers(
                false,
                Some("public, max-age=60"),
                Some("Accept-Encoding"),
                &["X-Custom-Lang"]
            ),
            Err(ProtocolError::CachePolicyViolation)
        );
        assert_eq!(
            validate_cache_response_headers(
                false,
                Some(r#"public, x-bad="unclosed"#),
                Some("Accept-Encoding"),
                &["Accept-Encoding"]
            ),
            Err(ProtocolError::CachePolicyViolation)
        );

        // RFC 9110 §12.5.5 Vary validation (rejected for both unauthenticated and authenticated)
        for bad_vary in [
            "Accept-Language\r\n",
            "Accept-Language, bad\x00header",
            "",
            " \t ",
            ", Accept-Encoding",
            "Accept-Encoding,",
            "Accept-Encoding, , Accept-Language",
            "Accept-Encoding Accept-Language",
            "Accept:Encoding",
            "Accept-Encoding;q=1",
            "Accept-Encoding\u{00A0}",
            "*, ",
            "*, Bad\r\nHeader",
        ] {
            assert_eq!(
                validate_cache_response_headers(
                    false,
                    Some("public, max-age=60"),
                    Some(bad_vary),
                    &[]
                ),
                Err(ProtocolError::CachePolicyViolation),
                "expected unauthenticated Vary rejection for {bad_vary:?}"
            );
            assert_eq!(
                validate_cache_response_headers(
                    false,
                    Some("public, max-age=60"),
                    Some(bad_vary),
                    &["Accept-Encoding"]
                ),
                Err(ProtocolError::CachePolicyViolation),
                "expected unauthenticated Vary rejection with influencing headers for {bad_vary:?}"
            );
            assert_eq!(
                validate_cache_response_headers(
                    true,
                    Some("no-store, private"),
                    Some(bad_vary),
                    &[]
                ),
                Err(ProtocolError::CachePolicyViolation),
                "expected authenticated Vary rejection for {bad_vary:?}"
            );
        }
    }
}
