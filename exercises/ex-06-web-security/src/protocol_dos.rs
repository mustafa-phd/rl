//! # وحدة البروتوكولات و GraphQL والتزامن وحماية DoS وتجاوز الترقيعات (الدروس 6.5 و 6.5ب و 6.5ج و 6.6)
//!
//! تغطي هذه الوحدة 8 ثوابت أمنية أساسية بصفر تبعيات خارجية (`std` فقط):
//! 1. **حارس SSRF (`is_safe_ssrf_ip`):** منع الشبكات الخاصة و `169.254.169.254` و IPv4-mapped IPv6 و SIIT.
//! 2. **حارس Open Redirect (`validate_safe_redirect`):** صدّ `//evil.com` و `/\evil.com` والترميز النسبي المزدوج.
//! 3. **ميزانية GraphQL (`GraphQlLimits`, `GraphQlStats`, `check_graphql_budget`):** سقف العمق والأسماء المستعارة.
//! 4. **حارس الحجز المتكافئ (`IdempotentReservationGuard`):** منع سباقات التزامن و Limit Overrun.
//! 5. **محلّل الترويسات المحدود بلا `panic!` (`parse_bounded_header`):** منع Unauthenticated API Crash.
//! 6. **حارس قنابل فك الضغط (`check_decompression_budget`):** سقف الحجم المطلق ونسبة التضخّم.
//! 7. **تطبيع المسار ضد Patch Bypass (`is_admin_path`):** تجريد معاملات `;` قبل تطبيع `.`/`..` لصدّ `/public/..;/admin` و `/public/..%3b/admin`.
//! 8. **كشف سجلات CNAME المعلّقة (`detect_dangling_cname`):** منع Subdomain Takeover.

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
///     و `::ffff:93.184.216.34`) عبر `v6.to_ipv4_mapped()` وطبّق عليها قواعد IPv4
///     (تُرفض العناوين الخاصة/المحجوزة وتُقبل العامة مثل `::ffff:93.184.216.34`).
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
        "ارفض نطاقات IPv4 غير العامة (بما فيها التوثيق و IETF والقياس المرجعي والمحجوز 240/4)، وافحص v6.to_ipv4_mapped()، وطبّق قائمة السماح 2000::/3 مع استثناء النطاقات المحجوزة"
    )
}

// ============================================================================
// التمرين 2 (درس 6.5ج): حارس Open Redirect
// ============================================================================

/// تحقق من أن هدف إعادة التوجيه مسار نسبي آمن أو رابط `https://` لمضيف في قائمة السماح.
///
/// القواعد المطلوبة:
/// - ارفض (`false`) الهدف الفارغ، أو المحتوي على أحرف تحكم/مسافات، أو المحتوي على `\`.
/// - **لماذا نرفض `%5c` و `%5C` و `%2f`؟** وفق معيار **WHATWG URL Standard** تطبّع المتصفحات
///   الشرطة المائلة العكسية `\` إلى `/` في مخططات الويب الخاصة (`http`/`https`)، فإذا فكّ وكيل
///   أو إطار عمل الترميز لاحقًا يتحول `/%5cevil.com` إلى `/\evil.com` ثم `//evil.com` (إعادة توجيه مفتوحة!).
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
    todo!(
        "اقبل المسارات النسبية الآمنة أو مضيفي https المسموحين وارفض //evil.com و /\\evil.com و /%5cevil.com والترميز المزدوج و javascript:"
    )
}

// ============================================================================
// التمرين 3 (درس 6.5ج): ميزانية استعلامات GraphQL (العمق والأسماء المستعارة)
// ============================================================================

/// أخطاء بروتوكول GraphQL والحجز المتكافئ.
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
    todo!("افحص عمق التحديدات وكائنات الإدخال وعدد الأسماء المستعارة مع تجاهل النصوص والتعليقات")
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
        todo!("أنشئ IdempotentReservationGuard عبر with_max_keys(initial_balance, 10_000)")
    }

    /// ينشئ حارسًا برصيد أولي وسقف صريح (`max_keys.max(1)`) لعدد المفاتيح المخزَّنة.
    pub fn with_max_keys(_initial_balance: u64, _max_keys: usize) -> Self {
        todo!("هيّئ Mutex<GuardState> بالرصيد الأولي وسقف المفاتيح")
    }

    /// يحجز مبلغًا بشكل ذرّي مع ضمان التكافؤ ومنع الخصم المزدوج وتجاوز الحد.
    pub fn reserve(
        &self,
        _idempotency_key: &str,
        _amount: u64,
    ) -> Result<ReservationOutcome, ProtocolError> {
        todo!("تحقق من المفتاح والمبلغ ونفّذ الحجز أو الإعادة تحت قفل Mutex")
    }

    /// يعيد الرصيد المتبقي الحالي.
    pub fn remaining(&self) -> Result<u64, ProtocolError> {
        todo!("اقرأ الرصيد المتبقي من داخل Mutex")
    }
}

// ============================================================================
// التمرين 5 (درس 6.6): محلّل ترويسات محدود بلا panic! (No-Panic Parsing)
// ============================================================================

/// أخطاء حماية التوافر و DoS في الدرس 6.6.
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
    /// نسبة التضخّم تتجاوز `max_ratio` (وفق ضرب آمن من الفيض: `output_bytes > compressed_bytes.max(1).saturating_mul(max_ratio)` أو ضرب `u128`).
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
/// دون أي `unwrap()` أو فهرسة مباشرة تسبّب `panic!` (`Unauthenticated API Crash`).
///
/// القواعد المطلوبة:
/// - افصل أول 4 بايتات عبر `raw.split_at_checked(4)`؛ عند الفشل أعد `Err(DosError::TruncatedHeader)`.
/// - اقرأ `kind` و `declared_len` بـ `u16::from_be_bytes`.
/// - إذا كان `declared_len > max_payload` أعد `Err(DosError::PayloadExceedsLimit)`.
/// - اقتطع الحمولة عبر `body.get(..declared_len)`؛ عند الفشل أعد `Err(DosError::DeclaredLengthOutOfBounds)`.
/// - أعد `Ok((kind, payload))`.
pub fn parse_bounded_header(_raw: &[u8], _max_payload: usize) -> Result<(u16, &[u8]), DosError> {
    todo!("استخدم split_at_checked و get(..declared_len) لتحليل الحزمة بلا أي panic!")
}

// ============================================================================
// التمرين 6 (درس 6.6): حارس قنابل فك الضغط (Zip / Gzip Bomb Guard)
// ============================================================================

/// يفرض سقفًا مطلقًا لحجم المخرجات المفكوك ضغطها وسقفًا لنسبة التضخّم لمنع `Zip/Gzip Bombs`.
///
/// القواعد المطلوبة:
/// - إذا كان `output_bytes > max_output` أعد `Err(DosError::OutputExceedsCap)`.
/// - احسب `denom = compressed_bytes.max(1)` (لتفادي القسمة على صفر أو اعتبار `0` نسبة صفرية).
/// - تحقّق من نسبة التضخّم عبر **ضرب آمن من الفيض** بدلًا من القسمة الصحيحة الباترة:
///   إذا كان `output_bytes > denom.saturating_mul(max_ratio)` (أو مقارنة `(output_bytes as u128) > (denom as u128) * (max_ratio as u128)`)
///   أعد `Err(DosError::RatioExceeded)`.
///   *(لماذا لا نستخدم `output_bytes / denom > max_ratio`؟ لأن القسمة الصحيحة تبتر الباقي فتقبل خطأً مثلًا `10_001 / 100 == 100` رغم تجاوز النسبة `100`!)*
/// - خلاف ذلك أعد `Ok(())`.
pub fn check_decompression_budget(
    _compressed_bytes: usize,
    _output_bytes: usize,
    _max_output: usize,
    _max_ratio: usize,
) -> Result<(), DosError> {
    todo!(
        "تحقق من السقف المطلق max_output ونسبة التضخم عبر ضرب آمن من الفيض (saturating_mul أو u128)"
    )
}

// ============================================================================
// التمرين 7 (درس 6.6): تطبيع المسار ضد Patch Bypass (بما فيها ; قبل ..)
// ============================================================================

/// يكتشف ما إذا كان المسار المطبَّع يستهدف نطاق `/admin` مع إغلاق متجهات `Patch Bypass`
/// وفق سياسة **الفشل المغلق (`Fail-Closed`)**.
///
/// القواعد المطلوبة (الترتيب حاسم أمنيًا!):
/// 1. أزل الاستعلام والمقطع اللاحق (`raw_path.split(['?', '#']).next().unwrap_or("")`).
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
/// 6. قسّم المسار المفكّك على كلٍّ من `'/'` و `'\\'` (`decoded.split(['/', '\\'])` لصدّ
///    `/admin\users` و `/public\..\admin`)، ولكل مقطع:
///    - **أولًا: جرّد معاملات المسار (`;...`) عبر `seg.split(';').next().unwrap_or("")`**
///      **قبل** تطبيع مقاطع النقاط `.` و `..`!
///      *(لماذا؟ لأن `/public/..;/admin` و `/public/..%3b/admin` تتحولان بعد تجريد `;`
///      إلى `..` فتسحب `public` من المكدّس وتكشف أن المقطع الجذري هو `admin`!)*
///    - ثانيًا: طبّع المقاطع عبر مكدّس `Vec<&str>`:
///      تجاهل `""` و `"."`، واسحب العنصر الأخير عند `".."` (`stack.pop()` دون `panic!`)،
///      وادفع أي مقطع آخر.
/// 7. أعد `true` إذا كان أول مقطع في المكدّس مطابقًا لـ `"admin"` دون حساسية لحالة الأحرف.
pub fn is_admin_path(_raw_path: &str) -> bool {
    todo!(
        "طبّق فشلًا مغلقًا (true) على أحرف التحكم الخام والترميز %XX المشوّه (% المبتور أو غير الست عشري %ZZ أو UTF-8 غير الصالح %FF) أو متعدد الطبقات و ?/#/التحكم المفكّكة، وقسّم على / و \\، وجرّد معاملات ; قبل تطبيع . و .. ثم قارن أول مقطع بـ admin"
    )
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
    todo!("طبّع أسماء DNS وتحقق مما إذا كان cname_target غائبًا عن active_cloud_resources")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;
    use std::sync::Arc;
    use std::thread;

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
        assert_eq!(
            parse_bounded_header(&[0, 7, 0, 2, b'O', b'K'], 64),
            Ok((7, b"OK".as_slice()))
        );
        assert_eq!(
            parse_bounded_header(&[0, 7, 0, 2, b'O', b'K', b'E', b'X', b'T', b'R', b'A'], 64),
            Ok((7, b"OK".as_slice()))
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

        for safe in ["/", "/public/admin", "/users/profile"] {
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
    }
}
