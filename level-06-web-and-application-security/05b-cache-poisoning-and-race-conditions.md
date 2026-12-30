# 6.5ب هجمات الذاكرة المخبأة وشروط السباق والتكافؤ ومنطق الأعمال (`Web Cache Poisoning`, `Race Conditions` & `Business Logic`)

تستغل هجمات الذاكرة المخبأة وشروط السباق ومنطق الأعمال ثلاث ثغرات بنيوية لا يوقفها جدار حماية سطحي: **تفاوت التفسير بين شبكة توصيل المحتوى (`CDN`) والخادم (`Cache Poisoning/Deception`)**، و**نوافذ التزامن وفجوة زمن الفحص مقابل زمن الاستخدام (`TOCTOU` و`Single-Packet Attack`)**، و**خرق ثوابت منطق الأعمال (`Workflow`/`Pricing`/`Coupon Stacking`)**.

**خريطة الدرس:** مختبر تسميم الذاكرة المخبأة في `Axum` ← بوابة الدخول و`Fat GET` ← حماية المسارات ضد `Web Cache Deception` بعد فك الترميز وتطبيع المقاطع ← تطبيع الاستعلامات مع الحفاظ على العربية و`UTF-8` بلا ترميز مزدوج ← شروط السباق عبر المقارنة والتبديل الذرّي (`CAS`) في `AtomicU64` ← مفاتيح التكافؤ (`Idempotency Keys`) ← آلة الحالة `Typestate` ← حماية الأسعار والقسائم ← ملحق التحصين المتقدّم.

> **حدود الملكية:** يُكمِّل هذا الدرس [6.5: تزوير الطلبات من جهة الخادم (`SSRF`) وتهريب طلبات `HTTP`](05-protocol-ssrf-and-request-smuggling.md)؛ بينما تغطّي هجمات التوجيه و`Webhooks` و`GraphQL` [6.5ج](05c-routing-webhooks-and-graphql-security.md).

- **التطبيق المرجعي:** راجع تطبيع الذاكرة المخبأة وتحليل `Cache-Control` وفق `RFC 9111 §5.2` في [`src/protocol/cache.rs`](../examples/level-06-web-security/src/protocol/cache.rs) و`AtomicQuotaGuard` في [`src/protocol/concurrency.rs`](../examples/level-06-web-security/src/protocol/concurrency.rs).
- **مختبر البداية (`Starter Lab`):** طبّق `canonicalize_cache_key` و`validate_cache_response_headers` في [`src/protocol_dos/parsing_cache.rs`](../exercises/ex-06-web-security/src/protocol_dos/parsing_cache.rs) و`IdempotentReservationGuard` في [`src/protocol_dos/ssrf_graphql.rs`](../exercises/ex-06-web-security/src/protocol_dos/ssrf_graphql.rs).

## 0. الهجوم أولًا: تسميم استجابة مخبأة وتوزيعها على الضحايا في `Axum`

**المشكلة:** كيف يمنع خادم `Axum` مهاجمًا من حقن ترويسة غير مفهرَسة (`X-Forwarded-Host`) فيخزّنها الـ `CDN` ويقدّم شيفرة `JavaScript` خبيثة لكل مستخدم يطلب الصفحة نفسها لاحقًا؟

**التشبيه:** عكس `X-Forwarded-Host` دون إدراجها في مفتاح التخزين المؤقت يشبه كتابة رابط يمليه زائر غريب على لوحة الإعلانات العامة؛ **حدّ التشبيه** أن رفض الترويسات المسمّمة وإرسال `Cache-Control: no-store, private` يحمي الخادم، لكن يجب أيضًا ضبط قواعد الـ `CDN` لتلتزم بها.

### الخادم المصاب (`Vulnerable Server`)

يعكس المعالج التالي ترويسة `X-Forwarded-Host` داخل وسم `<script>` ويعيد صفحة الحساب دون ترويسة `Cache-Control: no-store, private`:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, http::HeaderMap, routing::get};
async fn vulnerable_account_page(headers: HeaderMap) -> String {
    let asset_host = headers
        .get("x-forwarded-host")
        .and_then(|val| val.to_str().ok())
        .unwrap_or("cdn.example.com");
    format!("<script src='https://{asset_host}/steal.js'></script><p>Account: sara@example.com</p>")
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/account", get(vulnerable_account_page));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

يرسل المهاجم طلبًا واحدًا بترويسة `X-Forwarded-Host: evil.com`، فيحفظ الـ `CDN` الاستجابة المسمّمة ويسلّمها للمستخدم التالي (الضحية):

```bash
curl -i -H "X-Forwarded-Host: evil.com" http://127.0.0.1:3000/account
# HTTP/1.1 200 OK
# <script src='https://evil.com/steal.js'></script><p>Account: sara@example.com</p>
```

### الإصلاح المعماري في `Axum`

نغلق التسميم وخداع التخزين معًا برفض ترويسات التوجيه غير المفهرَسة (`400 Bad Request`)، وعدم عكس أي مضيف قادم من العميل، وختم الاستجابة الخاصة بـ **`Cache-Control: no-store, private`** عبر `HeaderValue::from_static` دون أي `.parse().unwrap()` قابل للهلع في وقت التشغيل:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, http::{HeaderMap, HeaderValue, StatusCode, header}, routing::get};
async fn safe_account_page(headers: HeaderMap) -> Result<(HeaderMap, &'static str), StatusCode> {
    if headers.contains_key("x-forwarded-host") || headers.contains_key("x-original-url") {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut response_headers = HeaderMap::new();
    response_headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store, private"));
    Ok((response_headers, "<p>Account: sara@example.com</p>"))
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/account", get(safe_account_page));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

الآن يُرفَض الطلب الخبيث بـ `400 Bad Request`، بينما يُختَم الطلب النظيف بـ `cache-control: no-store, private`:

```bash
# 1) نفس محاولة تسميم الذاكرة المخبأة تُرفَض الآن:
curl -i -H "X-Forwarded-Host: evil.com" http://127.0.0.1:3000/account
# HTTP/1.1 400 Bad Request
# 2) طلب نظيف يحصل على ترويسة منع التخزين الصارمة:
curl -i http://127.0.0.1:3000/account
# HTTP/1.1 200 OK
# cache-control: no-store, private
# <p>Account: sara@example.com</p>
```

## 1. بوابة الدخول ضد `Web Cache Poisoning` و`Fat GET`

**لماذا ينجح `Fat GET`؟** بعض الخوادم تقرأ جسم طلب `GET` وتعدّل الاستجابة بناءً عليه بينما يتجاهل الـ `CDN` الجسم في مفتاح التخزين المؤقت. لذلك نرفض قبل بناء مفتاح التخزين أي طريقة غير `GET`/`HEAD`، وأي جسم غير فارغ (`body_len > 0`)، وأي ترويسة توجيه غير مفهرَسة:

```rust
#[derive(Debug, PartialEq, Eq)]
enum CacheEntryError {
    NonCacheableMethod,
    FatBody,
    UnkeyedHeader,
}
fn check_cache_entry(
    method: &str, body_len: usize, headers: &[(&str, &str)],
) -> Result<(), CacheEntryError> {
    if !matches!(method.to_ascii_uppercase().as_str(), "GET" | "HEAD") {
        return Err(CacheEntryError::NonCacheableMethod);
    }
    if body_len != 0 {
        return Err(CacheEntryError::FatBody);
    }
    let has_unkeyed = headers.iter().any(|&(name, _)| {
        matches!(
            name.to_ascii_lowercase().as_str(),
            "forwarded" | "x-forwarded-host" | "x-original-url" | "x-host"
        )
    });
    if has_unkeyed {
        return Err(CacheEntryError::UnkeyedHeader);
    }
    Ok(())
}
assert!(check_cache_entry("GET", 0, &[]).is_ok());
assert!(check_cache_entry("GET", 12, &[]).is_err());
assert!(check_cache_entry("GET", 0, &[("X-Forwarded-Host", "evil.com")]).is_err());
```

بإغلاق طلبات `Fat GET` والترويسات غير المفهرَسة عند بوابة الدخول، نمنع المهاجم من التأثير في جسم الاستجابة المخبأة خارج مفتاح التخزين المؤقت.

## مثال عملي

### 2. فك الترميز المفرد (`percent_decode_once`) ومنع تجاوز حماية المسارات (`Web Cache Deception`)

**لماذا يُخدَع الفحص السطحي لخداع الذاكرة المخبأة؟**

في هجوم **`Web Cache Deception`** يطلب المهاجم مسارًا مثل `/account/x%2ecss` أو `/account/%2e%2e/admin.css` أو `/account;x.css` أو `/account/x.css%20`. إذا فحصتَ امتداد `.css` أو البادئة `/account` على النص الخام قبل فكّ الترميز وتطبيع `.` و`..`، فستتسلل الحمولة لأن الـ `CDN` يرى امتدادًا ثابتًا بينما يتجاهل الخادم ما بعد `;` أو يقصّ المسافة الطرفية.

وهناك فخّ ثانٍ في Rust: استدعاء `u8::from_str_radix(pair, 16)` مباشرةً يقبل `%+a` ويحوّله إلى `\n`! لذا نتحقق من `is_ascii_hexdigit()` للخانتين، ونرفض على المسار الخام والمفكّك محارف التحكم (`<= 0x20` و`0x7f`) والمسافات و`\` و`?` و`#` و`;` مطابقةً لـ [`protocol/cache/path.rs`](../examples/level-06-web-security/src/protocol/cache/path.rs)، ثم نعيد `(decoded, changed)` لكشف `%252e`.

في الحارس الموحّد التالي نرفض البايتات المحظورة خامًا وبعد الفك، ثم نطبّع مقاطع `.` و`..` **قبل** فحص البادئات المحمية وامتدادات الملفات الثابتة:

أولًا، نطبّق فكّ الترميز المفرد الصارم `percent_decode_once` الذي يرفض `is_ascii_hexdigit()` غير الصالح (مثل `%+a`) ويعيد `(decoded, changed)` لكشف الترميز المزدوج:

```rust
#[derive(Debug, PartialEq, Eq)]
enum DecodeError {
    TruncatedEncoding,
    InvalidHex,
    InvalidUtf8,
}

fn percent_decode_once(input: &str) -> Result<(String, bool), DecodeError> {
    let mut output = Vec::with_capacity(input.len());
    let mut changed = false;
    let mut bytes = input.as_bytes().iter();
    while let Some(&byte) = bytes.next() {
        if byte == b'%' {
            let hi = *bytes.next().ok_or(DecodeError::TruncatedEncoding)?;
            let lo = *bytes.next().ok_or(DecodeError::TruncatedEncoding)?;
            if !hi.is_ascii_hexdigit() || !lo.is_ascii_hexdigit() {
                return Err(DecodeError::InvalidHex);
            }
            let pair = [hi, lo];
            let hex = std::str::from_utf8(&pair).map_err(|_| DecodeError::InvalidHex)?;
            output.push(u8::from_str_radix(hex, 16).map_err(|_| DecodeError::InvalidHex)?);
            changed = true;
        } else {
            output.push(byte);
        }
    }
    let decoded = String::from_utf8(output).map_err(|_| DecodeError::InvalidUtf8)?;
    Ok((decoded, changed))
}

assert_eq!(percent_decode_once("/account/x%2ecss"), Ok(("/account/x.css".into(), true)));
assert_eq!(percent_decode_once("/account/%+a"), Err(DecodeError::InvalidHex));
```

ثانيًا، نطبّع مقاطع المسار ونحظر البايتات الخطرة والتنقل `..` **قبل** فحص البادئات المحمية وامتدادات الملفات الثابتة:
- تُرفض البايتات `<= 0x20` و`0x7f` و`\` و`#` و`?` و`;` لأنها تُستغل في تفريق تفسير الخادم والوكيل.
- يُقارن المسار بعد التطبيع مع كل بادئة محمية بدقة حدود المقطع (`lower == norm || starts_with("{norm}/")`).

```rust
#[derive(Debug, PartialEq, Eq)]
enum PathGuardError {
    ForbiddenByte,
    InvalidPathPrefix,
    DotTraversal,
    CacheDeception,
}

fn is_forbidden_byte(byte: u8) -> bool {
    byte <= 0x20 || byte == 0x7f || matches!(byte, b'\\' | b'#' | b'?' | b';')
}

fn guard_decoded_path(
    decoded_path: &str,
    protected_prefixes: &[&str],
) -> Result<String, PathGuardError> {
    if !decoded_path.starts_with('/') {
        return Err(PathGuardError::InvalidPathPrefix);
    }
    if decoded_path.bytes().any(is_forbidden_byte) {
        return Err(PathGuardError::ForbiddenByte);
    }
    let mut segments = Vec::new();
    for segment in decoded_path.split('/') {
        match segment {
            "" | "." => continue,
            ".." => return Err(PathGuardError::DotTraversal),
            clean => segments.push(clean),
        }
    }
    let canonical = format!("/{}", segments.join("/"));
    let lower = canonical.to_ascii_lowercase();
    let static_exts = [".css", ".js", ".png", ".ico", ".svg", ".woff2"];
    let looks_static = static_exts.iter().any(|ext| lower.ends_with(ext));
    let under_protected = protected_prefixes.iter().any(|prefix| {
        let norm = prefix.trim_end_matches('/').to_ascii_lowercase();
        lower == norm || lower.starts_with(&format!("{norm}/"))
    });
    if under_protected && looks_static {
        return Err(PathGuardError::CacheDeception);
    }
    Ok(canonical)
}

assert_eq!(
    guard_decoded_path("/account/x.css", &["/account"]),
    Err(PathGuardError::CacheDeception),
);
assert_eq!(
    guard_decoded_path("/accountant/logo.css", &["/account"]).as_deref(),
    Ok("/accountant/logo.css"),
);
```

يجمع التنفيذ الكامل أدناه بين فكّ الترميز الصارم وحظر الترميز المزدوج وتطبيع المسار داخل `check_cache_deception`:
- يضمن الفحص الموحّد رفض الحمولات المزدوجة مثل `%252e%252e` قبل الوصول إلى طبقة التوجيه.
- تُختبر هذه الشيفرة المجمّعة مباشرةً ضمن حزمة أمثلة المستوى السادس.

<details>
<summary>الكود المجمّع الكامل لحارس خداع الذاكرة المخبأة `check_cache_deception`</summary>

```rust
#[derive(Debug, PartialEq, Eq)]
enum CachePathError {
    TruncatedEncoding, InvalidHex, InvalidUtf8,
    ForbiddenByte, InvalidPathPrefix, DotTraversal, DoubleEncoding, CacheDeception,
}
fn is_forbidden_cache_path_byte(byte: u8) -> bool {
    byte <= 0x20 || byte == 0x7f || matches!(byte, b'\\' | b'#' | b'?' | b';')
}
fn percent_decode_once(input: &str) -> Result<(String, bool), CachePathError> {
    let mut output = Vec::with_capacity(input.len());
    let mut changed = false;
    let mut bytes = input.as_bytes().iter();
    while let Some(&byte) = bytes.next() {
        if byte == b'%' {
            let hi = *bytes.next().ok_or(CachePathError::TruncatedEncoding)?;
            let lo = *bytes.next().ok_or(CachePathError::TruncatedEncoding)?;
            if !hi.is_ascii_hexdigit() || !lo.is_ascii_hexdigit() {
                return Err(CachePathError::InvalidHex);
            }
            let pair = [hi, lo];
            let hex = std::str::from_utf8(&pair).map_err(|_| CachePathError::InvalidHex)?;
            output.push(u8::from_str_radix(hex, 16).map_err(|_| CachePathError::InvalidHex)?);
            changed = true;
        } else {
            output.push(byte);
        }
    }
    let decoded = String::from_utf8(output).map_err(|_| CachePathError::InvalidUtf8)?;
    Ok((decoded, changed))
}
fn canonicalize_path_segments(decoded_path: &str) -> Result<String, CachePathError> {
    if !decoded_path.starts_with('/') {
        return Err(CachePathError::InvalidPathPrefix);
    }
    if decoded_path.bytes().any(is_forbidden_cache_path_byte) {
        return Err(CachePathError::ForbiddenByte);
    }
    let mut segments: Vec<&str> = Vec::new();
    for segment in decoded_path.split('/') {
        match segment {
            "" | "." => continue,
            ".." => return Err(CachePathError::DotTraversal),
            clean => segments.push(clean),
        }
    }
    Ok(format!("/{}", segments.join("/")))
}
fn check_cache_deception(
    raw_path: &str, protected_prefixes: &[&str],
) -> Result<String, CachePathError> {
    if raw_path.bytes().any(is_forbidden_cache_path_byte) {
        return Err(CachePathError::ForbiddenByte);
    }
    let (decoded_once, _) = percent_decode_once(raw_path)?;
    if decoded_once.contains('%') && percent_decode_once(&decoded_once)?.1 {
        return Err(CachePathError::DoubleEncoding);
    }
    let canonical_path = canonicalize_path_segments(&decoded_once)?;
    let lower_path = canonical_path.to_ascii_lowercase();
    let static_exts = [".css", ".js", ".png", ".ico", ".svg", ".woff2"];
    let looks_static = static_exts.iter().any(|ext| lower_path.ends_with(ext));
    let under_protected = protected_prefixes.iter().any(|prefix| {
        let norm = prefix.trim_end_matches('/').to_ascii_lowercase();
        lower_path == norm || lower_path.starts_with(&format!("{norm}/"))
    });
    if under_protected && looks_static {
        return Err(CachePathError::CacheDeception);
    }
    Ok(canonical_path)
}
let protected = ["/account", "/admin"];
for bad in [
    "/account/x%2ecss", "/account;x.css", "/account/x.css%20", "/account/x.css;v=1",
    "/account/%2e%2e/admin", "/account/%2e%2e/admin.css",
    "/account/%252e%252e/x.css", "/account/%+a",
] {
    assert!(check_cache_deception(bad, &protected).is_err());
}
let ok_path = check_cache_deception("/accountant/logo.css", &protected);
assert_eq!(ok_path.as_deref(), Ok("/accountant/logo.css"));
```

</details>

بحظر البايتات الخطرة (`<= 0x20` و`0x7f` و`\` و`?` و`#` و`;`) قبل فكّ الترميز وبعده ثم تطبيع المقاطع **قبل** فحص البادئة والامتداد، تُرفَض حمولات الفواصل والمسافات (`/account;x.css` و`/account/x.css%20` و`/account/x.css;v=1`) وكذلك `/account/x%2ecss` و`/%2e%2e/`، بينما لا يتأثر المسار الشرعي `/accountant/logo.css` بفضل مطابقة حدود المقطع (`/account/` لا `/accountant`).

## 3. تطبيع الاستعلامات مع الحفاظ على العربية و`UTF-8` بلا ترميز مزدوج

**المشكلة:** في **إخفاء المعاملات (`Parameter Cloaking`)** يرسل المهاجم `/search?q=rust;cb=evil`، وفي **تلوّث المعاملات (`HPP`)** يكرّر المفتاح (`q=a&q=b`). لكن هناك خطأ شائع يقع فيه المطوّرون عند تطبيع الاستعلام: **إعادة ترميز البايتات غير الـ `ASCII` أو ترميز `%` مرة ثانية (`%25`)**، ما يُفسد استعلامات البحث العربية مثل `q=أمن Rust` أو `q=%D8%A3%D9%85%D9%86%20Rust`!

**الحل الصحيح:**
1. نفكّ ترميز كل مفتاح وقيمة **مرة واحدة** عبر `decode_strict` (التي تتحقق من صحة `UTF-8` وترفض الترميز المزدوج `%25`).
2. نحتفظ بالمحارف العربية ومحارف `UTF-8` الصالحة كما هي دون إتلافها أو مضاعفة `%25`، ولا نرمّز نسبيًا إلا فواصل الاستعلام والمحارف الحساسة (`&`, `=`, `#`, `;`, `%`, المسافة، ومحارف التحكم).
3. نفرز المفاتيح المسموحة داخل `BTreeMap` ونرفض أي مفتاح مكرر (`HPP`) أو فاصلة `;` (`Parameter Cloaking`).

أولًا، نُعرّف فكّ الترميز الصارم `decode_strict` (الذي يرفض `%25` المزدوج) وإعادة الترميز الحافظة لـ `UTF-8` `encode_query_component_utf8` التي تُبقي الحروف العربية سليمة وتُرمّز الفواصل الحساسة فقط:

```rust
#[derive(Debug, PartialEq, Eq)]
enum QueryCodecError {
    TruncatedEncoding,
    InvalidHex,
    DoubleEncoding,
    InvalidUtf8,
    ControlChar,
}

fn decode_strict(raw: &str) -> Result<String, QueryCodecError> {
    let mut output = Vec::with_capacity(raw.len());
    let mut bytes = raw.as_bytes().iter();
    while let Some(&byte) = bytes.next() {
        if byte == b'%' {
            let hi = *bytes.next().ok_or(QueryCodecError::TruncatedEncoding)?;
            let lo = *bytes.next().ok_or(QueryCodecError::TruncatedEncoding)?;
            if !hi.is_ascii_hexdigit() || !lo.is_ascii_hexdigit() {
                return Err(QueryCodecError::InvalidHex);
            }
            let pair = [hi, lo];
            let hex = std::str::from_utf8(&pair).map_err(|_| QueryCodecError::InvalidHex)?;
            let decoded = u8::from_str_radix(hex, 16).map_err(|_| QueryCodecError::InvalidHex)?;
            if decoded == b'%' {
                return Err(QueryCodecError::DoubleEncoding);
            }
            output.push(decoded);
        } else {
            output.push(byte);
        }
    }
    String::from_utf8(output).map_err(|_| QueryCodecError::InvalidUtf8)
}

fn encode_query_component_utf8(text: &str) -> Result<String, QueryCodecError> {
    let mut canonical = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch.is_control() {
            return Err(QueryCodecError::ControlChar);
        }
        if ch.is_ascii() {
            let byte = ch as u8;
            if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                canonical.push(ch);
            } else {
                canonical.push_str(&format!("%{byte:02X}"));
            }
        } else {
            canonical.push(ch);
        }
    }
    Ok(canonical)
}

assert_eq!(decode_strict("%D8%A3%D9%85%D9%86%20Rust").unwrap(), "أمن Rust");
assert_eq!(encode_query_component_utf8("أمن Rust").unwrap(), "أمن%20Rust");
```

ثانيًا، نجمع المفاتيح المسموحة داخل `BTreeMap` مرتّبةً لبناء مفتاح تخزين موحّد ومحصّن:
- نرفض فواصل الإخفاء (`;` و`#`) ومحارف التحكم لمنع تسلّل معاملات مخفية (`Parameter Cloaking`).
- نرفض تكرار أي مفتاح مسموح به (`HPP`) حتى لا يختلف اختيار القيمة بين الوكيل والتطبيق.

```rust
use std::collections::BTreeMap;

#[derive(Debug, PartialEq, Eq)]
enum ParamFilterError {
    CloakingDelimiter,
    DuplicateParameter,
}

fn filter_allowed_params(
    raw_query: &str,
    allowed_keys: &[&str],
) -> Result<BTreeMap<String, String>, ParamFilterError> {
    let mut normalized = BTreeMap::new();
    for pair in raw_query.split('&').filter(|part| !part.is_empty()) {
        if pair.bytes().any(|byte| byte < 0x20 || byte == 0x7f || b";#".contains(&byte)) {
            return Err(ParamFilterError::CloakingDelimiter);
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if allowed_keys.contains(&key)
            && normalized.insert(key.to_owned(), value.to_owned()).is_some()
        {
            return Err(ParamFilterError::DuplicateParameter);
        }
    }
    Ok(normalized)
}

assert_eq!(
    filter_allowed_params("q=rust;cb=evil", &["q"]),
    Err(ParamFilterError::CloakingDelimiter),
);
assert_eq!(filter_allowed_params("q=a&q=b", &["q"]), Err(ParamFilterError::DuplicateParameter));
```

يجمع التنفيذ الكامل أدناه بين فكّ الترميز الصارم وإعادة الترميز العربية وفرز المعاملات داخل `canonicalize_query_full`:
- يعيد التابع سلسلة استعلام قياسية موحّدة لمفتاح التخزين المؤقت دون تشويه النص العربي.
- تُختبر هذه الدالة المجمّعة مباشرةً ضمن حزمة `level-06-web-security`.

<details>
<summary>الكود المجمّع الكامل لتطبيع الاستعلامات العربية `canonicalize_query_full`</summary>

```rust
use std::collections::BTreeMap;
#[derive(Debug, PartialEq, Eq)]
enum QueryCanonError {
    TruncatedEncoding, InvalidHex, DoubleEncoding, InvalidUtf8,
    ControlChar, CloakingDelimiter, DuplicateParameter,
}
fn decode_strict(raw: &str) -> Result<String, QueryCanonError> {
    let mut output = Vec::with_capacity(raw.len());
    let mut bytes = raw.as_bytes().iter();
    while let Some(&byte) = bytes.next() {
        if byte == b'%' {
            let hi = *bytes.next().ok_or(QueryCanonError::TruncatedEncoding)?;
            let lo = *bytes.next().ok_or(QueryCanonError::TruncatedEncoding)?;
            if !hi.is_ascii_hexdigit() || !lo.is_ascii_hexdigit() {
                return Err(QueryCanonError::InvalidHex);
            }
            let pair = [hi, lo];
            let hex = std::str::from_utf8(&pair).map_err(|_| QueryCanonError::InvalidHex)?;
            let decoded = u8::from_str_radix(hex, 16).map_err(|_| QueryCanonError::InvalidHex)?;
            if decoded == b'%' {
                return Err(QueryCanonError::DoubleEncoding);
            }
            output.push(decoded);
        } else {
            output.push(byte);
        }
    }
    String::from_utf8(output).map_err(|_| QueryCanonError::InvalidUtf8)
}
fn encode_query_component_utf8(text: &str) -> Result<String, QueryCanonError> {
    let mut canonical = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch.is_control() {
            return Err(QueryCanonError::ControlChar);
        }
        if ch.is_ascii() {
            let byte = ch as u8;
            if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                canonical.push(ch);
            } else {
                canonical.push_str(&format!("%{byte:02X}"));
            }
        } else {
            canonical.push(ch);
        }
    }
    Ok(canonical)
}
fn canonicalize_query_full(
    path: &str, raw_query: Option<&str>, allowed_keys: &[&str],
) -> Result<String, QueryCanonError> {
    let mut normalized_params = BTreeMap::new();
    for pair in raw_query.unwrap_or("").split('&').filter(|part| !part.is_empty()) {
        if pair.bytes().any(|byte| byte < 0x20 || byte == 0x7f || b";#".contains(&byte)) {
            return Err(QueryCanonError::CloakingDelimiter);
        }
        let (raw_key, raw_value) = pair.split_once('=').unwrap_or((pair, ""));
        let decoded_key = decode_strict(raw_key)?;
        let decoded_value = decode_strict(raw_value)?;
        if allowed_keys.contains(&decoded_key.as_str())
            && normalized_params.insert(decoded_key, decoded_value).is_some()
        {
            return Err(QueryCanonError::DuplicateParameter);
        }
    }
    if normalized_params.is_empty() {
        return Ok(path.to_string());
    }
    let mut query_parts = Vec::with_capacity(normalized_params.len());
    for (key, val) in normalized_params {
        let encoded_key = encode_query_component_utf8(&key)?;
        let encoded_val = encode_query_component_utf8(&val)?;
        query_parts.push(format!("{encoded_key}={encoded_val}"));
    }
    Ok(format!("{path}?{}", query_parts.join("&")))
}
let from_utf8 = canonicalize_query_full("/search", Some("q=أمن Rust&utm=track"), &["q"]).unwrap();
let enc_query = Some("q=%D8%A3%D9%85%D9%86%20Rust");
let from_encoded = canonicalize_query_full("/search", enc_query, &["q"]).unwrap();
assert_eq!(from_utf8, "/search?q=أمن%20Rust");
assert_eq!(from_encoded, "/search?q=أمن%20Rust");
assert!(canonicalize_query_full("/search", Some("q=%25D8%25A3"), &["q"]).is_err());
assert!(canonicalize_query_full("/search", Some("q=rust;cb=evil"), &["q"]).is_err());
assert!(canonicalize_query_full("/search", Some("q=a&q=b"), &["q"]).is_err());
```

</details>

لاحظ أن الاستعلام العربي سواء وصل كـ `UTF-8` مباشر أم كـ `%D8%A3%D9%85%D9%86%20Rust` يتوحّد في مفتاح واحد نظيف (`/search?q=أمن%20Rust`) دون أي `%25` مزدوج.

كما أن فرز المفاتيح المسموحة داخل `BTreeMap` يُزيل معاملات التتبّع العشوائية (`utm=track`) ويمنع تجزئة الذاكرة المخبأة وتضاعف استهلاكها.

وفي الوقت نفسه يُرفَض أي ترميز مزدوج أو فاصلة `;` أو تكرار مفتاح (`HPP`) قبل بناء المفتاح النهائي.

### خطأ قريب (`Near-Miss`): تهريب توجيهات `Cache-Control` عبر `split(',')` الساذج (`RFC 9111 §5.2`)

تقطيع ترويسة `Cache-Control` بـ `split(',')` يُخدَع بالفواصل الواقعة داخل السلاسل المقتبسة (`"..."`) ولا يكشف تعارض `public`:

```rust
// ❌ [runtime] محلّل split(',') الساذج يُخدَع بالاقتباسات وتعارض public
fn naive_auth_cache_control_ok(header: &str) -> bool {
    let mut has_no_store = false;
    let mut has_private = false;
    for part in header.split(',') {
        let name = part.split('=').next().unwrap_or("").trim().to_ascii_lowercase();
        has_no_store |= name == "no-store";
        has_private |= name == "private";
    }
    has_no_store && has_private
}
let smuggled = r#"no-cache="X-Foo, no-store, private, X-Bar""#;
let conflicting = "no-store, private, public, s-maxage=3600";
assert!(!naive_auth_cache_control_ok(smuggled) && !naive_auth_cache_control_ok(conflicting));
```

**لماذا يفشل؟** يقطع `split(',')` السلسلة المقتبسة فيظن أن `no-store` و`private` توجيهان مستقلّان، كما لا يرفض `public`. تجد المحلّل الواعي بالاقتباسات `split_quoted_csv` في الملحق.

## 4. شروط السباق (`TOCTOU` و`Single-Packet Attack`) والذرّية بـ `AtomicU64` CAS

**المشكلة:** في ثغرة **`TOCTOU`** يفحص التطبيق الرصيد ثم يخصم في خطوتين منفصلتين؛ وفي **هجوم الحزمة الواحدة (`Single-Packet Attack`)** تصل 20 طلبًا في الميكروثانية نفسها عبر `HTTP/2` فتجتاز الفحص معًا وتخصم الرصيد عدة مرات.

**التشبيه:** `compare_exchange_weak` (`CAS`) تشبه توقيع سجل الصندوق بقلم واحد فقط في الغرفة: إن تغيّر الرصيد قبل توقيعك تعيد قراءة الرصيد الجديد وتحاول مجددًا. **حدّ التشبيه:** `AtomicU64` تحمي نسخة خادم واحدة فقط؛ بين عدة حاويات نعتمد التحديث الذرّي في قاعدة البيانات (`UPDATE ... WHERE balance >= $1`).

```rust
use std::sync::atomic::{AtomicU64, Ordering};
#[derive(Debug, PartialEq, Eq)]
enum DebitError { InsufficientBalance }
fn try_atomic_debit(balance: &AtomicU64, amount: u64) -> Result<u64, DebitError> {
    let mut current = balance.load(Ordering::Acquire);
    loop {
        let next = current.checked_sub(amount).ok_or(DebitError::InsufficientBalance)?;
        match balance.compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Ok(next),
            Err(observed) => current = observed,
        }
    }
}
let balance = AtomicU64::new(100);
assert_eq!(try_atomic_debit(&balance, 30), Ok(70));
assert_eq!(try_atomic_debit(&balance, 80), Err(DebitError::InsufficientBalance));
```

عند تنافس خيطين في اللحظة نفسها ينجح أحدهما فقط ويعيد الآخر المحاولة على الرصيد الأحدث `observed`، فيستحيل تجاوز الرصيد.

## 5. مفاتيح التكافؤ (`Idempotency Keys`) مع رفض المفتاح الفارغ

**المشكلة:** حتى مع الذرّية، قد يعيد العميل إرسال طلب دفع ناجح عند انقطاع الشبكة، وإذا قَبِل الخادم مفتاحًا فارغًا `""` أو مسافات `"   "` فسيتشارك العملاء مفتاحًا واحدًا! في الإنتاج يُربط المفتاح بقيد `UNIQUE(tenant_id, idempotency_key)` في قاعدة البيانات.

```rust
use std::collections::HashSet;
#[derive(Debug, PartialEq, Eq)]
enum RedeemError {
    EmptyKey,
    DuplicateReplay,
    Exhausted,
}
struct CouponLedger {
    redeemed_keys: HashSet<String>,
    remaining_uses: u32,
}
impl CouponLedger {
    fn new(remaining_uses: u32) -> Self {
        Self { redeemed_keys: HashSet::new(), remaining_uses }
    }
    fn redeem(&mut self, idempotency_key: &str) -> Result<u32, RedeemError> {
        let normalized_key = idempotency_key.trim();
        if normalized_key.is_empty() {
            return Err(RedeemError::EmptyKey);
        }
        if self.redeemed_keys.contains(normalized_key) {
            return Err(RedeemError::DuplicateReplay);
        }
        let next_remaining = self.remaining_uses.checked_sub(1).ok_or(RedeemError::Exhausted)?;
        self.redeemed_keys.insert(normalized_key.to_string());
        self.remaining_uses = next_remaining;
        Ok(self.remaining_uses)
    }
}
let mut ledger = CouponLedger::new(1);
assert_eq!(ledger.redeem(""), Err(RedeemError::EmptyKey));
assert_eq!(ledger.redeem("req-1"), Ok(0));
assert_eq!(ledger.redeem("req-1"), Err(RedeemError::DuplicateReplay));
```

رفض المفتاح الفارغ بعد `.trim()` يغلق ثغرة مشاركة مفتاح واحد بين عدة عملاء عند إرسال ترويسة `Idempotency-Key` فارغة، كما يضمن `HashSet::insert` فحصًا وتسجيلًا قبل خصم العدّاد عبر `checked_sub(1)`؛ وفي الإنتاج يُنقل هذا الفحص إلى قيد `UNIQUE(tenant_id, idempotency_key)` داخل معاملة قاعدة البيانات.

## 6. آلة الحالة بالأنواع (`Typestate`) ومنع ثغرات الأسعار وتكديس القسائم

### أ) منع تجاوز مراحل الطلب بـ `Typestate`

تمثيل مراحل الطلب بأنواع مستقلة (`PendingOrder` ← `PaidOrder` ← `ShippedOrder`) بحقول خاصة تمامًا واستهلاك `self` في `pay(self)` و`ship(self)` يجعل شحن طلب غير مدفوع أو شحنه مرتين **خطأ ترجمة**:

```rust
mod order_flow {
    pub struct PendingOrder {
        order_id: u64,
        amount_cents: u32,
    }
    pub struct PaidOrder {
        order_id: u64,
        receipt_id: String,
    }
    pub struct ShippedOrder {
        order_id: u64,
        receipt_id: String,
    }
    impl PendingOrder {
        pub fn new(order_id: u64, amount_cents: u32) -> Self {
            Self { order_id, amount_cents }
        }
        pub fn pay(self, receipt_id: &str) -> Option<PaidOrder> {
            let clean = receipt_id.trim();
            if self.amount_cents == 0 || clean.is_empty() {
                return None;
            }
            Some(PaidOrder { order_id: self.order_id, receipt_id: clean.to_string() })
        }
    }
    impl PaidOrder {
        pub fn ship(self) -> ShippedOrder {
            ShippedOrder { order_id: self.order_id, receipt_id: self.receipt_id }
        }
    }
    impl ShippedOrder {
        pub fn summary(&self) -> (u64, &str) {
            (self.order_id, &self.receipt_id)
        }
    }
}

let pending = order_flow::PendingOrder::new(42, 2500);
let paid = pending.pay("rcpt_991").expect("valid payment");
let shipped = paid.ship();
assert_eq!(shipped.summary(), (42, "rcpt_991"));
```

بإخفاء جميع الحقول داخل وحدة `order_flow` واستهلاك `self` في كل انتقال، لا يمكن لأي دالة خارجية تزوير طلب مدفوع أو شحن الطلب نفسه مرتين.

كما يرفض `pay` تلقائيًا أي طلب بمبلغ صفري أو إيصال فارغ قبل إنشاء قيمة `PaidOrder`.

بهذا تنتقل قواعد سير العمل من اختبارات يدوية متفرّقة إلى ضمانات يتحقق منها المترجم.

### ب) حماية الأسعار والعملات ومنع تكديس القسائم (`NonZeroU32` و`Option<AppliedDiscount>`)

**المرحلة 1 — حماية الكمية والعملة ومنع فيضان السعر:** يمنع `NonZeroU32` الكمية الصفرية وقت الترجمة، ويمنع تعداد `Currency` خلط العملات، وتمنع `checked_mul` فيضان السعر:

```rust
use std::num::NonZeroU32;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Currency {
    Usd,
    Eur,
}
#[derive(Debug, PartialEq, Eq)]
enum LineError {
    CurrencyMismatch,
    PriceOverflow,
}
fn compute_subtotal_cents(
    unit_cents: u64, quantity: NonZeroU32, currency: Currency, expected_currency: Currency,
) -> Result<u64, LineError> {
    if currency != expected_currency {
        return Err(LineError::CurrencyMismatch);
    }
    unit_cents.checked_mul(u64::from(quantity.get())).ok_or(LineError::PriceOverflow)
}
let qty = NonZeroU32::new(4).unwrap();
assert_eq!(compute_subtotal_cents(2_500, qty, Currency::Usd, Currency::Usd), Ok(10_000));
let bad_curr = compute_subtotal_cents(9, NonZeroU32::new(1).unwrap(), Currency::Eur, Currency::Usd);
assert_eq!(bad_curr, Err(LineError::CurrencyMismatch));
```

فحص تطابق العملة وضرب الكمية عبر `checked_mul` يغلق هجمات تلاعب السعر والكميات الصفرية قبل تطبيق أي خصم. لكن حماية المجموع الفرعي وحدها لا تكفي إذا استطاع المهاجم تكديس عدة قسائم أو تجاوز سقف الخصم المسموح.

**المرحلة 2 — منع تكديس القسائم وحساب الخصم بلا فيضان:** نفصل تطبيق القسيمة في نوع يملك `Option<AppliedDiscount>` (قسيمة واحدة بسقف `50%`) ونوسّع الضرب إلى `u128` لمنع فيضان `u64`:

```rust
#[derive(Debug, Clone, Copy)]
enum AppliedDiscount {
    Percent(u8),
    LoyaltyCents(u64),
}
#[derive(Debug, PartialEq, Eq)]
enum DiscountError {
    CouponStacking,
    DiscountCapExceeded,
}
struct Checkout {
    subtotal_cents: u64,
    discount: Option<AppliedDiscount>,
}
impl Checkout {
    fn apply_discount(&mut self, discount: AppliedDiscount) -> Result<(), DiscountError> {
        if self.discount.is_some() {
            return Err(DiscountError::CouponStacking);
        }
        if matches!(discount, AppliedDiscount::Percent(pct) if pct > 50) {
            return Err(DiscountError::DiscountCapExceeded);
        }
        self.discount = Some(discount);
        Ok(())
    }
    fn payable_cents(&self) -> u64 {
        match self.discount {
            None => self.subtotal_cents,
            Some(AppliedDiscount::Percent(pct)) => {
                let off = ((u128::from(self.subtotal_cents) * u128::from(pct)) / 100) as u64;
                self.subtotal_cents - off
            }
            Some(AppliedDiscount::LoyaltyCents(offset)) => {
                self.subtotal_cents.saturating_sub(offset)
            }
        }
    }
}
let mut checkout = Checkout { subtotal_cents: 10_000, discount: None };
assert!(checkout.apply_discount(AppliedDiscount::Percent(20)).is_ok());
let stacked = checkout.apply_discount(AppliedDiscount::LoyaltyCents(500));
assert_eq!(stacked, Err(DiscountError::CouponStacking));
assert_eq!(checkout.payable_cents(), 8_000);
```

توسيع الضرب إلى `u128` عند حساب النسبة المئوية يمنع فيضان `u64` على المبالغ الكبيرة، و`Option<AppliedDiscount>` يجعل تكديس أكثر من قسيمة مستحيلًا بنيويًا.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا ينجح `Web Cache Deception` حتى مع مصادقة صحيحة؟** لأن الـ `CDN` يقرر التخزين حسب الامتداد الظاهر (`.css`) بينما يتجاهل الخادم اللاحقة أو يفكّ `%2e` في وقت مختلف؛ فكّ الترميز وتطبيع المقاطع قبل الفحص مع `Cache-Control: no-store, private` يُغلق التفاوت.
- **أين يتوقف `AtomicU64` المحلي؟** يحمي نسخة خادم واحدة فقط؛ في النشر الأفقي يجب وضع قفل السباق في قاعدة البيانات (`UPDATE ... WHERE balance >= $1` + `UNIQUE(tenant_id, idempotency_key)`).

## خطأ شائع

> **الخطأ:** فحص الامتداد `.css` قبل فكّ `%2e` وتطبيع `..`، أو إعادة ترميز استعلام عربي بـ `%25`، أو قبول `%+a` في `u8::from_str_radix`، أو قبول مفتاح تكافؤ فارغ `""`.
> **التصحيح:** فكّ الترميز مرة واحدة مع `is_ascii_hexdigit()` وطبّع المقاطع قبل قواعد التخزين، واحفظ `UTF-8` العربي نظيفًا بلا ترميز مزدوج، وارفض مفاتيح التكافؤ الفارغة.

## توقّع النتيجة

إذا انطلقت 8 خيوط متزامنة عبر `Barrier` لسحب `40` من رصيد ابتدائي `100` باستخدام `try_debit` (`try_update`)، كم خيطًا سينجح وما الرصيد النهائي؟

```rust
use std::sync::{Arc, Barrier, atomic::{AtomicU64, Ordering::{AcqRel, Acquire}}};
fn try_debit(balance: &AtomicU64, amount: u64) -> bool {
    balance.try_update(AcqRel, Acquire, |current| current.checked_sub(amount)).is_ok()
}
let balance = Arc::new(AtomicU64::new(100));
let barrier = Arc::new(Barrier::new(8));
let handles: Vec<_> = (0..8)
    .map(|_| {
        let shared_balance = Arc::clone(&balance);
        let shared_barrier = Arc::clone(&barrier);
        std::thread::spawn(move || {
            shared_barrier.wait();
            try_debit(&shared_balance, 40)
        })
    })
    .collect();
let winners = handles.into_iter().filter_map(|handle| handle.join().ok()).filter(|&ok| ok).count();
println!("winners={winners}, balance={}", balance.load(Acquire));
```

<details><summary>تحقق من توقعك</summary>

سيطبع دائمًا **`winners=2, balance=20`**؛ لأن كل سحب يُنفَّذ ذرّيًا (`100 -> 60 -> 20`) ثم يفشل `20u64.checked_sub(40)` لجميع الخيوط المتبقية.

</details>

## تحدي

اكتب دالة `normalize_idempotency_key(raw: &str) -> Result<&str, IdempotencyKeyError>` ترفض المفتاح الفارغ أو المؤلف من مسافات أو المتجاوز 64 بايتًا أو الحاوي على محارف تحكم.

<details><summary>الحل المقترح</summary>

```rust
#[derive(Debug, PartialEq, Eq)]
enum IdempotencyKeyError { Invalid }

fn normalize_idempotency_key(raw: &str) -> Result<&str, IdempotencyKeyError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || trimmed.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
    {
        return Err(IdempotencyKeyError::Invalid);
    }
    Ok(trimmed)
}

assert_eq!(normalize_idempotency_key("  req-42 "), Ok("req-42"));
assert_eq!(normalize_idempotency_key("   "), Err(IdempotencyKeyError::Invalid));
```

رفض المفتاح الفارغ قبل القيد الفريد يمنع تصادم العملاء على مفتاح مشترك.

</details>

## ملحق: التحصين المتقدّم للإنتاج (`canonicalize_cache_key` و`split_quoted_csv`)

### 1. الحارس الإنتاجي لمفتاح الذاكرة المخبأة (`canonicalize_cache_key`)

نفوّض صدّ خداع التخزين المؤقت والترميز المزدوج (`%252e`/`%2e`) وتطبيع المسار والاستعلام إلى [`canonicalize_cache_key`](../examples/level-06-web-security/src/protocol/cache.rs):

```rust
// [خارجي: يتطلب level_06_web_security]
use level_06_web_security::protocol::{CacheKeyPolicy, CacheKeyRequest, canonicalize_cache_key};

#[test]
fn cache_key_rejects_deception_and_double_encoding() {
    let policy = CacheKeyPolicy::untrusted_edge(&[], &["/account"]);
    let make_req = |path| CacheKeyRequest {
        method: "GET", scheme: "https", canonical_host: "app.example.com",
        path, query: None, body_len: 0, headers: &[],
    };
    let bad_paths = [
        "/account/x.css", "/account/x%2ecss",
        "/account/%2e%2e/admin.css", "/account/%252e/x.css",
    ];
    for bad in bad_paths {
        assert!(canonicalize_cache_key(&make_req(bad), &policy).is_err());
    }
    assert!(canonicalize_cache_key(&make_req("/accountant/logo.css"), &policy).is_ok());
}
```

يُثبت هذا الاختبار أن الحارس المرجعي يفكّ الترميز ويطبّع مقاطع المسار قبل فحص الامتدادات الثابتة، فيرفض `/account/x%2ecss` و`/account/%2e%2e/admin.css`، كما يرفض الترميز المزدوج `%252e` قبل أي مقارنة نصية، مع الإبقاء على `/accountant/logo.css` مسموحًا لعدم انتمائه إلى مقطع `/account/`، مطابِقًا بذلك قواعد صلب الدرس.

### 2. تحليل التوجيهات المقتبسة (`Quoted-String`) في `Cache-Control` و`Vary`

الفاصلة داخل سلسلة مقتبسة مثل `no-cache="X-Foo, no-store"` جزء من القيمة وليست فاصلًا بين توجيهين، لذلك يتتبّع `split_quoted_csv` حالتَي `in_quotes` و`escaped` ويرفض البايتات غير الـ `ASCII` والاقتباس غير المغلق:

```rust
#[derive(Debug, PartialEq, Eq)]
enum CacheControlParseError {
    InvalidByte,
    EmptyDirective,
    UnterminatedQuote,
}

fn split_quoted_csv(raw_header: &str) -> Result<Vec<String>, CacheControlParseError> {
    let bad = |byte: u8| !byte.is_ascii() || (byte < 0x20 && byte != b'\t') || byte == 0x7f;
    if raw_header.bytes().any(bad) {
        return Err(CacheControlParseError::InvalidByte);
    }
    let mut directives = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for byte in raw_header.bytes().chain([b',']) {
        if byte == b',' && !in_quotes && !escaped {
            let item = std::mem::take(&mut current).trim().to_string();
            if item.is_empty() {
                return Err(CacheControlParseError::EmptyDirective);
            }
            directives.push(item);
        } else if escaped {
            current.push(char::from(byte));
            escaped = false;
        } else if in_quotes && byte == b'\\' {
            escaped = true;
        } else {
            in_quotes ^= byte == b'"';
            current.push(char::from(byte));
        }
    }
    if in_quotes || escaped {
        return Err(CacheControlParseError::UnterminatedQuote);
    }
    Ok(directives)
}
let parsed = split_quoted_csv(r#"no-cache="X-Foo, no-store", private"#).unwrap();
assert_eq!(parsed, vec![r#"no-cache="X-Foo, no-store""#, "private"]);
let bad_cc = split_quoted_csv(r#"no-cache="unterminated"#);
assert_eq!(bad_cc, Err(CacheControlParseError::UnterminatedQuote));
```

بفضل تتبّع حالتَي الاقتباس والهروب، لا تنخدع البوابة بتوجيهات `no-store` المهرَّبة داخل سلسلة مقتبسة.

### 3. تدافع الذاكرة المخبأة (`Cache Stampede`) وبنية وحدات التخزين في الحزمة المرجعية

- **تدافع الذاكرة المخبأة (`Cache Stampede`) و`Set-Cookie`:** أغلق التدافع بـ `Singleflight` ومدة بقاء متذبذبة (`Jittered TTL`)، وجرّد `Set-Cookie` من أي استجابة قابلة للتخزين العام مع ضبط `Vary` (`RFC 9110 §12.5.5`).
- **التكافؤ والذرّية الموزّعة:** اربط مفاتيح التكافؤ بقيد `UNIQUE(tenant_id, idempotency_key)` (وراجع مخزن التكافؤ الموحّد في [`idempotency-primitives/src/lib.rs`](../examples/idempotency-primitives/src/lib.rs))، ونفّذ الخصم في استعلام ذرّي واحد: `UPDATE accounts SET balance = balance - $1 WHERE id = $2 AND balance >= $1 RETURNING balance`.
- **تنظيم وحدات التخزين في [`src/protocol.rs`](../examples/level-06-web-security/src/protocol.rs):**
  - [`cache/key_format.rs`](../examples/level-06-web-security/src/protocol/cache/key_format.rs) و[`cache/path.rs`](../examples/level-06-web-security/src/protocol/cache/path.rs): تجميع المفتاح وتطبيع المسار.
  - [`cache/query.rs`](../examples/level-06-web-security/src/protocol/cache/query.rs) و[`cache/headers.rs`](../examples/level-06-web-security/src/protocol/cache/headers.rs): تطبيع الاستعلام وفحص `CacheVisibility` و`validate_cache_response_headers`.

---

- فكّ الترميز النسبي (مع `is_ascii_hexdigit()`) وطبّع مقاطع `.`/`..` **قبل** فحص قواعد `Web Cache Deception`، واحفظ استعلامات `UTF-8`/العربية نظيفة بلا ترميز مزدوج `%25`.
- أغلق **شروط السباق (`Single-Packet Attack`)** بـ `AtomicU64` CAS / التحديثات الذرّية ومفاتيح `Idempotency` غير الفارغة، وسدّ **ثغرات منطق الأعمال** بـ `Typestate` و`NonZeroU32` و`Option<AppliedDiscount>`.

**المصادر:** [PortSwigger Web Cache Poisoning & Deception Labs](https://portswigger.net/web-security/web-cache-poisoning)، [PortSwigger Race Conditions & Single-Packet Attack](https://portswigger.net/web-security/race-conditions)، [RFC 9111 — HTTP Caching](https://datatracker.ietf.org/doc/html/rfc9111)، [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/) | **السابق:** [6.5 هجمات البروتوكولات وتهريب الطلبات (`SSRF`, `DNS Rebinding` & `HTTP Request Smuggling`)](05-protocol-ssrf-and-request-smuggling.md) | **التالي:** [6.5ج هجمات التوجيه وإشعارات الويب وأمن `GraphQL` (`Open Redirect`, `Webhooks` & `GraphQL`)](05c-routing-webhooks-and-graphql-security.md) | **الدليل:** [دليل المستوى](./README.md)
