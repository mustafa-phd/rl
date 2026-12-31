//! التمرين 8 (درس 5.1ب): ترميز وفك ترميز إطارات `gRPC-Web` السلكية (`0x00` للبيانات و`0x80` للتذييلات الطرفية)
//! مع حدود فك الترميز الثلاثية (`GrpcWebDecodeLimits`: `max_frame_bytes` و`max_frames` و`max_total_bytes`)
//! والتحقق الصارم من مفاتيح وقيم التذييلات وسياسة `CORS` الكاملة (`Preflight` و`Expose-Headers`).

#![forbid(unsafe_code)]

/// علم إطار البيانات غير المضغوطة في بروتوكول `gRPC-Web`.
pub const GRPC_WEB_DATA_FLAG: u8 = 0x00;

/// علم إطار التذييلات (`Trailers`) الطرفي غير المضغوط في بروتوكول `gRPC-Web`.
pub const GRPC_WEB_TRAILER_FLAG: u8 = 0x80;

/// السقف الأعلى المسموح به لطول حمولة إطار `gRPC-Web` واحد (64 ميجابايت).
pub const MAX_ALLOWED_FRAME_BYTES: usize = 64 * 1024 * 1024;

/// السقف الأعلى المسموح به لعدد الإطارات في تدفق `gRPC-Web` واحد.
pub const MAX_ALLOWED_FRAMES: usize = 100_000;

/// السقف الأعلى المسموح به لإجمالي البايتات السلكية المفكّكة في تدفق `gRPC-Web` واحد (256 ميجابايت).
pub const MAX_ALLOWED_TOTAL_BYTES: usize = 256 * 1024 * 1024;

/// حدود فك ترميز إطارات `gRPC-Web` لمنع استنزاف الذاكرة أو المعالج عبر إغراق الإطارات الصغيرة.
///
/// الحقول خاصة ومحقَّقة عند البناء عبر [`GrpcWebDecodeLimits::new`] لمنع تمرير حدود صفرية
/// أو معكوسة أو غير محدودة عبر قوالب الهياكل المباشرة:
///
/// ```compile_fail,E0451
/// use ex_05_web_db::grpc_web::GrpcWebDecodeLimits;
///
/// // ❌ خطأ ترجمة E0451: حقول GrpcWebDecodeLimits خاصة ولا يمكن بناؤها مباشرة دون المرور عبر new
/// let _forged = GrpcWebDecodeLimits {
///     max_frame_bytes: usize::MAX,
///     max_frames: usize::MAX,
///     max_total_bytes: usize::MAX,
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrpcWebDecodeLimits {
    /// الحد الأقصى لطول حمولة إطار واحد بالبايت.
    max_frame_bytes: usize,
    /// الحد الأقصى لعدد الإطارات في تدفق واحد.
    max_frames: usize,
    /// الحد الأقصى لإجمالي البايتات السلكية المفكّكة في التدفق.
    max_total_bytes: usize,
}

impl GrpcWebDecodeLimits {
    /// يُنشئ حدودًا صريحة ومحقَّقة لفك ترميز إطارات `gRPC-Web` مع رفض القيم الصفرية
    /// أو المعكوسة (`max_frame_bytes > max_total_bytes`) أو التي تتجاوز السقوف الأمنية العليا
    /// ([`MAX_ALLOWED_FRAME_BYTES`]، [`MAX_ALLOWED_FRAMES`]، [`MAX_ALLOWED_TOTAL_BYTES`]).
    pub const fn new(
        max_frame_bytes: usize,
        max_frames: usize,
        max_total_bytes: usize,
    ) -> Result<Self, GrpcWebError> {
        if max_frame_bytes == 0 {
            return Err(GrpcWebError::ZeroMaxFrameBytes);
        }
        if max_frame_bytes > MAX_ALLOWED_FRAME_BYTES {
            return Err(GrpcWebError::DecodeLimitTooLarge {
                field: "max_frame_bytes",
                value: max_frame_bytes,
                max: MAX_ALLOWED_FRAME_BYTES,
            });
        }
        if max_frames == 0 {
            return Err(GrpcWebError::ZeroMaxFrames);
        }
        if max_frames > MAX_ALLOWED_FRAMES {
            return Err(GrpcWebError::DecodeLimitTooLarge {
                field: "max_frames",
                value: max_frames,
                max: MAX_ALLOWED_FRAMES,
            });
        }
        if max_total_bytes == 0 {
            return Err(GrpcWebError::ZeroMaxTotalBytes);
        }
        if max_total_bytes > MAX_ALLOWED_TOTAL_BYTES {
            return Err(GrpcWebError::DecodeLimitTooLarge {
                field: "max_total_bytes",
                value: max_total_bytes,
                max: MAX_ALLOWED_TOTAL_BYTES,
            });
        }
        if max_frame_bytes > max_total_bytes {
            return Err(GrpcWebError::FrameLimitExceedsTotal {
                max_frame_bytes,
                max_total_bytes,
            });
        }
        Ok(Self {
            max_frame_bytes,
            max_frames,
            max_total_bytes,
        })
    }

    /// يعيد الحد الأقصى لطول حمولة إطار واحد بالبايت.
    pub const fn max_frame_bytes(&self) -> usize {
        self.max_frame_bytes
    }

    /// يعيد الحد الأقصى لعدد الإطارات في تدفق واحد.
    pub const fn max_frames(&self) -> usize {
        self.max_frames
    }

    /// يعيد الحد الأقصى لإجمالي البايتات السلكية المفكّكة في التدفق.
    pub const fn max_total_bytes(&self) -> usize {
        self.max_total_bytes
    }
}

impl Default for GrpcWebDecodeLimits {
    fn default() -> Self {
        Self {
            max_frame_bytes: 64 * 1024,
            max_frames: 64,
            max_total_bytes: 256 * 1024,
        }
    }
}

/// أخطاء تأطير وفك إطارات `gRPC-Web` والتحقق من `Content-Type` وسياسة `CORS`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrpcWebError {
    /// ترويسة الإطار ناقصة (أقل من 5 بايت).
    TruncatedHeader,
    /// حمولة الإطار ناقصة عن الطول المعلن.
    TruncatedPayload,
    /// علم إطار غير مدعوم (غير `0x00` و`0x80`).
    UnsupportedFlag(u8),
    /// تجاوز طول الإطار السقف الأقصى المسموح (`max_frame_bytes`).
    FrameTooLarge { len: usize, max: usize },
    /// تجاوز طول حمولة الإطار الحد الأقصى للترميز السلكي (`u32::MAX`).
    FrameLengthOverflow { len: usize },
    /// تجاوز عدد الإطارات في التدفق السقف الأقصى المسموح (`max_frames`).
    TooManyFrames { max: usize },
    /// تجاوز إجمالي البايتات السلكية السقف الأقصى المسموح (`max_total_bytes`).
    TotalBytesExceeded { total: usize, max: usize },
    /// وُجد إطار بيانات بعد إطار التذييلات الطرفي `0x80`.
    FrameAfterTrailers,
    /// تكرار إطار التذييلات الطرفي `0x80` (يُسمح بإطار تذييلات ختامي واحد على الأكثر).
    DuplicateTrailers,
    /// إطار التذييلات ليس نص `UTF-8` صالحًا.
    InvalidTrailersUtf8,
    /// سطر تذييل غير صالح (يفتقد `:` أو فارغ أو يحتوي `\r`/`\n` منفردًا).
    MalformedTrailerLine(String),
    /// اسم تذييل غير صالح (لا يطابق محارف RFC 9110 `tchar` أو فارغ).
    InvalidTrailerKey(String),
    /// قيمة تذييل غير صالحة (تحتوي `\r` أو `\n` أو `NUL` أو محرف تحكم غير مسموح).
    InvalidTrailerValue(String),
    /// ترويسة `Content-Type` غير مدعومة لـ `gRPC-Web`.
    UnsupportedContentType(String),
    /// غياب طريقة HTTP مطلوبة داخل `Access-Control-Allow-Methods` (مثل `"POST"`).
    MissingAllowedMethod(&'static str),
    /// غياب ترويسة طلب مطلوبة داخل `Access-Control-Allow-Headers` (`"x-grpc-web"` أو `"content-type"`).
    MissingAllowedHeader(&'static str),
    /// غياب ترويسة مطلوبة داخل `Access-Control-Expose-Headers`.
    MissingExposedHeader(&'static str),
    /// استخدام `Access-Control-Allow-Origin: *` مع `allow_credentials == true`.
    WildcardWithCredentials,
    /// قيمة `Access-Control-Allow-Origin` غير صالحة (فارغة، `"null"`، `javascript:`، محارف تحكم/CRLF، مسار، أو قائمة متعددة الأصول).
    InvalidAllowOrigin(String),
    /// استخدام `Access-Control-Allow-Headers: *` مع `allow_credentials == true`.
    WildcardAllowHeaderWithCredentials,
    /// الحد الأقصى لحجم الإطار (`max_frame_bytes`) يساوي صفرًا.
    ZeroMaxFrameBytes,
    /// الحد الأقصى لعدد الإطارات (`max_frames`) يساوي صفرًا.
    ZeroMaxFrames,
    /// الحد الأقصى لإجمالي البايتات (`max_total_bytes`) يساوي صفرًا.
    ZeroMaxTotalBytes,
    /// حد حجم الإطار المفرد يتجاوز الحد الإجمالي للتدفق (`max_frame_bytes > max_total_bytes`).
    FrameLimitExceedsTotal {
        max_frame_bytes: usize,
        max_total_bytes: usize,
    },
    /// أحد حدود فك الترميز يتجاوز السقف الأمني الأعلى المسموح.
    DecodeLimitTooLarge {
        field: &'static str,
        value: usize,
        max: usize,
    },
}

/// نوع المحتوى السلكي المدعوم في `gRPC-Web`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrpcWebContentType {
    /// ثنائي خام (`application/grpc-web` أو `application/grpc-web+proto`).
    Proto,
    /// مرمّز نصيًا (`application/grpc-web-text` أو `application/grpc-web-text+proto`).
    Text,
}

impl GrpcWebContentType {
    /// يحلّل ترويسة `Content-Type` (مع تجاهل معاملات مثل `; charset=utf-8` وحالة الأحرف):
    /// يقبل `application/grpc-web`, `application/grpc-web+proto`, `application/grpc-web-text`,
    /// و`application/grpc-web-text+proto`، ويرفض غيرها بـ `UnsupportedContentType`.
    pub fn parse(_header_value: &str) -> Result<Self, GrpcWebError> {
        todo!(
            "حلّل ترويسة `Content-Type` في `GrpcWebContentType::parse` مع تجاهل المعاملات وحالة الأحرف"
        )
    }
}

/// إطار `gRPC-Web` مفرد: إما بيانات Protobuf (`0x00`) أو تذييلات طرفية (`0x80`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrpcWebFrame {
    Data(Vec<u8>),
    Trailers(Vec<(String, String)>),
}

/// يرمّز سلسلة إطارات `gRPC-Web` بالصيغة السلكية `[1-byte flag][4-byte big-endian length][payload]`.
///
/// **العقد والثوابت الأمنية:**
/// - إطار `Trailers` (`0x80`) طرفي ووحيد: أي إطار `Data` (`0x00`) بعده يُرفَض بـ `FrameAfterTrailers`،
///   وتكراره يُرفَض بـ `DuplicateTrailers`.
/// - طول كل حمولة يجب أن يسع `u32` (`FrameLengthOverflow` عند التجاوز).
/// - مفاتيح التذييلات يجب أن تكون غير فارغة ومطابقة لـ RFC 9110 `tchar` (`InvalidTrailerKey`) وتُطبَّع لأحرف صغيرة؛
///   وقيمها يجب أن تخلو من `\r` و`\n` و`\0` و`0x7F` ومحارف التحكم `< 0x20` عدا `\t` (`InvalidTrailerValue`)،
///   وتُرمَّز كل سطر بصيغة `"<lowercase-key>: <value>\r\n"`.
pub fn encode_grpc_web_frames(_frames: &[GrpcWebFrame]) -> Result<Vec<u8>, GrpcWebError> {
    todo!(
        "رمّز إطارات `gRPC-Web` في `encode_grpc_web_frames` مع فحص التذييلات الطرفية وصلاحية مفاتيحها وقيمها"
    )
}

/// يفك ترميز إطارات `gRPC-Web` السلكية مع فرض حدود `GrpcWebDecodeLimits` الثلاثية وقواعد التذييلات الطرفية.
///
/// **العقد وحالات الحافة:**
/// - تُفرَض حدود الموارد قبل التخصيص أو المتابعة: `TotalBytesExceeded`، `TooManyFrames`، `FrameTooLarge`،
///   وتُرفَض الترويسات/الحمولات الناقصة (`TruncatedHeader` / `TruncatedPayload`) والأعلام غير المدعومة (`UnsupportedFlag`).
/// - إطار التذييلات `0x80` طرفي ووحيد (`FrameAfterTrailers` / `DuplicateTrailers`)، ويجب أن يكون نص `UTF-8` صالحًا
///   (`InvalidTrailersUtf8`) مقسَّمًا بـ `"\r\n"` دون أسطر فارغة أو `\r`/`\n` منفردة أو غياب `':'` (`MalformedTrailerLine`)،
///   مع فحص `tchar` للمفتاح (`InvalidTrailerKey`) وسلامة القيمة (`InvalidTrailerValue`) وتطبيع المفتاح لأحرف صغيرة.
pub fn decode_grpc_web_frames(
    _input: &[u8],
    _limits: GrpcWebDecodeLimits,
) -> Result<Vec<GrpcWebFrame>, GrpcWebError> {
    todo!(
        "فكّ ترميز إطارات `gRPC-Web` في `decode_grpc_web_frames` مع فرض حدود الموارد الثلاثية وقواعد التذييلات"
    )
}

/// سياسة `CORS` الكاملة المطلوبة لعمل عملاء `gRPC-Web` في المتصفح (`Preflight` + `Expose-Headers`).
///
/// الحقول خاصة لفرض التحقق من سلامة السياسة عند البناء عبر [`GrpcWebCorsPolicy::try_new`]:
///
/// ```compile_fail,E0451
/// use ex_05_web_db::grpc_web::GrpcWebCorsPolicy;
///
/// // ❌ خطأ ترجمة E0451: حقول GrpcWebCorsPolicy خاصة ولا يمكن بناؤها مباشرة
/// let _forged = GrpcWebCorsPolicy {
///     allow_origin: "*".to_string(),
///     allow_credentials: true,
///     allow_methods: vec![],
///     allow_headers: vec![],
///     expose_headers: vec![],
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcWebCorsPolicy {
    allow_origin: String,
    allow_credentials: bool,
    allow_methods: Vec<String>,
    allow_headers: Vec<String>,
    expose_headers: Vec<String>,
}

impl GrpcWebCorsPolicy {
    /// ينشئ سياسة `CORS` لـ `gRPC-Web` بعد التحقق الكامل منها عبر [`validate_grpc_web_cors`].
    pub fn try_new(
        allow_origin: impl Into<String>,
        allow_credentials: bool,
        allow_methods: Vec<String>,
        allow_headers: Vec<String>,
        expose_headers: Vec<String>,
    ) -> Result<Self, GrpcWebError> {
        let policy = Self {
            allow_origin: allow_origin.into(),
            allow_credentials,
            allow_methods,
            allow_headers,
            expose_headers,
        };
        validate_grpc_web_cors(&policy)?;
        Ok(policy)
    }

    /// يعيد قيمة `Access-Control-Allow-Origin`.
    pub fn allow_origin(&self) -> &str {
        &self.allow_origin
    }

    /// يعيد ما إذا كانت بيانات الاعتماد مفعَّلة.
    pub const fn allow_credentials(&self) -> bool {
        self.allow_credentials
    }

    /// يعيد قائمة طرق HTTP المسموحة.
    pub fn allow_methods(&self) -> &[String] {
        &self.allow_methods
    }

    /// يعيد قائمة ترويسات الطلب المسموحة.
    pub fn allow_headers(&self) -> &[String] {
        &self.allow_headers
    }

    /// يعيد قائمة ترويسات الاستجابة المكشوفة للمتصفح.
    pub fn expose_headers(&self) -> &[String] {
        &self.expose_headers
    }
}

/// يتحقق من سلامة سياسة `CORS` لـ `gRPC-Web` بفشل مغلق.
///
/// **الثوابت الأمنية والعقد:**
/// - **`allow_origin`:** يجب أن يكون أصل `http://` أو `https://` مجردًا وصالحًا (أو `"*"` فقط عند `allow_credentials == false`)؛
///   يُرفَض `"*"` مع بيانات الاعتماد (`WildcardWithCredentials`)، وتُرفَض القيم الفارغة أو `"null"` أو `javascript:`
///   أو محارف التحكم أو `userinfo` (`@`) أو المسارات/الاستعلامات أو القوائم متعددة الأصول (`InvalidAllowOrigin`).
/// - **الطرق والترويسات (دون حساسية لحالة الأحرف وبعد قصّ المسافات):** يجب أن تتضمن `allow_methods` الطريقة `"POST"`
///   (`MissingAllowedMethod`)، وأن تتضمن `allow_headers` كلًا من `"x-grpc-web"` و`"content-type"` (`MissingAllowedHeader`)
///   مع رفض `"*"` عند تفعيل بيانات الاعتماد (`WildcardAllowHeaderWithCredentials`)،
///   وأن تتضمن `expose_headers` كلًا من `"grpc-status"` و`"grpc-message"` (`MissingExposedHeader`).
pub fn validate_grpc_web_cors(_policy: &GrpcWebCorsPolicy) -> Result<(), GrpcWebError> {
    todo!("تحقّق من سلامة سياسة CORS لـ `gRPC-Web` في `validate_grpc_web_cors` بفشل مغلق")
}

#[cfg(test)]
#[path = "grpc_web_tests.rs"]
mod tests;
