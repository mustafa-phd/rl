//! التمرين 8 (درس 5.1ب): ترميز وفك ترميز إطارات `gRPC-Web` السلكية (`0x00` للبيانات و`0x80` للتذييلات الطرفية)
//! مع حدود فك الترميز الثلاثية (`GrpcWebDecodeLimits`: `max_frame_bytes` و`max_frames` و`max_total_bytes`)
//! والتحقق الصارم من مفاتيح وقيم التذييلات وسياسة `CORS` الكاملة (`Preflight` و`Expose-Headers`).

#![forbid(unsafe_code)]

/// علم إطار البيانات غير المضغوطة في بروتوكول `gRPC-Web`.
pub const GRPC_WEB_DATA_FLAG: u8 = 0x00;

/// علم إطار التذييلات (`Trailers`) الطرفي غير المضغوط في بروتوكول `gRPC-Web`.
pub const GRPC_WEB_TRAILER_FLAG: u8 = 0x80;

/// حدود فك ترميز إطارات `gRPC-Web` لمنع استنزاف الذاكرة أو المعالج عبر إغراق الإطارات الصغيرة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrpcWebDecodeLimits {
    /// الحد الأقصى لطول حمولة إطار واحد بالبايت.
    pub max_frame_bytes: usize,
    /// الحد الأقصى لعدد الإطارات في تدفق واحد.
    pub max_frames: usize,
    /// الحد الأقصى لإجمالي البايتات السلكية المفكّكة في التدفق.
    pub max_total_bytes: usize,
}

impl GrpcWebDecodeLimits {
    /// يُنشئ حدودًا صريحة لفك ترميز إطارات `gRPC-Web`.
    pub const fn new(max_frame_bytes: usize, max_frames: usize, max_total_bytes: usize) -> Self {
        Self {
            max_frame_bytes,
            max_frames,
            max_total_bytes,
        }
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
        todo!("implement GrpcWebContentType::parse")
    }
}

/// إطار `gRPC-Web` مفرد: إما بيانات Protobuf (`0x00`) أو تذييلات طرفية (`0x80`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrpcWebFrame {
    Data(Vec<u8>),
    Trailers(Vec<(String, String)>),
}

/// يرمّز سلسلة إطارات `gRPC-Web` بالصيغة السلكية: `[1-byte flag][4-byte big-endian length][payload]`
/// مع فرض قواعد التذييل الطرفي والدفاع ضد حقن التذييلات:
///
/// 1. **إطار `Data(payload)`:** إن كان إطار `Trailers` قد سبق، أعد `FrameAfterTrailers`.
///    تحقّق أن طول الحمولة يسع داخل `u32` (وإلا `FrameLengthOverflow`)،
///    ثم اكتب العلم `0x00` والطول بـ 4 بايت `Big-Endian` متبوعًا بالحمولة.
/// 2. **إطار `Trailers(headers)`:** إن كان إطار `Trailers` قد سبق، أعد `DuplicateTrailers`.
///    لكل زوج `(k, v)`:
///    - تحقّق أن `k` غير فارغ وجميع بايتاته ضمن محارف **RFC 9110 `tchar`** (`A-Z`, `a-z`, `0-9`,
///      `! # $ % & ' * + - . ^ _ \` | ~`)؛ وإلا أعد `InvalidTrailerKey`.
///    - تحقّق أن `v` خالٍ من `\r` و`\n` و`\0` و`0x7F` ومحارف التحكم `< 0x20` (باستثناء `\t`)؛
///      وإلا أعد `InvalidTrailerValue` باسم المفتاح بأحرف صغيرة.
///    - اجمع كل سطر بصيغة `"<lowercase-key>: <value>\r\n"`، تحقّق من سعة الطول في `u32` (`FrameLengthOverflow`)،
///      ثم اكتبه بعلم `0x80` وطول 4 بايت `Big-Endian`.
pub fn encode_grpc_web_frames(_frames: &[GrpcWebFrame]) -> Result<Vec<u8>, GrpcWebError> {
    todo!("implement encode_grpc_web_frames")
}

/// يفك ترميز إطارات `gRPC-Web` السلكية مع فرض حدود `GrpcWebDecodeLimits` الثلاثية وقواعد التذييلات الطرفية:
///
/// 1. **قبل أي تخصيص:** إذا تجاوز الطول الإجمالي للمدخل `max_total_bytes`، أعد فورًا `TotalBytesExceeded`.
/// 2. عند بلوغ عدد الإطارات المفكّكة سقف `max_frames`، أعد `TooManyFrames`.
/// 3. اقرأ ترويسة 5 بايت (علم 1 بايت + طول `Big-Endian` من 4 بايت؛ وإلا `TruncatedHeader`).
/// 4. إذا تجاوز الطول المعلن `max_frame_bytes` أعد `FrameTooLarge`؛ وإذا نقصت الحمولة أعد `TruncatedPayload`.
/// 5. لعلم `0x00`: ارفض وجوده بعد إطار تذييلات (`FrameAfterTrailers`)، وإلا أضف إطار بيانات.
/// 6. لعلم `0x80`: ارفض تكرار التذييلات (`DuplicateTrailers`)، تحقّق من صحة `UTF-8` (`InvalidTrailersUtf8`)،
///    اقطع `"\r\n"` الختامية الاختيارية وقسّم الأسطر على `"\r\n"`؛ ارفض الأسطر الفارغة أو المحتوية على `\r`/`\n` منفرد
///    أو الفاقدة لـ `':'` بـ `MalformedTrailerLine`، وتحقق من `tchar` للمفتاح (`InvalidTrailerKey`)
///    وسلامة القيمة بعد قصّ المسافات/الجدولة (`InvalidTrailerValue`) مع تطبيع المفتاح لأحرف صغيرة.
/// 7. أي علم آخر -> `UnsupportedFlag`.
pub fn decode_grpc_web_frames(
    _input: &[u8],
    _limits: GrpcWebDecodeLimits,
) -> Result<Vec<GrpcWebFrame>, GrpcWebError> {
    todo!("implement decode_grpc_web_frames")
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

/// يتحقق من سلامة سياسة `CORS` لـ `gRPC-Web`:
///
/// 1. تحقّق من `allow_origin` بشكل صارم (مطابق لعقد `authority-primitives`):
///    - إذا احتوى على محارف تحكم (`\r`, `\n`, `\0`, ...) أو كان فارغًا/مسافات فقط -> `Err(GrpcWebError::InvalidAllowOrigin(...))`.
///    - إذا كان `allow_credentials == true` و `allow_origin.trim() == "*"` -> `Err(GrpcWebError::WildcardWithCredentials)`.
///    - القيمة `"*"` الحرفية مسموحة فقط عند `allow_credentials == false`.
///    - أي قيمة أخرى يجب أن تكون أصل `http://` أو `https://` مجردًا وصالحًا (مضيف DNS أو IPv6 مع منفذ صارم اختياري)،
///      مع رفض `"null"` (دون حساسية لحالة الأحرف) ومخطط `javascript:` و`userinfo` (`@`) والمسارات (`/`, `?`, `#`)
///      والقوائم متعددة الأصول المفصولة بفواصل أو مسافات -> `Err(GrpcWebError::InvalidAllowOrigin(...))`.
/// 2. يجب أن تتضمن `allow_methods` الطريقة `"POST"` (دون حساسية لحالة الأحرف وبعد `trim()`)،
///    وإلا أعد `Err(GrpcWebError::MissingAllowedMethod("POST"))`.
/// 3. إذا كان `allow_credentials == true` وتضمّنت `allow_headers` العنصر `"*"` (بعد `trim()`) -> `Err(GrpcWebError::WildcardAllowHeaderWithCredentials)`.
/// 4. يجب أن تتضمن `allow_headers` كلا الترويستين `"x-grpc-web"` و `"content-type"` (دون حساسية لحالة الأحرف وبعد `trim()`)،
///    وإلا أعد `Err(GrpcWebError::MissingAllowedHeader(missing))`.
/// 5. يجب أن تتضمن `expose_headers` كلا الترويستين `"grpc-status"` و `"grpc-message"` (دون حساسية لحالة الأحرف وبعد `trim()`)،
///    وإلا أعد `Err(GrpcWebError::MissingExposedHeader(missing))`.
pub fn validate_grpc_web_cors(_policy: &GrpcWebCorsPolicy) -> Result<(), GrpcWebError> {
    todo!("implement validate_grpc_web_cors")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_test_limits() -> GrpcWebDecodeLimits {
        GrpcWebDecodeLimits::new(1024, 16, 4096)
    }

    #[test]
    fn grpc_web_roundtrip_data_and_terminal_trailers_frames() {
        let ast = ex_guard_kit::ParsedSource::parse(include_str!("grpc_web.rs"))
            .expect("grpc_web.rs must parse cleanly");
        ast.assert_non_exhaustive("src/grpc_web.rs", &["GrpcWebError"])
            .expect("حارس #[non_exhaustive] على GrpcWebError");

        let frames = vec![
            GrpcWebFrame::Data(vec![0x08, 0x2a, 0x12, 0x04, b'r', b'u', b's', b't']),
            GrpcWebFrame::Trailers(vec![
                ("grpc-status".into(), "0".into()),
                ("grpc-message".into(), "ok".into()),
            ]),
        ];

        let wire = encode_grpc_web_frames(&frames).unwrap();
        assert_eq!(wire[0], GRPC_WEB_DATA_FLAG);
        let decoded = decode_grpc_web_frames(&wire, GrpcWebDecodeLimits::default()).unwrap();
        assert_eq!(decoded, frames);
    }

    #[test]
    fn grpc_web_rejects_trailer_injection_and_non_terminal_framing() {
        // 1) رفض مفاتيح تذييل خارج RFC 9110 tchar
        for bad_key in ["", "grpc:status", "grpc status", "x-a\r\nx-b", "x-a\nx-b"] {
            assert_eq!(
                encode_grpc_web_frames(&[GrpcWebFrame::Trailers(vec![(
                    bad_key.into(),
                    "0".into(),
                )])]),
                Err(GrpcWebError::InvalidTrailerKey(bad_key.into()))
            );
        }

        // 2) رفض قيم تذييل تحتوي CR/LF/NUL أو محرف تحكم غير مسموح
        for bad_val in [
            "ok\r\ngrpc-status: 0",
            "ok\rbad",
            "ok\nbad",
            "ok\0bad",
            "ok\x01bad",
            "ok\x7fbad",
        ] {
            assert_eq!(
                encode_grpc_web_frames(&[GrpcWebFrame::Trailers(vec![(
                    "Grpc-Message".into(),
                    bad_val.into(),
                )])]),
                Err(GrpcWebError::InvalidTrailerValue("grpc-message".into()))
            );
        }

        // 3) رفض إطار بيانات بعد التذييلات أو تذييل مكرر عند الترميز وفك الترميز
        let data_frame = || GrpcWebFrame::Data(vec![0x01, 0x02]);
        let trailers_frame = || GrpcWebFrame::Trailers(vec![("grpc-status".into(), "0".into())]);
        assert_eq!(
            encode_grpc_web_frames(&[trailers_frame(), data_frame()]),
            Err(GrpcWebError::FrameAfterTrailers)
        );
        assert_eq!(
            encode_grpc_web_frames(&[trailers_frame(), trailers_frame()]),
            Err(GrpcWebError::DuplicateTrailers)
        );

        let data = data_frame();
        let trailers = trailers_frame();
        let mut wire_after = encode_grpc_web_frames(std::slice::from_ref(&trailers)).unwrap();
        wire_after.extend_from_slice(&encode_grpc_web_frames(std::slice::from_ref(&data)).unwrap());
        assert_eq!(
            decode_grpc_web_frames(&wire_after, default_test_limits()),
            Err(GrpcWebError::FrameAfterTrailers)
        );

        let mut wire_dup = encode_grpc_web_frames(std::slice::from_ref(&trailers)).unwrap();
        wire_dup
            .extend_from_slice(&encode_grpc_web_frames(std::slice::from_ref(&trailers)).unwrap());
        assert_eq!(
            decode_grpc_web_frames(&wire_dup, default_test_limits()),
            Err(GrpcWebError::DuplicateTrailers)
        );
    }

    #[test]
    fn grpc_web_decoder_enforces_max_frame_size_flags_and_trailer_validation() {
        // 1) تجاوز السقف الأقصى لحجم الإطار
        let oversized = encode_grpc_web_frames(&[GrpcWebFrame::Data(vec![0u8; 128])]).unwrap();
        assert_eq!(
            decode_grpc_web_frames(&oversized, GrpcWebDecodeLimits::new(64, 16, 1024)),
            Err(GrpcWebError::FrameTooLarge { len: 128, max: 64 })
        );

        // 2) علم غير مدعوم
        let bad_flag = [0x01, 0x00, 0x00, 0x00, 0x00];
        assert_eq!(
            decode_grpc_web_frames(&bad_flag, GrpcWebDecodeLimits::new(64, 16, 1024)),
            Err(GrpcWebError::UnsupportedFlag(0x01))
        );

        // 3) إغراق إطارات صغيرة يتجاوز max_frames
        let many_small = vec![GrpcWebFrame::Data(vec![1]); 5];
        let flood_wire = encode_grpc_web_frames(&many_small).unwrap();
        assert_eq!(
            decode_grpc_web_frames(&flood_wire, GrpcWebDecodeLimits::new(64, 4, 1024)),
            Err(GrpcWebError::TooManyFrames { max: 4 })
        );

        // 4) تجاوز الميزانية الكلية max_total_bytes
        assert_eq!(
            decode_grpc_web_frames(&flood_wire, GrpcWebDecodeLimits::new(64, 16, 16)),
            Err(GrpcWebError::TotalBytesExceeded {
                total: flood_wire.len(),
                max: 16,
            })
        );

        // 5) رفض أسطر ومفاتيح وقيم التذييلات الفاسدة أثناء فك الترميز
        let raw_trailer = |payload: &[u8]| -> Vec<u8> {
            let mut buf = vec![GRPC_WEB_TRAILER_FLAG];
            buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            buf.extend_from_slice(payload);
            buf
        };

        assert!(matches!(
            decode_grpc_web_frames(
                &raw_trailer(b"grpc-status: 0\ngrpc-message: ok\n"),
                default_test_limits()
            ),
            Err(GrpcWebError::MalformedTrailerLine(_))
        ));
        assert_eq!(
            decode_grpc_web_frames(&raw_trailer(b": missing-name\r\n"), default_test_limits()),
            Err(GrpcWebError::InvalidTrailerKey(String::new()))
        );
        assert_eq!(
            decode_grpc_web_frames(&raw_trailer(b"bad key: 0\r\n"), default_test_limits()),
            Err(GrpcWebError::InvalidTrailerKey("bad key".into()))
        );
        assert_eq!(
            decode_grpc_web_frames(&raw_trailer(b"grpc-status: 0\0\r\n"), default_test_limits()),
            Err(GrpcWebError::InvalidTrailerValue("grpc-status".into()))
        );
    }

    #[test]
    fn grpc_web_content_type_and_cors_policy_validation() {
        assert_eq!(
            GrpcWebContentType::parse("application/grpc-web+proto"),
            Ok(GrpcWebContentType::Proto)
        );
        assert_eq!(
            GrpcWebContentType::parse("application/grpc-web-text; charset=utf-8"),
            Ok(GrpcWebContentType::Text)
        );
        assert!(GrpcWebContentType::parse("application/json").is_err());

        let default_methods = || vec!["post".into(), "OPTIONS".into()];
        let default_headers = || {
            vec![
                "X-Grpc-Web".into(),
                " content-type ".into(),
                "x-user-agent".into(),
                "grpc-timeout".into(),
            ]
        };
        let default_expose = || {
            vec![
                "Grpc-Status".into(),
                " grpc-message ".into(),
                "grpc-status-details-bin".into(),
            ]
        };

        let valid = GrpcWebCorsPolicy::try_new(
            "https://app.example.com",
            true,
            default_methods(),
            default_headers(),
            default_expose(),
        )
        .expect("valid CORS policy should construct");
        assert_eq!(validate_grpc_web_cors(&valid), Ok(()));
        assert_eq!(valid.allow_origin(), "https://app.example.com");
        assert!(valid.allow_credentials());

        assert_eq!(
            GrpcWebCorsPolicy::try_new(
                "https://app.example.com",
                true,
                vec!["GET".into(), "OPTIONS".into()],
                default_headers(),
                default_expose(),
            ),
            Err(GrpcWebError::MissingAllowedMethod("POST"))
        );

        assert_eq!(
            GrpcWebCorsPolicy::try_new(
                "https://app.example.com",
                true,
                default_methods(),
                vec!["content-type".into()],
                default_expose(),
            ),
            Err(GrpcWebError::MissingAllowedHeader("x-grpc-web"))
        );

        assert_eq!(
            GrpcWebCorsPolicy::try_new(
                "https://app.example.com",
                true,
                default_methods(),
                vec!["x-grpc-web".into()],
                default_expose(),
            ),
            Err(GrpcWebError::MissingAllowedHeader("content-type"))
        );

        assert_eq!(
            GrpcWebCorsPolicy::try_new(
                "https://app.example.com",
                true,
                default_methods(),
                vec!["*".into(), "x-grpc-web".into(), "content-type".into()],
                default_expose(),
            ),
            Err(GrpcWebError::WildcardAllowHeaderWithCredentials)
        );

        assert_eq!(
            GrpcWebCorsPolicy::try_new(
                "https://app.example.com",
                true,
                default_methods(),
                default_headers(),
                vec!["grpc-message".into()],
            ),
            Err(GrpcWebError::MissingExposedHeader("grpc-status"))
        );

        assert_eq!(
            GrpcWebCorsPolicy::try_new(
                "*",
                true,
                default_methods(),
                default_headers(),
                default_expose(),
            ),
            Err(GrpcWebError::WildcardWithCredentials)
        );

        let wildcard_no_creds = GrpcWebCorsPolicy::try_new(
            "*",
            false,
            default_methods(),
            default_headers(),
            default_expose(),
        )
        .expect("wildcard origin without credentials should be accepted");
        assert_eq!(validate_grpc_web_cors(&wildcard_no_creds), Ok(()));

        for bad_origin in [
            "",
            "   ",
            "null",
            "NULL",
            "javascript:alert(1)",
            "https://app.example.com\r\nX-Injected: 1",
            "https://app.example.com/path",
            "https://a.example.com, https://b.example.com",
            "https://a.example.com,https://b.example.com",
        ] {
            assert_eq!(
                GrpcWebCorsPolicy::try_new(
                    bad_origin,
                    true,
                    default_methods(),
                    default_headers(),
                    default_expose(),
                ),
                Err(GrpcWebError::InvalidAllowOrigin(bad_origin.into())),
                "expected invalid allow_origin to fail: {bad_origin:?}"
            );
        }
    }
}
