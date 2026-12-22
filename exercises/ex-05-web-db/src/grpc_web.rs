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
    /// يحلّل ترويسة `Content-Type` (مع تجاهل معاملات مثل `; charset=utf-8` وحالة الأحرف).
    ///
    /// تلميح: خذ الجزء قبل `';'` عبر `split(';').next()`, ثم `trim().to_ascii_lowercase()`.
    pub fn parse(_header_value: &str) -> Result<Self, GrpcWebError> {
        todo!(
            "ميّز application/grpc-web[+proto] و application/grpc-web-text[+proto] وإلا UnsupportedContentType"
        )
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
/// 1. **إطار `Data(payload)`:** إن كان إطار `Trailers` قد سبق، أعد `Err(GrpcWebError::FrameAfterTrailers)`.
///    حوّل `payload.len()` عبر `u32::try_from` (وإلا `Err(GrpcWebError::FrameLengthOverflow { len })`)،
///    ثم اكتب العلم `0x00` والطول بـ 4 بايت `Big-Endian` ثم البايتات.
/// 2. **إطار `Trailers(headers)`:** إن كان إطار `Trailers` قد سبق، أعد `Err(GrpcWebError::DuplicateTrailers)`.
///    لكل زوج `(k, v)`:
///    - تحقّق أن `k` غير فارغ وجميع بايتاته ضمن محارف **RFC 9110 `tchar`** (`A-Z`, `a-z`, `0-9`,
///      `! # $ % & ' * + - . ^ _ \` | ~`)؛ وإلا أعد `Err(GrpcWebError::InvalidTrailerKey(k.clone()))`.
///    - تحقّق أن `v` خالٍ من `\r` و`\n` و`\0` و`0x7F` ومحارف التحكم `< 0x20` (باستثناء `\t`)؛
///      وإلا أعد `Err(GrpcWebError::InvalidTrailerValue(k.to_ascii_lowercase()))`.
///    - اجمع كل سطر بصيغة `"{}: {}\r\n"` بعد تحويل المفتاح لأحرف صغيرة (`to_ascii_lowercase()`),
///      حوّل الطول عبر `u32::try_from` (`FrameLengthOverflow`)، ثم اكتبه بعلم `0x80` وطول 4 بايت `Big-Endian`.
pub fn encode_grpc_web_frames(_frames: &[GrpcWebFrame]) -> Result<Vec<u8>, GrpcWebError> {
    todo!(
        "رمّز الإطارات مع التحقق من التذييل الطرفي (FrameAfterTrailers/DuplicateTrailers) و tchar ومنع حقن CR/LF/NUL و u32 overflow"
    )
}

/// يفك ترميز إطارات `gRPC-Web` السلكية مع فرض حدود `GrpcWebDecodeLimits` الثلاثية وقواعد التذييلات الطرفية:
///
/// 1. **قبل أي تخصيص:** إذا كان `input.len() > limits.max_total_bytes`، أعد فورًا
///    `Err(GrpcWebError::TotalBytesExceeded { total: input.len(), max: limits.max_total_bytes })`.
/// 2. داخل الحلقة: إذا كان `frames.len() >= limits.max_frames`، أعد
///    `Err(GrpcWebError::TooManyFrames { max: limits.max_frames })`.
/// 3. اقتطع ترويسة 5 بايت (`split_at_checked(5)` -> `TruncatedHeader`) واقرأ `flag` و `len` (`u32::from_be_bytes`).
/// 4. إذا كان `len > limits.max_frame_bytes`، أعد `Err(GrpcWebError::FrameTooLarge { len, max: limits.max_frame_bytes })`.
/// 5. اقتطع الحمولة (`split_at_checked(len)` -> `TruncatedPayload`).
/// 6. لعلم `0x00`: إذا سبق إطار تذييلات أعد `Err(GrpcWebError::FrameAfterTrailers)`؛ وإلا أضف `GrpcWebFrame::Data(payload.to_vec())`.
/// 7. لعلم `0x80`: إذا سبق إطار تذييلات أعد `Err(GrpcWebError::DuplicateTrailers)`؛ وإلا تحقّق من `UTF-8` (`InvalidTrailersUtf8`)،
///    وقسّم النص غير الفارغ بعد `strip_suffix("\r\n")` على `"\r\n"`؛ ارفض الأسطر الفارغة أو المحتوية على `\r`/`\n` منفرد
///    أو الفاقدة لـ `':'` بـ `MalformedTrailerLine`، وتحقق من `tchar` للمفتاح (`InvalidTrailerKey`)
///    وعدم وجود `\r`/`\n`/`\0`/محارف تحكم في القيمة بعد قصّ `' '`/`'\t'` (`InvalidTrailerValue`)، وطبّع الاسم لأحرف صغيرة.
/// 8. أي علم آخر -> `Err(GrpcWebError::UnsupportedFlag(other))`.
pub fn decode_grpc_web_frames(
    _input: &[u8],
    _limits: GrpcWebDecodeLimits,
) -> Result<Vec<GrpcWebFrame>, GrpcWebError> {
    todo!(
        "فك الإطارات مع فحص max_total_bytes و max_frames و max_frame_bytes والأعلام والتذييل الطرفي (FrameAfterTrailers/DuplicateTrailers) وصحة مفاتيح وقيم التذييلات"
    )
}

/// سياسة `CORS` الكاملة المطلوبة لعمل عملاء `gRPC-Web` في المتصفح (`Preflight` + `Expose-Headers`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcWebCorsPolicy {
    pub allow_origin: String,
    pub allow_credentials: bool,
    pub allow_methods: Vec<String>,
    pub allow_headers: Vec<String>,
    pub expose_headers: Vec<String>,
}

/// يتحقق من سلامة سياسة `CORS` لـ `gRPC-Web`:
///
/// 1. إذا كان `allow_credentials == true` و `allow_origin.trim() == "*"` -> `Err(GrpcWebError::WildcardWithCredentials)`.
/// 2. يجب أن تتضمن `allow_methods` الطريقة `"POST"` (دون حساسية لحالة الأحرف وبعد `trim()`),
///    وإلا أعد `Err(GrpcWebError::MissingAllowedMethod("POST"))`.
/// 3. إذا كان `allow_credentials == true` وتضمّنت `allow_headers` العنصر `"*"` (بعد `trim()`) -> `Err(GrpcWebError::WildcardAllowHeaderWithCredentials)`.
/// 4. يجب أن تتضمن `allow_headers` كلا الترويستين `"x-grpc-web"` و `"content-type"` (دون حساسية لحالة الأحرف وبعد `trim()`),
///    وإلا أعد `Err(GrpcWebError::MissingAllowedHeader(missing))`.
/// 5. يجب أن تتضمن `expose_headers` كلا الترويستين `"grpc-status"` و `"grpc-message"` (دون حساسية لحالة الأحرف وبعد `trim()`),
///    وإلا أعد `Err(GrpcWebError::MissingExposedHeader(missing))`.
pub fn validate_grpc_web_cors(_policy: &GrpcWebCorsPolicy) -> Result<(), GrpcWebError> {
    todo!(
        "تحقق من منع '*' مع credentials في origin و allow_headers، ومن POST و x-grpc-web و content-type و grpc-status و grpc-message"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_test_limits() -> GrpcWebDecodeLimits {
        GrpcWebDecodeLimits::new(1024, 16, 4096)
    }

    #[test]
    fn grpc_web_roundtrip_data_and_terminal_trailers_frames() {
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
        let data = GrpcWebFrame::Data(vec![0x01, 0x02]);
        let trailers = GrpcWebFrame::Trailers(vec![("grpc-status".into(), "0".into())]);
        assert_eq!(
            encode_grpc_web_frames(&[trailers.clone(), data.clone()]),
            Err(GrpcWebError::FrameAfterTrailers)
        );
        assert_eq!(
            encode_grpc_web_frames(&[trailers.clone(), trailers.clone()]),
            Err(GrpcWebError::DuplicateTrailers)
        );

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

        let good_cors = GrpcWebCorsPolicy {
            allow_origin: "https://app.example.com".into(),
            allow_credentials: true,
            allow_methods: vec!["post".into(), "OPTIONS".into()],
            allow_headers: vec![
                "X-Grpc-Web".into(),
                " content-type ".into(),
                "x-user-agent".into(),
                "grpc-timeout".into(),
            ],
            expose_headers: vec![
                "Grpc-Status".into(),
                " grpc-message ".into(),
                "grpc-status-details-bin".into(),
            ],
        };
        assert_eq!(validate_grpc_web_cors(&good_cors), Ok(()));

        let missing_post = GrpcWebCorsPolicy {
            allow_methods: vec!["GET".into(), "OPTIONS".into()],
            ..good_cors.clone()
        };
        assert_eq!(
            validate_grpc_web_cors(&missing_post),
            Err(GrpcWebError::MissingAllowedMethod("POST"))
        );

        let missing_x_grpc_web = GrpcWebCorsPolicy {
            allow_headers: vec!["content-type".into()],
            ..good_cors.clone()
        };
        assert_eq!(
            validate_grpc_web_cors(&missing_x_grpc_web),
            Err(GrpcWebError::MissingAllowedHeader("x-grpc-web"))
        );

        let missing_content_type = GrpcWebCorsPolicy {
            allow_headers: vec!["x-grpc-web".into()],
            ..good_cors.clone()
        };
        assert_eq!(
            validate_grpc_web_cors(&missing_content_type),
            Err(GrpcWebError::MissingAllowedHeader("content-type"))
        );

        let wildcard_headers_creds = GrpcWebCorsPolicy {
            allow_headers: vec!["*".into(), "x-grpc-web".into(), "content-type".into()],
            ..good_cors.clone()
        };
        assert_eq!(
            validate_grpc_web_cors(&wildcard_headers_creds),
            Err(GrpcWebError::WildcardAllowHeaderWithCredentials)
        );

        let missing_status = GrpcWebCorsPolicy {
            expose_headers: vec!["grpc-message".into()],
            ..good_cors.clone()
        };
        assert_eq!(
            validate_grpc_web_cors(&missing_status),
            Err(GrpcWebError::MissingExposedHeader("grpc-status"))
        );

        let wildcard_creds = GrpcWebCorsPolicy {
            allow_origin: "*".into(),
            ..good_cors
        };
        assert_eq!(
            validate_grpc_web_cors(&wildcard_creds),
            Err(GrpcWebError::WildcardWithCredentials)
        );
    }
}
