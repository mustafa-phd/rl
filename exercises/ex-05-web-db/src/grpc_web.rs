//! التمرين 8 (درس 5.1ب): ترميز وفك ترميز إطارات `gRPC-Web` السلكية (`0x00` للبيانات و`0x80` للتذييلات الطرفية)
//! مع حارس حجم الإطار الأقصى والتحقق من صحة التذييلات وسياسة `CORS` (`Access-Control-Expose-Headers`).

#![forbid(unsafe_code)]

/// علم إطار البيانات غير المضغوطة في بروتوكول `gRPC-Web`.
pub const GRPC_WEB_DATA_FLAG: u8 = 0x00;

/// علم إطار التذييلات (`Trailers`) الطرفي غير المضغوط في بروتوكول `gRPC-Web`.
pub const GRPC_WEB_TRAILER_FLAG: u8 = 0x80;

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
    /// وُجدت بيانات أو إطارات إضافية بعد إطار التذييلات الطرفي `0x80`.
    TrailingDataAfterTrailers,
    /// إطار التذييلات ليس نص `UTF-8` صالحًا.
    InvalidTrailersUtf8,
    /// سطر تذييل غير صالح (يفتقد `:` أو اسم الترويسة فارغ).
    MalformedTrailerLine(String),
    /// ترويسة `Content-Type` غير مدعومة لـ `gRPC-Web`.
    UnsupportedContentType(String),
    /// غياب ترويسة مطلوبة داخل `Access-Control-Expose-Headers`.
    MissingExposedHeader(&'static str),
    /// استخدام `Access-Control-Allow-Origin: *` مع `allow_credentials == true`.
    WildcardWithCredentials,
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

/// يرمّز سلسلة إطارات `gRPC-Web` بالصيغة السلكية: `[1-byte flag][4-byte big-endian length][payload]`.
///
/// - لإطار `Data(payload)`: علم `0x00` يليه طول `payload` بـ 4 بايت `Big-Endian` ثم البايتات.
/// - لإطار `Trailers(headers)`: اجمع كل زوج بصيغة `"{}: {}\r\n"` بعد تحويل المفتاح لأحرف صغيرة (`to_ascii_lowercase()`),
///   ثم اكتبه بعلم `0x80` وطول 4 بايت `Big-Endian`.
pub fn encode_grpc_web_frames(_frames: &[GrpcWebFrame]) -> Vec<u8> {
    todo!("رمّز كل إطار بصيغة [flag: u8][len: u32 BE][payload] مع صيغة key: value\\r\\n للتذييلات")
}

/// يفك ترميز إطارات `gRPC-Web` السلكية مع فرض سقف `max_frame_bytes` وقواعد التذييلات الطرفية:
///
/// 1. إذا ظهر أي بايت إضافي بعد إطار `0x80` (`Trailers`)، ارفض فورًا بـ `Err(GrpcWebError::TrailingDataAfterTrailers)`.
/// 2. اقتطع ترويسة 5 بايت (`split_at_checked(5)` -> `TruncatedHeader`) واقرأ `flag` و `len` (`u32::from_be_bytes`).
/// 3. إذا كان `len > max_frame_bytes`، أعد `Err(GrpcWebError::FrameTooLarge { len, max: max_frame_bytes })`.
/// 4. اقتطع الحمولة (`split_at_checked(len)` -> `TruncatedPayload`).
/// 5. لعلم `0x00`: أضف `GrpcWebFrame::Data(payload.to_vec())`.
/// 6. لعلم `0x80`: تحقّق من `UTF-8` (`InvalidTrailersUtf8`)، وقسّم على `"\r\n"` مع تجاهل الأسطر الفارغة،
///    وتحقّق أن كل سطر يحتوي `':'` واسم الترويسة بعد `trim()` غير فارغ (`MalformedTrailerLine`),
///    وطبّع الاسم إلى أحرف صغيرة، ثم علّم أن إطار التذييلات الطرفي قد استُقبل.
/// 7. أي علم آخر -> `Err(GrpcWebError::UnsupportedFlag(other))`.
pub fn decode_grpc_web_frames(
    _input: &[u8],
    _max_frame_bytes: usize,
) -> Result<Vec<GrpcWebFrame>, GrpcWebError> {
    todo!("فك الإطارات مع فحص max_frame_bytes والأعلام وصحة التذييلات ومنع أي إطار بعد 0x80")
}

/// سياسة `CORS` المطلوبة لعمل عملاء `gRPC-Web` في المتصفح.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcWebCorsPolicy {
    pub allow_origin: String,
    pub allow_credentials: bool,
    pub expose_headers: Vec<String>,
}

/// يتحقق من سلامة سياسة `CORS` لـ `gRPC-Web`:
///
/// 1. إذا كان `allow_credentials == true` و `allow_origin.trim() == "*"` -> `Err(GrpcWebError::WildcardWithCredentials)`.
/// 2. يجب أن تتضمن `expose_headers` كلا الترويستين `"grpc-status"` و `"grpc-message"` (دون حساسية لحالة الأحرف وبعد `trim()`),
///    وإلا أعد `Err(GrpcWebError::MissingExposedHeader(missing))`.
pub fn validate_grpc_web_cors(_policy: &GrpcWebCorsPolicy) -> Result<(), GrpcWebError> {
    todo!(
        "ارفض '*' مع allow_credentials، وتأكد من كشف grpc-status و grpc-message في expose_headers"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grpc_web_roundtrip_data_and_terminal_trailers_frames() {
        let frames = vec![
            GrpcWebFrame::Data(vec![0x08, 0x2a, 0x12, 0x04, b'r', b'u', b's', b't']),
            GrpcWebFrame::Trailers(vec![
                ("grpc-status".into(), "0".into()),
                ("grpc-message".into(), "ok".into()),
            ]),
        ];

        let wire = encode_grpc_web_frames(&frames);
        assert_eq!(wire[0], GRPC_WEB_DATA_FLAG);
        let decoded = decode_grpc_web_frames(&wire, 1024).unwrap();
        assert_eq!(decoded, frames);
    }

    #[test]
    fn grpc_web_decoder_enforces_max_frame_size_flags_and_terminal_trailer_validation() {
        // 1) تجاوز السقف الأقصى لحجم الإطار
        let oversized = encode_grpc_web_frames(&[GrpcWebFrame::Data(vec![0u8; 128])]);
        assert_eq!(
            decode_grpc_web_frames(&oversized, 64),
            Err(GrpcWebError::FrameTooLarge { len: 128, max: 64 })
        );

        // 2) علم غير مدعوم
        let bad_flag = [0x01, 0x00, 0x00, 0x00, 0x00];
        assert_eq!(
            decode_grpc_web_frames(&bad_flag, 64),
            Err(GrpcWebError::UnsupportedFlag(0x01))
        );

        // 3) منع أي إطار بعد إطار التذييلات الطرفي 0x80
        let non_terminal = encode_grpc_web_frames(&[
            GrpcWebFrame::Trailers(vec![("grpc-status".into(), "0".into())]),
            GrpcWebFrame::Data(vec![0x01, 0x02]),
        ]);
        assert_eq!(
            decode_grpc_web_frames(&non_terminal, 1024),
            Err(GrpcWebError::TrailingDataAfterTrailers)
        );

        // 4) رفض سطر تذييل فاسد (بلا نقطتين أو باسم فارغ)
        let mut malformed_trailer = vec![GRPC_WEB_TRAILER_FLAG];
        let bad_line = b": missing-name\r\n";
        malformed_trailer.extend_from_slice(&(bad_line.len() as u32).to_be_bytes());
        malformed_trailer.extend_from_slice(bad_line);
        assert_eq!(
            decode_grpc_web_frames(&malformed_trailer, 1024),
            Err(GrpcWebError::MalformedTrailerLine(
                ": missing-name".to_string()
            ))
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
            expose_headers: vec![
                "Grpc-Status".into(),
                " grpc-message ".into(),
                "grpc-status-details-bin".into(),
            ],
        };
        assert_eq!(validate_grpc_web_cors(&good_cors), Ok(()));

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
