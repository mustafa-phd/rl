//! الدرس 5.1ب: ترميز وفك ترميز إطارات `gRPC-Web` السلكية (`0x00` للبيانات و`0x80` للتذييلات)
//! والتحقق من ترويسات `CORS` الإلزامية (`Access-Control-Expose-Headers`) وأنواع المحتوى.

use thiserror::Error;
use token_primitives::{base64url_decode, base64url_encode};

/// علم إطار البيانات غير المضغوطة في بروتوكول `gRPC-Web`.
pub const GRPC_WEB_DATA_FLAG: u8 = 0x00;

/// علم إطار التذييلات (`Trailers`) غير المضغوطة في بروتوكول `gRPC-Web`.
pub const GRPC_WEB_TRAILER_FLAG: u8 = 0x80;

/// أخطاء تأطير وفك إطارات `gRPC-Web` والتحقق من سياسة `CORS`.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum GrpcWebError {
    #[error("truncated gRPC-Web frame header (expected 5 bytes)")]
    TruncatedHeader,
    #[error("truncated gRPC-Web frame payload")]
    TruncatedPayload,
    #[error("unsupported gRPC-Web frame flag: 0x{0:02x}")]
    UnsupportedFlag(u8),
    #[error("gRPC-Web frame length {len} exceeds maximum allowed {max}")]
    FrameTooLarge { len: usize, max: usize },
    #[error("invalid UTF-8 in gRPC-Web trailers frame")]
    InvalidTrailersUtf8,
    #[error("malformed trailer line: {0}")]
    MalformedTrailerLine(String),
    #[error("unsupported gRPC-Web Content-Type: {0}")]
    UnsupportedContentType(String),
    #[error("missing required CORS expose header: {0}")]
    MissingExposedHeader(&'static str),
    #[error("wildcard CORS origin '*' is forbidden when credentials are enabled")]
    WildcardWithCredentials,
}

/// نوع المحتوى السلكي المدعوم في `gRPC-Web`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrpcWebContentType {
    /// ثنائي خام فوق HTTP/1.1 أو HTTP/2 (`application/grpc-web+proto`).
    Proto,
    /// مرمّز نصيًا بـ Base64 للوسائط النصية (`application/grpc-web-text`).
    Text,
}

impl GrpcWebContentType {
    /// يحلّل ترويسة `Content-Type` للتمييز بين الوضع الثنائي والنصي.
    pub fn parse(header_value: &str) -> Result<Self, GrpcWebError> {
        let base = header_value
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        match base.as_str() {
            "application/grpc-web" | "application/grpc-web+proto" => Ok(Self::Proto),
            "application/grpc-web-text" | "application/grpc-web-text+proto" => Ok(Self::Text),
            _ => Err(GrpcWebError::UnsupportedContentType(
                header_value.to_string(),
            )),
        }
    }
}

/// إطار `gRPC-Web` مفرد: إما حمولة Protobuf (`0x00`) أو تذييلات الحالة (`0x80`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrpcWebFrame {
    Data(Vec<u8>),
    Trailers(Vec<(String, String)>),
}

/// يرمّز سلسلة إطارات `gRPC-Web` بالصيغة السلكية: `[1-byte flag][4-byte big-endian length][payload]`.
pub fn encode_grpc_web_frames(frames: &[GrpcWebFrame]) -> Vec<u8> {
    let mut out = Vec::new();
    for frame in frames {
        match frame {
            GrpcWebFrame::Data(payload) => {
                out.push(GRPC_WEB_DATA_FLAG);
                let len = u32::try_from(payload.len()).expect("frame fits in u32");
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(payload);
            }
            GrpcWebFrame::Trailers(headers) => {
                let mut block = String::new();
                for (k, v) in headers {
                    block.push_str(&k.to_ascii_lowercase());
                    block.push_str(": ");
                    block.push_str(v);
                    block.push_str("\r\n");
                }
                let bytes = block.as_bytes();
                out.push(GRPC_WEB_TRAILER_FLAG);
                let len = u32::try_from(bytes.len()).expect("trailer fits in u32");
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(bytes);
            }
        }
    }
    out
}

/// يفك ترميز إطارات `gRPC-Web` السلكية مع فرض سقف `max_frame_bytes` ضد هجمات استنزاف الذاكرة.
pub fn decode_grpc_web_frames(
    mut input: &[u8],
    max_frame_bytes: usize,
) -> Result<Vec<GrpcWebFrame>, GrpcWebError> {
    let mut frames = Vec::new();
    while !input.is_empty() {
        let Some((header, rest)) = input.split_at_checked(5) else {
            return Err(GrpcWebError::TruncatedHeader);
        };
        let flag = header[0];
        let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
        if len > max_frame_bytes {
            return Err(GrpcWebError::FrameTooLarge {
                len,
                max: max_frame_bytes,
            });
        }
        let Some((payload, tail)) = rest.split_at_checked(len) else {
            return Err(GrpcWebError::TruncatedPayload);
        };
        input = tail;

        match flag {
            GRPC_WEB_DATA_FLAG => frames.push(GrpcWebFrame::Data(payload.to_vec())),
            GRPC_WEB_TRAILER_FLAG => {
                let text =
                    std::str::from_utf8(payload).map_err(|_| GrpcWebError::InvalidTrailersUtf8)?;
                let mut trailers = Vec::new();
                for line in text.split("\r\n").filter(|l| !l.is_empty()) {
                    let Some((k, v)) = line.split_once(':') else {
                        return Err(GrpcWebError::MalformedTrailerLine(line.to_string()));
                    };
                    trailers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
                }
                frames.push(GrpcWebFrame::Trailers(trailers));
            }
            other => return Err(GrpcWebError::UnsupportedFlag(other)),
        }
    }
    Ok(frames)
}

/// يرمّز الإطارات لوضع نصي آمن عبر Base64url (محاكاة مبدأ `grpc-web-text`).
pub fn encode_grpc_web_text_demo(frames: &[GrpcWebFrame]) -> String {
    base64url_encode(&encode_grpc_web_frames(frames))
}

/// يفك ترميز الإطارات من الوضع النصي مع تطبيق سقف حجم الإطار.
pub fn decode_grpc_web_text_demo(
    encoded: &str,
    max_frame_bytes: usize,
) -> Result<Vec<GrpcWebFrame>, GrpcWebError> {
    let raw = base64url_decode(encoded).map_err(|_| GrpcWebError::TruncatedPayload)?;
    decode_grpc_web_frames(&raw, max_frame_bytes)
}

/// سياسة `CORS` المطلوبة لعمل عملاء `gRPC-Web` في المتصفح دون فقدان `grpc-status`.
#[derive(Debug, Clone)]
pub struct GrpcWebCorsPolicy {
    pub allow_origin: String,
    pub allow_credentials: bool,
    pub expose_headers: Vec<String>,
}

/// يتحقق من أن سياسة `CORS` تكشف `grpc-status` و`grpc-message` للمتصفح وتمنع `*` مع بيانات الاعتماد.
pub fn validate_grpc_web_cors(policy: &GrpcWebCorsPolicy) -> Result<(), GrpcWebError> {
    if policy.allow_credentials && policy.allow_origin.trim() == "*" {
        return Err(GrpcWebError::WildcardWithCredentials);
    }
    let exposed_lower: Vec<String> = policy
        .expose_headers
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();
    for required in ["grpc-status", "grpc-message"] {
        if !exposed_lower.iter().any(|h| h == required) {
            return Err(GrpcWebError::MissingExposedHeader(required));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grpc_web_roundtrip_data_and_trailers_frames() {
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

        // اختبار الوضع النصي (grpc-web-text)
        let text_wire = encode_grpc_web_text_demo(&frames);
        assert_eq!(decode_grpc_web_text_demo(&text_wire, 1024).unwrap(), frames);
    }

    #[test]
    fn grpc_web_decoder_enforces_max_frame_size_and_validates_flags() {
        let oversized = encode_grpc_web_frames(&[GrpcWebFrame::Data(vec![0u8; 128])]);
        assert_eq!(
            decode_grpc_web_frames(&oversized, 64),
            Err(GrpcWebError::FrameTooLarge { len: 128, max: 64 })
        );

        let bad_flag = [0x01, 0x00, 0x00, 0x00, 0x00];
        assert_eq!(
            decode_grpc_web_frames(&bad_flag, 64),
            Err(GrpcWebError::UnsupportedFlag(0x01))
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
                "grpc-status".into(),
                "grpc-message".into(),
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
