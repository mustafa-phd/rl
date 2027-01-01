//! الدرس 5.1ب: ترميز وفك ترميز إطارات `gRPC-Web` السلكية (`0x00` للبيانات و`0x80` للتذييلات)
//! مع ترميز Base64 القياسي المبطَّن لـ `grpc-web-text` والتحقق الكامل من سياسة `CORS`.

pub use authority_primitives::CorsCredentialsMode;
use authority_primitives::{AuthorityError, CorsAllowOrigin, HttpOrigin, ValidatedAuthority};
use thiserror::Error;
use token_primitives::InlineLabel;

/// علم إطار البيانات غير المضغوطة في بروتوكول `gRPC-Web`.
pub const GRPC_WEB_DATA_FLAG: u8 = 0x00;

/// علم إطار التذييلات (`Trailers`) غير المضغوطة في بروتوكول `gRPC-Web`.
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
/// أو قيم غير محدودة مثل `usize::MAX` عبر قوالب الهياكل المباشرة:
///
/// ```compile_fail,E0451
/// use level_05_web_db::grpc_web::GrpcWebDecodeLimits;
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
    /// أو التي تتجاوز السقوف الأمنية العليا ([`MAX_ALLOWED_FRAME_BYTES`]، [`MAX_ALLOWED_FRAMES`]،
    /// [`MAX_ALLOWED_TOTAL_BYTES`]).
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

/// أخطاء تأطير وفك إطارات `gRPC-Web` والتحقق من سياسة `CORS` بصفر تخصيصات كومة (`Copy`).
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum GrpcWebError {
    #[error("truncated gRPC-Web frame header (expected 5 bytes)")]
    TruncatedHeader,
    #[error("truncated gRPC-Web frame payload")]
    TruncatedPayload,
    #[error("invalid standard padded Base64 in gRPC-Web text payload")]
    InvalidBase64,
    #[error("unsupported gRPC-Web frame flag: 0x{0:02x}")]
    UnsupportedFlag(u8),
    #[error("gRPC-Web frame length {len} exceeds maximum allowed {max}")]
    FrameTooLarge { len: usize, max: usize },
    #[error("gRPC-Web frame length {len} exceeds u32 wire limit")]
    FrameLengthOverflow { len: usize },
    #[error("gRPC-Web frame count exceeds maximum allowed {max}")]
    TooManyFrames { max: usize },
    #[error("gRPC-Web total bytes {total} exceeds maximum allowed {max}")]
    TotalBytesExceeded { total: usize, max: usize },
    #[error("unexpected frame after terminal gRPC-Web trailers frame")]
    FrameAfterTrailers,
    #[error("duplicate gRPC-Web trailers frame (at most one terminal trailers frame is allowed)")]
    DuplicateTrailers,
    #[error("invalid UTF-8 in gRPC-Web trailers frame")]
    InvalidTrailersUtf8,
    #[error("malformed trailer line: {0}")]
    MalformedTrailerLine(InlineLabel),
    #[error("invalid trailer key: {0}")]
    InvalidTrailerKey(InlineLabel),
    #[error("invalid trailer value for key '{0}'")]
    InvalidTrailerValue(InlineLabel),
    #[error("unsupported gRPC-Web Content-Type: {0}")]
    UnsupportedContentType(InlineLabel),
    #[error("missing required CORS allow method: {0}")]
    MissingAllowedMethod(&'static str),
    #[error("missing required CORS allow header: {0}")]
    MissingAllowedHeader(&'static str),
    #[error("missing required CORS expose header: {0}")]
    MissingExposedHeader(&'static str),
    #[error("wildcard CORS origin '*' is forbidden when credentials are enabled")]
    WildcardWithCredentials,
    #[error("invalid CORS allow origin: {0}")]
    InvalidAllowOrigin(InlineLabel),
    #[error("wildcard CORS allow header '*' is forbidden when credentials are enabled")]
    WildcardAllowHeaderWithCredentials,
    #[error("output buffer reservation failed due to memory exhaustion")]
    AllocationFailed,
    #[error("gRPC-Web max_frame_bytes must be greater than zero")]
    ZeroMaxFrameBytes,
    #[error("gRPC-Web max_frames must be greater than zero")]
    ZeroMaxFrames,
    #[error("gRPC-Web max_total_bytes must be greater than zero")]
    ZeroMaxTotalBytes,
    #[error("gRPC-Web decode limit '{field}' ({value}) exceeds maximum allowed ({max})")]
    DecodeLimitTooLarge {
        field: &'static str,
        value: usize,
        max: usize,
    },
}

mod codec;
pub use codec::{
    GrpcWebContentType, GrpcWebFrame, GrpcWebFrameIter, GrpcWebFrameRef, GrpcWebTrailersRef,
    decode_grpc_web_frames, encode_grpc_web_frames,
};

#[path = "grpc_web_text.rs"]
mod text;
#[cfg(test)]
use text::exact_base64_decoded_len;
pub use text::{decode_grpc_web_text_demo, decode_grpc_web_text_into, encode_grpc_web_text_demo};

/// سياسة `CORS` الكاملة المطلوبة لعمل عملاء `gRPC-Web` في المتصفح (Preflight + Expose-Headers).
///
/// الحقول خاصة ويُخزَّن `allow_origin` بصيغته المحقَّقة ([`CorsAllowOrigin`]) مع وضع بيانات
/// الاعتماد الصريح ([`CorsCredentialsMode`]) لمنع تمرير أصول غير صالحة أو البدل `*` مع
/// `CorsCredentialsMode::AllowCredentials` ومنع إعادة التحليل في كل طلب:
///
/// ```compile_fail,E0451
/// use authority_primitives::{CorsAllowOrigin, CorsCredentialsMode};
/// use level_05_web_db::grpc_web::GrpcWebCorsPolicy;
///
/// // ❌ خطأ ترجمة E0451: حقول GrpcWebCorsPolicy خاصة ولا يمكن بناؤها مباشرة دون المرور عبر try_new
/// let _forged = GrpcWebCorsPolicy {
///     allow_origin: CorsAllowOrigin::Wildcard,
///     allow_credentials: CorsCredentialsMode::AllowCredentials,
///     allow_methods: vec![],
///     allow_headers: vec![],
///     expose_headers: vec![],
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcWebCorsPolicy {
    allow_origin: CorsAllowOrigin,
    allow_credentials: CorsCredentialsMode,
    allow_methods: Vec<String>,
    allow_headers: Vec<String>,
    expose_headers: Vec<String>,
}

impl GrpcWebCorsPolicy {
    /// ينشئ سياسة `CORS` محقَّقة لـ `gRPC-Web` مرة واحدة عند البناء:
    /// - يحلّل `allow_origin` عبر [`CorsAllowOrigin::parse_with_credentials`] بوضع صريح
    ///   ([`CorsCredentialsMode`]) يرفض `*` مع `AllowCredentials`، والسلاسل الفارغة، و`"null"`،
    ///   و`javascript:`، وحقن CRLF، والمسارات، والقوائم متعددة الأصول.
    /// - يقبل شرائح مستعارة (`&[&str]`) للطرق والترويسات دون إجبار المستدعي على تخصيص `Vec<String>`.
    /// - يشترط وجود `POST` في `allow_methods`.
    /// - يمنع `*` في `allow_headers` عند `AllowCredentials` ويشترط `x-grpc-web` و`content-type`.
    /// - يشترط كشف `grpc-status` و`grpc-message` في `expose_headers`.
    pub fn try_new(
        allow_origin: &str,
        allow_credentials: CorsCredentialsMode,
        allow_methods: &[&str],
        allow_headers: &[&str],
        expose_headers: &[&str],
    ) -> Result<Self, GrpcWebError> {
        let parsed_origin = CorsAllowOrigin::parse_with_credentials(
            allow_origin,
            allow_credentials,
        )
        .map_err(|err| match err {
            AuthorityError::WildcardWithCredentials => GrpcWebError::WildcardWithCredentials,
            _ => GrpcWebError::InvalidAllowOrigin(InlineLabel::from_str_trunc(allow_origin)),
        })?;

        validate_cors_methods_and_headers(
            allow_credentials,
            allow_methods,
            allow_headers,
            expose_headers,
        )?;

        Ok(Self {
            allow_origin: parsed_origin,
            allow_credentials,
            allow_methods: allow_methods
                .iter()
                .map(|&method| method.to_owned())
                .collect(),
            allow_headers: allow_headers
                .iter()
                .map(|&header| header.to_owned())
                .collect(),
            expose_headers: expose_headers
                .iter()
                .map(|&header| header.to_owned())
                .collect(),
        })
    }

    /// يعيد الأصل المسموح المحقَّق ([`CorsAllowOrigin`]) دون أي إعادة تحليل أو نسخ.
    pub const fn allow_origin(&self) -> &CorsAllowOrigin {
        &self.allow_origin
    }

    /// يعيد وضع بيانات الاعتماد (`Access-Control-Allow-Credentials`) الصريح.
    pub const fn allow_credentials(&self) -> CorsCredentialsMode {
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

    /// يعيد عرض [`ValidatedAuthority<HttpOrigin>`] للأصل المحدَّد أو `None` للبدل `*`
    /// بصفر تخصيص ودون إعادة تحليل لأن `allow_origin` محقَّق مسبقًا عند البناء.
    pub fn validate_allow_origin(
        &self,
    ) -> Result<Option<ValidatedAuthority<'_, HttpOrigin>>, GrpcWebError> {
        if self.allow_credentials == CorsCredentialsMode::AllowCredentials
            && self.allow_origin.is_wildcard()
        {
            return Err(GrpcWebError::WildcardWithCredentials);
        }
        Ok(self
            .allow_origin
            .as_exact()
            .map(|origin| origin.as_validated()))
    }
}

fn validate_cors_methods_and_headers<S: AsRef<str>>(
    allow_credentials: CorsCredentialsMode,
    allow_methods: &[S],
    allow_headers: &[S],
    expose_headers: &[S],
) -> Result<(), GrpcWebError> {
    if !allow_methods
        .iter()
        .any(|method| method.as_ref().trim().eq_ignore_ascii_case("POST"))
    {
        return Err(GrpcWebError::MissingAllowedMethod("POST"));
    }

    if allow_credentials == CorsCredentialsMode::AllowCredentials
        && allow_headers
            .iter()
            .any(|header| header.as_ref().trim() == "*")
    {
        return Err(GrpcWebError::WildcardAllowHeaderWithCredentials);
    }
    for required in ["x-grpc-web", "content-type"] {
        if !allow_headers
            .iter()
            .any(|header| header.as_ref().trim().eq_ignore_ascii_case(required))
        {
            return Err(GrpcWebError::MissingAllowedHeader(required));
        }
    }

    for required in ["grpc-status", "grpc-message"] {
        if !expose_headers
            .iter()
            .any(|header| header.as_ref().trim().eq_ignore_ascii_case(required))
        {
            return Err(GrpcWebError::MissingExposedHeader(required));
        }
    }

    Ok(())
}

/// يتحقق من اكتمال سياسة `CORS` لـ `gRPC-Web` بصفر تخصيص ودون إعادة تحليل `allow_origin`
/// لأن [`GrpcWebCorsPolicy`] يخزّن [`CorsAllowOrigin`] المحقَّق مباشرة.
pub fn validate_grpc_web_cors(policy: &GrpcWebCorsPolicy) -> Result<(), GrpcWebError> {
    policy.validate_allow_origin()?;
    validate_cors_methods_and_headers(
        policy.allow_credentials,
        &policy.allow_methods,
        &policy.allow_headers,
        &policy.expose_headers,
    )
}

#[cfg(test)]
#[path = "grpc_web_tests.rs"]
mod tests;
