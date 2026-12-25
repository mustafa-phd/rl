//! التمرين 3 (درس 5.1ب): التراجع الأسي الآمن من الفيضان وإعادة المحاولة للعمليات المتكافئة فقط.

// ============================================================================
// التمرين 3 (درس 5.1ب): التراجع الأسي الآمن + إعادة المحاولة للمتكافئ فقط
// ============================================================================

/// احسب زمن الانتظار الأسي (`base_ms * 2^attempt`) مقصوصًا بسقف `cap_ms` دون أي فيضان.
///
/// - عند `attempt >= 64` يجب ألّا يحدث `panic!` ولا التفاف؛ يُقَصّ الناتج عند `cap_ms`.
/// - إذا كان `base_ms == 0` فالناتج `0` دائمًا.
pub fn backoff_ms(_attempt: u32, _base_ms: u64, _cap_ms: u64) -> u64 {
    todo!("implement backoff_ms")
}

/// أخطاء استدعاء RPC المبسّطة لتمييز الأعطال المؤقتة عن الدائمة.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpcError {
    /// عطل مؤقت قابل لإعادة المحاولة للعمليات المتكافئة فقط.
    Unavailable,
    /// مدخلات غير صالحة؛ لا يُعاد أبدًا.
    InvalidArgument,
    /// انتهاء المهلة الكلية؛ لا يُعاد هنا.
    DeadlineExceeded,
}

/// نفّذ العملية `op` مع إعادة المحاولة فقط للطلبات المتكافئة (`idempotent == true`)
/// وعند الخطأ المؤقت (`RpcError::Unavailable`) وبحد أقصى `max_retries` إعادة بعد المحاولة الأولى.
///
/// - إذا كان `idempotent == false` (مثل خصم بطاقة دون مفتاح تكافؤ): نفّذ `op` مرة واحدة فقط ولا تُعِد أبدًا.
/// - إذا أرجعت `op` خطأً غير `RpcError::Unavailable`: أرجعه فورًا دون إعادة.
/// - إذا استمرت `Unavailable`: جرّب حتى `1 + max_retries` استدعاءً إجمالًا ثم أعد `Err(RpcError::Unavailable)`.
pub fn retry_idempotent<T, F>(_idempotent: bool, _max_retries: usize, _op: F) -> Result<T, RpcError>
where
    F: FnMut() -> Result<T, RpcError>,
{
    todo!("implement retry_idempotent")
}

/// سمة خدمة مصغّرة تحاكي `tower::Service` بصفر تبعيات خارجية.
pub trait MiniService {
    /// يعالج الطلب النصي ويعيد الاستجابة.
    fn call(&mut self, req: &str) -> String;
}

/// خدمة صدى بسيطة تعيد الطلب كما ورد.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EchoService;

impl MiniService for EchoService {
    fn call(&mut self, req: &str) -> String {
        req.to_string()
    }
}

/// طبقة وسيط حقيقية تحاكي `tower::Layer` وتضيف بادئة (`prefix`) إلى الاستجابة العائدة من الخدمة الداخلية.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefixLayer<S> {
    prefix: String,
    inner: S,
}

impl<S> PrefixLayer<S> {
    /// يُنشئ طبقة وسيط تغلّف الخدمة الداخلية `inner` وتُضيف البادئة `prefix`.
    pub fn new(prefix: impl Into<String>, inner: S) -> Self {
        Self {
            prefix: prefix.into(),
            inner,
        }
    }

    /// يعيد البادئة المضبوطة لهذه الطبقة.
    pub fn prefix(&self) -> &str {
        &self.prefix
    }
}

impl<S: MiniService> PrefixLayer<S> {
    /// يمرّر الطلب `req` إلى `self.inner.call(req)` ثم يُلصق `self.prefix` في بداية الاستجابة العائدة
    /// (مثال: `PrefixLayer::new("v1/", EchoService).call("users.Get") == "v1/users.Get"`).
    pub fn apply(&mut self, _req: &str) -> String {
        let _ = (&self.prefix, &self.inner);
        todo!("implement PrefixLayer::apply by delegating to self.inner and prepending self.prefix")
    }
}

impl<S: MiniService> MiniService for PrefixLayer<S> {
    fn call(&mut self, req: &str) -> String {
        self.apply(req)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct UpperService;

    impl MiniService for UpperService {
        fn call(&mut self, req: &str) -> String {
            req.to_ascii_uppercase()
        }
    }

    #[test]
    fn backoff_ms_grows_exponentially_and_caps_without_overflow() {
        assert_eq!(backoff_ms(0, 50, 500), 50);
        assert_eq!(backoff_ms(1, 50, 500), 100);
        assert_eq!(backoff_ms(3, 50, 500), 400);
        assert_eq!(backoff_ms(4, 50, 500), 500);
        assert_eq!(backoff_ms(10, 50, 500), 500);

        // حدود الفيضان في الإزاحة والضرب
        assert_eq!(backoff_ms(64, 50, 5_000), 5_000);
        assert_eq!(backoff_ms(u32::MAX, u64::MAX, 1_000), 1_000);
        assert_eq!(backoff_ms(5, 0, 500), 0);
        assert_eq!(backoff_ms(0, 800, 500), 500);
    }

    #[test]
    fn retry_idempotent_retries_only_transient_errors_for_idempotent_ops() {
        // عملية متكافئة تتعافى في المحاولة الثالثة (إعادتان)
        let mut calls = 0;
        let ok = retry_idempotent(true, 2, || {
            calls += 1;
            if calls < 3 {
                Err(RpcError::Unavailable)
            } else {
                Ok("fetched")
            }
        });
        assert_eq!(ok, Ok("fetched"));
        assert_eq!(calls, 3);

        // استنفاد الإعادات المسموحة
        let mut exhausted_calls = 0;
        let exhausted: Result<(), RpcError> = retry_idempotent(true, 1, || {
            exhausted_calls += 1;
            Err(RpcError::Unavailable)
        });
        assert_eq!(exhausted, Err(RpcError::Unavailable));
        assert_eq!(exhausted_calls, 2);

        // عملية غير متكافئة (مثل الدفع) لا تُعاد أبدًا حتى مع Unavailable
        let mut non_idem_calls = 0;
        let non_idem: Result<(), RpcError> = retry_idempotent(false, 3, || {
            non_idem_calls += 1;
            Err(RpcError::Unavailable)
        });
        assert_eq!(non_idem, Err(RpcError::Unavailable));
        assert_eq!(non_idem_calls, 1);

        // خطأ غير مؤقت لا يُعاد حتى للعملية المتكافئة
        let mut invalid_calls = 0;
        let invalid: Result<(), RpcError> = retry_idempotent(true, 3, || {
            invalid_calls += 1;
            Err(RpcError::InvalidArgument)
        });
        assert_eq!(invalid, Err(RpcError::InvalidArgument));
        assert_eq!(invalid_calls, 1);

        // PrefixLayer يجب أن تضيف البادئة فعليًا وتفوّض للخدمة الداخلية (مفردة ومتداخلة)
        let mut single = PrefixLayer::new("v1/", EchoService);
        assert_eq!(single.prefix(), "v1/");
        assert_eq!(single.call("users.Get"), "v1/users.Get");

        let mut nested = PrefixLayer::new("api/", PrefixLayer::new("v1/", EchoService));
        assert_eq!(nested.call("users.Get"), "api/v1/users.Get");

        let mut transformed = PrefixLayer::new("rpc:", UpperService);
        assert_eq!(transformed.call("orders.create"), "rpc:ORDERS.CREATE");
    }
}
