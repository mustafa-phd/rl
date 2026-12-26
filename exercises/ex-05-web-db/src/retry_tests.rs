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
