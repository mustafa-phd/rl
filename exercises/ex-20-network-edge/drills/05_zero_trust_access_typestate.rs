//! تدريب 05 — حراسة وصول الثقة الصفرية (`Zero-Trust Access`) بـ `Typestate` وإثبات تأكيد الهوية (`E0599` / `E0382`).
//!
//! المهمة: تحاول `proxy_private_app` استدعاء `forward_to_app` على طلب غير مصادَق `AccessRequest<Unverified>`،
//! فيرفضها المترجم (`E0599`). أصلح الدالة لاستصدار `AccessProof` واحد واستدعاء `verify_access`
//! قبل `forward_to_app`، مع الحفاظ على عدم اشتقاق `Copy`/`Clone` على `AccessProof`.

#![crate_type = "lib"]
#![forbid(unsafe_code)]

pub mod access {
    use core::marker::PhantomData;

    mod sealed {
        pub trait Sealed {}
    }

    pub trait AccessStage: sealed::Sealed {}

    #[derive(Debug)]
    pub struct Unverified(());
    #[derive(Debug)]
    pub struct Verified(());

    impl sealed::Sealed for Unverified {}
    impl sealed::Sealed for Verified {}
    impl AccessStage for Unverified {}
    impl AccessStage for Verified {}

    /// إثبات تحقق هوية وحالة جهاز خطّي أحادي الاستخدام (لا `Copy` ولا `Clone`).
    pub struct AccessProof(());

    pub fn verify_identity_and_posture(
        assertion_valid: bool,
        device_healthy: bool,
    ) -> Option<AccessProof> {
        if assertion_valid && device_healthy {
            Some(AccessProof(()))
        } else {
            None
        }
    }

    pub struct AccessRequest<S: AccessStage> {
        app_id: u32,
        _stage: PhantomData<fn() -> S>,
    }

    impl AccessRequest<Unverified> {
        pub const fn incoming(app_id: u32) -> Self {
            Self {
                app_id,
                _stage: PhantomData,
            }
        }

        pub fn verify_access(self, proof: AccessProof) -> AccessRequest<Verified> {
            let _ = proof.0;
            AccessRequest {
                app_id: self.app_id,
                _stage: PhantomData,
            }
        }
    }

    impl AccessRequest<Verified> {
        pub const fn forward_to_app(self) -> u32 {
            self.app_id
        }
    }
}

pub fn proxy_private_app(
    app_id: u32,
    assertion_valid: bool,
    device_healthy: bool,
) -> Option<u32> {
    let _proof = access::verify_identity_and_posture(assertion_valid, device_healthy)?;
    let req = access::AccessRequest::incoming(app_id);
    Some(req.forward_to_app())
}
