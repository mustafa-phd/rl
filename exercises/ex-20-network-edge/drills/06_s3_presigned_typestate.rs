//! تدريب 06 — حراسة تنزيل كائن `S3` مسبق التوقيع (`SigV4`) بـ `Typestate` وتصريح خطّي (`E0599` / `E0382`).
//!
//! المهمة: تحاول `serve_presigned_object` استدعاء `stream_object` على طلب `S3ObjectReq<Unsigned>`،
//! فيرفضها المترجم (`E0599`). أصلح الدالة لاستصدار `SigV4Grant` واحد واستدعاء `authorize`
//! قبل `stream_object`، مع الحفاظ على عدم اشتقاق `Copy`/`Clone` على `SigV4Grant`.

#![crate_type = "lib"]
#![forbid(unsafe_code)]

pub mod s3_sigv4 {
    use core::marker::PhantomData;

    mod sealed {
        pub trait Sealed {}
    }

    pub trait SignStage: sealed::Sealed {}

    #[derive(Debug)]
    pub struct Unsigned(());
    #[derive(Debug)]
    pub struct Authorized(());

    impl sealed::Sealed for Unsigned {}
    impl sealed::Sealed for Authorized {}
    impl SignStage for Unsigned {}
    impl SignStage for Authorized {}

    /// تصريح توقيع `SigV4` خطّي أحادي الاستخدام (لا `Copy` ولا `Clone`).
    pub struct SigV4Grant(());

    pub fn verify_sigv4(sig_valid: bool, not_expired: bool) -> Option<SigV4Grant> {
        if sig_valid && not_expired {
            Some(SigV4Grant(()))
        } else {
            None
        }
    }

    pub struct S3ObjectReq<S: SignStage> {
        object_id: u64,
        _stage: PhantomData<fn() -> S>,
    }

    impl S3ObjectReq<Unsigned> {
        pub const fn open(object_id: u64) -> Self {
            Self {
                object_id,
                _stage: PhantomData,
            }
        }

        pub fn authorize(self, grant: SigV4Grant) -> S3ObjectReq<Authorized> {
            let _ = grant.0;
            S3ObjectReq {
                object_id: self.object_id,
                _stage: PhantomData,
            }
        }
    }

    impl S3ObjectReq<Authorized> {
        pub const fn stream_object(self) -> u64 {
            self.object_id
        }
    }
}

pub fn serve_presigned_object(
    object_id: u64,
    sig_valid: bool,
    not_expired: bool,
) -> Option<u64> {
    let _grant = s3_sigv4::verify_sigv4(sig_valid, not_expired)?;
    let req = s3_sigv4::S3ObjectReq::open(object_id);
    Some(req.stream_object())
}
