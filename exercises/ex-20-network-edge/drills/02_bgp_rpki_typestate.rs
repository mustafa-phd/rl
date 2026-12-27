//! تدريب 02 — حراسة إعلان `BGP` بـ `Typestate` وتصريح `RPKI` خطّي أحادي الاستخدام (`E0599` / `E0382`).
//!
//! المهمة: تحاول `announce_prefix` استدعاء `advertise` على مسار غير متحقق منه `BgpRoute<Unverified>`،
//! فيرفضها المترجم (`E0599`). أصلح الدالة لاستصدار تصريح `RoaPermit` واحد واستدعاء `verify_rpki`
//! قبل `advertise`، مع الحفاظ على عدم اشتقاق `Copy`/`Clone` على `RoaPermit`.

#![crate_type = "lib"]
#![forbid(unsafe_code)]

pub mod bgp {
    use core::marker::PhantomData;

    mod sealed {
        pub trait Sealed {}
    }

    pub trait RouteStage: sealed::Sealed {}

    #[derive(Debug)]
    pub struct Unverified(());
    #[derive(Debug)]
    pub struct RoaVerified(());

    impl sealed::Sealed for Unverified {}
    impl sealed::Sealed for RoaVerified {}
    impl RouteStage for Unverified {}
    impl RouteStage for RoaVerified {}

    /// تصريح `ROA` خطّي أحادي الاستخدام (لا `Copy` ولا `Clone`) يمنع إعادة استخدام تصريح قديم.
    pub struct RoaPermit(());

    pub fn issue_roa_permit(valid: bool) -> Option<RoaPermit> {
        if valid { Some(RoaPermit(())) } else { None }
    }

    pub struct BgpRoute<S: RouteStage> {
        asn: u32,
        prefix_len: u8,
        _stage: PhantomData<fn() -> S>,
    }

    impl BgpRoute<Unverified> {
        pub const fn draft(asn: u32, prefix_len: u8) -> Self {
            Self {
                asn,
                prefix_len,
                _stage: PhantomData,
            }
        }

        pub fn verify_rpki(self, permit: RoaPermit) -> BgpRoute<RoaVerified> {
            let _ = permit.0;
            BgpRoute {
                asn: self.asn,
                prefix_len: self.prefix_len,
                _stage: PhantomData,
            }
        }
    }

    impl BgpRoute<RoaVerified> {
        pub const fn advertise(self) -> (u32, u8) {
            (self.asn, self.prefix_len)
        }
    }
}

pub fn announce_prefix(asn: u32, prefix_len: u8, roa_valid: bool) -> Option<(u32, u8)> {
    let _permit = bgp::issue_roa_permit(roa_valid)?;
    let route = bgp::BgpRoute::draft(asn, prefix_len);
    Some(route.advertise())
}
