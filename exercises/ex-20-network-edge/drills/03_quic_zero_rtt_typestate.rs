//! تدريب 03 — حراسة قبول طلب `QUIC 0-RTT` بـ `Typestate` وتصريح مضاد لإعادة التشغيل (`E0599` / `E0382`).
//!
//! المهمة: تحاول `dispatch_zero_rtt` استدعاء `dispatch` على طلب غير مفحوص `ZeroRttRequest<Unchecked>`،
//! فيرفضها المترجم (`E0599`). أصلح الدالة لاستصدار تصريح `AntiReplayToken` واحد واستدعاء `verify_replay`
//! قبل `dispatch`، مع الحفاظ على عدم اشتقاق `Copy`/`Clone` على `AntiReplayToken`.

#![crate_type = "lib"]
#![forbid(unsafe_code)]

pub mod quic {
    use core::marker::PhantomData;

    mod sealed {
        pub trait Sealed {}
    }

    pub trait RequestStage: sealed::Sealed {}

    #[derive(Debug)]
    pub struct Unchecked(());
    #[derive(Debug)]
    pub struct ReplayChecked(());

    impl sealed::Sealed for Unchecked {}
    impl sealed::Sealed for ReplayChecked {}
    impl RequestStage for Unchecked {}
    impl RequestStage for ReplayChecked {}

    /// تصريح مضاد لإعادة التشغيل خطّي أحادي الاستخدام (لا `Copy` ولا `Clone`).
    pub struct AntiReplayToken(());

    pub fn issue_anti_replay_token(idempotent: bool, fresh: bool) -> Option<AntiReplayToken> {
        if idempotent && fresh {
            Some(AntiReplayToken(()))
        } else {
            None
        }
    }

    pub struct ZeroRttRequest<S: RequestStage> {
        stream_id: u64,
        _stage: PhantomData<fn() -> S>,
    }

    impl ZeroRttRequest<Unchecked> {
        pub const fn incoming(stream_id: u64) -> Self {
            Self {
                stream_id,
                _stage: PhantomData,
            }
        }

        pub fn verify_replay(self, token: AntiReplayToken) -> ZeroRttRequest<ReplayChecked> {
            let _ = token.0;
            ZeroRttRequest {
                stream_id: self.stream_id,
                _stage: PhantomData,
            }
        }
    }

    impl ZeroRttRequest<ReplayChecked> {
        pub const fn dispatch(self) -> u64 {
            self.stream_id
        }
    }
}

pub fn dispatch_zero_rtt(stream_id: u64, idempotent: bool, fresh: bool) -> Option<u64> {
    let _token = quic::issue_anti_replay_token(idempotent, fresh)?;
    let req = quic::ZeroRttRequest::incoming(stream_id);
    Some(req.dispatch())
}
