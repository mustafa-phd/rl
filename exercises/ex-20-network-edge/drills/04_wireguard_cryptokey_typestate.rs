//! تدريب 04 — حراسة توجيه نفق `WireGuard` بـ `Typestate` وإثبات مصافحة `Noise` (`E0599` / `E0382`).
//!
//! المهمة: تحاول `forward_tunnel_packet` استدعاء `forward` على جلسة غير مصادَقة `WgSession<Unauthenticated>`،
//! فيرفضها المترجم (`E0599`). أصلح الدالة لاستصدار `HandshakeProof` واحد واستدعاء `authenticate`
//! قبل `forward`، مع الحفاظ على عدم اشتقاق `Copy`/`Clone` على `HandshakeProof`.

#![crate_type = "lib"]
#![forbid(unsafe_code)]

pub mod wireguard {
    use core::marker::PhantomData;

    mod sealed {
        pub trait Sealed {}
    }

    pub trait SessionStage: sealed::Sealed {}

    #[derive(Debug)]
    pub struct Unauthenticated(());
    #[derive(Debug)]
    pub struct Authenticated(());

    impl sealed::Sealed for Unauthenticated {}
    impl sealed::Sealed for Authenticated {}
    impl SessionStage for Unauthenticated {}
    impl SessionStage for Authenticated {}

    /// إثبات مصافحة `Noise_IKpsk2` خطّي أحادي الاستخدام (لا `Copy` ولا `Clone`).
    pub struct HandshakeProof(());

    pub fn verify_noise_handshake(peer_allowed: bool) -> Option<HandshakeProof> {
        if peer_allowed {
            Some(HandshakeProof(()))
        } else {
            None
        }
    }

    pub struct WgSession<S: SessionStage> {
        peer_id: u32,
        _stage: PhantomData<fn() -> S>,
    }

    impl WgSession<Unauthenticated> {
        pub const fn new_peer(peer_id: u32) -> Self {
            Self {
                peer_id,
                _stage: PhantomData,
            }
        }

        pub fn authenticate(self, proof: HandshakeProof) -> WgSession<Authenticated> {
            let _ = proof.0;
            WgSession {
                peer_id: self.peer_id,
                _stage: PhantomData,
            }
        }
    }

    impl WgSession<Authenticated> {
        pub const fn forward(self) -> u32 {
            self.peer_id
        }
    }
}

pub fn forward_tunnel_packet(peer_id: u32, peer_allowed: bool) -> Option<u32> {
    let _proof = wireguard::verify_noise_handshake(peer_allowed)?;
    let session = wireguard::WgSession::new_peer(peer_id);
    Some(session.forward())
}
