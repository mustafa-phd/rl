//! السائقون الخارجيون ومسابر فشل الترجمة (`rustc` compile-fail) لتدريبات المستوى 20.

pub(crate) const DRILL01_DRIVER: &str = r#"
extern crate drill;
use drill::{allocate_shared_port, cgnat, format_port_label};

fn main() {
    assert_eq!(cgnat::SharedPort::new(0), None);
    assert_eq!(cgnat::SharedPort::new(80), None);
    assert_eq!(cgnat::SharedPort::new(1023), None);
    assert_eq!(allocate_shared_port(0), None);
    assert_eq!(allocate_shared_port(80), None);
    assert_eq!(allocate_shared_port(1023), None);

    assert_eq!(allocate_shared_port(1024), Some(1024));
    assert_eq!(allocate_shared_port(40_000), Some(40_000));
    assert_eq!(allocate_shared_port(65_535), Some(65_535));

    let p_min = cgnat::SharedPort::new(1024).expect("boundary dynamic port 1024");
    assert_eq!(format_port_label(p_min), 1024);

    let p_mid = cgnat::SharedPort::new(50_000).expect("valid dynamic port");
    assert_eq!(format_port_label(p_mid), 50_000);

    let p_max = cgnat::SharedPort::new(65_535).expect("max dynamic port");
    assert_eq!(format_port_label(p_max), 65_535);
}
"#;

pub(crate) const DRILL02_DRIVER: &str = r#"
extern crate drill;
use drill::{announce_prefix, bgp};

fn main() {
    assert_eq!(core::mem::size_of::<bgp::RoaPermit>(), 0);
    assert_eq!(announce_prefix(64_512, 24, false), None);
    assert_eq!(announce_prefix(13_335, 22, false), None);
    assert_eq!(announce_prefix(64_512, 24, true), Some((64_512, 24)));
    assert_eq!(announce_prefix(65_535, 16, true), Some((65_535, 16)));

    assert!(bgp::issue_roa_permit(false).is_none());
    let permit = bgp::issue_roa_permit(true).expect("valid ROA permit");
    let verified = bgp::BgpRoute::draft(64_500, 20).verify_rpki(permit);
    assert_eq!(verified.advertise(), (64_500, 20));
}
"#;

pub(crate) const DRILL03_DRIVER: &str = r#"
extern crate drill;
use drill::{dispatch_zero_rtt, quic};

fn main() {
    assert_eq!(core::mem::size_of::<quic::AntiReplayToken>(), 0);
    assert_eq!(dispatch_zero_rtt(4, false, false), None);
    assert_eq!(dispatch_zero_rtt(4, false, true), None);
    assert_eq!(dispatch_zero_rtt(4, true, false), None);
    assert_eq!(dispatch_zero_rtt(4, true, true), Some(4));
    assert_eq!(dispatch_zero_rtt(108, true, true), Some(108));
    assert_eq!(dispatch_zero_rtt(u64::MAX, true, true), Some(u64::MAX));

    assert!(quic::issue_anti_replay_token(false, true).is_none());
    assert!(quic::issue_anti_replay_token(true, false).is_none());
    let token = quic::issue_anti_replay_token(true, true).expect("anti-replay token");
    let checked = quic::ZeroRttRequest::incoming(99).verify_replay(token);
    assert_eq!(checked.dispatch(), 99);
}
"#;

pub(crate) const DRILL04_DRIVER: &str = r#"
extern crate drill;
use drill::{forward_tunnel_packet, wireguard};

fn main() {
    assert_eq!(core::mem::size_of::<wireguard::HandshakeProof>(), 0);
    assert_eq!(forward_tunnel_packet(7, false), None);
    assert_eq!(forward_tunnel_packet(42, false), None);
    assert_eq!(forward_tunnel_packet(7, true), Some(7));
    assert_eq!(forward_tunnel_packet(42, true), Some(42));
    assert_eq!(forward_tunnel_packet(u32::MAX, true), Some(u32::MAX));

    assert!(wireguard::verify_noise_handshake(false).is_none());
    let proof = wireguard::verify_noise_handshake(true).expect("handshake proof");
    let session = wireguard::WgSession::new_peer(55).authenticate(proof);
    assert_eq!(session.forward(), 55);
}
"#;

pub(crate) const DRILL05_DRIVER: &str = r#"
extern crate drill;
use drill::{access, proxy_private_app};

fn main() {
    assert_eq!(core::mem::size_of::<access::AccessProof>(), 0);
    assert_eq!(proxy_private_app(9, false, false), None);
    assert_eq!(proxy_private_app(9, false, true), None);
    assert_eq!(proxy_private_app(9, true, false), None);
    assert_eq!(proxy_private_app(9, true, true), Some(9));
    assert_eq!(proxy_private_app(301, true, true), Some(301));
    assert_eq!(proxy_private_app(u32::MAX, true, true), Some(u32::MAX));

    assert!(access::verify_identity_and_posture(false, true).is_none());
    assert!(access::verify_identity_and_posture(true, false).is_none());
    let proof = access::verify_identity_and_posture(true, true).expect("access proof");
    let verified = access::AccessRequest::incoming(88).verify_access(proof);
    assert_eq!(verified.forward_to_app(), 88);
}
"#;

pub(crate) const DRILL06_DRIVER: &str = r#"
extern crate drill;
use drill::{s3_sigv4, serve_presigned_object};

fn main() {
    assert_eq!(core::mem::size_of::<s3_sigv4::SigV4Grant>(), 0);
    assert_eq!(serve_presigned_object(11, false, false), None);
    assert_eq!(serve_presigned_object(11, false, true), None);
    assert_eq!(serve_presigned_object(11, true, false), None);
    assert_eq!(serve_presigned_object(11, true, true), Some(11));
    assert_eq!(serve_presigned_object(777, true, true), Some(777));
    assert_eq!(serve_presigned_object(u64::MAX, true, true), Some(u64::MAX));

    assert!(s3_sigv4::verify_sigv4(false, true).is_none());
    assert!(s3_sigv4::verify_sigv4(true, false).is_none());
    let grant = s3_sigv4::verify_sigv4(true, true).expect("SigV4 grant");
    let authorized = s3_sigv4::S3ObjectReq::open(404).authorize(grant);
    assert_eq!(authorized.stream_object(), 404);
}
"#;

pub(crate) const DRILL01_PRIVATE_CTOR_PROBE: &str = r#"
extern crate drill;
fn main() { let _forged = drill::cgnat::SharedPort(80); }
"#;

pub(crate) const DRILL02_INVALID_TRANSITION_PROBE: &str = r#"
extern crate drill;
fn main() { let route = drill::bgp::BgpRoute::draft(64_512, 24); let _ = route.advertise(); }
"#;

pub(crate) const DRILL02_PRIVATE_PERMIT_PROBE: &str = r#"
extern crate drill;
fn main() { let _forged = drill::bgp::RoaPermit(()); }
"#;

pub(crate) const DRILL02_PRIVATE_FIELD_PROBE: &str = r#"
extern crate drill;
use core::marker::PhantomData;
fn main() {
    let _forged: drill::bgp::BgpRoute<drill::bgp::RoaVerified> = drill::bgp::BgpRoute {
        asn: 64_512,
        prefix_len: 24,
        _stage: PhantomData,
    };
}
"#;

pub(crate) const DRILL02_SEALED_TRAIT_PROBE: &str = r#"
extern crate drill;
struct ForgedStage;
impl drill::bgp::RouteStage for ForgedStage {}
fn main() {}
"#;

pub(crate) const DRILL03_INVALID_TRANSITION_PROBE: &str = r#"
extern crate drill;
fn main() { let req = drill::quic::ZeroRttRequest::incoming(4); let _ = req.dispatch(); }
"#;

pub(crate) const DRILL03_PRIVATE_TOKEN_PROBE: &str = r#"
extern crate drill;
fn main() { let _forged = drill::quic::AntiReplayToken(()); }
"#;

pub(crate) const DRILL03_PRIVATE_FIELD_PROBE: &str = r#"
extern crate drill;
use core::marker::PhantomData;
fn main() {
    let _forged: drill::quic::ZeroRttRequest<drill::quic::ReplayChecked> =
        drill::quic::ZeroRttRequest { stream_id: 4, _stage: PhantomData };
}
"#;

pub(crate) const DRILL03_SEALED_TRAIT_PROBE: &str = r#"
extern crate drill;
struct ForgedStage;
impl drill::quic::RequestStage for ForgedStage {}
fn main() {}
"#;

pub(crate) const DRILL04_INVALID_TRANSITION_PROBE: &str = r#"
extern crate drill;
fn main() { let session = drill::wireguard::WgSession::new_peer(7); let _ = session.forward(); }
"#;

pub(crate) const DRILL04_PRIVATE_PROOF_PROBE: &str = r#"
extern crate drill;
fn main() { let _forged = drill::wireguard::HandshakeProof(()); }
"#;

pub(crate) const DRILL04_PRIVATE_FIELD_PROBE: &str = r#"
extern crate drill;
use core::marker::PhantomData;
fn main() {
    let _forged: drill::wireguard::WgSession<drill::wireguard::Authenticated> =
        drill::wireguard::WgSession { peer_id: 7, _stage: PhantomData };
}
"#;

pub(crate) const DRILL04_SEALED_TRAIT_PROBE: &str = r#"
extern crate drill;
struct ForgedStage;
impl drill::wireguard::SessionStage for ForgedStage {}
fn main() {}
"#;

pub(crate) const DRILL05_INVALID_TRANSITION_PROBE: &str = r#"
extern crate drill;
fn main() { let req = drill::access::AccessRequest::incoming(9); let _ = req.forward_to_app(); }
"#;

pub(crate) const DRILL05_PRIVATE_PROOF_PROBE: &str = r#"
extern crate drill;
fn main() { let _forged = drill::access::AccessProof(()); }
"#;

pub(crate) const DRILL05_PRIVATE_FIELD_PROBE: &str = r#"
extern crate drill;
use core::marker::PhantomData;
fn main() {
    let _forged: drill::access::AccessRequest<drill::access::Verified> =
        drill::access::AccessRequest { app_id: 9, _stage: PhantomData };
}
"#;

pub(crate) const DRILL05_SEALED_TRAIT_PROBE: &str = r#"
extern crate drill;
struct ForgedStage;
impl drill::access::AccessStage for ForgedStage {}
fn main() {}
"#;

pub(crate) const DRILL06_INVALID_TRANSITION_PROBE: &str = r#"
extern crate drill;
fn main() { let req = drill::s3_sigv4::S3ObjectReq::open(11); let _ = req.stream_object(); }
"#;

pub(crate) const DRILL06_PRIVATE_GRANT_PROBE: &str = r#"
extern crate drill;
fn main() { let _forged = drill::s3_sigv4::SigV4Grant(()); }
"#;

pub(crate) const DRILL06_PRIVATE_FIELD_PROBE: &str = r#"
extern crate drill;
use core::marker::PhantomData;
fn main() {
    let _forged: drill::s3_sigv4::S3ObjectReq<drill::s3_sigv4::Authorized> =
        drill::s3_sigv4::S3ObjectReq { object_id: 11, _stage: PhantomData };
}
"#;

pub(crate) const DRILL06_SEALED_TRAIT_PROBE: &str = r#"
extern crate drill;
struct ForgedStage;
impl drill::s3_sigv4::SignStage for ForgedStage {}
fn main() {}
"#;

pub(crate) const DRILL02_USE_AFTER_MOVE_PROBE: &str = r#"
extern crate drill;
fn reuse(route: drill::bgp::BgpRoute<drill::bgp::RoaVerified>) {
    let _ = route.advertise();
    let _ = route.advertise();
}
fn main() { let _ = reuse; }
"#;

pub(crate) const DRILL03_USE_AFTER_MOVE_PROBE: &str = r#"
extern crate drill;
fn reuse(req: drill::quic::ZeroRttRequest<drill::quic::ReplayChecked>) {
    let _ = req.dispatch();
    let _ = req.dispatch();
}
fn main() { let _ = reuse; }
"#;

pub(crate) const DRILL04_USE_AFTER_MOVE_PROBE: &str = r#"
extern crate drill;
fn reuse(session: drill::wireguard::WgSession<drill::wireguard::Authenticated>) {
    let _ = session.forward();
    let _ = session.forward();
}
fn main() { let _ = reuse; }
"#;

pub(crate) const DRILL05_USE_AFTER_MOVE_PROBE: &str = r#"
extern crate drill;
fn reuse(req: drill::access::AccessRequest<drill::access::Verified>) {
    let _ = req.forward_to_app();
    let _ = req.forward_to_app();
}
fn main() { let _ = reuse; }
"#;

pub(crate) const DRILL06_USE_AFTER_MOVE_PROBE: &str = r#"
extern crate drill;
fn reuse(req: drill::s3_sigv4::S3ObjectReq<drill::s3_sigv4::Authorized>) {
    let _ = req.stream_object();
    let _ = req.stream_object();
}
fn main() { let _ = reuse; }
"#;

pub(crate) const DRILL02_TRANSITION_USE_AFTER_MOVE_PROBE: &str = r#"
extern crate drill;
fn reuse(
    route: drill::bgp::BgpRoute<drill::bgp::Unverified>,
    p1: drill::bgp::RoaPermit,
    p2: drill::bgp::RoaPermit,
) {
    let _ = route.verify_rpki(p1);
    let _ = route.verify_rpki(p2);
}
fn main() { let _ = reuse; }
"#;

pub(crate) const DRILL03_TRANSITION_USE_AFTER_MOVE_PROBE: &str = r#"
extern crate drill;
fn reuse(
    req: drill::quic::ZeroRttRequest<drill::quic::Unchecked>,
    t1: drill::quic::AntiReplayToken,
    t2: drill::quic::AntiReplayToken,
) {
    let _ = req.verify_replay(t1);
    let _ = req.verify_replay(t2);
}
fn main() { let _ = reuse; }
"#;

pub(crate) const DRILL04_TRANSITION_USE_AFTER_MOVE_PROBE: &str = r#"
extern crate drill;
fn reuse(
    session: drill::wireguard::WgSession<drill::wireguard::Unauthenticated>,
    p1: drill::wireguard::HandshakeProof,
    p2: drill::wireguard::HandshakeProof,
) {
    let _ = session.authenticate(p1);
    let _ = session.authenticate(p2);
}
fn main() { let _ = reuse; }
"#;

pub(crate) const DRILL05_TRANSITION_USE_AFTER_MOVE_PROBE: &str = r#"
extern crate drill;
fn reuse(
    req: drill::access::AccessRequest<drill::access::Unverified>,
    p1: drill::access::AccessProof,
    p2: drill::access::AccessProof,
) {
    let _ = req.verify_access(p1);
    let _ = req.verify_access(p2);
}
fn main() { let _ = reuse; }
"#;

pub(crate) const DRILL06_TRANSITION_USE_AFTER_MOVE_PROBE: &str = r#"
extern crate drill;
fn reuse(
    req: drill::s3_sigv4::S3ObjectReq<drill::s3_sigv4::Unsigned>,
    g1: drill::s3_sigv4::SigV4Grant,
    g2: drill::s3_sigv4::SigV4Grant,
) {
    let _ = req.authorize(g1);
    let _ = req.authorize(g2);
}
fn main() { let _ = reuse; }
"#;
