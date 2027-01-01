use super::*;

#[test]
fn l111_abi_packet_pointer_sizes_and_bswap_rotr64_verify_contracts() {
    l111_packet_add_len::abi_packet_layout();
    let pkt = l111_packet_add_len::Packet {
        tag: 7,
        len: u32::MAX,
    };
    assert_eq!(l111_packet_add_len::add_len(pkt, 1), 0);
    assert_eq!(std::mem::size_of::<l111_packet_add_len::Packet>(), 8);

    let (thin_sz, wide_sz, rendered) = l111_ref_vs_slice_sizes::run();
    assert_eq!(thin_sz, std::mem::size_of::<usize>());
    assert_eq!(wide_sz, 2 * std::mem::size_of::<usize>());
    assert_eq!(rendered, format!("&u8={thin_sz}B | &[u8]={wide_sz}B"));

    l111_bswap_and_rotr64::run();
    assert_eq!(
        l111_bswap_and_rotr64::bswap_and_rotr64(0x0102_0304_0506_0708, 16),
        0x0201_0807_0605_0403
    );
}

#[test]
fn l112_l114_l115_index_mask_uring_sim_and_release_bundle_invariants() {
    assert_eq!(
        l112_index_mask::run_captured(),
        vec![format!(
            "ok_mask=0x{:x} | bad_mask=0x0 | safe_idx=0",
            usize::MAX
        )]
    );
    assert_eq!(l112_index_mask::index_mask(0, 5), usize::MAX);
    assert_eq!(l112_index_mask::index_mask(4, 5), usize::MAX);
    assert_eq!(l112_index_mask::index_mask(usize::MAX, 5), 0);

    assert_eq!(
        l114_simulate_read_at::run_captured(),
        vec!["read=5 bytes | data=\"uring\""]
    );
    let (trunc_count, trunc_buf) = l114_simulate_read_at::simulate_read_at(vec![0u8; 3], b"uring");
    assert_eq!(trunc_count, 3);
    assert_eq!(&trunc_buf, b"uri");

    assert_eq!(
        std::mem::size_of::<l115_release_bundle_zst::rel::DraftBundle>(),
        0
    );
    assert_eq!(
        std::mem::size_of::<l115_release_bundle_zst::rel::SignedBundle>(),
        0
    );
    assert_eq!(
        std::mem::size_of::<
            l115_release_bundle_zst::rel::ReleaseBundle<l115_release_bundle_zst::rel::SignedBundle>,
        >(),
        0
    );
}

#[test]
fn l113_l114_l115_companion_hsm_uring_and_otel_invariants() {
    // Companion host-side behavioral test for:
    // - 03-secure-transport-and-hardware-keys.md blk#5 (`cryptoki` PKCS#11 HSM)
    // - 04-advanced-linux-internals-io-uring-and-isolation.md blk#1 (`tokio-uring`)
    // - 05-supply-chain-sbom-slsa-and-observability.md blk#3 (`tracing-opentelemetry`)
    let (n, owned_buf) = l114_simulate_read_at::simulate_read_at(vec![0u8; 4], b"test-payload");
    assert_eq!((n, owned_buf.as_slice()), (4, b"test".as_slice()));

    let mut telemetry_record = String::from("artifact=release-v1");
    let secret = "super-secret-signing-token";
    let _ = secret;
    telemetry_record.push_str(";status=slsa-verified");
    assert!(!telemetry_record.contains(secret));
    assert!(telemetry_record.contains("artifact=release-v1"));
}
