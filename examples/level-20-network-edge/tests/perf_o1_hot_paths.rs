#![forbid(unsafe_code)]

use level_20_network_edge::cloud_primitives::{EdgeQueue, S3BucketStore};
use level_20_network_edge::ip_link::{DhcpLeaseTable, DhcpMode, IpLinkError};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

#[test]
fn s3_version_eviction_preserves_latest_and_bounds_versions() {
    let mut s3 = S3BucketStore::with_limits("edge-bench", true, 16, 3, 4, 4);
    for i in 1u64..=8 {
        let payload = format!("v{i}").into_bytes();
        let ver = s3.put_object("obj.bin", payload, None, false).unwrap();
        assert_eq!(ver.version_id, i);
    }
    let latest = s3.latest_version("obj.bin").unwrap();
    assert_eq!(latest.version_id, 8);
    assert_eq!(latest.bytes, b"v8");
}

#[test]
fn edge_queue_out_of_order_ack_nack_preserves_fifo_and_dlq() {
    let mut q = EdgeQueue::new(8, 2, 10);
    let id1 = q.enqueue("k1", b"p1".to_vec(), 0).unwrap().unwrap();
    let id2 = q.enqueue("k2", b"p2".to_vec(), 0).unwrap().unwrap();
    let id3 = q.enqueue("k3", b"p3".to_vec(), 0).unwrap().unwrap();

    let l1 = q.lease_next(0).unwrap();
    let t1 = l1.lease_token;
    assert_eq!(l1.id, id1);

    let l2 = q.lease_next(0).unwrap();
    let t2 = l2.lease_token;
    assert_eq!(l2.id, id2);

    let l3 = q.lease_next(0).unwrap();
    let t3 = l3.lease_token;
    assert_eq!(l3.id, id3);

    // Out-of-order ack of middle and tail items
    assert_eq!(q.ack(id3, t3, 5), Ok(()));
    assert_eq!(q.ack(id2, t2, 5), Ok(()));
    // Re-enqueue of acked key is deduplicated
    assert_eq!(q.enqueue("k2", b"dup".to_vec(), 6), Ok(None));

    // Nack head item -> stays at front of FIFO order
    let id4 = q.enqueue("k4", b"p4".to_vec(), 6).unwrap().unwrap();
    assert_eq!(q.nack(id1, t1, 6), Ok(false));
    let retry1 = q.lease_next(6).unwrap();
    assert_eq!(retry1.id, id1);
    assert_eq!(retry1.attempts, 2);
    let t1_second = retry1.lease_token;

    // Second nack exceeds max_attempts -> moves to DLQ
    assert_eq!(q.nack(id1, t1_second, 7), Ok(true));
    assert_eq!(q.dlq().len(), 1);
    assert_eq!(q.dlq()[0].id, id1);

    // Next lease gets id4
    let l4 = q.lease_next(7).unwrap();
    assert_eq!(l4.id, id4);
    let t4 = l4.lease_token;
    assert_eq!(q.ack(id4, t4, 8), Ok(()));
    assert!(q.lease_next(9).is_none());
}

#[test]
fn dhcp_lease_table_lazy_expiry_renewal_release_and_dedup() {
    let ip1 = IpAddr::V4(Ipv4Addr::new(100, 64, 1, 1));
    let ip2 = IpAddr::V4(Ipv4Addr::new(100, 64, 1, 2));
    // Duplicate IP in initial pool must never be double-allocated
    let mut dhcp = DhcpLeaseTable::new(vec![ip1, ip1, ip2]);

    let a = dhcp.allocate("c-a", DhcpMode::Ipv4Dora, 0, 10).unwrap();
    let b = dhcp.allocate("c-b", DhcpMode::Ipv4Dora, 0, 30).unwrap();
    assert_eq!(a.ip, ip1);
    assert_eq!(b.ip, ip2);
    assert_eq!(
        dhcp.allocate("c-c", DhcpMode::Ipv4Dora, 5, 10),
        Err(IpLinkError::DhcpPoolExhausted)
    );

    // Renew c-a before expiry: old expiry at t=10 must NOT evict c-a at t=15
    let a_renewed = dhcp.allocate("c-a", DhcpMode::Ipv4Dora, 5, 50).unwrap();
    assert_eq!(a_renewed.ip, ip1);
    assert_eq!(a_renewed.expires_at, 55);
    assert_eq!(
        dhcp.allocate("c-c", DhcpMode::Ipv4Dora, 15, 10),
        Err(IpLinkError::DhcpPoolExhausted)
    );
    assert_eq!(dhcp.active_lease("c-a", 15).unwrap().ip, ip1);

    // At t=30, c-b expires lazily and its IP is reclaimed for c-c
    let c = dhcp.allocate("c-c", DhcpMode::Ipv4Dora, 30, 20).unwrap();
    assert_eq!(c.ip, ip2);
    assert!(dhcp.active_lease("c-b", 30).is_none());

    // Release c-a and immediately allocate to c-d
    assert!(dhcp.release("c-a"));
    assert!(!dhcp.release("c-a"));
    let d = dhcp.allocate("c-d", DhcpMode::Ipv4Dora, 31, 20).unwrap();
    assert_eq!(d.ip, ip1);
}

#[test]
fn hot_path_release_timing_probe() {
    // 1) S3 version eviction: 4_000-version ring, 8_000 puts (4_000 evictions)
    let mut s3 = S3BucketStore::with_limits("bench", true, 16, 4_000, 4, 4);
    let t0 = Instant::now();
    for i in 0u64..8_000 {
        let _ = s3
            .put_object("hot/key", i.to_le_bytes().to_vec(), None, false)
            .unwrap();
    }
    let s3_elapsed = t0.elapsed();
    assert_eq!(s3.latest_version("hot/key").unwrap().version_id, 8_000);

    // 2) EdgeQueue ack/nack: 8_000 messages leased then acked in reverse order
    let n_queue = 8_000usize;
    let mut q = EdgeQueue::with_limits(n_queue, 2, 10_000, 64, n_queue);
    let mut leased = Vec::with_capacity(n_queue);
    for i in 0..n_queue {
        let _ = q.enqueue(&format!("msg-{i}"), vec![1, 2, 3], 0).unwrap();
    }
    for _ in 0..n_queue {
        let m = q.lease_next(0).unwrap();
        leased.push((m.id, m.lease_token));
    }
    let t1 = Instant::now();
    for (id, tok) in leased.into_iter().rev() {
        q.ack(id, tok, 1).unwrap();
    }
    let queue_elapsed = t1.elapsed();
    assert_eq!(q.acked_keys_len(), n_queue);

    // 3) DhcpLeaseTable allocate: 1_000 pool IPs, 1_000 fresh allocs + 1_000 renewals + 1_000 expired reallocs
    let n_dhcp = 1_000u32;
    let pool: Vec<IpAddr> = (0..n_dhcp)
        .map(|i| IpAddr::V4(Ipv4Addr::from(0x6440_0001u32 + i)))
        .collect();
    let clients: Vec<String> = (0..n_dhcp).map(|i| format!("sub-{i}")).collect();
    let clients2: Vec<String> = (0..n_dhcp).map(|i| format!("sub2-{i}")).collect();
    let mut dhcp = DhcpLeaseTable::new(pool);
    let t2 = Instant::now();
    for c in &clients {
        dhcp.allocate(c, DhcpMode::Ipv4Dora, 0, 60).unwrap();
    }
    for c in &clients {
        dhcp.allocate(c, DhcpMode::Ipv4Dora, 10, 60).unwrap();
    }
    for c in &clients2 {
        dhcp.allocate(c, DhcpMode::Ipv4Dora, 100, 60).unwrap();
    }
    let dhcp_elapsed = t2.elapsed();
    assert!(dhcp.active_lease(&clients2[0], 100).is_some());

    eprintln!(
        "TIMING_PROBE: s3_put_evict_8k={:?} queue_ack_8k={:?} dhcp_alloc_3k={:?}",
        s3_elapsed, queue_elapsed, dhcp_elapsed
    );
}
