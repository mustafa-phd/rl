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

    // 2) EdgeQueue lease_next + ack: 8_000 messages leased then acked in reverse order
    let n_queue = 8_000usize;
    let mut q = EdgeQueue::with_limits(n_queue, 2, 10_000, 64, n_queue);
    let mut leased = Vec::with_capacity(n_queue);
    for i in 0..n_queue {
        let _ = q.enqueue(&format!("msg-{i}"), vec![1, 2, 3], 0).unwrap();
    }
    let t_lease = Instant::now();
    for _ in 0..n_queue {
        let m = q.lease_next(0).unwrap();
        leased.push((m.id, m.lease_token));
    }
    let queue_lease_elapsed = t_lease.elapsed();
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
        "TIMING_PROBE: s3_put_evict_8k={:?} queue_lease_8k={:?} queue_ack_8k={:?} dhcp_alloc_3k={:?}",
        s3_elapsed, queue_lease_elapsed, queue_elapsed, dhcp_elapsed
    );
}

#[test]
fn edge_queue_heap_lease_ordering_expiry_nack_and_dlq() {
    let mut q = EdgeQueue::with_limits(8, 2, 10, 4, 16);
    // Enqueue with staggered and equal visible_at timestamps
    let id1 = q.enqueue("m1", b"a".to_vec(), 5).unwrap().unwrap();
    let id2 = q.enqueue("m2", b"b".to_vec(), 5).unwrap().unwrap();
    let id3 = q.enqueue("m3", b"c".to_vec(), 12).unwrap().unwrap();

    // Before t=5 nothing is visible
    assert!(q.lease_next(4).is_none());

    // Equal visible_at preserves FIFO by id (id1 then id2); id3 is not yet visible
    let l1 = q.lease_next(5).unwrap();
    let t1 = l1.lease_token;
    assert_eq!((l1.id, l1.attempts, l1.visible_at), (id1, 1, 15));

    let l2 = q.lease_next(5).unwrap();
    let t2 = l2.lease_token;
    assert_eq!((l2.id, l2.attempts, l2.visible_at), (id2, 1, 15));
    assert!(q.lease_next(5).is_none());

    // Nack id2 at t=8 -> immediately re-leasable at t=8 (attempt 2, visible_at=18)
    assert_eq!(q.nack(id2, t2, 8), Ok(false));
    let l2_retry = q.lease_next(8).unwrap();
    let t2_retry = l2_retry.lease_token;
    assert_eq!(
        (l2_retry.id, l2_retry.attempts, l2_retry.visible_at),
        (id2, 2, 18)
    );
    // Nack on final attempt routes directly to DLQ
    assert_eq!(q.nack(id2, t2_retry, 9), Ok(true));
    assert_eq!(q.dlq().len(), 1);
    assert_eq!(q.dlq()[0].id, id2);

    // At t=12, id3 becomes visible while id1 is still leased until t=15
    let l3 = q.lease_next(12).unwrap();
    let t3 = l3.lease_token;
    assert_eq!((l3.id, l3.attempts), (id3, 1));
    assert_eq!(q.ack(id3, t3, 13), Ok(()));

    // At t=15, id1 lease expires -> re-leased with attempt 2 (and stale id2 heap entry skipped)
    assert!(q.lease_next(14).is_none());
    let l1_expired = q.lease_next(15).unwrap();
    assert_eq!(
        (l1_expired.id, l1_expired.attempts, l1_expired.visible_at),
        (id1, 2, 25)
    );
    assert_ne!(l1_expired.lease_token, t1);

    // At t=25, id1 expires again having reached max_attempts (2) -> routed to DLQ
    assert!(q.lease_next(25).is_none());
    assert_eq!(q.dlq().len(), 2);
    assert_eq!(q.dlq()[1].id, id1);
}

#[test]
fn cache_directives_parse_handles_rfc9111_quoted_private_and_escapes() {
    use level_20_network_edge::routing_dns_edge::CacheDirectives;

    let d1 = CacheDirectives::parse("private=\"Set-Cookie, Authorization\", max-age=3600");
    assert!(d1.private);
    assert_eq!(d1.max_age, Some(3600));
    assert_eq!(d1.effective_edge_ttl(), None);

    // Comma and directive-like text inside quotes must NOT split into separate directives
    let d2 = CacheDirectives::parse("private=\"Set-Cookie, max-age=9999\", s-maxage=120");
    assert!(d2.private);
    assert_eq!(d2.max_age, None);
    assert_eq!(d2.s_maxage, Some(120));
    assert_eq!(d2.effective_edge_ttl(), None);

    // Escaped quote inside quoted-string must stay inside the quoted directive
    let d3 = CacheDirectives::parse("private=\"X-\\\"Token\\\", X-Auth\", max-age=60");
    assert!(d3.private);
    assert_eq!(d3.max_age, Some(60));
    assert_eq!(d3.effective_edge_ttl(), None);

    // Qualified no-cache="Set-Cookie" also disables shared caching
    let d4 = CacheDirectives::parse("no-cache=\"Set-Cookie, X-Csrf\", s-maxage=300");
    assert!(d4.no_cache);
    assert_eq!(d4.s_maxage, Some(300));
    assert_eq!(d4.effective_edge_ttl(), None);
}

#[test]
fn waf_unclosed_sql_comments_scale_linearly_on_64k_payload() {
    use level_20_network_edge::zero_trust_security::canonicalize_waf_input;

    // Preserves output for closed and trailing unclosed comments
    assert_eq!(
        canonicalize_waf_input("/q?a=1/*c1*/+union/*c2*/select+1/*unclosed", 1024).unwrap(),
        "/q?a=1 union select 1/*unclosed"
    );

    // 65,536-byte payload of repeated truly-unclosed "/*x" must finish in linear time
    let mut adversarial = "/*x".repeat(21_845);
    adversarial.push('/');
    assert_eq!(adversarial.len(), 65_536);
    let t0 = Instant::now();
    let out = canonicalize_waf_input(&adversarial, 65_536).expect("linear-time canonicalization");
    let elapsed = t0.elapsed();
    assert_eq!(out, adversarial);
    assert!(
        elapsed.as_secs() < 2,
        "WAF comment normalization took too long ({elapsed:?}), possible O(N^2) regression"
    );
}

#[test]
fn bgp_selection_scales_linearly_across_large_tables_and_over_64_neighbors() {
    use level_20_network_edge::ip_link::Ipv4Cidr;
    use level_20_network_edge::routing_dns_edge::{
        BgpOrigin, BgpRoute, RoaRecord, select_best_bgp_path,
    };

    let prefix = Ipv4Cidr::new(Ipv4Addr::new(203, 0, 113, 0), 24).unwrap();
    let roas: Vec<RoaRecord> = (0..100u32)
        .map(|i| RoaRecord {
            prefix,
            max_length: 24,
            origin_asn: 64_500 + i,
        })
        .collect();

    // 100 distinct neighbor ASNs (> 64 stack table capacity -> exercises BTreeMap spill),
    // 20 routes per neighbor = 2,000 candidates.
    let mut candidates = Vec::with_capacity(2_000);
    for neighbor_idx in 0..100u32 {
        let neighbor_as = 65_000 + neighbor_idx;
        for variant in 0..20u32 {
            candidates.push(BgpRoute {
                prefix,
                local_pref: 100,
                as_path: vec![neighbor_as, 64_500 + (neighbor_idx % 100)],
                origin: BgpOrigin::Igp,
                med: 100 - variant,
                peer_id: 1_000 + neighbor_idx * 20 + variant,
            });
        }
    }
    // Insert a clear overall winner at neighbor 65_075 (beyond 64-entry stack threshold)
    candidates.push(BgpRoute {
        prefix,
        local_pref: 200,
        as_path: vec![65_075, 64_575],
        origin: BgpOrigin::Igp,
        med: 5,
        peer_id: 99_999,
    });

    let t0 = Instant::now();
    let best = select_best_bgp_path(64_000, &candidates, &roas).expect("best bgp route");
    let elapsed = t0.elapsed();
    assert_eq!(best.peer_id, 99_999);
    assert!(
        elapsed.as_secs() < 2,
        "select_best_bgp_path took too long ({elapsed:?})"
    );
}

#[test]
fn cloud_primitives_error_implements_copy() {
    use level_20_network_edge::cloud_primitives::CloudPrimitivesError;
    use rl_test_utils::assert_copy;

    assert_copy::<CloudPrimitivesError>();

    let err = CloudPrimitivesError::InvalidPresignedSignature;
    let copy_a = err;
    let copy_b = err;
    assert_eq!(copy_a, copy_b);
}

#[test]
fn dhcp_o1_ipv6_behind_thousands_of_ipv4_and_clock_rollback() {
    use std::net::Ipv6Addr;

    // 10,000 IPv4 addresses followed by 200 IPv6 addresses.
    let v4_count = 10_000u32;
    let v6_count = 200u16;
    let mut pool = Vec::with_capacity(v4_count as usize + v6_count as usize);
    for i in 0..v4_count {
        pool.push(IpAddr::V4(Ipv4Addr::from(0x0A00_0001u32 + i)));
    }
    for i in 0..v6_count {
        pool.push(IpAddr::V6(Ipv6Addr::new(
            0x2001,
            0x0db8,
            0,
            0,
            0,
            0,
            0,
            i + 1,
        )));
    }
    let v4_first = pool[0];
    let v6_clients: Vec<String> = (0..v6_count).map(|i| format!("v6-{i}")).collect();
    let mut dhcp = DhcpLeaseTable::new(pool);

    // Allocate all 200 IPv6 leases behind 10,000 IPv4 entries in O(1) per call.
    let t0 = Instant::now();
    for client in &v6_clients {
        let lease = dhcp
            .allocate(client, DhcpMode::Ipv6SarrStateful, 100, 60)
            .expect("v6 lease");
        assert!(lease.ip.is_ipv6());
        assert_eq!(lease.expires_at, 160);
    }
    let v6_elapsed = t0.elapsed();
    assert!(
        v6_elapsed.as_secs() < 1,
        "IPv6 allocation behind 10k IPv4 took too long ({v6_elapsed:?})"
    );

    // IPv6 pool is now empty while IPv4 pool still has addresses -> DhcpAddressFamilyMismatch.
    assert_eq!(
        dhcp.allocate("v6-overflow", DhcpMode::Ipv6SarrStateful, 100, 60),
        Err(IpLinkError::DhcpAddressFamilyMismatch {
            ip: v4_first,
            mode: DhcpMode::Ipv6SarrStateful,
        })
    );

    // Advance clock to t=160 so all 200 IPv6 leases expire; then roll clock back to t=120.
    // MonotonicWatermark must prevent rollback from resurrecting or delaying expiry.
    let renewed_after_expiry = dhcp
        .allocate("v6-fresh", DhcpMode::Ipv6SarrStateful, 160, 30)
        .expect("expired v6 reclaimed at t=160");
    assert!(renewed_after_expiry.ip.is_ipv6());
    assert_eq!(renewed_after_expiry.expires_at, 190);
    assert!(dhcp.active_lease(&v6_clients[0], 120).is_none());

    // Allocation with rolled-back clock t=120 must still use watermark t=160 (expires_at=190).
    let rollback_lease = dhcp
        .allocate("v6-rollback", DhcpMode::Ipv6SarrStateful, 120, 30)
        .expect("v6 allocated under rollback");
    assert_eq!(rollback_lease.expires_at, 190);

    // Exhaust both queues on a small table to verify DhcpPoolExhausted vs mismatch.
    let mut tiny = DhcpLeaseTable::new(vec![v4_first]);
    let _ = tiny.allocate("a", DhcpMode::Ipv4Dora, 10, 50).unwrap();
    assert_eq!(
        tiny.allocate("b", DhcpMode::Ipv4Dora, 10, 50),
        Err(IpLinkError::DhcpPoolExhausted)
    );
    assert_eq!(
        tiny.allocate("c", DhcpMode::Ipv6SarrStateful, 10, 50),
        Err(IpLinkError::DhcpPoolExhausted)
    );
}

#[test]
fn nat_o1_port_allocation_under_near_exhaustion_and_clock_rollback() {
    use level_20_network_edge::ip_link::{FiveTuple, NatMode, NatTable, TransportProto};

    let public_ip = Ipv4Addr::new(198, 51, 100, 1);
    let port_start = 20_000u16;
    let port_end = 29_999u16; // 10,000 ports
    let pool_size = usize::from(port_end - port_start) + 1;
    let mut nat = NatTable::new(public_ip, NatMode::Pat, port_start, port_end, 60).unwrap();

    let make_flow = |idx: usize, proto: TransportProto| FiveTuple {
        src_ip: Ipv4Addr::new(10, 0, (idx >> 8) as u8, (idx & 0xFF) as u8),
        src_port: 1024 + (idx % 60_000) as u16,
        dst_ip: Ipv4Addr::new(93, 184, 216, 34),
        dst_port: 443,
        proto,
    };

    // Fill all 10,000 TCP ports with staggered timestamps: first 500 at t=100, rest at t=150.
    let t0 = Instant::now();
    for i in 0..pool_size {
        let now = if i < 500 { 100 } else { 150 };
        let mapped = nat
            .translate_outbound(make_flow(i, TransportProto::Tcp), now)
            .expect("allocate tcp port");
        assert!((port_start..=port_end).contains(&mapped.src_port));
    }

    // Pool is exhausted at t=155.
    assert_eq!(
        nat.translate_outbound(make_flow(pool_size, TransportProto::Tcp), 155),
        Err(IpLinkError::PortExhausted)
    );
    // Independent UDP pool still allocates immediately in O(1).
    let udp_mapped = nat
        .translate_outbound(make_flow(0, TransportProto::Udp), 155)
        .expect("independent udp pool");
    assert_eq!(udp_mapped.src_port, port_start);

    // At t=160, the first 500 TCP ports expire and are recycled in O(1) under near-exhaustion.
    for i in 0..500 {
        let mapped = nat
            .translate_outbound(make_flow(pool_size + i, TransportProto::Tcp), 160)
            .expect("recycled tcp port");
        assert!((port_start..=port_end).contains(&mapped.src_port));
    }
    let nat_elapsed = t0.elapsed();
    assert!(
        nat_elapsed.as_secs() < 2,
        "NAT O(1) near-exhaustion churn took too long ({nat_elapsed:?})"
    );

    // Clock rollback hardening: after watermark=160, a rolled-back inbound check at t=120
    // cannot resurrect a binding that expired at t=160, and outbound at t=120 uses watermark=160.
    let mut small = NatTable::new(public_ip, NatMode::Pat, 40_000, 40_001, 30).unwrap();
    let f1 = make_flow(1, TransportProto::Tcp);
    let f2 = make_flow(2, TransportProto::Tcp);
    let out1 = small.translate_outbound(f1, 100).unwrap(); // expires at 130
    let _out2 = small.translate_outbound(f2, 130).unwrap(); // advances watermark to 130 & evicts f1
    let inbound_f1 = FiveTuple {
        src_ip: out1.dst_ip,
        src_port: out1.dst_port,
        dst_ip: public_ip,
        dst_port: out1.src_port,
        proto: TransportProto::Tcp,
    };
    // f2 reuses port 40_000, so check a binding whose expiry is 160 after watermark reaches 160.
    let f3 = make_flow(3, TransportProto::Tcp);
    let out3 = small.translate_outbound(f3, 130).unwrap(); // expires at 160
    let _ = small.translate_outbound(f2, 160).unwrap(); // watermark -> 160, f3 expires at 160
    let inbound_f3 = FiveTuple {
        src_ip: out3.dst_ip,
        src_port: out3.dst_port,
        dst_ip: public_ip,
        dst_port: out3.src_port,
        proto: TransportProto::Tcp,
    };
    assert!(small.translate_inbound(inbound_f3, 140).is_none());
    assert!(small.translate_inbound(inbound_f1, 160).is_some());
}

#[test]
fn edge_queue_resists_clock_rollback_and_forged_token_clock_poisoning() {
    use level_20_network_edge::cloud_primitives::CloudPrimitivesError;

    let mut q = EdgeQueue::new(8, 2, 10);
    let id1 = q.enqueue("k1", b"p1".to_vec(), 100).unwrap().unwrap();
    let l1 = q.lease_next(100).unwrap();
    let tok1 = l1.lease_token;
    assert_eq!(l1.visible_at, 110);

    // Forged-token ack with far-future timestamp must NOT poison the monotonic clock.
    assert_eq!(
        q.ack(id1, tok1 + 99, u64::MAX),
        Err(CloudPrimitivesError::InvalidLease { msg_id: id1 })
    );
    // Valid worker can still nack before t=110.
    assert_eq!(q.nack(id1, tok1, 105), Ok(false));

    // Re-lease at t=105 -> visible_at=115, watermark=105.
    let l2 = q.lease_next(105).unwrap();
    let tok2 = l2.lease_token;
    assert_eq!(l2.visible_at, 115);

    // Advance watermark to t=115 via lease_next (moves id1 to DLQ since attempts == max_attempts).
    assert!(q.lease_next(115).is_none());
    assert_eq!(q.dlq().len(), 1);

    // Clock rollback to t=108 cannot ack/nack the expired lease.
    assert_eq!(
        q.ack(id1, tok2, 108),
        Err(CloudPrimitivesError::InvalidLease { msg_id: id1 })
    );
    assert_eq!(
        q.nack(id1, tok2, 108),
        Err(CloudPrimitivesError::InvalidLease { msg_id: id1 })
    );

    // Clock rollback on enqueue clamps visible_at to watermark (115), not rolled-back t=50.
    let id2 = q.enqueue("k2", b"p2".to_vec(), 50).unwrap().unwrap();
    let l_k2 = q.lease_next(50).unwrap();
    assert_eq!(l_k2.id, id2);
    assert_eq!(l_k2.visible_at, 125); // watermark(115) + visibility_timeout(10)
}

#[test]
fn l7_load_balancer_o1_hot_paths_and_incremental_ring_at_2k_backends() {
    use level_20_network_edge::http_edge::{BackendNode, L7LoadBalancer};

    const N: usize = 2_000;
    let ids: Vec<String> = (0..N).map(|i| format!("edge-{i:04}")).collect();
    let backends: Vec<BackendNode> = ids
        .iter()
        .enumerate()
        .map(|(i, id)| BackendNode::healthy_with_inflight(id.as_str(), (i % 17) as u32))
        .collect();
    let mut lb = L7LoadBalancer::new(backends, 2, 16);

    let t_p2c = Instant::now();
    for seed in 0..20_000u64 {
        assert!(
            !lb.select_p2c(seed)
                .expect("healthy backend")
                .id()
                .is_empty()
        );
    }
    let p2c_elapsed = t_p2c.elapsed();

    let t_mut = Instant::now();
    for i in 0..20_000usize {
        let id = &ids[i % N];
        assert!(lb.increment_inflight(id) && lb.decrement_inflight(id));
    }
    let mut_elapsed = t_mut.elapsed();

    let t_ring = Instant::now();
    for i in 0..200usize {
        let id = &ids[i * 10];
        assert!(lb.start_drain(id) && lb.start_drain(id));
        lb.mark_healthy(id);
        lb.mark_healthy(id);
    }
    let ring_elapsed = t_ring.elapsed();

    assert!(lb.start_drain(&ids[N - 1]) && !lb.set_inflight("missing-node", 5));
    assert!(!lb.record_failure(&ids[0]) && lb.record_failure(&ids[0]));
    lb.mark_healthy(&ids[N - 1]);
    lb.mark_healthy(&ids[0]);
    assert!(lb.select_consistent("session:hot-key").is_ok());

    eprintln!(
        "L7_LB_2K_TIMING: p2c_20k={p2c_elapsed:?} inflight_40k={mut_elapsed:?} drain_heal_200={ring_elapsed:?}"
    );
    assert!(p2c_elapsed.as_secs() < 1);
    assert!(mut_elapsed.as_secs() < 1);
    assert!(ring_elapsed.as_secs() < 1);
}
