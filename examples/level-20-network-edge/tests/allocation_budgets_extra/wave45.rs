use super::ALLOC;
use level_20_network_edge::ip_link::Ipv4Cidr;
use level_20_network_edge::routing_dns_edge::{CacheDecision, CacheDirectives, EdgeCache};
use level_20_network_edge::tls_pqc_tunnels::{WireGuardCryptokeyRouter, WireGuardPeer};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

pub(crate) fn check_wave45_zero_alloc_budgets() {
    // 1) Valid multi-vary EdgeCache::build_cache_key_into + EdgeCache::lookup
    let dirs = CacheDirectives::parse("public, s-maxage=60, stale-while-revalidate=30");
    let mut cache = EdgeCache::new();
    let mut cache_hdrs = BTreeMap::new();
    cache_hdrs.insert("Accept-Encoding".to_string(), "gzip, br".to_string());
    cache_hdrs.insert("Accept-Language".to_string(), "en-US".to_string());
    cache_hdrs.insert("X-Tenant-Id".to_string(), "Tenant-A".to_string());
    let vary = ["Accept-Encoding", "Accept-Language", "X-Tenant-Id"];
    let mut key_scratch = String::with_capacity(256);
    let stored_key = EdgeCache::build_cache_key_into(
        "cdn.example",
        "/app.js",
        &vary,
        &cache_hdrs,
        &mut key_scratch,
    )
    .expect("valid cache key")
    .to_owned();
    assert!(cache.store(stored_key, b"body".to_vec(), dirs, 100));
    let hit = ALLOC.assert_zero_allocs("EdgeCache::build_cache_key_into+lookup(hit)", || {
        let key = EdgeCache::build_cache_key_into(
            "cdn.example",
            "/app.js",
            &vary,
            &cache_hdrs,
            &mut key_scratch,
        )
        .expect("valid cache key");
        cache.lookup(key, 120)
    });
    assert!(matches!(hit, CacheDecision::HitFresh(_)));

    // 2) 64+-peer WireGuardCryptokeyRouter route_outbound + verify_inbound_source
    let mut wg_peers = Vec::with_capacity(66);
    let peer_default = [0x01u8; 32];
    wg_peers.push(WireGuardPeer {
        public_key: peer_default,
        allowed_ips: vec![Ipv4Cidr::new(Ipv4Addr::new(0, 0, 0, 0), 0).unwrap()],
    });
    for i in 0u8..64 {
        let mut key = [0x10u8; 32];
        key[0] = i;
        wg_peers.push(WireGuardPeer {
            public_key: key,
            allowed_ips: vec![
                Ipv4Cidr::new(Ipv4Addr::new(10, 20, i, 0), 24).unwrap(),
                Ipv4Cidr::new(Ipv4Addr::new(10, 21, i, 1), 32).unwrap(),
            ],
        });
    }
    let peer_a = [0xA1u8; 32];
    wg_peers.push(WireGuardPeer {
        public_key: peer_a,
        allowed_ips: vec![Ipv4Cidr::new(Ipv4Addr::new(10, 20, 42, 7), 32).unwrap()],
    });
    let wg = WireGuardCryptokeyRouter::new(wg_peers, [0x44u8; 32]);
    assert_eq!(
        ALLOC.assert_zero_allocs("WireGuard::route_outbound(64+_peers)", || {
            wg.route_outbound(Ipv4Addr::new(10, 20, 42, 7))
        }),
        Some(peer_a)
    );
    assert!(
        ALLOC.assert_zero_allocs("WireGuard::verify_inbound(64+_peers)", || {
            wg.verify_inbound_source(&peer_a, Ipv4Addr::new(10, 20, 42, 7))
        })
    );
}
