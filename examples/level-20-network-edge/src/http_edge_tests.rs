use super::*;

#[test]
fn load_balancer_bounds_virtual_nodes_by_max_virtual_nodes() {
    let lb = L7LoadBalancer::new(vec![BackendNode::healthy("app-1")], 2, u32::MAX);
    assert_eq!(lb.virtual_nodes(), MAX_VIRTUAL_NODES);
    assert_eq!(lb.max_backends(), MAX_BACKENDS);
    assert_eq!(lb.max_ring_entries(), MAX_RING_ENTRIES);
    assert_eq!(lb.select_consistent("k").unwrap().id(), "app-1");

    let err = L7LoadBalancer::try_new(vec![BackendNode::healthy("app-1")], 2, u32::MAX);
    assert_eq!(
        err.unwrap_err(),
        HttpEdgeError::VirtualNodesLimitExceeded {
            requested: u32::MAX,
            max: MAX_VIRTUAL_NODES,
        }
    );
}

#[test]
fn load_balancer_try_new_rejects_too_many_backends_fail_closed() {
    let make_oversized = || -> Vec<BackendNode> {
        (0..=MAX_BACKENDS)
            .map(|i| BackendNode::healthy(format!("node-{i}")))
            .collect()
    };
    let err = L7LoadBalancer::try_new(make_oversized(), 2, 1).unwrap_err();
    assert_eq!(
        err,
        HttpEdgeError::TooManyBackends {
            requested: MAX_BACKENDS + 1,
            max: MAX_BACKENDS,
        }
    );

    let clamped = L7LoadBalancer::new(make_oversized(), 2, 1);
    assert_eq!(clamped.backend_count(), MAX_BACKENDS);
    assert!(clamped.ring_len() <= MAX_RING_ENTRIES);
}

#[test]
fn load_balancer_try_new_rejects_ring_entries_ceiling_and_new_clamps() {
    // 256 backends * 512 virtual_nodes = 131_072 > MAX_RING_ENTRIES (65_536)
    let make_backends = || -> Vec<BackendNode> {
        (0..256)
            .map(|i| BackendNode::healthy(format!("ring-{i}")))
            .collect()
    };
    let err = L7LoadBalancer::try_new(make_backends(), 2, 512).unwrap_err();
    assert_eq!(
        err,
        HttpEdgeError::RingEntriesLimitExceeded {
            requested: 256 * 512,
            max: MAX_RING_ENTRIES,
        }
    );

    let clamped = L7LoadBalancer::new(make_backends(), 2, 512);
    assert_eq!(clamped.backend_count(), 256);
    assert_eq!(clamped.virtual_nodes(), (MAX_RING_ENTRIES / 256) as u32);
    assert!(clamped.ring_len() <= MAX_RING_ENTRIES);
}
