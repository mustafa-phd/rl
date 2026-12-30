use super::ALLOC;
use level_20_network_edge::cloud_primitives::{CloudPrimitivesError, EdgeQueue};
use level_20_network_edge::ip_link::{Icmpv6Message, parse_icmpv6};
use level_20_network_edge::transport::{QuicStreamBuffer, TransportError};

pub(super) fn check_wave33_quic_and_icmpv6_budgets() {
    // ICMPv6 non-zero code maps to Other with zero heap allocations
    for msg_type in [2u8, 128, 129, 133, 134, 135, 136] {
        let pkt = [msg_type, 1, 0, 0, 0, 0, 0x05, 0x00];
        let parsed = ALLOC.assert_zero_allocs("parse_icmpv6(nonzero_code)", || parse_icmpv6(&pkt));
        assert_eq!(parsed, Ok(Icmpv6Message::Other { msg_type, code: 1 }));
    }

    // QuicStreamBuffer::push_frame rejecting overlapping frames exceeding pending byte cap: 0 allocs
    let mut buf = QuicStreamBuffer::with_frame_limits(16, 16, 4);
    buf.push_frame(4, b"1234").expect("seed 1");
    buf.push_frame(10, b"abcd").expect("seed 2");
    let byte_cap_err = ALLOC.assert_zero_allocs(
        "QuicStreamBuffer::push_frame(overlap_byte_cap_reject)",
        || buf.push_frame(4, b"123456abcd0123456789"),
    );
    assert_eq!(
        byte_cap_err,
        Err(TransportError::StreamBufferLimitExceeded {
            stream_id: 0,
            max_bytes: 16,
        })
    );

    // QuicStreamBuffer::push_frame rejecting overlapping frame exceeding delivered byte cap: 0 allocs
    let mut deliv_buf = QuicStreamBuffer::with_frame_limits(32, 8, 4);
    deliv_buf.push_frame(4, b"1234").expect("seed pending");
    let deliv_cap_err = ALLOC.assert_zero_allocs(
        "QuicStreamBuffer::push_frame(overlap_delivered_cap_reject)",
        || deliv_buf.push_frame(0, b"000012345"),
    );
    assert_eq!(
        deliv_cap_err,
        Err(TransportError::StreamBufferLimitExceeded {
            stream_id: 0,
            max_bytes: 8,
        })
    );

    // QuicStreamBuffer::push_frame rejecting frame exceeding pending frame cap: 0 allocs
    let mut frame_buf = QuicStreamBuffer::with_frame_limits(64, 64, 1);
    frame_buf.push_frame(4, b"1234").expect("seed 1 frame");
    let frame_cap_err = ALLOC
        .assert_zero_allocs("QuicStreamBuffer::push_frame(frame_cap_reject)", || {
            frame_buf.push_frame(10, b"abcd")
        });
    assert_eq!(
        frame_cap_err,
        Err(TransportError::StreamFrameLimitExceeded {
            stream_id: 0,
            max_frames: 1,
        })
    );
    check_edge_queue_budgets();
}

fn check_edge_queue_budgets() {
    let mut q = EdgeQueue::with_limits(8, 2, 10, 4, 8);
    for i in 0..8u64 {
        let key = format!("warm-{i}");
        let _id = q.enqueue(&key, Vec::new(), 10).unwrap().unwrap();
        let lease = q.lease_next(10).unwrap();
        q.ack(lease, 11).unwrap();
    }

    // Fresh steady-state enqueue allocates at most 1 heap block (single Arc<str> key).
    let (enq_res, enq_stats) = ALLOC.measure_stats(|| q.enqueue("steady-key", Vec::new(), 12));
    let _id = enq_res.unwrap().unwrap();
    assert!(
        enq_stats.allocs <= 1,
        "EdgeQueue::enqueue(steady) expected <= 1 alloc, got {}",
        enq_stats.allocs
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("EdgeQueue::enqueue(dup)", || {
            q.enqueue("steady-key", Vec::new(), 12)
        }),
        Ok(None)
    );
    let lease = ALLOC.assert_zero_allocs("EdgeQueue::lease_next(steady)", || {
        q.lease_next(12).unwrap()
    });
    assert_eq!(
        ALLOC.assert_zero_allocs("EdgeQueue::nack(steady)", || q.nack(lease, 13)),
        Ok(false)
    );
    let lease2 = ALLOC.assert_zero_allocs("EdgeQueue::lease_next(retry)", || {
        q.lease_next(13).unwrap()
    });
    assert_eq!(
        ALLOC.assert_zero_allocs("EdgeQueue::ack(steady)", || q.ack(lease2, 14)),
        Ok(())
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("EdgeQueue::enqueue(acked_dup)", || {
            q.enqueue("steady-key", Vec::new(), 15)
        }),
        Ok(None)
    );
    let mut full = EdgeQueue::new(1, 1, 10);
    let _ = full.enqueue("only-slot", Vec::new(), 0).unwrap().unwrap();
    assert_eq!(
        ALLOC.assert_zero_allocs("EdgeQueue::enqueue(queue_full)", || {
            full.enqueue("overflow", Vec::new(), 0)
        }),
        Err(CloudPrimitivesError::QueueFull { capacity: 1 })
    );
}
