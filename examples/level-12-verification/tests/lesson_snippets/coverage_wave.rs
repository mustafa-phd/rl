use super::*;

#[test]
fn l121_l124_l125_shrinker_ring_model_session_and_capstone_snippets() {
    let (minimal, output) = l121_endian_shrinker::run();
    assert_eq!(minimal, 1);
    assert_eq!(
        output,
        "pass=0, fail=1000 -> shrunk minimal counterexample=1"
    );

    let (ring_len, model_len, next_val) = l121_ring_model_check::run();
    assert_eq!(ring_len, 1);
    assert_eq!(model_len, 1);
    assert_eq!(next_val, 4);

    assert_eq!(
        core::mem::size_of::<
            l124_handshake_session_size::handshake::Session<
                l124_handshake_session_size::handshake::Authenticated,
            >,
        >(),
        16
    );
    assert_eq!(
        core::mem::size_of::<
            l124_handshake_session_size::handshake::Session<
                l124_handshake_session_size::handshake::Disconnected,
            >,
        >(),
        16
    );

    l125_frame_slice_payload::run();
    let frame =
        l125_frame_slice_payload::slice_payload(9, 2, &[0xDE, 0xAD, 0xBE]).expect("valid frame");
    assert_eq!(frame.seq, 9);
    assert_eq!(frame.payload, &[0xDE, 0xAD][..]);
    assert_eq!(
        l125_frame_slice_payload::slice_payload(9, 4, &[0xDE, 0xAD]),
        None
    );

    l125_admission_shutdown::run();
    assert_eq!(
        l125_admission_shutdown::admit(false),
        l125_admission_shutdown::Admission::Accepted
    );
    assert_eq!(
        l125_admission_shutdown::admit(true),
        l125_admission_shutdown::Admission::ShuttingDown
    );
}
