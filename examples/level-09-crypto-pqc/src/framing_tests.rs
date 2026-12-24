use super::*;

#[test]
fn frame_decoder_compacts_contiguous_buffer_without_growing_past_max_buf() {
    let mut dec = FrameDecoder::with_capacity(MAX_FRAME_LEN);
    let initial_cap = dec.buf.capacity();
    let payload = [0x5Au8; 256];
    let frame_wire = encode_frame(PROTOCOL_VERSION, 0x0A, &payload).unwrap();

    // تمرير إطارات متعددة تتجاوز سعة المخزن بمرات عديدة لإجبار الضغط المتكرر
    for _ in 0..32 {
        dec.push(&frame_wire[..7]).unwrap();
        assert_eq!(dec.next_frame().unwrap(), None);
        dec.push(&frame_wire[7..]).unwrap();
        let frame = dec.next_frame().unwrap().expect("decoded frame");
        assert_eq!(frame.flags, 0x0A);
        assert_eq!(frame.payload, &payload);
    }
    assert_eq!(dec.buf.capacity(), initial_cap);
    assert_eq!(dec.finish(), Ok(()));
}
