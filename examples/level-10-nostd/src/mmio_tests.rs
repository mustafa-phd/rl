use super::*;
use core::mem::{align_of, size_of};

const TX_READY: u32 = 1 << 0;
const ENABLE_IRQ: u32 = 1 << 1;
const DMA_EN: u32 = 1 << 2;

#[test]
fn transparent_layout_matches_inner_register() {
    assert_eq!(size_of::<VolatileReg<u32>>(), size_of::<u32>());
    assert_eq!(align_of::<VolatileReg<u32>>(), align_of::<u32>());
    assert_eq!(size_of::<VolatileReg<u32, ReadOnly>>(), size_of::<u32>());
    assert_eq!(align_of::<VolatileReg<u32, ReadOnly>>(), align_of::<u32>());
    assert_eq!(size_of::<VolatileReg<u32, WriteOnly>>(), size_of::<u32>());
    assert_eq!(align_of::<VolatileReg<u32, WriteOnly>>(), align_of::<u32>());
    assert_eq!(size_of::<ReadOnly>(), 0);
    assert_eq!(size_of::<WriteOnly>(), 0);
    assert_eq!(size_of::<ReadWrite>(), 0);
}

#[test]
fn read_write_and_modify_preserve_bitflags() {
    let mut ctrl = VolatileReg::new(TX_READY);
    assert_ne!(ctrl.read() & TX_READY, 0);

    ctrl.modify(|bits| bits | ENABLE_IRQ);
    assert_eq!(ctrl.read(), TX_READY | ENABLE_IRQ);

    ctrl.write(0);
    assert_eq!(ctrl.read(), 0);
}

#[test]
fn read_only_and_write_only_registers_enforce_access_modes() {
    let status = VolatileReg::new_read_only(TX_READY);
    assert_eq!(status.read(), TX_READY);
    assert!(status.wait_ready(TX_READY, 4));
    assert!(wait_ready(&status, TX_READY, 4));

    let mut tx = VolatileReg::new_write_only(0u8);
    tx.write(b'Z');
    // SAFETY: اختبار داخلي أحادي الخيط يتحقق من وصول الكتابة المتطايرة داخل UnsafeCell.
    let written = unsafe { ptr::read_volatile(tx.inner.get()) };
    assert_eq!(written, b'Z');
}

#[test]
fn repeated_volatile_writes_keep_last_value() {
    let mut uart_tx = VolatileReg::new(0u8);
    uart_tx.write(b'A');
    uart_tx.write(b'A');
    assert_eq!(uart_tx.read(), b'A');
}

#[test]
fn wait_ready_respects_mask_and_poll_budget() {
    let ready = VolatileReg::new(0b0100);
    let busy = VolatileReg::new(0b0000);

    assert!(wait_ready(&ready, 0b0100, 10));
    assert!(wait_ready(&ready, 0b0100 | 0b1000, 10));
    assert!(!wait_ready(&busy, 0b0100, 10));
    assert!(!wait_ready(&ready, 0b0100, 0));

    dma_fence();
}

#[test]
fn const_construction_initializes_register_value() {
    const fn make_ctrl() -> VolatileReg<u32> {
        VolatileReg::new(TX_READY | ENABLE_IRQ)
    }

    let ctrl = const { make_ctrl() };
    assert_eq!(ctrl.read(), TX_READY | ENABLE_IRQ);
}

#[test]
fn transparent_layout_matches_multiple_register_widths() {
    assert_eq!(size_of::<VolatileReg<u8, ReadOnly>>(), size_of::<u8>());
    assert_eq!(align_of::<VolatileReg<u8, ReadOnly>>(), align_of::<u8>());
    assert_eq!(size_of::<VolatileReg<u8, WriteOnly>>(), size_of::<u8>());
    assert_eq!(align_of::<VolatileReg<u8, WriteOnly>>(), align_of::<u8>());
    assert_eq!(size_of::<VolatileReg<u8>>(), size_of::<u8>());
    assert_eq!(align_of::<VolatileReg<u8>>(), align_of::<u8>());
    assert_eq!(size_of::<VolatileReg<u16, ReadOnly>>(), size_of::<u16>());
    assert_eq!(align_of::<VolatileReg<u16, ReadOnly>>(), align_of::<u16>());
    assert_eq!(size_of::<VolatileReg<u16, WriteOnly>>(), size_of::<u16>());
    assert_eq!(align_of::<VolatileReg<u16, WriteOnly>>(), align_of::<u16>());
    assert_eq!(size_of::<VolatileReg<u16>>(), size_of::<u16>());
    assert_eq!(align_of::<VolatileReg<u16>>(), align_of::<u16>());
    assert_eq!(size_of::<VolatileReg<u32>>(), size_of::<u32>());
    assert_eq!(align_of::<VolatileReg<u32>>(), align_of::<u32>());
    assert_eq!(size_of::<VolatileReg<u64, ReadOnly>>(), size_of::<u64>());
    assert_eq!(align_of::<VolatileReg<u64, ReadOnly>>(), align_of::<u64>());
    assert_eq!(size_of::<VolatileReg<u64, WriteOnly>>(), size_of::<u64>());
    assert_eq!(align_of::<VolatileReg<u64, WriteOnly>>(), align_of::<u64>());
    assert_eq!(size_of::<VolatileReg<u64>>(), size_of::<u64>());
    assert_eq!(align_of::<VolatileReg<u64>>(), align_of::<u64>());
}

#[test]
fn shared_reference_observes_interior_write_through_unsafe_cell() {
    let status = VolatileReg::new_read_only(0u32);
    let shared: &VolatileReg<u32, ReadOnly> = &status;

    assert_eq!(shared.read(), 0);
    assert!(!wait_ready(shared, TX_READY, 4));

    // SAFETY: `status.inner` هو `UnsafeCell<u32>`، لذا فالكتابة عبر `get()` أثناء وجود `&VolatileReg<u32, ReadOnly>`
    // سليمة ضمن اختبار أحادي الخيط دون أي وصول متزامن.
    unsafe {
        ptr::write_volatile(shared.inner.get(), TX_READY);
    }

    assert_eq!(shared.read(), TX_READY);
    assert!(wait_ready(shared, TX_READY, 4));
}

#[test]
fn inherent_set_and_clear_bits_preserve_other_flags_and_handle_zero_mask() {
    let mut ctrl = VolatileReg::new(TX_READY);
    ctrl.set_bits(ENABLE_IRQ | DMA_EN);
    assert_eq!(ctrl.read(), TX_READY | ENABLE_IRQ | DMA_EN);

    // التكرار (Idempotency): تفعيل بتّات مفعّلة مسبقًا لا يقلبها (يكشف أخطاء XOR/الجمع)
    ctrl.set_bits(TX_READY);
    assert_eq!(ctrl.read(), TX_READY | ENABLE_IRQ | DMA_EN);
    ctrl.set_bits(TX_READY | ENABLE_IRQ);
    assert_eq!(ctrl.read(), TX_READY | ENABLE_IRQ | DMA_EN);

    ctrl.clear_bits(ENABLE_IRQ);
    assert_eq!(ctrl.read(), TX_READY | DMA_EN);

    // التكرار (Idempotency): تصفير بتّات مصفّرة مسبقًا لا يقلبها أو يغيّر البتّات المجاورة
    ctrl.clear_bits(ENABLE_IRQ);
    assert_eq!(ctrl.read(), TX_READY | DMA_EN);
    ctrl.clear_bits(1 << 7);
    assert_eq!(ctrl.read(), TX_READY | DMA_EN);

    ctrl.set_bits(0);
    assert_eq!(ctrl.read(), TX_READY | DMA_EN);

    ctrl.clear_bits(0);
    assert_eq!(ctrl.read(), TX_READY | DMA_EN);
}

#[test]
fn inherent_wait_ready_respects_mask_poll_budget_and_interior_writes() {
    let status = VolatileReg::new(0u32);
    let shared: &VolatileReg<u32> = &status;

    assert!(!shared.wait_ready(TX_READY, 4));
    assert!(!shared.wait_ready(TX_READY, 0));

    // SAFETY: `status.inner` هو `UnsafeCell<u32>`، لذا فالكتابة عبر `get()` أثناء وجود `&VolatileReg<u32>`
    // سليمة ضمن اختبار أحادي الخيط دون أي وصول متزامن.
    unsafe {
        ptr::write_volatile(shared.inner.get(), TX_READY);
    }

    assert!(shared.wait_ready(TX_READY, 4));
    assert!(shared.wait_ready(TX_READY | DMA_EN, 4));
    assert!(!shared.wait_ready(DMA_EN, 4));
    assert!(!shared.wait_ready(TX_READY, 0));
}
