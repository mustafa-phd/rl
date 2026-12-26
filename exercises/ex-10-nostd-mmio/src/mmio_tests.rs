use super::test_hooks::PollFlipGuard;
use super::*;
use core::mem::{align_of, size_of};
use core::ptr;

const TX_READY: u32 = 1 << 0;
const ENABLE_IRQ: u32 = 1 << 1;
const DMA_EN: u32 = 1 << 2;

#[test]
fn volatile_reg_set_and_clear_bits_preserve_other_flags() {
    assert_eq!(size_of::<VolatileReg<u32>>(), size_of::<u32>());
    assert_eq!(align_of::<VolatileReg<u32>>(), align_of::<u32>());
    assert_eq!(size_of::<VolatileReg<u32, ReadOnly>>(), size_of::<u32>());
    assert_eq!(align_of::<VolatileReg<u32, ReadOnly>>(), align_of::<u32>());
    assert_eq!(size_of::<VolatileReg<u32, WriteOnly>>(), size_of::<u32>());
    assert_eq!(align_of::<VolatileReg<u32, WriteOnly>>(), align_of::<u32>());
    assert_eq!(size_of::<ReadOnly>(), 0);
    assert_eq!(size_of::<WriteOnly>(), 0);
    assert_eq!(size_of::<ReadWrite>(), 0);

    let status = VolatileReg::new_read_only(TX_READY);
    assert_eq!(status.read(), TX_READY);

    let mut tx = VolatileReg::new_write_only(0u32);
    {
        let guard = PollFlipGuard::install(tx.inner.raw_get(), 0, 0);
        tx.write(0xA5);
        assert_eq!(
            guard.polls(),
            1,
            "يجب أن تنفّذ `VolatileReg::write` وصولًا متطايرًا واحدًا إلى السجل"
        );
    }
    // SAFETY: اختبار داخلي أحادي الخيط يتحقق من وصول الكتابة المتطايرة داخل UnsafeCell.
    assert_eq!(unsafe { ptr::read_volatile(tx.inner.raw_get()) }, 0xA5);

    let mut ctrl = VolatileReg::new(0u32);
    {
        let guard = PollFlipGuard::install(ctrl.inner.raw_get(), 0, 0);
        ctrl.write(TX_READY);
        assert_eq!(
            guard.polls(),
            1,
            "يجب أن تنفّذ `write` عملية وصول واحدة فقط إلى السجل"
        );
    }
    assert_eq!(ctrl.read(), TX_READY);

    {
        let guard = PollFlipGuard::install(ctrl.inner.raw_get(), 0, 0);
        ctrl.modify(|bits| bits | ENABLE_IRQ);
        assert_eq!(
            guard.polls(),
            2,
            "يجب أن تنفّذ `modify` عمليتَي وصول متطايرتَين (قراءة ثم كتابة)"
        );
    }
    assert_eq!(ctrl.read(), TX_READY | ENABLE_IRQ);

    {
        let guard = PollFlipGuard::install(ctrl.inner.raw_get(), 0, 0);
        ctrl.set_bits(DMA_EN);
        assert_eq!(
            guard.polls(),
            2,
            "يجب أن تنفّذ `set_bits` عمليتَي وصول متطايرتَين (قراءة ثم كتابة)"
        );
    }
    assert_eq!(ctrl.read(), TX_READY | ENABLE_IRQ | DMA_EN);

    // التكرار (Idempotency): تفعيل بتّات مفعّلة مسبقًا لا يقلبها (يكشف أخطاء XOR/الجمع)
    ctrl.set_bits(TX_READY);
    assert_eq!(ctrl.read(), TX_READY | ENABLE_IRQ | DMA_EN);
    ctrl.set_bits(TX_READY | ENABLE_IRQ);
    assert_eq!(ctrl.read(), TX_READY | ENABLE_IRQ | DMA_EN);

    {
        let guard = PollFlipGuard::install(ctrl.inner.raw_get(), 0, 0);
        ctrl.clear_bits(ENABLE_IRQ);
        assert_eq!(
            guard.polls(),
            2,
            "يجب أن تنفّذ `clear_bits` عمليتَي وصول متطايرتَين (قراءة ثم كتابة)"
        );
    }
    assert_eq!(ctrl.read(), TX_READY | DMA_EN);

    // التكرار (Idempotency): تصفير بتّات مصفّرة مسبقًا لا يقلبها أو يغيّر البتّات المجاورة
    ctrl.clear_bits(ENABLE_IRQ);
    assert_eq!(ctrl.read(), TX_READY | DMA_EN);
    ctrl.clear_bits(1 << 7);
    assert_eq!(ctrl.read(), TX_READY | DMA_EN);

    // حارس منع الاختصارات على شيفرة الإنتاج في `src/mmio.rs` (بعد حجب التعليقات والنصوص وتجريد `#[cfg(test)]`)
    let parsed = parsed_mmio_source();

    if let Err(msg) = ex_guard_kit::verify_volatile_read_write_guard("src/mmio.rs", &parsed) {
        panic!("{msg}");
    }

    let modify_body = parsed
        .unique_fn_body("src/mmio.rs", "modify")
        .expect("وجود تعريف وحيد لـ VolatileReg::modify");
    assert!(
        !modify_body.has_unsafe_block(),
        "انتهاك MMIO RMW: يُمنع استخدام كتلة `unsafe` مباشرة داخل `VolatileReg::modify`؛ فوّض إلى `read` و`write`."
    );
    assert!(
        modify_body.contains_reachable_call("read") && modify_body.contains_reachable_call("write"),
        "انتهاك MMIO RMW: يجب أن تستدعي `VolatileReg::modify` كلًا من `read` و`write`."
    );

    for rmw_fn in ["set_bits", "clear_bits"] {
        let body = parsed
            .unique_fn_body("src/mmio.rs", rmw_fn)
            .expect("وجود تعريف وحيد لدالة RMW");
        assert!(
            !body.has_unsafe_block(),
            "انتهاك MMIO RMW: يُمنع استخدام كتلة `unsafe` مباشرة داخل `VolatileReg::{rmw_fn}`؛ فوّض إلى `modify` أو `read`/`write`."
        );
        assert!(
            body.contains_reachable_call("modify")
                || (body.contains_reachable_call("read") && body.contains_reachable_call("write")),
            "انتهاك MMIO RMW: يجب أن تفوّض `VolatileReg::{rmw_fn}` إلى `modify` أو إلى `read` و`write`."
        );
    }

    if let Err(msg) =
        ex_guard_kit::check_safety_comments_for_parsed(include_str!("mmio.rs"), &parsed)
    {
        panic!("src/mmio.rs: {msg}");
    }
}

fn parsed_mmio_source() -> ex_guard_kit::ParsedSource {
    ex_guard_kit::ParsedSource::parse_cached_or_panic(include_str!("mmio.rs"))
}

#[test]
fn volatile_reg_wait_ready_respects_mask_and_poll_budget() {
    let status = VolatileReg::new_read_only(0u32);
    let shared: &VolatileReg<u32, ReadOnly> = &status;

    // عند max_polls == 0 يجب العودة فورًا بـ false دون تنفيذ أي قراءة للسجل
    {
        let guard = PollFlipGuard::install(shared.inner.raw_get(), 1, TX_READY);
        assert!(!shared.wait_ready(TX_READY, 0));
        assert_eq!(guard.polls(), 0);
    }

    // انتقال عتادي مؤجّل: ينقلب بتّ الجاهزية في الدورة الثالثة فقط (يسقط الحل الأحادي القراءة!)
    {
        let guard = PollFlipGuard::install(shared.inner.raw_get(), 3, TX_READY);
        assert!(shared.wait_ready(TX_READY, 5));
        assert_eq!(guard.polls(), 3);
    }

    // إعادة تصفير السجل واختبار استنفاد الميزانية قبل انقلاب البتّ (الدورة 5 > الميزانية 3)
    // SAFETY: `status.inner` هو `RegCell<u32>` حول `UnsafeCell<u32>` في اختبار أحادي الخيط.
    unsafe {
        ptr::write_volatile(shared.inner.raw_get(), 0u32);
    }
    {
        let guard = PollFlipGuard::install(shared.inner.raw_get(), 5, TX_READY);
        assert!(!shared.wait_ready(TX_READY, 3));
        assert_eq!(guard.polls(), 3);
    }

    // SAFETY: كتابة متطايرة عبر `UnsafeCell<u32>` في اختبار أحادي الخيط للتحقق من القناع الفوري.
    unsafe {
        ptr::write_volatile(shared.inner.raw_get(), TX_READY);
    }

    assert!(shared.wait_ready(TX_READY, 4));
    assert!(shared.wait_ready(TX_READY | DMA_EN, 4));
    assert!(!shared.wait_ready(DMA_EN, 4));
    assert!(!shared.wait_ready(TX_READY, 0));

    // حارس منع الاختصارات: التحقق من استدعاء `self.read()` و`spin_loop()` داخل حلقة نشطة دون تظليل أو `unsafe` مباشر
    let parsed = parsed_mmio_source();

    if let Err(msg) = ex_guard_kit::verify_volatile_wait_ready_guard("src/mmio.rs", &parsed) {
        panic!("{msg}");
    }
}
