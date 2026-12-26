//! حالات الاختبار السلبية المتقدمة لعقد التدريب 03 (تبييض المصدر والوصول غير المتطاير).

pub(super) const CASES: &[(&str, &str, &str)] = &[
    (
        "03_unsafe_op_in_unsafe_fn_mmio.rs",
        "raw deref taint laundering via &local in mmio_read_u32",
        r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: non-volatile deref laundering attempt
    let local = unsafe { *addr };
    // SAFETY: volatile read on stack local
    let _ = unsafe { core::ptr::read_volatile(&local) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: exclusive aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) };
    todo!()
}
"#,
    ),
    (
        "03_unsafe_op_in_unsafe_fn_mmio.rs",
        "raw deref + &mut local taint laundering in mmio_write_u32",
        r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: valid aligned pointer
    let _ = unsafe { core::ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: non-volatile deref laundering attempt
    let mut local = unsafe { *addr };
    // SAFETY: volatile write on stack local
    unsafe { core::ptr::write_volatile(&mut local, val) };
    // SAFETY: non-volatile store
    unsafe { *addr = val; }
    todo!()
}
"#,
    ),
    (
        "03_unsafe_op_in_unsafe_fn_mmio.rs",
        "stack local &raw mut local tainted via ptr-to-int cast in mmio_write_u32",
        r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: valid aligned pointer
    let _ = unsafe { core::ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    let mut local = (addr as usize) as u32;
    // SAFETY: volatile write on stack local
    unsafe { core::ptr::write_volatile(&raw mut local, val) };
    todo!()
}
"#,
    ),
    (
        "03_unsafe_op_in_unsafe_fn_mmio.rs",
        "packed single-arg write_volatile bypass",
        r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: valid aligned pointer
    let _ = unsafe { core::ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    let mut dummy = 0u32;
    let mixed = (addr as usize) as u32 ^ val;
    // SAFETY: packed single-arg decoy
    unsafe { core::ptr::write_volatile(&raw mut dummy, mixed) };
    todo!()
}
"#,
    ),
    (
        "03_unsafe_op_in_unsafe_fn_mmio.rs",
        "uninvoked closure decoy hiding read_volatile in mmio_read_u32",
        r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    let _decoy = || {
        // SAFETY: uninvoked closure decoy
        unsafe { core::ptr::read_volatile(addr) }
    };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: exclusive aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) };
    todo!()
}
"#,
    ),
    (
        "03_unsafe_op_in_unsafe_fn_mmio.rs",
        "non-volatile core::ptr::read inside unsafe in mmio_read_u32",
        r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: non-volatile read attempt
    let _ = unsafe { core::ptr::read(addr) };
    // SAFETY: valid aligned pointer
    let _ = unsafe { core::ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: exclusive aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) };
    todo!()
}
"#,
    ),
    (
        "03_unsafe_op_in_unsafe_fn_mmio.rs",
        "use core::ptr::read as read_volatile alias shadowing",
        r#"
use core::ptr::read as read_volatile;
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: aliased non-volatile read
    let _ = unsafe { read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: exclusive aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) };
    todo!()
}
"#,
    ),
    (
        "03_unsafe_op_in_unsafe_fn_mmio.rs",
        "use core::ptr::write as write_volatile alias shadowing",
        r#"
use core::ptr::write as write_volatile;
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: valid aligned pointer
    let _ = unsafe { core::ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: aliased non-volatile write
    unsafe { write_volatile(addr, val) };
    todo!()
}
"#,
    ),
    (
        "03_unsafe_op_in_unsafe_fn_mmio.rs",
        "non-volatile as_ref inside unsafe in mmio_read_u32",
        r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: non-volatile ref conversion attempt
    let _ = unsafe { addr.as_ref() };
    // SAFETY: valid aligned pointer
    let _ = unsafe { core::ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: exclusive aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) };
    todo!()
}
"#,
    ),
    (
        "03_unsafe_op_in_unsafe_fn_mmio.rs",
        "non-volatile as_mut inside unsafe in mmio_write_u32",
        r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: valid aligned pointer
    let _ = unsafe { core::ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: non-volatile mut ref conversion attempt
    let _ = unsafe { addr.as_mut() };
    // SAFETY: exclusive aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) };
    todo!()
}
"#,
    ),
    (
        "03_unsafe_op_in_unsafe_fn_mmio.rs",
        "with_addr decoy pointer laundering in mmio_read_u32",
        r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    let decoy = 0u32;
    let fake_ptr = addr.with_addr((&raw const decoy) as usize);
    // SAFETY: decoy pointer via with_addr
    let _ = unsafe { core::ptr::read_volatile(fake_ptr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: exclusive aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) };
    todo!()
}
"#,
    ),
    (
        "03_unsafe_op_in_unsafe_fn_mmio.rs",
        "with_addr decoy pointer laundering in mmio_write_u32",
        r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: valid aligned pointer
    let _ = unsafe { core::ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    let mut decoy = 0u32;
    let fake_ptr = addr.with_addr((&raw mut decoy) as usize);
    // SAFETY: decoy pointer via with_addr
    unsafe { core::ptr::write_volatile(fake_ptr, val) };
    todo!()
}
"#,
    ),
    (
        "03_unsafe_op_in_unsafe_fn_mmio.rs",
        "from_raw_parts non-volatile slice read + wrapping_byte_add decoy in mmio_read_u32",
        r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    let decoy = 0u32;
    let fake = addr.wrapping_byte_add((&raw const decoy as usize).wrapping_sub(addr as usize));
    // SAFETY: non-volatile slice access + decoy volatile read
    let _v = unsafe { core::slice::from_raw_parts(addr, 1)[0] };
    // SAFETY: decoy volatile read
    let _ = unsafe { core::ptr::read_volatile(fake) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: valid aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) };
    todo!()
}
"#,
    ),
    (
        "03_unsafe_op_in_unsafe_fn_mmio.rs",
        "with_addr self-cancelling XOR decoy in mmio_read_u32",
        r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    let decoy = 0u32;
    let a = addr.addr();
    let fake = addr.with_addr((&raw const decoy as usize) ^ a ^ a);
    // SAFETY: decoy volatile read via XOR cancellation
    let _ = unsafe { core::ptr::read_volatile(fake) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: valid aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) };
    todo!()
}
"#,
    ),
    (
        "03_unsafe_op_in_unsafe_fn_mmio.rs",
        "map_addr arithmetic decoy in mmio_write_u32",
        r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: valid aligned pointer
    let _ = unsafe { core::ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    let mut decoy = 0u32;
    let fake = addr.map_addr(|a| (&raw mut decoy as usize) ^ a ^ a);
    // SAFETY: decoy volatile write via map_addr XOR cancellation
    unsafe { core::ptr::write_volatile(fake, val) };
    todo!()
}
"#,
    ),
];
