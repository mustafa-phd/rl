//! تدريب 03 — هروب عمر مخزن حلقة `io_uring` (`E0515`) ونقل الملكية (`Ownership-Passing`).
//!
//! المهمة: في نموذج Proactor (`io_uring`) لا يجوز إرجاع شريحة مستعارة `&[u8]` تشير إلى مخزن محلي
//! سيُحرَّر عند خروج الدالة (`E0515`).
//! أصلح توقيع وتنفيذ `complete_uring_read` لتعيد ملكية المخزن (`Vec<u8>`) مع عدد البايتات المقروءة
//! كما في `tokio-uring`.

fn complete_uring_read(payload: &[u8]) -> (usize, &[u8]) {
    let mut owned_buf = vec![0u8; payload.len()];
    owned_buf.copy_from_slice(payload);
    // خطأ مقصود (E0515): إعادة مرجع لمخزن محلي `owned_buf` سيُسقط عند انتهاء الدالة!
    (owned_buf.len(), &owned_buf)
}

fn main() {
    let (n, buf) = complete_uring_read(b"io_uring-cqe-ok");
    assert_eq!(n, 15);
    assert_eq!(&buf[..n], b"io_uring-cqe-ok");
}
