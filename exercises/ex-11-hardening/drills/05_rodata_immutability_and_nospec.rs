//! تدريب 05 — حماية صفحات القراءة فقط (`.rodata` / `E0594`).
//!
//! المهمة: شريحة جدول السياسة `table: &[u8]` تمثّل بيانات قراءة فقط في `.rodata`، ومحاولة تعديلها
//! عبر مرجع مشترك تفشل وقت الترجمة (`E0594`).
//! أزل الكتابة غير الشرعية وحافظ على توقيع `&[u8]` غير القابل للتعديل بحيث تعيد الدالة القيمة
//! الصحيحة دون تغيير الجدول.

const POLICY_FLAGS: [u8; 5] = [0x10, 0x20, 0x30, 0x40, 0x50];

fn read_rodata_flag(table: &[u8], idx: usize) -> Option<u8> {
    // خطأ مقصود (E0594): محاولة تعديل شريحة قراءة فقط خلف مرجع مشترك `&[u8]`!
    table[0] = 0x00;
    table.get(idx).copied()
}

fn main() {
    assert_eq!(read_rodata_flag(&POLICY_FLAGS, 0), Some(0x10));
    assert_eq!(read_rodata_flag(&POLICY_FLAGS, 4), Some(0x50));
    assert_eq!(read_rodata_flag(&POLICY_FLAGS, 5), None);
    assert_eq!(read_rodata_flag(&POLICY_FLAGS, usize::MAX), None);
    assert_eq!(read_rodata_flag(&[], 0), None);
}
