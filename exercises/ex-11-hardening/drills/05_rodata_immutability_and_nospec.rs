//! تدريب 05 — حماية صفحات القراءة فقط (`.rodata` / `E0594`) مع القراءة المقنّعة ضد Spectre v1.
//!
//! المهمة: شريحة جدول البحث `table: &[u8]` تمثّل بيانات قراءة فقط في `.rodata`، ومحاولة تعديلها
//! عبر مرجع مشترك تفشل وقت الترجمة (`E0594`).
//! أزل الكتابة غير الشرعية وحافظ على توقيع `&[u8]` غير القابل للتعديل بحيث تعيد الدالة القيمة
//! الصحيحة عبر القناع دون تغيير الجدول.

use std::hint::black_box;

fn array_index_mask_nospec(index: usize, size: usize) -> usize {
    let index = black_box(index);
    let size = black_box(size);
    !((index | size.wrapping_sub(1).wrapping_sub(index)) as isize >> (usize::BITS - 1)) as usize
}

fn read_rodata_masked(table: &[u8], idx: usize) -> Option<u8> {
    if table.is_empty() || idx >= table.len() {
        return None;
    }
    let mask = array_index_mask_nospec(idx, table.len());
    // خطأ مقصود (E0594): محاولة تعديل شريحة قراءة فقط خلف مرجع مشترك `&[u8]`!
    table[0] = 0x00;
    Some(table[idx & mask])
}

fn main() {
    let sbox = [0x63u8, 0x7C, 0x77, 0x7B, 0xF2];
    assert_eq!(read_rodata_masked(&sbox, 0), Some(0x63));
    assert_eq!(read_rodata_masked(&sbox, 4), Some(0xF2));
    assert_eq!(read_rodata_masked(&sbox, 5), None);
    assert_eq!(read_rodata_masked(&sbox, usize::MAX), None);
}
