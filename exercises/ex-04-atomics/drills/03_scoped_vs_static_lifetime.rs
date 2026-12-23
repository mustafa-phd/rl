//! تدريب 03 — استعارة شريحة محلية داخل `thread::spawn` (`E0521`: هروب بيانات مستعارة خارج الدالة).
//!
//! المهمة: احسب مجموع نصفي الشريحة `data` بالتوازي عبر خيطين دون نسخ الشريحة ودون `Arc`
//! (النوع `T: Sync` فقط وليس `Clone` ولا `'static`)، بإصلاح آلية توليد الخيوط بحيث يسمح
//! المترجم باستعارة `&[T]` المحلية بأمان عبر `std::thread::scope`.
#![crate_type = "lib"]

use std::thread;

pub fn parallel_sum<T: Sync>(data: &[T], value_of: &(impl Fn(&T) -> u32 + Sync)) -> u32 {
    let (left, right) = data.split_at(data.len() / 2);
    let h1 = thread::spawn(|| left.iter().map(value_of).sum::<u32>());
    let h2 = thread::spawn(|| right.iter().map(value_of).sum::<u32>());
    h1.join().unwrap() + h2.join().unwrap()
}
