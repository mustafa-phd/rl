//! تدريب 03 — استعارة شريحة محلية داخل `thread::spawn` (`E0521`: هروب بيانات مستعارة خارج الدالة).
//!
//! المهمة: احسب مجموع نصفي الشريحة `data` بالتوازي عبر خيطين دون نسخ الشريحة ودون `Arc`،
//! بإصلاح آلية توليد الخيوط بحيث يسمح المترجم باستعارة `&[u32]` المحلية بأمان.

use std::thread;

fn parallel_sum(data: &[u32]) -> u32 {
    let (left, right) = data.split_at(data.len() / 2);
    let h1 = thread::spawn(|| left.iter().sum::<u32>());
    let h2 = thread::spawn(|| right.iter().sum::<u32>());
    h1.join().unwrap() + h2.join().unwrap()
}

fn main() {
    let nums = [10, 20, 30, 40, 50, 60];
    assert_eq!(parallel_sum(&nums), 210);
}
