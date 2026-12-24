//! تدريب 06 — تمرير تصريح مستعار عبر `std::thread::spawn` (`E0521`: بيانات مستعارة تهرب خارج الدالة وتحتاج `'static`).
//!
//! المهمة: هذا هو نفس مبدأ نقل `OwnedSemaphorePermit` إلى `tokio::task::spawn_blocking`:
//! حوّل `SpawnPermitGuard` ليملك `Arc<SpawnPermitPool>` بدل مرجع مستعار `&'a SpawnPermitPool`،
//! ثم انقل التصريح المملوك إلى داخل إغلاق `thread::spawn` بحيث يبقى محجوزًا طوال تنفيذ `work`
//! ولا يتحرّر إلا عند خروج الخيط العامل.
#![crate_type = "lib"]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};

pub struct SpawnPermitPool {
    active: AtomicUsize,
    max: usize,
}

impl SpawnPermitPool {
    pub fn new(max: usize) -> Self {
        Self {
            active: AtomicUsize::new(0),
            max,
        }
    }

    pub fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    pub fn try_acquire(&self) -> Option<SpawnPermitGuard<'_>> {
        let mut cur = self.active.load(Ordering::Acquire);
        loop {
            if cur >= self.max {
                return None;
            }
            match self.active.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(SpawnPermitGuard { pool: self }),
                Err(actual) => cur = actual,
            }
        }
    }
}

pub struct SpawnPermitGuard<'a> {
    pool: &'a SpawnPermitPool,
}

impl Drop for SpawnPermitGuard<'_> {
    fn drop(&mut self) {
        self.pool.active.fetch_sub(1, Ordering::Release);
    }
}

pub fn spawn_with_owned_permit<T, F>(
    pool: &Arc<SpawnPermitPool>,
    work: F,
) -> Option<JoinHandle<T>>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let permit = pool.try_acquire()?;
    Some(thread::spawn(move || {
        let _permit = permit;
        work()
    }))
}
