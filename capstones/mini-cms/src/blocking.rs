//! منفّذ `spawn_blocking` محدود وآمن ضد الإلغاء — وحدة البدء للمرحلة 5.
//!
//! المرحلة 5: احصل على [`OwnedSemaphorePermit`](tokio::sync::OwnedSemaphorePermit) مملوك
//! وانقله إلى داخل `tokio::task::spawn_blocking` حتى لا يحرّر إلغاء المستقبل الخارجي أو انتهاء مهلته
//! التصريح قبل انتهاء المهمة الحاجزة.

use std::sync::Arc;

use tokio::sync::Semaphore;

use crate::error::CmsError;

/// منفّذ محدود للأعمال الكثيفة للمعالج أو الحاجزة المُرحَّلة إلى مسبح الخيوط الحاجزة في Tokio.
///
/// تغليف [`Arc<Semaphore>`] بحقل خاص يضمن عدم قدرة المستدعين على استعارة `SemaphorePermit`
/// عبر حدود `spawn_blocking`.
#[derive(Clone, Debug)]
pub struct BoundedBlockingExecutor {
    semaphore: Arc<Semaphore>,
}

impl BoundedBlockingExecutor {
    /// ينشئ منفّذًا يسمح بحد أقصى `max_concurrent` (مع حد أدنى `1`) من المهام الحاجزة المتزامنة.
    pub fn new(max_concurrent: usize) -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(max_concurrent.max(1))),
        }
    }

    /// يعيد عدد تصاريح التزامن المتاحة حاليًا.
    pub fn available_permits(&self) -> usize {
        let _ = &self.semaphore;
        todo!("المرحلة 5: أعد عدد التصاريح المتاحة في `BoundedBlockingExecutor::available_permits`")
    }

    /// يغلق السيمافور الداخلي بحيث تفشل المهام الحاجزة المنتظِرة والمستقبلية فورًا.
    pub fn close(&self) {
        self.semaphore.close();
    }

    /// يشغّل الدالة `f` على مسبح الخيوط الحاجزة في Tokio مع الاحتفاظ بتصريح سيمافور مملوك
    /// طوال عمر الدالة حتى لو أُلغي المستقبل الخارجي.
    pub async fn run_blocking<F, R>(&self, label: &'static str, f: F) -> Result<R, CmsError>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        let _ = (&self.semaphore, label, f);
        todo!(
            "المرحلة 5: احصل على OwnedSemaphorePermit عبر Arc::clone(&self.semaphore).acquire_owned().await \
             ثم انقله (let _permit = permit;) إلى داخل tokio::task::spawn_blocking حتى لا يؤدّي إلغاء \
             المستقبل الخارجي عند انقطاع العميل أو انتهاء المهلة إلى تحرير التصريح مبكرًا واستنزاف مسبح الخيوط الحاجزة"
        )
    }
}
