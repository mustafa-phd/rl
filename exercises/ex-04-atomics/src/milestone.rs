//! # مشروع المرحلة للمستوى 4 (`Standalone Milestone` غير محلول): منسّق مهام متزامن ومسيَّج بالنصاب
//!
//! يدمج هذا المشروع المهارات الجوهرية للمستوى 4 في وحدة متماسكة بصفر تبعيات خارجية وبصفر `unsafe`:
//! 1. **الذرّيات والضغط العكسي (`BoundedPermitPool` / `PermitGuard`):** سقف تزامن خالٍ من الأقفال
//!    مع تحرير تلقائي (`RAII`) عند الإسقاط حتى في حالة `panic!`.
//! 2. **سلامة الإلغاء مع `Future` و `Pin` (`MilestoneFrameBuffer` / `MilestoneFrameFuture`):**
//!    فكّ إطارات أوامر ثابتة الطول (`4` بايت: `[term_u16_be, task_id_u16_be]`) دون فقدان بايتات
//!    جزئية عند إسقاط الـ `Future` في منتصف الاستلام.
//! 3. **انضباط الأقفال غير المتزامنة (`submit_fenced_async`):** دالة `async fn` تحافظ على `Send`
//!    بتحرير `std::sync::MutexGuard` قبل نقطة `.await`.
//! 4. **التسييج بالدورة ونصاب Raft والحتمية (`FencedTaskCoordinator`):** رفض الالتزامات من دورات
//!    متقادمة، اشتراط نصاب أغلبية (`n / 2 + 1`)، عدم تكرار المفاتيح (`Idempotency`)، وحفظ السجل
//!    في `BTreeMap` بترتيب حتمي.
//!
//! شغّل اختبارات مشروع المرحلة:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics milestone::
//! ```

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use crate::async_locks::ChunkedStream;
use crate::sync::{AtomicUsize, Ordering};

/// حارس تصريح `RAII` يُنقص عدد المهام النشطة تلقائيًا عند إسقاطه.
pub struct PermitGuard<'a> {
    pool: &'a BoundedPermitPool,
}

impl Drop for PermitGuard<'_> {
    fn drop(&mut self) {
        self.pool.active.fetch_sub(1, Ordering::Release);
    }
}

/// مجمّع تصاريح محدود خالٍ من الأقفال يفرض سقفًا صلبًا لعدد المهام النشطة في آنٍ واحد.
pub struct BoundedPermitPool {
    active: AtomicUsize,
    max_in_flight: usize,
}

impl BoundedPermitPool {
    /// أنشئ مجمّع تصاريح بسقف `max_in_flight`.
    pub fn new(max_in_flight: usize) -> Self {
        Self {
            active: AtomicUsize::new(0),
            max_in_flight,
        }
    }

    /// عدد التصاريح النشطة حاليًا.
    pub fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    /// السقف الأعلى للتزامن.
    pub fn max_in_flight(&self) -> usize {
        self.max_in_flight
    }

    /// حاول حجز تصريح واحد ذرّيًا دون تجاوز `self.max_in_flight` تحت التزاحم.
    ///
    /// - إذا توفّر مقعد (`active < max_in_flight`)، احجزه وأعد `Some(PermitGuard)`.
    /// - إذا كان المجمّع ممتلئًا، أعد `None` دون تعديل العدّاد.
    pub fn try_acquire(&self) -> Option<PermitGuard<'_>> {
        let _ = (&self.active, self.max_in_flight);
        todo!("احجز تصريحًا ذرّيًا دون تجاوز سقف التزامن")
    }
}

/// أمر مُفكَّك من إطار بطول 4 بايت (`big-endian`): `(term, task_id)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedCommand {
    pub term: u16,
    pub task_id: u16,
}

/// مخزن خارجي آمن للإلغاء (`Cancel-Safe`) يحفظ البايتات الجزئية لإطارات أوامر بطول 4 بايت.
#[derive(Debug, Default)]
pub struct MilestoneFrameBuffer {
    buf: Vec<u8>,
}

impl MilestoneFrameBuffer {
    pub const FRAME_LEN: usize = 4;

    pub fn new() -> Self {
        Self::default()
    }

    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    /// أضف دفعة بايتات واردة إلى المخزن دون فقدان البايتات الجزئية السابقة.
    pub fn push_bytes(&mut self, _bytes: &[u8]) {
        let _ = &mut self.buf;
        todo!("ألحق البايتات الواردة في المخزن الخارجي")
    }

    /// إذا توفّرت 4 بايت على الأقل، استخرج أول 4 بايت وفكّها بترتيب Big-Endian
    /// إلى `DecodedCommand { term, task_id }` مع إبقاء أي بايتات فائضة في المخزن.
    pub fn try_decode_next(&mut self) -> Option<DecodedCommand> {
        let _ = &mut self.buf;
        todo!("فكّ أول إطار مكتمل بطول 4 بايت بترتيب Big-Endian أو أعد None")
    }
}

/// `Future` آمن للإلغاء يقرأ من `ChunkedStream` إلى `MilestoneFrameBuffer` خارجي
/// حتى يكتمل أمر واحد (`DecodedCommand`) أو تنفد الدفعات المتاحة (`Poll::Pending`).
pub struct MilestoneFrameFuture<'a> {
    stream: &'a mut ChunkedStream,
    buffer: &'a mut MilestoneFrameBuffer,
}

impl<'a> MilestoneFrameFuture<'a> {
    pub fn new(stream: &'a mut ChunkedStream, buffer: &'a mut MilestoneFrameBuffer) -> Self {
        Self { stream, buffer }
    }
}

impl Future for MilestoneFrameFuture<'_> {
    type Output = DecodedCommand;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        let _ = (&self.stream, &self.buffer);
        todo!("استطلع الأمر التالي بشكل آمن للإلغاء دون فقدان البايتات الجزئية عند الإسقاط")
    }
}

/// نتيجة التزام مهمة في المنسّق المسيَّج.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitOutcome {
    /// التُزمت المهمة للمرة الأولى.
    Committed,
    /// مفتاح عدم التكرار مُلتزَم به مسبقًا؛ لا يُعاد التنفيذ.
    Duplicate,
}

/// أخطاء التسييج والإجماع في المنسّق.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoordinatorError {
    /// وصلت محاولة التزام بدورة أقدم من الدورة الحالية للمنسّق.
    StaleTerm { current_term: u64, got_term: u64 },
    /// عدد الأصوات أقل من نصاب الأغلبية المطلوب لعنقود Raft.
    InsufficientQuorum { votes: usize, required: usize },
}

/// منسّق مهام حتمي مسيَّج بالدورة (`term`) وبنصاب أغلبية Raft مع عدم تكرار المفاتيح.
#[derive(Debug)]
pub struct FencedTaskCoordinator {
    cluster_nodes: usize,
    current_term: u64,
    committed: BTreeMap<String, (u64, u16)>,
}

impl FencedTaskCoordinator {
    /// أنشئ منسّقًا لعنقود من `cluster_nodes` عقدة (يجب أن يكون `cluster_nodes >= 1`).
    pub fn new(cluster_nodes: usize) -> Self {
        assert!(cluster_nodes >= 1, "cluster_nodes must be at least 1");
        Self {
            cluster_nodes,
            current_term: 0,
            committed: BTreeMap::new(),
        }
    }

    pub fn current_term(&self) -> u64 {
        self.current_term
    }

    pub fn committed_entries(&self) -> &BTreeMap<String, (u64, u16)> {
        &self.committed
    }

    /// التزم بمهمة `task_id` تحت مفتاح عدم التكرار `idempotency_key` في الدورة `term`
    /// وبموافقة `votes` عقدة:
    ///
    /// - إذا كان `term < self.current_term`: أعد `Err(CoordinatorError::StaleTerm { .. })`.
    /// - احسب نصاب الأغلبية اللازم لعنقود من `self.cluster_nodes` عقدة؛ إذا كان `votes < required`:
    ///   أعد `Err(CoordinatorError::InsufficientQuorum { votes, required })` دون تعديل الحالة.
    /// - حدّث `self.current_term = term`.
    /// - إذا كان `idempotency_key` مُلتزَمًا به مسبقًا: أعد `Ok(CommitOutcome::Duplicate)` دون استبدال القيمة.
    /// - وإلا خزّن `(term, task_id)` في `self.committed` وأعد `Ok(CommitOutcome::Committed)`.
    pub fn commit_fenced(
        &mut self,
        _term: u64,
        _votes: usize,
        _idempotency_key: &str,
        _task_id: u16,
    ) -> Result<CommitOutcome, CoordinatorError> {
        let _ = (self.cluster_nodes, self.current_term, &self.committed);
        todo!("تحقق من التسييج بالدورة ونصاب الأغلبية وعدم التكرار في السجل الحتمي")
    }
}

/// قدّم مهمة إلى منسّق مشترك عبر `Arc<Mutex<FencedTaskCoordinator>>` داخل دالة `async fn`
/// تحقّق `Send`: نفّذ `commit_fenced` ثم حرّر حارس القفل (`MutexGuard`) قبل استدعاء
/// `_yield_point.await` وأعد النتيجة.
pub async fn submit_fenced_async<F>(
    _coordinator: Arc<Mutex<FencedTaskCoordinator>>,
    _term: u64,
    _votes: usize,
    _idempotency_key: String,
    _task_id: u16,
    _yield_point: F,
) -> Result<CommitOutcome, CoordinatorError>
where
    F: Future<Output = ()> + Send,
{
    todo!("نفّذ commit_fenced وحرّر MutexGuard قبل _yield_point.await ثم أعد النتيجة")
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::task::Waker;
    use std::thread;

    fn assert_send<F: Future + Send>(fut: F) -> F {
        fut
    }

    #[derive(Default)]
    struct YieldOnce {
        yielded: bool,
    }

    impl Future for YieldOnce {
        type Output = ();

        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            if self.yielded {
                Poll::Ready(())
            } else {
                self.yielded = true;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }

    #[test]
    fn milestone_bounded_permits_enforce_cap_and_release_on_drop_under_contention() {
        let pool = BoundedPermitPool::new(3);
        let peak_active = AtomicUsize::new(0);
        let completed = AtomicUsize::new(0);

        thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    for _ in 0..40 {
                        if let Some(_guard) = pool.try_acquire() {
                            let cur = pool.active();
                            assert!(
                                cur >= 1 && cur <= pool.max_in_flight(),
                                "التزامن النشط {cur} يجب أن يبقى ضمن 1..={}",
                                pool.max_in_flight()
                            );
                            peak_active.fetch_max(cur, Ordering::AcqRel);
                            completed.fetch_add(1, Ordering::Relaxed);
                            thread::yield_now();
                        }
                    }
                });
            }
        });

        assert_eq!(
            pool.active(),
            0,
            "يجب تحرير جميع التصاريح بعد انتهاء الخيوط"
        );
        assert!(completed.load(Ordering::Relaxed) >= 3);
        assert!(peak_active.load(Ordering::Acquire) <= 3);

        let g1 = pool.try_acquire().expect("permit 1");
        let g2 = pool.try_acquire().expect("permit 2");
        let g3 = pool.try_acquire().expect("permit 3");
        assert!(
            pool.try_acquire().is_none(),
            "يجب رفض التصريح الرابع عند الامتلاء"
        );
        drop(g2);
        assert!(
            pool.try_acquire().is_some(),
            "يجب تحرير مقعد فور إسقاط الحارس"
        );
        drop((g1, g3));
        assert_eq!(pool.active(), 0);
    }

    #[test]
    fn milestone_cancel_safe_command_stream_survives_mid_flight_drop() {
        let mut stream = ChunkedStream::new();
        let mut buffer = MilestoneFrameBuffer::new();
        let mut cx = Context::from_waker(Waker::noop());

        // وصول نصف الإطار الأول فقط ثم إسقاط الـ Future في منتصف القراءة
        stream.push_chunk(&[0x00, 0x05]);
        {
            let mut fut = std::pin::pin!(MilestoneFrameFuture::new(&mut stream, &mut buffer));
            assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
        }
        assert_eq!(buffer.buffered_len(), 2);

        // استئناف بـ Future جديد بعد وصول بقية الأمر الأول + الأمر الثاني كاملًا
        stream.push_chunk(&[0x00, 0x2A, 0x00, 0x06, 0x01, 0x02]);
        {
            let mut resumed = std::pin::pin!(MilestoneFrameFuture::new(&mut stream, &mut buffer));
            assert_eq!(
                resumed.as_mut().poll(&mut cx),
                Poll::Ready(DecodedCommand {
                    term: 5,
                    task_id: 42
                })
            );
        }
        assert_eq!(buffer.buffered_len(), 4);

        // الأمر الثاني جاهز مباشرة من المخزن الخارجي دون دفعات جديدة
        let mut second = std::pin::pin!(MilestoneFrameFuture::new(&mut stream, &mut buffer));
        assert_eq!(
            second.as_mut().poll(&mut cx),
            Poll::Ready(DecodedCommand {
                term: 6,
                task_id: 0x0102
            })
        );
        assert_eq!(buffer.buffered_len(), 0);
    }

    #[test]
    fn milestone_async_submit_is_send_and_deduplicates_idempotency_keys() {
        let milestone_ast = ex_guard_kit::ParsedSource::parse(include_str!("milestone.rs"))
            .expect("milestone.rs must parse cleanly");
        milestone_ast
            .assert_non_exhaustive("src/milestone.rs", &["CoordinatorError"])
            .expect("حارس #[non_exhaustive] على CoordinatorError");

        let coord = Arc::new(Mutex::new(FencedTaskCoordinator::new(5)));
        let mut cx = Context::from_waker(Waker::noop());

        {
            let mut first_fut = std::pin::pin!(assert_send(submit_fenced_async(
                Arc::clone(&coord),
                2,
                3,
                String::from("order-101"),
                7,
                YieldOnce::default(),
            )));
            assert_eq!(
                first_fut.as_mut().poll(&mut cx),
                Poll::Pending,
                "يجب أن يعلّق submit_fenced_async عند _yield_point.await في الاستطلاع الأول"
            );
            {
                let guard = coord
                    .try_lock()
                    .expect("يجب تحرير MutexGuard للمنسّق قبل التعليق عند .await");
                assert_eq!(
                    guard.committed_entries().get("order-101"),
                    Some(&(2, 7)),
                    "يجب إتمام commit_fenced وتحرير القفل قبل التعليق عند _yield_point.await"
                );
            }
            assert_eq!(
                first_fut.as_mut().poll(&mut cx),
                Poll::Ready(Ok(CommitOutcome::Committed))
            );
        }

        {
            let mut dup_fut = std::pin::pin!(assert_send(submit_fenced_async(
                Arc::clone(&coord),
                2,
                3,
                String::from("order-101"),
                99,
                YieldOnce::default(),
            )));
            assert_eq!(
                dup_fut.as_mut().poll(&mut cx),
                Poll::Pending,
                "يجب أن يعلّق الاستدعاء المكرّر أيضًا عند _yield_point.await"
            );
            assert!(
                coord.try_lock().is_ok(),
                "يجب أن يكون قفل المنسّق محرَّرًا أثناء تعليق الاستدعاء المكرّر"
            );
            assert_eq!(
                dup_fut.as_mut().poll(&mut cx),
                Poll::Ready(Ok(CommitOutcome::Duplicate))
            );
        }

        let guard = coord.lock().expect("coordinator lock not poisoned");
        assert_eq!(guard.committed_entries().get("order-101"), Some(&(2, 7)));
    }

    #[test]
    fn milestone_fenced_quorum_commit_rejects_stale_terms_and_is_deterministic() {
        let mut coord = FencedTaskCoordinator::new(5);

        // نصاب 5 عقد هو 3 -> صوتان فقط غير كافيين ولا يرفعان الدورة
        assert_eq!(
            coord.commit_fenced(3, 2, "job-b", 10),
            Err(CoordinatorError::InsufficientQuorum {
                votes: 2,
                required: 3
            })
        );
        assert_eq!(coord.current_term(), 0);

        // التزام ناجح في الدورة 3 بنصاب 3
        assert_eq!(
            coord.commit_fenced(3, 3, "job-b", 10),
            Ok(CommitOutcome::Committed)
        );
        assert_eq!(coord.current_term(), 3);

        // رفض قائد متقادم من الدورة 2
        assert_eq!(
            coord.commit_fenced(2, 5, "job-a", 11),
            Err(CoordinatorError::StaleTerm {
                current_term: 3,
                got_term: 2
            })
        );

        // التزام ثانٍ في دورة أعلى يثبت الترتيب الحتمي لـ BTreeMap
        assert_eq!(
            coord.commit_fenced(4, 4, "job-a", 12),
            Ok(CommitOutcome::Committed)
        );
        let keys: Vec<&str> = coord
            .committed_entries()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, vec!["job-a", "job-b"]);
    }
}

#[cfg(all(loom, test))]
mod loom_tests {
    use super::*;
    use crate::sync::{Arc, thread};

    /// يتحقّق `loom` عبر استكشاف جميع التداخلات من عدم تجاوز `BoundedPermitPool` للسقف 1:
    /// أي تنفيذ ساذج من نوع Check-Then-Act (`load` ثم `fetch_add`) سيمرّ أحيانًا في الاختبارات
    /// العادية على نواة واحدة لكنه سيفشل حتميًا هنا بتجاوز السقف إلى 2.
    #[test]
    fn loom_bounded_permit_pool_catches_check_then_act_race() {
        loom::model(|| {
            let pool = Arc::new(BoundedPermitPool::new(1));
            let in_flight = Arc::new(AtomicUsize::new(0));

            let p1 = Arc::clone(&pool);
            let f1 = Arc::clone(&in_flight);
            let t1 = thread::spawn(move || {
                if let Some(_guard) = p1.try_acquire() {
                    let active_now = f1.fetch_add(1, Ordering::AcqRel) + 1;
                    assert!(
                        active_now <= 1,
                        "انتهاك ثابت BoundedPermitPool (سباق Check-Then-Act): دخل خيطان معًا رغم أن max_in_flight == 1 (active_now={active_now}, pool_active={})",
                        p1.active()
                    );
                    assert!(
                        p1.active() <= 1,
                        "انتهاك ثابت عداد BoundedPermitPool: تجاوز السقف 1 تحت التزاحم (pool_active={}, active_now={active_now})",
                        p1.active()
                    );
                    f1.fetch_sub(1, Ordering::AcqRel);
                    true
                } else {
                    false
                }
            });

            let p2 = Arc::clone(&pool);
            let f2 = Arc::clone(&in_flight);
            let t2 = thread::spawn(move || {
                if let Some(_guard) = p2.try_acquire() {
                    let active_now = f2.fetch_add(1, Ordering::AcqRel) + 1;
                    assert!(
                        active_now <= 1,
                        "انتهاك ثابت BoundedPermitPool (سباق Check-Then-Act): دخل خيطان معًا رغم أن max_in_flight == 1 (active_now={active_now}, pool_active={})",
                        p2.active()
                    );
                    assert!(
                        p2.active() <= 1,
                        "انتهاك ثابت عداد BoundedPermitPool: تجاوز السقف 1 تحت التزاحم (pool_active={}, active_now={active_now})",
                        p2.active()
                    );
                    f2.fetch_sub(1, Ordering::AcqRel);
                    true
                } else {
                    false
                }
            });

            let r1 = t1.join().unwrap();
            let r2 = t2.join().unwrap();
            assert!(
                r1 || r2,
                "انتهاك حيوية BoundedPermitPool: يجب أن ينجح خيط واحد على الأقل في حجز التصريح (r1={r1}, r2={r2})"
            );
            assert_eq!(
                pool.active(),
                0,
                "انتهاك تسريب التصاريح في BoundedPermitPool: يجب أن يعود العداد إلى 0 بعد خروج الخيطين (pool_active={})",
                pool.active()
            );
        });
    }
}
