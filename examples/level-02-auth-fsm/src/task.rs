//! نموذج المهمة (`Task`) وسمة المستودع (`TaskRepository`) وفهرس المهام (`TaskIndex`).

use crate::audit::{AuditEvent, AuditSink};
use crate::domain::{AuthError, TaskId, TaskStatus, UserId, normalize_label};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::{Bound, RangeBounds};
use std::sync::Arc;

/// السقف الافتراضي لعدد الوسوم الفريدة في المهمة الواحدة لمنع استنزاف الذاكرة (`OOM DoS`).
pub const DEFAULT_MAX_TAGS_PER_TASK: usize = 32;

/// السقف الافتراضي لعدد المهام المحفوظة في [`TaskIndex`] لمنع استنزاف الذاكرة (`OOM DoS`).
pub const DEFAULT_MAX_TASKS: usize = 10_000;

/// السقف الافتراضي لعدد الوسوم الفريدة الموحَّدة في [`TaskIndex`] لمنع استنزاف الذاكرة (`OOM DoS`).
pub const DEFAULT_MAX_INDEX_TAGS: usize = 10_000;

/// مهمة نطاقية محفوظة داخل الفهرس مع وسوم مرتّبة وفريدة ومشتركة التخصيص (`BTreeSet<Arc<str>>`).
///
/// جميع الحقول خاصة لفرض مبدأ "حلّل ولا تتحقق فقط" (`Parse, don't validate`) عبر `Task::new`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Task {
    id: TaskId,
    owner: UserId,
    title: String,
    priority: u8,
    status: TaskStatus,
    tags: BTreeSet<Arc<str>>,
}

impl Task {
    /// يبني مهمة جديدة مع تطبيع العنوان والوسوم عبر `Cow<'_, str>` وتخزين الوسوم كـ `Arc<str>`.
    pub fn new(
        id: TaskId,
        owner: UserId,
        raw_title: &str,
        priority: u8,
        raw_tags: &[&str],
    ) -> Result<Self, AuthError> {
        let title = raw_title.trim();
        if title.is_empty() {
            return Err(AuthError::EmptyInput("title"));
        }
        let mut tags: BTreeSet<Arc<str>> = BTreeSet::new();
        for &raw in raw_tags {
            let normalized = normalize_label(raw);
            if !normalized.is_empty() && !tags.contains(normalized.as_ref()) {
                if tags.len() >= DEFAULT_MAX_TAGS_PER_TASK {
                    return Err(AuthError::CapacityExceeded {
                        max: DEFAULT_MAX_TAGS_PER_TASK,
                    });
                }
                tags.insert(Arc::<str>::from(normalized.as_ref()));
            }
        }
        Ok(Self {
            id,
            owner,
            title: title.to_owned(),
            priority,
            status: TaskStatus::Open,
            tags,
        })
    }

    /// يعيد معرّف المهمة.
    pub fn id(&self) -> TaskId {
        self.id
    }

    /// يعيد معرّف مالك المهمة.
    pub fn owner(&self) -> UserId {
        self.owner
    }

    /// يعيد عنوان المهمة المطبَّع.
    pub fn title(&self) -> &str {
        &self.title
    }

    /// يعيد أولوية المهمة.
    pub fn priority(&self) -> u8 {
        self.priority
    }

    /// يعيد الحالة الحالية للمهمة.
    pub fn status(&self) -> TaskStatus {
        self.status
    }

    /// يعيد مجموعة الوسوم المرتّبة والفريدة للمهمة بمؤشرات `Arc<str>` مشتركة.
    pub fn tags(&self) -> &BTreeSet<Arc<str>> {
        &self.tags
    }
}

/// سمة مستودع عامة تستخدم الأنواع المرتبطة (`Associated Types`) لعزل التخزين عن منطق الجلسة.
pub trait TaskRepository {
    type Key;
    type Item;
    type Error;

    /// يجلب عنصرًا بالمعرّف أو يعيد خطأ صريحًا.
    fn get(&self, key: Self::Key) -> Result<&Self::Item, Self::Error>;

    /// يعيد إجمالي عدد العناصر المخزّنة.
    fn count(&self) -> usize;
}

/// فهرس مهام يجمع `BTreeMap` (ترتيب حتمي واستعلامات مجال)، وفهرسًا ثانويًا
/// `HashMap<UserId, BTreeSet<TaskId>>` (عدّ `O(1)` واسترجاع مهام المستخدم بترتيب حتمي دون مسح كامل)،
/// و `BTreeSet<Arc<str>>` لتوحيد الوسوم (`interning`) ومشاركة تخصيصاتها مع المهام دون نسخ سلاسل مكرّرة،
/// مع سقفَي سعة صارمَين (`max_tasks`, `max_tags`) يفشلان مغلقًا لمنع استنزاف الذاكرة (`OOM DoS`).
#[derive(Debug)]
pub struct TaskIndex {
    tasks: BTreeMap<TaskId, Task>,
    tasks_by_user: HashMap<UserId, BTreeSet<TaskId>>,
    tags: BTreeSet<Arc<str>>,
    max_tasks: usize,
    max_tags: usize,
}

impl Default for TaskIndex {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_MAX_TASKS, DEFAULT_MAX_INDEX_TAGS)
    }
}

impl TaskIndex {
    /// ينشئ فهرس مهام فارغًا بالسعتَين الافتراضيتَين ([`DEFAULT_MAX_TASKS`] و [`DEFAULT_MAX_INDEX_TAGS`]).
    pub fn new() -> Self {
        Self::default()
    }

    /// ينشئ فهرس مهام فارغًا بسقفَي سعة صريحَين (`max_tasks` للمهام و `max_tags` للوسوم الموحَّدة).
    pub fn with_capacity(max_tasks: usize, max_tags: usize) -> Self {
        Self {
            tasks: BTreeMap::new(),
            tasks_by_user: HashMap::new(),
            tags: BTreeSet::new(),
            max_tasks,
            max_tags,
        }
    }

    /// يعيد السقف الأقصى لعدد المهام المسموح بها في الفهرس.
    pub const fn max_tasks(&self) -> usize {
        self.max_tasks
    }

    /// يعيد السقف الأقصى لعدد الوسوم الفريدة الموحَّدة في الفهرس.
    pub const fn max_tags(&self) -> usize {
        self.max_tags
    }

    /// يدرج مهمة جديدة ويرفض التكرار أو تجاوز سعة المهام أو الوسوم ببحث واحد عبر `Entry API`
    /// قبل تعديل أي بنية داخلية، مع تحديث فهرس المستخدم وتوحيد وسوم المهمة (`Arc<str>` interning)
    /// بحيث تشترك `Task.tags` و `TaskIndex.tags` في نفس التخصيص على الكومة دون نسخ سلاسل مكرّرة.
    pub fn insert(&mut self, task: Task) -> Result<(), AuthError> {
        self.insert_inner(task, None)
    }

    /// يدرج مهمة جديدة ذريًّا مع تسجيل [`AuditEvent::TaskCreated`] في مصرف التدقيق قبل تعديل
    /// `tasks` أو `tasks_by_user` أو توحيد الوسوم في `tags`؛ بحيث لا يترك امتلاء سجل التدقيق
    /// أي مهمة شبحية أو وسم موحَّد، ولا يترك رفض الفهرس أي حدث تدقيق وهمي.
    pub fn insert_with_audit(
        &mut self,
        task: Task,
        audit: &dyn AuditSink,
    ) -> Result<(), AuthError> {
        self.insert_inner(task, Some(audit))
    }

    fn insert_inner(
        &mut self,
        mut task: Task,
        audit: Option<&dyn AuditSink>,
    ) -> Result<(), AuthError> {
        let id = task.id;
        let is_tasks_full = self.tasks.len() >= self.max_tasks;
        match self.tasks.entry(id) {
            Entry::Occupied(_) => Err(AuthError::DuplicateTask(id)),
            Entry::Vacant(slot) => {
                if is_tasks_full {
                    return Err(AuthError::CapacityExceeded {
                        max: self.max_tasks,
                    });
                }
                let new_tags = task
                    .tags
                    .iter()
                    .filter(|tag| !self.tags.contains(tag.as_ref()))
                    .count();
                if self.tags.len().saturating_add(new_tags) > self.max_tags {
                    return Err(AuthError::CapacityExceeded { max: self.max_tags });
                }
                if let Some(audit) = audit {
                    audit.record(AuditEvent::TaskCreated { task_id: id })?;
                }
                let owner = task.owner;
                // نمرّ على وسوم المهمة بترتيب تصاعدي ونوحّد كل وسم مقابل `self.tags`:
                // - إن كان الوسم موجودًا مسبقًا، نبدّل المؤشر في مكانه عبر `BTreeSet::replace` (صفر تخصيصات).
                // - إن كان الوسم جديدًا، نشارك نفس `Arc<str>` داخل `self.tags` عبر `Arc::clone` (صفر تخصيص نصي).
                let mut cursor: Option<Arc<str>> = None;
                loop {
                    let (shared, needs_replace) = {
                        let next_tag = match &cursor {
                            None => task.tags.first(),
                            Some(prev) => task
                                .tags
                                .range::<str, _>((Bound::Excluded(prev.as_ref()), Bound::Unbounded))
                                .next(),
                        };
                        let Some(tag) = next_tag else {
                            break;
                        };
                        if let Some(interned) = self.tags.get(tag.as_ref()) {
                            let shared = Arc::clone(interned);
                            let needs_replace = !Arc::ptr_eq(interned, tag);
                            (shared, needs_replace)
                        } else {
                            let shared = Arc::clone(tag);
                            self.tags.insert(Arc::clone(&shared));
                            (shared, false)
                        }
                    };
                    if needs_replace {
                        task.tags.replace(Arc::clone(&shared));
                    }
                    cursor = Some(shared);
                }
                slot.insert(task);
                self.tasks_by_user.entry(owner).or_default().insert(id);
                Ok(())
            }
        }
    }

    /// يحدّث حالة مهمة موجودة في الفهرس.
    pub fn update_status(&mut self, id: TaskId, status: TaskStatus) -> Result<(), AuthError> {
        let task = self.tasks.get_mut(&id).ok_or(AuthError::TaskNotFound(id))?;
        task.status = status;
        Ok(())
    }

    /// يحدّث حالة مهمة موجودة ذريًّا مع تسجيل [`AuditEvent::TaskStatusUpdated`] قبل تغيير الحالة،
    /// فلا تُعدَّل المهمة عند امتلاء سجل التدقيق ولا يُسجَّل حدث وهمي عند غياب المهمة.
    pub fn update_status_with_audit(
        &mut self,
        id: TaskId,
        status: TaskStatus,
        audit: &dyn AuditSink,
    ) -> Result<(), AuthError> {
        let task = self.tasks.get_mut(&id).ok_or(AuthError::TaskNotFound(id))?;
        audit.record(AuditEvent::TaskStatusUpdated {
            task_id: id,
            status,
        })?;
        task.status = status;
        Ok(())
    }

    /// يعيد عدد مهام مستخدم محدد بـ `O(1)` متوقّع عبر الفهرس الثانوي `tasks_by_user`.
    pub fn user_task_count(&self, user: UserId) -> usize {
        self.tasks_by_user.get(&user).map_or(0, BTreeSet::len)
    }

    /// يعيد مكررًا كسولًا ومرتّبًا حتميًا للمهام ضمن مجال معرّفات عبر `BTreeMap::range`.
    pub fn range_tasks<R>(&self, range: R) -> impl Iterator<Item = &Task>
    where
        R: RangeBounds<TaskId>,
    {
        self.tasks.range(range).map(|(_, task)| task)
    }

    /// يصفّي المهام بدالة مغلقة (`Closure`) دون تخصيص `Vec` وسيط.
    pub fn filter_tasks<'a, F>(&'a self, predicate: F) -> impl Iterator<Item = &'a Task>
    where
        F: Fn(&Task) -> bool + 'a,
    {
        self.tasks.values().filter(move |task| predicate(task))
    }

    /// يعيد مكررًا كسولًا ومرتّبًا حتميًا حسب `TaskId` للمهام المملوكة لمستخدم معيّن عبر الفهرس الثانوي
    /// (`O(k_user log N)` و `O(1)` عند غياب مهام للمستخدم دون مسح كامل للفهرس).
    pub fn tasks_for_user(&self, user: UserId) -> impl Iterator<Item = &Task> {
        self.tasks_by_user
            .get(&user)
            .into_iter()
            .flat_map(|ids| ids.iter())
            .filter_map(|id| self.tasks.get(id))
    }

    /// يعدّ المهام المطابقة لشرط محدّد باستخدام مكرر صفري التكلفة.
    pub fn count_matching<F>(&self, predicate: F) -> usize
    where
        F: Fn(&Task) -> bool,
    {
        self.tasks.values().filter(|task| predicate(task)).count()
    }

    /// يعيد كل الوسوم الفريدة مرتّبة أبجديًا عبر `BTreeSet`.
    pub fn all_tags(&self) -> impl Iterator<Item = &str> {
        self.tags.iter().map(Arc::as_ref)
    }

    /// يعيد المؤشر الموحَّد (`Arc<str>`) لوسم مسجَّل في الفهرس للتحقق من مشاركة التخصيص.
    pub fn interned_tag(&self, tag: &str) -> Option<&Arc<str>> {
        self.tags.get(tag)
    }
}

impl TaskRepository for TaskIndex {
    type Key = TaskId;
    type Item = Task;
    type Error = AuthError;

    fn get(&self, key: Self::Key) -> Result<&Self::Item, Self::Error> {
        self.tasks.get(&key).ok_or(AuthError::TaskNotFound(key))
    }

    fn count(&self) -> usize {
        self.tasks.len()
    }
}
