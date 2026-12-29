//! مخطط علاقات `ReBAC` المفهرس ومحدود السعة والعمق وعدد العقد المزارة.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};

use super::{
    DEFAULT_MAX_TUPLES, DEFAULT_MAX_VISITED_NODES, MAX_TRAVERSAL_DEPTH_CEILING, PolicyDecision,
    PolicyError,
};

/// معرّف كيان مكدسي (`Copy`) بحقول خاصة يرفض النوع الفارغ أو المعرّف الصفري.
///
/// ```compile_fail,E0451
/// use level_06_web_security::policy::EntityRef;
///
/// let _forged = EntityRef { kind: "user", id: 0 };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EntityRef {
    kind: &'static str,
    id: u64,
}

impl EntityRef {
    /// ينشئ مرجع كيان بعد ضمان أن `kind` غير فارغ و`id` غير صفري.
    pub fn try_new(kind: &'static str, id: u64) -> Result<Self, PolicyError> {
        if kind.trim().is_empty() || id == 0 {
            return Err(PolicyError::InvalidEntity);
        }
        Ok(Self { kind, id })
    }

    pub const fn kind(&self) -> &'static str {
        self.kind
    }

    pub const fn id(&self) -> u64 {
        self.id
    }
}

/// أنواع العلاقات المدعومة في مخطط `ReBAC`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Relation {
    MemberOf,
    ParentOf,
    Viewer,
    Editor,
    Owner,
}

impl Relation {
    /// يعيد `true` إذا كانت العلاقة الممنوحة تمنح ضمنيًا الصلاحية المطلوبة (`Owner >= Editor >= Viewer`).
    pub const fn satisfies(self, required: Self) -> bool {
        matches!(
            (self, required),
            (Self::Owner, Self::Owner | Self::Editor | Self::Viewer)
                | (Self::Editor, Self::Editor | Self::Viewer)
                | (Self::Viewer, Self::Viewer)
                | (Self::MemberOf, Self::MemberOf)
                | (Self::ParentOf, Self::ParentOf)
        )
    }
}

/// ثلاثية علاقة `(subject, relation, object)` في مخطط `ReBAC`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RelationTuple {
    pub subject: EntityRef,
    pub relation: Relation,
    pub object: EntityRef,
}

/// الحد الأدنى الصالح لميزانية العقد المزارة (`subject` + `object`).
const MIN_VISITED_NODES: usize = 2;

/// مخزن عمل مؤقت قابل لإعادة الاستخدام لاجتياز [`RebacGraph::check_access_with_scratch`]
/// يحدّ من تخصيصات الكومة المتكررة ويُفرَّغ بين الاستعلامات مع الحفاظ على سعته.
#[derive(Debug, Default, Clone)]
pub struct RebacScratch {
    principal_depths: HashMap<EntityRef, usize>,
    principal_queue: VecDeque<(EntityRef, usize)>,
    visited_objects: HashMap<EntityRef, ()>,
    object_queue: VecDeque<(EntityRef, usize)>,
}

impl RebacScratch {
    /// ينشئ مخزن عمل مؤقت فارغًا.
    pub fn new() -> Self {
        Self::default()
    }

    /// ينشئ مخزن عمل مؤقت بسعة أولية مقيَّدة بـ `capacity`.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            principal_depths: HashMap::with_capacity(capacity),
            principal_queue: VecDeque::with_capacity(capacity),
            visited_objects: HashMap::with_capacity(capacity),
            object_queue: VecDeque::with_capacity(capacity),
        }
    }

    /// يفرّغ محتويات المخزن المؤقت مع الاحتفاظ بالذاكرة المحجوزة لإعادة الاستخدام.
    pub fn clear(&mut self) {
        self.principal_depths.clear();
        self.principal_queue.clear();
        self.visited_objects.clear();
        self.object_queue.clear();
    }
}

/// مخطط علاقات `ReBAC` مفهرس ومحدود السعة والعمق وعدد العقد المزارة (`O(|V| + |E|)`).
#[derive(Debug, Clone)]
pub struct RebacGraph {
    max_tuples: usize,
    max_visited: usize,
    tuples: HashSet<RelationTuple>,
    member_of_adj: HashMap<EntityRef, Vec<EntityRef>>,
    parent_of_rev: HashMap<EntityRef, Vec<EntityRef>>,
    grants_by_object: HashMap<EntityRef, Vec<(EntityRef, Relation)>>,
}

impl Default for RebacGraph {
    fn default() -> Self {
        Self::new()
    }
}

impl RebacGraph {
    /// ينشئ مخطط علاقات فارغًا بالحدود الافتراضية (`DEFAULT_MAX_TUPLES`, `DEFAULT_MAX_VISITED_NODES`).
    pub fn new() -> Self {
        Self {
            max_tuples: DEFAULT_MAX_TUPLES,
            max_visited: DEFAULT_MAX_VISITED_NODES,
            tuples: HashSet::new(),
            member_of_adj: HashMap::new(),
            parent_of_rev: HashMap::new(),
            grants_by_object: HashMap::new(),
        }
    }

    /// ينشئ مخطط علاقات بحدود سعة وعقد مخصّصة (يرفض `max_tuples == 0` أو `max_visited < 2`).
    pub fn try_with_limits(max_tuples: usize, max_visited: usize) -> Result<Self, PolicyError> {
        if max_tuples == 0 || max_visited < MIN_VISITED_NODES {
            return Err(PolicyError::InvalidConfig);
        }
        Ok(Self {
            max_tuples,
            max_visited,
            tuples: HashSet::new(),
            member_of_adj: HashMap::new(),
            parent_of_rev: HashMap::new(),
            grants_by_object: HashMap::new(),
        })
    }

    pub fn len(&self) -> usize {
        self.tuples.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tuples.is_empty()
    }

    pub const fn max_tuples(&self) -> usize {
        self.max_tuples
    }

    pub const fn max_visited(&self) -> usize {
        self.max_visited
    }

    /// يضيف ثلاثية علاقة مع منع التكرار وإنفاذ سقف `max_tuples` وفهرسة حواف الجوار.
    ///
    /// يعيد `Ok(true)` عند الإضافة الجديدة و`Ok(false)` إذا كانت الثلاثية موجودة مسبقًا.
    pub fn try_add_tuple(
        &mut self,
        subject: EntityRef,
        relation: Relation,
        object: EntityRef,
    ) -> Result<bool, PolicyError> {
        let tuple = RelationTuple {
            subject,
            relation,
            object,
        };
        if self.tuples.len() >= self.max_tuples {
            return if self.tuples.contains(&tuple) {
                Ok(false)
            } else {
                Err(PolicyError::GraphCapacityExceeded)
            };
        }
        if !self.tuples.insert(tuple) {
            return Ok(false);
        }
        match relation {
            Relation::MemberOf => {
                self.member_of_adj.entry(subject).or_default().push(object);
            }
            Relation::ParentOf => {
                self.parent_of_rev.entry(object).or_default().push(subject);
            }
            Relation::Viewer | Relation::Editor | Relation::Owner => {
                self.grants_by_object
                    .entry(object)
                    .or_default()
                    .push((subject, relation));
            }
        }
        Ok(true)
    }

    #[inline]
    fn contains_tuple(&self, subject: EntityRef, relation: Relation, object: EntityRef) -> bool {
        self.tuples.contains(&RelationTuple {
            subject,
            relation,
            object,
        })
    }

    #[inline]
    fn has_direct_grant(&self, subject: EntityRef, required: Relation, object: EntityRef) -> bool {
        match required {
            Relation::Owner => self.contains_tuple(subject, Relation::Owner, object),
            Relation::Editor => {
                self.contains_tuple(subject, Relation::Owner, object)
                    || self.contains_tuple(subject, Relation::Editor, object)
            }
            Relation::Viewer => {
                self.contains_tuple(subject, Relation::Owner, object)
                    || self.contains_tuple(subject, Relation::Editor, object)
                    || self.contains_tuple(subject, Relation::Viewer, object)
            }
            Relation::MemberOf | Relation::ParentOf => false,
        }
    }

    /// يتحقق مما إذا كان `subject` يملك العلاقة `required` على `object` بميزانية قفزات موحّدة
    /// (`member_hops + parent_hops <= effective_max_depth`) مع تقييد `max_depth` بـ
    /// [`MAX_TRAVERSAL_DEPTH_CEILING`] وإنفاذ سقف العقد المزارة `max_visited`.
    pub fn check_access(
        &self,
        subject: EntityRef,
        required: Relation,
        object: EntityRef,
        max_depth: usize,
    ) -> Result<PolicyDecision, PolicyError> {
        if self.has_direct_grant(subject, required, object) {
            return Ok(PolicyDecision::allow());
        }
        let bounded_cap = self.max_visited.min(self.tuples.len().saturating_add(2));
        let mut scratch = RebacScratch::with_capacity(bounded_cap);
        self.check_access_with_scratch(subject, required, object, max_depth, &mut scratch)
    }

    /// نسخة قابلة لإعادة استخدام الذاكرة من [`Self::check_access`] تعتمد على [`RebacScratch`]
    /// مقيَّد بـ `max_visited`، وتفحص المنحة المباشرة (0 قفزات) قبل توسيع المجموعات لمنع التجويع.
    pub fn check_access_with_scratch(
        &self,
        subject: EntityRef,
        required: Relation,
        object: EntityRef,
        max_depth: usize,
        scratch: &mut RebacScratch,
    ) -> Result<PolicyDecision, PolicyError> {
        // 0) أولوية المنحة المباشرة (0 قفزات) قبل توسيع المجموعات حتى لا يُجوَّع المالك المباشر
        if self.has_direct_grant(subject, required, object) {
            return Ok(PolicyDecision::allow());
        }

        let effective_max_depth = max_depth.min(MAX_TRAVERSAL_DEPTH_CEILING);
        scratch.clear();
        scratch.principal_depths.insert(subject, 0usize);
        scratch.principal_queue.push_back((subject, 0usize));

        let mut visited_count = 1usize;
        let mut hit_depth_limit = false;

        // 1) توسيع المجموعات عبر فهرس MemberOf (فحص الزيارة قبل حدّ العمق لمنع الإنذار الكاذب على الدورات)
        while let Some((current, depth)) = scratch.principal_queue.pop_front() {
            let Some(groups) = self.member_of_adj.get(&current) else {
                continue;
            };
            for &next_group in groups {
                match scratch.principal_depths.entry(next_group) {
                    Entry::Occupied(_) => continue,
                    Entry::Vacant(slot) => {
                        if depth >= effective_max_depth {
                            hit_depth_limit = true;
                            continue;
                        }
                        if visited_count >= self.max_visited {
                            return Err(PolicyError::GraphNodeBudgetExceeded);
                        }
                        visited_count += 1;
                        slot.insert(depth + 1);
                        scratch.principal_queue.push_back((next_group, depth + 1));
                    }
                }
            }
        }

        // 2) الصعود من المورد عبر فهرس ParentOf مع إنفاذ ميزانية القفزات الموحّدة
        if visited_count >= self.max_visited {
            return Err(PolicyError::GraphNodeBudgetExceeded);
        }
        visited_count += 1;
        scratch.visited_objects.insert(object, ());
        scratch.object_queue.push_back((object, 0usize));

        while let Some((current_obj, obj_depth)) = scratch.object_queue.pop_front() {
            if let Some(grants) = self.grants_by_object.get(&current_obj) {
                for &(grant_subject, rel) in grants {
                    if !rel.satisfies(required) {
                        continue;
                    }
                    if let Some(&member_depth) = scratch.principal_depths.get(&grant_subject) {
                        if member_depth + obj_depth <= effective_max_depth {
                            return Ok(PolicyDecision::allow());
                        }
                        hit_depth_limit = true;
                    }
                }
            }

            let Some(parents) = self.parent_of_rev.get(&current_obj) else {
                continue;
            };
            for &parent in parents {
                match scratch.visited_objects.entry(parent) {
                    Entry::Occupied(_) => continue,
                    Entry::Vacant(slot) => {
                        if obj_depth >= effective_max_depth {
                            hit_depth_limit = true;
                            continue;
                        }
                        if visited_count >= self.max_visited {
                            return Err(PolicyError::GraphNodeBudgetExceeded);
                        }
                        visited_count += 1;
                        slot.insert(());
                        scratch.object_queue.push_back((parent, obj_depth + 1));
                    }
                }
            }
        }

        if hit_depth_limit {
            return Err(PolicyError::GraphDepthExceeded);
        }
        Err(PolicyError::DeniedByDefault)
    }
}
