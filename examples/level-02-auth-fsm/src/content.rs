//! نمذجة دورة حياة المحتوى عبر `enum` وقت التشغيل (`Runtime DB-Backed Enum FSM`).
//!
//! بخلاف جلسات [`crate::Session`] التي يُعرف تسلسل حالاتها ساكنًا وقت الترجمة (`Typestate`)،
//! فإن سجلّات المحتوى المحمَّلة من قاعدة البيانات في وقت التشغيل تحمل حالة متغيرة ديناميكيًا
//! (`Draft` | `InReview` | `Published` | `Archived`) لا يمكن للمترجم معرفتها مسبقًا؛
//! لذا ننمذجها بتعداد جبري (`enum`) صارم مع انتقالات صريحة محكومة بعقد أخطاء واضح.

use crate::{UserId, normalize_label};
use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::error::Error;
use std::fmt;
use std::num::NonZeroU64;

/// معرّف منشور موجب (`Newtype` شفاف بفجوة صفرية `NonZeroU64`).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PostId(NonZeroU64);

impl PostId {
    /// ينشئ معرّف منشور صالحًا (`id > 0`).
    pub fn new(id: u64) -> Result<Self, ContentError> {
        NonZeroU64::new(id)
            .map(Self)
            .ok_or(ContentError::InvalidPostId)
    }

    /// يعيد القيمة الرقمية الداخلية للمعرّف.
    pub fn get(self) -> u64 {
        self.0.get()
    }
}

/// حالة المنشور المحمَّلة ديناميكيًا من التخزين وقت التشغيل.
///
/// كل حالة تحمل البيانات الخاصة بها فقط (لا حقول `Option` متناقضة في هيكل واحد).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PostStatus {
    /// مسودة قابلة للتعديل قبل المراجعة.
    Draft,
    /// قيد المراجعة التحريرية من مراجع محدّد.
    InReview { reviewer: UserId },
    /// منشور علنًا بتاريخ نشر محدد.
    Published { published_at_unix: u64 },
    /// مؤرشف نهائيًا بسبب صريح.
    Archived { reason: String },
}

/// أخطاء دورة حياة المحتوى والانتقالات غير القانونية وقت التشغيل.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContentError {
    /// معرّف منشور صفري غير صالح.
    InvalidPostId,
    /// حقل نصي إلزامي فارغ.
    EmptyField(&'static str),
    /// محاولة إدراج منشور بمعرّف موجود مسبقًا.
    DuplicatePost(PostId),
    /// المنشور غير موجود في المخزن.
    NotFound(PostId),
    /// انتقال حالة غير مشروع في آلة الحالة وقت التشغيل.
    InvalidTransition {
        from: &'static str,
        to: &'static str,
    },
}

impl fmt::Display for ContentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPostId => write!(f, "معرّف المنشور يجب أن يكون أكبر من الصفر"),
            Self::EmptyField(field) => write!(f, "الحقل الإلزامي فارغ: {field}"),
            Self::DuplicatePost(id) => write!(f, "المنشور {} موجود مسبقًا", id.get()),
            Self::NotFound(id) => write!(f, "المنشور {} غير موجود", id.get()),
            Self::InvalidTransition { from, to } => {
                write!(f, "انتقال غير مسموح من «{from}» إلى «{to}»")
            }
        }
    }
}

impl Error for ContentError {}

impl PostStatus {
    fn label(&self) -> &'static str {
        match self {
            Self::Draft => "Draft",
            Self::InReview { .. } => "InReview",
            Self::Published { .. } => "Published",
            Self::Archived { .. } => "Archived",
        }
    }
}

/// سجلّ منشور محفوظ في المخزن مع حقول خاصة تضمن سلامة الثوابت.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostRecord {
    id: PostId,
    author: UserId,
    slug: String,
    title: String,
    status: PostStatus,
}

impl PostRecord {
    /// ينشئ سجلّ منشور جديدًا في حالة `PostStatus::Draft`.
    pub fn new(
        id: PostId,
        author: UserId,
        raw_slug: &str,
        raw_title: &str,
    ) -> Result<Self, ContentError> {
        let slug = normalize_label(raw_slug);
        if slug.is_empty() {
            return Err(ContentError::EmptyField("slug"));
        }
        let title = raw_title.trim();
        if title.is_empty() {
            return Err(ContentError::EmptyField("title"));
        }
        Ok(Self {
            id,
            author,
            slug: slug.into_owned(),
            title: title.to_owned(),
            status: PostStatus::Draft,
        })
    }

    pub fn id(&self) -> PostId {
        self.id
    }

    pub fn author(&self) -> UserId {
        self.author
    }

    pub fn slug(&self) -> &str {
        &self.slug
    }

    pub fn title(&self) -> &str {
        &self.title
    }

    pub fn status(&self) -> &PostStatus {
        &self.status
    }
}

/// مخزن محتوى يحاكي جدول قاعدة بيانات تُحمَّل منه السجلّات بحالاتها الديناميكية وقت التشغيل.
#[derive(Debug, Default)]
pub struct PostStore {
    rows: BTreeMap<PostId, PostRecord>,
}

impl PostStore {
    /// ينشئ مخزن محتوى فارغًا.
    pub fn new() -> Self {
        Self::default()
    }

    /// يدرج منشورًا جديدًا ويرفض المعرّف المكرر.
    pub fn insert(&mut self, post: PostRecord) -> Result<(), ContentError> {
        let id = post.id;
        match self.rows.entry(id) {
            Entry::Occupied(_) => Err(ContentError::DuplicatePost(id)),
            Entry::Vacant(slot) => {
                slot.insert(post);
                Ok(())
            }
        }
    }

    /// يسترجع سجلّ منشور بالمعرّف.
    pub fn get(&self, id: PostId) -> Result<&PostRecord, ContentError> {
        self.rows.get(&id).ok_or(ContentError::NotFound(id))
    }

    /// يحوّل المنشور من `Draft` إلى `InReview` فقط.
    pub fn submit_for_review(&mut self, id: PostId, reviewer: UserId) -> Result<(), ContentError> {
        let post = self.rows.get_mut(&id).ok_or(ContentError::NotFound(id))?;
        match post.status {
            PostStatus::Draft => {
                post.status = PostStatus::InReview { reviewer };
                Ok(())
            }
            ref other => Err(ContentError::InvalidTransition {
                from: other.label(),
                to: "InReview",
            }),
        }
    }

    /// ينشر المنشور من `InReview` إلى `Published` فقط (يمنع القفز المباشر من `Draft` أو `Archived`).
    pub fn publish(&mut self, id: PostId, published_at_unix: u64) -> Result<(), ContentError> {
        let post = self.rows.get_mut(&id).ok_or(ContentError::NotFound(id))?;
        match post.status {
            PostStatus::InReview { .. } => {
                post.status = PostStatus::Published { published_at_unix };
                Ok(())
            }
            ref other => Err(ContentError::InvalidTransition {
                from: other.label(),
                to: "Published",
            }),
        }
    }

    /// يؤرشف المنشور من أي حالة غير مؤرشفة مسبقًا مع سبب غير فارغ.
    pub fn archive(&mut self, id: PostId, raw_reason: &str) -> Result<(), ContentError> {
        let reason = raw_reason.trim();
        if reason.is_empty() {
            return Err(ContentError::EmptyField("reason"));
        }
        let post = self.rows.get_mut(&id).ok_or(ContentError::NotFound(id))?;
        match post.status {
            PostStatus::Archived { .. } => Err(ContentError::InvalidTransition {
                from: "Archived",
                to: "Archived",
            }),
            _ => {
                post.status = PostStatus::Archived {
                    reason: reason.to_owned(),
                };
                Ok(())
            }
        }
    }

    /// يعيد مكررًا كسولًا للمنشورات المنشورة فقط مرتّبةً حسب `PostId`.
    pub fn published_posts(&self) -> impl Iterator<Item = &PostRecord> {
        self.rows
            .values()
            .filter(|post| matches!(post.status, PostStatus::Published { .. }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_enum_fsm_enforces_valid_transitions() -> Result<(), Box<dyn Error>> {
        let author = UserId::new(1)?;
        let reviewer = UserId::new(2)?;
        let p1 = PostId::new(100)?;
        let mut store = PostStore::new();

        let draft = PostRecord::new(p1, author, "  Rust-2024 ", "دليل هندسة الأنظمة")?;
        assert_eq!(draft.slug(), "rust-2024");
        store.insert(draft)?;

        // لا يجوز النشر المباشر من Draft قبل المراجعة
        assert_eq!(
            store.publish(p1, 1_735_000_000),
            Err(ContentError::InvalidTransition {
                from: "Draft",
                to: "Published",
            })
        );

        store.submit_for_review(p1, reviewer)?;
        assert_eq!(store.get(p1)?.status(), &PostStatus::InReview { reviewer });

        store.publish(p1, 1_735_000_000)?;
        assert_eq!(store.published_posts().count(), 1);

        store.archive(p1, "superseded")?;
        assert_eq!(store.published_posts().count(), 0);
        assert_eq!(
            store.archive(p1, "again"),
            Err(ContentError::InvalidTransition {
                from: "Archived",
                to: "Archived",
            })
        );
        Ok(())
    }
}
