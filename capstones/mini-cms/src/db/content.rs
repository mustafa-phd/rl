//! قوالب المحتوى والمراجعات والنشر التفاؤلي وإعادة توجيه المعرّفات النصية لـ [`CmsStore`] (المرحلة 1).

use crate::db::CmsStore;
use crate::db::models::{
    ContentKind, ContentRecord, PublicPostLookup, QueryLimit, RevisionRecord, Slug, SlugLookup,
};
use crate::error::CmsError;
use crate::templates::PostSummaryItem;

impl CmsStore {
    /// ينشئ مسودة محتوى جديدة مع مراجعتها الأولى غير القابلة للتعديل داخل معاملة واحدة.
    pub async fn create_draft(
        &self,
        kind: ContentKind,
        slug: Slug,
        author_id: &str,
        title: &str,
        body_md: &str,
    ) -> Result<(ContentRecord, RevisionRecord), CmsError> {
        let _ = (kind, slug, author_id, title, body_md);
        todo!("المرحلة 1: تحقّق من العنوان وأدرج المسودة والمراجعة الأولى ذرّيًا داخل معاملة")
    }

    /// يلحق مراجعة جديدة غير قابلة للتعديل باستخدام القفل التفاؤلي (`version = expected_version`).
    pub async fn append_revision(
        &self,
        content_id: &str,
        editor_id: &str,
        title: &str,
        body_md: &str,
        expected_version: i64,
        require_author_id: Option<&str>,
    ) -> Result<(ContentRecord, RevisionRecord), CmsError> {
        let _ = (
            content_id,
            editor_id,
            title,
            body_md,
            expected_version,
            require_author_id,
        );
        todo!(
            "المرحلة 1: ألحق مراجعة غير قابلة للتعديل مع فحص الإصدار التفاؤلي وتقييد المؤلف عند اللزوم"
        )
    }

    /// يقرأ سجل المحتوى وآخر مراجعة له ذرّيًا في لقطة واحدة متسقة.
    pub async fn get_publish_snapshot(
        &self,
        content_id: &str,
    ) -> Result<Option<(ContentRecord, RevisionRecord)>, CmsError> {
        let _ = content_id;
        todo!("المرحلة 1: اجلب سجل المحتوى وآخر مراجعة ذرّيًا قبل تنفيذ معترضات النشر")
    }

    /// ينشر عنصر محتوى مشيرًا إلى `revision_id` (أو آخر مراجعة عند `None`) بقفل تفاؤلي `expected_version`.
    pub async fn publish_content(
        &self,
        content_id: &str,
        revision_id: Option<&str>,
        expected_version: i64,
    ) -> Result<(ContentRecord, RevisionRecord), CmsError> {
        let _ = (content_id, revision_id, expected_version);
        todo!("المرحلة 1: انشر المحتوى بقفل تفاؤلي يطابق المعرّف و`expected_version`")
    }

    /// يغيّر المعرّف النصي (`slug`) للمحتوى ويسجّل إعادة توجيه `301` من المعرّف القديم.
    pub async fn rename_slug(
        &self,
        content_id: &str,
        new_slug: Slug,
    ) -> Result<ContentRecord, CmsError> {
        let _ = (content_id, new_slug);
        todo!("المرحلة 1: حدّث `contents.slug` وأدرج صف إعادة التوجيه في `slug_redirects`")
    }

    /// يجلب سجل محتوى عبر معرّفه `content_id`.
    pub async fn get_content_by_id(
        &self,
        content_id: &str,
    ) -> Result<Option<ContentRecord>, CmsError> {
        let _ = content_id;
        todo!("المرحلة 1: استعلم عن سجل المحتوى في `contents` عبر المعرّف")
    }

    /// يعرض صفحة محدودة من المراجعات غير القابلة للتعديل لعنصر محتوى مرتّبة من الأقدم إلى الأحدث
    /// عبر حدّ صفوف محقَّق (`QueryLimit<200>`) ومؤشر مفتاح اختياري (`after_rowid`).
    pub async fn list_revisions(
        &self,
        content_id: &str,
        limit: QueryLimit<200>,
        after_rowid: Option<i64>,
    ) -> Result<Vec<RevisionRecord>, CmsError> {
        let _ = (content_id, limit, after_rowid);
        todo!(
            "المرحلة 1: استرجع صفحة محدودة من مراجعات `content_id` عبر `(?2 IS NULL OR rowid > ?2)` و`LIMIT ?3`"
        )
    }

    /// يجلب أحدث مراجعة لعنصر محتوى.
    pub async fn get_latest_revision(
        &self,
        content_id: &str,
    ) -> Result<Option<RevisionRecord>, CmsError> {
        let _ = content_id;
        todo!("المرحلة 1: استرجع أحدث مراجعة للمحتوى `content_id`")
    }

    /// يحلّ معرّفًا نصيًا عامًا (`slug`) إلى منشور منشور أو إعادة توجيه `301` أو غير موجود.
    pub async fn lookup_public_by_slug(&self, slug: &str) -> Result<SlugLookup, CmsError> {
        let _ = slug;
        todo!("المرحلة 1: حلّ المعرّف النصي العام إلى محتوى منشور أو إعادة توجيه `301`")
    }

    /// يعرض المحتويات المنشورة مع مراجعاتها المنشورة فقط (دون تسريب المسودات أبدًا).
    pub async fn list_published_contents(
        &self,
        limit: i64,
    ) -> Result<Vec<(ContentRecord, RevisionRecord)>, CmsError> {
        let _ = limit;
        todo!("المرحلة 1: استرجع المحتويات المنشورة مع حصر `limit` ضمن النطاق `1..=100`")
    }

    /// يعرض ملخصات ضيقة `(slug, title)` للمنشورات المنشورة دون نقل `r.body_md`.
    pub async fn list_published_post_summaries(
        &self,
        limit: i64,
    ) -> Result<Vec<PostSummaryItem>, CmsError> {
        let _ = limit;
        todo!(
            "المرحلة 1: استعلم عن `c.slug` و`r.title` فقط للمنشورات المنشورة داخل `PostSummaryItem`"
        )
    }

    /// يحلّ عرض منشور HTML عام باستعلام `LEFT JOIN users` واحد يعيد
    /// `users.username` (مع البديل `"unknown"` عند `NULL`) دون قراءة `password_hash` أبدًا.
    pub async fn lookup_public_post_view_by_slug(
        &self,
        slug: &str,
    ) -> Result<PublicPostLookup, CmsError> {
        let _ = slug;
        todo!(
            "المرحلة 1: حلّ المنشور المنشور مع اسم المؤلف في استعلام `LEFT JOIN users` واحد أو إعادة توجيه `301`"
        )
    }
}
