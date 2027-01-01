//! شريط إزاحات مسطّح خالٍ من مدد الصلاحية ومصارف صفرية الكلفة (`SpanEntry`, `SpanTape`, `SpanSink`).

/// مدخل شريط مسطّح خالٍ من مدد الصلاحية (`Lifetime-Free Span Entry`) لإعادة استخدام المتجه بصفر تخصيصات.
/// حجمه 24 بايت على 64-بت؛ جميع حقوله (`kind`، `pos`، `len`) خاصّة وتوفّر [`Self::checked_slice_with_offset`] قصًّا محميًا.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpanEntry<K> {
    kind: K,
    pos: usize,
    len: usize,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::size_of::<SpanEntry<u8>>() == 24);

impl<K> SpanEntry<K> {
    /// بناء مدخل إزاحة داخليًا داخل الحزمة فقط للحفاظ على سلامة الإزاحات الصادرة من الماسحات.
    #[inline]
    pub(crate) const fn new(kind: K, pos: usize, len: usize) -> Self {
        Self { kind, pos, len }
    }

    /// فئة الرمز المخزّنة في هذا المدخل.
    #[inline]
    pub const fn kind(&self) -> &K {
        &self.kind
    }

    /// إزاحة بداية المدخل بالبايت داخل شريحة المدخل الأصلية.
    #[inline]
    pub const fn pos(&self) -> usize {
        self.pos
    }

    /// طول الشريحة الدلالية بالبايت.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// يعيد `true` إذا كان طول الشريحة الدلالية صفرًا.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// استرجاع شريحة `&'a [u8]` صفرية النسخ مع إزاحة ترويسة إضافية (`extra_offset`) وحماية من الفيضان
    /// وتجاوز الحدود (`checked_add` + `input.get(start..end)`).
    #[inline]
    pub fn checked_slice_with_offset<'a>(
        &self,
        input: &'a [u8],
        extra_offset: usize,
    ) -> Option<&'a [u8]> {
        let start = self.pos.checked_add(extra_offset)?;
        let end = start.checked_add(self.len)?;
        input.get(start..end)
    }
}

/// شريط إزاحات مسطّح خالٍ من مدد الصلاحية قابل لإعادة الاستخدام عبر `clear()` مع الاحتفاظ بالسعة المحجوزة.
pub type SpanTape<K> = Vec<SpanEntry<K>>;

/// مصرف صفري الكلفة (`Zero-Cost Sink`) لاستقبال إزاحات الرموز (`kind`, `pos`, `len`)
/// وتوجيهها أحاديًا (`Monomorphization`) إما إلى شريط إزاحات معاد استخدامه [`SpanTape<K>`]
/// أو مباشرةً إلى شريط رموز مستعارة في تمريرة واحدة دون تخصيص وسيط أو إرسال ديناميكي (`dyn`).
pub trait SpanSink<K> {
    /// تهيئة المصرف قبل بدء مسح جديد (تفريغ المخزن المعاد استخدامه دون تحرير سعته).
    fn clear(&mut self);

    /// تسجيل رمز جديد من النوع `kind` عند الإزاحة `pos` وطول الشريحة الدلالية `len`.
    fn push_span(&mut self, kind: K, pos: usize, len: usize);
}

impl<K> SpanSink<K> for SpanTape<K> {
    #[inline(always)]
    fn clear(&mut self) {
        Vec::clear(self);
    }

    #[inline(always)]
    fn push_span(&mut self, kind: K, pos: usize, len: usize) {
        self.push(SpanEntry::new(kind, pos, len));
    }
}

/// محوّل صفري الكلفة يبني رمزًا مستعارًا `T` من مدخل الشريط `(input, kind, pos, len)` دون إرسال ديناميكي.
pub(crate) trait SliceTokenBuilder<'a, K, T> {
    fn build(&mut self, input: &'a [u8], kind: K, pos: usize, len: usize) -> T;
}

impl<'a, K, T, F> SliceTokenBuilder<'a, K, T> for F
where
    F: FnMut(&'a [u8], K, usize, usize) -> T,
{
    #[inline(always)]
    fn build(&mut self, input: &'a [u8], kind: K, pos: usize, len: usize) -> T {
        self(input, kind, pos, len)
    }
}

/// مصرف عام صفري الكلفة يبني متجه رموز مستعارة `Vec<T>` في تمريرة واحدة دون شريط إزاحات وسيط
/// ودون إرسال ديناميكي (`dyn SpanSink`)، مع الحفاظ على التضمين الأحادي داخل حلقات `#[target_feature]`.
pub(crate) struct SliceTapeSink<'a, K, T, F> {
    input: &'a [u8],
    tape: Vec<T>,
    build: F,
    _kind: std::marker::PhantomData<fn() -> K>,
}

impl<'a, K, T, F> SliceTapeSink<'a, K, T, F>
where
    F: SliceTokenBuilder<'a, K, T>,
{
    #[inline]
    pub(crate) fn with_capacity(input: &'a [u8], capacity: usize, build: F) -> Self {
        Self {
            input,
            tape: Vec::with_capacity(capacity),
            build,
            _kind: std::marker::PhantomData,
        }
    }

    #[inline]
    pub(crate) fn into_tape(self) -> Vec<T> {
        self.tape
    }
}

impl<'a, K, T, F> SpanSink<K> for SliceTapeSink<'a, K, T, F>
where
    F: SliceTokenBuilder<'a, K, T>,
{
    #[inline(always)]
    fn clear(&mut self) {
        self.tape.clear();
    }

    #[inline(always)]
    fn push_span(&mut self, kind: K, pos: usize, len: usize) {
        let token = self.build.build(self.input, kind, pos, len);
        self.tape.push(token);
    }
}
