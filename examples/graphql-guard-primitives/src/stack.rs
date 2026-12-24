//! مكدس هجين داخلي (`HybridStack<T, const N: usize>`) يجمع بين سعة مضمَّنة على المكدس
//! للعمليات الضحلة بصفر تخصيصات كومة والانسكاب التلقائي إلى `Vec<T>` على الكومة للأعماق الكبيرة
//! (20,000+ مستوى) لمنع تجاوز مكدس الخيط (`Stack Overflow`).

/// مكدس LIFO هجين: يخزّن حتى `N` عنصرًا على المكدس بلا تخصيص كومة، ثم ينسكب إلى `Vec<T>`
/// تلقائيًا عند تجاوز السعة مع الحفاظ الكامل على ترتيب LIFO.
pub(crate) struct HybridStack<T, const N: usize> {
    inline: [Option<T>; N],
    inline_len: usize,
    heap: Vec<T>,
}

impl<T, const N: usize> HybridStack<T, N> {
    #[inline]
    pub(crate) fn new() -> Self {
        Self {
            inline: [const { None }; N],
            inline_len: 0,
            heap: Vec::new(),
        }
    }

    #[inline]
    pub(crate) fn push(&mut self, value: T) {
        if self.heap.is_empty() && self.inline_len < N {
            self.inline[self.inline_len] = Some(value);
            self.inline_len += 1;
        } else {
            self.heap.push(value);
        }
    }

    #[inline]
    pub(crate) fn pop(&mut self) -> Option<T> {
        if let Some(val) = self.heap.pop() {
            Some(val)
        } else if self.inline_len > 0 {
            self.inline_len -= 1;
            self.inline[self.inline_len].take()
        } else {
            None
        }
    }

    #[inline]
    pub(crate) fn last_mut(&mut self) -> Option<&mut T> {
        if let Some(val) = self.heap.last_mut() {
            Some(val)
        } else if self.inline_len > 0 {
            self.inline[self.inline_len - 1].as_mut()
        } else {
            None
        }
    }
}
