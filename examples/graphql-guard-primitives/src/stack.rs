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
        if self.heap.is_empty()
            && let Some(slot) = self.inline.get_mut(self.inline_len)
        {
            *slot = Some(value);
            self.inline_len += 1;
        } else {
            self.heap.push(value);
        }
    }

    #[inline]
    pub(crate) fn pop(&mut self) -> Option<T> {
        if let Some(val) = self.heap.pop() {
            Some(val)
        } else if let Some(prev) = self.inline_len.checked_sub(1) {
            self.inline_len = prev;
            self.inline.get_mut(prev).and_then(Option::take)
        } else {
            None
        }
    }

    #[inline]
    pub(crate) fn last_mut(&mut self) -> Option<&mut T> {
        if let Some(val) = self.heap.last_mut() {
            Some(val)
        } else if let Some(prev) = self.inline_len.checked_sub(1) {
            self.inline.get_mut(prev).and_then(Option::as_mut)
        } else {
            None
        }
    }
}

/// متجه هجين مضمَّن على المكدس لأنواع `Copy` بصفر تخصيصات كومة حتى `N` عنصرًا،
/// مع انسكاب سلس إلى `Vec<T>` عند تجاوز السعة المضمَّنة.
pub(crate) struct CopyHybridVec<T: Copy, const N: usize> {
    inline: [T; N],
    len: usize,
    heap: Vec<T>,
}

impl<T: Copy, const N: usize> CopyHybridVec<T, N> {
    #[inline]
    pub(crate) const fn new(fill: T) -> Self {
        Self {
            inline: [fill; N],
            len: 0,
            heap: Vec::new(),
        }
    }

    #[inline]
    pub(crate) fn push(&mut self, value: T) {
        if let Some(slot) = self.inline.get_mut(self.len) {
            *slot = value;
        } else {
            self.heap.push(value);
        }
        self.len += 1;
    }

    #[inline]
    pub(crate) const fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub(crate) fn get(&self, index: usize) -> Option<T> {
        if index >= self.len {
            return None;
        }
        if let Some(&val) = self.inline.get(index) {
            Some(val)
        } else {
            self.heap.get(index.checked_sub(N)?).copied()
        }
    }

    #[inline]
    pub(crate) fn get_mut(&mut self, index: usize) -> Option<&mut T> {
        if index >= self.len {
            return None;
        }
        if index < N {
            self.inline.get_mut(index)
        } else {
            self.heap.get_mut(index.checked_sub(N)?)
        }
    }

    #[inline]
    pub(crate) fn resize(&mut self, new_len: usize, value: T) {
        if new_len <= N {
            let start = self.len.min(N);
            if let Some(slice) = self.inline.get_mut(start..new_len) {
                slice.fill(value);
            }
            self.heap.clear();
        } else {
            if let Some(slice) = self.inline.get_mut(self.len..N) {
                slice.fill(value);
            }
            self.heap.resize(new_len - N, value);
        }
        self.len = new_len;
    }
}

/// متجه هجين عامّ مضمَّن على المكدس بصفر تخصيصات كومة حتى `N` عنصرًا،
/// مع انسكاب تلقائي إلى `Vec<T>` عند تجاوز السعة المضمَّنة.
pub(crate) struct HybridVec<T, const N: usize> {
    inline: [Option<T>; N],
    len: usize,
    heap: Vec<T>,
}

impl<T, const N: usize> HybridVec<T, N> {
    #[inline]
    pub(crate) fn new() -> Self {
        Self {
            inline: [const { None }; N],
            len: 0,
            heap: Vec::new(),
        }
    }

    #[inline]
    pub(crate) fn push(&mut self, value: T) {
        if let Some(slot) = self.inline.get_mut(self.len) {
            *slot = Some(value);
        } else {
            self.heap.push(value);
        }
        self.len += 1;
    }

    #[inline]
    pub(crate) const fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub(crate) const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub(crate) fn get(&self, index: usize) -> Option<&T> {
        if index >= self.len {
            return None;
        }
        if index < N {
            self.inline.get(index).and_then(Option::as_ref)
        } else {
            self.heap.get(index.checked_sub(N)?)
        }
    }

    #[inline]
    pub(crate) fn iter(&self) -> impl Iterator<Item = &T> {
        let inline_used = self.len.min(N);
        self.inline
            .iter()
            .take(inline_used)
            .filter_map(Option::as_ref)
            .chain(self.heap.iter())
    }
}
