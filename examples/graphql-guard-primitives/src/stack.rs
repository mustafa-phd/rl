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
        if self.len < N {
            self.inline[self.len] = value;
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
        if index < N {
            Some(self.inline[index])
        } else {
            self.heap.get(index - N).copied()
        }
    }

    #[inline]
    pub(crate) fn get_mut(&mut self, index: usize) -> Option<&mut T> {
        if index >= self.len {
            return None;
        }
        if index < N {
            Some(&mut self.inline[index])
        } else {
            self.heap.get_mut(index - N)
        }
    }

    #[inline]
    pub(crate) fn fill_all(&mut self, value: T) {
        let inline_used = self.len.min(N);
        self.inline[..inline_used].fill(value);
        self.heap.fill(value);
    }

    #[inline]
    pub(crate) fn resize(&mut self, new_len: usize, value: T) {
        if new_len <= N {
            let start = self.len.min(N);
            if new_len > start {
                self.inline[start..new_len].fill(value);
            }
            self.heap.clear();
        } else {
            if self.len < N {
                self.inline[self.len..N].fill(value);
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
        if self.len < N {
            self.inline[self.len] = Some(value);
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
            self.inline[index].as_ref()
        } else {
            self.heap.get(index - N)
        }
    }

    #[inline]
    pub(crate) fn iter(&self) -> impl Iterator<Item = &T> {
        let inline_used = self.len.min(N);
        self.inline[..inline_used]
            .iter()
            .filter_map(Option::as_ref)
            .chain(self.heap.iter())
    }
}
