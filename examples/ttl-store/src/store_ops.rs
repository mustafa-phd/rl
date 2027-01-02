use std::borrow::Borrow;
use std::cmp::Reverse;
use std::hash::Hash;

#[cfg(test)]
use crate::eviction::RestoreHeapGuard;
use crate::eviction::{
    ExpiryEntry, RepairExpiryGuard, StoredEntry, hash_key, is_live_slot_expiry,
    pop_soonest_live_slot_in, remove_index_entry_in, swap_remove_slot,
};
use crate::store::{BoundedTtlStore, CapacityExceeded, OverflowPolicy};

impl<K, V> BoundedTtlStore<K, V>
where
    K: Eq + Hash,
{
    /// يقلّم جميع السجلات المؤقتة التي انقضى وقت انتهائها (`expires_at_unix <= now_unix`)
    /// بزمن `O(k log n)` ويعيد عدد السجلات الحية التي أُزيلت فعليًا.
    pub fn prune_expired(&mut self, now_unix: u64) -> usize {
        self.prune_expired_with(now_unix, |_, _| {})
    }

    /// يقلّم جميع السجلات المؤقتة المنتهية عند `now_unix` مع استدعاء `on_remove(&K, V)` لكل سجل مُزال
    /// لتحديث الفهارس الثانوية بذات التعقيد `O(k log n)`.
    ///
    /// آمن ضد الهلع (`panic-safe`): إذا هلع `on_remove` أثناء التقليم، يضغط [`RepairExpiryGuard`]
    /// كومة الانتهاء عند الحاجة ويزيل أي قمة قديمة (`pop_stale_heap_top_in`) أثناء فك المكدس.
    pub fn prune_expired_with<F>(&mut self, now_unix: u64, mut on_remove: F) -> usize
    where
        F: FnMut(&K, V),
    {
        let guard =
            RepairExpiryGuard::new(&mut self.slots, &mut self.expiry_queue, self.max_entries);
        let mut removed = 0;
        while let Some(Reverse(earliest)) = guard.expiry_queue.peek() {
            if earliest.expires_at_unix > now_unix {
                break;
            }
            let Some(Reverse(expired)) = guard.expiry_queue.pop() else {
                break;
            };
            let should_remove = guard.slots.get(expired.slot).is_some_and(|rec| {
                rec.generation == expired.generation
                    && rec.expires_at_unix.is_some_and(|exp| exp <= now_unix)
            });
            if should_remove {
                remove_index_entry_in(&mut self.index, &self.hasher, guard.slots, expired.slot);
                let rec = swap_remove_slot(
                    &mut self.index,
                    &self.hasher,
                    guard.slots,
                    guard.expiry_queue,
                    self.max_entries,
                    expired.slot,
                );
                on_remove(&rec.key, rec.value);
                removed += 1;
            }
        }
        removed
    }

    /// يدرج أو يحدّث سجلًا مؤقتًا ينتهي عند `expires_at_unix` بعد تقليم المنتهي عند `now_unix`.
    ///
    /// إذا كان السجل منتهيًا بالفعل (`expires_at_unix <= now_unix`) يُزال أي سجل قائم للمفتاح نفسه
    /// ويُعاد `Ok(0)` فورًا دون إضافة إلى المخزن أو كومة الانتهاء ودون إخلاء أي سجل حيّ.
    ///
    /// يعيد رقم الجيل (`generation`) الجديد عند النجاح، أو `Err(CapacityExceeded)` عند امتلاء
    /// السعة تحت سياسة [`OverflowPolicy::RejectOnFull`].
    pub fn insert(
        &mut self,
        key: K,
        value: V,
        expires_at_unix: u64,
        now_unix: u64,
    ) -> Result<u64, CapacityExceeded> {
        self.prune_expired(now_unix);
        if expires_at_unix <= now_unix {
            self.remove(&key);
            return Ok(0);
        }
        self.insert_without_prune(key, value, Some(expires_at_unix))
    }

    /// يدرج أو يحدّث سجلًا دائمًا لا ينتهي بمرور الزمن (`expires_at_unix = None`).
    ///
    /// لا يُضاف السجل الدائم إلى كومة الانتهاء ولا يُزال عبر [`Self::prune_expired`].
    pub fn insert_permanent(&mut self, key: K, value: V) -> Result<u64, CapacityExceeded> {
        self.insert_without_prune(key, value, None)
    }

    /// يحدّث وقت انتهاء سجل قائم في مكانه بفحص واحد ودون استنساخ المفتاح، ويُرجع رقم الجيل الجديد.
    pub fn update_expiry<Q>(&mut self, key: &Q, new_expires_at: Option<u64>) -> Option<u64>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let idx = self.find_slot(key)?;
        self.next_generation = self.next_generation.wrapping_add(1);
        let generation = self.next_generation;
        let rec = self.slots.get_mut(idx)?;
        rec.expires_at_unix = new_expires_at;
        rec.generation = generation;
        if let Some(exp) = new_expires_at {
            self.expiry_queue.push(Reverse(ExpiryEntry {
                expires_at_unix: exp,
                generation,
                slot: idx,
            }));
            self.compact_expiry_queue_if_needed();
        }
        self.pop_stale_heap_top();
        Some(generation)
    }

    /// يزيل المفتاح من الخريطة فورًا مع الحفاظ على ثابت بقاء قمة كومة الانتهاء حيّة.
    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let hash = hash_key(&self.hasher, key);
        let slots = &self.slots;
        let occ = self
            .index
            .find_entry(hash, |&idx| {
                slots.get(idx).is_some_and(|r| r.key.borrow() == key)
            })
            .ok()?;
        let (idx, _) = occ.remove();
        let rec = swap_remove_slot(
            &mut self.index,
            &self.hasher,
            &mut self.slots,
            &mut self.expiry_queue,
            self.max_entries,
            idx,
        );
        self.pop_stale_heap_top();
        Some(rec.value)
    }

    /// يزيل المفتاح من الخريطة فورًا ويعيد قيمته فقط إذا كانت حية عند اللحظة `now_unix`
    /// (دائمة أو `expires_at_unix > now_unix`) مع الحفاظ على ثابت بقاء قمة الكومة حيّة.
    pub fn remove_live<Q>(&mut self, key: &Q, now_unix: u64) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let hash = hash_key(&self.hasher, key);
        let slots = &self.slots;
        let occ = self
            .index
            .find_entry(hash, |&idx| {
                slots.get(idx).is_some_and(|r| r.key.borrow() == key)
            })
            .ok()?;
        let (idx, _) = occ.remove();
        let rec = swap_remove_slot(
            &mut self.index,
            &self.hasher,
            &mut self.slots,
            &mut self.expiry_queue,
            self.max_entries,
            idx,
        );
        self.pop_stale_heap_top();
        match rec.expires_at_unix {
            None => Some(rec.value),
            Some(exp) if exp > now_unix => Some(rec.value),
            Some(_) => None,
        }
    }

    /// يحتفظ فقط بالسجلات التي يحقق فيها المفتاح والقيمة الشرط `f(&K, &mut V) -> bool`،
    /// مع الحفاظ على ثابت بقاء قمة كومة الانتهاء حيّة وضغط الكومة عند الحاجة.
    ///
    /// آمن ضد الهلع (`panic-safe`): إذا هلع الشرط `f` بعد حذف سجل أو أكثر، يعيد [`RepairExpiryGuard`]
    /// إصلاح قمة الكومة وضغطها أثناء فك المكدس.
    pub fn retain<F>(&mut self, mut f: F)
    where
        F: FnMut(&K, &mut V) -> bool,
    {
        let guard =
            RepairExpiryGuard::new(&mut self.slots, &mut self.expiry_queue, self.max_entries);
        let mut i = 0;
        while i < guard.slots.len() {
            let keep = {
                let Some(rec) = guard.slots.get_mut(i) else {
                    break;
                };
                f(&rec.key, &mut rec.value)
            };
            if keep {
                i += 1;
            } else {
                remove_index_entry_in(&mut self.index, &self.hasher, guard.slots, i);
                let _ = swap_remove_slot(
                    &mut self.index,
                    &self.hasher,
                    guard.slots,
                    guard.expiry_queue,
                    self.max_entries,
                    i,
                );
            }
        }
    }

    /// يُخلي السجل المؤقت الحيّ الأقرب انتهاءً (لا يُخلي السجلات الدائمة أبدًا)،
    /// ويعيد `true` إذا أُخلي سجل بالفعل مع الحفاظ على ثابت قمة الكومة الحيّة.
    pub fn evict_one_soonest(&mut self) -> bool {
        while let Some(Reverse(candidate)) = self.expiry_queue.pop() {
            if is_live_slot_expiry(&self.slots, &candidate) {
                self.remove_index_entry(candidate.slot);
                let _ = swap_remove_slot(
                    &mut self.index,
                    &self.hasher,
                    &mut self.slots,
                    &mut self.expiry_queue,
                    self.max_entries,
                    candidate.slot,
                );
                self.pop_stale_heap_top();
                return true;
            }
        }
        false
    }

    /// يُخلي السجل المؤقت الحيّ الأقرب انتهاءً الذي يطابق `predicate` (لا يُخلي السجلات الدائمة أبدًا)،
    /// ويعيد `true` إذا أُخلي سجل بالفعل مع الحفاظ على ثابت قمة الكومة الحيّة.
    ///
    /// آمن ضد الهلع (`panic-safe`): إذا هلع `predicate` بعد سحب سجل أو أكثر من الكومة،
    /// يعيد [`RestoreHeapGuard`] المدخل قيد الفحص وجميع المدخلات المؤجَّلة إلى `expiry_queue`
    /// أثناء فك المكدس لمنع أي خانات يتيمة (`zombie slots`).
    #[cfg(test)]
    pub(crate) fn evict_soonest_matching<F>(&mut self, mut predicate: F) -> bool
    where
        F: FnMut(&V) -> bool,
    {
        let mut evicted = false;

        {
            let mut guard = RestoreHeapGuard::new(&mut self.expiry_queue);

            while let Some(Reverse(candidate)) = guard.expiry_queue.pop() {
                let Some(rec) = self.slots.get(candidate.slot) else {
                    continue;
                };
                if rec.generation != candidate.generation
                    || rec.expires_at_unix != Some(candidate.expires_at_unix)
                {
                    continue;
                }
                guard.in_flight = Some(Reverse(candidate));
                if predicate(&rec.value) {
                    guard.in_flight = None;
                    remove_index_entry_in(
                        &mut self.index,
                        &self.hasher,
                        &self.slots,
                        candidate.slot,
                    );
                    let _ = swap_remove_slot(
                        &mut self.index,
                        &self.hasher,
                        &mut self.slots,
                        guard.expiry_queue,
                        self.max_entries,
                        candidate.slot,
                    );
                    evicted = true;
                    break;
                }
                if let Some(entry) = guard.in_flight.take() {
                    guard.deferred.push(entry);
                }
            }
        }

        self.pop_stale_heap_top();
        evicted
    }

    pub(crate) fn insert_without_prune(
        &mut self,
        key: K,
        value: V,
        expires_at_unix: Option<u64>,
    ) -> Result<u64, CapacityExceeded> {
        let current_len = self.slots.len();
        let hash = hash_key(&self.hasher, &key);
        let existing = self
            .index
            .find(hash, |&idx| {
                self.slots.get(idx).is_some_and(|r| r.key == key)
            })
            .copied();

        let (slot_idx, generation) = if let Some(idx) = existing {
            self.next_generation = self.next_generation.wrapping_add(1);
            let generation = self.next_generation;
            if let Some(rec) = self.slots.get_mut(idx) {
                rec.value = value;
                rec.expires_at_unix = expires_at_unix;
                rec.generation = generation;
            }
            (idx, generation)
        } else if current_len < self.max_entries {
            self.next_generation = self.next_generation.wrapping_add(1);
            let generation = self.next_generation;
            let idx = self.slots.len();
            self.slots.push(StoredEntry {
                key,
                value,
                expires_at_unix,
                generation,
            });
            let slots = &self.slots;
            let hasher = &self.hasher;
            self.index.insert_unique(hash, idx, |&s| {
                slots.get(s).map_or(0, |r| hash_key(hasher, &r.key))
            });
            (idx, generation)
        } else {
            match self.overflow_policy {
                OverflowPolicy::RejectOnFull => return Err(CapacityExceeded),
                OverflowPolicy::EvictSoonest => {
                    if self.max_entries == 0 {
                        return Err(CapacityExceeded);
                    }
                    let Some(idx) = pop_soonest_live_slot_in(&self.slots, &mut self.expiry_queue)
                    else {
                        return Err(CapacityExceeded);
                    };
                    // Overwrite the evicted slot in place so no other slot index shifts and
                    // `expiry_queue` incurs zero extra pushes or reallocations.
                    self.remove_index_entry(idx);
                    self.next_generation = self.next_generation.wrapping_add(1);
                    let generation = self.next_generation;
                    if let Some(slot) = self.slots.get_mut(idx) {
                        *slot = StoredEntry {
                            key,
                            value,
                            expires_at_unix,
                            generation,
                        };
                    }
                    let slots = &self.slots;
                    let hasher = &self.hasher;
                    self.index.insert_unique(hash, idx, |&s| {
                        slots.get(s).map_or(0, |r| hash_key(hasher, &r.key))
                    });
                    (idx, generation)
                }
            }
        };

        if let Some(exp) = expires_at_unix {
            self.expiry_queue.push(Reverse(ExpiryEntry {
                expires_at_unix: exp,
                generation,
                slot: slot_idx,
            }));
            self.compact_expiry_queue_if_needed();
        }
        self.pop_stale_heap_top();
        Ok(generation)
    }
}
