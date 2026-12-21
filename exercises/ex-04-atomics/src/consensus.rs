//! # درس 4.6: نصاب الإجماع (`Raft`/`BFT`) واختبار المحاكاة الحتمية (`DST`)
//!
//! - `raft_quorum`: حساب النصاب وأقصى عدد أعطال تعطل (`2f + 1`).
//! - `bft_quorum`: حساب النصاب وأقصى عدد أعطال بيزنطية (`3f + 1`).
//! - `ElectionSafetyTracker`: التحقق من ثابت **Election Safety** (قائد واحد على الأكثر في كل دورة).
//! - `seeded_dst_election_trace`: محاكاة انتخاب حتمية ببذرة ثابتة باستخدام `BTreeMap` و `SplitMix64`
//!   دون `HashMap` أو مصادر عشوائية خارجية.
//!
//! شغّل اختبارات هذه الوحدة:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics consensus::
//! ```

use std::collections::BTreeMap;

/// احسب `(quorum, max_crash_faults)` لعنقود Raft من `_nodes` عقدة.
///
/// - إذا كان `_nodes == 0`، أعد `None`.
/// - وإلا: `quorum = nodes / 2 + 1` و `max_faults = nodes - quorum`، وأعد `Some((quorum, max_faults))`.
pub fn raft_quorum(_nodes: usize) -> Option<(usize, usize)> {
    todo!("أعد None عند 0، وإلا Some((nodes / 2 + 1, nodes - quorum))")
}

/// احسب `(quorum, max_byzantine_faults)` لنظام BFT من `_nodes` عقدة.
///
/// - إذا كان `_nodes < 4`، أعد `None` (لا يمكن تحمّل أي عقدة بيزنطية بأقل من 4 عقد).
/// - وإلا: `f = (nodes - 1) / 3` و `quorum = nodes - f`، وأعد `Some((quorum, f))`.
///   (تتطابق `nodes - f` مع `2 * f + 1` فقط عند `3 * f + 1`، وتضمن أمان تقاطع النصاب
///   `2 * q - n >= f + 1` والحيوية لكل العناقيد غير المضاعفة مثل `n = 5` و `n = 6`.)
pub fn bft_quorum(_nodes: usize) -> Option<(usize, usize)> {
    todo!("أعد None إذا كان nodes < 4، وإلا احسب f = (nodes - 1) / 3 و quorum = nodes - f")
}

/// مولّد أرقام شبه عشوائية حتمي (`SplitMix64`) مخصّص للمحاكاة الحتمية (`DST`).
pub fn next_splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// متعقّب ثابت أمان الانتخاب (**Election Safety**): قائد واحد على الأكثر في كل دورة (`term`).
///
/// يستخدم `BTreeMap` (وليس `HashMap`) للحفاظ على الحتمية الكاملة داخل المحاكي.
#[derive(Debug, Default)]
pub struct ElectionSafetyTracker {
    leaders_by_term: BTreeMap<u64, usize>,
}

impl ElectionSafetyTracker {
    /// أنشئ متعقّبًا فارغًا.
    pub fn new() -> Self {
        Self::default()
    }

    /// أعد معرّف القائد المسجّل للدورة `term` إن وُجد.
    pub fn leader_for(&self, term: u64) -> Option<usize> {
        self.leaders_by_term.get(&term).copied()
    }

    /// سجّل انتخاب `_node_id` قائدًا في الدورة `_term` مع فرض ثابت **Election Safety**.
    ///
    /// - إذا لم يُسجّل قائد بعد لهذه الدورة: خزّن `(_term, _node_id)` وأعد `Ok(())`.
    /// - إذا كان نفس `_node_id` مسجّلًا بالفعل لهذه الدورة: أعد `Ok(())`.
    /// - إذا وُجد قائد مختلف `existing` في نفس الدورة: أعد `Err((existing, _node_id))` (انقسام قيادة!).
    pub fn record_leader(&mut self, _term: u64, _node_id: usize) -> Result<(), (usize, usize)> {
        todo!("تحقق من leaders_by_term لضمان عدم وجود قائدين مختلفين في نفس الدورة")
    }
}

/// محاكاة انتخاب حتمية ببذرة `_seed` عبر `_rounds` دورات لعنقود من `_nodes` عقدة.
///
/// - إذا كان `_nodes < 3` أو `_rounds == 0`، أعد `Vec::new()`.
/// - احسب `quorum = nodes / 2 + 1`، وابدأ `let mut rng = _seed;` و `ElectionSafetyTracker::new()`.
/// - في كل دورة `term` من `1..=(_rounds as u64)`:
///   - تصوّت كل عقدة `0.._nodes` لمرشّح `(next_splitmix64(&mut rng) as usize) % _nodes`
///     مع تجميع الأصوات في `BTreeMap<usize, usize>` (ممنوع `HashMap`).
///   - إذا بلغ أي مرشّح `votes >= quorum`، سجّله في `ElectionSafetyTracker::record_leader`
///     (يجب أن ينجح بـ `Ok(())`) وأضف `(term, winner)` إلى الأثر المُعاد.
/// - أعد متجه `(term, leader_id)` بالترتيب الحتمي.
pub fn seeded_dst_election_trace(_seed: u64, _nodes: usize, _rounds: usize) -> Vec<(u64, usize)> {
    todo!("نفّذ جولات التصويت الحتمية بـ next_splitmix64 و BTreeMap و ElectionSafetyTracker")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn raft_quorum_calculates_majority_and_fault_tolerance() {
        assert_eq!(raft_quorum(0), None);
        assert_eq!(raft_quorum(1), Some((1, 0)));
        assert_eq!(raft_quorum(3), Some((2, 1)));
        assert_eq!(raft_quorum(4), Some((3, 1)));
        assert_eq!(raft_quorum(5), Some((3, 2)));
    }

    #[test]
    fn bft_quorum_requires_four_nodes_and_computes_n_minus_f() {
        assert_eq!(bft_quorum(0), None);
        assert_eq!(bft_quorum(3), None);
        assert_eq!(bft_quorum(4), Some((3, 1)));
        assert_eq!(bft_quorum(5), Some((4, 1)));
        assert_eq!(bft_quorum(6), Some((5, 1)));
        assert_eq!(bft_quorum(7), Some((5, 2)));
        assert_eq!(bft_quorum(10), Some((7, 3)));
    }

    #[test]
    fn election_safety_tracker_rejects_split_brain_in_same_term() {
        let mut tracker = ElectionSafetyTracker::new();
        assert_eq!(tracker.leader_for(1), None);
        assert_eq!(tracker.record_leader(1, 2), Ok(()));
        assert_eq!(tracker.leader_for(1), Some(2));
        // تسجيل نفس القائد مجددًا في نفس الدورة مقبول
        assert_eq!(tracker.record_leader(1, 2), Ok(()));
        // قائد مختلف في نفس الدورة ينتهك Election Safety
        assert_eq!(tracker.record_leader(1, 4), Err((2, 4)));
        assert_eq!(tracker.leader_for(1), Some(2));
        // دورة جديدة تسمح بقائد مختلف
        assert_eq!(tracker.record_leader(2, 4), Ok(()));
        assert_eq!(tracker.leader_for(2), Some(4));
    }

    #[test]
    fn seeded_dst_election_trace_is_deterministic_and_preserves_election_safety() {
        assert!(seeded_dst_election_trace(7, 2, 10).is_empty());
        assert!(seeded_dst_election_trace(7, 5, 0).is_empty());

        let first = seeded_dst_election_trace(2026, 3, 16);
        let second = seeded_dst_election_trace(2026, 3, 16);
        assert_eq!(first, second, "نفس البذرة يجب أن تنتج نفس الأثر بتًّا لبت");
        assert!(
            first.len() > 1,
            "يجب أن ينجح أكثر من انتخاب واحد عبر 16 دورة لـ 3 عقد"
        );

        let mut seen_terms = BTreeSet::new();
        for &(term, leader) in &first {
            assert!(
                (1..=16).contains(&term),
                "رقم الدورة {term} يجب أن يكون ضمن النطاق 1..=16"
            );
            assert!(leader < 3);
            assert!(seen_terms.insert(term), "لا يجوز وجود قائدين في نفس الدورة");
        }

        let mut expected = Vec::new();
        let mut rng = 2026_u64;
        let quorum = 3 / 2 + 1;
        for term in 1..=16_u64 {
            let mut counts = BTreeMap::new();
            for _ in 0..3 {
                let candidate = (next_splitmix64(&mut rng) as usize) % 3;
                *counts.entry(candidate).or_insert(0_usize) += 1;
            }
            if let Some((&winner, _)) = counts.iter().find(|&(_, &votes)| votes >= quorum) {
                expected.push((term, winner));
            }
        }
        assert_eq!(
            first, expected,
            "الأثر الناتج يجب أن يطابق بالضبط خوارزمية next_splitmix64 ونصاب BTreeMap"
        );

        let distinct_traces: BTreeSet<Vec<(u64, usize)>> = (1..=8)
            .map(|seed| seeded_dst_election_trace(seed, 3, 12))
            .collect();
        assert!(
            distinct_traces.len() > 1,
            "البذور المختلفة يجب أن تستكشف مسارات مختلفة"
        );
    }
}
