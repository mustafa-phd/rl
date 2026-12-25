//! محرّك فحص مخطط انتشار المقاطع (`Fragment Spreads`) الصفرِيّ النسخ والتكراري على [`HybridStack`]
//! بزمن خطي `O(V + E)` يكشف الدورات (`CyclicFragment`) وقنابل المقاطع الماسية
//! (`FragmentExpansionExceeded`) بصفر تخصيصات كومة للمخططات الصغيرة (`<= 32` مقطعًا) وبجدول حالة
//! موحّد مسبق السعة للمخططات الضخمة.

use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::{BuildHasher, Hash};

use crate::policy::{GraphQlGuardError, InlineLabel};
use crate::stack::HybridStack;

/// عدد المقاطع الأقصى للمسار السريع المضمَّن بالكامل على المكدس بصفر تخصيصات كومة.
const INLINE_GRAPH_NODES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NodeState {
    Unvisited,
    Visiting,
    Visited(usize),
}

#[inline]
fn find_node_index(names: &[&str], target: &str) -> Option<usize> {
    names.iter().position(|&name| name == target)
}

/// المسار السريع المضمَّن بالكامل على المكدس للمخططات الصغيرة (`<= 32` مقطعًا):
/// صفر تخصيصات كومة عبر جدول أسماء وحالات ثلاثية مضمَّن على المكدس ومكدس [`HybridStack`].
fn validate_fragment_graph_inline<K, V, T, S>(
    graph: &HashMap<K, V, S>,
    max_expanded_nodes: usize,
) -> Result<usize, GraphQlGuardError>
where
    K: Borrow<str> + Eq + Hash,
    V: AsRef<[T]>,
    T: AsRef<str>,
    S: BuildHasher,
{
    enum Frame {
        Enter(usize),
        Exit(usize),
    }

    let mut names = [""; INLINE_GRAPH_NODES];
    let mut n = 0usize;
    for key in graph.keys() {
        names[n] = key.borrow();
        n += 1;
    }
    let names = &names[..n];

    let mut states = [NodeState::Unvisited; INLINE_GRAPH_NODES];
    let mut stack: HybridStack<Frame, 32> = HybridStack::new();
    let mut max_seen = 0usize;

    for root_idx in 0..n {
        if let NodeState::Visited(cached) = states[root_idx] {
            max_seen = max_seen.max(cached);
            continue;
        }

        stack.push(Frame::Enter(root_idx));
        while let Some(frame) = stack.pop() {
            match frame {
                Frame::Enter(idx) => match states[idx] {
                    NodeState::Visited(_) => continue,
                    NodeState::Visiting => {
                        return Err(GraphQlGuardError::CyclicFragment(
                            InlineLabel::from_str_trunc(names[idx]),
                        ));
                    }
                    NodeState::Unvisited => {
                        states[idx] = NodeState::Visiting;
                        stack.push(Frame::Exit(idx));
                        if let Some(targets) = graph.get(names[idx]) {
                            for next in targets.as_ref().iter().rev() {
                                if let Some(child_idx) = find_node_index(names, next.as_ref()) {
                                    match states[child_idx] {
                                        NodeState::Visiting => {
                                            return Err(GraphQlGuardError::CyclicFragment(
                                                InlineLabel::from_str_trunc(names[child_idx]),
                                            ));
                                        }
                                        NodeState::Unvisited => {
                                            stack.push(Frame::Enter(child_idx));
                                        }
                                        NodeState::Visited(_) => {}
                                    }
                                }
                            }
                        }
                    }
                },
                Frame::Exit(idx) => {
                    let mut expanded = 1usize;
                    if let Some(targets) = graph.get(names[idx]) {
                        for next in targets.as_ref() {
                            let child_expanded = match find_node_index(names, next.as_ref()) {
                                Some(child_idx) => match states[child_idx] {
                                    NodeState::Visited(c) => c,
                                    _ => 1,
                                },
                                None => 1,
                            };
                            expanded = expanded.saturating_add(child_expanded);
                            if expanded > max_expanded_nodes {
                                return Err(GraphQlGuardError::FragmentExpansionExceeded {
                                    expanded,
                                    max: max_expanded_nodes,
                                });
                            }
                        }
                    }
                    if expanded > max_expanded_nodes {
                        return Err(GraphQlGuardError::FragmentExpansionExceeded {
                            expanded,
                            max: max_expanded_nodes,
                        });
                    }
                    states[idx] = NodeState::Visited(expanded);
                }
            }
        }

        if let NodeState::Visited(count) = states[root_idx] {
            max_seen = max_seen.max(count);
        }
    }

    Ok(max_seen)
}

/// المسار المسبق السعة للمخططات الكبيرة (`> 32` مقطعًا) بجدول حالة ثلاثي واحد فقط
/// (`HashMap<&str, NodeState>` مسبق السعة بـ `graph.len()`) دون جدول `visiting` منفصل.
fn validate_fragment_graph_large<K, V, T, S>(
    graph: &HashMap<K, V, S>,
    max_expanded_nodes: usize,
) -> Result<usize, GraphQlGuardError>
where
    K: Borrow<str> + Eq + Hash,
    V: AsRef<[T]>,
    T: AsRef<str>,
    S: BuildHasher,
{
    enum Frame<'a> {
        Enter(&'a str),
        Exit(&'a str),
    }

    let mut states: HashMap<&str, NodeState> = HashMap::with_capacity(graph.len());
    let mut stack: HybridStack<Frame<'_>, 32> = HybridStack::new();
    let mut max_seen = 0usize;

    for root_key in graph.keys() {
        let root = root_key.borrow();
        if let Some(&NodeState::Visited(cached)) = states.get(root) {
            max_seen = max_seen.max(cached);
            continue;
        }

        stack.push(Frame::Enter(root));
        while let Some(frame) = stack.pop() {
            match frame {
                Frame::Enter(node) => match states.get(node).copied() {
                    Some(NodeState::Visited(_)) => continue,
                    Some(NodeState::Visiting) => {
                        return Err(GraphQlGuardError::CyclicFragment(
                            InlineLabel::from_str_trunc(node),
                        ));
                    }
                    Some(NodeState::Unvisited) | None => {
                        states.insert(node, NodeState::Visiting);
                        stack.push(Frame::Exit(node));
                        if let Some(targets) = graph.get(node) {
                            for next in targets.as_ref().iter().rev() {
                                let next_name = next.as_ref();
                                if !graph.contains_key(next_name) {
                                    continue;
                                }
                                match states.get(next_name).copied() {
                                    Some(NodeState::Visiting) => {
                                        return Err(GraphQlGuardError::CyclicFragment(
                                            InlineLabel::from_str_trunc(next_name),
                                        ));
                                    }
                                    Some(NodeState::Visited(_)) => {}
                                    Some(NodeState::Unvisited) | None => {
                                        stack.push(Frame::Enter(next_name));
                                    }
                                }
                            }
                        }
                    }
                },
                Frame::Exit(node) => {
                    let mut expanded = 1usize;
                    if let Some(targets) = graph.get(node) {
                        for next in targets.as_ref() {
                            let child_expanded = match states.get(next.as_ref()).copied() {
                                Some(NodeState::Visited(c)) => c,
                                _ => 1,
                            };
                            expanded = expanded.saturating_add(child_expanded);
                            if expanded > max_expanded_nodes {
                                return Err(GraphQlGuardError::FragmentExpansionExceeded {
                                    expanded,
                                    max: max_expanded_nodes,
                                });
                            }
                        }
                    }
                    if expanded > max_expanded_nodes {
                        return Err(GraphQlGuardError::FragmentExpansionExceeded {
                            expanded,
                            max: max_expanded_nodes,
                        });
                    }
                    states.insert(node, NodeState::Visited(expanded));
                }
            }
        }

        if let Some(&NodeState::Visited(count)) = states.get(root) {
            max_seen = max_seen.max(count);
        }
    }

    Ok(max_seen)
}

/// يفحص مخطط انتشار المقاطع (`Fragment Spreads`) ضد الدورات (`CyclicFragment`)
/// وضد قنابل المقاطع الماسية اللا دائرية (`FragmentExpansionExceeded`) بزمن خطي `O(V + E)`
/// عبر مكدس عمل صريح ([`HybridStack`]) مع التخزين المؤقت (`memoization`) والجمع المُشبَع
/// (`saturating_add`)، دون أي استدعاء عودي يهدّد بتجاوز مكدس الخيط (`Stack Overflow`).
///
/// يعمل بصفر تخصيصات كومة للمخططات الصغيرة (`<= 32` مقطعًا) وبجدول حالة ثلاثي موحّد مسبق السعة
/// للمخططات الأكبر، ويقبل خرائط مستعارة بصفر نسخ مثل `&HashMap<&str, &[&str]>` و`&HashMap<&str, Vec<&str>>`
/// بالإضافة إلى الخرائط المملوكة `&HashMap<String, Vec<String>>`.
pub fn validate_fragment_graph<K, V, T, S>(
    graph: &HashMap<K, V, S>,
    max_expanded_nodes: usize,
) -> Result<usize, GraphQlGuardError>
where
    K: Borrow<str> + Eq + Hash,
    V: AsRef<[T]>,
    T: AsRef<str>,
    S: BuildHasher,
{
    if graph.is_empty() {
        return Ok(0);
    }
    if graph.len() <= INLINE_GRAPH_NODES {
        validate_fragment_graph_inline(graph, max_expanded_nodes)
    } else {
        validate_fragment_graph_large(graph, max_expanded_nodes)
    }
}

/// يكشف الدورات في مخطط انتشار المقاطع (`Fragment Spreads`) عبر DFS تكراري بثلاث حالات
/// على مكدس عمل صريح (آمن ضد تجاوز المكدس حتى مع سلاسل خطية عميقة، ويقبل خرائط مستعارة `&str`).
pub fn detect_cyclic_fragments<K, V, T, S>(
    graph: &HashMap<K, V, S>,
) -> Result<(), GraphQlGuardError>
where
    K: Borrow<str> + Eq + Hash,
    V: AsRef<[T]>,
    T: AsRef<str>,
    S: BuildHasher,
{
    validate_fragment_graph(graph, usize::MAX).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn borrowed_str_graphs_detect_cycles_and_diamond_bombs_without_owned_strings() {
        let cyclic: HashMap<&str, &[&str]> =
            HashMap::from([("FragA", &["FragB"][..]), ("FragB", &["FragA"][..])]);
        assert!(matches!(
            detect_cyclic_fragments(&cyclic),
            Err(GraphQlGuardError::CyclicFragment(_))
        ));

        let names: Vec<String> = (1..=21).map(|i| format!("F{i}")).collect();
        let mut diamond_20: HashMap<&str, Vec<&str>> = HashMap::with_capacity(21);
        for level in 0..20 {
            let next = names[level + 1].as_str();
            diamond_20.insert(names[level].as_str(), vec![next, next]);
        }
        diamond_20.insert(names[20].as_str(), vec![]);
        assert!(matches!(
            validate_fragment_graph(&diamond_20, 1_000),
            Err(GraphQlGuardError::FragmentExpansionExceeded {
                expanded,
                max: 1_000
            }) if expanded > 1_000
        ));
    }

    #[test]
    fn deep_linear_fragment_chain_is_stack_safe_on_small_thread_stack() {
        let handle = std::thread::Builder::new()
            .name("graphql-deep-chain-stack-test".into())
            .stack_size(512 * 1024)
            .spawn(|| {
                const CHAIN_LEN: usize = 20_000;
                let names: Vec<String> = (0..CHAIN_LEN).map(|i| format!("F{i}")).collect();
                let mut chain: HashMap<&str, Vec<&str>> = HashMap::with_capacity(CHAIN_LEN);
                for i in 0..CHAIN_LEN {
                    let next = if i + 1 < CHAIN_LEN {
                        vec![names[i + 1].as_str()]
                    } else {
                        vec![]
                    };
                    chain.insert(names[i].as_str(), next);
                }

                assert_eq!(detect_cyclic_fragments(&chain), Ok(()));
                assert_eq!(
                    validate_fragment_graph(&chain, 1_000),
                    Err(GraphQlGuardError::FragmentExpansionExceeded {
                        expanded: 1_001,
                        max: 1_000,
                    })
                );

                chain.insert(names[CHAIN_LEN - 1].as_str(), vec![names[0].as_str()]);
                assert!(matches!(
                    detect_cyclic_fragments(&chain),
                    Err(GraphQlGuardError::CyclicFragment(_))
                ));
            })
            .expect("failed to spawn constrained-stack test thread");

        handle
            .join()
            .expect("deep linear fragment chain overflowed or panicked on 512 KiB stack");
    }
}
