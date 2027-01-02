//! محرّك فحص مخطط انتشار المقاطع (`Fragment Spreads`) الصفرِيّ النسخ والتكراري على [`HybridStack`]
//! بزمن خطي `O(V + E)` يكشف الدورات (`CyclicFragment`) وقنابل المقاطع الماسية
//! (`FragmentExpansionExceeded`) بصفر تخصيصات كومة للمخططات الصغيرة (`<= 32` مقطعًا) وبجدول حالة
//! موحّد مسبق السعة للمخططات الضخمة.

use std::borrow::Borrow;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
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
    let mut edges: [&[T]; INLINE_GRAPH_NODES] = [&[]; INLINE_GRAPH_NODES];
    let mut n = 0usize;
    for (key, targets) in graph {
        let (Some(name_slot), Some(edge_slot)) = (names.get_mut(n), edges.get_mut(n)) else {
            break;
        };
        *name_slot = key.borrow();
        *edge_slot = targets.as_ref();
        n += 1;
    }
    let names = names.get(..n).unwrap_or(&names);
    let edges = edges.get(..n).unwrap_or(&edges);

    let mut states = [NodeState::Unvisited; INLINE_GRAPH_NODES];
    let mut stack: HybridStack<Frame, 32> = HybridStack::new();
    let mut max_seen = 0usize;

    for root_idx in 0..n {
        if let Some(&NodeState::Visited(cached)) = states.get(root_idx) {
            max_seen = max_seen.max(cached);
            continue;
        }

        stack.push(Frame::Enter(root_idx));
        while let Some(frame) = stack.pop() {
            match frame {
                Frame::Enter(idx) => match states.get(idx).copied() {
                    Some(NodeState::Visited(_)) | None => continue,
                    Some(NodeState::Visiting) => {
                        let name = names.get(idx).copied().unwrap_or("");
                        return Err(GraphQlGuardError::CyclicFragment(
                            InlineLabel::from_str_trunc(name),
                        ));
                    }
                    Some(NodeState::Unvisited) => {
                        if let Some(slot) = states.get_mut(idx) {
                            *slot = NodeState::Visiting;
                        }
                        stack.push(Frame::Exit(idx));
                        if let Some(node_edges) = edges.get(idx) {
                            for next in node_edges.iter().rev() {
                                if let Some(child_idx) = find_node_index(names, next.as_ref()) {
                                    match states.get(child_idx).copied() {
                                        Some(NodeState::Visiting) => {
                                            let child_name =
                                                names.get(child_idx).copied().unwrap_or("");
                                            return Err(GraphQlGuardError::CyclicFragment(
                                                InlineLabel::from_str_trunc(child_name),
                                            ));
                                        }
                                        Some(NodeState::Unvisited) => {
                                            stack.push(Frame::Enter(child_idx));
                                        }
                                        Some(NodeState::Visited(_)) | None => {}
                                    }
                                }
                            }
                        }
                    }
                },
                Frame::Exit(idx) => {
                    let mut expanded = 1usize;
                    if let Some(node_edges) = edges.get(idx) {
                        for next in *node_edges {
                            let child_expanded = match find_node_index(names, next.as_ref()) {
                                Some(child_idx) => match states.get(child_idx).copied() {
                                    Some(NodeState::Visited(c)) => c,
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
                    if let Some(slot) = states.get_mut(idx) {
                        *slot = NodeState::Visited(expanded);
                    }
                }
            }
        }

        if let Some(&NodeState::Visited(count)) = states.get(root_idx) {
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
    enum Frame<'a, T> {
        Enter(&'a str, &'a [T]),
        Exit(&'a str, &'a [T]),
    }

    let mut states: HashMap<&str, NodeState> = HashMap::with_capacity(graph.len());
    let mut stack: HybridStack<Frame<'_, T>, 32> = HybridStack::new();
    let mut max_seen = 0usize;

    for (root_key, root_targets) in graph {
        let root = root_key.borrow();
        if let Some(&NodeState::Visited(cached)) = states.get(root) {
            max_seen = max_seen.max(cached);
            continue;
        }

        stack.push(Frame::Enter(root, root_targets.as_ref()));
        while let Some(frame) = stack.pop() {
            match frame {
                Frame::Enter(node, edges) => match states.entry(node) {
                    Entry::Occupied(occ) => match *occ.get() {
                        NodeState::Visited(_) => continue,
                        NodeState::Visiting => {
                            return Err(GraphQlGuardError::CyclicFragment(
                                InlineLabel::from_str_trunc(node),
                            ));
                        }
                        NodeState::Unvisited => {}
                    },
                    Entry::Vacant(vac) => {
                        vac.insert(NodeState::Visiting);
                        stack.push(Frame::Exit(node, edges));
                        for next in edges.iter().rev() {
                            let next_name = next.as_ref();
                            match states.get(next_name).copied() {
                                Some(NodeState::Visiting) => {
                                    return Err(GraphQlGuardError::CyclicFragment(
                                        InlineLabel::from_str_trunc(next_name),
                                    ));
                                }
                                Some(NodeState::Visited(_)) => {}
                                Some(NodeState::Unvisited) | None => {
                                    if let Some(next_targets) = graph.get(next_name) {
                                        stack.push(Frame::Enter(next_name, next_targets.as_ref()));
                                    }
                                }
                            }
                        }
                    }
                },
                Frame::Exit(node, edges) => {
                    let mut expanded = 1usize;
                    for next in edges {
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
#[path = "fragment_graph_tests.rs"]
mod tests;
