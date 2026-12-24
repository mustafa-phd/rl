//! محرّك فحص مخطط انتشار المقاطع (`Fragment Spreads`) المشترك والصفرِيّ النسخ بين `document` و`tree`
//! بزمن خطي `O(V + E)` على مكدس صريح [`HybridStack`] يكشف الدورات (`CyclicFragment`) وقنابل
//! المقاطع الماسية (`FragmentExpansionExceeded`) دون تخصيصات `HashMap<String, Vec<String>>`.

use std::borrow::Borrow;
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, Hash};

use crate::policy::GraphQlGuardError;
use crate::stack::HybridStack;

/// المحرّك التكراري الداخلي العامّ على شرائح `&'a str` المستعارة باستخدام [`HybridStack`].
pub(crate) fn validate_fragment_graph_with<'a, I, N, NI>(
    roots: I,
    mut neighbors: N,
    max_expanded_nodes: usize,
) -> Result<usize, GraphQlGuardError>
where
    I: IntoIterator<Item = &'a str>,
    N: FnMut(&'a str) -> Option<NI>,
    NI: DoubleEndedIterator<Item = &'a str>,
{
    enum Frame<'a> {
        Enter(&'a str),
        Exit(&'a str),
    }

    let mut visiting: HashSet<&'a str> = HashSet::new();
    let mut memo: HashMap<&'a str, usize> = HashMap::new();
    let mut stack: HybridStack<Frame<'a>, 32> = HybridStack::new();
    let mut max_seen = 0usize;

    for root in roots {
        if let Some(&cached) = memo.get(root) {
            max_seen = max_seen.max(cached);
            continue;
        }

        stack.push(Frame::Enter(root));
        while let Some(frame) = stack.pop() {
            match frame {
                Frame::Enter(node) => {
                    if memo.contains_key(node) {
                        continue;
                    }
                    if !visiting.insert(node) {
                        return Err(GraphQlGuardError::CyclicFragment(node.to_string()));
                    }
                    stack.push(Frame::Exit(node));
                    if let Some(targets) = neighbors(node) {
                        for next in targets.rev() {
                            if !memo.contains_key(next) {
                                stack.push(Frame::Enter(next));
                            }
                        }
                    }
                }
                Frame::Exit(node) => {
                    visiting.remove(node);
                    let mut expanded = 1usize;
                    if let Some(targets) = neighbors(node) {
                        for next in targets {
                            if let Some(&child_expanded) = memo.get(next) {
                                expanded = expanded.saturating_add(child_expanded);
                                if expanded > max_expanded_nodes {
                                    return Err(GraphQlGuardError::FragmentExpansionExceeded {
                                        expanded,
                                        max: max_expanded_nodes,
                                    });
                                }
                            }
                        }
                    }
                    if expanded > max_expanded_nodes {
                        return Err(GraphQlGuardError::FragmentExpansionExceeded {
                            expanded,
                            max: max_expanded_nodes,
                        });
                    }
                    memo.insert(node, expanded);
                }
            }
        }

        if let Some(&count) = memo.get(root) {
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
/// يقبل خرائط مستعارة بصفر نسخ مثل `&HashMap<&str, &[&str]>` و`&HashMap<&str, Vec<&str>>`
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
    validate_fragment_graph_with(
        graph.keys().map(Borrow::borrow),
        |node| {
            graph
                .get(node)
                .map(|targets| targets.as_ref().iter().map(AsRef::as_ref))
        },
        max_expanded_nodes,
    )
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
