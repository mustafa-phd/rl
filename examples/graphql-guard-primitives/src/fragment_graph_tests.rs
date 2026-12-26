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
