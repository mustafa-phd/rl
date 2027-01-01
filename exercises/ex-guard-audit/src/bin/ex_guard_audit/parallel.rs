//! تقسيم دُفعات الطلبات داخليًا حسب `crate_id` وتنفيذها بالتوازي عبر `std::thread::scope`.

use std::collections::{BTreeMap, HashSet};
use std::thread;

use ex_guard_audit::json_mini::JsonValue;

use super::render::{BatchItemProjection, push_batch_item_json_projected};
use super::{BatchItemOutput, run_batch_slice};

const PARALLEL_SHARD_MIN_REQUESTS: usize = 64;
const MAX_PARALLEL_SHARDS: usize = 4;

fn request_crate_id<'a>(req: &'a JsonValue<'a>) -> Option<&'a str> {
    req.get("crate_id")
        .and_then(JsonValue::as_str)
        .or_else(|| {
            req.get("options")
                .and_then(|o| o.get("crate_id"))
                .and_then(JsonValue::as_str)
        })
        .filter(|s| !s.is_empty())
}

fn request_weight(req: &JsonValue<'_>) -> usize {
    let src_len = req
        .get("source")
        .and_then(JsonValue::as_str)
        .map_or(256, str::len);
    let check_count = req
        .get("checks")
        .and_then(JsonValue::as_array)
        .map_or(1, <[JsonValue<'_>]>::len);
    src_len.max(1).saturating_mul(check_count.max(1))
}

fn shard_indices_by_crate(requests: &[JsonValue<'_>], workers: usize) -> Vec<Vec<usize>> {
    let mut crate_groups: BTreeMap<&str, (usize, Vec<usize>)> = BTreeMap::new();
    let mut loose: Vec<(usize, usize)> = Vec::new();
    for (idx, req) in requests.iter().enumerate() {
        let w = request_weight(req);
        if let Some(cid) = request_crate_id(req) {
            let entry = crate_groups.entry(cid).or_insert_with(|| (0, Vec::new()));
            entry.0 = entry.0.saturating_add(w);
            entry.1.push(idx);
        } else {
            loose.push((w, idx));
        }
    }

    let mut groups: Vec<(usize, usize, Vec<usize>)> = crate_groups
        .into_values()
        .map(|(w, idxs)| (w, idxs.len(), idxs))
        .collect();
    groups.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    loose.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

    let mut shards: Vec<Vec<usize>> = (0..workers).map(|_| Vec::new()).collect();
    let mut loads = vec![0usize; workers];
    for (w, _, idxs) in groups {
        let target = loads
            .iter()
            .enumerate()
            .min_by_key(|&(_, load)| *load)
            .map_or(0, |(i, _)| i);
        shards[target].extend(idxs);
        loads[target] = loads[target].saturating_add(w);
    }
    for (w, idx) in loose {
        let target = loads
            .iter()
            .enumerate()
            .min_by_key(|&(_, load)| *load)
            .map_or(0, |(i, _)| i);
        shards[target].push(idx);
        loads[target] = loads[target].saturating_add(w);
    }
    shards.into_iter().filter(|s| !s.is_empty()).collect()
}

pub(super) fn should_run_parallel(request_count: usize) -> usize {
    if request_count < PARALLEL_SHARD_MIN_REQUESTS {
        return 1;
    }
    thread::available_parallelism()
        .map(|n| n.get().min(MAX_PARALLEL_SHARDS))
        .unwrap_or(1)
}

pub(super) fn run_parallel_shards(
    requests: &[JsonValue<'_>],
    workers: usize,
) -> Result<Vec<String>, String> {
    let shards = shard_indices_by_crate(requests, workers);
    if shards.len() <= 1 {
        let all_indices: Vec<usize> = (0..requests.len()).collect();
        let (items, drills) = run_batch_slice(requests, &all_indices)?;
        let mut out: Vec<String> = items.into_iter().map(|(_, s)| s).collect();
        out.extend(drills.into_iter().map(|(_, s)| s));
        return Ok(out);
    }

    let shard_results: Vec<Result<super::ShardRenderedOutput, String>> = thread::scope(|scope| {
        let handles: Vec<_> = shards
            .iter()
            .map(|idxs| scope.spawn(move || run_batch_slice(requests, idxs)))
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err("parallel audit worker panicked".to_owned()))
            })
            .collect()
    });

    let mut indexed_items: Vec<(usize, String)> = Vec::with_capacity(requests.len());
    let mut seen_drills: HashSet<String> = HashSet::new();
    let mut drill_jsons: Vec<String> = Vec::new();
    for res in shard_results {
        let (items, drills) = res?;
        indexed_items.extend(items);
        for (canon, json_str) in drills {
            if seen_drills.insert(canon) {
                drill_jsons.push(json_str);
            }
        }
    }
    indexed_items.sort_by_key(|(idx, _)| *idx);
    let mut rendered: Vec<String> = indexed_items.into_iter().map(|(_, s)| s).collect();
    rendered.extend(drill_jsons);
    Ok(rendered)
}

pub(super) fn render_single_item(item: &BatchItemOutput<'_>, proj: BatchItemProjection) -> String {
    let mut buf = String::new();
    push_batch_item_json_projected(&mut buf, item, proj);
    buf
}
