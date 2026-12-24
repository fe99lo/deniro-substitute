//! Rendezvous (highest-random-weight) shard placement.
//!
//! A coordinator-free placement scheme: every participant can independently
//! compute `score = BLAKE3(key || node)` and agree on the top-N nodes for a
//! shard. Adding or removing a node only moves 1/(N+1) of the keyspace —
//! the property that lets the mesh grow from one laptop to thousands of
//! nodes without a metadata server.

use blake3::Hasher;

fn weight(node: &str, key: &str) -> u64 {
    let mut h = Hasher::new();
    h.update(key.as_bytes());
    h.update(b"::");
    h.update(node.as_bytes());
    let d = h.finalize();
    u64::from_be_bytes(d.as_bytes()[0..8].try_into().unwrap())
}

/// Return up to `n` nodes for `key`, highest weight first. Distinct nodes
/// when the fleet is large enough; otherwise repeats (so a single-node
/// fleet still accepts every shard).
pub fn pick(nodes: &[String], key: &str, n: usize) -> Vec<String> {
    if nodes.is_empty() || n == 0 {
        return Vec::new();
    }
    let mut scored: Vec<(u64, &String)> = nodes.iter().map(|nd| (weight(nd, key), nd)).collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0));
    let mut out = Vec::with_capacity(n);
    let mut i = 0;
    while out.len() < n {
        let some = scored.is_empty();
        if some {
            break;
        }
        out.push(scored[i % scored.len()].1.clone());
        i += 1;
        if i >= n * 8 && out.len() < n {
            // degenerate guard: never spin forever
            while out.len() < n {
                out.push(scored[0].1.clone());
            }
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fleet() -> Vec<String> {
        vec![
            "node-a".into(),
            "node-b".into(),
            "node-c".into(),
            "node-d".into(),
            "node-e".into(),
        ]
    }

    #[test]
    fn deterministic() {
        let f = fleet();
        let p1 = pick(&f, "object:42/3", 3);
        let p2 = pick(&f, "object:42/3", 3);
        assert_eq!(p1, p2);
        assert_eq!(p1.len(), 3);
    }

    #[test]
    fn spread_across_nodes() {
        let f = fleet();
        let mut used = std::collections::HashSet::new();
        for i in 0..20 {
            for p in pick(&f, &format!("object:{i}"), 2) {
                used.insert(p);
            }
        }
        assert!(used.len() >= 3, "placement should spread, used={used:?}");
    }

    #[test]
    fn minimal_fleet_repeats() {
        let f = vec!["solo".to_string()];
        let p = pick(&f, "anything", 4);
        assert_eq!(p.len(), 4);
        assert!(p.iter().all(|x| x == "solo"));
    }

    #[test]
    fn empty_fleet() {
        assert!(pick(&[], "x", 3).is_empty());
    }
}
