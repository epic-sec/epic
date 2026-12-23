use crate::cfg::ControlFlowGraph;
use std::collections::{HashMap, HashSet, VecDeque};

/// Finds a concrete path of node ids from the CFG's entry to `target_node`
/// that never passes through `avoid_node`.
///
/// This is the witness for a dominance finding: when `avoid_node` (a check)
/// does not dominate `target_node` (a vulnerable write), such a path is
/// guaranteed to exist — that is exactly what non-dominance means. A `None`
/// return means the dominance computation and this search disagree, which is
/// a bug in one of them, not a legitimate "no path" case; callers should
/// surface that loudly rather than silently show no witness.
pub fn find_bypassing_path(
    cfg: &ControlFlowGraph,
    avoid_node: usize,
    target_node: usize,
) -> Option<Vec<usize>> {
    let entry = cfg.entry_node;
    if entry == avoid_node {
        return None;
    }

    // Successors in edge order, so the path found is the one a scan of
    // `cfg.edges` per node would find, without that quadratic scan.
    let mut successors: HashMap<usize, Vec<usize>> = HashMap::new();
    for edge in &cfg.edges {
        successors.entry(edge.from).or_default().push(edge.to);
    }
    let mut came_from: HashMap<usize, usize> = HashMap::new();
    let mut visited: HashSet<usize> = HashSet::new();
    let mut queue: VecDeque<usize> = VecDeque::new();
    visited.insert(entry);
    queue.push_back(entry);

    while let Some(node) = queue.pop_front() {
        if node == target_node {
            let mut path = vec![node];
            let mut cur = node;
            while let Some(&prev) = came_from.get(&cur) {
                path.push(prev);
                cur = prev;
            }
            path.reverse();
            return Some(path);
        }
        for &next in successors.get(&node).map_or(&[][..], Vec::as_slice) {
            if next != avoid_node && visited.insert(next) {
                came_from.insert(next, node);
                queue.push_back(next);
            }
        }
    }
    None
}

#[derive(Debug, Clone)]
pub struct DominanceChecker {
    pub intervals: HashMap<usize, (usize, usize)>,
}

impl DominanceChecker {
    pub fn new(cfg: &ControlFlowGraph) -> Self {
        let mut checker = Self {
            intervals: HashMap::new(),
        };
        checker.compute_dominance(cfg);
        checker
    }

    /// Check if statement/node A dominates statement/node B.
    pub fn dominates(
        &self,
        node_a: usize,
        stmt_a: Option<usize>,
        node_b: usize,
        stmt_b: Option<usize>,
    ) -> bool {
        if node_a == node_b {
            match (stmt_a, stmt_b) {
                (Some(a), Some(b)) => {
                    // Preceding statement index dominates
                    a <= b
                }
                (None, Some(_)) => true,
                (Some(_), None) => false,
                (None, None) => true,
            }
        } else {
            self.dominates_node(node_a, node_b)
        }
    }

    pub fn dominates_node(&self, a: usize, b: usize) -> bool {
        if a == b {
            return true;
        }
        match (self.intervals.get(&a), self.intervals.get(&b)) {
            (Some(&(entry_a, exit_a)), Some(&(entry_b, exit_b))) => {
                entry_a <= entry_b && exit_a >= exit_b
            }
            _ => false,
        }
    }

    /// Fills `intervals`: each node dominated by the entry gets the span
    /// of its visit in a walk of the dominator tree, so that `a` dominates
    /// `b` exactly when `a`'s span encloses `b`'s.
    ///
    /// Immediate dominators come from the Cooper-Harvey-Kennedy algorithm
    /// over a reverse postorder. The version before this kept a full
    /// dominator *set* per node, which is quadratic in memory and worse in
    /// time: a function of a few thousand blocks took minutes, and one of
    /// twenty thousand ran out of memory.
    ///
    /// A node with no predecessor (dead code after a `return`) is treated
    /// as a second way in, as it always was: whatever it flows into is not
    /// dominated by the entry, and gets no interval. A virtual root above
    /// the entry and every such node expresses that.
    fn compute_dominance(&mut self, cfg: &ControlFlowGraph) {
        const UNSET: usize = usize::MAX;
        let entry = cfg.entry_node;
        if cfg.nodes.is_empty() {
            return;
        }
        // Dense indexes in id order; the virtual root is the last one.
        let mut ids: Vec<usize> = cfg.nodes.keys().copied().collect();
        ids.sort_unstable();
        let index: HashMap<usize, usize> = ids.iter().enumerate().map(|(i, &n)| (n, i)).collect();
        let root = ids.len();
        let Some(&entry_ix) = index.get(&entry) else {
            self.intervals.insert(entry, (0, 1));
            return;
        };

        let mut succs: Vec<Vec<usize>> = vec![Vec::new(); root + 1];
        let mut preds: Vec<Vec<usize>> = vec![Vec::new(); root + 1];
        for edge in &cfg.edges {
            let Some(&to) = index.get(&edge.to) else {
                continue;
            };
            // An edge from a node the graph does not hold comes from
            // nowhere known: another way in.
            let from = index.get(&edge.from).copied().unwrap_or(root);
            succs[from].push(to);
            preds[to].push(from);
        }
        // Edges back into the entry do not change what dominates it.
        preds[entry_ix].clear();
        let ways_in: Vec<usize> = (0..root).filter(|&n| preds[n].is_empty()).collect();
        for node in ways_in {
            succs[root].push(node);
            preds[node].push(root);
        }

        // Postorder from the root, without recursion: a straight-line
        // function is a path as long as the function.
        let mut order = vec![UNSET; root + 1];
        let mut postorder = Vec::with_capacity(root + 1);
        let mut seen = vec![false; root + 1];
        let mut stack = vec![(root, 0usize)];
        seen[root] = true;
        while let Some(&mut (node, ref mut next)) = stack.last_mut() {
            if let Some(&child) = succs[node].get(*next) {
                *next += 1;
                if !seen[child] {
                    seen[child] = true;
                    stack.push((child, 0));
                }
            } else {
                order[node] = postorder.len();
                postorder.push(node);
                stack.pop();
            }
        }

        let mut idom = vec![UNSET; root + 1];
        idom[root] = root;
        let mut changed = true;
        while changed {
            changed = false;
            for &node in postorder.iter().rev().skip(1) {
                let mut best = UNSET;
                for &pred in &preds[node] {
                    if idom[pred] == UNSET {
                        continue;
                    }
                    best = if best == UNSET {
                        pred
                    } else {
                        // The nearest common ancestor in the tree so far.
                        let (mut a, mut b) = (pred, best);
                        while a != b {
                            while order[a] < order[b] {
                                a = idom[a];
                            }
                            while order[b] < order[a] {
                                b = idom[b];
                            }
                        }
                        a
                    };
                }
                if best != UNSET && idom[node] != best {
                    idom[node] = best;
                    changed = true;
                }
            }
        }

        let mut children: Vec<Vec<usize>> = vec![Vec::new(); root + 1];
        for (node, &parent) in idom.iter().enumerate().take(root) {
            if parent != UNSET {
                children[parent].push(node);
            }
        }

        // Walk the entry's subtree, numbering each node on the way in and
        // on the way out.
        let mut counter = 0;
        let mut enter = vec![0usize; root];
        let mut stack = vec![(entry_ix, 0usize)];
        enter[entry_ix] = counter;
        counter += 1;
        while let Some(&mut (node, ref mut next)) = stack.last_mut() {
            if let Some(&child) = children[node].get(*next) {
                *next += 1;
                enter[child] = counter;
                counter += 1;
                stack.push((child, 0));
            } else {
                self.intervals.insert(ids[node], (enter[node], counter));
                counter += 1;
                stack.pop();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cfg::{CFGEdge, CFGNode};

    fn graph(nodes: &[usize], edges: &[(usize, usize)], entry: usize) -> ControlFlowGraph {
        ControlFlowGraph {
            nodes: nodes
                .iter()
                .map(|&id| {
                    let node = CFGNode {
                        id,
                        statements: Vec::new(),
                        ir_instructions: Vec::new(),
                    };
                    (id, node)
                })
                .collect(),
            edges: edges
                .iter()
                .map(|&(from, to)| CFGEdge {
                    from,
                    to,
                    condition: None,
                    ir_condition: None,
                    is_early_return: false,
                    line: None,
                })
                .collect(),
            entry_node: entry,
            ..Default::default()
        }
    }

    /// Dominator sets straight from the definition, as the checker kept
    /// them before it was rewritten: a node with no predecessor is a way
    /// in, and everything else is dominated by itself plus whatever
    /// dominates all of its predecessors.
    fn dominator_sets(cfg: &ControlFlowGraph) -> HashMap<usize, HashSet<usize>> {
        let all: HashSet<usize> = cfg.nodes.keys().copied().collect();
        let mut preds: HashMap<usize, Vec<usize>> = HashMap::new();
        for e in &cfg.edges {
            preds.entry(e.to).or_default().push(e.from);
        }
        let mut doms: HashMap<usize, HashSet<usize>> = all
            .iter()
            .map(|&n| {
                let way_in = n == cfg.entry_node || !preds.contains_key(&n);
                (
                    n,
                    if way_in {
                        HashSet::from([n])
                    } else {
                        all.clone()
                    },
                )
            })
            .collect();
        let mut changed = true;
        while changed {
            changed = false;
            for &n in &all {
                if n == cfg.entry_node || !preds.contains_key(&n) {
                    continue;
                }
                let mut new = all.clone();
                for p in &preds[&n] {
                    new = new.intersection(&doms[p]).copied().collect();
                }
                new.insert(n);
                if new != doms[&n] {
                    doms.insert(n, new);
                    changed = true;
                }
            }
        }
        doms
    }

    /// Nodes some way in reaches; the rest sit on a cycle nothing enters,
    /// where the old sets were arbitrary.
    fn live(cfg: &ControlFlowGraph) -> HashSet<usize> {
        let has_pred: HashSet<usize> = cfg.edges.iter().map(|e| e.to).collect();
        let mut seen: HashSet<usize> = cfg
            .nodes
            .keys()
            .copied()
            .filter(|n| *n == cfg.entry_node || !has_pred.contains(n))
            .collect();
        let mut todo: Vec<usize> = seen.iter().copied().collect();
        while let Some(n) = todo.pop() {
            for e in cfg.edges.iter().filter(|e| e.from == n) {
                if seen.insert(e.to) {
                    todo.push(e.to);
                }
            }
        }
        seen
    }

    #[test]
    fn agrees_with_dominator_sets_on_random_graphs() {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut rand = |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % n as u64) as usize
        };
        for round in 0..4000 {
            let n = 1 + rand(9);
            // Ids with gaps, as a real builder leaves them.
            let ids: Vec<usize> = (0..n).map(|i| i * 3 + 1).collect();
            let density = 1 + rand(4);
            let mut edges = Vec::new();
            for &a in &ids {
                for &b in &ids {
                    // Mostly forward edges, some back edges and self loops.
                    let forward = b > a;
                    if rand(10) < if forward { density + 1 } else { density / 2 } {
                        edges.push((a, b));
                    }
                }
            }
            let entry = ids[rand(n)];
            let cfg = graph(&ids, &edges, entry);
            let checker = DominanceChecker::new(&cfg);
            let sets = dominator_sets(&cfg);
            let live = live(&cfg);
            for &a in &ids {
                for &b in &ids {
                    let expected = if live.contains(&b) {
                        a == b || (sets[&b].contains(&a) && sets[&b].contains(&entry))
                    } else {
                        a == b
                    };
                    assert_eq!(
                        checker.dominates_node(a, b),
                        expected,
                        "round {round}: does {a} dominate {b}? entry {entry}, edges {edges:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn dead_code_flowing_into_live_code_breaks_entry_dominance() {
        // 1 -> 2 -> 4, and dead 3 -> 4: the old checker's reading, kept.
        let cfg = graph(&[1, 2, 3, 4], &[(1, 2), (2, 4), (3, 4)], 1);
        let checker = DominanceChecker::new(&cfg);
        assert!(checker.dominates_node(1, 2));
        assert!(!checker.dominates_node(1, 4));
        assert!(!checker.dominates_node(2, 4));
        assert!(!checker.dominates_node(3, 4));
    }

    #[test]
    fn a_very_long_function_is_neither_slow_nor_a_stack_overflow() {
        // 200,000 blocks in a row with a branch around every other one. The
        // set-based version needed n^2 memory for this; a recursive tree
        // walk would need 200,000 frames.
        let n = 200_000;
        let ids: Vec<usize> = (0..n).collect();
        let mut edges: Vec<(usize, usize)> = (0..n - 1).map(|i| (i, i + 1)).collect();
        edges.extend((0..n - 2).step_by(2).map(|i| (i, i + 2)));
        let cfg = graph(&ids, &edges, 0);
        let checker = DominanceChecker::new(&cfg);
        assert!(checker.dominates_node(0, n - 1));
        assert!(checker.dominates_node(2, n - 2));
        assert!(!checker.dominates_node(1, n - 1));
        assert!(!checker.dominates_node(n - 1, 0));
    }
}
