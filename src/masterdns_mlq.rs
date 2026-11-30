use std::collections::HashMap;

pub const PRIORITY_LEVELS: usize = 6;
const DEFAULT_PRIORITY: usize = 3;

struct Node {
    key: u64,
    priority: usize,
    prev: Option<usize>,
    next: Option<usize>,
    alive: bool,
}

#[derive(Default)]
struct Level {
    head: Option<usize>,
    tail: Option<usize>,
    len: usize,
}

/// Bitmask-indexed 6-level priority FIFO queue with O(1) dedup and key removal.
pub struct MlqCore {
    levels: [Level; PRIORITY_LEVELS],
    bitmask: u16,
    nodes: Vec<Node>,
    free_list: Vec<usize>,
    census: HashMap<u64, usize>,
}

impl MlqCore {
    pub fn new(initial_cap: usize) -> Self {
        Self {
            levels: Default::default(),
            bitmask: 0,
            nodes: Vec::with_capacity(initial_cap),
            free_list: Vec::new(),
            census: HashMap::with_capacity(initial_cap),
        }
    }

    pub fn push(&mut self, priority: i32, key: u64) -> bool {
        if self.census.contains_key(&key) {
            return false;
        }
        let p = if priority < 0 || (priority as usize) >= PRIORITY_LEVELS {
            DEFAULT_PRIORITY
        } else {
            priority as usize
        };
        let old_tail = self.levels[p].tail;
        let idx = if let Some(free) = self.free_list.pop() {
            self.nodes[free] = Node {
                key,
                priority: p,
                prev: old_tail,
                next: None,
                alive: true,
            };
            free
        } else {
            let idx = self.nodes.len();
            self.nodes.push(Node {
                key,
                priority: p,
                prev: old_tail,
                next: None,
                alive: true,
            });
            idx
        };
        if let Some(t) = old_tail {
            self.nodes[t].next = Some(idx);
        } else {
            self.levels[p].head = Some(idx);
        }
        self.levels[p].tail = Some(idx);
        self.levels[p].len += 1;
        self.bitmask |= 1u16 << p;
        self.census.insert(key, idx);
        true
    }

    fn unlink(&mut self, idx: usize) -> Option<(u64, usize)> {
        if idx >= self.nodes.len() || !self.nodes[idx].alive {
            return None;
        }
        let p = self.nodes[idx].priority;
        let key = self.nodes[idx].key;
        let prev = self.nodes[idx].prev;
        let next = self.nodes[idx].next;
        if let Some(pr) = prev {
            self.nodes[pr].next = next;
        } else {
            self.levels[p].head = next;
        }
        if let Some(nx) = next {
            self.nodes[nx].prev = prev;
        } else {
            self.levels[p].tail = prev;
        }
        self.nodes[idx].prev = None;
        self.nodes[idx].next = None;
        self.nodes[idx].alive = false;
        self.levels[p].len -= 1;
        if self.levels[p].len == 0 {
            self.bitmask &= !(1u16 << p);
        }
        self.census.remove(&key);
        self.free_list.push(idx);
        Some((key, p))
    }

    pub fn pop(&mut self) -> Option<(u64, usize)> {
        while self.bitmask != 0 {
            let p = self.bitmask.trailing_zeros() as usize;
            if let Some(head) = self.levels[p].head {
                return self.unlink(head);
            }
            self.bitmask &= !(1u16 << p);
        }
        None
    }

    pub fn peek(&self) -> Option<(u64, usize)> {
        let mut mask = self.bitmask;
        while mask != 0 {
            let p = mask.trailing_zeros() as usize;
            if let Some(head) = self.levels[p].head {
                return Some((self.nodes[head].key, p));
            }
            mask &= !(1u16 << p);
        }
        None
    }

    pub fn peek_priority(&self, priority: i32) -> Option<u64> {
        if priority < 0 || (priority as usize) >= PRIORITY_LEVELS {
            return None;
        }
        let p = priority as usize;
        if (self.bitmask & (1u16 << p)) == 0 {
            return None;
        }
        self.levels[p].head.map(|h| self.nodes[h].key)
    }

    pub fn contains(&self, key: u64) -> bool {
        self.census.contains_key(&key)
    }

    pub fn remove_by_key(&mut self, key: u64) -> bool {
        let Some(&idx) = self.census.get(&key) else {
            return false;
        };
        self.unlink(idx).is_some()
    }

    pub fn count(&self, priority: i32) -> usize {
        if priority < 0 || (priority as usize) >= PRIORITY_LEVELS {
            return 0;
        }
        self.levels[priority as usize].len
    }

    pub fn size(&self) -> usize {
        self.census.len()
    }

    pub fn highest_priority(&self) -> i32 {
        if self.bitmask == 0 {
            return -1;
        }
        self.bitmask.trailing_zeros() as i32
    }

    /// Returns all keys in priority order (0..=max_priority) without mutating.
    pub fn keys_up_to(&self, max_priority: i32) -> Vec<u64> {
        let mut out = Vec::new();
        if self.bitmask == 0 || max_priority < 0 {
            return out;
        }
        let max_p = (max_priority as usize).min(PRIORITY_LEVELS - 1);
        let mut mask = self.bitmask;
        while mask != 0 {
            let p = mask.trailing_zeros() as usize;
            if p > max_p {
                break;
            }
            let mut cur = self.levels[p].head;
            while let Some(idx) = cur {
                out.push(self.nodes[idx].key);
                cur = self.nodes[idx].next;
            }
            mask &= !(1u16 << p);
        }
        out
    }

    /// Clears the queue and returns all keys in priority FIFO order for cleanup callbacks.
    pub fn clear(&mut self) -> Vec<u64> {
        let mut out = Vec::with_capacity(self.census.len());
        for p in 0..PRIORITY_LEVELS {
            let mut cur = self.levels[p].head;
            while let Some(idx) = cur {
                out.push(self.nodes[idx].key);
                cur = self.nodes[idx].next;
            }
            self.levels[p] = Level::default();
        }
        self.bitmask = 0;
        self.nodes.clear();
        self.free_list.clear();
        self.census.clear();
        out
    }
}
