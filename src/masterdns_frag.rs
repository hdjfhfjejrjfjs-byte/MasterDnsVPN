use std::collections::HashMap;

const ONE_SECOND_NS: i64 = 1_000_000_000;

struct FragEntry {
    created_at_ns: i64,
    total_fragments: u8,
    chunks: Vec<Option<Vec<u8>>>,
    count: u8,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CollectOutcome {
    Incomplete,
    Duplicate,
    Complete(Vec<u8>),
}

pub struct FragmentStoreCore {
    items: HashMap<u64, FragEntry>,
    completed: HashMap<u64, i64>,
    last_purge_ns: i64,
}

impl FragmentStoreCore {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(16);
        Self {
            items: HashMap::with_capacity(cap),
            completed: HashMap::with_capacity(cap),
            last_purge_ns: 0,
        }
    }

    pub fn collect(
        &mut self,
        key: u64,
        payload: &[u8],
        fragment_id: u8,
        total_fragments: u8,
        now_ns: i64,
        retention_ns: i64,
    ) -> CollectOutcome {
        if total_fragments <= 1 {
            if retention_ns <= 0 {
                return CollectOutcome::Complete(payload.to_vec());
            }
            if now_ns.saturating_sub(self.last_purge_ns) >= ONE_SECOND_NS {
                self.purge(now_ns, retention_ns);
                self.last_purge_ns = now_ns;
            }
            if let Some(&exp) = self.completed.get(&key)
                && now_ns < exp
            {
                return CollectOutcome::Duplicate;
            }
            self.items.remove(&key);
            self.completed
                .insert(key, now_ns.saturating_add(retention_ns));
            return CollectOutcome::Complete(payload.to_vec());
        }

        if fragment_id >= total_fragments {
            return CollectOutcome::Incomplete;
        }

        if now_ns.saturating_sub(self.last_purge_ns) >= ONE_SECOND_NS {
            self.purge(now_ns, retention_ns);
            self.last_purge_ns = now_ns;
        }
        if let Some(&exp) = self.completed.get(&key)
            && now_ns < exp
        {
            return CollectOutcome::Duplicate;
        }

        let need_reset = match self.items.get(&key) {
            Some(e) => e.total_fragments != total_fragments,
            None => true,
        };
        if need_reset {
            self.items.insert(
                key,
                FragEntry {
                    created_at_ns: now_ns,
                    total_fragments,
                    chunks: vec![None; total_fragments as usize],
                    count: 0,
                },
            );
        }

        let entry = self.items.get_mut(&key).unwrap();
        let fid = fragment_id as usize;
        if entry.chunks[fid].is_none() {
            entry.count = entry.count.saturating_add(1);
        }
        entry.chunks[fid] = Some(payload.to_vec());

        if entry.count < total_fragments {
            return CollectOutcome::Incomplete;
        }

        let mut total_size = 0usize;
        for c in &entry.chunks {
            match c {
                Some(v) => total_size += v.len(),
                None => return CollectOutcome::Incomplete,
            }
        }
        let mut assembled = Vec::with_capacity(total_size);
        for v in entry.chunks.iter().flatten() {
            assembled.extend_from_slice(v);
        }
        self.items.remove(&key);
        if retention_ns > 0 {
            self.completed
                .insert(key, now_ns.saturating_add(retention_ns));
        } else {
            self.completed.remove(&key);
        }
        CollectOutcome::Complete(assembled)
    }

    pub fn purge(&mut self, now_ns: i64, retention_ns: i64) {
        if retention_ns <= 0 {
            self.items.clear();
            self.completed.clear();
            return;
        }
        let deadline = now_ns.saturating_sub(retention_ns);
        self.items.retain(|_, e| e.created_at_ns > deadline);
        self.completed.retain(|_, &mut exp| now_ns < exp);
    }

    pub fn remove(&mut self, key: u64) {
        self.items.remove(&key);
        self.completed.remove(&key);
    }

    pub fn all_keys(&self) -> Vec<u64> {
        let mut keys: Vec<u64> = self.items.keys().copied().collect();
        for &k in self.completed.keys() {
            if !self.items.contains_key(&k) {
                keys.push(k);
            }
        }
        keys
    }
}
