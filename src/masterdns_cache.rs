use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

pub const STATUS_PENDING: u8 = 1;
pub const STATUS_READY: u8 = 2;

const SHARD_COUNT: usize = 32;
const SHARD_MASK: usize = SHARD_COUNT - 1;
const BINARY_MAGIC: u32 = 0x444E_5343; // "DNSC"
const BINARY_VERSION: u16 = 1;
const ONE_SECOND_NS: i64 = 1_000_000_000;

#[inline]
fn fnv1a_32(data: &[u8]) -> u32 {
    let mut h: u32 = 2166136261;
    for &b in data {
        h ^= b as u32;
        h = h.wrapping_mul(16777619);
    }
    h
}

#[inline]
fn shard_index(key: &[u8]) -> usize {
    (fnv1a_32(key) as usize) & SHARD_MASK
}

pub fn patch_response_for_query(raw_response: &[u8], raw_query: &[u8]) -> Vec<u8> {
    if raw_response.len() < 2 || raw_query.len() < 2 {
        return raw_response.to_vec();
    }
    let mut patched = raw_response.to_vec();
    patched[0] = raw_query[0];
    patched[1] = raw_query[1];
    if raw_query.len() >= 4 && patched.len() >= 4 {
        let qf = u16::from_be_bytes([raw_query[2], raw_query[3]]);
        let mut rf = u16::from_be_bytes([patched[2], patched[3]]);
        rf = (rf & !0x0110) | (qf & 0x0110);
        patched[2..4].copy_from_slice(&rf.to_be_bytes());
    }
    patched
}

#[derive(Clone, Debug)]
pub struct CacheEntry {
    pub domain: String,
    pub qtype: u16,
    pub qclass: u16,
    pub status: u8,
    pub created_at_ns: i64,
    pub last_used_at_ns: i64,
    pub last_dispatch_at_ns: i64,
    pub response: Vec<u8>,
}

struct Node {
    key: Vec<u8>,
    entry: CacheEntry,
    prev: Option<usize>,
    next: Option<usize>,
    alive: bool,
}

struct Shard {
    items: HashMap<Vec<u8>, usize>,
    nodes: Vec<Node>,
    free_list: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
}

impl Shard {
    fn new(cap: usize) -> Self {
        Self {
            items: HashMap::with_capacity(cap),
            nodes: Vec::with_capacity(cap),
            free_list: Vec::new(),
            head: None,
            tail: None,
        }
    }

    fn clear(&mut self) {
        self.items.clear();
        self.nodes.clear();
        self.free_list.clear();
        self.head = None;
        self.tail = None;
    }

    fn push_back(&mut self, key: Vec<u8>, entry: CacheEntry) -> usize {
        let idx = if let Some(free) = self.free_list.pop() {
            self.nodes[free] = Node {
                key: key.clone(),
                entry,
                prev: self.tail,
                next: None,
                alive: true,
            };
            free
        } else {
            let idx = self.nodes.len();
            self.nodes.push(Node {
                key: key.clone(),
                entry,
                prev: self.tail,
                next: None,
                alive: true,
            });
            idx
        };
        if let Some(old_tail) = self.tail {
            self.nodes[old_tail].next = Some(idx);
        } else {
            self.head = Some(idx);
        }
        self.tail = Some(idx);
        self.items.insert(key, idx);
        idx
    }

    fn move_to_back(&mut self, idx: usize) {
        if self.tail == Some(idx) {
            return;
        }
        let prev = self.nodes[idx].prev;
        let next = self.nodes[idx].next;
        if let Some(p) = prev {
            self.nodes[p].next = next;
        } else {
            self.head = next;
        }
        if let Some(n) = next {
            self.nodes[n].prev = prev;
        }
        self.nodes[idx].prev = self.tail;
        self.nodes[idx].next = None;
        if let Some(old_tail) = self.tail {
            self.nodes[old_tail].next = Some(idx);
        } else {
            self.head = Some(idx);
        }
        self.tail = Some(idx);
    }

    fn remove(&mut self, idx: usize) -> Option<CacheEntry> {
        if idx >= self.nodes.len() || !self.nodes[idx].alive {
            return None;
        }
        let prev = self.nodes[idx].prev;
        let next = self.nodes[idx].next;
        if let Some(p) = prev {
            self.nodes[p].next = next;
        } else {
            self.head = next;
        }
        if let Some(n) = next {
            self.nodes[n].prev = prev;
        } else {
            self.tail = prev;
        }
        self.nodes[idx].prev = None;
        self.nodes[idx].next = None;
        self.nodes[idx].alive = false;
        let key = std::mem::take(&mut self.nodes[idx].key);
        self.items.remove(&key);
        let entry = std::mem::replace(
            &mut self.nodes[idx].entry,
            CacheEntry {
                domain: String::new(),
                qtype: 0,
                qclass: 0,
                status: 0,
                created_at_ns: 0,
                last_used_at_ns: 0,
                last_dispatch_at_ns: 0,
                response: Vec::new(),
            },
        );
        self.free_list.push(idx);
        Some(entry)
    }
}

pub struct LookupResult {
    pub status: u8,
    pub response: Vec<u8>,
    pub dispatch_needed: bool,
}

pub struct DnsCacheStore {
    max_records: usize,
    cache_ttl_ns: i64,
    pending_timeout_ns: i64,
    shards: Vec<Mutex<Shard>>,
    pending_total: AtomicU64,
    dirty: AtomicU64,
}

impl DnsCacheStore {
    pub fn new(max_records: usize, cache_ttl_ns: i64, pending_timeout_ns: i64) -> Self {
        let max_records = max_records.max(1);
        let cache_ttl_ns = if cache_ttl_ns <= 0 {
            3600 * ONE_SECOND_NS
        } else {
            cache_ttl_ns
        };
        let pending_timeout_ns = if pending_timeout_ns <= 0 {
            30 * ONE_SECOND_NS
        } else {
            pending_timeout_ns
        };
        let cap = max_records / SHARD_COUNT + 1;
        let mut shards = Vec::with_capacity(SHARD_COUNT);
        for _ in 0..SHARD_COUNT {
            shards.push(Mutex::new(Shard::new(cap)));
        }
        Self {
            max_records,
            cache_ttl_ns,
            pending_timeout_ns,
            shards,
            pending_total: AtomicU64::new(0),
            dirty: AtomicU64::new(0),
        }
    }

    #[inline]
    fn is_expired(&self, entry: &CacheEntry, now_ns: i64) -> bool {
        if entry.status == STATUS_PENDING {
            return false;
        }
        now_ns.saturating_sub(entry.last_used_at_ns) >= self.cache_ttl_ns
    }

    #[inline]
    fn dec_pending(&self) {
        let mut cur = self.pending_total.load(Ordering::Relaxed);
        while cur > 0 {
            match self.pending_total.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(next) => cur = next,
            }
        }
    }

    fn touch_entry(&self, entry: &mut CacheEntry, now_ns: i64) {
        if entry.last_used_at_ns == 0
            || now_ns.saturating_sub(entry.last_used_at_ns) >= ONE_SECOND_NS
        {
            entry.last_used_at_ns = now_ns;
            self.dirty.fetch_add(1, Ordering::Relaxed);
        } else {
            entry.last_used_at_ns = now_ns;
        }
    }

    fn remove_node(&self, shard: &mut Shard, idx: usize) {
        if let Some(entry) = shard.remove(idx) {
            if entry.status == STATUS_PENDING {
                self.dec_pending();
            }
            self.dirty.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn evict_if_needed(&self, shard: &mut Shard) {
        let limit = (self.max_records / SHARD_COUNT).max(1);
        while shard.items.len() > limit {
            let Some(front) = shard.head else {
                break;
            };
            self.remove_node(shard, front);
        }
    }

    pub fn lookup_or_create_pending(
        &self,
        key: &[u8],
        domain: &str,
        qtype: u16,
        qclass: u16,
        now_ns: i64,
    ) -> LookupResult {
        if key.is_empty() {
            return LookupResult {
                status: 0,
                response: Vec::new(),
                dispatch_needed: false,
            };
        }
        let mut shard = self.shards[shard_index(key)]
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(&idx) = shard.items.get(key) {
            let expired = self.is_expired(&shard.nodes[idx].entry, now_ns);
            if !expired {
                self.touch_entry(&mut shard.nodes[idx].entry, now_ns);
                let status = shard.nodes[idx].entry.status;
                if status == STATUS_READY {
                    let resp = shard.nodes[idx].entry.response.clone();
                    shard.move_to_back(idx);
                    return LookupResult {
                        status: STATUS_READY,
                        response: resp,
                        dispatch_needed: false,
                    };
                }
                if now_ns.saturating_sub(shard.nodes[idx].entry.last_dispatch_at_ns)
                    >= self.pending_timeout_ns
                {
                    shard.nodes[idx].entry.last_dispatch_at_ns = now_ns;
                    self.dirty.fetch_add(1, Ordering::Relaxed);
                    shard.move_to_back(idx);
                    return LookupResult {
                        status: STATUS_PENDING,
                        response: Vec::new(),
                        dispatch_needed: true,
                    };
                }
                shard.move_to_back(idx);
                return LookupResult {
                    status: STATUS_PENDING,
                    response: Vec::new(),
                    dispatch_needed: false,
                };
            }
            self.remove_node(&mut shard, idx);
        }

        let entry = CacheEntry {
            domain: domain.to_string(),
            qtype,
            qclass,
            status: STATUS_PENDING,
            created_at_ns: now_ns,
            last_used_at_ns: now_ns,
            last_dispatch_at_ns: now_ns,
            response: Vec::new(),
        };
        shard.push_back(key.to_vec(), entry);
        self.pending_total.fetch_add(1, Ordering::Relaxed);
        self.dirty.fetch_add(1, Ordering::Relaxed);
        self.evict_if_needed(&mut shard);
        LookupResult {
            status: STATUS_PENDING,
            response: Vec::new(),
            dispatch_needed: true,
        }
    }

    pub fn get_ready(&self, key: &[u8], raw_query: &[u8], now_ns: i64) -> Option<Vec<u8>> {
        if key.is_empty() {
            return None;
        }
        let mut shard = self.shards[shard_index(key)]
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let &idx = shard.items.get(key)?;
        if self.is_expired(&shard.nodes[idx].entry, now_ns) {
            self.remove_node(&mut shard, idx);
            return None;
        }
        self.touch_entry(&mut shard.nodes[idx].entry, now_ns);
        if shard.nodes[idx].entry.status != STATUS_READY
            || shard.nodes[idx].entry.response.is_empty()
        {
            shard.move_to_back(idx);
            return None;
        }
        let patched = patch_response_for_query(&shard.nodes[idx].entry.response, raw_query);
        shard.move_to_back(idx);
        Some(patched)
    }

    pub fn set_ready(
        &self,
        key: &[u8],
        domain: &str,
        qtype: u16,
        qclass: u16,
        raw_response: &[u8],
        now_ns: i64,
    ) {
        if key.is_empty() || raw_response.len() < 2 {
            return;
        }
        let mut normalized = raw_response.to_vec();
        normalized[0] = 0;
        normalized[1] = 0;

        let mut shard = self.shards[shard_index(key)]
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(&idx) = shard.items.get(key) {
            let entry = &mut shard.nodes[idx].entry;
            if entry.status == STATUS_PENDING {
                self.dec_pending();
            }
            entry.domain = domain.to_string();
            entry.qtype = qtype;
            entry.qclass = qclass;
            entry.status = STATUS_READY;
            if entry.created_at_ns == 0 {
                entry.created_at_ns = now_ns;
            }
            entry.last_used_at_ns = now_ns;
            entry.response = normalized;
            self.dirty.fetch_add(1, Ordering::Relaxed);
            shard.move_to_back(idx);
            return;
        }

        let entry = CacheEntry {
            domain: domain.to_string(),
            qtype,
            qclass,
            status: STATUS_READY,
            created_at_ns: now_ns,
            last_used_at_ns: now_ns,
            last_dispatch_at_ns: 0,
            response: normalized,
        };
        shard.push_back(key.to_vec(), entry);
        self.dirty.fetch_add(1, Ordering::Relaxed);
        self.evict_if_needed(&mut shard);
    }

    pub fn snapshot(&self, key: &[u8]) -> Option<CacheEntry> {
        if key.is_empty() {
            return None;
        }
        let shard = self.shards[shard_index(key)]
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let &idx = shard.items.get(key)?;
        Some(shard.nodes[idx].entry.clone())
    }

    pub fn has_pending(&self) -> bool {
        self.pending_total.load(Ordering::Relaxed) > 0
    }

    pub fn total_count(&self) -> usize {
        let mut total = 0usize;
        for s_mtx in &self.shards {
            let shard = s_mtx.lock().unwrap_or_else(|e| e.into_inner());
            total += shard.items.len();
        }
        total
    }

    pub fn clear_pending(&self) {
        for s_mtx in &self.shards {
            let mut shard = s_mtx.lock().unwrap_or_else(|e| e.into_inner());
            let mut cur = shard.head;
            while let Some(idx) = cur {
                let next = shard.nodes[idx].next;
                if shard.nodes[idx].entry.status == STATUS_PENDING {
                    self.remove_node(&mut shard, idx);
                }
                cur = next;
            }
        }
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty.load(Ordering::Relaxed) != 0
    }

    pub fn clear_dirty(&self) {
        self.dirty.store(0, Ordering::Relaxed);
    }

    /// Serializes all non-expired Ready entries in exact MasterDnsVPN `DNSC` v1 big-endian binary format.
    pub fn encode_binary(&self, now_ns: i64) -> Option<(usize, Vec<u8>)> {
        if self.dirty.load(Ordering::Relaxed) == 0 {
            return None;
        }
        let mut records: Vec<(Vec<u8>, CacheEntry)> = Vec::new();
        for s_mtx in &self.shards {
            let shard = s_mtx.lock().unwrap_or_else(|e| e.into_inner());
            let mut cur = shard.head;
            while let Some(idx) = cur {
                let node = &shard.nodes[idx];
                if node.entry.status == STATUS_READY && !self.is_expired(&node.entry, now_ns) {
                    records.push((node.key.clone(), node.entry.clone()));
                }
                cur = node.next;
            }
        }
        let mut out = Vec::with_capacity(10 + records.len() * 64);
        out.extend_from_slice(&BINARY_MAGIC.to_be_bytes());
        out.extend_from_slice(&BINARY_VERSION.to_be_bytes());
        out.extend_from_slice(&(records.len() as u32).to_be_bytes());
        for (key, entry) in &records {
            out.extend_from_slice(&(key.len() as u16).to_be_bytes());
            out.extend_from_slice(key);
            out.extend_from_slice(&(entry.domain.len() as u16).to_be_bytes());
            out.extend_from_slice(entry.domain.as_bytes());
            out.extend_from_slice(&entry.qtype.to_be_bytes());
            out.extend_from_slice(&entry.qclass.to_be_bytes());
            out.extend_from_slice(&(entry.response.len() as u16).to_be_bytes());
            out.extend_from_slice(&entry.response);
            out.extend_from_slice(&(entry.created_at_ns / ONE_SECOND_NS).to_be_bytes());
            out.extend_from_slice(&(entry.last_used_at_ns / ONE_SECOND_NS).to_be_bytes());
        }
        Some((records.len(), out))
    }

    /// Loads entries from exact MasterDnsVPN `DNSC` v1 big-endian binary format.
    pub fn decode_binary(&self, data: &[u8], now_ns: i64) -> Result<usize, String> {
        if data.len() < 10 {
            return Err("EOF".to_string());
        }
        let magic = u32::from_be_bytes(data[0..4].try_into().unwrap());
        if magic != BINARY_MAGIC {
            return Err("invalid magic number".to_string());
        }
        let version = u16::from_be_bytes(data[4..6].try_into().unwrap());
        if version != BINARY_VERSION {
            return Err("unsupported version".to_string());
        }
        let count = u32::from_be_bytes(data[6..10].try_into().unwrap()) as usize;

        self.pending_total.store(0, Ordering::Relaxed);
        for s_mtx in &self.shards {
            let mut shard = s_mtx.lock().unwrap_or_else(|e| e.into_inner());
            shard.clear();
        }

        let mut off = 10usize;
        let mut loaded = 0usize;
        for i in 0..count {
            if off == data.len() {
                break;
            }
            if off + 2 > data.len() {
                return Err(format!("read cache entry {i} failed: unexpected EOF"));
            }
            let key_len = u16::from_be_bytes([data[off], data[off + 1]]) as usize;
            off += 2;
            if off + key_len + 2 > data.len() {
                return Err(format!("read cache entry {i} failed: unexpected EOF"));
            }
            let key = data[off..off + key_len].to_vec();
            off += key_len;

            let domain_len = u16::from_be_bytes([data[off], data[off + 1]]) as usize;
            off += 2;
            if off + domain_len + 6 > data.len() {
                return Err(format!("read cache entry {i} failed: unexpected EOF"));
            }
            let domain = String::from_utf8_lossy(&data[off..off + domain_len]).into_owned();
            off += domain_len;

            let qtype = u16::from_be_bytes([data[off], data[off + 1]]);
            let qclass = u16::from_be_bytes([data[off + 2], data[off + 3]]);
            let res_len = u16::from_be_bytes([data[off + 4], data[off + 5]]) as usize;
            off += 6;
            if off + res_len + 16 > data.len() {
                return Err(format!("read cache entry {i} failed: unexpected EOF"));
            }
            let response = data[off..off + res_len].to_vec();
            off += res_len;

            let created_sec = i64::from_be_bytes(data[off..off + 8].try_into().unwrap());
            let last_used_sec = i64::from_be_bytes(data[off + 8..off + 16].try_into().unwrap());
            off += 16;

            let entry = CacheEntry {
                domain,
                qtype,
                qclass,
                status: STATUS_READY,
                created_at_ns: created_sec.saturating_mul(ONE_SECOND_NS),
                last_used_at_ns: last_used_sec.saturating_mul(ONE_SECOND_NS),
                last_dispatch_at_ns: 0,
                response,
            };
            if self.is_expired(&entry, now_ns) {
                continue;
            }
            let mut shard = self.shards[shard_index(&key)]
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            shard.push_back(key, entry);
            loaded += 1;
        }

        for s_mtx in &self.shards {
            let mut shard = s_mtx.lock().unwrap_or_else(|e| e.into_inner());
            self.evict_if_needed(&mut shard);
        }
        self.dirty.store(0, Ordering::Relaxed);
        Ok(loaded)
    }
}
