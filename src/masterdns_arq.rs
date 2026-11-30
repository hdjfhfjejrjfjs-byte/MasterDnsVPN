use std::collections::{HashMap, HashSet};

pub const DATA_RETRANSMIT_RTO_GROWTH_FACTOR: f64 = 1.35;
pub const CONTROL_RETRANSMIT_RTO_GROWTH_FACTOR: f64 = 1.25;
pub const SETUP_CONTROL_RTO_GROWTH_FACTOR: f64 = 1.15;

pub const PACKET_STREAM_SYN: u8 = 0x05;
pub const PACKET_SOCKS5_SYN: u8 = 0x16;

#[inline]
pub fn clamp_i64(v: i64, min_v: i64, max_v: i64) -> i64 {
    if v < min_v {
        min_v
    } else if v > max_v {
        max_v
    } else {
        v
    }
}

#[inline]
pub fn seq_behind(base: u16, candidate: u16) -> bool {
    candidate != base && base.wrapping_sub(candidate) < 32768
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdaptiveRtoState {
    pub srtt_ns: i64,
    pub rttvar_ns: i64,
    pub current_base_ns: i64,
    pub initialized: bool,
}

pub fn update_adaptive_rto(
    mut state: AdaptiveRtoState,
    sample_ns: i64,
    min_rto_ns: i64,
    max_rto_ns: i64,
) -> AdaptiveRtoState {
    let sample = clamp_i64(sample_ns, min_rto_ns, max_rto_ns);
    if !state.initialized {
        state.srtt_ns = sample;
        state.rttvar_ns = sample / 2;
        state.initialized = true;
    } else {
        let delta = (state.srtt_ns - sample).abs();
        state.rttvar_ns = (3 * state.rttvar_ns + delta) / 4;
        state.srtt_ns = (7 * state.srtt_ns + sample) / 8;
    }
    state.current_base_ns = clamp_i64(state.srtt_ns + 4 * state.rttvar_ns, min_rto_ns, max_rto_ns);
    state
}

#[derive(Clone, Debug)]
pub struct ArqDataItem {
    pub data: Vec<u8>,
    pub created_at_ns: i64,
    pub last_sent_at_ns: i64,
    pub dispatched: bool,
    pub last_nack_sent_at_ns: i64,
    pub retries: i32,
    pub current_rto_ns: i64,
    pub sample_eligible: bool,
    pub compression_type: u8,
    pub ttl_ns: i64,
}

#[derive(Clone, Debug)]
pub struct ArqControlItem {
    pub packet_type: u8,
    pub seq_num: u16,
    pub frag_id: u8,
    pub total_frags: u8,
    pub ack_type: u8,
    pub payload: Vec<u8>,
    pub priority: i32,
    pub created_at_ns: i64,
    pub last_sent_at_ns: i64,
    pub dispatched: bool,
    pub retries: i32,
    pub current_rto_ns: i64,
    pub sample_eligible: bool,
    pub ttl_ns: i64,
}

#[derive(Clone, Copy, Debug)]
pub struct ArqCoreConfig {
    pub window_size: usize,
    pub receive_window_size: usize,
    pub limit: usize,
    pub rto_ns: i64,
    pub max_rto_ns: i64,
    pub data_packet_ttl_ns: i64,
    pub max_data_retries: i32,
    pub enable_control_reliability: bool,
    pub control_rto_ns: i64,
    pub control_max_rto_ns: i64,
    pub control_max_retries: i32,
    pub control_packet_ttl_ns: i64,
    pub data_nack_max_gap: i32,
    pub data_nack_initial_delay_ns: i64,
    pub data_nack_repeat_interval_ns: i64,
    pub setup_control_syn_type: u8,
    pub setup_control_socks5_type: u8,
}

#[derive(Clone, Debug)]
pub struct DataRtxJob {
    pub sn: u16,
    pub compression_type: u8,
    pub high_priority: bool,
    pub data: Vec<u8>,
}

pub enum DataRtxScanResult {
    TtlExpired,
    RetryExceeded,
    Jobs(Vec<DataRtxJob>),
}

#[derive(Clone, Debug)]
pub struct ControlRtxJob {
    pub key: u32,
    pub priority: i32,
    pub packet_type: u8,
    pub seq_num: u16,
    pub frag_id: u8,
    pub total_frags: u8,
    pub ttl_ns: i64,
    pub payload: Vec<u8>,
}

pub enum ControlRtxScanResult {
    Expired { packet_type: u8, reason_kind: u8 },
    Jobs(Vec<ControlRtxJob>),
}

/// Reason kinds for control expiry:
/// 1 = "Packet TTL expired"
/// 2 = "Control packet expired"
/// 3 = "Control packet max retransmissions exceeded"
pub struct MdArqCore {
    pub cfg: ArqCoreConfig,
    pub snd_nxt: u16,
    pub rcv_nxt: u16,
    pub snd_buf: HashMap<u16, ArqDataItem>,
    pub rcv_buf: HashMap<u16, Vec<u8>>,
    pub control_snd_buf: HashMap<u32, ArqControlItem>,
    pub data_rto: AdaptiveRtoState,
    pub control_rto: AdaptiveRtoState,
    pub first_nack_seen: HashMap<u16, i64>,
    pub last_nack_sent: HashMap<u16, i64>,
}

impl MdArqCore {
    pub fn new(cfg: ArqCoreConfig) -> Self {
        Self {
            cfg,
            snd_nxt: 0,
            rcv_nxt: 0,
            snd_buf: HashMap::new(),
            rcv_buf: HashMap::new(),
            control_snd_buf: HashMap::new(),
            data_rto: AdaptiveRtoState {
                current_base_ns: cfg.rto_ns,
                ..Default::default()
            },
            control_rto: AdaptiveRtoState {
                current_base_ns: cfg.control_rto_ns,
                ..Default::default()
            },
            first_nack_seen: HashMap::new(),
            last_nack_sent: HashMap::new(),
        }
    }

    #[inline]
    pub fn is_setup_control(&self, ptype: u8) -> bool {
        ptype == self.cfg.setup_control_syn_type || ptype == self.cfg.setup_control_socks5_type
    }

    pub fn current_data_base_rto(&self) -> i64 {
        let base = self.data_rto.current_base_ns;
        if base <= 0 {
            self.cfg.rto_ns
        } else {
            clamp_i64(base, self.cfg.rto_ns, self.cfg.max_rto_ns)
        }
    }

    pub fn current_control_base_rto(&self) -> i64 {
        let base = self.control_rto.current_base_ns;
        if base <= 0 {
            self.cfg.control_rto_ns
        } else {
            clamp_i64(base, self.cfg.control_rto_ns, self.cfg.control_max_rto_ns)
        }
    }

    pub fn note_data_sample(&mut self, sample_ns: i64) {
        self.data_rto = update_adaptive_rto(
            self.data_rto,
            sample_ns,
            self.cfg.rto_ns,
            self.cfg.max_rto_ns,
        );
    }

    pub fn note_control_sample(&mut self, sample_ns: i64) {
        self.control_rto = update_adaptive_rto(
            self.control_rto,
            sample_ns,
            self.cfg.control_rto_ns,
            self.cfg.control_max_rto_ns,
        );
    }

    pub fn note_tx_dequeued(&mut self, is_data: bool, packet_type: u8, sn: u16, frag_id: u8, now_ns: i64) {
        if is_data {
            if let Some(info) = self.snd_buf.get_mut(&sn) {
                info.last_sent_at_ns = now_ns;
                info.dispatched = true;
            }
        } else if self.cfg.enable_control_reliability {
            let key = ((packet_type as u32) << 24) | ((sn as u32) << 8) | (frag_id as u32);
            if let Some(info) = self.control_snd_buf.get_mut(&key) {
                info.last_sent_at_ns = now_ns;
                info.dispatched = true;
            }
        }
    }

    pub fn snd_insert_next(
        &mut self,
        data: Vec<u8>,
        compression_type: u8,
        ttl_ns: i64,
        now_ns: i64,
    ) -> (u16, i64) {
        let sn = self.snd_nxt;
        self.snd_nxt = self.snd_nxt.wrapping_add(1);
        let rto = self.current_data_base_rto();
        self.snd_buf.insert(
            sn,
            ArqDataItem {
                data,
                created_at_ns: now_ns,
                last_sent_at_ns: 0,
                dispatched: false,
                last_nack_sent_at_ns: 0,
                retries: 0,
                current_rto_ns: rto,
                sample_eligible: true,
                compression_type,
                ttl_ns,
            },
        );
        (sn, rto)
    }

    pub fn snd_mark_enqueue_failed(&mut self, sn: u16, now_ns: i64) {
        if let Some(info) = self.snd_buf.get_mut(&sn) {
            info.dispatched = true;
            info.last_sent_at_ns = now_ns - info.current_rto_ns;
        }
    }

    /// Returns `(handled, window_below_limit, sample_eligible, sample_ns)`.
    pub fn snd_ack(&mut self, sn: u16, now_ns: i64) -> (bool, bool, bool, i64) {
        let Some(info) = self.snd_buf.remove(&sn) else {
            return (false, false, false, 0);
        };
        let mut sample_eligible = false;
        let mut sample_ns = 0i64;
        if info.sample_eligible && info.dispatched && info.last_sent_at_ns > 0 {
            sample_eligible = true;
            sample_ns = now_ns - info.last_sent_at_ns;
        }
        let below = self.snd_buf.len() < self.cfg.limit;
        (true, below, sample_eligible, sample_ns)
    }

    /// Prepares a data NACK resend if allowed by repeat interval.
    /// Returns `Some((prev_nack_sent_at_ns, compression_type, ttl_ns, data))`.
    pub fn snd_nack_prepare(&mut self, sn: u16, now_ns: i64) -> Option<(i64, u8, i64, Vec<u8>)> {
        let info = self.snd_buf.get_mut(&sn)?;
        let prev = info.last_nack_sent_at_ns;
        if prev > 0 && now_ns - prev < self.cfg.data_nack_repeat_interval_ns {
            return None;
        }
        info.last_nack_sent_at_ns = now_ns;
        Some((prev, info.compression_type, info.ttl_ns, info.data.clone()))
    }

    pub fn snd_nack_finish(&mut self, sn: u16, ok: bool, expected_now_ns: i64, prev_ns: i64) {
        if let Some(info) = self.snd_buf.get_mut(&sn) {
            if ok {
                info.sample_eligible = false;
            } else if info.last_nack_sent_at_ns == expected_now_ns {
                info.last_nack_sent_at_ns = prev_ns;
            }
        }
    }

    pub fn retransmit_priority_kinds(&self, sns: &[u16]) -> Vec<bool> {
        let len = sns.len();
        if len == 0 {
            return Vec::new();
        }
        let mut kinds = vec![false; len];
        if len == 1 {
            kinds[0] = true;
            return kinds;
        }
        let front_budget = (self.cfg.window_size / 10).clamp(1, 64).min(len);
        let snd_nxt = self.snd_nxt;
        let mut best_idx: Vec<usize> = Vec::with_capacity(front_budget + 1);
        let mut best_dist: Vec<u16> = Vec::with_capacity(front_budget + 1);

        let insert_best =
            |idx: usize, dist: u16, best_idx: &mut Vec<usize>, best_dist: &mut Vec<u16>| {
                let mut pos = best_idx.len();
                while pos > 0 {
                    let prev = pos - 1;
                    let prev_dist = best_dist[prev];
                    let prev_idx = best_idx[prev];
                    if prev_dist > dist || (prev_dist == dist && sns[prev_idx] <= sns[idx]) {
                        break;
                    }
                    pos -= 1;
                }
                best_idx.insert(pos, idx);
                best_dist.insert(pos, dist);
                if best_idx.len() > front_budget {
                    best_idx.truncate(front_budget);
                    best_dist.truncate(front_budget);
                }
            };

        for (i, &sn) in sns.iter().enumerate() {
            let dist = snd_nxt.wrapping_sub(sn);
            if best_idx.len() < front_budget {
                insert_best(i, dist, &mut best_idx, &mut best_dist);
                continue;
            }
            let last = best_idx.len() - 1;
            if dist > best_dist[last] || (dist == best_dist[last] && sn < sns[best_idx[last]]) {
                insert_best(i, dist, &mut best_idx, &mut best_dist);
            }
        }
        for idx in best_idx {
            kinds[idx] = true;
        }
        kinds
    }

    pub fn scan_data_retransmits(&self, now_ns: i64, draining: bool) -> DataRtxScanResult {
        let drain_rto_cap = clamp_i64(2_000_000_000, self.cfg.rto_ns, self.cfg.max_rto_ns);
        let mut jobs: Vec<(u16, u8, Vec<u8>)> = Vec::new();
        for (&sn, info) in &self.snd_buf {
            if info.ttl_ns > 0 {
                if now_ns - info.created_at_ns >= info.ttl_ns {
                    return DataRtxScanResult::TtlExpired;
                }
            } else if now_ns - info.created_at_ns >= self.cfg.data_packet_ttl_ns
                && info.retries >= self.cfg.max_data_retries
            {
                return DataRtxScanResult::RetryExceeded;
            }

            let mut effective_rto = info.current_rto_ns;
            if draining && effective_rto > drain_rto_cap {
                effective_rto = drain_rto_cap;
            }
            if !info.dispatched || now_ns - info.last_sent_at_ns < effective_rto {
                continue;
            }
            jobs.push((sn, info.compression_type, info.data.clone()));
        }
        let sns: Vec<u16> = jobs.iter().map(|j| j.0).collect();
        let kinds = self.retransmit_priority_kinds(&sns);
        let out = jobs
            .into_iter()
            .zip(kinds)
            .map(|((sn, comp, data), hp)| DataRtxJob {
                sn,
                compression_type: comp,
                high_priority: hp,
                data,
            })
            .collect();
        DataRtxScanResult::Jobs(out)
    }

    pub fn mark_data_retransmitted(&mut self, sn: u16, now_ns: i64, draining: bool) {
        let drain_rto_cap = clamp_i64(2_000_000_000, self.cfg.rto_ns, self.cfg.max_rto_ns);
        let data_floor = self.current_data_base_rto();
        if let Some(info) = self.snd_buf.get_mut(&sn) {
            info.last_sent_at_ns = now_ns;
            info.dispatched = false;
            info.retries += 1;
            info.sample_eligible = false;
            let grown = (info.current_rto_ns as f64 * DATA_RETRANSMIT_RTO_GROWTH_FACTOR) as i64;
            let mut max_rto = self.cfg.max_rto_ns;
            if draining && max_rto > drain_rto_cap {
                max_rto = drain_rto_cap;
            }
            info.current_rto_ns = clamp_i64(grown, data_floor, max_rto);
        }
    }

    /// Receive inbound data packet.
    /// Returns status:
    /// - 0: duplicate behind window (send ACK only)
    /// - 1: out of window or buffer full (drop)
    /// - 2: accepted (was already buffered; send ACK + maybe NACK + flush)
    /// - 3: accepted newly inserted (send ACK + clear NACK + maybe NACK + flush)
    pub fn rcv_insert(&mut self, sn: u16, data: Vec<u8>) -> u8 {
        let diff = sn.wrapping_sub(self.rcv_nxt);
        if diff >= 32768 {
            return 0;
        }
        if (diff as usize) > self.cfg.receive_window_size {
            return 1;
        }
        let exists = self.rcv_buf.contains_key(&sn);
        if !exists && self.rcv_buf.len() >= self.cfg.receive_window_size && sn != self.rcv_nxt {
            return 1;
        }
        if !exists {
            self.rcv_buf.insert(sn, data);
            self.first_nack_seen.remove(&sn);
            self.last_nack_sent.remove(&sn);
            3
        } else {
            2
        }
    }

    pub fn rcv_has_ready(&self) -> bool {
        self.rcv_buf.contains_key(&self.rcv_nxt)
    }

    pub fn rcv_contiguous_ready(&self) -> usize {
        let mut ready = 0usize;
        let mut sn = self.rcv_nxt;
        while self.rcv_buf.contains_key(&sn) {
            ready += 1;
            sn = sn.wrapping_add(1);
            if ready == 65536 {
                break;
            }
        }
        ready
    }

    /// Drains all contiguous chunks starting at `rcv_nxt`, returning `(chunk_count, merged_bytes)`.
    pub fn rcv_drain_contiguous(&mut self) -> (usize, Vec<u8>) {
        let mut count = 0usize;
        let mut out = Vec::new();
        while let Some(chunk) = self.rcv_buf.remove(&self.rcv_nxt) {
            out.extend_from_slice(&chunk);
            self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
            count += 1;
        }
        (count, out)
    }

    pub fn prune_nack_state(&mut self, rcv_nxt: u16) {
        self.first_nack_seen.retain(|&sn, _| !seq_behind(rcv_nxt, sn));
        self.last_nack_sent.retain(|&sn, _| !seq_behind(rcv_nxt, sn));
    }

    pub fn should_send_nack(&mut self, sn: u16, now_ns: i64) -> bool {
        match self.first_nack_seen.get(&sn) {
            None => {
                self.first_nack_seen.insert(sn, now_ns);
                self.cfg.data_nack_initial_delay_ns <= 0
            }
            Some(&first_seen) => {
                if self.cfg.data_nack_initial_delay_ns > 0
                    && now_ns - first_seen < self.cfg.data_nack_initial_delay_ns
                {
                    return false;
                }
                match self.last_nack_sent.get(&sn) {
                    None => true,
                    Some(&last_sent) => now_ns - last_sent >= self.cfg.data_nack_repeat_interval_ns,
                }
            }
        }
    }

    pub fn note_nack_sent(&mut self, sn: u16, now_ns: i64) {
        self.last_nack_sent.insert(sn, now_ns);
    }

    pub fn nack_candidates_on_receive(&mut self, sn: u16, now_ns: i64) -> Vec<u16> {
        if self.cfg.data_nack_max_gap <= 0 {
            return Vec::new();
        }
        let rcv_nxt = self.rcv_nxt;
        let diff = sn.wrapping_sub(rcv_nxt);
        if diff == 0 || diff >= 32768 {
            return Vec::new();
        }
        self.prune_nack_state(rcv_nxt);

        let max_gap = self.cfg.data_nack_max_gap as usize;
        let window_span = max_gap as u16;
        let mut missing_seqs = Vec::with_capacity(max_gap.min(256));

        if diff <= window_span {
            let mut missing = rcv_nxt;
            while missing != sn {
                if !self.rcv_buf.contains_key(&missing) {
                    missing_seqs.push(missing);
                }
                missing = missing.wrapping_add(1);
            }
        } else {
            let sample_count = max_gap.div_ceil(20).max(1);
            let mut seen = HashSet::with_capacity(sample_count + 2);
            let mut missing = rcv_nxt;
            let mut added = 0usize;
            while missing != sn && added < sample_count {
                if !self.rcv_buf.contains_key(&missing) {
                    missing_seqs.push(missing);
                    seen.insert(missing);
                    added += 1;
                }
                missing = missing.wrapping_add(1);
            }
            let frontier = rcv_nxt.wrapping_add(window_span.wrapping_sub(1));
            let mut candidate = frontier;
            loop {
                if !self.rcv_buf.contains_key(&candidate) {
                    if !seen.contains(&candidate) {
                        missing_seqs.push(candidate);
                    }
                    break;
                }
                if candidate == rcv_nxt {
                    break;
                }
                candidate = candidate.wrapping_sub(1);
            }
        }

        let mut ready = Vec::with_capacity(missing_seqs.len());
        for m in missing_seqs {
            if self.should_send_nack(m, now_ns) {
                ready.push(m);
            }
        }
        ready
    }

    pub fn nack_gap_recovery_candidates(&mut self, now_ns: i64) -> Vec<u16> {
        if self.cfg.data_nack_max_gap <= 0 || self.rcv_buf.is_empty() {
            return Vec::new();
        }
        let rcv_nxt = self.rcv_nxt;
        if self.rcv_buf.contains_key(&rcv_nxt) {
            return Vec::new();
        }
        self.prune_nack_state(rcv_nxt);
        let max_gap = self.cfg.data_nack_max_gap as u16;
        let mut missing_seqs = Vec::new();
        let mut candidate = rcv_nxt;
        while candidate.wrapping_sub(rcv_nxt) < max_gap {
            if !self.rcv_buf.contains_key(&candidate) {
                missing_seqs.push(candidate);
            }
            candidate = candidate.wrapping_add(1);
        }
        let mut ready = Vec::with_capacity(missing_seqs.len());
        for m in missing_seqs {
            if self.should_send_nack(m, now_ns) {
                ready.push(m);
            }
        }
        ready
    }

    /// Control packet registration. Returns `true` if newly inserted, `false` if duplicate key.
    #[allow(clippy::too_many_arguments)]
    pub fn ctrl_insert(
        &mut self,
        packet_type: u8,
        seq_num: u16,
        frag_id: u8,
        total_frags: u8,
        ack_type: u8,
        priority: i32,
        ttl_ns: i64,
        payload: Vec<u8>,
        now_ns: i64,
        enqueue_ok: bool,
    ) -> bool {
        let key = ((packet_type as u32) << 24) | ((seq_num as u32) << 8) | (frag_id as u32);
        if self.control_snd_buf.contains_key(&key) {
            return false;
        }
        let mut initial_rto = self.current_control_base_rto();
        if self.is_setup_control(packet_type) {
            let alt = 350_000_000i64;
            if alt < initial_rto {
                initial_rto = alt;
            }
        }
        let (dispatched, last_sent_at_ns) = if enqueue_ok {
            (false, 0)
        } else {
            (true, now_ns - initial_rto)
        };
        self.control_snd_buf.insert(
            key,
            ArqControlItem {
                packet_type,
                seq_num,
                frag_id,
                total_frags,
                ack_type,
                payload,
                priority,
                created_at_ns: now_ns,
                last_sent_at_ns,
                dispatched,
                retries: 0,
                current_rto_ns: initial_rto,
                sample_eligible: true,
                ttl_ns,
            },
        );
        true
    }

    pub fn ctrl_has_key(&self, packet_type: u8, seq_num: u16, frag_id: u8) -> bool {
        let key = ((packet_type as u32) << 24) | ((seq_num as u32) << 8) | (frag_id as u32);
        self.control_snd_buf.contains_key(&key)
    }

    pub fn ctrl_clear_key(&mut self, packet_type: u8, seq_num: u16, frag_id: u8) {
        let key = ((packet_type as u32) << 24) | ((seq_num as u32) << 8) | (frag_id as u32);
        self.control_snd_buf.remove(&key);
    }

    /// Returns `(tracked, sample_eligible, sample_ns)`.
    pub fn ctrl_ack(
        &mut self,
        origin_ptype: u8,
        seq_num: u16,
        frag_id: u8,
        is_close_stream_packet: bool,
        now_ns: i64,
    ) -> (bool, bool, i64) {
        let key = ((origin_ptype as u32) << 24) | ((seq_num as u32) << 8) | (frag_id as u32);
        let mut tracked = self.control_snd_buf.contains_key(&key);
        let mut sample_eligible = false;
        let mut sample_ns = 0i64;

        if let Some(info) = self.control_snd_buf.get(&key)
            && info.sample_eligible
            && info.dispatched
            && info.last_sent_at_ns > 0
        {
            sample_eligible = true;
            sample_ns = now_ns - info.last_sent_at_ns;
        }

        if !tracked && is_close_stream_packet {
            tracked = self
                .control_snd_buf
                .values()
                .any(|info| info.packet_type == origin_ptype);
        }

        if tracked {
            if is_close_stream_packet {
                self.control_snd_buf
                    .retain(|_, info| info.packet_type != origin_ptype);
            } else {
                self.control_snd_buf.remove(&key);
            }
        }
        (tracked, sample_eligible, sample_ns)
    }

    pub fn scan_control_retransmits(&mut self, now_ns: i64) -> ControlRtxScanResult {
        let keys: Vec<u32> = self.control_snd_buf.keys().copied().collect();
        let mut jobs = Vec::new();
        for key in keys {
            let Some(info) = self.control_snd_buf.get(&key) else {
                continue;
            };
            if info.ttl_ns > 0 {
                if now_ns - info.created_at_ns >= info.ttl_ns {
                    let ptype = info.packet_type;
                    self.control_snd_buf.remove(&key);
                    return ControlRtxScanResult::Expired {
                        packet_type: ptype,
                        reason_kind: 1,
                    };
                }
            } else {
                let mut max_retries = self.cfg.control_max_retries;
                let mut packet_ttl = self.cfg.control_packet_ttl_ns;
                if self.is_setup_control(info.packet_type) {
                    if max_retries < 120 {
                        max_retries = 120;
                    }
                    if packet_ttl < 300_000_000_000 {
                        packet_ttl = 300_000_000_000;
                    }
                }
                let expired_by_ttl = now_ns - info.created_at_ns >= packet_ttl;
                let exceeded_retries = info.retries >= max_retries;
                if expired_by_ttl || exceeded_retries {
                    let ptype = info.packet_type;
                    self.control_snd_buf.remove(&key);
                    return ControlRtxScanResult::Expired {
                        packet_type: ptype,
                        reason_kind: if exceeded_retries { 3 } else { 2 },
                    };
                }
            }

            if !info.dispatched || now_ns - info.last_sent_at_ns < info.current_rto_ns {
                continue;
            }
            jobs.push(ControlRtxJob {
                key,
                priority: info.priority,
                packet_type: info.packet_type,
                seq_num: info.seq_num,
                frag_id: info.frag_id,
                total_frags: info.total_frags,
                ttl_ns: info.ttl_ns,
                payload: info.payload.clone(),
            });
        }
        ControlRtxScanResult::Jobs(jobs)
    }

    pub fn mark_control_retransmitted(&mut self, key: u32, now_ns: i64) {
        let base_floor = self.current_control_base_rto();
        let is_setup = self
            .control_snd_buf
            .get(&key)
            .map(|i| self.is_setup_control(i.packet_type))
            .unwrap_or(false);
        if let Some(info) = self.control_snd_buf.get_mut(&key) {
            info.last_sent_at_ns = now_ns;
            info.dispatched = false;
            info.retries += 1;
            info.sample_eligible = false;
            let (growth, floor_rto) = if is_setup {
                (
                    SETUP_CONTROL_RTO_GROWTH_FACTOR,
                    base_floor.min(350_000_000),
                )
            } else {
                (CONTROL_RETRANSMIT_RTO_GROWTH_FACTOR, base_floor)
            };
            let grown = (info.current_rto_ns as f64 * growth) as i64;
            info.current_rto_ns = clamp_i64(grown, floor_rto, self.cfg.control_max_rto_ns);
        }
    }

    pub fn clear_all(&mut self, clear_control: bool) {
        self.snd_buf.clear();
        self.rcv_buf.clear();
        if clear_control {
            self.control_snd_buf.clear();
        }
        self.first_nack_seen.clear();
        self.last_nack_sent.clear();
    }

    pub fn clear_outbound(&mut self, clear_control: bool) -> (Vec<u16>, Vec<u16>) {
        let snd_keys: Vec<u16> = self.snd_buf.keys().copied().collect();
        let nack_keys: Vec<u16> = self.last_nack_sent.keys().copied().collect();
        self.snd_buf.clear();
        if clear_control {
            self.control_snd_buf.clear();
        }
        self.first_nack_seen.clear();
        self.last_nack_sent.clear();
        (snd_keys, nack_keys)
    }

    pub fn clear_snd_only(&mut self) -> Vec<u16> {
        let snd_keys: Vec<u16> = self.snd_buf.keys().copied().collect();
        self.snd_buf.clear();
        snd_keys
    }

    pub fn clear_rcv_only(&mut self) {
        self.rcv_buf.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cfg() -> ArqCoreConfig {
        ArqCoreConfig {
            window_size: 100,
            receive_window_size: 200,
            limit: 80,
            rto_ns: 200_000_000,
            max_rto_ns: 3_000_000_000,
            data_packet_ttl_ns: 30_000_000_000,
            max_data_retries: 5,
            enable_control_reliability: true,
            control_rto_ns: 500_000_000,
            control_max_rto_ns: 4_000_000_000,
            control_max_retries: 10,
            control_packet_ttl_ns: 60_000_000_000,
            data_nack_max_gap: 16,
            data_nack_initial_delay_ns: 0,
            data_nack_repeat_interval_ns: 500_000_000,
            setup_control_syn_type: PACKET_STREAM_SYN,
            setup_control_socks5_type: PACKET_SOCKS5_SYN,
        }
    }

    #[test]
    fn adaptive_rto_matches_rfc6298_variant() {
        let st = update_adaptive_rto(AdaptiveRtoState::default(), 500_000_000, 200_000_000, 3_000_000_000);
        assert!(st.initialized);
        assert_eq!(st.srtt_ns, 500_000_000);
        assert_eq!(st.rttvar_ns, 250_000_000);
        assert_eq!(st.current_base_ns, 1_500_000_000);
    }

    #[test]
    fn retransmit_priority_oldest_first() {
        let mut core = MdArqCore::new(test_cfg());
        core.snd_nxt = 100;
        let kinds = core.retransmit_priority_kinds(&[95, 50, 99, 10, 60]);
        // window_size=100 => front_budget=10 >= 5, all high priority
        assert!(kinds.iter().all(|&b| b));

        let mut small = test_cfg();
        small.window_size = 10; // front_budget = 1
        let mut core2 = MdArqCore::new(small);
        core2.snd_nxt = 100;
        let kinds2 = core2.retransmit_priority_kinds(&[95, 50, 99, 10, 60]);
        assert_eq!(kinds2, vec![false, false, false, true, false]);
    }

    #[test]
    fn rcv_out_of_order_and_nack() {
        let mut core = MdArqCore::new(test_cfg());
        assert_eq!(core.rcv_insert(2, b"cc".to_vec()), 3);
        let nacks = core.nack_candidates_on_receive(2, 1_000_000_000);
        assert_eq!(nacks, vec![0, 1]);
        assert_eq!(core.rcv_insert(0, b"aa".to_vec()), 3);
        assert_eq!(core.rcv_insert(1, b"bb".to_vec()), 3);
        let (cnt, merged) = core.rcv_drain_contiguous();
        assert_eq!(cnt, 3);
        assert_eq!(merged, b"aabbcc");
        assert_eq!(core.rcv_nxt, 3);
    }
}
