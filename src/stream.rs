use std::collections::{HashMap, VecDeque};
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Instant;

use parking_lot::Mutex;
use sing::{AsyncStream, CancelToken};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;

use crate::masterdns::{
    PACKET_SOCKS5_SYN, PACKET_STREAM_CLOSE_WRITE, PACKET_STREAM_DATA, PACKET_STREAM_DATA_ACK,
    PACKET_STREAM_DATA_NACK, PACKET_STREAM_RESEND, PACKET_STREAM_RST, PACKET_STREAM_SYN,
    is_packable_control_packet,
};
use crate::masterdns_arq::{
    ArqCoreConfig, ControlRtxScanResult, DataRtxScanResult, MdArqCore,
};
use crate::masterdns_mlq::MlqCore;
use crate::proto::{
    control_ack_for, default_packet_priority, is_close_stream_packet, reverse_control_ack_for,
};

#[derive(Clone, Debug)]
pub struct TxItem {
    pub packet_type: u8,
    pub stream_id: u16,
    pub sequence_num: u16,
    pub fragment_id: u8,
    pub total_fragments: u8,
    pub compression_type: u8,
    pub payload: Vec<u8>,
}

pub struct StreamInner {
    pub arq: MdArqCore,
    pub mlq: MlqCore,
    pub tx_items: HashMap<u64, TxItem>,
    pub rx_bytes: VecDeque<u8>,
    pub chunk_size: usize,
    pub compression_type: u8,
    pub connect_result: Option<u8>,
    pub peer_closed_write: bool,
    pub local_closed_write: bool,
    pub reset: bool,
    pub closed: bool,
    pub read_waker: Option<Waker>,
    pub write_waker: Option<Waker>,
    pub connect_waker: Option<Waker>,
}

impl StreamInner {
    pub fn tx_key(packet_type: u8, seq_num: u16, frag_id: u8) -> u64 {
        (u64::from(packet_type) << 24) | (u64::from(seq_num) << 8) | u64::from(frag_id)
    }

    pub fn push_tx(&mut self, priority: i32, item: TxItem) -> bool {
        if self.closed {
            return false;
        }
        let key = Self::tx_key(item.packet_type, item.sequence_num, item.fragment_id);
        self.tx_items.insert(key, item);
        let _ = self.mlq.push(priority, key);
        true
    }

    pub fn wake_all(&mut self) {
        if let Some(w) = self.read_waker.take() {
            w.wake();
        }
        if let Some(w) = self.write_waker.take() {
            w.wake();
        }
        if let Some(w) = self.connect_waker.take() {
            w.wake();
        }
    }
}

pub struct ArqStreamHandle {
    pub stream_id: u16,
    pub inner: Mutex<StreamInner>,
    pub tx_notify: Arc<Notify>,
    pub epoch: Instant,
}

impl ArqStreamHandle {
    pub fn new(
        stream_id: u16,
        arq_cfg: ArqCoreConfig,
        chunk_size: usize,
        compression_type: u8,
        tx_notify: Arc<Notify>,
        epoch: Instant,
    ) -> Arc<Self> {
        let mut cfg = arq_cfg;
        cfg.setup_control_syn_type = PACKET_STREAM_SYN;
        cfg.setup_control_socks5_type = PACKET_SOCKS5_SYN;
        Arc::new(Self {
            stream_id,
            inner: Mutex::new(StreamInner {
                arq: MdArqCore::new(cfg),
                mlq: MlqCore::new(128),
                tx_items: HashMap::with_capacity(128),
                rx_bytes: VecDeque::new(),
                chunk_size: chunk_size.max(16),
                compression_type,
                connect_result: None,
                peer_closed_write: false,
                local_closed_write: false,
                reset: false,
                closed: false,
                read_waker: None,
                write_waker: None,
                connect_waker: None,
            }),
            tx_notify,
            epoch,
        })
    }

    #[inline]
    pub fn now_ns(&self) -> i64 {
        self.epoch.elapsed().as_nanos() as i64
    }

    pub fn has_tx_ready(&self) -> bool {
        self.inner.lock().mlq.size() > 0
    }

    pub fn pop_next_tx(&self) -> Option<TxItem> {
        let now_ns = self.now_ns();
        let mut st = self.inner.lock();
        while let Some((key, _)) = st.mlq.pop() {
            let Some(item) = st.tx_items.remove(&key) else {
                continue;
            };
            let is_data = matches!(
                item.packet_type,
                PACKET_STREAM_DATA | PACKET_STREAM_RESEND
            );
            if is_data && !st.arq.snd_buf.contains_key(&item.sequence_num) {
                continue;
            }
            st.arq.note_tx_dequeued(
                is_data,
                item.packet_type,
                item.sequence_num,
                item.fragment_id,
                now_ns,
            );
            return Some(item);
        }
        None
    }

    pub fn pop_packable_control(&self) -> Option<TxItem> {
        let now_ns = self.now_ns();
        let mut st = self.inner.lock();
        let keys = st.mlq.keys_up_to(2);
        for key in keys {
            let is_packable = st
                .tx_items
                .get(&key)
                .is_some_and(|it| is_packable_control_packet(it.packet_type, it.payload.len()));
            if is_packable {
                let _ = st.mlq.remove_by_key(key);
                if let Some(item) = st.tx_items.remove(&key) {
                    st.arq.note_tx_dequeued(
                        false,
                        item.packet_type,
                        item.sequence_num,
                        item.fragment_id,
                        now_ns,
                    );
                    return Some(item);
                }
            }
        }
        None
    }

    pub fn send_reliable_control(
        &self,
        packet_type: u8,
        seq_num: u16,
        frag_id: u8,
        total_frags: u8,
        payload: Vec<u8>,
        ttl_ns: i64,
    ) {
        let now_ns = self.now_ns();
        let prio = default_packet_priority(packet_type);
        let ack_type = control_ack_for(packet_type).unwrap_or(0);
        {
            let mut st = self.inner.lock();
            if st.closed {
                return;
            }
            let item = TxItem {
                packet_type,
                stream_id: self.stream_id,
                sequence_num: seq_num,
                fragment_id: frag_id,
                total_fragments: total_frags,
                compression_type: 0,
                payload: payload.clone(),
            };
            let ok = st.push_tx(prio, item);
            st.arq.ctrl_insert(
                packet_type,
                seq_num,
                frag_id,
                total_frags,
                ack_type,
                prio,
                ttl_ns,
                payload,
                now_ns,
                ok,
            );
        }
        self.tx_notify.notify_one();
    }

    pub fn send_unreliable_control(
        &self,
        packet_type: u8,
        seq_num: u16,
        frag_id: u8,
        total_frags: u8,
    ) {
        let prio = default_packet_priority(packet_type);
        {
            let mut st = self.inner.lock();
            if st.closed {
                return;
            }
            let item = TxItem {
                packet_type,
                stream_id: self.stream_id,
                sequence_num: seq_num,
                fragment_id: frag_id,
                total_fragments: total_frags,
                compression_type: 0,
                payload: Vec::new(),
            };
            st.push_tx(prio, item);
        }
        self.tx_notify.notify_one();
    }

    pub fn on_inbound_data(&self, seq_num: u16, payload: Vec<u8>) {
        let now_ns = self.now_ns();
        let mut notify = false;
        {
            let mut st = self.inner.lock();
            if st.closed || st.reset {
                return;
            }
            let status = st.arq.rcv_insert(seq_num, payload);
            if status == 0 || status == 2 || status == 3 {
                let ack = TxItem {
                    packet_type: PACKET_STREAM_DATA_ACK,
                    stream_id: self.stream_id,
                    sequence_num: seq_num,
                    fragment_id: 0,
                    total_fragments: 0,
                    compression_type: 0,
                    payload: Vec::new(),
                };
                st.push_tx(default_packet_priority(PACKET_STREAM_DATA_ACK), ack);
                notify = true;
            }
            if status == 2 || status == 3 {
                let nacks = st.arq.nack_candidates_on_receive(seq_num, now_ns);
                for missing in nacks {
                    st.arq.note_nack_sent(missing, now_ns);
                    let nack = TxItem {
                        packet_type: PACKET_STREAM_DATA_NACK,
                        stream_id: self.stream_id,
                        sequence_num: missing,
                        fragment_id: 0,
                        total_fragments: 0,
                        compression_type: 0,
                        payload: Vec::new(),
                    };
                    st.push_tx(default_packet_priority(PACKET_STREAM_DATA_NACK), nack);
                }
                let (cnt, merged) = st.arq.rcv_drain_contiguous();
                if cnt > 0 && !merged.is_empty() {
                    st.rx_bytes.extend(merged);
                    if let Some(w) = st.read_waker.take() {
                        w.wake();
                    }
                }
            }
        }
        if notify {
            self.tx_notify.notify_one();
        }
    }

    pub fn on_data_ack(&self, seq_num: u16) {
        let now_ns = self.now_ns();
        let mut st = self.inner.lock();
        let (handled, below_limit, sample_ok, sample_ns) = st.arq.snd_ack(seq_num, now_ns);
        if handled {
            if sample_ok {
                st.arq.note_data_sample(sample_ns);
            }
            if below_limit
                && let Some(w) = st.write_waker.take()
            {
                w.wake();
            }
        }
    }

    pub fn on_data_nack(&self, seq_num: u16) {
        let now_ns = self.now_ns();
        let mut notify = false;
        {
            let mut st = self.inner.lock();
            if let Some((prev_ns, comp, _ttl, data)) = st.arq.snd_nack_prepare(seq_num, now_ns) {
                let item = TxItem {
                    packet_type: PACKET_STREAM_RESEND,
                    stream_id: self.stream_id,
                    sequence_num: seq_num,
                    fragment_id: 0,
                    total_fragments: 1,
                    compression_type: comp,
                    payload: data,
                };
                let ok = st.push_tx(default_packet_priority(PACKET_STREAM_RESEND), item);
                st.arq.snd_nack_finish(seq_num, ok, now_ns, prev_ns);
                notify = ok;
            }
        }
        if notify {
            self.tx_notify.notify_one();
        }
    }

    pub fn on_control_ack(&self, ack_type: u8, seq_num: u16, frag_id: u8) -> bool {
        let Some(origin) = reverse_control_ack_for(ack_type) else {
            return false;
        };
        let now_ns = self.now_ns();
        let is_close = is_close_stream_packet(origin);
        let mut st = self.inner.lock();
        let (tracked, sample_ok, sample_ns) =
            st.arq.ctrl_ack(origin, seq_num, frag_id, is_close, now_ns);
        if tracked && sample_ok {
            st.arq.note_control_sample(sample_ns);
        }
        tracked
    }

    pub fn set_connect_result(&self, reply: u8) {
        let mut st = self.inner.lock();
        if st.connect_result.is_none() {
            st.connect_result = Some(reply);
            if let Some(w) = st.connect_waker.take() {
                w.wake();
            }
        }
    }

    pub fn mark_peer_close_write(&self) {
        let mut st = self.inner.lock();
        st.peer_closed_write = true;
        if let Some(w) = st.read_waker.take() {
            w.wake();
        }
    }

    pub fn mark_reset(&self) {
        let mut st = self.inner.lock();
        st.reset = true;
        st.closed = true;
        st.mlq.clear();
        st.tx_items.clear();
        st.arq.clear_all(true);
        st.wake_all();
    }

    pub fn tick_retransmits(&self) -> bool {
        let now_ns = self.now_ns();
        let mut any_queued = false;
        {
            let mut st = self.inner.lock();
            if st.closed || st.reset {
                return false;
            }
            let draining = st.local_closed_write;
            match st.arq.scan_data_retransmits(now_ns, draining) {
                DataRtxScanResult::Jobs(jobs) => {
                    for job in jobs {
                        let prio = if job.high_priority { 1 } else { 2 };
                        let item = TxItem {
                            packet_type: PACKET_STREAM_RESEND,
                            stream_id: self.stream_id,
                            sequence_num: job.sn,
                            fragment_id: 0,
                            total_fragments: 1,
                            compression_type: job.compression_type,
                            payload: job.data,
                        };
                        if st.push_tx(prio, item) {
                            st.arq.mark_data_retransmitted(job.sn, now_ns, draining);
                            any_queued = true;
                        }
                    }
                }
                DataRtxScanResult::TtlExpired | DataRtxScanResult::RetryExceeded => {
                    st.reset = true;
                    st.closed = true;
                    st.wake_all();
                    return false;
                }
            }

            match st.arq.scan_control_retransmits(now_ns) {
                ControlRtxScanResult::Jobs(jobs) => {
                    for job in jobs {
                        let item = TxItem {
                            packet_type: job.packet_type,
                            stream_id: self.stream_id,
                            sequence_num: job.seq_num,
                            fragment_id: job.frag_id,
                            total_fragments: job.total_frags,
                            compression_type: 0,
                            payload: job.payload,
                        };
                        if st.push_tx(job.priority, item) {
                            st.arq.mark_control_retransmitted(job.key, now_ns);
                            any_queued = true;
                        }
                    }
                }
                ControlRtxScanResult::Expired { .. } => {
                    st.reset = true;
                    st.closed = true;
                    st.wake_all();
                    return false;
                }
            }

            let gap_nacks = st.arq.nack_gap_recovery_candidates(now_ns);
            for missing in gap_nacks {
                st.arq.note_nack_sent(missing, now_ns);
                let nack = TxItem {
                    packet_type: PACKET_STREAM_DATA_NACK,
                    stream_id: self.stream_id,
                    sequence_num: missing,
                    fragment_id: 0,
                    total_fragments: 0,
                    compression_type: 0,
                    payload: Vec::new(),
                };
                if st.push_tx(default_packet_priority(PACKET_STREAM_DATA_NACK), nack) {
                    any_queued = true;
                }
            }
        }
        if any_queued {
            self.tx_notify.notify_one();
        }
        any_queued
    }
}

pub fn default_arq_config(
    window_size: usize,
    initial_rto_secs: f64,
    max_rto_secs: f64,
    nack_max_gap: i32,
) -> ArqCoreConfig {
    let win = window_size.clamp(16, 16384);
    let rto_ns = ((initial_rto_secs.max(0.05)) * 1_000_000_000.0) as i64;
    let max_rto_ns = ((max_rto_secs.max(initial_rto_secs).max(0.5)) * 1_000_000_000.0) as i64;
    ArqCoreConfig {
        window_size: win,
        receive_window_size: win * 2,
        limit: win,
        rto_ns,
        max_rto_ns,
        data_packet_ttl_ns: 60_000_000_000,
        max_data_retries: 20,
        enable_control_reliability: true,
        control_rto_ns: rto_ns,
        control_max_rto_ns: max_rto_ns,
        control_max_retries: 20,
        control_packet_ttl_ns: 60_000_000_000,
        data_nack_max_gap: nack_max_gap,
        data_nack_initial_delay_ns: 0,
        data_nack_repeat_interval_ns: 250_000_000,
        setup_control_syn_type: PACKET_STREAM_SYN,
        setup_control_socks5_type: PACKET_SOCKS5_SYN,
    }
}

/// Async stream backed by [`ArqStreamHandle`] implementing [`AsyncRead`], [`AsyncWrite`], and [`AsyncStream`].
pub struct MasterDnsStream {
    handle: Arc<ArqStreamHandle>,
    dropped: bool,
}

impl MasterDnsStream {
    pub fn new(handle: Arc<ArqStreamHandle>) -> Self {
        Self {
            handle,
            dropped: false,
        }
    }

    pub fn stream_id(&self) -> u16 {
        self.handle.stream_id
    }

    pub async fn wait_connected(&self, cancel: &CancelToken) -> io::Result<u8> {
        let wait_fut = poll_fn(|cx| {
            let mut st = self.handle.inner.lock();
            if let Some(rep) = st.connect_result {
                return Poll::Ready(Ok(rep));
            }
            if st.reset || st.closed {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "masterdns: stream reset during connect",
                )));
            }
            st.connect_waker = Some(cx.waker().clone());
            Poll::Pending
        });

        tokio::select! {
            _ = cancel.cancelled() => Err(io::Error::new(io::ErrorKind::TimedOut, "masterdns: connect timeout")),
            res = wait_fut => res,
        }
    }
}

impl Drop for MasterDnsStream {
    fn drop(&mut self) {
        if self.dropped {
            return;
        }
        self.dropped = true;
        let need_rst = {
            let st = self.handle.inner.lock();
            !st.closed && !st.reset && !st.local_closed_write
        };
        if need_rst {
            self.handle
                .send_unreliable_control(PACKET_STREAM_RST, 0, 0, 0);
        }
    }
}

impl AsyncRead for MasterDnsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut st = self.handle.inner.lock();
        if !st.rx_bytes.is_empty() {
            let n = buf.remaining().min(st.rx_bytes.len());
            let (front, back) = st.rx_bytes.as_slices();
            if n <= front.len() {
                buf.put_slice(&front[..n]);
            } else {
                let first_len = front.len();
                buf.put_slice(front);
                buf.put_slice(&back[..n - first_len]);
            }
            st.rx_bytes.drain(..n);
            return Poll::Ready(Ok(()));
        }
        if st.peer_closed_write && st.arq.rcv_buf.is_empty() {
            return Poll::Ready(Ok(()));
        }
        if st.reset {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "masterdns: stream reset by peer",
            )));
        }
        if st.closed {
            return Poll::Ready(Ok(()));
        }
        st.read_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for MasterDnsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let now_ns = self.handle.now_ns();
        let mut pushed_any = false;
        let poll_res = {
            let mut st = self.handle.inner.lock();
            if st.reset {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "masterdns: stream reset",
                )));
            }
            if st.closed || st.local_closed_write {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "masterdns: stream write closed",
                )));
            }
            if st.arq.snd_buf.len() >= st.arq.cfg.limit {
                st.write_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let chunk = st.chunk_size;
            let comp = st.compression_type;
            let mut written = 0usize;
            while written < data.len() && st.arq.snd_buf.len() < st.arq.cfg.limit {
                let end = (written + chunk).min(data.len());
                let slice = data[written..end].to_vec();
                let (sn, _) = st.arq.snd_insert_next(slice.clone(), comp, 0, now_ns);
                let item = TxItem {
                    packet_type: PACKET_STREAM_DATA,
                    stream_id: self.handle.stream_id,
                    sequence_num: sn,
                    fragment_id: 0,
                    total_fragments: 1,
                    compression_type: comp,
                    payload: slice,
                };
                if !st.push_tx(default_packet_priority(PACKET_STREAM_DATA), item) {
                    st.arq.snd_mark_enqueue_failed(sn, now_ns);
                } else {
                    pushed_any = true;
                }
                written = end;
            }
            Poll::Ready(Ok(written))
        };
        if pushed_any {
            self.handle.tx_notify.notify_one();
        }
        poll_res
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.handle.tx_notify.notify_one();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let should_send = {
            let mut st = self.handle.inner.lock();
            if !st.local_closed_write {
                st.local_closed_write = true;
                true
            } else {
                false
            }
        };
        if should_send {
            self.handle.send_reliable_control(
                PACKET_STREAM_CLOSE_WRITE,
                0,
                0,
                0,
                Vec::new(),
                30_000_000_000,
            );
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncStream for MasterDnsStream {}
