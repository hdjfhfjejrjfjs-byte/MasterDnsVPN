use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use parking_lot::{Mutex, RwLock};
use rand::RngCore;
use sing::uot::{LEGACY_VERSION, UotConn, UotRequest, VERSION as UOT_V2_VERSION, request_destination};
use sing::{
    ArcPacketConn, AsyncPacketConn, BoxStream, CancelToken, Dialer, PacketBuf, Socksaddr,
    SystemDialer,
};
use tokio::sync::{Notify, oneshot};

use crate::masterdns::{
    COMP_OFF, DEFAULT_MIN_COMP_SIZE, PACKET_ERROR_DROP, PACKET_MTU_DOWN_REQ, PACKET_MTU_DOWN_RES,
    PACKET_MTU_UP_REQ, PACKET_MTU_UP_RES, PACKET_PACKED_CONTROL_BLOCKS, PACKET_PING, PACKET_PONG,
    PACKET_SESSION_ACCEPT, PACKET_SESSION_BUSY, PACKET_SESSION_CLOSE, PACKET_SESSION_INIT,
    PACKET_SOCKS5_SYN, PACKET_STREAM_CLOSE_READ, PACKET_STREAM_CLOSE_WRITE, PACKET_STREAM_DATA,
    PACKET_STREAM_DATA_ACK, PACKET_STREAM_DATA_NACK, PACKET_STREAM_RESEND, PACKET_STREAM_RST,
    PACKET_STREAM_SYN, SecurityCodec, VpnBuildArgs, VpnPacket,
    build_tunnel_txt_question_packet_prepared, calculate_max_encoded_qname_chars,
    extract_vpn_response, header_raw_size, is_packable_control_packet, prepare_tunnel_domain_qname,
    vpn_build_raw, vpn_build_raw_auto,
};
use crate::masterdns_domain::DNS_RECORD_TYPE_TXT;
use crate::proto::{
    ENCRYPTION_NONE, PACKED_CONTROL_BLOCK_SIZE, SESSION_ACCEPT_PAYLOAD_SIZE,
    SESSION_INIT_PAYLOAD_SIZE, SOCKS5_REPLY_SUCCESS, SessionAcceptPayload,
    append_packed_control_block, calculate_max_packed_blocks, control_ack_for,
    encode_socks5_target, for_each_packed_control_block, fragment_payload, is_close_stream_packet,
    pack_compression_pair, parse_resolver_entries, reverse_control_ack_for, socks_reply_for_packet,
    split_compression_pair,
};
use crate::stream::{ArqStreamHandle, MasterDnsStream, TxItem, default_arq_config};

pub const LEVEL_DEBUG: u8 = 0;
pub const LEVEL_INFO: u8 = 1;
pub const LEVEL_WARN: u8 = 2;
pub const LEVEL_ERROR: u8 = 3;

const MTU_PROBE_CODE_LEN: usize = 4;
const MIN_UPLOAD_MTU_FLOOR: usize = 10;
const MIN_DOWNLOAD_MTU_FLOOR: usize = SESSION_ACCEPT_PAYLOAD_SIZE;
const EDNS_SAFE_UDP_SIZE: u16 = 4096;

pub type LogSink = Arc<dyn Fn(u8, &str) + Send + Sync>;
pub type SocketObserver = Arc<dyn Fn(&str, SocketAddr) + Send + Sync>;
pub type TuneFn = Box<dyn FnOnce(&mut ClientConfig) + Send>;

/// Server's SOCKS5 reply code when a stream connect fails (`lib.ConnectError` parity).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectError {
    pub reply: u8,
}

impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let desc = match self.reply {
            0x01 => "general failure",
            0x02 => "connection not allowed by the server",
            0x03 => "network unreachable",
            0x04 => "host unreachable",
            0x05 => "connection refused",
            0x06 => "TTL expired",
            0x07 => "command not supported",
            0x08 => "address type not supported",
            r => return write!(f, "connect failed: reply {r}"),
        };
        write!(f, "connect failed: {desc}")
    }
}

impl std::error::Error for ConnectError {}

#[derive(Debug)]
pub enum ClientError {
    NotReady,
    ConnectTimeout,
    NoStreamId,
    Connect(ConnectError),
    Config(String),
    Io(io::Error),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotReady => f.write_str("session is not ready"),
            Self::ConnectTimeout => f.write_str("connect timeout"),
            Self::NoStreamId => f.write_str("no free stream id"),
            Self::Connect(c) => fmt::Display::fmt(c, f),
            Self::Config(s) => f.write_str(s),
            Self::Io(e) => fmt::Display::fmt(e, f),
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Connect(c) => Some(c),
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for ClientError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl ClientError {
    pub fn into_io_error(self) -> io::Error {
        match self {
            Self::NotReady => io::Error::new(io::ErrorKind::NotConnected, Self::NotReady),
            Self::ConnectTimeout => io::Error::new(io::ErrorKind::TimedOut, Self::ConnectTimeout),
            Self::NoStreamId => io::Error::new(io::ErrorKind::AddrInUse, Self::NoStreamId),
            Self::Connect(ce) => {
                let kind = match ce.reply {
                    0x02 => io::ErrorKind::PermissionDenied,
                    0x03 | 0x04 => io::ErrorKind::HostUnreachable,
                    0x05 => io::ErrorKind::ConnectionRefused,
                    0x06 => io::ErrorKind::TimedOut,
                    _ => io::ErrorKind::Other,
                };
                io::Error::new(kind, ce)
            }
            Self::Config(s) => io::Error::new(io::ErrorKind::InvalidInput, s),
            Self::Io(e) => e,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ClientConfig {
    pub domains: Vec<String>,
    pub resolvers: Vec<SocketAddr>,
    pub protocol_type: String,
    pub data_encryption_method: u8,
    pub encryption_key: String,
    pub resolver_balancing_strategy: u8,
    pub packet_duplication_count: usize,
    pub setup_packet_duplication_count: usize,
    pub upload_compression_type: u8,
    pub download_compression_type: u8,
    pub compression_min_size: usize,
    pub base_encode_data: bool,
    pub min_upload_mtu: usize,
    pub max_upload_mtu: usize,
    pub min_download_mtu: usize,
    pub max_download_mtu: usize,
    pub mtu_test_timeout: f64,
    pub mtu_test_retries: usize,
    pub mtu_test_parallelism: usize,
    pub auto_remove_low_mtu_servers: bool,
    pub recheck_inactive_servers_enabled: bool,
    pub auto_disable_timeout_servers: bool,
    pub rx_tx_workers: usize,
    pub tunnel_process_workers: usize,
    pub arq_window_size: usize,
    pub arq_initial_rto_seconds: f64,
    pub arq_max_rto_seconds: f64,
    pub arq_data_nack_max_gap: usize,
    pub ping_aggressive_interval: f64,
    pub ping_idle_interval: f64,
    pub packets_per_batch: usize,
    pub listen_port: u16,
    pub local_dns_enabled: bool,
    pub local_dns_cache_persist: bool,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            domains: Vec::new(),
            resolvers: Vec::new(),
            protocol_type: "SOCKS5".to_string(),
            data_encryption_method: 1,
            encryption_key: String::new(),
            resolver_balancing_strategy: 5,
            packet_duplication_count: 2,
            setup_packet_duplication_count: 2,
            upload_compression_type: COMP_OFF,
            download_compression_type: COMP_OFF,
            compression_min_size: DEFAULT_MIN_COMP_SIZE,
            base_encode_data: false,
            min_upload_mtu: 24,
            max_upload_mtu: 180,
            min_download_mtu: 64,
            max_download_mtu: 1200,
            mtu_test_timeout: 2.0,
            mtu_test_retries: 2,
            mtu_test_parallelism: 16,
            auto_remove_low_mtu_servers: true,
            recheck_inactive_servers_enabled: true,
            auto_disable_timeout_servers: true,
            rx_tx_workers: 4,
            tunnel_process_workers: 4,
            arq_window_size: 512,
            arq_initial_rto_seconds: 0.30,
            arq_max_rto_seconds: 3.0,
            arq_data_nack_max_gap: 32,
            ping_aggressive_interval: 0.05,
            ping_idle_interval: 0.40,
            packets_per_batch: 4,
            listen_port: 0,
            local_dns_enabled: false,
            local_dns_cache_persist: false,
        }
    }
}

pub struct Options {
    pub domains: Vec<String>,
    pub resolvers: Vec<String>,
    pub encryption_method: u8,
    pub encryption_key: String,
    pub mode: String,
    pub log_level: String,
    pub log: Option<LogSink>,
    pub dialer: Option<Arc<dyn Dialer>>,
    pub socket_observer: Option<SocketObserver>,
    pub uot_enabled: bool,
    pub uot_version: u8,
    pub tune: Option<TuneFn>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            domains: Vec::new(),
            resolvers: Vec::new(),
            encryption_method: 1,
            encryption_key: String::new(),
            mode: "socks5".to_string(),
            log_level: "info".to_string(),
            log: None,
            dialer: None,
            socket_observer: None,
            uot_enabled: false,
            uot_version: 0,
            tune: None,
        }
    }
}

/// One pre-run MTU probe query and answer validator (`Client::tunnel_probes`).
pub struct TunnelProbe {
    pub name: &'static str,
    pub query: Vec<u8>,
    base64_reply: bool,
    expected_packet_type: u8,
    code: u32,
    expected_size: usize,
    expected_payload_len: usize,
}

impl TunnelProbe {
    pub fn check(&self, response: &[u8]) -> Result<(), String> {
        check_mtu_probe_answer(
            response,
            self.base64_reply,
            self.expected_packet_type,
            self.code,
            self.expected_size,
            self.expected_payload_len,
        )
    }
}

fn check_mtu_probe_answer(
    response: &[u8],
    base64_reply: bool,
    packet_type: u8,
    code: u32,
    expected_size: usize,
    expected_payload_len: usize,
) -> Result<(), String> {
    let pkt = extract_vpn_response(response, base64_reply)
        .map_err(|e| format!("no tunnel answer: {e}"))?;
    if pkt.packet_type != packet_type {
        return Err(format!(
            "answer is packet type {}, not {packet_type}",
            pkt.packet_type
        ));
    }
    if pkt.payload.len() != expected_payload_len || pkt.payload.len() < MTU_PROBE_CODE_LEN + 2 {
        return Err(format!(
            "answer carries {} bytes, not {expected_payload_len}",
            pkt.payload.len()
        ));
    }
    let got_code = u32::from_be_bytes([
        pkt.payload[0],
        pkt.payload[1],
        pkt.payload[2],
        pkt.payload[3],
    ]);
    if got_code != code {
        return Err("answer is for another probe".to_string());
    }
    let got_size = usize::from(u16::from_be_bytes([pkt.payload[4], pkt.payload[5]]));
    if got_size != expected_size {
        return Err(format!("server saw {got_size} bytes, not {expected_size}"));
    }
    Ok(())
}

#[derive(Clone)]
struct PreparedDomain {
    raw: String,
    normalized: Vec<u8>,
    qname: Vec<u8>,
    max_upload_payload: usize,
}

#[derive(Clone)]
struct ResolverSlot {
    domain_idx: usize,
    addr: SocketAddr,
    active: Arc<AtomicBool>,
    rtt_us: Arc<AtomicU64>,
    sent: Arc<AtomicU64>,
    acked: Arc<AtomicU64>,
    upload_mtu: Arc<AtomicUsize>,
    download_mtu: Arc<AtomicUsize>,
}

#[derive(Clone, Copy, Default)]
struct ActiveSession {
    session_id: u8,
    session_cookie: u8,
    upload_comp: u8,
    _download_comp: u8,
    safe_upload_mtu: usize,
    safe_download_mtu: usize,
    packet_dup: usize,
    setup_dup: usize,
    arq_window: usize,
    arq_rto_secs: f64,
    arq_nack_gap: usize,
    comp_min_size: usize,
    ping_aggressive_secs: f64,
    packets_per_batch: usize,
}

struct SessionState {
    active: Option<ActiveSession>,
    streams: HashMap<u16, Arc<ArqStreamHandle>>,
    orphan_acks: Vec<TxItem>,
    rr_cursor: usize,
}

pub struct Client {
    cfg: ClientConfig,
    min_log_level: u8,
    log_sink: Option<LogSink>,
    dialer: Arc<dyn Dialer>,
    socket_observer: Option<SocketObserver>,
    codec: Arc<SecurityCodec>,
    domains: Vec<PreparedDomain>,
    slots: Vec<ResolverSlot>,
    rr_resolver: AtomicUsize,
    ready_flag: AtomicBool,
    immediate_poll: AtomicBool,
    ready_notify: Notify,
    tx_notify: Arc<Notify>,
    synced_up_mtu: AtomicUsize,
    synced_down_mtu: AtomicUsize,
    next_stream_id: AtomicU16,
    probe_waiters: Mutex<HashMap<u32, oneshot::Sender<VpnPacket>>>,
    state: RwLock<SessionState>,
    epoch: Instant,
    uot_enabled: bool,
    uot_version: u8,
}

fn parse_log_level(level: &str) -> u8 {
    match level.trim().to_ascii_lowercase().as_str() {
        "debug" => LEVEL_DEBUG,
        "warn" | "warning" => LEVEL_WARN,
        "error" => LEVEL_ERROR,
        _ => LEVEL_INFO,
    }
}

const MAX_VPN_HEADER_RAW_SIZE: usize = 11;

fn compute_max_upload_payload(codec: &SecurityCodec, domain: &[u8]) -> usize {
    let max_chars = calculate_max_encoded_qname_chars(domain);
    let max_hdr = MAX_VPN_HEADER_RAW_SIZE;
    let mut best = 0usize;
    let mut low = 1usize;
    let mut high = 512usize;
    while low <= high {
        let mid = (low + high) / 2;
        let raw_len = max_hdr + mid;
        let dummy = vec![0x5Au8; raw_len];
        let fits = codec
            .encrypt_and_encode(&dummy)
            .map(|enc| enc.len() <= max_chars)
            .unwrap_or(false);
        if fits {
            best = mid;
            low = mid + 1;
        } else {
            if mid == 1 {
                break;
            }
            high = mid - 1;
        }
    }
    best
}

fn effective_download_probe_size(target: usize) -> usize {
    let reserve = MAX_VPN_HEADER_RAW_SIZE.saturating_sub(header_raw_size(PACKET_MTU_DOWN_RES));
    target.max(MIN_DOWNLOAD_MTU_FLOOR).saturating_add(reserve).min(4096)
}

impl Client {
    pub fn new(mut opts: Options) -> Result<Arc<Self>, ClientError> {
        if opts.domains.is_empty() {
            return Err(ClientError::Config(
                "at least one tunnel domain is required".to_string(),
            ));
        }
        let resolvers =
            parse_resolver_entries(&opts.resolvers).map_err(ClientError::Config)?;
        if opts.encryption_method != ENCRYPTION_NONE && opts.encryption_key.trim().is_empty() {
            return Err(ClientError::Config(
                "encryption key is required when encryption is enabled".to_string(),
            ));
        }
        let protocol_type = match opts.mode.trim().to_ascii_lowercase().as_str() {
            "" | "socks5" | "socks" => "SOCKS5".to_string(),
            "tcp" => "TCP".to_string(),
            other => {
                return Err(ClientError::Config(format!(
                    "unknown mode '{other}': use socks5 or tcp"
                )));
            }
        };

        let mut cfg = ClientConfig {
            domains: opts.domains.clone(),
            resolvers: resolvers.clone(),
            protocol_type,
            data_encryption_method: opts.encryption_method,
            encryption_key: opts.encryption_key.clone(),
            listen_port: 0,
            local_dns_enabled: false,
            local_dns_cache_persist: false,
            ..ClientConfig::default()
        };
        if let Some(tune) = opts.tune.take() {
            tune(&mut cfg);
        }
        cfg.listen_port = 0;
        cfg.local_dns_enabled = false;
        cfg.local_dns_cache_persist = false;
        cfg.packet_duplication_count = cfg.packet_duplication_count.clamp(1, 16);
        cfg.setup_packet_duplication_count = cfg.setup_packet_duplication_count.clamp(1, 16);

        let codec = Arc::new(
            SecurityCodec::new(
                i32::from(cfg.data_encryption_method),
                cfg.encryption_key.as_bytes(),
            )
            .map_err(|e| ClientError::Config(format!("encryption setup: {e}")))?,
        );

        let mut domains = Vec::with_capacity(cfg.domains.len());
        for d in &cfg.domains {
            let (normalized, qname) = prepare_tunnel_domain_qname(d.as_bytes())
                .map_err(|e| ClientError::Config(format!("invalid domain '{d}': {e}")))?;
            let max_upload_payload = compute_max_upload_payload(&codec, &normalized);
            if max_upload_payload < MIN_UPLOAD_MTU_FLOOR {
                return Err(ClientError::Config(format!(
                    "domain '{d}' leaves only {max_upload_payload} bytes for upload payload"
                )));
            }
            domains.push(PreparedDomain {
                raw: d.clone(),
                normalized,
                qname,
                max_upload_payload,
            });
        }

        let mut slots = Vec::with_capacity(domains.len() * cfg.resolvers.len());
        for (domain_idx, _) in domains.iter().enumerate() {
            for &addr in &cfg.resolvers {
                slots.push(ResolverSlot {
                    domain_idx,
                    addr,
                    active: Arc::new(AtomicBool::new(false)),
                    rtt_us: Arc::new(AtomicU64::new(0)),
                    sent: Arc::new(AtomicU64::new(0)),
                    acked: Arc::new(AtomicU64::new(0)),
                    upload_mtu: Arc::new(AtomicUsize::new(0)),
                    download_mtu: Arc::new(AtomicUsize::new(0)),
                });
            }
        }

        let dialer = opts
            .dialer
            .unwrap_or_else(|| Arc::new(SystemDialer::default()));

        Ok(Arc::new(Self {
            min_log_level: parse_log_level(&opts.log_level),
            log_sink: opts.log,
            dialer,
            socket_observer: opts.socket_observer,
            codec,
            domains,
            slots,
            rr_resolver: AtomicUsize::new(0),
            ready_flag: AtomicBool::new(false),
            immediate_poll: AtomicBool::new(false),
            ready_notify: Notify::new(),
            tx_notify: Arc::new(Notify::new()),
            synced_up_mtu: AtomicUsize::new(0),
            synced_down_mtu: AtomicUsize::new(0),
            next_stream_id: AtomicU16::new(1),
            probe_waiters: Mutex::new(HashMap::new()),
            state: RwLock::new(SessionState {
                active: None,
                streams: HashMap::new(),
                orphan_acks: Vec::new(),
                rr_cursor: 0,
            }),
            epoch: Instant::now(),
            uot_enabled: opts.uot_enabled,
            uot_version: opts.uot_version,
            cfg,
        }))
    }

    pub fn config(&self) -> ClientConfig {
        self.cfg.clone()
    }

    pub fn ready(&self) -> bool {
        self.ready_flag.load(Ordering::Acquire)
    }

    pub async fn wait_ready(&self, cancel: &CancelToken) -> Result<(), ClientError> {
        loop {
            let notified = self.ready_notify.notified();
            if self.ready() {
                return Ok(());
            }
            tokio::select! {
                _ = cancel.cancelled() => return Err(ClientError::NotReady),
                _ = notified => {
                    if self.ready() {
                        return Ok(());
                    }
                }
            }
        }
    }

    pub fn resolvers(&self) -> (usize, usize) {
        let active = self
            .slots
            .iter()
            .filter(|s| s.active.load(Ordering::Relaxed))
            .count();
        (active, self.slots.len())
    }

    pub fn mtu(&self) -> (usize, usize) {
        (
            self.synced_up_mtu.load(Ordering::Relaxed),
            self.synced_down_mtu.load(Ordering::Relaxed),
        )
    }

    fn log(&self, level: u8, msg: impl AsRef<str>) {
        if level < self.min_log_level {
            return;
        }
        if let Some(sink) = &self.log_sink {
            sink(level, msg.as_ref());
        }
    }

    fn build_mtu_probe_payload(&self, size: usize) -> (Vec<u8>, u32, bool) {
        let len = size.max(1 + MTU_PROBE_CODE_LEN + 2);
        let mut payload = vec![0u8; len];
        rand::thread_rng().fill_bytes(&mut payload);
        let base64_reply = self.cfg.base_encode_data;
        payload[0] = u8::from(base64_reply);
        let mut code = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
        if code == 0 {
            code = 1;
            payload[1..5].copy_from_slice(&code.to_be_bytes());
        }
        (payload, code, base64_reply)
    }

    fn build_query_raw(
        &self,
        dom: &PreparedDomain,
        args: VpnBuildArgs<'_>,
        auto_compress: bool,
        min_comp_size: usize,
    ) -> Result<Vec<u8>, String> {
        let raw = if auto_compress {
            vpn_build_raw_auto(args, min_comp_size as isize).map_err(|e| e.to_string())?
        } else {
            vpn_build_raw(args).map_err(|e| e.to_string())?
        };
        let encoded = self
            .codec
            .encrypt_and_encode(&raw)
            .map_err(|e| e.to_string())?;
        build_tunnel_txt_question_packet_prepared(
            &dom.normalized,
            &dom.qname,
            &encoded,
            DNS_RECORD_TYPE_TXT,
            EDNS_SAFE_UDP_SIZE,
        )
        .map_err(|e| e.to_string())
    }

    /// Builds `"upload"` and `"download"` MTU probe DNS queries usable before `run()`.
    pub fn tunnel_probes(&self) -> Result<Vec<TunnelProbe>, ClientError> {
        let Some(dom) = self.domains.first() else {
            return Err(ClientError::Config("no tunnel domain".to_string()));
        };
        let upload_size = self.cfg.min_upload_mtu.max(MIN_UPLOAD_MTU_FLOOR);
        if upload_size > dom.max_upload_payload {
            return Err(ClientError::Config(format!(
                "domain {} leaves {} bytes for a query, less than minimum upload MTU {upload_size}",
                dom.raw, dom.max_upload_payload
            )));
        }
        let (up_payload, up_code, up_b64) = self.build_mtu_probe_payload(upload_size);
        let up_query = self
            .build_query_raw(
                dom,
                VpnBuildArgs {
                    session_id: 0,
                    packet_type: PACKET_MTU_UP_REQ,
                    session_cookie: 0,
                    stream_id: 0,
                    sequence_num: 0,
                    fragment_id: 0,
                    total_fragments: 0,
                    compression_type: COMP_OFF,
                    payload: &up_payload,
                },
                false,
                DEFAULT_MIN_COMP_SIZE,
            )
            .map_err(ClientError::Config)?;

        let down_size =
            effective_download_probe_size(self.cfg.min_download_mtu.max(MIN_DOWNLOAD_MTU_FLOOR));
        let (mut down_payload, down_code, down_b64) =
            self.build_mtu_probe_payload(upload_size.max(1 + MTU_PROBE_CODE_LEN + 2));
        down_payload[5..7].copy_from_slice(&(down_size as u16).to_be_bytes());
        let down_query = self
            .build_query_raw(
                dom,
                VpnBuildArgs {
                    session_id: 0,
                    packet_type: PACKET_MTU_DOWN_REQ,
                    session_cookie: 0,
                    stream_id: 0,
                    sequence_num: 0,
                    fragment_id: 0,
                    total_fragments: 0,
                    compression_type: COMP_OFF,
                    payload: &down_payload,
                },
                false,
                DEFAULT_MIN_COMP_SIZE,
            )
            .map_err(ClientError::Config)?;

        Ok(vec![
            TunnelProbe {
                name: "upload",
                query: up_query,
                base64_reply: up_b64,
                expected_packet_type: PACKET_MTU_UP_RES,
                code: up_code,
                expected_size: upload_size,
                expected_payload_len: 6,
            },
            TunnelProbe {
                name: "download",
                query: down_query,
                base64_reply: down_b64,
                expected_packet_type: PACKET_MTU_DOWN_RES,
                code: down_code,
                expected_size: down_size,
                expected_payload_len: down_size,
            },
        ])
    }

    #[allow(clippy::too_many_arguments)]
    async fn probe_once(
        &self,
        cancel: &CancelToken,
        pc: &dyn AsyncPacketConn,
        slot: &ResolverSlot,
        packet_type: u8,
        payload: &[u8],
        code: u32,
        timeout: Duration,
    ) -> Option<(VpnPacket, Duration)> {
        let dom = &self.domains[slot.domain_idx];
        let query = self
            .build_query_raw(
                dom,
                VpnBuildArgs {
                    session_id: 0,
                    packet_type,
                    session_cookie: 0,
                    stream_id: 0,
                    sequence_num: 0,
                    fragment_id: 0,
                    total_fragments: 0,
                    compression_type: COMP_OFF,
                    payload,
                },
                false,
                DEFAULT_MIN_COMP_SIZE,
            )
            .ok()?;

        let (tx, rx) = oneshot::channel();
        self.probe_waiters.lock().insert(code, tx);

        let started = Instant::now();
        slot.sent.fetch_add(1, Ordering::Relaxed);
        let dest = Socksaddr::from_socket_addr(slot.addr);
        if pc
            .write_packet(PacketBuf::from(query), &dest)
            .await
            .is_err()
        {
            self.probe_waiters.lock().remove(&code);
            return None;
        }

        let res = tokio::select! {
            _ = cancel.cancelled() => None,
            _ = tokio::time::sleep(timeout) => None,
            out = rx => out.ok(),
        };
        self.probe_waiters.lock().remove(&code);
        let pkt = res?;
        let rtt = started.elapsed();
        slot.acked.fetch_add(1, Ordering::Relaxed);
        slot.rtt_us
            .store(rtt.as_micros().max(1) as u64, Ordering::Relaxed);
        Some((pkt, rtt))
    }

    async fn test_slot_mtu(
        &self,
        cancel: &CancelToken,
        pc: &dyn AsyncPacketConn,
        slot_idx: usize,
    ) -> bool {
        let slot = &self.slots[slot_idx];
        let dom = &self.domains[slot.domain_idx];
        let timeout = Duration::from_secs_f64(self.cfg.mtu_test_timeout.clamp(0.15, 10.0));
        let retries = self.cfg.mtu_test_retries.clamp(1, 5);

        let min_up = self.cfg.min_upload_mtu.max(MIN_UPLOAD_MTU_FLOOR);
        let max_up = self
            .cfg
            .max_upload_mtu
            .max(min_up)
            .min(dom.max_upload_payload);
        if min_up > dom.max_upload_payload {
            return false;
        }

        let check_up = |sz: usize| async move {
            for _ in 0..retries {
                if cancel.is_cancelled() {
                    return false;
                }
                let (payload, code, _) = self.build_mtu_probe_payload(sz);
                if let Some((pkt, _)) = self
                    .probe_once(cancel, pc, slot, PACKET_MTU_UP_REQ, &payload, code, timeout)
                    .await
                    && pkt.packet_type == PACKET_MTU_UP_RES
                    && pkt.payload.len() == 6
                    && usize::from(u16::from_be_bytes([pkt.payload[4], pkt.payload[5]])) == sz
                {
                    return true;
                }
            }
            false
        };

        if !check_up(min_up).await {
            slot.active.store(false, Ordering::Release);
            return false;
        }

        let mut best_up = min_up;
        if check_up(max_up).await {
            best_up = max_up;
        } else {
            let mut lo = min_up + 1;
            let mut hi = max_up.saturating_sub(1);
            while lo <= hi {
                let mid = (lo + hi) / 2;
                if check_up(mid).await {
                    best_up = mid;
                    lo = mid + 1;
                } else {
                    if mid == 0 {
                        break;
                    }
                    hi = mid - 1;
                }
            }
        }

        let min_down = self.cfg.min_download_mtu.max(MIN_DOWNLOAD_MTU_FLOOR);
        let max_down = self.cfg.max_download_mtu.max(min_down).min(4096);

        let check_down = |sz: usize| async move {
            let wire_sz = effective_download_probe_size(sz);
            for _ in 0..retries {
                if cancel.is_cancelled() {
                    return false;
                }
                let (mut payload, code, _) =
                    self.build_mtu_probe_payload(min_up.max(1 + MTU_PROBE_CODE_LEN + 2));
                payload[5..7].copy_from_slice(&(wire_sz as u16).to_be_bytes());
                if let Some((pkt, _)) = self
                    .probe_once(cancel, pc, slot, PACKET_MTU_DOWN_REQ, &payload, code, timeout)
                    .await
                    && pkt.packet_type == PACKET_MTU_DOWN_RES
                    && pkt.payload.len() == wire_sz
                    && usize::from(u16::from_be_bytes([pkt.payload[4], pkt.payload[5]])) == wire_sz
                {
                    return true;
                }
            }
            false
        };

        if !check_down(min_down).await {
            slot.active.store(false, Ordering::Release);
            return false;
        }

        let mut best_down = min_down;
        if check_down(max_down).await {
            best_down = max_down;
        } else {
            let mut lo = min_down + 1;
            let mut hi = max_down.saturating_sub(1);
            while lo <= hi {
                let mid = (lo + hi) / 2;
                if check_down(mid).await {
                    best_down = mid;
                    lo = mid + 1;
                } else {
                    if mid == 0 {
                        break;
                    }
                    hi = mid - 1;
                }
            }
        }

        slot.upload_mtu.store(best_up, Ordering::Release);
        slot.download_mtu.store(best_down, Ordering::Release);
        slot.active.store(true, Ordering::Release);
        true
    }

    fn pick_active_slots(&self, count: usize) -> Vec<usize> {
        let active: Vec<usize> = self
            .slots
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.active.load(Ordering::Relaxed).then_some(i))
            .collect();
        if active.is_empty() {
            return Vec::new();
        }
        let want = count.max(1).min(active.len());
        let strat = self.cfg.resolver_balancing_strategy;
        if strat == 4 || strat == 5 || strat == 6 {
            let mut sorted = active.clone();
            sorted.sort_by_key(|&i| {
                let s = &self.slots[i];
                let rtt = s.rtt_us.load(Ordering::Relaxed);
                let sent = s.sent.load(Ordering::Relaxed).max(1);
                let acked = s.acked.load(Ordering::Relaxed);
                let loss_permil = sent.saturating_sub(acked) * 1000 / sent;
                (loss_permil, rtt)
            });
            sorted.truncate(want);
            return sorted;
        }
        let start = self.rr_resolver.fetch_add(1, Ordering::Relaxed);
        (0..want)
            .map(|off| active[(start + off) % active.len()])
            .collect()
    }

    async fn open_session(
        &self,
        cancel: &CancelToken,
        pc: &dyn AsyncPacketConn,
        up_mtu: usize,
        down_mtu: usize,
    ) -> Option<ActiveSession> {
        let mut verify_code = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut verify_code);
        let mut code = u32::from_be_bytes(verify_code);
        if code == 0 {
            code = 1;
            verify_code = code.to_be_bytes();
        }

        let comp_pair = pack_compression_pair(
            self.cfg.upload_compression_type,
            self.cfg.download_compression_type,
        );
        let mut init_payload = [0u8; SESSION_INIT_PAYLOAD_SIZE];
        init_payload[0] = u8::from(self.cfg.base_encode_data);
        init_payload[1] = comp_pair;
        init_payload[2..4].copy_from_slice(&(up_mtu.min(65535) as u16).to_be_bytes());
        init_payload[4..6].copy_from_slice(&(down_mtu.min(65535) as u16).to_be_bytes());
        init_payload[6..10].copy_from_slice(&verify_code);

        let timeout = Duration::from_secs_f64(self.cfg.mtu_test_timeout.clamp(0.25, 5.0));
        for _ in 0..5 {
            if cancel.is_cancelled() {
                return None;
            }
            let chosen = self.pick_active_slots(self.cfg.setup_packet_duplication_count);
            if chosen.is_empty() {
                return None;
            }
            let (tx, rx) = oneshot::channel();
            self.probe_waiters.lock().insert(code, tx);

            for idx in chosen {
                let slot = &self.slots[idx];
                let dom = &self.domains[slot.domain_idx];
                if let Ok(q) = self.build_query_raw(
                    dom,
                    VpnBuildArgs {
                        session_id: 0,
                        packet_type: PACKET_SESSION_INIT,
                        session_cookie: 0,
                        stream_id: 0,
                        sequence_num: 0,
                        fragment_id: 0,
                        total_fragments: 0,
                        compression_type: COMP_OFF,
                        payload: &init_payload,
                    },
                    false,
                    DEFAULT_MIN_COMP_SIZE,
                ) {
                    let _ = pc
                        .write_packet(PacketBuf::from(q), &Socksaddr::from_socket_addr(slot.addr))
                        .await;
                }
            }

            let waited = tokio::select! {
                _ = cancel.cancelled() => None,
                _ = tokio::time::sleep(timeout) => None,
                res = rx => res.ok(),
            };
            self.probe_waiters.lock().remove(&code);
            let Some(pkt) = waited else {
                continue;
            };
            if pkt.packet_type == PACKET_SESSION_BUSY {
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
            if pkt.packet_type != PACKET_SESSION_ACCEPT {
                continue;
            }
            let Ok(acc) = SessionAcceptPayload::decode(&pkt.payload) else {
                continue;
            };
            if acc.verify_code != verify_code || acc.session_id == 0 {
                continue;
            }
            let (up_c, down_c) = split_compression_pair(acc.compression_pair);
            let mut safe_up = up_mtu;
            let mut safe_down = down_mtu;
            let mut p_dup = self.cfg.packet_duplication_count;
            let mut s_dup = self.cfg.setup_packet_duplication_count;
            let mut arq_win = self.cfg.arq_window_size;
            let mut arq_rto = self.cfg.arq_initial_rto_seconds;
            let mut nack_gap = self.cfg.arq_data_nack_max_gap;
            let mut comp_min = self.cfg.compression_min_size;
            let mut ping_agg = self.cfg.ping_aggressive_interval;
            let mut batch_max = self.cfg.packets_per_batch;

            if acc.has_client_policy_sync {
                let pol = acc.client_policy;
                if pol.max_upload_mtu > 0 {
                    safe_up = safe_up.min(pol.max_upload_mtu);
                }
                if pol.max_download_mtu > 0 {
                    safe_down = safe_down.min(pol.max_download_mtu);
                }
                if pol.max_packet_duplication_count > 0 {
                    p_dup = p_dup.min(pol.max_packet_duplication_count);
                }
                if pol.max_setup_duplication_count > 0 {
                    s_dup = s_dup.min(pol.max_setup_duplication_count);
                }
                if pol.max_arq_window_size > 0 {
                    arq_win = arq_win.min(pol.max_arq_window_size);
                }
                arq_rto = arq_rto.max(pol.min_arq_initial_rto_seconds);
                if pol.max_arq_data_nack_max_gap > 0 {
                    nack_gap = nack_gap.min(pol.max_arq_data_nack_max_gap);
                }
                comp_min = comp_min.max(pol.min_compression_min_size);
                ping_agg = ping_agg.max(pol.min_ping_aggressive_interval);
                if pol.max_packets_per_batch > 0 {
                    batch_max = batch_max.min(pol.max_packets_per_batch);
                }
            }

            return Some(ActiveSession {
                session_id: acc.session_id,
                session_cookie: acc.session_cookie,
                upload_comp: up_c,
                _download_comp: down_c,
                safe_upload_mtu: safe_up.max(16),
                safe_download_mtu: safe_down.max(SESSION_ACCEPT_PAYLOAD_SIZE),
                packet_dup: p_dup.max(1),
                setup_dup: s_dup.max(1),
                arq_window: arq_win.max(16),
                arq_rto_secs: arq_rto.max(0.05),
                arq_nack_gap: nack_gap.max(4),
                comp_min_size: comp_min.max(32),
                ping_aggressive_secs: ping_agg.max(0.01),
                packets_per_batch: batch_max.max(1),
            });
        }
        None
    }

    fn handle_inbound_datagram(&self, raw_dns: &[u8]) {
        let Ok(pkt) = extract_vpn_response(raw_dns, self.cfg.base_encode_data) else {
            return;
        };

        match pkt.packet_type {
            PACKET_MTU_UP_RES | PACKET_MTU_DOWN_RES | PACKET_SESSION_BUSY => {
                if pkt.payload.len() >= 4 {
                    let code = u32::from_be_bytes([
                        pkt.payload[0],
                        pkt.payload[1],
                        pkt.payload[2],
                        pkt.payload[3],
                    ]);
                    if let Some(tx) = self.probe_waiters.lock().remove(&code) {
                        let _ = tx.send(pkt);
                    }
                }
            }
            PACKET_SESSION_ACCEPT => {
                if let Ok(acc) = SessionAcceptPayload::decode(&pkt.payload) {
                    let code = u32::from_be_bytes(acc.verify_code);
                    if let Some(tx) = self.probe_waiters.lock().remove(&code) {
                        let _ = tx.send(pkt);
                    }
                }
            }
            PACKET_ERROR_DROP => {
                let mut st = self.state.write();
                if let Some(active) = st.active
                    && active.session_id == pkt.session_id
                {
                    st.active = None;
                    for s in st.streams.values() {
                        s.mark_reset();
                    }
                    st.streams.clear();
                    self.ready_flag.store(false, Ordering::Release);
                    self.tx_notify.notify_waiters();
                }
            }
            PACKET_PONG => {}
            PACKET_PACKED_CONTROL_BLOCKS => {
                self.immediate_poll.store(true, Ordering::Release);
                self.tx_notify.notify_one();
                for_each_packed_control_block(
                    &pkt.payload,
                    |ptype, stream_id, seq_num, frag_id, total_frags| {
                        self.dispatch_stream_packet(
                            pkt.session_id,
                            pkt.session_cookie,
                            ptype,
                            stream_id,
                            seq_num,
                            frag_id,
                            total_frags,
                            &[],
                        );
                    },
                );
            }
            other => {
                self.immediate_poll.store(true, Ordering::Release);
                self.tx_notify.notify_one();
                self.dispatch_stream_packet(
                    pkt.session_id,
                    pkt.session_cookie,
                    other,
                    pkt.stream_id,
                    pkt.sequence_num,
                    pkt.fragment_id,
                    pkt.total_fragments,
                    &pkt.payload,
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_stream_packet(
        &self,
        session_id: u8,
        session_cookie: u8,
        packet_type: u8,
        stream_id: u16,
        seq_num: u16,
        frag_id: u8,
        total_frags: u8,
        payload: &[u8],
    ) {
        let handle = {
            let mut st = self.state.write();
            let Some(active) = st.active else {
                return;
            };
            if active.session_id != session_id || active.session_cookie != session_cookie {
                return;
            }
            let h = st.streams.get(&stream_id).cloned();
            if h.is_none()
                && let Some(ack_type) = control_ack_for(packet_type)
            {
                st.orphan_acks.push(TxItem {
                    packet_type: ack_type,
                    stream_id,
                    sequence_num: seq_num,
                    fragment_id: frag_id,
                    total_fragments: total_frags,
                    compression_type: COMP_OFF,
                    payload: Vec::new(),
                });
                self.tx_notify.notify_one();
            }
            h
        };

        let Some(stream) = handle else {
            return;
        };

        if reverse_control_ack_for(packet_type).is_some() {
            stream.on_control_ack(packet_type, seq_num, frag_id);
            return;
        }

        if let Some(ack_type) = control_ack_for(packet_type) {
            stream.send_unreliable_control(ack_type, seq_num, frag_id, total_frags);
        }

        if let Some(rep) = socks_reply_for_packet(packet_type) {
            stream.set_connect_result(rep);
            if rep != SOCKS5_REPLY_SUCCESS {
                self.state.write().streams.remove(&stream_id);
            }
            return;
        }

        match packet_type {
            PACKET_STREAM_DATA | PACKET_STREAM_RESEND => {
                stream.on_inbound_data(seq_num, payload.to_vec());
            }
            PACKET_STREAM_DATA_ACK => {
                stream.on_data_ack(seq_num);
            }
            PACKET_STREAM_DATA_NACK => {
                stream.on_data_nack(seq_num);
            }
            PACKET_STREAM_CLOSE_WRITE => {
                stream.mark_peer_close_write();
            }
            PACKET_STREAM_CLOSE_READ => {}
            PACKET_STREAM_RST => {
                stream.mark_reset();
                self.state.write().streams.remove(&stream_id);
            }
            _ => {
                if is_close_stream_packet(packet_type) {
                    stream.mark_reset();
                    self.state.write().streams.remove(&stream_id);
                }
            }
        }
    }

    fn pop_next_session_tx(&self, safe_up_mtu: usize) -> Option<TxItem> {
        let mut st = self.state.write();
        if let Some(orphan) = st.orphan_acks.pop() {
            return Some(orphan);
        }
        let stream_ids: Vec<u16> = st.streams.keys().copied().collect();
        if stream_ids.is_empty() {
            return None;
        }
        let n = stream_ids.len();
        let start = st.rr_cursor % n;
        let mut first_item: Option<TxItem> = None;
        for off in 0..n {
            let sid = stream_ids[(start + off) % n];
            if let Some(h) = st.streams.get(&sid)
                && let Some(item) = h.pop_next_tx()
            {
                st.rr_cursor = (start + off + 1) % n;
                first_item = Some(item);
                break;
            }
        }
        let item = first_item?;
        if !is_packable_control_packet(item.packet_type, item.payload.len()) {
            return Some(item);
        }

        let max_blocks = calculate_max_packed_blocks(safe_up_mtu, 80, 16);
        if max_blocks < 2 {
            return Some(item);
        }

        let mut extra = Vec::new();
        while 1 + extra.len() < max_blocks {
            if let Some(orphan) = st.orphan_acks.pop()
                && is_packable_control_packet(orphan.packet_type, orphan.payload.len())
            {
                extra.push(orphan);
                continue;
            }
            let mut found = None;
            for &sid in &stream_ids {
                if let Some(h) = st.streams.get(&sid)
                    && let Some(c) = h.pop_packable_control()
                {
                    found = Some(c);
                    break;
                }
            }
            if let Some(c) = found {
                extra.push(c);
            } else {
                break;
            }
        }

        if extra.is_empty() {
            return Some(item);
        }

        let mut buf = Vec::with_capacity((1 + extra.len()) * PACKED_CONTROL_BLOCK_SIZE);
        append_packed_control_block(
            &mut buf,
            item.packet_type,
            item.stream_id,
            item.sequence_num,
            item.fragment_id,
            item.total_fragments,
        );
        for ex in extra {
            append_packed_control_block(
                &mut buf,
                ex.packet_type,
                ex.stream_id,
                ex.sequence_num,
                ex.fragment_id,
                ex.total_fragments,
            );
        }

        Some(TxItem {
            packet_type: PACKET_PACKED_CONTROL_BLOCKS,
            stream_id: 0,
            sequence_num: 0,
            fragment_id: 0,
            total_fragments: 0,
            compression_type: COMP_OFF,
            payload: buf,
        })
    }

    async fn send_session_item(&self, pc: &dyn AsyncPacketConn, sess: ActiveSession, item: &TxItem) {
        let is_setup = matches!(item.packet_type, PACKET_STREAM_SYN | PACKET_SOCKS5_SYN);
        let dup = if is_setup {
            sess.setup_dup
        } else {
            sess.packet_dup
        };
        let slots = self.pick_active_slots(dup);
        for idx in slots {
            let slot = &self.slots[idx];
            let dom = &self.domains[slot.domain_idx];
            if let Ok(q) = self.build_query_raw(
                dom,
                VpnBuildArgs {
                    session_id: sess.session_id,
                    packet_type: item.packet_type,
                    session_cookie: sess.session_cookie,
                    stream_id: item.stream_id,
                    sequence_num: item.sequence_num,
                    fragment_id: item.fragment_id,
                    total_fragments: item.total_fragments,
                    compression_type: item.compression_type,
                    payload: &item.payload,
                },
                true,
                sess.comp_min_size,
            ) {
                let _ = pc
                    .write_packet(PacketBuf::from(q), &Socksaddr::from_socket_addr(slot.addr))
                    .await;
            }
        }
    }

    async fn send_ping(&self, pc: &dyn AsyncPacketConn, sess: ActiveSession) {
        let mut nonce = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut nonce);
        let item = TxItem {
            packet_type: PACKET_PING,
            stream_id: 0,
            sequence_num: 0,
            fragment_id: 0,
            total_fragments: 0,
            compression_type: COMP_OFF,
            payload: nonce.to_vec(),
        };
        self.send_session_item(pc, sess, &item).await;
    }

    /// Runs resolver MTU discovery, opens a session, and pumps streams until `cancel` is triggered.
    pub async fn run(self: &Arc<Self>, cancel: CancelToken) -> Result<(), ClientError> {
        let bind_dest =
            Socksaddr::from_socket_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
        let pc: ArcPacketConn = self.dialer.listen_packet(&cancel, &bind_dest).await?;

        if let Some(obs) = &self.socket_observer {
            for slot in &self.slots {
                obs("udp", slot.addr);
            }
        }
        self.log(LEVEL_INFO, "masterdns client runtime started");

        let rx_pc = pc.clone();
        let rx_client = Arc::clone(self);
        let rx_cancel = cancel.child();
        let rx_cancel_task = rx_cancel.clone();
        let rx_task = tokio::spawn(async move {
            loop {
                let mut pkt_buf = PacketBuf::with_size(65535);
                let recv_fut = rx_pc.read_packet(&mut pkt_buf);
                tokio::select! {
                    _ = rx_cancel_task.cancelled() => break,
                    res = recv_fut => {
                        match res {
                            Ok(_) if !pkt_buf.is_empty() => {
                                rx_client.handle_inbound_datagram(pkt_buf.bytes());
                            }
                            Ok(_) => {}
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        while !cancel.is_cancelled() {
            let parallelism = self.cfg.mtu_test_parallelism.clamp(1, 128);
            let sem = Arc::new(tokio::sync::Semaphore::new(parallelism));
            let mut handles = Vec::with_capacity(self.slots.len());
            for idx in 0..self.slots.len() {
                let permit_sem = sem.clone();
                let this = Arc::clone(self);
                let c_tok = cancel.clone();
                let pc_ref = pc.clone();
                handles.push(tokio::spawn(async move {
                    let _permit = permit_sem.acquire_owned().await.ok()?;
                    Some(this.test_slot_mtu(&c_tok, pc_ref.as_ref(), idx).await)
                }));
            }
            for h in handles {
                let _ = h.await;
            }
            if cancel.is_cancelled() {
                break;
            }

            let mut min_up = usize::MAX;
            let mut min_down = usize::MAX;
            let mut active_cnt = 0usize;
            for s in &self.slots {
                if s.active.load(Ordering::Acquire) {
                    active_cnt += 1;
                    min_up = min_up.min(s.upload_mtu.load(Ordering::Acquire));
                    min_down = min_down.min(s.download_mtu.load(Ordering::Acquire));
                }
            }

            if active_cnt == 0 {
                self.log(
                    LEVEL_WARN,
                    "no resolvers passed MTU probe; retrying shortly",
                );
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_millis(300)) => continue,
                }
            }

            self.synced_up_mtu.store(min_up, Ordering::Release);
            self.synced_down_mtu.store(min_down, Ordering::Release);

            let Some(sess) = self
                .open_session(&cancel, pc.as_ref(), min_up, min_down)
                .await
            else {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_millis(250)) => continue,
                }
            };

            self.synced_up_mtu
                .store(sess.safe_upload_mtu, Ordering::Release);
            self.synced_down_mtu
                .store(sess.safe_download_mtu, Ordering::Release);
            self.state.write().active = Some(sess);
            self.ready_flag.store(true, Ordering::Release);
            self.ready_notify.notify_waiters();
            self.log(
                LEVEL_INFO,
                format!(
                    "masterdns session {} established (MTU up={} down={})",
                    sess.session_id, sess.safe_upload_mtu, sess.safe_download_mtu
                ),
            );

            let mut rtx_interval = tokio::time::interval(Duration::from_millis(25));
            rtx_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut next_ping_at = tokio::time::Instant::now()
                + Duration::from_secs_f64(sess.ping_aggressive_secs.clamp(0.01, 0.25));

            while !cancel.is_cancelled() {
                let cur_sess = { self.state.read().active };
                let Some(cur_sess) = cur_sess else {
                    break;
                };

                let has_streams = !self.state.read().streams.is_empty();
                let poll_dur = if has_streams {
                    Duration::from_secs_f64(cur_sess.ping_aggressive_secs.clamp(0.01, 0.25))
                } else {
                    Duration::from_secs_f64(self.cfg.ping_idle_interval.clamp(0.10, 2.0))
                };

                let mut sent_batch = 0usize;
                while sent_batch < cur_sess.packets_per_batch {
                    let Some(item) = self.pop_next_session_tx(cur_sess.safe_upload_mtu) else {
                        break;
                    };
                    self.send_session_item(pc.as_ref(), cur_sess, &item).await;
                    sent_batch += 1;
                }
                let burst = self.immediate_poll.swap(false, Ordering::AcqRel);
                if sent_batch == 0 && burst {
                    self.send_ping(pc.as_ref(), cur_sess).await;
                    next_ping_at = tokio::time::Instant::now() + poll_dur;
                } else if sent_batch > 0 || tokio::time::Instant::now() + poll_dur < next_ping_at {
                    next_ping_at = tokio::time::Instant::now() + poll_dur;
                }

                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = self.tx_notify.notified() => {}
                    _ = rtx_interval.tick() => {
                        let streams: Vec<Arc<ArqStreamHandle>> = {
                            self.state.read().streams.values().cloned().collect()
                        };
                        let mut dead = Vec::new();
                        for s in streams {
                            s.tick_retransmits();
                            let closed = s.inner.lock().closed;
                            if closed {
                                dead.push(s.stream_id);
                            }
                        }
                        if !dead.is_empty() {
                            let mut st = self.state.write();
                            for sid in dead {
                                st.streams.remove(&sid);
                            }
                        }
                    }
                    _ = tokio::time::sleep_until(next_ping_at) => {
                        self.send_ping(pc.as_ref(), cur_sess).await;
                        next_ping_at = tokio::time::Instant::now() + poll_dur;
                    }
                }
            }

            if cancel.is_cancelled() {
                let took_sess = { self.state.write().active.take() };
                if let Some(sess) = took_sess {
                    let close_item = TxItem {
                        packet_type: PACKET_SESSION_CLOSE,
                        stream_id: 0,
                        sequence_num: 0,
                        fragment_id: 0,
                        total_fragments: 0,
                        compression_type: COMP_OFF,
                        payload: Vec::new(),
                    };
                    self.send_session_item(pc.as_ref(), sess, &close_item).await;
                }
                break;
            }
        }

        self.ready_flag.store(false, Ordering::Release);
        {
            let mut st = self.state.write();
            st.active = None;
            for s in st.streams.values() {
                s.mark_reset();
            }
            st.streams.clear();
        }
        rx_cancel.cancel();
        let _ = pc.close().await;
        let _ = rx_task.await;
        Ok(())
    }

    fn allocate_stream_id(&self, st: &SessionState) -> Option<u16> {
        for _ in 0..65534 {
            let raw = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
            let sid = if raw == 0 || raw == u16::MAX { 1 } else { raw };
            if !st.streams.contains_key(&sid) {
                return Some(sid);
            }
        }
        None
    }

    /// Opens a multiplexed stream through the MasterDnsVPN session (`Client.Dial` parity).
    pub async fn dial(
        &self,
        cancel: &CancelToken,
        host: &str,
        port: u16,
        connect_timeout: Duration,
    ) -> Result<MasterDnsStream, ClientError> {
        if !self.ready() {
            return Err(ClientError::NotReady);
        }
        let timeout = if connect_timeout.is_zero() {
            Duration::from_secs(30)
        } else {
            connect_timeout
        };
        let tcp_mode = self.cfg.protocol_type == "TCP";
        let target_payload = if tcp_mode {
            Vec::new()
        } else {
            encode_socks5_target(host, port).map_err(ClientError::Config)?
        };

        let (handle, sess) = {
            let mut st = self.state.write();
            let Some(sess) = st.active else {
                return Err(ClientError::NotReady);
            };
            let Some(sid) = self.allocate_stream_id(&st) else {
                return Err(ClientError::NoStreamId);
            };
            let arq_cfg = default_arq_config(
                sess.arq_window,
                sess.arq_rto_secs,
                self.cfg.arq_max_rto_seconds,
                sess.arq_nack_gap as i32,
            );
            let h = ArqStreamHandle::new(
                sid,
                arq_cfg,
                sess.safe_upload_mtu,
                sess.upload_comp,
                self.tx_notify.clone(),
                self.epoch,
            );
            st.streams.insert(sid, h.clone());
            (h, sess)
        };

        let stream_id = handle.stream_id;
        if tcp_mode {
            handle.send_reliable_control(PACKET_STREAM_SYN, 0, 0, 0, Vec::new(), 120_000_000_000);
        } else {
            let frags = fragment_payload(&target_payload, sess.safe_upload_mtu);
            let total = frags.len().min(255) as u8;
            for (idx, frag) in frags.into_iter().take(255).enumerate() {
                handle.send_reliable_control(
                    PACKET_SOCKS5_SYN,
                    0,
                    idx as u8,
                    total,
                    frag,
                    120_000_000_000,
                );
            }
        }

        let stream = MasterDnsStream::new(handle.clone());
        let wait_res = tokio::select! {
            _ = cancel.cancelled() => Err(ClientError::Io(io::Error::new(io::ErrorKind::Interrupted, "dial cancelled"))),
            _ = tokio::time::sleep(timeout) => Err(ClientError::ConnectTimeout),
            res = stream.wait_connected(cancel) => res.map_err(ClientError::Io),
        };

        match wait_res {
            Ok(SOCKS5_REPLY_SUCCESS) => Ok(stream),
            Ok(reply) => {
                self.state.write().streams.remove(&stream_id);
                handle.mark_reset();
                Err(ClientError::Connect(ConnectError { reply }))
            }
            Err(err) => {
                self.state.write().streams.remove(&stream_id);
                handle.send_unreliable_control(PACKET_STREAM_RST, 0, 0, 0);
                handle.mark_reset();
                Err(err)
            }
        }
    }
}

#[async_trait]
impl Dialer for Client {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        self.wait_ready(cancel)
            .await
            .map_err(ClientError::into_io_error)?;
        let stream = self
            .dial(
                cancel,
                &destination.host_str(),
                destination.port,
                Duration::from_secs(30),
            )
            .await
            .map_err(ClientError::into_io_error)?;
        Ok(Box::new(stream))
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        if !self.uot_enabled {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "UDP over TCP is not enabled for masterdns client",
            ));
        }
        let ver = if self.uot_version == 0 {
            UOT_V2_VERSION
        } else {
            self.uot_version
        };
        let magic = request_destination(ver);
        let stream = self.dial_stream(cancel, &magic).await?;
        if ver == LEGACY_VERSION {
            Ok(Arc::new(UotConn::new(
                stream,
                UotRequest {
                    is_connect: false,
                    destination: destination.clone(),
                },
            )))
        } else {
            let conn = UotConn::new_lazy(
                stream,
                UotRequest {
                    is_connect: false,
                    destination: destination.clone(),
                },
            )?;
            Ok(Arc::new(conn))
        }
    }
}
