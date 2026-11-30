use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use rand::RngCore;
use sing::{
    ArcPacketConn, BoxStream, CancelToken, Dialer, PacketBuf, Socksaddr, SystemDialer,
    copy_bidirectional_relay,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;

use crate::masterdns::{
    COMP_OFF, DNSR_CODE_FORMAT_ERROR, DNSR_CODE_NO_ERROR, PACKET_DNS_QUERY_REQ,
    PACKET_DNS_QUERY_REQ_ACK, PACKET_DNS_QUERY_RES, PACKET_ERROR_DROP, PACKET_MTU_DOWN_REQ,
    PACKET_MTU_DOWN_RES, PACKET_MTU_UP_REQ, PACKET_MTU_UP_RES, PACKET_PACKED_CONTROL_BLOCKS,
    PACKET_PING, PACKET_PONG, PACKET_SESSION_ACCEPT, PACKET_SESSION_BUSY, PACKET_SESSION_CLOSE,
    PACKET_SESSION_INIT, PACKET_SOCKS5_AUTH_FAILED, PACKET_SOCKS5_CONNECTED,
    PACKET_SOCKS5_CONNECTION_REFUSED, PACKET_SOCKS5_CONNECT_FAIL, PACKET_SOCKS5_HOST_UNREACHABLE,
    PACKET_SOCKS5_NETWORK_UNREACHABLE, PACKET_SOCKS5_RULESET_DENIED, PACKET_SOCKS5_SYN,
    PACKET_SOCKS5_TTL_EXPIRED, PACKET_SOCKS5_UPSTREAM_UNAVAILABLE, PACKET_STREAM_CLOSE_READ,
    PACKET_STREAM_CLOSE_WRITE, PACKET_STREAM_CONNECTED, PACKET_STREAM_CONNECT_FAIL,
    PACKET_STREAM_DATA, PACKET_STREAM_DATA_ACK, PACKET_STREAM_DATA_NACK, PACKET_STREAM_RESEND,
    PACKET_STREAM_RST, PACKET_STREAM_SYN, SecurityCodec, VpnBuildArgs, VpnPacket,
    build_response_from_lite, build_txt_answer_chunks, build_txt_response_packet,
    is_packable_control_packet, parse_dns_request_lite, vpn_build_raw_auto, vpn_inflate_payload,
    vpn_parse_at_offset,
};
use crate::masterdns_cache::{DnsCacheStore, STATUS_READY, patch_response_for_query};
use crate::masterdns_domain::{
    ACTION_FORMAT_ERROR, ACTION_NO_DATA, ACTION_PROCESS, DomainMatcherCore,
};
use crate::masterdns_frag::{CollectOutcome, FragmentStoreCore};
use crate::proto::{
    ENCRYPTION_NONE, PACKED_CONTROL_BLOCK_SIZE, SESSION_INIT_PAYLOAD_SIZE,
    SessionAcceptClientPolicy, SessionAcceptPayload, append_packed_control_block,
    calculate_max_packed_blocks, control_ack_for, decode_socks5_target,
    for_each_packed_control_block, fragment_payload, is_close_stream_packet,
    reverse_control_ack_for, split_compression_pair,
};
use crate::stream::{ArqStreamHandle, MasterDnsStream, TxItem, default_arq_config};

#[derive(Clone)]
pub struct ServerConfig {
    pub domains: Vec<String>,
    pub encryption_method: u8,
    pub encryption_key: String,
    pub protocol_type: String,
    pub forward_addr: Option<String>,
    pub use_external_socks5: bool,
    pub external_socks5_user: String,
    pub external_socks5_pass: String,
    pub allow_private_targets: bool,
    pub max_sessions: usize,
    pub session_timeout: Duration,
    pub arq_window_size: usize,
    pub arq_initial_rto_seconds: f64,
    pub arq_max_rto_seconds: f64,
    pub arq_data_nack_max_gap: usize,
    pub compression_min_size: usize,
    pub client_policy: SessionAcceptClientPolicy,
    pub has_client_policy_sync: bool,
    pub dialer: Option<Arc<dyn Dialer>>,
    pub dns_upstream: Option<SocketAddr>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            domains: Vec::new(),
            encryption_method: 1,
            encryption_key: String::new(),
            protocol_type: "SOCKS5".to_string(),
            forward_addr: None,
            use_external_socks5: false,
            external_socks5_user: String::new(),
            external_socks5_pass: String::new(),
            allow_private_targets: false,
            max_sessions: 255,
            session_timeout: Duration::from_secs(300),
            arq_window_size: 512,
            arq_initial_rto_seconds: 0.30,
            arq_max_rto_seconds: 3.0,
            arq_data_nack_max_gap: 32,
            compression_min_size: 120,
            client_policy: SessionAcceptClientPolicy::default(),
            has_client_policy_sync: true,
            dialer: None,
            dns_upstream: None,
        }
    }
}

struct ServerSession {
    id: u8,
    cookie: u8,
    verify_code: [u8; 4],
    response_base64: bool,
    _upload_comp: u8,
    download_comp: u8,
    _upload_mtu: usize,
    download_mtu: usize,
    last_seen: Instant,
    streams: HashMap<u16, Arc<ArqStreamHandle>>,
    orphan_tx: Vec<TxItem>,
    rr_cursor: usize,
}

struct ServerTable {
    sessions: HashMap<u8, ServerSession>,
    next_id: u8,
    socks_fragments: FragmentStoreCore,
    dns_fragments: FragmentStoreCore,
}

pub struct Server {
    cfg: ServerConfig,
    matcher: DomainMatcherCore,
    codec: SecurityCodec,
    dialer: Arc<dyn Dialer>,
    dns_cache: Arc<DnsCacheStore>,
    table: Mutex<ServerTable>,
    tx_notify: Arc<Notify>,
    epoch: Instant,
}

pub fn validate_socks_target_host(host: &str) -> Result<(), u8> {
    let trimmed = host.trim().trim_matches(['[', ']']);
    if trimmed.is_empty() {
        return Err(PACKET_SOCKS5_RULESET_DENIED);
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") {
        return Err(PACKET_SOCKS5_RULESET_DENIED);
    }
    let Ok(ip) = trimmed.parse::<IpAddr>() else {
        return Ok(());
    };
    let ip = match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    };
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_multicast()
                || (o[0] == 100 && (64..=127).contains(&o[1]))
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
            {
                return Err(PACKET_SOCKS5_RULESET_DENIED);
            }
            Ok(())
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let is_ula = (s[0] & 0xFE00) == 0xFC00;
            let is_link_local = (s[0] & 0xFFC0) == 0xFE80;
            if v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_ula
                || is_link_local
            {
                return Err(PACKET_SOCKS5_RULESET_DENIED);
            }
            Ok(())
        }
    }
}

fn socks5_reply_packet_type(reply: u8) -> u8 {
    match reply {
        0x02 => PACKET_SOCKS5_RULESET_DENIED,
        0x03 => PACKET_SOCKS5_NETWORK_UNREACHABLE,
        0x04 => PACKET_SOCKS5_HOST_UNREACHABLE,
        0x05 => PACKET_SOCKS5_CONNECTION_REFUSED,
        0x06 => PACKET_SOCKS5_TTL_EXPIRED,
        _ => PACKET_SOCKS5_CONNECT_FAIL,
    }
}

fn map_io_error_to_socks_packet(err: &io::Error) -> u8 {
    match err.kind() {
        io::ErrorKind::ConnectionRefused => PACKET_SOCKS5_CONNECTION_REFUSED,
        io::ErrorKind::PermissionDenied => PACKET_SOCKS5_RULESET_DENIED,
        io::ErrorKind::NetworkUnreachable => PACKET_SOCKS5_NETWORK_UNREACHABLE,
        io::ErrorKind::HostUnreachable => PACKET_SOCKS5_HOST_UNREACHABLE,
        io::ErrorKind::TimedOut => PACKET_SOCKS5_TTL_EXPIRED,
        _ => PACKET_SOCKS5_CONNECT_FAIL,
    }
}

impl Server {
    pub fn new(cfg: ServerConfig) -> Result<Arc<Self>, String> {
        if cfg.domains.is_empty() {
            return Err("server requires at least one tunnel domain".to_string());
        }
        if cfg.encryption_method != ENCRYPTION_NONE && cfg.encryption_key.trim().is_empty() {
            return Err("server encryption key is required".to_string());
        }
        let domain_refs: Vec<&str> = cfg.domains.iter().map(String::as_str).collect();
        let matcher = DomainMatcherCore::new(&domain_refs, 3);
        let codec = SecurityCodec::new(
            i32::from(cfg.encryption_method),
            cfg.encryption_key.as_bytes(),
        )
        .map_err(|e| format!("server encryption setup: {e}"))?;
        let dialer = cfg
            .dialer
            .clone()
            .unwrap_or_else(|| Arc::new(SystemDialer::default()));

        Ok(Arc::new(Self {
            cfg,
            matcher,
            codec,
            dialer,
            dns_cache: Arc::new(DnsCacheStore::new(4096, 3_600_000_000_000, 15_000_000_000)),
            table: Mutex::new(ServerTable {
                sessions: HashMap::new(),
                next_id: 1,
                socks_fragments: FragmentStoreCore::new(256),
                dns_fragments: FragmentStoreCore::new(256),
            }),
            tx_notify: Arc::new(Notify::new()),
            epoch: Instant::now(),
        }))
    }

    #[inline]
    fn now_ns(&self) -> i64 {
        self.epoch.elapsed().as_nanos() as i64
    }

    fn build_vpn_dns_reply(
        &self,
        question_packet: &[u8],
        answer_name: &str,
        args: VpnBuildArgs<'_>,
        base_encode: bool,
    ) -> Option<Vec<u8>> {
        let raw_frame =
            vpn_build_raw_auto(args, self.cfg.compression_min_size.max(32) as isize).ok()?;
        let chunks = build_txt_answer_chunks(&raw_frame, base_encode).ok()?;
        let refs: Vec<&[u8]> = chunks.iter().map(Vec::as_slice).collect();
        build_txt_response_packet(question_packet, answer_name.as_bytes(), &refs).ok()
    }

    fn handle_mtu_up_req(
        &self,
        question_packet: &[u8],
        request_name: &str,
        payload: &[u8],
    ) -> Option<Vec<u8>> {
        if payload.len() < 5 {
            return None;
        }
        let base_encode = payload[0] == 1;
        let mut out = [0u8; 6];
        out[0..4].copy_from_slice(&payload[1..5]);
        out[4..6].copy_from_slice(&(payload.len().min(65535) as u16).to_be_bytes());
        self.build_vpn_dns_reply(
            question_packet,
            request_name,
            VpnBuildArgs {
                session_id: 0,
                packet_type: PACKET_MTU_UP_RES,
                session_cookie: 0,
                stream_id: 0,
                sequence_num: 0,
                fragment_id: 0,
                total_fragments: 0,
                compression_type: COMP_OFF,
                payload: &out,
            },
            base_encode,
        )
    }

    fn handle_mtu_down_req(
        &self,
        question_packet: &[u8],
        request_name: &str,
        payload: &[u8],
    ) -> Option<Vec<u8>> {
        if payload.len() < 7 {
            return None;
        }
        let base_encode = payload[0] == 1;
        let down_size = usize::from(u16::from_be_bytes([payload[5], payload[6]]));
        if !(6..=4096).contains(&down_size) {
            return None;
        }
        let mut out = vec![0x5Au8; down_size];
        out[0..4].copy_from_slice(&payload[1..5]);
        out[4..6].copy_from_slice(&(down_size as u16).to_be_bytes());
        self.build_vpn_dns_reply(
            question_packet,
            request_name,
            VpnBuildArgs {
                session_id: 0,
                packet_type: PACKET_MTU_DOWN_RES,
                session_cookie: 0,
                stream_id: 0,
                sequence_num: 0,
                fragment_id: 0,
                total_fragments: 0,
                compression_type: COMP_OFF,
                payload: &out,
            },
            base_encode,
        )
    }

    fn handle_session_init(
        &self,
        question_packet: &[u8],
        request_name: &str,
        payload: &[u8],
    ) -> Option<Vec<u8>> {
        if payload.len() < SESSION_INIT_PAYLOAD_SIZE {
            return None;
        }
        let base_encode = payload[0] == 1;
        let comp_pair = payload[1];
        let (up_comp, down_comp) = split_compression_pair(comp_pair);
        let up_mtu = usize::from(u16::from_be_bytes([payload[2], payload[3]])).clamp(10, 512);
        let down_mtu = usize::from(u16::from_be_bytes([payload[4], payload[5]])).clamp(20, 4096);
        let mut verify_code = [0u8; 4];
        verify_code.copy_from_slice(&payload[6..10]);

        let now = Instant::now();
        let alloc = {
            let mut tbl = self.table.lock();
            let timeout = self.cfg.session_timeout;
            tbl.sessions.retain(|_, s| {
                let alive = now.duration_since(s.last_seen) < timeout;
                if !alive {
                    for st in s.streams.values() {
                        st.mark_reset();
                    }
                }
                alive
            });

            if let Some(existing) = tbl
                .sessions
                .values_mut()
                .find(|s| s.verify_code == verify_code)
            {
                existing.last_seen = now;
                Some((existing.id, existing.cookie))
            } else if tbl.sessions.len() >= self.cfg.max_sessions.min(255) {
                None
            } else {
                let mut chosen_id = None;
                for _ in 0..255 {
                    let cand = if tbl.next_id == 0 { 1 } else { tbl.next_id };
                    tbl.next_id = cand.wrapping_add(1);
                    if tbl.next_id == 0 {
                        tbl.next_id = 1;
                    }
                    if !tbl.sessions.contains_key(&cand) {
                        chosen_id = Some(cand);
                        break;
                    }
                }
                chosen_id.map(|sid| {
                    let mut cookie_b = [0u8; 1];
                    rand::thread_rng().fill_bytes(&mut cookie_b);
                    let cookie = if cookie_b[0] == 0 { 1 } else { cookie_b[0] };
                    tbl.sessions.insert(
                        sid,
                        ServerSession {
                            id: sid,
                            cookie,
                            verify_code,
                            response_base64: base_encode,
                            _upload_comp: up_comp,
                            download_comp: down_comp,
                            _upload_mtu: up_mtu,
                            download_mtu: down_mtu,
                            last_seen: now,
                            streams: HashMap::new(),
                            orphan_tx: Vec::new(),
                            rr_cursor: 0,
                        },
                    );
                    (sid, cookie)
                })
            }
        };

        let Some((session_id, session_cookie)) = alloc else {
            return self.build_vpn_dns_reply(
                question_packet,
                request_name,
                VpnBuildArgs {
                    session_id: 0,
                    packet_type: PACKET_SESSION_BUSY,
                    session_cookie: 0,
                    stream_id: 0,
                    sequence_num: 0,
                    fragment_id: 0,
                    total_fragments: 0,
                    compression_type: COMP_OFF,
                    payload: &verify_code,
                },
                base_encode,
            );
        };

        let accept = SessionAcceptPayload {
            session_id,
            session_cookie,
            compression_pair: comp_pair,
            verify_code,
            client_policy: self.cfg.client_policy,
            has_client_policy_sync: self.cfg.has_client_policy_sync,
        };
        let accept_bytes = accept.encode();
        self.build_vpn_dns_reply(
            question_packet,
            request_name,
            VpnBuildArgs {
                session_id: 0,
                packet_type: PACKET_SESSION_ACCEPT,
                session_cookie: 0,
                stream_id: 0,
                sequence_num: 0,
                fragment_id: 0,
                total_fragments: 0,
                compression_type: COMP_OFF,
                payload: &accept_bytes,
            },
            base_encode,
        )
    }

    fn build_invalid_drop(
        &self,
        question_packet: &[u8],
        request_name: &str,
        session_id: u8,
    ) -> Option<Vec<u8>> {
        let mut payload = [0u8; 8];
        payload[0..3].copy_from_slice(b"INV");
        rand::thread_rng().fill_bytes(&mut payload[3..]);
        self.build_vpn_dns_reply(
            question_packet,
            request_name,
            VpnBuildArgs {
                session_id,
                packet_type: PACKET_ERROR_DROP,
                session_cookie: 0,
                stream_id: 0,
                sequence_num: 0,
                fragment_id: 0,
                total_fragments: 0,
                compression_type: COMP_OFF,
                payload: &payload,
            },
            false,
        )
    }

    async fn dial_external_socks5(
        &self,
        cancel: &CancelToken,
        proxy_addr: &str,
        target_payload: &[u8],
    ) -> Result<BoxStream, u8> {
        let proxy_sa = Socksaddr::parse(proxy_addr);
        if !proxy_sa.is_valid() {
            return Err(PACKET_SOCKS5_UPSTREAM_UNAVAILABLE);
        }
        let mut conn = self
            .dialer
            .dial_stream(cancel, &proxy_sa)
            .await
            .map_err(|_| PACKET_SOCKS5_UPSTREAM_UNAVAILABLE)?;

        let use_auth = !self.cfg.external_socks5_user.is_empty();
        let greeting: [u8; 3] = if use_auth {
            [0x05, 0x01, 0x02]
        } else {
            [0x05, 0x01, 0x00]
        };
        conn.write_all(&greeting)
            .await
            .map_err(|_| PACKET_SOCKS5_UPSTREAM_UNAVAILABLE)?;
        let mut g_resp = [0u8; 2];
        conn.read_exact(&mut g_resp)
            .await
            .map_err(|_| PACKET_SOCKS5_UPSTREAM_UNAVAILABLE)?;
        if g_resp[0] != 0x05 {
            return Err(PACKET_SOCKS5_UPSTREAM_UNAVAILABLE);
        }
        if use_auth {
            if g_resp[1] != 0x02 {
                return Err(PACKET_SOCKS5_AUTH_FAILED);
            }
            let u = self.cfg.external_socks5_user.as_bytes();
            let p = self.cfg.external_socks5_pass.as_bytes();
            let mut auth_req = Vec::with_capacity(3 + u.len() + p.len());
            auth_req.push(0x01);
            auth_req.push(u.len() as u8);
            auth_req.extend_from_slice(u);
            auth_req.push(p.len() as u8);
            auth_req.extend_from_slice(p);
            conn.write_all(&auth_req)
                .await
                .map_err(|_| PACKET_SOCKS5_AUTH_FAILED)?;
            let mut a_resp = [0u8; 2];
            conn.read_exact(&mut a_resp)
                .await
                .map_err(|_| PACKET_SOCKS5_AUTH_FAILED)?;
            if a_resp[1] != 0x00 {
                return Err(PACKET_SOCKS5_AUTH_FAILED);
            }
        } else if g_resp[1] != 0x00 {
            return Err(PACKET_SOCKS5_AUTH_FAILED);
        }

        let mut req = Vec::with_capacity(3 + target_payload.len());
        req.extend_from_slice(&[0x05, 0x01, 0x00]);
        req.extend_from_slice(target_payload);
        conn.write_all(&req)
            .await
            .map_err(|_| PACKET_SOCKS5_UPSTREAM_UNAVAILABLE)?;

        let mut hdr = [0u8; 4];
        conn.read_exact(&mut hdr)
            .await
            .map_err(|_| PACKET_SOCKS5_UPSTREAM_UNAVAILABLE)?;
        if hdr[0] != 0x05 {
            return Err(PACKET_SOCKS5_UPSTREAM_UNAVAILABLE);
        }
        if hdr[1] != 0x00 {
            return Err(socks5_reply_packet_type(hdr[1]));
        }
        let discard_len = match hdr[3] {
            0x01 => 6usize,
            0x04 => 18usize,
            0x03 => {
                let mut dl = [0u8; 1];
                conn.read_exact(&mut dl)
                    .await
                    .map_err(|_| PACKET_SOCKS5_UPSTREAM_UNAVAILABLE)?;
                usize::from(dl[0]) + 2
            }
            _ => return Err(PACKET_SOCKS5_UPSTREAM_UNAVAILABLE),
        };
        let mut discard = vec![0u8; discard_len];
        conn.read_exact(&mut discard)
            .await
            .map_err(|_| PACKET_SOCKS5_UPSTREAM_UNAVAILABLE)?;
        Ok(conn)
    }

    fn spawn_socks5_connect(
        self: &Arc<Self>,
        cancel: CancelToken,
        session_id: u8,
        handle: Arc<ArqStreamHandle>,
        host: String,
        port: u16,
        target_payload: Vec<u8>,
    ) {
        let srv = Arc::clone(self);
        tokio::spawn(async move {
            if !srv.cfg.allow_private_targets
                && let Err(pkt_err) = validate_socks_target_host(&host)
            {
                handle.send_reliable_control(pkt_err, 0, 0, 0, Vec::new(), 30_000_000_000);
                return;
            }

            let connect_res: Result<BoxStream, u8> = if srv.cfg.use_external_socks5 {
                let Some(proxy) = srv.cfg.forward_addr.as_deref() else {
                    handle.send_reliable_control(
                        PACKET_SOCKS5_UPSTREAM_UNAVAILABLE,
                        0,
                        0,
                        0,
                        Vec::new(),
                        30_000_000_000,
                    );
                    return;
                };
                srv.dial_external_socks5(&cancel, proxy, &target_payload)
                    .await
            } else {
                let dest = Socksaddr::from_host_port(host, port);
                srv.dialer
                    .dial_stream(&cancel, &dest)
                    .await
                    .map_err(|e| map_io_error_to_socks_packet(&e))
            };

            let mut upstream = match connect_res {
                Ok(c) => c,
                Err(fail_pkt) => {
                    handle.send_reliable_control(fail_pkt, 0, 0, 0, Vec::new(), 30_000_000_000);
                    return;
                }
            };

            handle.send_reliable_control(
                PACKET_SOCKS5_CONNECTED,
                0,
                0,
                0,
                Vec::new(),
                60_000_000_000,
            );
            let mut tunnel_stream = MasterDnsStream::new(handle.clone());
            let _ = copy_bidirectional_relay(&mut tunnel_stream, &mut upstream, &cancel).await;
            let _ = tunnel_stream.shutdown().await;
            let _ = upstream.shutdown().await;
            let _ = session_id;
        });
    }

    fn spawn_tcp_forward_connect(
        self: &Arc<Self>,
        cancel: CancelToken,
        handle: Arc<ArqStreamHandle>,
    ) {
        let srv = Arc::clone(self);
        tokio::spawn(async move {
            let Some(fwd) = srv.cfg.forward_addr.as_deref() else {
                handle.send_reliable_control(
                    PACKET_STREAM_CONNECT_FAIL,
                    0,
                    0,
                    0,
                    Vec::new(),
                    30_000_000_000,
                );
                return;
            };
            let dest = Socksaddr::parse(fwd);
            if !dest.is_valid() {
                handle.send_reliable_control(
                    PACKET_STREAM_CONNECT_FAIL,
                    0,
                    0,
                    0,
                    Vec::new(),
                    30_000_000_000,
                );
                return;
            }
            let mut upstream = match srv.dialer.dial_stream(&cancel, &dest).await {
                Ok(c) => c,
                Err(_) => {
                    handle.send_reliable_control(
                        PACKET_STREAM_CONNECT_FAIL,
                        0,
                        0,
                        0,
                        Vec::new(),
                        30_000_000_000,
                    );
                    return;
                }
            };

            handle.send_reliable_control(
                PACKET_STREAM_CONNECTED,
                0,
                0,
                0,
                Vec::new(),
                60_000_000_000,
            );
            let mut tunnel_stream = MasterDnsStream::new(handle.clone());
            let _ = copy_bidirectional_relay(&mut tunnel_stream, &mut upstream, &cancel).await;
            let _ = tunnel_stream.shutdown().await;
            let _ = upstream.shutdown().await;
        });
    }

    fn spawn_dns_upstream_query(
        self: &Arc<Self>,
        cancel: CancelToken,
        session_id: u8,
        stream_id: u16,
        seq_num: u16,
        raw_dns_query: Vec<u8>,
        down_mtu: usize,
    ) {
        let Some(upstream_addr) = self.cfg.dns_upstream else {
            return;
        };
        let srv = Arc::clone(self);
        tokio::spawn(async move {
            let now_ns = srv.now_ns();
            let cache_key = if raw_dns_query.len() > 12 {
                raw_dns_query[12..].to_vec()
            } else {
                Vec::new()
            };
            if let Some(cached) = srv.dns_cache.get_ready(&cache_key, &raw_dns_query, now_ns) {
                srv.enqueue_dns_res(session_id, stream_id, seq_num, &cached, down_mtu);
                return;
            }
            let bind = Socksaddr::from_socket_addr(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                0,
            ));
            let Ok(pc) = srv.dialer.listen_packet(&cancel, &bind).await else {
                return;
            };
            if pc
                .write_packet(
                    PacketBuf::from(raw_dns_query.clone()),
                    &Socksaddr::from_socket_addr(upstream_addr),
                )
                .await
                .is_err()
            {
                return;
            }
            let mut pkt_buf = PacketBuf::with_size(4096);
            let resp = tokio::select! {
                _ = cancel.cancelled() => None,
                _ = tokio::time::sleep(Duration::from_secs(4)) => None,
                r = pc.read_packet(&mut pkt_buf) => r.ok().map(|_| pkt_buf.bytes().to_vec()),
            };
            let _ = pc.close().await;
            if let Some(ans) = resp {
                srv.dns_cache
                    .set_ready(&cache_key, "", 0, 1, &ans, srv.now_ns());
                let patched = patch_response_for_query(&ans, &raw_dns_query);
                srv.enqueue_dns_res(session_id, stream_id, seq_num, &patched, down_mtu);
            } else {
                let _ = STATUS_READY;
            }
        });
    }

    fn enqueue_dns_res(
        &self,
        session_id: u8,
        stream_id: u16,
        seq_num: u16,
        dns_answer: &[u8],
        down_mtu: usize,
    ) {
        let frags = fragment_payload(dns_answer, down_mtu.max(64));
        let total = frags.len().min(255) as u8;
        let mut tbl = self.table.lock();
        let Some(sess) = tbl.sessions.get_mut(&session_id) else {
            return;
        };
        for (idx, frag) in frags.into_iter().take(255).enumerate() {
            sess.orphan_tx.push(TxItem {
                packet_type: PACKET_DNS_QUERY_RES,
                stream_id,
                sequence_num: seq_num,
                fragment_id: idx as u8,
                total_fragments: total,
                compression_type: sess.download_comp,
                payload: frag,
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_post_session_item(
        self: &Arc<Self>,
        cancel: &CancelToken,
        session_id: u8,
        packet_type: u8,
        stream_id: u16,
        seq_num: u16,
        frag_id: u8,
        total_frags: u8,
        payload: &[u8],
    ) {
        if packet_type == PACKET_PING {
            return;
        }
        let now_ns = self.now_ns();

        if packet_type == PACKET_DNS_QUERY_REQ {
            let mut completed_query = None;
            let mut down_mtu = 512usize;
            {
                let mut tbl = self.table.lock();
                if let Some(sess) = tbl.sessions.get_mut(&session_id) {
                    down_mtu = sess.download_mtu;
                    sess.orphan_tx.push(TxItem {
                        packet_type: PACKET_DNS_QUERY_REQ_ACK,
                        stream_id,
                        sequence_num: seq_num,
                        fragment_id: frag_id,
                        total_fragments: total_frags,
                        compression_type: COMP_OFF,
                        payload: Vec::new(),
                    });
                }
                let fkey = (u64::from(session_id) << 32)
                    | (u64::from(stream_id) << 16)
                    | u64::from(seq_num);
                if let CollectOutcome::Complete(data) = tbl.dns_fragments.collect(
                    fkey,
                    payload,
                    frag_id,
                    total_frags.max(1),
                    now_ns,
                    30_000_000_000,
                ) {
                    completed_query = Some(data);
                }
            }
            if let Some(q) = completed_query {
                self.spawn_dns_upstream_query(
                    cancel.clone(),
                    session_id,
                    stream_id,
                    seq_num,
                    q,
                    down_mtu,
                );
            }
            return;
        }

        if packet_type == PACKET_SOCKS5_SYN {
            let mut spawn_args = None;
            {
                let mut tbl = self.table.lock();
                let fkey = (u64::from(session_id) << 32)
                    | (u64::from(stream_id) << 16)
                    | u64::from(seq_num);
                let outcome = tbl.socks_fragments.collect(
                    fkey,
                    payload,
                    frag_id,
                    total_frags.max(1),
                    now_ns,
                    60_000_000_000,
                );
                if let Some(sess) = tbl.sessions.get_mut(&session_id) {
                    let arq_cfg = default_arq_config(
                        self.cfg.arq_window_size,
                        self.cfg.arq_initial_rto_seconds,
                        self.cfg.arq_max_rto_seconds,
                        self.cfg.arq_data_nack_max_gap as i32,
                    );
                    let down_mtu = sess.download_mtu;
                    let down_comp = sess.download_comp;
                    let handle = sess
                        .streams
                        .entry(stream_id)
                        .or_insert_with(|| {
                            ArqStreamHandle::new(
                                stream_id,
                                arq_cfg,
                                down_mtu.saturating_sub(24).max(32),
                                down_comp,
                                self.tx_notify.clone(),
                                self.epoch,
                            )
                        })
                        .clone();
                    if let Some(ack_t) = control_ack_for(PACKET_SOCKS5_SYN) {
                        handle.send_unreliable_control(ack_t, seq_num, frag_id, total_frags);
                    }
                    if let CollectOutcome::Complete(target_bytes) = outcome {
                        match decode_socks5_target(&target_bytes) {
                            Ok((host, port)) => {
                                spawn_args = Some((handle, host, port, target_bytes));
                            }
                            Err(_) => {
                                handle.send_reliable_control(
                                    PACKET_SOCKS5_CONNECT_FAIL,
                                    0,
                                    0,
                                    0,
                                    Vec::new(),
                                    30_000_000_000,
                                );
                            }
                        }
                    }
                }
            }
            if let Some((handle, host, port, target_bytes)) = spawn_args {
                self.spawn_socks5_connect(
                    cancel.clone(),
                    session_id,
                    handle,
                    host,
                    port,
                    target_bytes,
                );
            }
            return;
        }

        if packet_type == PACKET_STREAM_SYN {
            let mut new_handle = None;
            {
                let mut tbl = self.table.lock();
                if let Some(sess) = tbl.sessions.get_mut(&session_id) {
                    let is_new = !sess.streams.contains_key(&stream_id);
                    let arq_cfg = default_arq_config(
                        self.cfg.arq_window_size,
                        self.cfg.arq_initial_rto_seconds,
                        self.cfg.arq_max_rto_seconds,
                        self.cfg.arq_data_nack_max_gap as i32,
                    );
                    let down_mtu = sess.download_mtu;
                    let down_comp = sess.download_comp;
                    let handle = sess
                        .streams
                        .entry(stream_id)
                        .or_insert_with(|| {
                            ArqStreamHandle::new(
                                stream_id,
                                arq_cfg,
                                down_mtu.saturating_sub(24).max(32),
                                down_comp,
                                self.tx_notify.clone(),
                                self.epoch,
                            )
                        })
                        .clone();
                    if let Some(ack_t) = control_ack_for(PACKET_STREAM_SYN) {
                        handle.send_unreliable_control(ack_t, seq_num, frag_id, total_frags);
                    }
                    if is_new {
                        new_handle = Some(handle);
                    }
                }
            }
            if let Some(handle) = new_handle {
                self.spawn_tcp_forward_connect(cancel.clone(), handle);
            }
            return;
        }

        let handle = {
            let mut tbl = self.table.lock();
            let Some(sess) = tbl.sessions.get_mut(&session_id) else {
                return;
            };
            let h = sess.streams.get(&stream_id).cloned();
            if h.is_none()
                && let Some(ack_t) = control_ack_for(packet_type)
            {
                sess.orphan_tx.push(TxItem {
                    packet_type: ack_t,
                    stream_id,
                    sequence_num: seq_num,
                    fragment_id: frag_id,
                    total_fragments: total_frags,
                    compression_type: COMP_OFF,
                    payload: Vec::new(),
                });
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
        if let Some(ack_t) = control_ack_for(packet_type) {
            stream.send_unreliable_control(ack_t, seq_num, frag_id, total_frags);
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
                if let Some(sess) = self.table.lock().sessions.get_mut(&session_id) {
                    sess.streams.remove(&stream_id);
                }
            }
            _ => {
                if is_close_stream_packet(packet_type) {
                    stream.mark_reset();
                    if let Some(sess) = self.table.lock().sessions.get_mut(&session_id) {
                        sess.streams.remove(&stream_id);
                    }
                }
            }
        }
    }

    fn pop_session_reply_item(&self, session_id: u8) -> Option<(u8, bool, TxItem)> {
        let mut tbl = self.table.lock();
        let sess = tbl.sessions.get_mut(&session_id)?;
        let cookie = sess.cookie;
        let base_encode = sess.response_base64;
        let down_mtu = sess.download_mtu;

        let mut first_item = sess.orphan_tx.pop();
        if first_item.is_none() {
            let sids: Vec<u16> = sess.streams.keys().copied().collect();
            if !sids.is_empty() {
                let n = sids.len();
                let start = sess.rr_cursor % n;
                for off in 0..n {
                    let sid = sids[(start + off) % n];
                    if let Some(h) = sess.streams.get(&sid)
                        && let Some(it) = h.pop_next_tx()
                    {
                        sess.rr_cursor = (start + off + 1) % n;
                        first_item = Some(it);
                        break;
                    }
                }
            }
        }

        let Some(item) = first_item else {
            let mut pong = [0u8; 7];
            pong[0..3].copy_from_slice(b"PO:");
            rand::thread_rng().fill_bytes(&mut pong[3..]);
            return Some((
                cookie,
                base_encode,
                TxItem {
                    packet_type: PACKET_PONG,
                    stream_id: 0,
                    sequence_num: 0,
                    fragment_id: 0,
                    total_fragments: 0,
                    compression_type: COMP_OFF,
                    payload: pong.to_vec(),
                },
            ));
        };

        if !is_packable_control_packet(item.packet_type, item.payload.len()) {
            return Some((cookie, base_encode, item));
        }

        let max_blocks = calculate_max_packed_blocks(down_mtu, 80, 24);
        if max_blocks < 2 {
            return Some((cookie, base_encode, item));
        }

        let sids: Vec<u16> = sess.streams.keys().copied().collect();
        let mut extra = Vec::new();
        while 1 + extra.len() < max_blocks {
            if let Some(idx) = sess
                .orphan_tx
                .iter()
                .position(|it| is_packable_control_packet(it.packet_type, it.payload.len()))
            {
                extra.push(sess.orphan_tx.swap_remove(idx));
                continue;
            }
            let mut found = None;
            for &sid in &sids {
                if let Some(h) = sess.streams.get(&sid)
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
            return Some((cookie, base_encode, item));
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

        Some((
            cookie,
            base_encode,
            TxItem {
                packet_type: PACKET_PACKED_CONTROL_BLOCKS,
                stream_id: 0,
                sequence_num: 0,
                fragment_id: 0,
                total_fragments: 0,
                compression_type: COMP_OFF,
                payload: buf,
            },
        ))
    }

    pub fn handle_dns_query(
        self: &Arc<Self>,
        cancel: &CancelToken,
        raw_query: &[u8],
    ) -> Option<Vec<u8>> {
        let lite = parse_dns_request_lite(raw_query).ok()?;
        let has_question = !lite.questions.is_empty();
        let (qname, qtype) = match lite.questions.first() {
            Some(q) => (String::from_utf8_lossy(&q.name).into_owned(), q.qtype),
            None => (String::new(), 0),
        };
        let decision = self.matcher.match_question(has_question, &qname, qtype);
        let q_end = lite.question_end_offset as isize;

        match decision.action {
            ACTION_FORMAT_ERROR => build_response_from_lite(
                raw_query,
                &lite.header,
                q_end,
                DNSR_CODE_FORMAT_ERROR,
                true,
            )
            .ok(),
            ACTION_NO_DATA => build_response_from_lite(
                raw_query,
                &lite.header,
                q_end,
                DNSR_CODE_NO_ERROR,
                true,
            )
            .ok(),
            ACTION_PROCESS => {
                let decrypted = self
                    .codec
                    .decode_and_decrypt(decision.labels.as_bytes())
                    .ok()??;
                let vpn_hdr = vpn_parse_at_offset(&decrypted, 0).ok()?;
                let vpn_pkt: VpnPacket = vpn_inflate_payload(vpn_hdr).ok()?;
                self.handle_vpn_packet(cancel, raw_query, &decision.request_name, vpn_pkt)
            }
            _ => None,
        }
    }

    fn handle_vpn_packet(
        self: &Arc<Self>,
        cancel: &CancelToken,
        question_packet: &[u8],
        request_name: &str,
        vpn_pkt: VpnPacket,
    ) -> Option<Vec<u8>> {
        match vpn_pkt.packet_type {
            PACKET_MTU_UP_REQ => {
                return self.handle_mtu_up_req(question_packet, request_name, &vpn_pkt.payload);
            }
            PACKET_MTU_DOWN_REQ => {
                return self.handle_mtu_down_req(question_packet, request_name, &vpn_pkt.payload);
            }
            PACKET_SESSION_INIT => {
                return self.handle_session_init(question_packet, request_name, &vpn_pkt.payload);
            }
            _ => {}
        }

        if vpn_pkt.session_id == 0 {
            return self.build_invalid_drop(question_packet, request_name, 0);
        }

        {
            let mut tbl = self.table.lock();
            let Some(sess) = tbl.sessions.get_mut(&vpn_pkt.session_id) else {
                drop(tbl);
                return self.build_invalid_drop(question_packet, request_name, vpn_pkt.session_id);
            };
            if sess.cookie != vpn_pkt.session_cookie {
                drop(tbl);
                return self.build_invalid_drop(question_packet, request_name, vpn_pkt.session_id);
            }
            sess.last_seen = Instant::now();
            if vpn_pkt.packet_type == PACKET_SESSION_CLOSE {
                if let Some(removed) = tbl.sessions.remove(&vpn_pkt.session_id) {
                    for st in removed.streams.values() {
                        st.mark_reset();
                    }
                }
                return build_response_from_lite(
                    question_packet,
                    &crate::masterdns::parse_dns_header(question_packet),
                    -1,
                    DNSR_CODE_NO_ERROR,
                    true,
                )
                .ok();
            }
        }

        if vpn_pkt.packet_type == PACKET_PACKED_CONTROL_BLOCKS {
            for_each_packed_control_block(
                &vpn_pkt.payload,
                |ptype, stream_id, seq_num, frag_id, total_frags| {
                    self.dispatch_post_session_item(
                        cancel,
                        vpn_pkt.session_id,
                        ptype,
                        stream_id,
                        seq_num,
                        frag_id,
                        total_frags,
                        &[],
                    );
                },
            );
        } else {
            self.dispatch_post_session_item(
                cancel,
                vpn_pkt.session_id,
                vpn_pkt.packet_type,
                vpn_pkt.stream_id,
                vpn_pkt.sequence_num,
                vpn_pkt.fragment_id,
                vpn_pkt.total_fragments,
                &vpn_pkt.payload,
            );
        }

        let (cookie, base_encode, out_item) = self.pop_session_reply_item(vpn_pkt.session_id)?;
        self.build_vpn_dns_reply(
            question_packet,
            request_name,
            VpnBuildArgs {
                session_id: vpn_pkt.session_id,
                packet_type: out_item.packet_type,
                session_cookie: cookie,
                stream_id: out_item.stream_id,
                sequence_num: out_item.sequence_num,
                fragment_id: out_item.fragment_id,
                total_fragments: out_item.total_fragments,
                compression_type: out_item.compression_type,
                payload: &out_item.payload,
            },
            base_encode,
        )
    }

    pub async fn serve(
        self: &Arc<Self>,
        cancel: CancelToken,
        pc: ArcPacketConn,
    ) -> io::Result<()> {
        let srv_rtx = Arc::clone(self);
        let rtx_cancel = cancel.child();
        let rtx_cancel_task = rtx_cancel.clone();
        let rtx_task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(25));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = rtx_cancel_task.cancelled() => break,
                    _ = interval.tick() => {
                        let streams: Vec<(u8, Arc<ArqStreamHandle>)> = {
                            let tbl = srv_rtx.table.lock();
                            tbl.sessions
                                .iter()
                                .flat_map(|(&sid, s)| s.streams.values().cloned().map(move |h| (sid, h)))
                                .collect()
                        };
                        let mut dead = Vec::new();
                        for (sid, h) in streams {
                            h.tick_retransmits();
                            if h.inner.lock().closed {
                                dead.push((sid, h.stream_id));
                            }
                        }
                        if !dead.is_empty() {
                            let mut tbl = srv_rtx.table.lock();
                            for (sid, st_id) in dead {
                                if let Some(sess) = tbl.sessions.get_mut(&sid) {
                                    sess.streams.remove(&st_id);
                                }
                            }
                        }
                    }
                }
            }
        });

        loop {
            let mut pkt_buf = PacketBuf::with_size(65535);
            let recv_fut = pc.read_packet(&mut pkt_buf);
            let src = tokio::select! {
                _ = cancel.cancelled() => break,
                res = recv_fut => match res {
                    Ok(v) => v,
                    Err(_) => break,
                },
            };
            if pkt_buf.is_empty() {
                continue;
            }
            if let Some(reply) = self.handle_dns_query(&cancel, pkt_buf.bytes()) {
                let _ = pc.write_packet(PacketBuf::from(reply), &src).await;
            }
        }

        rtx_cancel.cancel();
        {
            let mut tbl = self.table.lock();
            for sess in tbl.sessions.values() {
                for st in sess.streams.values() {
                    st.mark_reset();
                }
            }
            tbl.sessions.clear();
        }
        let _ = rtx_task.await;
        Ok(())
    }
}

/// Starts a loopback MasterDnsVPN server for `domain` with a random 16-byte hex key (`lib/testserver` parity).
pub async fn start_test_server(
    cancel: CancelToken,
    domain: &str,
) -> io::Result<(SocketAddr, String)> {
    let mut key_raw = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut key_raw);
    let key = hex::encode(key_raw);
    let cfg = ServerConfig {
        domains: vec![domain.to_string()],
        encryption_method: 1,
        encryption_key: key.clone(),
        ..ServerConfig::default()
    };
    let addr = start_test_server_with(cancel, cfg).await?;
    Ok((addr, key))
}

/// Starts a loopback MasterDnsVPN server with custom [`ServerConfig`] and returns `127.0.0.1:<port>`.
pub async fn start_test_server_with(cancel: CancelToken, cfg: ServerConfig) -> io::Result<SocketAddr> {
    let srv = Server::new(cfg).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let local_addr = udp.local_addr()?;
    let pc: ArcPacketConn = Arc::new(udp);
    tokio::spawn(async move {
        let _ = srv.serve(cancel, pc).await;
    });
    Ok(local_addr)
}
