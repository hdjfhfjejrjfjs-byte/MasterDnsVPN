use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::masterdns::{
    COMP_LZ4, COMP_OFF, COMP_ZLIB, COMP_ZSTD, PACKET_DNS_QUERY_REQ, PACKET_DNS_QUERY_REQ_ACK,
    PACKET_DNS_QUERY_RES, PACKET_DNS_QUERY_RES_ACK, PACKET_SOCKS5_ADDRESS_TYPE_UNSUPPORTED,
    PACKET_SOCKS5_ADDRESS_TYPE_UNSUPPORTED_ACK, PACKET_SOCKS5_AUTH_FAILED,
    PACKET_SOCKS5_AUTH_FAILED_ACK, PACKET_SOCKS5_COMMAND_UNSUPPORTED,
    PACKET_SOCKS5_COMMAND_UNSUPPORTED_ACK, PACKET_SOCKS5_CONNECTED, PACKET_SOCKS5_CONNECTED_ACK,
    PACKET_SOCKS5_CONNECTION_REFUSED, PACKET_SOCKS5_CONNECTION_REFUSED_ACK,
    PACKET_SOCKS5_CONNECT_FAIL, PACKET_SOCKS5_CONNECT_FAIL_ACK, PACKET_SOCKS5_HOST_UNREACHABLE,
    PACKET_SOCKS5_HOST_UNREACHABLE_ACK, PACKET_SOCKS5_NETWORK_UNREACHABLE,
    PACKET_SOCKS5_NETWORK_UNREACHABLE_ACK, PACKET_SOCKS5_RULESET_DENIED,
    PACKET_SOCKS5_RULESET_DENIED_ACK, PACKET_SOCKS5_SYN, PACKET_SOCKS5_SYN_ACK,
    PACKET_SOCKS5_TTL_EXPIRED, PACKET_SOCKS5_TTL_EXPIRED_ACK, PACKET_SOCKS5_UPSTREAM_UNAVAILABLE,
    PACKET_SOCKS5_UPSTREAM_UNAVAILABLE_ACK, PACKET_STREAM_CLOSE_READ,
    PACKET_STREAM_CLOSE_READ_ACK, PACKET_STREAM_CLOSE_WRITE, PACKET_STREAM_CLOSE_WRITE_ACK,
    PACKET_STREAM_CONNECTED, PACKET_STREAM_CONNECTED_ACK, PACKET_STREAM_CONNECT_FAIL,
    PACKET_STREAM_CONNECT_FAIL_ACK, PACKET_STREAM_DATA, PACKET_STREAM_DATA_ACK,
    PACKET_STREAM_DATA_NACK, PACKET_STREAM_RESEND, PACKET_STREAM_RST, PACKET_STREAM_RST_ACK,
    PACKET_STREAM_SYN, PACKET_STREAM_SYN_ACK, normalize_comp_type,
};

pub const ENCRYPTION_NONE: u8 = 0;
pub const ENCRYPTION_XOR: u8 = 1;
pub const ENCRYPTION_CHACHA20: u8 = 2;
pub const ENCRYPTION_AES_128_GCM: u8 = 3;
pub const ENCRYPTION_AES_192_GCM: u8 = 4;
pub const ENCRYPTION_AES_256_GCM: u8 = 5;

pub const SOCKS5_ATYP_IPV4: u8 = 0x01;
pub const SOCKS5_ATYP_DOMAIN: u8 = 0x03;
pub const SOCKS5_ATYP_IPV6: u8 = 0x04;

pub const SOCKS5_REPLY_SUCCESS: u8 = 0x00;
pub const SOCKS5_REPLY_GENERAL_FAILURE: u8 = 0x01;
pub const SOCKS5_REPLY_RULESET_DENIED: u8 = 0x02;
pub const SOCKS5_REPLY_NETWORK_UNREACHABLE: u8 = 0x03;
pub const SOCKS5_REPLY_HOST_UNREACHABLE: u8 = 0x04;
pub const SOCKS5_REPLY_CONNECTION_REFUSED: u8 = 0x05;
pub const SOCKS5_REPLY_TTL_EXPIRED: u8 = 0x06;
pub const SOCKS5_REPLY_CMD_NOT_SUPPORTED: u8 = 0x07;
pub const SOCKS5_REPLY_ATYP_NOT_SUPPORTED: u8 = 0x08;

pub const SESSION_INIT_PAYLOAD_SIZE: usize = 10;
pub const SESSION_ACCEPT_BASE_SIZE: usize = 7;
pub const SESSION_ACCEPT_POLICY_SIZE: usize = 13;
pub const SESSION_ACCEPT_PAYLOAD_SIZE: usize =
    SESSION_ACCEPT_BASE_SIZE + SESSION_ACCEPT_POLICY_SIZE;
pub const PACKED_CONTROL_BLOCK_SIZE: usize = 7;

pub const BALANCING_NAMES: [&str; 8] = [
    "random",
    "round-robin",
    "least-loss",
    "lowest-latency",
    "hybrid",
    "loss-then-latency",
    "least-loss-top-random",
    "least-loss-top-round-robin",
];

pub fn parse_encryption_method(value: &str) -> Result<u8, String> {
    let cleaned: String = value
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !matches!(c, '-' | '_' | ' '))
        .collect();
    match cleaned.as_str() {
        "" | "xor" | "1" => Ok(ENCRYPTION_XOR),
        "none" | "off" | "plain" | "0" => Ok(ENCRYPTION_NONE),
        "chacha20" | "chacha" | "2" => Ok(ENCRYPTION_CHACHA20),
        "aes128gcm" | "aes128" | "3" => Ok(ENCRYPTION_AES_128_GCM),
        "aes192gcm" | "aes192" | "4" => Ok(ENCRYPTION_AES_192_GCM),
        "aes256gcm" | "aes256" | "aes" | "5" => Ok(ENCRYPTION_AES_256_GCM),
        _ => Err(format!(
            "unknown encryption method '{value}': use none, xor, chacha20, aes-128-gcm, aes-192-gcm or aes-256-gcm"
        )),
    }
}

pub fn encryption_method_name(method: u8) -> &'static str {
    match method {
        ENCRYPTION_NONE => "none",
        ENCRYPTION_XOR => "xor",
        ENCRYPTION_CHACHA20 => "chacha20",
        ENCRYPTION_AES_128_GCM => "aes-128-gcm",
        ENCRYPTION_AES_192_GCM => "aes-192-gcm",
        ENCRYPTION_AES_256_GCM => "aes-256-gcm",
        _ => "unknown",
    }
}

pub fn parse_compression_type(value: &str) -> Result<u8, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "" | "off" | "none" | "0" => Ok(COMP_OFF),
        "zstd" | "1" => Ok(COMP_ZSTD),
        "lz4" | "2" => Ok(COMP_LZ4),
        "zlib" | "3" => Ok(COMP_ZLIB),
        _ => Err(format!(
            "unknown compression '{value}': use off, zstd, lz4 or zlib"
        )),
    }
}

pub fn parse_balancing_strategy(value: &str) -> Result<u8, String> {
    let v = value.trim().to_ascii_lowercase();
    if v.is_empty() {
        return Ok(5); // default hybrid
    }
    if let Ok(n) = v.parse::<u8>() {
        if (1..=8).contains(&n) {
            return Ok(n);
        }
        return Err(format!("balancing must be 1..=8, got {n}"));
    }
    let normalized = v.replace(['_', ' '], "-");
    for (idx, &name) in BALANCING_NAMES.iter().enumerate() {
        if normalized == name {
            return Ok((idx + 1) as u8);
        }
    }
    Err(format!(
        "unknown balancing '{value}': use {}",
        BALANCING_NAMES.join(", ")
    ))
}

#[inline]
pub fn pack_compression_pair(upload: u8, download: u8) -> u8 {
    let u = normalize_comp_type(upload);
    let d = normalize_comp_type(download);
    (u << 4) | d
}

#[inline]
pub fn split_compression_pair(pair: u8) -> (u8, u8) {
    (
        normalize_comp_type((pair >> 4) & 0x0F),
        normalize_comp_type(pair & 0x0F),
    )
}

#[derive(Clone, Copy, Debug)]
pub struct SessionAcceptClientPolicy {
    pub max_packet_duplication_count: usize,
    pub max_setup_duplication_count: usize,
    pub max_upload_mtu: usize,
    pub max_download_mtu: usize,
    pub max_rx_tx_workers: usize,
    pub min_ping_aggressive_interval: f64,
    pub max_packets_per_batch: usize,
    pub max_arq_window_size: usize,
    pub max_arq_data_nack_max_gap: usize,
    pub min_compression_min_size: usize,
    pub min_arq_initial_rto_seconds: f64,
}

impl Default for SessionAcceptClientPolicy {
    fn default() -> Self {
        Self {
            max_packet_duplication_count: 5,
            max_setup_duplication_count: 6,
            max_upload_mtu: 240,
            max_download_mtu: 4096,
            max_rx_tx_workers: 64,
            min_ping_aggressive_interval: 0.05,
            max_packets_per_batch: 12,
            max_arq_window_size: 4096,
            max_arq_data_nack_max_gap: 64,
            min_compression_min_size: 100,
            min_arq_initial_rto_seconds: 0.10,
        }
    }
}

fn encode_scaled_byte(secs: f64) -> u8 {
    let clamped = secs.clamp(0.05, 1.0);
    (((clamped - 0.05) / 0.95) * 255.0).round() as u8
}

fn decode_scaled_byte(raw: u8) -> f64 {
    0.05 + (f64::from(raw) / 255.0) * 0.95
}

impl SessionAcceptClientPolicy {
    pub fn encode(&self) -> [u8; SESSION_ACCEPT_POLICY_SIZE] {
        let mut out = [0u8; SESSION_ACCEPT_POLICY_SIZE];
        let p_dup = self.max_packet_duplication_count.min(15) as u8;
        let s_dup = self.max_setup_duplication_count.min(15) as u8;
        out[0] = (s_dup << 4) | p_dup;
        out[1] = self.max_upload_mtu.min(255) as u8;
        out[2..4].copy_from_slice(&(self.max_download_mtu.min(65535) as u16).to_be_bytes());
        out[4] = self.max_rx_tx_workers.min(255) as u8;
        out[5] = encode_scaled_byte(self.min_ping_aggressive_interval);
        out[6] = self.max_packets_per_batch.min(255) as u8;
        out[7..9].copy_from_slice(&(self.max_arq_window_size.min(65535) as u16).to_be_bytes());
        out[9] = self.max_arq_data_nack_max_gap.min(255) as u8;
        out[10..12].copy_from_slice(&(self.min_compression_min_size.min(65535) as u16).to_be_bytes());
        out[12] = encode_scaled_byte(self.min_arq_initial_rto_seconds);
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < SESSION_ACCEPT_POLICY_SIZE {
            return Err("session accept policy payload too short".to_string());
        }
        Ok(Self {
            max_packet_duplication_count: usize::from(raw[0] & 0x0F),
            max_setup_duplication_count: usize::from((raw[0] >> 4) & 0x0F),
            max_upload_mtu: usize::from(raw[1]),
            max_download_mtu: usize::from(u16::from_be_bytes([raw[2], raw[3]])),
            max_rx_tx_workers: usize::from(raw[4]),
            min_ping_aggressive_interval: decode_scaled_byte(raw[5]),
            max_packets_per_batch: usize::from(raw[6]),
            max_arq_window_size: usize::from(u16::from_be_bytes([raw[7], raw[8]])),
            max_arq_data_nack_max_gap: usize::from(raw[9]),
            min_compression_min_size: usize::from(u16::from_be_bytes([raw[10], raw[11]])),
            min_arq_initial_rto_seconds: decode_scaled_byte(raw[12]),
        })
    }
}

#[derive(Clone, Copy, Debug)]
pub struct SessionAcceptPayload {
    pub session_id: u8,
    pub session_cookie: u8,
    pub compression_pair: u8,
    pub verify_code: [u8; 4],
    pub client_policy: SessionAcceptClientPolicy,
    pub has_client_policy_sync: bool,
}

impl SessionAcceptPayload {
    pub fn encode(&self) -> Vec<u8> {
        let sz = if self.has_client_policy_sync {
            SESSION_ACCEPT_PAYLOAD_SIZE
        } else {
            SESSION_ACCEPT_BASE_SIZE
        };
        let mut buf = Vec::with_capacity(sz);
        buf.push(self.session_id);
        buf.push(self.session_cookie);
        buf.push(self.compression_pair);
        buf.extend_from_slice(&self.verify_code);
        if self.has_client_policy_sync {
            buf.extend_from_slice(&self.client_policy.encode());
        }
        buf
    }

    pub fn decode(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < SESSION_ACCEPT_BASE_SIZE {
            return Err("session accept payload too short".to_string());
        }
        let mut verify_code = [0u8; 4];
        verify_code.copy_from_slice(&raw[3..7]);
        let (client_policy, has_client_policy_sync) = if raw.len() >= SESSION_ACCEPT_PAYLOAD_SIZE {
            (
                SessionAcceptClientPolicy::decode(
                    &raw[SESSION_ACCEPT_BASE_SIZE..SESSION_ACCEPT_PAYLOAD_SIZE],
                )?,
                true,
            )
        } else {
            (SessionAcceptClientPolicy::default(), false)
        };
        Ok(Self {
            session_id: raw[0],
            session_cookie: raw[1],
            compression_pair: raw[2],
            verify_code,
            client_policy,
            has_client_policy_sync,
        })
    }
}

pub fn append_packed_control_block(
    buf: &mut Vec<u8>,
    packet_type: u8,
    stream_id: u16,
    seq_num: u16,
    frag_id: u8,
    total_frags: u8,
) {
    buf.push(packet_type);
    buf.extend_from_slice(&stream_id.to_be_bytes());
    buf.extend_from_slice(&seq_num.to_be_bytes());
    buf.push(frag_id);
    buf.push(total_frags);
}

pub fn for_each_packed_control_block<F>(payload: &[u8], mut f: F)
where
    F: FnMut(u8, u16, u16, u8, u8),
{
    for chunk in payload.chunks_exact(PACKED_CONTROL_BLOCK_SIZE) {
        let ptype = chunk[0];
        let stream_id = u16::from_be_bytes([chunk[1], chunk[2]]);
        let seq_num = u16::from_be_bytes([chunk[3], chunk[4]]);
        let frag_id = chunk[5];
        let total_frags = chunk[6];
        f(ptype, stream_id, seq_num, frag_id, total_frags);
    }
}

pub fn calculate_max_packed_blocks(mtu: usize, percent: usize, absolute_max: usize) -> usize {
    let eff = (mtu.max(1) * percent.max(30)) / 100;
    (eff / PACKED_CONTROL_BLOCK_SIZE)
        .max(1)
        .min(absolute_max.max(1))
}

pub fn control_ack_for(packet_type: u8) -> Option<u8> {
    match packet_type {
        PACKET_STREAM_SYN => Some(PACKET_STREAM_SYN_ACK),
        PACKET_STREAM_CONNECTED => Some(PACKET_STREAM_CONNECTED_ACK),
        PACKET_STREAM_CONNECT_FAIL => Some(PACKET_STREAM_CONNECT_FAIL_ACK),
        PACKET_STREAM_CLOSE_WRITE => Some(PACKET_STREAM_CLOSE_WRITE_ACK),
        PACKET_STREAM_CLOSE_READ => Some(PACKET_STREAM_CLOSE_READ_ACK),
        PACKET_STREAM_RST => Some(PACKET_STREAM_RST_ACK),
        PACKET_SOCKS5_SYN => Some(PACKET_SOCKS5_SYN_ACK),
        PACKET_SOCKS5_CONNECT_FAIL => Some(PACKET_SOCKS5_CONNECT_FAIL_ACK),
        PACKET_SOCKS5_RULESET_DENIED => Some(PACKET_SOCKS5_RULESET_DENIED_ACK),
        PACKET_SOCKS5_NETWORK_UNREACHABLE => Some(PACKET_SOCKS5_NETWORK_UNREACHABLE_ACK),
        PACKET_SOCKS5_HOST_UNREACHABLE => Some(PACKET_SOCKS5_HOST_UNREACHABLE_ACK),
        PACKET_SOCKS5_CONNECTION_REFUSED => Some(PACKET_SOCKS5_CONNECTION_REFUSED_ACK),
        PACKET_SOCKS5_TTL_EXPIRED => Some(PACKET_SOCKS5_TTL_EXPIRED_ACK),
        PACKET_SOCKS5_COMMAND_UNSUPPORTED => Some(PACKET_SOCKS5_COMMAND_UNSUPPORTED_ACK),
        PACKET_SOCKS5_ADDRESS_TYPE_UNSUPPORTED => Some(PACKET_SOCKS5_ADDRESS_TYPE_UNSUPPORTED_ACK),
        PACKET_SOCKS5_AUTH_FAILED => Some(PACKET_SOCKS5_AUTH_FAILED_ACK),
        PACKET_SOCKS5_UPSTREAM_UNAVAILABLE => Some(PACKET_SOCKS5_UPSTREAM_UNAVAILABLE_ACK),
        PACKET_SOCKS5_CONNECTED => Some(PACKET_SOCKS5_CONNECTED_ACK),
        PACKET_DNS_QUERY_REQ => Some(PACKET_DNS_QUERY_REQ_ACK),
        PACKET_DNS_QUERY_RES => Some(PACKET_DNS_QUERY_RES_ACK),
        _ => None,
    }
}

pub fn reverse_control_ack_for(ack_type: u8) -> Option<u8> {
    match ack_type {
        PACKET_STREAM_SYN_ACK => Some(PACKET_STREAM_SYN),
        PACKET_STREAM_CONNECTED_ACK => Some(PACKET_STREAM_CONNECTED),
        PACKET_STREAM_CONNECT_FAIL_ACK => Some(PACKET_STREAM_CONNECT_FAIL),
        PACKET_STREAM_CLOSE_WRITE_ACK => Some(PACKET_STREAM_CLOSE_WRITE),
        PACKET_STREAM_CLOSE_READ_ACK => Some(PACKET_STREAM_CLOSE_READ),
        PACKET_STREAM_RST_ACK => Some(PACKET_STREAM_RST),
        PACKET_SOCKS5_SYN_ACK => Some(PACKET_SOCKS5_SYN),
        PACKET_SOCKS5_CONNECT_FAIL_ACK => Some(PACKET_SOCKS5_CONNECT_FAIL),
        PACKET_SOCKS5_RULESET_DENIED_ACK => Some(PACKET_SOCKS5_RULESET_DENIED),
        PACKET_SOCKS5_NETWORK_UNREACHABLE_ACK => Some(PACKET_SOCKS5_NETWORK_UNREACHABLE),
        PACKET_SOCKS5_HOST_UNREACHABLE_ACK => Some(PACKET_SOCKS5_HOST_UNREACHABLE),
        PACKET_SOCKS5_CONNECTION_REFUSED_ACK => Some(PACKET_SOCKS5_CONNECTION_REFUSED),
        PACKET_SOCKS5_TTL_EXPIRED_ACK => Some(PACKET_SOCKS5_TTL_EXPIRED),
        PACKET_SOCKS5_COMMAND_UNSUPPORTED_ACK => Some(PACKET_SOCKS5_COMMAND_UNSUPPORTED),
        PACKET_SOCKS5_ADDRESS_TYPE_UNSUPPORTED_ACK => Some(PACKET_SOCKS5_ADDRESS_TYPE_UNSUPPORTED),
        PACKET_SOCKS5_AUTH_FAILED_ACK => Some(PACKET_SOCKS5_AUTH_FAILED),
        PACKET_SOCKS5_UPSTREAM_UNAVAILABLE_ACK => Some(PACKET_SOCKS5_UPSTREAM_UNAVAILABLE),
        PACKET_SOCKS5_CONNECTED_ACK => Some(PACKET_SOCKS5_CONNECTED),
        PACKET_DNS_QUERY_REQ_ACK => Some(PACKET_DNS_QUERY_REQ),
        PACKET_DNS_QUERY_RES_ACK => Some(PACKET_DNS_QUERY_RES),
        _ => None,
    }
}

pub fn is_close_stream_packet(packet_type: u8) -> bool {
    matches!(
        packet_type,
        PACKET_STREAM_RST
            | PACKET_STREAM_CONNECT_FAIL
            | PACKET_SOCKS5_CONNECT_FAIL
            | PACKET_SOCKS5_RULESET_DENIED
            | PACKET_SOCKS5_NETWORK_UNREACHABLE
            | PACKET_SOCKS5_HOST_UNREACHABLE
            | PACKET_SOCKS5_CONNECTION_REFUSED
            | PACKET_SOCKS5_TTL_EXPIRED
            | PACKET_SOCKS5_COMMAND_UNSUPPORTED
            | PACKET_SOCKS5_ADDRESS_TYPE_UNSUPPORTED
            | PACKET_SOCKS5_AUTH_FAILED
            | PACKET_SOCKS5_UPSTREAM_UNAVAILABLE
    )
}

pub fn socks_reply_for_packet(packet_type: u8) -> Option<u8> {
    match packet_type {
        PACKET_STREAM_CONNECTED | PACKET_SOCKS5_CONNECTED => Some(SOCKS5_REPLY_SUCCESS),
        PACKET_STREAM_CONNECT_FAIL | PACKET_SOCKS5_CONNECT_FAIL | PACKET_SOCKS5_UPSTREAM_UNAVAILABLE => {
            Some(SOCKS5_REPLY_GENERAL_FAILURE)
        }
        PACKET_SOCKS5_RULESET_DENIED | PACKET_SOCKS5_AUTH_FAILED => {
            Some(SOCKS5_REPLY_RULESET_DENIED)
        }
        PACKET_SOCKS5_NETWORK_UNREACHABLE => Some(SOCKS5_REPLY_NETWORK_UNREACHABLE),
        PACKET_SOCKS5_HOST_UNREACHABLE => Some(SOCKS5_REPLY_HOST_UNREACHABLE),
        PACKET_SOCKS5_CONNECTION_REFUSED => Some(SOCKS5_REPLY_CONNECTION_REFUSED),
        PACKET_SOCKS5_TTL_EXPIRED => Some(SOCKS5_REPLY_TTL_EXPIRED),
        PACKET_SOCKS5_COMMAND_UNSUPPORTED => Some(SOCKS5_REPLY_CMD_NOT_SUPPORTED),
        PACKET_SOCKS5_ADDRESS_TYPE_UNSUPPORTED => Some(SOCKS5_REPLY_ATYP_NOT_SUPPORTED),
        _ => None,
    }
}

pub fn default_packet_priority(packet_type: u8) -> i32 {
    match packet_type {
        PACKET_STREAM_SYN
        | PACKET_SOCKS5_SYN
        | PACKET_STREAM_SYN_ACK
        | PACKET_SOCKS5_SYN_ACK
        | PACKET_STREAM_CONNECTED
        | PACKET_SOCKS5_CONNECTED
        | PACKET_STREAM_CONNECTED_ACK
        | PACKET_SOCKS5_CONNECTED_ACK
        | PACKET_STREAM_RST
        | PACKET_STREAM_RST_ACK => 0,
        PACKET_STREAM_DATA_NACK | PACKET_STREAM_RESEND => 1,
        PACKET_STREAM_DATA_ACK
        | PACKET_STREAM_CLOSE_WRITE
        | PACKET_STREAM_CLOSE_WRITE_ACK
        | PACKET_STREAM_CLOSE_READ
        | PACKET_STREAM_CLOSE_READ_ACK => 2,
        PACKET_STREAM_DATA => 3,
        PACKET_DNS_QUERY_REQ
        | PACKET_DNS_QUERY_RES
        | PACKET_DNS_QUERY_REQ_ACK
        | PACKET_DNS_QUERY_RES_ACK => 2,
        _ => 1,
    }
}

pub fn encode_socks5_target(host: &str, port: u16) -> Result<Vec<u8>, String> {
    let trimmed = host.trim().trim_matches(['[', ']']);
    let mut out = Vec::with_capacity(7 + trimmed.len());
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                out.push(SOCKS5_ATYP_IPV4);
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    out.push(SOCKS5_ATYP_IPV4);
                    out.extend_from_slice(&v4.octets());
                } else {
                    out.push(SOCKS5_ATYP_IPV6);
                    out.extend_from_slice(&v6.octets());
                }
            }
        }
    } else {
        if trimmed.is_empty() || trimmed.len() > 255 {
            return Err(format!("invalid destination host '{host}'"));
        }
        out.push(SOCKS5_ATYP_DOMAIN);
        out.push(trimmed.len() as u8);
        out.extend_from_slice(trimmed.as_bytes());
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

pub fn decode_socks5_target(payload: &[u8]) -> Result<(String, u16), String> {
    if payload.len() < 4 {
        return Err("SOCKS5 target payload too short".to_string());
    }
    match payload[0] {
        SOCKS5_ATYP_IPV4 => {
            if payload.len() < 7 {
                return Err("SOCKS5 IPv4 target payload too short".to_string());
            }
            let ip = Ipv4Addr::new(payload[1], payload[2], payload[3], payload[4]);
            let port = u16::from_be_bytes([payload[5], payload[6]]);
            Ok((ip.to_string(), port))
        }
        SOCKS5_ATYP_IPV6 => {
            if payload.len() < 19 {
                return Err("SOCKS5 IPv6 target payload too short".to_string());
            }
            let mut b = [0u8; 16];
            b.copy_from_slice(&payload[1..17]);
            let ip = Ipv6Addr::from(b);
            let port = u16::from_be_bytes([payload[17], payload[18]]);
            Ok((ip.to_string(), port))
        }
        SOCKS5_ATYP_DOMAIN => {
            let len = usize::from(payload[1]);
            if len == 0 || payload.len() < 2 + len + 2 {
                return Err("SOCKS5 domain target payload malformed".to_string());
            }
            let host = std::str::from_utf8(&payload[2..2 + len])
                .map_err(|_| "SOCKS5 domain non-utf8".to_string())?
                .to_string();
            let port = u16::from_be_bytes([payload[2 + len], payload[2 + len + 1]]);
            Ok((host, port))
        }
        other => Err(format!("unsupported SOCKS5 ATYP: {other}")),
    }
}

pub fn fragment_payload(payload: &[u8], mtu: usize) -> Vec<Vec<u8>> {
    let chunk = mtu.max(1);
    if payload.is_empty() {
        return vec![Vec::new()];
    }
    payload.chunks(chunk).map(<[u8]>::to_vec).collect()
}

/// Parse resolver specs supporting `"8.8.8.8"`, `"1.1.1.1:5353"`, `"[2001:db8::1]:53"`,
/// `"10.0.0.0/30"`, or `"10.0.0.0/30:5353"` (`config.ParseResolverEntries` parity).
pub fn parse_resolver_entries(entries: &[String]) -> Result<Vec<SocketAddr>, String> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for raw in entries {
        let s = raw.trim();
        if s.is_empty() {
            continue;
        }
        if let Ok(sa) = s.parse::<SocketAddr>() {
            if seen.insert(sa) {
                out.push(sa);
            }
            continue;
        }
        if let Ok(ip) = s.trim_matches(['[', ']']).parse::<IpAddr>() {
            let sa = SocketAddr::new(ip, 53);
            if seen.insert(sa) {
                out.push(sa);
            }
            continue;
        }
        // Check CIDR (`10.0.0.0/30` or `10.0.0.0/30:5353`)
        let (cidr_part, port) = match s.rsplit_once(':') {
            Some((lhs, rhs)) if lhs.contains('/') => {
                let p: u16 = rhs
                    .parse()
                    .map_err(|e| format!("invalid resolver port in '{s}': {e}"))?;
                (lhs, p)
            }
            _ => (s, 53u16),
        };
        if let Some((ip_s, bits_s)) = cidr_part.split_once('/') {
            let base_ip: Ipv4Addr = ip_s
                .parse()
                .map_err(|e| format!("invalid CIDR IP in '{s}': {e}"))?;
            let bits: u8 = bits_s
                .parse()
                .map_err(|e| format!("invalid CIDR prefix in '{s}': {e}"))?;
            if !(16..=32).contains(&bits) {
                return Err(format!("resolver CIDR '{s}' prefix must be in 16..=32"));
            }
            let mask = if bits == 0 { 0 } else { !0u32 << (32 - bits) };
            let net = u32::from(base_ip) & mask;
            let count = 1u32 << (32 - bits);
            let (first, last) = if count <= 2 {
                (0, count)
            } else {
                (1, count - 1)
            };
            for off in first..last {
                let sa = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(net + off)), port);
                if seen.insert(sa) {
                    out.push(sa);
                }
            }
            continue;
        }
        return Err(format!("invalid resolver entry '{s}'"));
    }
    if out.is_empty() {
        return Err("at least one resolver is required".to_string());
    }
    Ok(out)
}
