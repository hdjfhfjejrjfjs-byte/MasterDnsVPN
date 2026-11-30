#![forbid(unsafe_code)]

pub mod client;
pub mod goutil;
pub mod masterdns;
pub mod masterdns_arq;
pub mod masterdns_cache;
pub mod masterdns_domain;
pub mod masterdns_frag;
pub mod masterdns_mlq;
pub mod proto;
pub mod server;
pub mod stream;

pub use client::{
    Client, ClientConfig, ClientError, ConnectError, LEVEL_DEBUG, LEVEL_INFO, LEVEL_WARN,
    LEVEL_ERROR, LogSink, Options, SocketObserver, TunnelProbe,
};
pub use proto::{
    BALANCING_NAMES, ENCRYPTION_AES_128_GCM, ENCRYPTION_AES_192_GCM, ENCRYPTION_AES_256_GCM,
    ENCRYPTION_CHACHA20, ENCRYPTION_NONE, ENCRYPTION_XOR, SessionAcceptClientPolicy,
    SessionAcceptPayload, encryption_method_name, parse_balancing_strategy, parse_compression_type,
    parse_encryption_method, parse_resolver_entries,
};
pub use server::{Server, ServerConfig, start_test_server, start_test_server_with};
pub use stream::MasterDnsStream;
