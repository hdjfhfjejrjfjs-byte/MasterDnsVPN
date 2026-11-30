use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use masterdnsvpn::masterdns::{COMP_ZSTD};
use masterdnsvpn::{
    Client, ClientError, ConnectError, ENCRYPTION_AES_256_GCM, ENCRYPTION_NONE, ENCRYPTION_XOR,
    Options, ServerConfig, encryption_method_name, parse_encryption_method, start_test_server,
    start_test_server_with,
};
use sing::{CancelToken, Dialer, Socksaddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

async fn start_echo_server() -> SocketAddr {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = ln.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

async fn start_upstream_socks5(echo_addr: SocketAddr) -> SocketAddr {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = ln.accept().await {
            tokio::spawn(async move {
                let mut head = [0u8; 2];
                if c.read_exact(&mut head).await.is_err() || head[0] != 5 {
                    return;
                }
                let mut methods = vec![0u8; usize::from(head[1])];
                if c.read_exact(&mut methods).await.is_err() {
                    return;
                }
                if c.write_all(&[5, 0]).await.is_err() {
                    return;
                }
                let mut req = [0u8; 4];
                if c.read_exact(&mut req).await.is_err() || req[1] != 1 {
                    return;
                }
                let host = match req[3] {
                    1 => {
                        let mut b = [0u8; 4];
                        if c.read_exact(&mut b).await.is_err() {
                            return;
                        }
                        std::net::Ipv4Addr::from(b).to_string()
                    }
                    3 => {
                        let mut l = [0u8; 1];
                        if c.read_exact(&mut l).await.is_err() {
                            return;
                        }
                        let mut b = vec![0u8; usize::from(l[0])];
                        if c.read_exact(&mut b).await.is_err() {
                            return;
                        }
                        String::from_utf8_lossy(&b).into_owned()
                    }
                    4 => {
                        let mut b = [0u8; 16];
                        if c.read_exact(&mut b).await.is_err() {
                            return;
                        }
                        std::net::Ipv6Addr::from(b).to_string()
                    }
                    _ => return,
                };
                let mut port_b = [0u8; 2];
                if c.read_exact(&mut port_b).await.is_err() {
                    return;
                }
                if host == "refused.test" {
                    let _ = c.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                    return;
                }
                let Ok(mut target) = tokio::net::TcpStream::connect(echo_addr).await else {
                    let _ = c.write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                    return;
                };
                if c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.is_err() {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut c, &mut target).await;
            });
        }
    });
    addr
}

#[test]
fn parse_encryption_and_config_validation() {
    let cases = [
        ("", ENCRYPTION_XOR),
        ("xor", ENCRYPTION_XOR),
        ("1", ENCRYPTION_XOR),
        ("NONE", ENCRYPTION_NONE),
        ("0", ENCRYPTION_NONE),
        ("aes-256-gcm", ENCRYPTION_AES_256_GCM),
        ("AES256GCM", ENCRYPTION_AES_256_GCM),
        ("5", ENCRYPTION_AES_256_GCM),
    ];
    for (raw, want) in cases {
        let got = parse_encryption_method(raw).unwrap();
        assert_eq!(got, want);
        assert_eq!(
            parse_encryption_method(encryption_method_name(want)).unwrap(),
            want
        );
    }
    assert!(parse_encryption_method("rot13").is_err());

    let client = Client::new(Options {
        domains: vec!["t.example".to_string()],
        resolvers: vec!["10.0.0.0/30:53".to_string()],
        encryption_method: ENCRYPTION_NONE,
        mode: "tcp".to_string(),
        tune: Some(Box::new(|cfg| {
            cfg.packet_duplication_count = 1;
            cfg.rx_tx_workers = 2;
            cfg.tunnel_process_workers = 3;
        })),
        ..Options::default()
    })
    .unwrap();
    let cfg = client.config();
    assert_eq!(cfg.protocol_type, "TCP");
    assert_eq!(cfg.resolvers.len(), 2);
    assert_eq!(client.resolvers(), (0, 2));
}

#[tokio::test]
async fn tunnel_probes_pass_before_run_and_reject_stale_answers() {
    let cancel = CancelToken::new();
    let (srv_addr, key) = start_test_server(cancel.clone(), "t.example")
        .await
        .unwrap();

    let client = Client::new(Options {
        domains: vec!["t.example".to_string()],
        resolvers: vec!["127.0.0.1:9".to_string()],
        encryption_method: ENCRYPTION_XOR,
        encryption_key: key,
        ..Options::default()
    })
    .unwrap();

    let probes = client.tunnel_probes().unwrap();
    assert_eq!(probes.len(), 2);

    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut answers = Vec::new();
    for probe in &probes {
        udp.send_to(&probe.query, srv_addr).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), udp.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let ans = buf[..n].to_vec();
        probe.check(&ans).expect(probe.name);
        answers.push(ans);
    }

    let fresh = client.tunnel_probes().unwrap();
    for (i, probe) in fresh.iter().enumerate() {
        assert!(probe.check(&answers[i]).is_err());
        assert!(probe.check(&[]).is_err());
    }

    cancel.cancel();
}

#[tokio::test]
async fn e2e_socks5_compressed_streams_and_error_mapping() {
    let cancel = CancelToken::new();
    let echo = start_echo_server().await;
    let socks_up = start_upstream_socks5(echo).await;

    let key = "0123456789abcdef0123456789abcdef".to_string();
    let srv_addr = start_test_server_with(
        cancel.clone(),
        ServerConfig {
            domains: vec!["t.example".to_string()],
            encryption_method: ENCRYPTION_AES_256_GCM,
            encryption_key: key.clone(),
            use_external_socks5: true,
            forward_addr: Some(socks_up.to_string()),
            ..ServerConfig::default()
        },
    )
    .await
    .unwrap();

    let observed_sockets = Arc::new(AtomicUsize::new(0));
    let observed_logs = Arc::new(AtomicUsize::new(0));
    let obs_s = observed_sockets.clone();
    let obs_l = observed_logs.clone();

    let client = Client::new(Options {
        domains: vec!["t.example".to_string()],
        resolvers: vec![srv_addr.to_string()],
        encryption_method: ENCRYPTION_AES_256_GCM,
        encryption_key: key,
        socket_observer: Some(Arc::new(move |_, _| {
            obs_s.fetch_add(1, Ordering::Relaxed);
        })),
        log: Some(Arc::new(move |_, _| {
            obs_l.fetch_add(1, Ordering::Relaxed);
        })),
        tune: Some(Box::new(|cfg| {
            cfg.mtu_test_timeout = 0.5;
            cfg.packet_duplication_count = 1;
            cfg.setup_packet_duplication_count = 1;
            cfg.upload_compression_type = COMP_ZSTD;
            cfg.download_compression_type = COMP_ZSTD;
            cfg.ping_aggressive_interval = 0.02;
        })),
        ..Options::default()
    })
    .unwrap();

    let run_cancel = cancel.child();
    let run_client = client.clone();
    let run_handle = tokio::spawn(async move { run_client.run(run_cancel).await });

    let ready_cancel = CancelToken::new();
    tokio::time::timeout(Duration::from_secs(10), client.wait_ready(&ready_cancel))
        .await
        .unwrap()
        .unwrap();

    assert_eq!(client.resolvers(), (1, 1));
    let (up_mtu, down_mtu) = client.mtu();
    assert!(up_mtu > 0 && down_mtu > 0);
    assert!(observed_sockets.load(Ordering::Relaxed) >= 1);
    assert!(observed_logs.load(Ordering::Relaxed) >= 1);

    // Multi-chunk Zstd-compressed payload over sing::Dialer trait
    let dest = Socksaddr::from_host_port("echo.test", 80);
    let mut stream = client
        .dial_stream(&ready_cancel, &dest)
        .await
        .unwrap();
    let payload = b"masterdnsvpn-pure-rust-multiplexed-stream-test-".repeat(64);
    stream.write_all(&payload).await.unwrap();
    let mut echoed = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echoed, payload);
    stream.shutdown().await.unwrap();

    // Upstream refused -> ConnectError { reply: 5 }
    let err = client
        .dial(&ready_cancel, "refused.test", 80, Duration::from_secs(5))
        .await
        .err()
        .expect("expected connection refused");
    assert!(matches!(
        err,
        ClientError::Connect(ConnectError { reply: 5 })
    ));

    // Loopback target blocked by server SSRF check -> ConnectError { reply: 2 }
    let err_loopback = client
        .dial(&ready_cancel, "127.0.0.1", echo.port(), Duration::from_secs(5))
        .await
        .err()
        .expect("expected loopback SSRF rejection");
    assert!(matches!(
        err_loopback,
        ClientError::Connect(ConnectError { reply: 2 })
    ));

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(5), run_handle)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn e2e_tcp_forward_mode() {
    let cancel = CancelToken::new();
    let echo = start_echo_server().await;
    let key = "fedcba9876543210fedcba9876543210".to_string();

    let srv_addr = start_test_server_with(
        cancel.clone(),
        ServerConfig {
            domains: vec!["tcp.example".to_string()],
            encryption_method: ENCRYPTION_XOR,
            encryption_key: key.clone(),
            protocol_type: "TCP".to_string(),
            forward_addr: Some(echo.to_string()),
            ..ServerConfig::default()
        },
    )
    .await
    .unwrap();

    let client = Client::new(Options {
        domains: vec!["tcp.example".to_string()],
        resolvers: vec![srv_addr.to_string()],
        encryption_method: ENCRYPTION_XOR,
        encryption_key: key,
        mode: "tcp".to_string(),
        tune: Some(Box::new(|cfg| {
            cfg.mtu_test_timeout = 0.5;
            cfg.packet_duplication_count = 1;
            cfg.setup_packet_duplication_count = 1;
            cfg.ping_aggressive_interval = 0.02;
        })),
        ..Options::default()
    })
    .unwrap();

    let run_cancel = cancel.child();
    let run_client = client.clone();
    let run_handle = tokio::spawn(async move { run_client.run(run_cancel).await });

    let ready_cancel = CancelToken::new();
    tokio::time::timeout(Duration::from_secs(10), client.wait_ready(&ready_cancel))
        .await
        .unwrap()
        .unwrap();

    let mut conn = client
        .dial(&ready_cancel, "ignored.example", 1, Duration::from_secs(5))
        .await
        .unwrap();
    conn.write_all(b"hello tcp mode").await.unwrap();
    let mut out = [0u8; 14];
    tokio::time::timeout(Duration::from_secs(5), conn.read_exact(&mut out))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&out, b"hello tcp mode");

    cancel.cancel();
    let _ = run_handle.await;
}
