//! Mixed listener coverage for HTTP and SOCKS5 on one port.
//!
//! The first read must keep every byte already buffered. These tests send a
//! full request in one write, a request split after the first byte, and a
//! CONNECT whose payload shares that first segment.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use proxlet::{Cli, ProxyType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

struct RunningProxlet {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl Drop for RunningProxlet {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn start_mixed() -> RunningProxlet {
    let addr = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("reserve port")
        .local_addr()
        .expect("reserved address");
    let cli = Cli {
        daemon: false,
        allow_ip: Vec::new(),
        lhost: "127.0.0.1".to_owned(),
        lport: addr.port(),
        password: None,
        auth_file: None,
        username: None,
        proxy_type: ProxyType::Mixed,
        proxy: None,
        proxy_file: None,
        aes_secret: None,
        aes_secret_file: None,
        max_frame_size: 16,
        proxy_ca: None,
        tls_cert: None,
        tls_key: None,
        log_file: None,
        pid_file: None,
        connect_timeout: 3,
        max_connections: 1024,
        idle_timeout: 0,
        mcp: false,
    };
    let task = tokio::spawn(async move {
        proxlet::run(cli).await.expect("mixed listener");
    });
    let running = RunningProxlet { addr, task };
    wait_for_tcp(running.addr).await;
    running
}

async fn wait_for_tcp(addr: SocketAddr) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if TcpStream::connect(addr).await.is_ok() {
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("mixed listener did not accept connections on {addr}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn read_to_end_within(stream: &mut TcpStream, limit: Duration) -> Vec<u8> {
    let mut response = Vec::new();
    tokio::time::timeout(limit, stream.read_to_end(&mut response))
        .await
        .expect("client read timed out")
        .expect("client read");
    response
}

#[tokio::test]
async fn mixed_http_get_reaches_the_origin() {
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin");
    let origin_addr = origin.local_addr().expect("origin address");
    let origin_task = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.expect("origin accept");
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            let mut byte = [0_u8; 1];
            stream.read_exact(&mut byte).await.expect("origin header");
            header.push(byte[0]);
        }
        assert!(header.starts_with(b"GET /ready HTTP/1.1\r\n"), "{header:?}");
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .expect("origin response");
    });
    let proxy = start_mixed().await;
    let mut client = TcpStream::connect(proxy.addr).await.expect("client");
    let request = format!("GET http://{origin_addr}/ready HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n");
    client.write_all(request.as_bytes()).await.expect("request");
    client.shutdown().await.expect("shutdown");
    let response = read_to_end_within(&mut client, Duration::from_secs(5)).await;
    origin_task.await.expect("origin task");
    assert!(
        response.windows(2).any(|window| window == b"ok"),
        "{response:?}"
    );
}

#[tokio::test]
async fn mixed_http_survives_a_split_first_byte() {
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin");
    let origin_addr = origin.local_addr().expect("origin address");
    let origin_task = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.expect("origin accept");
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            let mut byte = [0_u8; 1];
            stream.read_exact(&mut byte).await.expect("origin header");
            header.push(byte[0]);
        }
        assert!(header.starts_with(b"GET /split HTTP/1.1\r\n"), "{header:?}");
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nsplit")
            .await
            .expect("origin response");
    });
    let proxy = start_mixed().await;
    let mut client = TcpStream::connect(proxy.addr).await.expect("client");
    let request = format!("GET http://{origin_addr}/split HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n");
    let (first, rest) = request.as_bytes().split_at(1);
    client.write_all(first).await.expect("first byte");
    tokio::time::sleep(Duration::from_millis(50)).await;
    client.write_all(rest).await.expect("rest");
    client.shutdown().await.expect("shutdown");
    let response = read_to_end_within(&mut client, Duration::from_secs(5)).await;
    origin_task.await.expect("origin task");
    assert!(
        response.windows(5).any(|window| window == b"split"),
        "{response:?}"
    );
}

#[tokio::test]
async fn mixed_connect_keeps_payload_from_the_first_segment() {
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin");
    let origin_addr = origin.local_addr().expect("origin address");
    let origin_task = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.expect("origin accept");
        let mut payload = [0_u8; 4];
        stream
            .read_exact(&mut payload)
            .await
            .expect("tunneled payload");
        assert_eq!(&payload, b"ping");
        stream.write_all(b"pong").await.expect("pong");
    });
    let proxy = start_mixed().await;
    let mut client = TcpStream::connect(proxy.addr).await.expect("client");
    let mut request =
        format!("CONNECT {origin_addr} HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n").into_bytes();
    request.extend_from_slice(b"ping");
    client.write_all(&request).await.expect("connect");
    let response = read_to_end_within(&mut client, Duration::from_secs(5)).await;
    origin_task.await.expect("origin task");
    assert!(response.starts_with(b"HTTP/1.1 200 "), "{response:?}");
    assert!(
        response.windows(4).any(|window| window == b"pong"),
        "{response:?}"
    );
}

#[tokio::test]
async fn mixed_socks5_connects_to_the_origin() {
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin");
    let origin_addr = origin.local_addr().expect("origin address");
    let origin_task = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.expect("origin accept");
        let mut payload = [0_u8; 4];
        stream
            .read_exact(&mut payload)
            .await
            .expect("socks payload");
        assert_eq!(&payload, b"sock");
        stream.write_all(b"ok").await.expect("socks reply");
    });
    let proxy = start_mixed().await;
    let mut client = TcpStream::connect(proxy.addr).await.expect("client");
    client
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .expect("methods");
    let mut selected = [0_u8; 2];
    client.read_exact(&mut selected).await.expect("method");
    assert_eq!(selected, [0x05, 0x00]);
    let IpAddr::V4(ip) = origin_addr.ip() else {
        panic!("origin is not IPv4");
    };
    let mut request = vec![0x05, 0x01, 0x00, 0x01];
    request.extend_from_slice(&ip.octets());
    request.extend_from_slice(&origin_addr.port().to_be_bytes());
    client.write_all(&request).await.expect("socks request");
    let mut reply = [0_u8; 10];
    client.read_exact(&mut reply).await.expect("socks reply");
    assert_eq!(reply[1], 0x00, "{reply:?}");
    client.write_all(b"sock").await.expect("payload");
    let response = read_to_end_within(&mut client, Duration::from_secs(5)).await;
    origin_task.await.expect("origin task");
    assert_eq!(response, b"ok");
}
