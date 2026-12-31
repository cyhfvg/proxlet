use std::sync::Arc;

use proxlet::connector::Connector;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[tokio::test]
async fn rejects_conflicting_content_length_before_dialing() {
    let (mut caller, proxy_client) = tokio::io::duplex(4096);
    let connector = Arc::new(Connector::new(None, None).expect("connector"));
    let proxy_task = tokio::spawn(async move {
        proxlet::http::serve(
            Box::new(proxy_client),
            &[],
            connector,
            None,
            std::net::Ipv4Addr::LOCALHOST.into(),
            "http",
        )
        .await
    });
    caller
        .write_all(
            b"POST http://127.0.0.1:1/upload HTTP/1.1\r\nHost: 127.0.0.1:1\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello!",
        )
        .await
        .expect("proxy request");
    let mut response = Vec::new();
    caller
        .read_to_end(&mut response)
        .await
        .expect("proxy response");
    proxy_task
        .await
        .expect("join")
        .expect_err("conflicting length");
    assert!(
        response.starts_with(b"HTTP/1.1 400 Bad Request\r\n"),
        "{response:?}"
    );
}

#[tokio::test]
async fn rejects_unsupported_transfer_encoding_before_dialing() {
    let (mut caller, proxy_client) = tokio::io::duplex(4096);
    let connector = Arc::new(Connector::new(None, None).expect("connector"));
    let proxy_task = tokio::spawn(async move {
        proxlet::http::serve(
            Box::new(proxy_client),
            &[],
            connector,
            None,
            std::net::Ipv4Addr::LOCALHOST.into(),
            "http",
        )
        .await
    });
    caller
        .write_all(
            b"POST http://127.0.0.1:1/upload HTTP/1.1\r\nHost: 127.0.0.1:1\r\nTransfer-Encoding: gzip\r\n\r\nxxxx",
        )
        .await
        .expect("proxy request");
    let mut response = Vec::new();
    caller
        .read_to_end(&mut response)
        .await
        .expect("proxy response");
    proxy_task
        .await
        .expect("join")
        .expect_err("unsupported encoding");
    assert!(
        response.starts_with(b"HTTP/1.1 400 Bad Request\r\n"),
        "{response:?}"
    );
}

#[tokio::test]
async fn origin_close_without_response_returns_502() {
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin bind");
    let origin_addr = origin.local_addr().expect("origin address");
    let origin_task = tokio::spawn(async move {
        let (stream, _) = origin.accept().await.expect("origin accept");
        drop(stream);
    });
    let (mut caller, proxy_client) = tokio::io::duplex(4096);
    let connector = Arc::new(
        Connector::new(None, None)
            .expect("connector")
            .with_connect_timeout(std::time::Duration::from_secs(2)),
    );
    let proxy_task = tokio::spawn(async move {
        proxlet::http::serve(
            Box::new(proxy_client),
            &[],
            connector,
            None,
            std::net::Ipv4Addr::LOCALHOST.into(),
            "http",
        )
        .await
    });
    caller
        .write_all(
            format!("GET http://{origin_addr}/ HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n").as_bytes(),
        )
        .await
        .expect("proxy request");
    caller.shutdown().await.expect("request shutdown");
    let mut response = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        caller.read_to_end(&mut response),
    )
    .await
    .expect("502 timed out")
    .expect("proxy response");
    origin_task.await.expect("origin task");
    proxy_task.await.expect("join").expect_err("origin closed");
    assert!(
        response.starts_with(b"HTTP/1.1 502 Bad Gateway\r\n"),
        "{response:?}"
    );
}

#[tokio::test]
async fn forwards_many_small_chunks_without_nesting_unread() {
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin bind");
    let origin_addr = origin.local_addr().expect("origin address");
    let origin_task = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.expect("origin accept");
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            let mut byte = [0_u8; 1];
            stream.read_exact(&mut byte).await.expect("origin request");
            header.push(byte[0]);
        }
        let mut body = Vec::new();
        loop {
            let mut byte = [0_u8; 1];
            stream.read_exact(&mut byte).await.expect("origin body");
            body.push(byte[0]);
            if body.ends_with(b"0\r\n\r\n") {
                break;
            }
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
            .await
            .expect("origin response");
    });
    let (mut caller, proxy_client) = tokio::io::duplex(64 * 1024);
    let connector = Arc::new(Connector::new(None, None).expect("connector"));
    let proxy_task = tokio::spawn(async move {
        proxlet::http::serve(
            Box::new(proxy_client),
            &[],
            connector,
            None,
            std::net::Ipv4Addr::LOCALHOST.into(),
            "http",
        )
        .await
    });
    let mut request = format!(
        "POST http://{origin_addr}/upload HTTP/1.1\r\nHost: {origin_addr}\r\nTransfer-Encoding: chunked\r\n\r\n"
    )
    .into_bytes();
    for _ in 0..40_000 {
        request.extend_from_slice(b"1\r\nA\r\n");
    }
    request.extend_from_slice(b"0\r\n\r\n");
    caller.write_all(&request).await.expect("proxy request");
    caller.shutdown().await.expect("request shutdown");
    let mut response = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        caller.read_to_end(&mut response),
    )
    .await
    .expect("chunked response timed out")
    .expect("proxy response");
    origin_task.await.expect("origin task");
    proxy_task.await.expect("proxy task").expect("proxy result");
    assert!(response.ends_with(b"\r\n\r\nOK"), "{response:?}");
}

#[tokio::test]
async fn head_response_keeps_a_content_length_above_the_body_cap() {
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin bind");
    let origin_addr = origin.local_addr().expect("origin address");
    let origin_task = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.expect("origin accept");
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            let mut byte = [0_u8; 1];
            stream.read_exact(&mut byte).await.expect("origin request");
            header.push(byte[0]);
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 67108865\r\n\r\n")
            .await
            .expect("origin response");
    });
    let (mut caller, proxy_client) = tokio::io::duplex(4096);
    let connector = Arc::new(Connector::new(None, None).expect("connector"));
    let proxy_task = tokio::spawn(async move {
        proxlet::http::serve(
            Box::new(proxy_client),
            &[],
            connector,
            None,
            std::net::Ipv4Addr::LOCALHOST.into(),
            "http",
        )
        .await
    });
    caller
        .write_all(
            format!("HEAD http://{origin_addr}/big HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .expect("proxy request");
    caller.shutdown().await.expect("request shutdown");
    let mut response = Vec::new();
    caller
        .read_to_end(&mut response)
        .await
        .expect("proxy response");
    origin_task.await.expect("origin task");
    proxy_task.await.expect("proxy task").expect("proxy result");
    let text = String::from_utf8_lossy(&response);
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
    assert!(text.contains("Content-Length: 67108865\r\n"), "{text}");
    assert!(!text.contains("502"), "{text}");
}

#[tokio::test]
async fn origin_205_with_content_length_does_not_wait_for_a_body() {
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin bind");
    let origin_addr = origin.local_addr().expect("origin address");
    let origin_task = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.expect("origin accept");
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            let mut byte = [0_u8; 1];
            stream.read_exact(&mut byte).await.expect("origin request");
            header.push(byte[0]);
        }
        stream
            .write_all(b"HTTP/1.1 205 Reset Content\r\nContent-Length: 5\r\n\r\n")
            .await
            .expect("origin response");
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    });
    let (mut caller, proxy_client) = tokio::io::duplex(4096);
    let connector = Arc::new(
        Connector::new(None, None)
            .expect("connector")
            .with_connect_timeout(std::time::Duration::from_secs(2)),
    );
    let proxy_task = tokio::spawn(async move {
        proxlet::http::serve(
            Box::new(proxy_client),
            &[],
            connector,
            None,
            std::net::Ipv4Addr::LOCALHOST.into(),
            "http",
        )
        .await
    });
    caller
        .write_all(
            format!("GET http://{origin_addr}/ HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n").as_bytes(),
        )
        .await
        .expect("proxy request");
    caller.shutdown().await.expect("request shutdown");
    let mut response = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        caller.read_to_end(&mut response),
    )
    .await
    .expect("205 response timed out")
    .expect("proxy response");
    origin_task.abort();
    proxy_task.await.expect("proxy task").expect("proxy result");
    let text = String::from_utf8_lossy(&response);
    assert!(text.starts_with("HTTP/1.1 205 Reset Content\r\n"), "{text}");
    assert!(
        !text.to_ascii_lowercase().contains("content-length"),
        "{text}"
    );
    assert!(response.ends_with(b"\r\n\r\n"), "{text}");
}

#[tokio::test]
async fn origin_205_without_framing_does_not_wait_for_close() {
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin bind");
    let origin_addr = origin.local_addr().expect("origin address");
    let origin_task = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.expect("origin accept");
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            let mut byte = [0_u8; 1];
            stream.read_exact(&mut byte).await.expect("origin request");
            header.push(byte[0]);
        }
        stream
            .write_all(b"HTTP/1.1 205 Reset Content\r\n\r\n")
            .await
            .expect("origin response");
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    });
    let (mut caller, proxy_client) = tokio::io::duplex(4096);
    let connector = Arc::new(
        Connector::new(None, None)
            .expect("connector")
            .with_connect_timeout(std::time::Duration::from_secs(2)),
    );
    let proxy_task = tokio::spawn(async move {
        proxlet::http::serve(
            Box::new(proxy_client),
            &[],
            connector,
            None,
            std::net::Ipv4Addr::LOCALHOST.into(),
            "http",
        )
        .await
    });
    caller
        .write_all(
            format!("GET http://{origin_addr}/ HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n").as_bytes(),
        )
        .await
        .expect("proxy request");
    caller.shutdown().await.expect("request shutdown");
    let mut response = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        caller.read_to_end(&mut response),
    )
    .await
    .expect("205 close timed out")
    .expect("proxy response");
    origin_task.abort();
    proxy_task.await.expect("proxy task").expect("proxy result");
    assert!(
        response.starts_with(b"HTTP/1.1 205 Reset Content\r\n"),
        "{response:?}"
    );
}

#[tokio::test]
async fn origin_204_drops_a_forbidden_content_length() {
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin bind");
    let origin_addr = origin.local_addr().expect("origin address");
    let origin_task = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.expect("origin accept");
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            let mut byte = [0_u8; 1];
            stream.read_exact(&mut byte).await.expect("origin request");
            header.push(byte[0]);
        }
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n")
            .await
            .expect("origin response");
    });
    let (mut caller, proxy_client) = tokio::io::duplex(4096);
    let connector = Arc::new(Connector::new(None, None).expect("connector"));
    let proxy_task = tokio::spawn(async move {
        proxlet::http::serve(
            Box::new(proxy_client),
            &[],
            connector,
            None,
            std::net::Ipv4Addr::LOCALHOST.into(),
            "http",
        )
        .await
    });
    caller
        .write_all(
            format!("GET http://{origin_addr}/ HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n").as_bytes(),
        )
        .await
        .expect("proxy request");
    caller.shutdown().await.expect("request shutdown");
    let mut response = Vec::new();
    caller
        .read_to_end(&mut response)
        .await
        .expect("proxy response");
    origin_task.await.expect("origin task");
    proxy_task.await.expect("proxy task").expect("proxy result");
    let text = String::from_utf8_lossy(&response);
    assert!(text.starts_with("HTTP/1.1 204 No Content\r\n"), "{text}");
    assert!(
        !text.to_ascii_lowercase().contains("content-length"),
        "{text}"
    );
}

#[tokio::test]
async fn origin_205_drops_chunked_framing_when_no_body_is_copied() {
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin bind");
    let origin_addr = origin.local_addr().expect("origin address");
    let origin_task = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.expect("origin accept");
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            let mut byte = [0_u8; 1];
            stream.read_exact(&mut byte).await.expect("origin request");
            header.push(byte[0]);
        }
        stream
            .write_all(b"HTTP/1.1 205 Reset Content\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
            .await
            .expect("origin response");
    });
    let (mut caller, proxy_client) = tokio::io::duplex(4096);
    let connector = Arc::new(Connector::new(None, None).expect("connector"));
    let proxy_task = tokio::spawn(async move {
        proxlet::http::serve(
            Box::new(proxy_client),
            &[],
            connector,
            None,
            std::net::Ipv4Addr::LOCALHOST.into(),
            "http",
        )
        .await
    });
    caller
        .write_all(
            format!("GET http://{origin_addr}/ HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n").as_bytes(),
        )
        .await
        .expect("proxy request");
    caller.shutdown().await.expect("request shutdown");
    let mut response = Vec::new();
    caller
        .read_to_end(&mut response)
        .await
        .expect("proxy response");
    origin_task.await.expect("origin task");
    proxy_task.await.expect("proxy task").expect("proxy result");
    let text = String::from_utf8_lossy(&response);
    assert!(text.starts_with("HTTP/1.1 205 Reset Content\r\n"), "{text}");
    assert!(
        !text.to_ascii_lowercase().contains("transfer-encoding"),
        "{text}"
    );
    assert!(response.ends_with(b"\r\n\r\n"), "{text}");
}

#[tokio::test]
async fn rejects_content_length_with_a_leading_plus_before_dialing() {
    let (mut caller, proxy_client) = tokio::io::duplex(4096);
    let connector = Arc::new(Connector::new(None, None).expect("connector"));
    let proxy_task = tokio::spawn(async move {
        proxlet::http::serve(
            Box::new(proxy_client),
            &[],
            connector,
            None,
            std::net::Ipv4Addr::LOCALHOST.into(),
            "http",
        )
        .await
    });
    caller
        .write_all(
            b"POST http://127.0.0.1:1/upload HTTP/1.1\r\nHost: 127.0.0.1:1\r\nContent-Length: +5\r\n\r\nhello",
        )
        .await
        .expect("proxy request");
    let mut response = Vec::new();
    caller
        .read_to_end(&mut response)
        .await
        .expect("proxy response");
    proxy_task
        .await
        .expect("join")
        .expect_err("plus content-length");
    assert!(
        response.starts_with(b"HTTP/1.1 400 Bad Request\r\n"),
        "{response:?}"
    );
}

#[tokio::test]
async fn rejects_a_chunk_size_with_a_leading_plus() {
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin bind");
    let origin_addr = origin.local_addr().expect("origin address");
    let origin_task = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.expect("origin accept");
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            let mut byte = [0_u8; 1];
            stream.read_exact(&mut byte).await.expect("origin request");
            header.push(byte[0]);
        }
    });
    let (mut caller, proxy_client) = tokio::io::duplex(4096);
    let connector = Arc::new(Connector::new(None, None).expect("connector"));
    let proxy_task = tokio::spawn(async move {
        proxlet::http::serve(
            Box::new(proxy_client),
            &[],
            connector,
            None,
            std::net::Ipv4Addr::LOCALHOST.into(),
            "http",
        )
        .await
    });
    caller
        .write_all(
            format!(
                "POST http://{origin_addr}/upload HTTP/1.1\r\nHost: {origin_addr}\r\nTransfer-Encoding: chunked\r\n\r\n+1\r\nA\r\n0\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .expect("proxy request");
    caller.shutdown().await.expect("request shutdown");
    let mut response = Vec::new();
    caller
        .read_to_end(&mut response)
        .await
        .expect("proxy response");
    origin_task.await.expect("origin task");
    proxy_task.await.expect("join").expect_err("plus chunk");
    assert!(
        response.starts_with(b"HTTP/1.1 502 Bad Gateway\r\n"),
        "{response:?}"
    );
}

#[tokio::test]
async fn origin_status_with_a_leading_plus_returns_502() {
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin bind");
    let origin_addr = origin.local_addr().expect("origin address");
    let origin_task = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.expect("origin accept");
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            let mut byte = [0_u8; 1];
            stream.read_exact(&mut byte).await.expect("origin request");
            header.push(byte[0]);
        }
        stream
            .write_all(b"HTTP/1.1 +200 OK\r\nContent-Length: 2\r\n\r\nOK")
            .await
            .expect("origin response");
    });
    let (mut caller, proxy_client) = tokio::io::duplex(4096);
    let connector = Arc::new(Connector::new(None, None).expect("connector"));
    let proxy_task = tokio::spawn(async move {
        proxlet::http::serve(
            Box::new(proxy_client),
            &[],
            connector,
            None,
            std::net::Ipv4Addr::LOCALHOST.into(),
            "http",
        )
        .await
    });
    caller
        .write_all(
            format!("GET http://{origin_addr}/ HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n").as_bytes(),
        )
        .await
        .expect("proxy request");
    caller.shutdown().await.expect("request shutdown");
    let mut response = Vec::new();
    caller
        .read_to_end(&mut response)
        .await
        .expect("proxy response");
    origin_task.await.expect("origin task");
    proxy_task.await.expect("join").expect_err("plus status");
    assert!(
        response.starts_with(b"HTTP/1.1 502 Bad Gateway\r\n"),
        "{response:?}"
    );
}
