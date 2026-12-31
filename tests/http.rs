use std::sync::Arc;

use proxlet::connector::Connector;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[tokio::test]
async fn forwards_http_request_to_an_origin_server() {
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
        assert!(header.starts_with(b"GET /ready HTTP/1.1\r\n"));
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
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
            format!("GET http://{origin_addr}/ready HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n")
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
    assert!(response.ends_with(b"\r\n\r\nOK"));
}

#[tokio::test]
async fn forwards_an_ipv6_absolute_form_request() {
    let origin = TcpListener::bind("[::1]:0")
        .await
        .expect("ipv6 origin bind");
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
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nipv6-ok")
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
            format!(
                "GET http://[::1]:{}/ HTTP/1.1\r\nHost: [::1]:{}\r\n\r\n",
                origin_addr.port(),
                origin_addr.port()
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
    proxy_task.await.expect("proxy task").expect("proxy result");
    assert!(response.ends_with(b"\r\n\r\nipv6-ok"), "{response:?}");
}

async fn origin_request_header(path: &str) -> String {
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
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .expect("origin response");
        String::from_utf8(header).expect("UTF-8")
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
            format!("GET http://{origin_addr}{path} HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n")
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
    let header = origin_task.await.expect("origin task");
    proxy_task.await.expect("proxy task").expect("proxy result");
    assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
    header
}

#[tokio::test]
async fn absolute_form_path_and_query_are_not_rewritten() {
    let dotted = "/foo/%2e./%2e%2e/.%2e/%2e.bar?x=%2e%2e";
    let header = origin_request_header(dotted).await;
    assert!(
        header.starts_with(&format!("GET {dotted} HTTP/1.1\r\n")),
        "{header}"
    );

    let slashed = "/foo\\bar";
    let header = origin_request_header(slashed).await;
    assert!(
        header.starts_with(&format!("GET {slashed} HTTP/1.1\r\n")),
        "{header}"
    );
}

#[tokio::test]
async fn http_upstream_receives_absolute_form_without_connect() {
    let upstream = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("upstream bind");
    let upstream_addr = upstream.local_addr().expect("upstream address");
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.expect("upstream accept");
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            let mut byte = [0_u8; 1];
            stream
                .read_exact(&mut byte)
                .await
                .expect("upstream request");
            header.push(byte[0]);
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .expect("upstream response");
        let mut extra = [0_u8; 64];
        let read = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            stream.read(&mut extra),
        )
        .await
        .expect("upstream close timed out")
        .expect("upstream extra");
        assert_eq!(read, 0, "{:?}", &extra[..read]);
        String::from_utf8(header).expect("UTF-8")
    });
    let url =
        url::Url::parse(&format!("http://user:secret@{upstream_addr}")).expect("upstream url");
    let connector = Arc::new(Connector::new(Some(url), None).expect("connector"));
    let (mut caller, proxy_client) = tokio::io::duplex(4096);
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
            b"GET http://example.com/foo/%2e%2e/bar?x=1 HTTP/1.1\r\nHost: example.com\r\n\r\n\
              GET http://evil.example/secret HTTP/1.1\r\nHost: evil.example\r\n\r\n",
        )
        .await
        .expect("proxy request");
    let mut response = Vec::new();
    caller
        .read_to_end(&mut response)
        .await
        .expect("proxy response");
    let header = upstream_task.await.expect("upstream task");
    proxy_task.await.expect("proxy task").expect("proxy result");
    assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert!(
        header.starts_with("GET http://example.com/foo/%2e%2e/bar?x=1 HTTP/1.1\r\n"),
        "{header}"
    );
    assert!(header.contains("Proxy-Authorization: Basic "), "{header}");
    assert!(header.contains("Host: example.com:80\r\n"), "{header}");
    assert!(header.contains("Connection: close\r\n"), "{header}");
    assert!(!header.contains("CONNECT "), "{header}");
    assert!(!header.contains("evil.example"), "{header}");
}

#[tokio::test]
async fn control_character_headers_are_rejected_and_not_forwarded() {
    for header in [
        "Host: example.com\nX-Evil: 1",
        "Host: example.com\rX-Evil: 1",
        "X-Evil\0: 1",
        "X-Foo: bar\u{0001}baz",
    ] {
        let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin bind");
        let origin_addr = origin.local_addr().expect("origin address");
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
                format!("GET http://{origin_addr}/secret HTTP/1.1\r\n{header}\r\n\r\n").as_bytes(),
            )
            .await
            .expect("proxy request");
        caller.shutdown().await.expect("request shutdown");
        let mut response = Vec::new();
        caller
            .read_to_end(&mut response)
            .await
            .expect("proxy response");
        proxy_task.await.expect("proxy task").expect("proxy result");
        assert!(
            response.starts_with(b"HTTP/1.1 400 Bad Request\r\n"),
            "{header:?} {response:?}"
        );
        let accepted =
            tokio::time::timeout(std::time::Duration::from_millis(50), origin.accept()).await;
        assert!(accepted.is_err(), "{header:?} was forwarded");
    }
}

#[tokio::test]
async fn header_value_horizontal_tab_is_forwarded() {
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
            .write_all(b"HTTP/1.1 200\tOK\r\nX-Foo: bar\tbaz\r\nContent-Length: 0\r\n\r\n")
            .await
            .expect("origin response");
        String::from_utf8(header).expect("UTF-8")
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
                "GET http://{origin_addr}/ HTTP/1.1\r\nHost: {origin_addr}\r\nX-Foo: bar\tbaz\r\n\r\n"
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
    let origin_header = origin_task.await.expect("origin task");
    proxy_task.await.expect("proxy task").expect("proxy result");
    assert!(
        origin_header.contains("X-Foo: bar\tbaz\r\n"),
        "{origin_header:?}"
    );
    let text = String::from_utf8_lossy(&response);
    assert!(text.starts_with("HTTP/1.1 200\tOK\r\n"), "{text}");
    assert!(text.contains("X-Foo: bar\tbaz\r\n"), "{text}");
}

#[tokio::test]
async fn control_character_request_line_is_rejected_and_not_forwarded() {
    for request_line in [
        "GET http://ORIGIN/foo\0bar HTTP/1.1",
        "GET\0X http://ORIGIN/ HTTP/1.1",
        "GET http://ORIGIN/foo\u{0001}bar HTTP/1.1",
        "GET http://ORIGIN/ HTTP/1.1\u{0001}",
    ] {
        let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin bind");
        let origin_addr = origin.local_addr().expect("origin address");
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
        let request_line = request_line.replace("ORIGIN", &origin_addr.to_string());
        caller
            .write_all(format!("{request_line}\r\nHost: {origin_addr}\r\n\r\n").as_bytes())
            .await
            .expect("proxy request");
        caller.shutdown().await.expect("request shutdown");
        let mut response = Vec::new();
        caller
            .read_to_end(&mut response)
            .await
            .expect("proxy response");
        proxy_task.await.expect("proxy task").expect("proxy result");
        assert!(
            response.starts_with(b"HTTP/1.1 400 Bad Request\r\n"),
            "{request_line:?} {response:?}"
        );
        let accepted =
            tokio::time::timeout(std::time::Duration::from_millis(50), origin.accept()).await;
        assert!(accepted.is_err(), "{request_line:?} was forwarded");
    }
}

#[tokio::test]
async fn origin_response_control_characters_are_not_forwarded() {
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
            .write_all(b"HTTP/1.1 200 OK\r\nX-Foo: bar\0baz\r\nContent-Length: 2\r\n\r\nOK")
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
    let error = proxy_task
        .await
        .expect("proxy task")
        .expect_err("control response");
    assert!(error.to_string().contains("control character"), "{error}");
    assert!(
        !response.windows(3).any(|window| window == b"\0ba")
            && !response.windows(7).any(|window| window == b"bar\0baz"),
        "{response:?}"
    );
}

#[tokio::test]
async fn origin_form_scanner_probe_receives_nginx_not_found() {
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
        .write_all(b"GET / HTTP/1.0\r\n\r\n")
        .await
        .expect("scanner probe");
    caller.shutdown().await.expect("probe shutdown");
    let mut response = Vec::new();
    caller
        .read_to_end(&mut response)
        .await
        .expect("scanner response");

    proxy_task.await.expect("proxy task").expect("proxy result");
    let text = String::from_utf8(response).expect("UTF-8");
    assert!(text.starts_with("HTTP/1.1 404 Not Found\r\n"));
    assert!(text.contains("Server: nginx\r\n"));
    assert!(!text.contains("407"));
    assert!(!text.contains("502"));
}

#[tokio::test]
async fn proxy_request_with_unusable_target_returns_400() {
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
        .write_all(b"CONNECT example.com:99999 HTTP/1.1\r\n\r\n")
        .await
        .expect("bad port");
    caller.shutdown().await.expect("request shutdown");
    let mut response = Vec::new();
    caller
        .read_to_end(&mut response)
        .await
        .expect("proxy response");

    let _ = proxy_task.await.expect("proxy task");
    assert!(response.starts_with(b"HTTP/1.1 400 Bad Request\r\n"));
}

#[tokio::test]
async fn pipelined_second_request_stays_off_the_first_origin() {
    let origin_a = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("origin A bind");
    let addr_a = origin_a.local_addr().expect("origin A address");
    let origin_b = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("origin B bind");
    let addr_b = origin_b.local_addr().expect("origin B address");
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();

    let origin_a_task = tokio::spawn(async move {
        let (mut stream, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), origin_a.accept())
                .await
                .expect("origin A accept timed out")
                .expect("origin A accept");
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            let mut byte = [0_u8; 1];
            stream
                .read_exact(&mut byte)
                .await
                .expect("origin A request");
            header.push(byte[0]);
        }
        let mut body = [0_u8; 4];
        stream.read_exact(&mut body).await.expect("origin A body");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let mut extra = [0_u8; 256];
        match stream.try_read(&mut extra) {
            Ok(0) => {}
            Ok(n) => panic!("origin A received extra bytes: {:?}", &extra[..n]),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(error) => panic!("origin A try_read: {error}"),
        }
        let text = String::from_utf8(header).expect("UTF-8 request");
        assert!(text.starts_with("POST /first HTTP/1.1\r\n"), "{text}");
        assert!(text.contains(&format!("Host: {addr_a}\r\n")), "{text}");
        assert!(text.contains("Connection: close\r\n"), "{text}");
        assert!(text.contains("X-Custom: 1\r\n"), "{text}");
        assert!(!text.contains("evil.example"), "{text}");
        assert!(!text.to_ascii_lowercase().contains("keep-alive"), "{text}");
        assert!(
            !text.to_ascii_lowercase().contains("proxy-authorization"),
            "{text}"
        );
        assert!(!text.to_ascii_lowercase().contains("te:"), "{text}");
        assert!(!text.to_ascii_lowercase().contains("upgrade:"), "{text}");
        assert_eq!(&body, b"body");
        ready_tx.send(()).expect("signal origin A ready");
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: 2\r\n\r\nOK")
            .await
            .expect("origin A response");
    });

    let (mut caller, proxy_client) = tokio::io::duplex(8192);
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
                "POST http://{addr_a}/first HTTP/1.1\r\n\
                 Host: evil.example\r\n\
                 Content-Length: 4\r\n\
                 Connection: keep-alive\r\n\
                 Keep-Alive: timeout=5\r\n\
                 Proxy-Authorization: Basic abc\r\n\
                 TE: trailers\r\n\
                 Upgrade: websocket\r\n\
                 X-Custom: 1\r\n\
                 \r\n\
                 bodyGET http://{addr_b}/second HTTP/1.1\r\n\
                 Host: {addr_b}\r\n\
                 \r\n"
            )
            .as_bytes(),
        )
        .await
        .expect("pipelined requests");

    ready_rx.await.expect("origin A ready");
    let accepted_b =
        tokio::time::timeout(std::time::Duration::from_millis(200), origin_b.accept()).await;
    assert!(accepted_b.is_err(), "second origin was contacted");

    let mut response = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        caller.read_to_end(&mut response),
    )
    .await
    .expect("client read timed out")
    .expect("proxy response");
    origin_a_task.await.expect("origin A task");
    proxy_task.await.expect("proxy task").expect("proxy result");
    let text = String::from_utf8(response).expect("UTF-8 response");
    assert!(text.contains("Connection: close\r\n"), "{text}");
    assert!(!text.to_ascii_lowercase().contains("keep-alive"), "{text}");
    assert!(text.ends_with("\r\n\r\nOK"), "{text}");
}

#[tokio::test]
async fn stalled_http_body_honors_idle_timeout() {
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
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    });
    let (mut caller, proxy_client) = tokio::io::duplex(4096);
    let connector = Arc::new(
        Connector::new(None, None)
            .expect("connector")
            .with_idle_timeout(Some(std::time::Duration::from_millis(200))),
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
            format!(
                "POST http://{origin_addr}/upload HTTP/1.1\r\nHost: {origin_addr}\r\nContent-Length: 8\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .expect("proxy request");
    let error = tokio::time::timeout(std::time::Duration::from_secs(2), proxy_task)
        .await
        .expect("idle timeout did not fire")
        .expect("join")
        .expect_err("stalled body");
    assert!(error.to_string().contains("idle timeout"), "{error}");
    origin_task.abort();
}

#[tokio::test]
async fn slow_http_body_progress_resets_idle_timeout() {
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
        let mut body = [0_u8; 4];
        stream.read_exact(&mut body).await.expect("origin body");
        assert_eq!(&body, b"data");
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
            .await
            .expect("origin response");
    });
    let (mut caller, proxy_client) = tokio::io::duplex(4096);
    let connector = Arc::new(
        Connector::new(None, None)
            .expect("connector")
            .with_idle_timeout(Some(std::time::Duration::from_millis(250))),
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
            format!(
                "POST http://{origin_addr}/upload HTTP/1.1\r\nHost: {origin_addr}\r\nContent-Length: 4\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .expect("proxy request");
    for byte in b"data" {
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        caller.write_all(&[*byte]).await.expect("body byte");
    }
    let mut response = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        caller.read_to_end(&mut response),
    )
    .await
    .expect("response timed out")
    .expect("proxy response");
    origin_task.await.expect("origin task");
    proxy_task.await.expect("proxy task").expect("proxy result");
    assert!(response.ends_with(b"\r\n\r\nOK"), "{response:?}");
}

#[tokio::test]
async fn expect_100_continue_unblocks_a_waiting_client() {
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
        let mut body = [0_u8; 5];
        stream.read_exact(&mut body).await.expect("origin body");
        assert_eq!(&body, b"hello");
        let text = String::from_utf8(header).expect("UTF-8");
        assert!(!text.to_ascii_lowercase().contains("expect:"), "{text}");
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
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
            format!(
                "POST http://{origin_addr}/upload HTTP/1.1\r\nHost: {origin_addr}\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .expect("proxy request");
    let mut interim = [0_u8; 25];
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        caller.read_exact(&mut interim),
    )
    .await
    .expect("100 Continue timed out")
    .expect("100 Continue");
    assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
    caller.write_all(b"hello").await.expect("body");
    caller.shutdown().await.expect("request shutdown");
    let mut response = Vec::new();
    caller
        .read_to_end(&mut response)
        .await
        .expect("proxy response");
    origin_task.await.expect("origin task");
    proxy_task.await.expect("proxy task").expect("proxy result");
    assert!(response.ends_with(b"\r\n\r\nOK"), "{response:?}");
}

#[tokio::test]
async fn unsupported_expect_returns_417() {
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin bind");
    let origin_addr = origin.local_addr().expect("origin address");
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
                "POST http://{origin_addr}/upload HTTP/1.1\r\nHost: {origin_addr}\r\nExpect: fancy\r\nContent-Length: 0\r\n\r\n"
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
    let error = proxy_task.await.expect("proxy task").expect_err("417");
    assert!(
        error.to_string().contains("unsupported HTTP Expect"),
        "{error}"
    );
    assert!(
        response.starts_with(b"HTTP/1.1 417 Expectation Failed\r\n"),
        "{response:?}"
    );
    let accepted =
        tokio::time::timeout(std::time::Duration::from_millis(50), origin.accept()).await;
    assert!(accepted.is_err(), "unsupported Expect reached the origin");
}

#[tokio::test]
async fn origin_101_is_forwarded_as_the_final_response() {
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
            .write_all(b"HTTP/1.1 101 Switching Protocols\r\n\r\n")
            .await
            .expect("origin response");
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
            format!("GET http://{origin_addr}/chat HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n")
                .as_bytes(),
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
    .expect("101 response timed out")
    .expect("proxy response");
    origin_task.await.expect("origin task");
    proxy_task.await.expect("proxy task").expect("proxy result");
    assert!(
        response.starts_with(b"HTTP/1.1 101 Switching Protocols\r\n"),
        "{response:?}"
    );
}
