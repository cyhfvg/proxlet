//! One-shot HTTP forward exchange.
//! Non-CONNECT requests are rewritten once and closed. Later bytes stay on the client.

use std::time::Duration;

use anyhow::{Result, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::connector::{BoxStream, with_timeout};

use super::framing::{self, BodyFraming, MAX_BODY_BYTES};
use super::{MAX_HEADER_SIZE, read_header};

/// Largest accepted HTTP chunk payload.
const MAX_CHUNK_BYTES: u64 = 1024 * 1024;
/// Largest accepted chunked trailer block.
const MAX_TRAILER_BYTES: u64 = 64 * 1024;
/// Largest number of origin 100/102/103 responses skipped before the final status.
const MAX_INFORMATIONAL_RESPONSES: usize = 8;
const CONTINUE_RESPONSE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// One rewritten request ready to forward to an origin or HTTP upstream.
pub(super) struct ForwardedRequest<'a> {
    /// Client request method. `HEAD` responses have no body.
    pub method: &'a str,
    /// Client HTTP version. `HTTP/1.1` may send `Expect`.
    pub version: &'a str,
    /// Original request headers, used to frame the body and honor `Expect`.
    pub headers: &'a [(String, String)],
    /// Rewritten request header, including the blank line.
    pub origin_header: &'a [u8],
}

/// Forward one absolute-form request and the matching origin response.
///
/// # Parameters
///
/// * `client` - Proxy client. Bytes after this request are left unread.
/// * `remote` - Origin connection.
/// * `request` - Method, version, original headers, and rewritten header.
/// * `timeout` - Deadline for the origin request header write and each origin
///   response header read.
/// * `idle` - Idle deadline for body copies. `None` leaves a stalled body
///   unbounded.
///
/// # Returns
///
/// Returns `Ok(())` after the origin response is written to the client.
///
/// # Errors
///
/// Returns an error when `Expect` is unsupported, body forwarding or the
/// origin response fails, a body copy stays idle longer than `idle`, or the
/// origin sends more than [`MAX_INFORMATIONAL_RESPONSES`] interim responses.
///
/// # Examples
///
/// ```ignore
/// forward::exchange(&mut client, &mut remote, &request, timeout, idle).await?;
/// ```
pub(super) async fn exchange(
    client: &mut BoxStream,
    remote: &mut BoxStream,
    request: &ForwardedRequest<'_>,
    timeout: Duration,
    idle: Option<Duration>,
) -> Result<()> {
    match client_expectation(request.version, request.headers) {
        Expectation::None => {}
        Expectation::Continue => {
            with_timeout(timeout, "100 Continue", async {
                client.write_all(CONTINUE_RESPONSE).await?;
                client.flush().await?;
                Ok::<(), std::io::Error>(())
            })
            .await?;
        }
        Expectation::Unsupported => {
            with_timeout(
                timeout,
                "417 response",
                crate::camouflage::write_proxy_status(client, "417 Expectation Failed"),
            )
            .await?;
            bail!("unsupported HTTP Expect");
        }
    }
    let mut wrote_response = false;
    let result =
        exchange_after_expect(client, remote, request, timeout, idle, &mut wrote_response).await;
    if result.is_err() && !wrote_response {
        let _ = with_timeout(
            timeout,
            "502 response",
            crate::camouflage::write_proxy_status(client, "502 Bad Gateway"),
        )
        .await;
    }
    result
}

/// Forward the request body and origin response after `Expect` is handled.
///
/// # Parameters
///
/// * `client` - Proxy client.
/// * `remote` - Origin connection.
/// * `request` - Method, version, original headers, and rewritten header.
/// * `timeout` - Deadline for header writes and origin header reads.
/// * `idle` - Idle deadline for body copies.
/// * `wrote_response` - Set once a final response or error status is written
///   to the client.
///
/// # Returns
///
/// Returns `Ok(())` after the origin response is written to the client.
///
/// # Errors
///
/// Returns an error when framing, body forwarding, or the origin response fails.
///
/// # Examples
///
/// ```ignore
/// exchange_after_expect(&mut client, &mut remote, &request, timeout, idle, &mut wrote).await?;
/// ```
async fn exchange_after_expect(
    client: &mut BoxStream,
    remote: &mut BoxStream,
    request: &ForwardedRequest<'_>,
    timeout: Duration,
    idle: Option<Duration>,
    wrote_response: &mut bool,
) -> Result<()> {
    framing::body_framing(request.headers)?;
    with_timeout(timeout, "origin request header", async {
        remote.write_all(request.origin_header).await?;
        Ok::<(), std::io::Error>(())
    })
    .await?;
    forward_framed_body(client, remote, request.headers, idle).await?;
    with_idle(idle, "origin request flush", remote.flush()).await?;
    // 请求体已经写完. 100/102/103 没有正文, 读到最终响应再写回客户端.
    // 101 是最终响应, 不能再等下一条. 每一次响应头读取用全新超时.
    let mut informational = 0_usize;
    let response = loop {
        let header =
            with_timeout(timeout, "origin response header", read_header(remote, &[])).await?;
        let response = Response::parse(&header)?;
        if is_interim_informational(response.status) {
            informational = informational.saturating_add(1);
            if informational > MAX_INFORMATIONAL_RESPONSES {
                bail!("origin sent too many informational responses");
            }
            continue;
        }
        break response;
    };
    let has_body = response.has_body(request.method);
    let response_framing = if has_body {
        Some(framing::body_framing(&response.headers)?)
    } else {
        None
    };
    // Mark the client response as started before the write so a partial
    // header cannot be followed by a second 502 status.
    *wrote_response = true;
    with_timeout(
        timeout,
        "origin response write",
        client.write_all(&response.connection_close_header(has_body)),
    )
    .await?;
    if let Some(response_framing) = response_framing {
        match response_framing {
            BodyFraming::Chunked | BodyFraming::Length(_) => {
                forward_framed_body(remote, client, &response.headers, idle).await?;
            }
            BodyFraming::Unframed => {
                copy_until_eof_limited(remote, client, MAX_BODY_BYTES, idle).await?;
            }
        }
    }
    Ok(())
}

/// Run one body read or write and fail when it stays idle.
///
/// # Parameters
///
/// * `idle` - Idle deadline. `None` waits until the operation finishes.
/// * `what` - Lowercase label included in the timeout error.
/// * `fut` - Read, write, or flush to bound.
///
/// # Returns
///
/// Returns the successful value of `fut`.
///
/// # Errors
///
/// Returns `fut`'s error, or `{what} idle timeout` when `idle` elapses.
///
/// # Examples
///
/// ```ignore
/// with_idle(idle, "HTTP body read", stream.read(&mut buf)).await?;
/// ```
async fn with_idle<T>(
    idle: Option<Duration>,
    what: &str,
    fut: impl std::future::Future<Output = std::io::Result<T>>,
) -> Result<T> {
    match idle {
        None => Ok(fut.await?),
        Some(idle) => match tokio::time::timeout(idle, fut).await {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(error)) => Err(error.into()),
            Err(_) => bail!("{what} idle timeout"),
        },
    }
}

/// Write every byte, restarting the idle deadline after each partial write.
///
/// # Parameters
///
/// * `to` - Destination stream.
/// * `bytes` - Bytes to write.
/// * `idle` - Idle deadline for each write attempt.
///
/// # Returns
///
/// Returns `Ok(())` after every byte is accepted.
///
/// # Errors
///
/// Returns an error when a write fails, a write accepts no bytes, or one
/// write stays idle longer than `idle`.
///
/// # Examples
///
/// ```ignore
/// write_all_idle(&mut to, b"body", idle).await?;
/// ```
async fn write_all_idle(
    to: &mut BoxStream,
    mut bytes: &[u8],
    idle: Option<Duration>,
) -> Result<()> {
    while !bytes.is_empty() {
        let written = with_idle(idle, "HTTP body write", to.write(bytes)).await?;
        if written == 0 {
            bail!("HTTP body write returned zero");
        }
        bytes = &bytes[written..];
    }
    Ok(())
}

/// Read an exact number of bytes, restarting the idle deadline after progress.
///
/// # Parameters
///
/// * `from` - Source stream.
/// * `buf` - Destination buffer to fill.
/// * `idle` - Idle deadline for each read attempt.
///
/// # Returns
///
/// Returns `Ok(())` after `buf` is full.
///
/// # Errors
///
/// Returns an error when the source ends early, a read fails, or one read
/// stays idle longer than `idle`.
///
/// # Examples
///
/// ```ignore
/// read_exact_idle(&mut from, &mut buf, idle).await?;
/// ```
async fn read_exact_idle(
    from: &mut BoxStream,
    buf: &mut [u8],
    idle: Option<Duration>,
) -> Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        let read = with_idle(idle, "HTTP body read", from.read(&mut buf[filled..])).await?;
        if read == 0 {
            bail!("HTTP message body ended early");
        }
        filled += read;
    }
    Ok(())
}

/// Append end-to-end headers, an optional Host, and `Connection: close`.
///
/// # Parameters
///
/// * `out` - Buffer that already contains the start line and its CRLF.
/// * `headers` - Original header pairs.
/// * `host` - Origin authority for a request. `None` leaves a response Host untouched.
///
/// # Returns
///
/// This function does not return a value. `out` ends with the header blank line.
///
/// # Errors
///
/// This function does not return errors.
///
/// # Examples
///
/// ```ignore
/// append_forwarded_headers(&mut rewritten, &headers, Some("example.com:80"));
/// ```
pub(super) fn append_forwarded_headers(
    out: &mut String,
    headers: &[(String, String)],
    host: Option<&str>,
) {
    let chunked = framing::uses_chunked(headers);
    let connection_names = connection_option_names(headers);
    let mut wrote_length = false;
    if let Some(host) = host {
        out.push_str("Host: ");
        out.push_str(host);
        out.push_str("\r\n");
    }
    for (name, value) in headers {
        if should_strip(name, &connection_names, chunked, host.is_some()) {
            continue;
        }
        if name.eq_ignore_ascii_case("Content-Length") {
            if wrote_length {
                continue;
            }
            wrote_length = true;
        }
        out.push_str(name);
        out.push_str(": ");
        out.push_str(value);
        out.push_str("\r\n");
    }
    if chunked {
        // 分块是转发的帧格式, 不是 keep-alive. 原头已剥离, 这里补回一条.
        out.push_str("Transfer-Encoding: chunked\r\n");
    }
    out.push_str("Connection: close\r\n\r\n");
}

/// Parsed origin response header.
struct Response {
    status_line: String,
    status: u16,
    headers: Vec<(String, String)>,
}

impl Response {
    /// Parse an origin response header.
    ///
    /// # Parameters
    ///
    /// * `bytes` - Header bytes ending in CRLFCRLF.
    ///
    /// # Returns
    ///
    /// Returns the status line, status code, and headers.
    ///
    /// # Errors
    ///
    /// Returns an error when the header is not UTF-8 or the status line is invalid.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// let response = Response::parse(b"HTTP/1.1 200 OK\r\n\r\n")?;
    /// ```
    fn parse(bytes: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(bytes)?;
        let mut lines = text.trim_end_matches("\r\n\r\n").split("\r\n");
        let status_line = lines
            .next()
            .ok_or_else(|| anyhow::anyhow!("HTTP response has no status line"))?
            .to_owned();
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse::<u16>().ok())
            .ok_or_else(|| anyhow::anyhow!("invalid HTTP status line"))?;
        let mut headers = Vec::new();
        for line in lines {
            let (name, value) = line
                .split_once(':')
                .ok_or_else(|| anyhow::anyhow!("invalid HTTP header line"))?;
            headers.push((name.trim().to_owned(), value.trim().to_owned()));
        }
        if super::chain::has_forbidden_control(&status_line, true)
            || headers.iter().any(|(name, value)| {
                super::chain::has_control_char(name)
                    || super::chain::has_forbidden_control(value, true)
            })
        {
            bail!("HTTP response contains a control character");
        }
        Ok(Self {
            status_line,
            status,
            headers,
        })
    }

    /// Rewrite the response so the client does not reuse the connection.
    ///
    /// # Parameters
    ///
    /// * `self` - Parsed origin response.
    /// * `has_body` - Whether the proxy will copy a message body after this header.
    ///
    /// # Returns
    ///
    /// Returns header bytes with hop-by-hop fields removed and `Connection: close`.
    /// A bodyless response also drops `Transfer-Encoding`. `Content-Length` is
    /// omitted for 1xx, 204, and 205.
    ///
    /// # Errors
    ///
    /// This function does not return errors.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// client.write_all(&response.connection_close_header(false)).await?;
    /// ```
    fn connection_close_header(&self, has_body: bool) -> Vec<u8> {
        let mut rewritten = format!("{}\r\n", self.status_line);
        let drop_length = forbids_content_length(self.status);
        if has_body && !drop_length {
            append_forwarded_headers(&mut rewritten, &self.headers, None);
        } else {
            let headers: Vec<_> = self
                .headers
                .iter()
                .filter(|(name, _)| {
                    (has_body || !name.eq_ignore_ascii_case("Transfer-Encoding"))
                        && (!drop_length || !name.eq_ignore_ascii_case("Content-Length"))
                })
                .cloned()
                .collect();
            append_forwarded_headers(&mut rewritten, &headers, None);
        }
        rewritten.into_bytes()
    }

    /// Report whether this response carries a message body.
    ///
    /// # Parameters
    ///
    /// * `self` - Parsed origin response.
    /// * `method` - Client request method. `HEAD` responses have no body.
    ///
    /// # Returns
    ///
    /// Returns `false` for `HEAD`, 1xx, 204, 205, and 304 responses.
    ///
    /// # Errors
    ///
    /// This function does not return errors.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// if response.has_body("GET") { /* copy the body */ }
    /// ```
    fn has_body(&self, method: &str) -> bool {
        if method.eq_ignore_ascii_case("HEAD") {
            return false;
        }
        !matches!(self.status, 100..=199 | 204 | 205 | 304)
    }
}

/// Report whether a response status must not carry `Content-Length`.
///
/// # Parameters
///
/// * `status` - Origin status code.
///
/// # Returns
///
/// Returns `true` for 1xx, 204, and 205. `HEAD` and 304 may still carry
/// `Content-Length` for the representation they describe.
///
/// # Errors
///
/// This function does not return errors.
///
/// # Examples
///
/// ```ignore
/// assert!(forbids_content_length(205));
/// assert!(!forbids_content_length(304));
/// ```
fn forbids_content_length(status: u16) -> bool {
    matches!(status, 100..=199 | 204 | 205)
}

/// Collect header names named by `Connection` or `Proxy-Connection`.
///
/// # Parameters
///
/// * `headers` - Header pairs to scan.
///
/// # Returns
///
/// Returns names that must be stripped, excluding the `close` and `keep-alive` tokens.
///
/// # Errors
///
/// This function does not return errors.
///
/// # Examples
///
/// ```ignore
/// let names = connection_option_names(&headers);
/// ```
fn connection_option_names(headers: &[(String, String)]) -> Vec<String> {
    let mut names = Vec::new();
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("Connection")
            && !name.eq_ignore_ascii_case("Proxy-Connection")
        {
            continue;
        }
        for token in value.split(',') {
            let token = token.trim();
            if token.is_empty()
                || token.eq_ignore_ascii_case("close")
                || token.eq_ignore_ascii_case("keep-alive")
            {
                continue;
            }
            names.push(token.to_owned());
        }
    }
    names
}

/// Report whether a header must not be forwarded.
///
/// # Parameters
///
/// * `name` - Header name.
/// * `connection_names` - Extra names listed by `Connection`.
/// * `chunked` - Whether the body uses chunked framing.
/// * `replace_host` - Whether a new `Host` was already written.
///
/// # Returns
///
/// Returns `true` when the header is hop-by-hop, listed by `Connection`, a replaced `Host`,
/// or a request `Expect` header.
///
/// # Errors
///
/// This function does not return errors.
///
/// # Examples
///
/// ```ignore
/// if should_strip("Keep-Alive", &[], false, true) { /* drop */ }
/// ```
fn should_strip(
    name: &str,
    connection_names: &[String],
    chunked: bool,
    replace_host: bool,
) -> bool {
    if replace_host && (name.eq_ignore_ascii_case("Host") || name.eq_ignore_ascii_case("Expect")) {
        // 请求体随头一起发出, 不再转发 Expect, 避免 origin 先回 100 后双方等待.
        return true;
    }
    if chunked && name.eq_ignore_ascii_case("Content-Length") {
        return true;
    }
    if HOP_BY_HOP.iter().any(|hop| name.eq_ignore_ascii_case(hop)) {
        return true;
    }
    connection_names
        .iter()
        .any(|token| name.eq_ignore_ascii_case(token))
}

/// Copy a framed body without reading the next message.
///
/// # Parameters
///
/// * `from` - Stream that still has the body unread.
/// * `to` - Stream that receives the body.
/// * `headers` - Headers that describe the body framing.
/// * `idle` - Idle deadline for each body read or write.
///
/// # Returns
///
/// Returns `Ok(())` after the framed body is written. An unframed body is not read.
///
/// # Errors
///
/// Returns an error when the body ends early, chunk framing is invalid, I/O
/// fails, or a copy stays idle longer than `idle`.
///
/// # Examples
///
/// ```ignore
/// forward_framed_body(&mut client, &mut remote, &request.headers, idle).await?;
/// ```
async fn forward_framed_body(
    from: &mut BoxStream,
    to: &mut BoxStream,
    headers: &[(String, String)],
    idle: Option<Duration>,
) -> Result<()> {
    match framing::body_framing(headers)? {
        BodyFraming::Chunked => forward_chunked_body(from, to, idle).await,
        BodyFraming::Length(len) => copy_exact(from, to, len, idle).await,
        BodyFraming::Unframed => Ok(()),
    }
}

/// Copy until EOF, rejecting a body larger than `limit`.
///
/// # Parameters
///
/// * `from` - Source stream.
/// * `to` - Destination stream.
/// * `limit` - Maximum accepted byte count.
/// * `idle` - Idle deadline for each body read or write.
///
/// # Returns
///
/// Returns `Ok(())` after the source reaches EOF within `limit`.
///
/// # Errors
///
/// Returns an error when the body exceeds `limit`, I/O fails, or a copy stays
/// idle longer than `idle`.
///
/// # Examples
///
/// ```ignore
/// copy_until_eof_limited(&mut from, &mut to, 64 * 1024 * 1024, idle).await?;
/// ```
async fn copy_until_eof_limited(
    from: &mut BoxStream,
    to: &mut BoxStream,
    limit: u64,
    idle: Option<Duration>,
) -> Result<()> {
    let mut copied = 0_u64;
    let mut buf = [0_u8; 8192];
    loop {
        let read = with_idle(idle, "HTTP body read", from.read(&mut buf)).await?;
        if read == 0 {
            return Ok(());
        }
        copied = copied.saturating_add(read as u64);
        if copied > limit {
            bail!("HTTP message body exceeds {limit} bytes");
        }
        write_all_idle(to, &buf[..read], idle).await?;
    }
}

/// Copy an exact number of body bytes.
///
/// # Parameters
///
/// * `from` - Source stream.
/// * `to` - Destination stream.
/// * `remaining` - Bytes still to copy.
/// * `idle` - Idle deadline for each body read or write.
///
/// # Returns
///
/// Returns `Ok(())` after `remaining` bytes are written.
///
/// # Errors
///
/// Returns an error when the source ends early, I/O fails, or a copy stays
/// idle longer than `idle`.
///
/// # Examples
///
/// ```ignore
/// copy_exact(&mut from, &mut to, 4, idle).await?;
/// ```
async fn copy_exact(
    from: &mut BoxStream,
    to: &mut BoxStream,
    mut remaining: u64,
    idle: Option<Duration>,
) -> Result<()> {
    let mut buf = [0_u8; 8192];
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let read = with_idle(idle, "HTTP body read", from.read(&mut buf[..want])).await?;
        if read == 0 {
            bail!("HTTP message body ended early");
        }
        write_all_idle(to, &buf[..read], idle).await?;
        remaining -= read as u64;
    }
    Ok(())
}

/// Forward one chunked body, including the terminating chunk and trailers.
///
/// # Parameters
///
/// * `from` - Source stream positioned at the first chunk-size line.
/// * `to` - Destination stream.
/// * `idle` - Idle deadline for each body read or write.
///
/// # Returns
///
/// Returns `Ok(())` after the chunk terminator and trailer block are written.
///
/// # Errors
///
/// Returns an error when a chunk line is malformed, the body ends early, I/O
/// fails, or a copy stays idle longer than `idle`.
///
/// # Examples
///
/// ```ignore
/// forward_chunked_body(&mut from, &mut to, idle).await?;
/// ```
async fn forward_chunked_body(
    from: &mut BoxStream,
    to: &mut BoxStream,
    idle: Option<Duration>,
) -> Result<()> {
    let mut total = 0_u64;
    loop {
        let line = read_crlf_line(from, idle).await?;
        write_all_idle(to, &line, idle).await?;
        let size_text = std::str::from_utf8(&line)?;
        let size_text = size_text.trim().split(';').next().unwrap_or("").trim();
        let size = u64::from_str_radix(size_text, 16)
            .map_err(|_| anyhow::anyhow!("invalid HTTP chunk size"))?;
        if size > MAX_CHUNK_BYTES {
            bail!("HTTP chunk exceeds {MAX_CHUNK_BYTES} bytes");
        }
        total = total.saturating_add(size);
        if total > MAX_BODY_BYTES {
            bail!("HTTP message body exceeds {MAX_BODY_BYTES} bytes");
        }
        if size == 0 {
            let mut trailers = 0_u64;
            loop {
                let trailer = read_crlf_line(from, idle).await?;
                trailers = trailers.saturating_add(trailer.len() as u64);
                if trailers > MAX_TRAILER_BYTES {
                    bail!("HTTP trailers exceed {MAX_TRAILER_BYTES} bytes");
                }
                write_all_idle(to, &trailer, idle).await?;
                if trailer == b"\r\n" {
                    return Ok(());
                }
            }
        }
        copy_exact(from, to, size, idle).await?;
        let mut crlf = [0_u8; 2];
        read_exact_idle(from, &mut crlf, idle).await?;
        if &crlf != b"\r\n" {
            bail!("HTTP chunk missing CRLF");
        }
        write_all_idle(to, &crlf, idle).await?;
    }
}

/// Read one CRLF-terminated line.
///
/// # Parameters
///
/// * `stream` - Stream to read.
/// * `idle` - Idle deadline for the line read.
///
/// # Returns
///
/// Returns the line, including the trailing CRLF.
///
/// # Errors
///
/// Returns an error when the line exceeds the header limit, the stream ends,
/// I/O fails, or the read stays idle longer than `idle`.
///
/// # Examples
///
/// ```ignore
/// let line = read_crlf_line(&mut stream, idle).await?;
/// ```
async fn read_crlf_line(stream: &mut BoxStream, idle: Option<Duration>) -> Result<Vec<u8>> {
    // 块读多出来的是 chunk data, 必须交还, 否则后面的 read_exact 会丢字节.
    // 每一次成功读到的字节都会重新开始 idle, 慢但还在传输的行不会被整行超时关掉.
    let mut buf = Vec::new();
    let mut scan_from = 0;
    loop {
        let mut chunk = [0_u8; 1024];
        let read = with_idle(idle, "HTTP line", stream.read(&mut chunk)).await?;
        if read == 0 {
            bail!("HTTP line ended early");
        }
        buf.extend_from_slice(&chunk[..read]);
        if let Some(end) = buf[scan_from..]
            .windows(2)
            .position(|window| window == b"\r\n")
        {
            let line_end = scan_from + end + 2;
            if line_end > MAX_HEADER_SIZE {
                bail!("HTTP line exceeds {MAX_HEADER_SIZE} bytes");
            }
            let tail = buf.split_off(line_end);
            crate::bufio::unread(stream, &tail);
            return Ok(buf);
        }
        scan_from = buf.len().saturating_sub(1);
        if buf.len() > MAX_HEADER_SIZE {
            bail!("HTTP line exceeds {MAX_HEADER_SIZE} bytes");
        }
    }
}

/// Client `Expect` handling for one forwarded request.
enum Expectation {
    /// No `Expect` header, or an HTTP/1.0 request whose `Expect` is ignored.
    None,
    /// HTTP/1.1 `Expect: 100-continue`. The proxy writes `100 Continue`.
    Continue,
    /// An `Expect` value other than `100-continue`.
    Unsupported,
}

/// Decide how to handle a client `Expect` header.
///
/// # Parameters
///
/// * `version` - Request HTTP version token.
/// * `headers` - Parsed request headers.
///
/// # Returns
///
/// Returns [`Expectation::Continue`] when an HTTP/1.1 request asks only for
/// `100-continue`. HTTP/1.0 `Expect` is ignored. Any other expectation is
/// [`Expectation::Unsupported`].
///
/// # Errors
///
/// This function does not return errors.
///
/// # Examples
///
/// ```ignore
/// let action = client_expectation("HTTP/1.1", &headers);
/// ```
fn client_expectation(version: &str, headers: &[(String, String)]) -> Expectation {
    if !version.eq_ignore_ascii_case("HTTP/1.1") {
        return Expectation::None;
    }
    let mut saw_continue = false;
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("Expect") {
            continue;
        }
        for token in value.split(',') {
            let token = token.trim();
            if token.is_empty() {
                continue;
            }
            if token.eq_ignore_ascii_case("100-continue") {
                saw_continue = true;
            } else {
                return Expectation::Unsupported;
            }
        }
    }
    if saw_continue {
        Expectation::Continue
    } else {
        Expectation::None
    }
}

/// Report whether a request carries an `Expect` value the proxy will not honor.
///
/// # Parameters
///
/// * `version` - Request HTTP version token.
/// * `headers` - Parsed request headers.
///
/// # Returns
///
/// Returns `true` when an HTTP/1.1 request names an expectation other than
/// `100-continue`. The caller can reject that request before dialing.
///
/// # Errors
///
/// This function does not return errors.
///
/// # Examples
///
/// ```ignore
/// assert!(unsupported_expect("HTTP/1.1", &[("Expect".to_owned(), "fancy".to_owned())]));
/// ```
pub(super) fn unsupported_expect(version: &str, headers: &[(String, String)]) -> bool {
    matches!(
        client_expectation(version, headers),
        Expectation::Unsupported
    )
}

/// Report whether an origin status is an interim informational response.
///
/// # Parameters
///
/// * `status` - Origin status code.
///
/// # Returns
///
/// Returns `true` for 100, 102, and 103. `101 Switching Protocols` is a final
/// response and returns `false`.
///
/// # Errors
///
/// This function does not return errors.
///
/// # Examples
///
/// ```ignore
/// assert!(is_interim_informational(100));
/// assert!(!is_interim_informational(101));
/// ```
fn is_interim_informational(status: u16) -> bool {
    matches!(status, 100 | 102 | 103)
}

/// Keep the client path and query when rewriting absolute-form to origin-form.
///
/// # Parameters
/// * `uri` - Absolute-form request-target.
///
/// # Returns
/// Returns the path and query without WHATWG normalization.
///
/// # Errors
///
/// Returns an error when `uri` is not absolute-form or has an unclosed bracket.
///
/// # Examples
///
/// ```text
/// let path = raw_origin_target("http://example.com/foo/%2e%2e/bar")?;
/// ```
pub(super) fn raw_origin_target(uri: &str) -> Result<std::borrow::Cow<'_, str>> {
    let rest = uri
        .split_once("://")
        .map(|(_, rest)| rest)
        .ok_or_else(|| anyhow::anyhow!("forward proxy requests must use an absolute URI"))?;
    let path_at = if rest.starts_with('[') {
        let close = rest
            .find(']')
            .ok_or_else(|| anyhow::anyhow!("invalid bracketed IPv6 authority"))?;
        let after = &rest[close + 1..];
        close + 1 + after.find(['/', '?', '#']).unwrap_or(after.len())
    } else {
        rest.find(['/', '?', '#']).unwrap_or(rest.len())
    };
    let suffix = rest[path_at..].split('#').next().unwrap_or("");
    if suffix.is_empty() {
        return Ok(std::borrow::Cow::Borrowed("/"));
    }
    if let Some(query) = suffix.strip_prefix('?') {
        return Ok(std::borrow::Cow::Owned(format!("/?{query}")));
    }
    Ok(std::borrow::Cow::Borrowed(suffix))
}
