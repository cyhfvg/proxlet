//! fakehttp proxlet-to-proxlet transport implementation.
//!
//! fakehttp wraps arbitrary proxy traffic in HTTP-looking requests and
//! responses. The v3 handshake keeps the URL path constant and carries the
//! tunnel target inside the first body chunk. When an AES secret is
//! configured, that hello frame is AES-256-GCM encrypted and authenticated
//! over the full handshake transcript (method, path, Host, frame size,
//! encoding), so an on-path attacker cannot redirect the tunnel by rewriting
//! the request. The client contributes a random nonce and the server answers
//! with a random salt; both feed HKDF-SHA256 key derivation, which makes
//! replayed handshakes fail and prevents GCM nonce reuse across sessions.

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::camouflage;
use crate::connector::{BoxStream, Connector, Target, with_timeout};

mod chunked;
mod crypto;
mod message;

use chunked::chunked_body_stream;
pub use crypto::CryptoRole;
use crypto::{encrypt_stream, open_hello, seal_hello};
pub(super) use message::normalize_max_frame_size;
use message::{Request, Response, parse_authority};

const MAX_HEADER_SIZE: usize = 64 * 1024;
/// Default fakehttp encrypted frame payload size in bytes.
pub const DEFAULT_MAX_FRAME_SIZE: usize = 16 * 1024;
pub(super) const MAX_SUPPORTED_FRAME_SIZE: usize = 64 * 1024;
pub(super) const SALT_SIZE: usize = 16;
const HELLO_TAG_SIZE: usize = 16;
const HELLO_HEADER_SIZE: usize = 4;
/// Largest accepted hello frame payload: the target authority (max 255 bytes
/// of host plus port text) plus the AES-GCM tag.
const MAX_HELLO_PAYLOAD: usize = 512 + HELLO_TAG_SIZE;
/// Fixed fakehttp request path; the tunnel target is not in the URL.
pub(super) const FAKEHTTP_PATH: &str = "/api/v1/stream";
pub(super) const CRYPTO_ENCODING: &str = "aes-256-gcm";
pub(super) const MAX_FRAME_SIZE_HEADER: &str = "X-Proxlet-Max-Frame-Size";
pub(super) const NONCE_HEADER: &str = "X-Proxlet-Nonce";
pub(super) const SALT_HEADER: &str = "X-Proxlet-Salt";
const MAX_REMEMBERED_NONCES: usize = 4096;

type NonceWindow = Mutex<(HashSet<[u8; SALT_SIZE]>, HashSet<[u8; SALT_SIZE]>)>;

/// Recently seen client nonces used to reject replayed handshakes.
static SEEN_NONCES: LazyLock<NonceWindow> =
    LazyLock::new(|| Mutex::new((HashSet::new(), HashSet::new())));

/// Serve one inbound fakehttp tunnel from a downstream proxlet.
///
/// # Parameters
///
/// * `client` - Accepted stream from the downstream proxlet.
/// * `connector` - Connector used to dial the final target.
/// * `aes_secret` - Optional AES secret required for encrypted tunnels.
/// * `max_frame_size` - Listener-side maximum encrypted frame payload size.
///
/// # Returns
///
/// Returns `Ok(())` after the tunneled connection finishes.
///
/// # Errors
///
/// Returns an error when the fakehttp request is invalid, encryption policy
/// does not match, the hello frame fails authentication, the client nonce was
/// replayed, target connection fails, HTTP response writing fails, or
/// relaying traffic fails.
pub async fn serve(
    mut client: BoxStream,
    connector: Arc<Connector>,
    aes_secret: Option<&str>,
    max_frame_size: usize,
) -> Result<()> {
    let timeout = connector.connect_timeout();
    let header =
        match with_timeout(timeout, "fakehttp request header", read_header(&mut client)).await {
            Ok(header) => header,
            Err(_) => {
                let _ = with_timeout(
                    timeout,
                    "fakehttp timeout response",
                    camouflage::write_not_found(&mut client),
                )
                .await;
                return Ok(());
            }
        };
    let request = match Request::parse(&header) {
        Ok(request) => request,
        Err(_) => {
            with_timeout(
                timeout,
                "fakehttp response",
                camouflage::write_not_found(&mut client),
            )
            .await?;
            return Ok(());
        }
    };
    // The frame-size header is mandatory: silently falling back to a default
    // lets a middlebox strip it and desynchronize the two frame sizes.
    let request_frame_size = match request.max_frame_size() {
        Ok(Some(size)) => size,
        Ok(None) => {
            with_timeout(
                timeout,
                "fakehttp response",
                camouflage::write_not_found(&mut client),
            )
            .await?;
            bail!("fakehttp request is missing the {MAX_FRAME_SIZE_HEADER} header")
        }
        Err(_) => {
            with_timeout(
                timeout,
                "fakehttp response",
                camouflage::write_not_found(&mut client),
            )
            .await?;
            return Ok(());
        }
    };
    let wants_crypto = request.wants_crypto();
    let crypto_secret = match (wants_crypto, aes_secret) {
        (true, Some(secret)) => Some(secret),
        (true, None) => {
            with_timeout(
                timeout,
                "fakehttp response",
                camouflage::write_not_found(&mut client),
            )
            .await?;
            bail!("fakehttp client requested encryption but the listener has no AES secret")
        }
        (false, Some(_)) => {
            with_timeout(
                timeout,
                "fakehttp response",
                camouflage::write_not_found(&mut client),
            )
            .await?;
            bail!("fakehttp listener has an AES secret but the client did not request encryption")
        }
        (false, None) => None,
    };
    // The client nonce is only meaningful for encrypted tunnels, where it
    // feeds key derivation and replay rejection.
    let client_nonce = match crypto_secret {
        Some(_) => match request.nonce() {
            Ok(nonce) => nonce,
            Err(_) => {
                with_timeout(
                    timeout,
                    "fakehttp response",
                    camouflage::write_not_found(&mut client),
                )
                .await?;
                return Ok(());
            }
        },
        None => [0_u8; SALT_SIZE],
    };
    let negotiated_frame_size = request_frame_size.min(normalize_max_frame_size(max_frame_size));
    let host = request.host().to_owned();

    // Read the first body chunk on the raw stream: the response header must
    // later be written outside the chunked framing, so the stream stays raw
    // until the handshake is accepted.
    let hello = match with_timeout(timeout, "fakehttp hello", read_hello_chunk(&mut client)).await {
        Ok(hello) => hello,
        Err(_) => {
            let _ = with_timeout(
                timeout,
                "fakehttp timeout response",
                camouflage::write_not_found(&mut client),
            )
            .await;
            return Ok(());
        }
    };
    // Read and authenticate the hello frame before dialing anything: without
    // proof of the shared secret the server must not open connections to
    // arbitrary hosts (P1-12), and the target must be bound to the
    // authenticated handshake transcript (P0-1).
    let target = match crypto_secret {
        Some(secret) => {
            let aad = handshake_aad(&host, request_frame_size, true);
            let authority = match open_hello(secret, &client_nonce, &hello, &aad) {
                Ok(authority) => authority,
                Err(_) => {
                    with_timeout(
                        timeout,
                        "fakehttp response",
                        camouflage::write_not_found(&mut client),
                    )
                    .await?;
                    bail!("fakehttp hello frame failed authentication")
                }
            };
            if is_replayed_nonce(&client_nonce) {
                with_timeout(
                    timeout,
                    "fakehttp response",
                    camouflage::write_not_found(&mut client),
                )
                .await?;
                bail!("fakehttp client nonce was replayed")
            }
            match parse_authority(&authority) {
                Ok(target) => target,
                Err(error) => {
                    with_timeout(
                        timeout,
                        "fakehttp response",
                        camouflage::write_not_found(&mut client),
                    )
                    .await?;
                    return Err(error);
                }
            }
        }
        None => {
            let authority = match std::str::from_utf8(&hello[HELLO_HEADER_SIZE..]) {
                Ok(authority) => authority,
                Err(_) => {
                    let _ = camouflage::write_not_found(&mut client).await;
                    return Ok(());
                }
            };
            match parse_authority(authority) {
                Ok(target) => target,
                Err(error) => {
                    let _ = camouflage::write_not_found(&mut client).await;
                    return Err(error);
                }
            }
        }
    };

    // Reply with a normal-looking HTTP error when target dialing fails, then
    // propagate the original error to the server log.
    let remote = match connector.connect(&target).await {
        Ok(remote) => remote,
        Err(error) => {
            camouflage::write_service_unavailable(&mut client).await?;
            return Err(error);
        }
    };

    // The server salt is fresh per connection: replaying a captured request
    // cannot reproduce an earlier (key, nonce) pair (P1-11).
    let server_salt = match crypto_secret {
        Some(_) => random_salt()?,
        None => [0_u8; SALT_SIZE],
    };
    let mut response = format!(
        "HTTP/1.1 200 OK\r\n\
         Server: nginx\r\n\
         Content-Type: application/octet-stream\r\n\
         Transfer-Encoding: chunked\r\n\
         Cache-Control: no-store\r\n\
         {MAX_FRAME_SIZE_HEADER}: {negotiated_frame_size}\r\n",
    );
    if crypto_secret.is_some() {
        let salt_token = URL_SAFE_NO_PAD.encode(server_salt);
        response.push_str(&format!("{SALT_HEADER}: {salt_token}\r\n"));
    }
    response.push_str("Connection: keep-alive\r\n\r\n");
    with_timeout(timeout, "fakehttp response", async {
        client.write_all(response.as_bytes()).await?;
        client.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await?;
    let body = chunked_body_stream(client);
    let body = match crypto_secret {
        Some(secret) => encrypt_stream(
            body,
            secret,
            &client_nonce,
            &server_salt,
            CryptoRole::Server,
            negotiated_frame_size,
        )?,
        None => body,
    };
    // After the HTTP handshake, both directions become raw tunneled streams.
    crate::connector::relay_with_idle(body, remote, connector.idle_timeout()).await?;
    Ok(())
}

/// Connect to an upstream fakehttp listener and return a tunneled stream.
///
/// # Parameters
///
/// * `stream` - Connected TCP stream to the upstream fakehttp listener.
/// * `endpoint` - fakehttp listener endpoint used for the HTTP Host header.
/// * `target` - Final destination requested by the local client.
/// * `aes_secret` - Optional AES secret used to encrypt payload frames.
/// * `max_frame_size` - Downstream maximum encrypted frame payload size.
/// * `timeout` - Deadline for the request write, hello write, and response
///   header read. It is not an idle timeout for the opened tunnel.
///
/// # Returns
///
/// Returns a boxed stream that carries plaintext target traffic.
///
/// # Errors
///
/// Returns an error when request writing, the authenticated hello frame,
/// fakehttp response parsing, crypto stream initialization, or the handshake
/// deadline fails.
pub async fn connect(
    mut stream: BoxStream,
    endpoint: &Target,
    target: &Target,
    aes_secret: Option<&str>,
    max_frame_size: usize,
    timeout: Duration,
) -> Result<BoxStream> {
    let max_frame_size = normalize_max_frame_size(max_frame_size);
    let encrypted = aes_secret.is_some();
    let client_nonce = match aes_secret {
        Some(_) => random_salt()?,
        None => [0_u8; SALT_SIZE],
    };
    let request = request_header(endpoint, encrypted, &client_nonce, max_frame_size);
    // The hello chunk carries the target: encrypted and transcript-bound when
    // a secret is configured, plain length-prefixed bytes otherwise.
    let hello = match aes_secret {
        Some(secret) => {
            let aad = handshake_aad(&endpoint.authority(), max_frame_size, true);
            seal_hello(secret, &client_nonce, target.authority().as_bytes(), &aad)?
        }
        None => plaintext_hello(target),
    };
    let header = with_timeout(timeout, "fakehttp handshake", async {
        stream.write_all(request.as_bytes()).await?;
        write_hello_chunk(&mut stream, &hello).await?;
        stream.flush().await?;
        read_header(&mut stream).await
    })
    .await?;
    let response = Response::parse(&header)?;
    if response.status_code()? != 200 {
        if aes_secret.is_none() {
            bail!(
                "fakehttp upstream rejected tunnel: {}; the client has no AES secret",
                response.status_line()
            );
        }
        bail!(
            "fakehttp upstream rejected tunnel: {}; the client requested encryption",
            response.status_line()
        );
    }
    if response.has_body() {
        bail!("fakehttp upstream returned a 200 response with a body");
    }
    let negotiated_frame_size = response
        .max_frame_size()?
        .ok_or_else(|| anyhow::anyhow!("fakehttp response is missing the frame size header"))?;
    if negotiated_frame_size > max_frame_size {
        bail!(
            "fakehttp response frame size {negotiated_frame_size} exceeds the requested \
             {max_frame_size}"
        );
    }
    let server_salt = match aes_secret {
        Some(_) => response.salt()?,
        None => [0_u8; SALT_SIZE],
    };
    let stream = chunked_body_stream(stream);
    match aes_secret {
        Some(secret) => encrypt_stream(
            stream,
            secret,
            &client_nonce,
            &server_salt,
            CryptoRole::Client,
            negotiated_frame_size,
        ),
        None => Ok(stream),
    }
}

/// Build the plain length-prefixed hello frame for unencrypted tunnels.
///
/// # Parameters
///
/// * `target` - Final destination requested by the local client.
///
/// # Returns
///
/// Returns the wire frame `len || authority`.
///
/// # Errors
///
/// This function does not return errors.
fn plaintext_hello(target: &Target) -> Vec<u8> {
    let authority = target.authority();
    let mut frame = Vec::with_capacity(HELLO_HEADER_SIZE + authority.len());
    let len = u32::try_from(authority.len()).unwrap_or(u32::MAX);
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(authority.as_bytes());
    frame
}

/// Write one raw HTTP chunk carrying the hello frame.
///
/// # Parameters
///
/// * `stream` - Raw upstream stream after the request header was written.
/// * `frame` - Encoded hello frame bytes.
///
/// # Returns
///
/// Returns `Ok(())` after the chunk is written.
///
/// # Errors
///
/// Returns an error when writing to the stream fails.
async fn write_hello_chunk(stream: &mut BoxStream, frame: &[u8]) -> Result<()> {
    let mut size_line = [0_u8; 20];
    let size_text = format_hex_size(frame.len(), &mut size_line);
    stream.write_all(size_text).await?;
    stream.write_all(b"\r\n").await?;
    stream.write_all(frame).await?;
    stream.write_all(b"\r\n").await?;
    Ok(())
}

/// Format a byte count as uppercase hexadecimal digits.
///
/// # Parameters
///
/// * `size` - Byte count to format.
/// * `buffer` - Scratch buffer receiving the digits.
///
/// # Returns
///
/// Returns the formatted digit slice.
///
/// # Errors
///
/// This function does not return errors.
fn format_hex_size(size: usize, buffer: &mut [u8; 20]) -> &mut [u8] {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut start = buffer.len();
    let mut value = size;
    loop {
        start -= 1;
        buffer[start] = HEX[value % 16];
        value /= 16;
        if value == 0 {
            break;
        }
    }
    &mut buffer[start..]
}

/// Build the authenticated-data transcript binding a hello frame.
///
/// # Parameters
///
/// * `host` - Host header value seen by both endpoints.
/// * `frame_size` - Frame size offered in the request header.
/// * `encrypted` - Whether the tunnel advertises AES-256-GCM encoding.
///
/// # Returns
///
/// Returns the AAD bytes covering the handshake fields.
///
/// # Errors
///
/// This function does not return errors.
fn handshake_aad(host: &str, frame_size: usize, encrypted: bool) -> Vec<u8> {
    let mut aad = Vec::with_capacity(host.len() + 32);
    aad.extend_from_slice(b"proxlet fakehttp v3");
    aad.push(0);
    aad.extend_from_slice(host.as_bytes());
    aad.push(0);
    aad.extend_from_slice(&frame_size.to_be_bytes());
    aad.push(u8::from(encrypted));
    aad
}

/// Generate a random 128-bit value used as a client nonce or server salt.
///
/// # Parameters
///
/// This function takes no parameters.
///
/// # Returns
///
/// Returns a fresh random value.
///
/// # Errors
///
/// Returns an error when the system random source fails.
fn random_salt() -> Result<[u8; SALT_SIZE]> {
    let mut value = [0_u8; SALT_SIZE];
    getrandom::fill(&mut value).context("could not generate fakehttp random value")?;
    Ok(value)
}

/// Record a client nonce and report whether it was already seen.
///
/// # Parameters
///
/// * `nonce` - Client nonce from an authenticated hello frame.
///
/// # Returns
///
/// Returns `true` when the nonce was replayed.
///
/// # Errors
///
/// This function does not return errors.
fn is_replayed_nonce(nonce: &[u8; SALT_SIZE]) -> bool {
    let mut guard = SEEN_NONCES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if guard.0.contains(nonce) || guard.1.contains(nonce) {
        return true;
    }
    guard.0.insert(*nonce);
    if guard.0.len() > MAX_REMEMBERED_NONCES {
        guard.1 = std::mem::take(&mut guard.0);
    }
    false
}

/// Build the HTTP request header used to open a fakehttp tunnel.
///
/// # Parameters
///
/// * `endpoint` - Upstream fakehttp endpoint.
/// * `encrypted` - Whether to advertise AES-256-GCM frame encoding.
/// * `client_nonce` - Random nonce contributed by this client.
/// * `max_frame_size` - Requested maximum payload frame size in bytes.
///
/// # Returns
///
/// Returns a complete HTTP request header ending in CRLFCRLF.
///
/// # Errors
///
/// This function does not return errors.
fn request_header(
    endpoint: &Target,
    encrypted: bool,
    client_nonce: &[u8; SALT_SIZE],
    max_frame_size: usize,
) -> String {
    let mut request = format!(
        "POST {FAKEHTTP_PATH} HTTP/1.1\r\n\
         Host: {}\r\n\
         User-Agent: Mozilla/5.0\r\n\
         Accept: */*\r\n\
         Content-Type: application/octet-stream\r\n\
         Transfer-Encoding: chunked\r\n\
         Cache-Control: no-cache\r\n\
         {MAX_FRAME_SIZE_HEADER}: {max_frame_size}\r\n",
        endpoint.authority()
    );
    if encrypted {
        let nonce_token = URL_SAFE_NO_PAD.encode(client_nonce);
        request.push_str(&format!(
            "Content-Encoding: {CRYPTO_ENCODING}\r\n{NONCE_HEADER}: {nonce_token}\r\n"
        ));
    }
    request.push_str("Connection: keep-alive\r\n\r\n");
    request
}

/// Read an HTTP header from a fakehttp stream.
///
/// # Parameters
///
/// * `stream` - Stream to read from.
///
/// # Returns
///
/// Returns header bytes including the CRLFCRLF terminator.
///
/// # Errors
///
/// Returns an error when the header exceeds the configured limit, the stream
/// ends early, or I/O fails.
async fn read_header(stream: &mut BoxStream) -> Result<Vec<u8>> {
    crate::bufio::read_until(stream, &[], b"\r\n\r\n", MAX_HEADER_SIZE, "fakehttp header").await
}

/// Read the first HTTP chunk carrying the tunnel hello frame from a raw stream.
///
/// # Parameters
///
/// * `stream` - Raw upstream stream positioned at the start of the body.
///
/// # Returns
///
/// Returns the raw hello frame bytes (`len || payload`).
///
/// # Errors
///
/// Returns an error when the chunk size line is invalid, the declared frame
/// length is out of range, the trailing delimiter is missing, or the stream
/// ends before the chunk completes.
async fn read_hello_chunk(stream: &mut BoxStream) -> Result<Vec<u8>> {
    // 按块读 size line, 多出来的 chunk data 必须交还, 后面的 read_exact 才能接上.
    let line = crate::bufio::read_until(stream, &[], b"\r\n", 64, "fakehttp hello chunk size line")
        .await?;
    let line = line
        .strip_suffix(b"\r\n")
        .ok_or_else(|| anyhow::anyhow!("fakehttp hello chunk size line is missing CRLF"))?;
    let text = std::str::from_utf8(line)?;
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("invalid fakehttp hello chunk size: {text}");
    }
    let chunk_size = usize::from_str_radix(text, 16)
        .with_context(|| format!("invalid fakehttp hello chunk size: {text}"))?;
    if !(HELLO_HEADER_SIZE + 1..=HELLO_HEADER_SIZE + MAX_HELLO_PAYLOAD).contains(&chunk_size) {
        bail!("invalid fakehttp hello frame length");
    }
    let mut frame = vec![0_u8; chunk_size];
    stream.read_exact(&mut frame).await?;
    let mut delimiter = [0_u8; 2];
    stream.read_exact(&mut delimiter).await?;
    if &delimiter != b"\r\n" {
        bail!("invalid fakehttp hello chunk delimiter");
    }
    let len = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if len + HELLO_HEADER_SIZE != chunk_size {
        bail!("fakehttp hello frame length does not match its chunk");
    }
    Ok(frame)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_frame_binds_target_to_handshake_transcript() {
        let nonce = [3_u8; SALT_SIZE];
        let aad = handshake_aad("proxy.example:8080", 16 * 1024, true);
        let frame = seal_hello("secret", &nonce, b"example.com:443", &aad).expect("seal");

        let authority = open_hello("secret", &nonce, &frame, &aad).expect("open");
        assert_eq!(authority, "example.com:443");

        // A rewritten Host or frame size must break authentication.
        let tampered_aad = handshake_aad("evil.example:8080", 16 * 1024, true);
        assert!(open_hello("secret", &nonce, &frame, &tampered_aad).is_err());
        // A wrong secret must fail before any target is revealed.
        assert!(open_hello("other", &nonce, &frame, &aad).is_err());
    }

    #[test]
    fn replayed_nonce_is_detected() {
        let first = [11_u8; SALT_SIZE];
        let second = [12_u8; SALT_SIZE];

        assert!(!is_replayed_nonce(&first));
        assert!(is_replayed_nonce(&first));
        assert!(!is_replayed_nonce(&second));
    }
}
