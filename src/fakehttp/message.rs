//! HTTP request and response parsing for the fakehttp handshake.

use anyhow::{Context as _, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::connector::Target;

use super::{
    CRYPTO_ENCODING, FAKEHTTP_PATH, MAX_FRAME_SIZE_HEADER, MAX_SUPPORTED_FRAME_SIZE, NONCE_HEADER,
    SALT_HEADER, SALT_SIZE,
};

#[derive(Debug)]
/// Parsed inbound fakehttp HTTP request.
pub(super) struct Request {
    headers: Vec<(String, String)>,
}

impl Request {
    /// Parse a fakehttp HTTP request header.
    ///
    /// # Parameters
    ///
    /// * `bytes` - Header bytes ending in CRLFCRLF.
    ///
    /// # Returns
    ///
    /// Returns a parsed [`Request`] for POST requests on the fixed stream
    /// path.
    ///
    /// # Errors
    ///
    /// Returns an error when the header is not UTF-8, lacks a valid request
    /// line, uses another method or path, or contains malformed header lines.
    pub(super) fn parse(bytes: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(bytes)?;
        let mut lines = text.trim_end_matches("\r\n\r\n").split("\r\n");
        let request_line = lines
            .next()
            .ok_or_else(|| anyhow::anyhow!("fakehttp request has no request line"))?;
        let mut components = request_line.split_whitespace();
        let method = components.next().unwrap_or_default();
        let path = components.next().unwrap_or_default();
        let version = components.next().unwrap_or_default();
        if !method.eq_ignore_ascii_case("POST")
            || path != FAKEHTTP_PATH
            || !version.starts_with("HTTP/")
        {
            bail!("invalid fakehttp request line")
        }
        let mut headers = Vec::new();
        for line in lines {
            let (name, value) = line
                .split_once(':')
                .ok_or_else(|| anyhow::anyhow!("invalid fakehttp header line"))?;
            headers.push((name.trim().to_owned(), value.trim().to_owned()));
        }
        Ok(Self { headers })
    }

    /// Return the Host header value.
    ///
    /// # Parameters
    ///
    /// * `self` - Parsed fakehttp request.
    ///
    /// # Returns
    ///
    /// Returns the Host header value, or an empty string when absent.
    ///
    /// # Errors
    ///
    /// This function does not return errors.
    pub(super) fn host(&self) -> &str {
        self.headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("Host"))
            .map(|(_, value)| value.as_str())
            .unwrap_or_default()
    }

    /// Decode the client nonce from the request header.
    ///
    /// # Parameters
    ///
    /// * `self` - Parsed fakehttp request.
    ///
    /// # Returns
    ///
    /// Returns the decoded 128-bit client nonce.
    ///
    /// # Errors
    ///
    /// Returns an error when the header is missing, malformed, or not 16
    /// bytes after decoding.
    pub(super) fn nonce(&self) -> Result<[u8; SALT_SIZE]> {
        let value = self
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(NONCE_HEADER))
            .map(|(_, value)| value)
            .ok_or_else(|| anyhow::anyhow!("fakehttp request is missing {NONCE_HEADER}"))?;
        let decoded = URL_SAFE_NO_PAD.decode(value)?;
        decoded
            .try_into()
            .map_err(|_| anyhow::anyhow!("fakehttp client nonce must be 16 bytes"))
    }

    /// Check whether the request asks for AES-256-GCM payload encoding.
    ///
    /// # Parameters
    ///
    /// * `self` - Parsed fakehttp request.
    ///
    /// # Returns
    ///
    /// Returns `true` when `Content-Encoding` matches the fakehttp crypto
    /// value.
    ///
    /// # Errors
    ///
    /// This function does not return errors.
    pub(super) fn wants_crypto(&self) -> bool {
        self.headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("Content-Encoding")
                && value.eq_ignore_ascii_case(CRYPTO_ENCODING)
        })
    }

    /// Parse the requested fakehttp frame size header.
    ///
    /// # Parameters
    ///
    /// * `self` - Parsed fakehttp request.
    ///
    /// # Returns
    ///
    /// Returns the requested frame size when present.
    ///
    /// # Errors
    ///
    /// Returns an error when the frame size header is not numeric or is
    /// outside the supported range.
    pub(super) fn max_frame_size(&self) -> Result<Option<usize>> {
        parse_max_frame_size_header(&self.headers)
    }
}

#[derive(Debug)]
/// Parsed upstream fakehttp HTTP response.
pub(super) struct Response {
    status: String,
    headers: Vec<(String, String)>,
}

impl Response {
    /// Parse a fakehttp HTTP response header.
    ///
    /// # Parameters
    ///
    /// * `bytes` - Header bytes ending in CRLFCRLF.
    ///
    /// # Returns
    ///
    /// Returns a parsed [`Response`].
    ///
    /// # Errors
    ///
    /// Returns an error when the response is not UTF-8, lacks a status line,
    /// or contains malformed header lines.
    pub(super) fn parse(bytes: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(bytes)?;
        let mut lines = text.trim_end_matches("\r\n\r\n").split("\r\n");
        let status = lines
            .next()
            .ok_or_else(|| anyhow::anyhow!("fakehttp response has no status line"))?;
        let mut headers = Vec::new();
        for line in lines {
            let (name, value) = line
                .split_once(':')
                .ok_or_else(|| anyhow::anyhow!("invalid fakehttp response header line"))?;
            headers.push((name.trim().to_owned(), value.trim().to_owned()));
        }
        Ok(Self {
            status: status.to_owned(),
            headers,
        })
    }

    /// Parse the numeric status code from the status line.
    ///
    /// # Parameters
    ///
    /// * `self` - Parsed fakehttp response.
    ///
    /// # Returns
    ///
    /// Returns the three-digit status code.
    ///
    /// # Errors
    ///
    /// Returns an error when the status line is not a valid HTTP status line.
    pub(super) fn status_code(&self) -> Result<u16> {
        let mut parts = self.status.split(' ');
        let version = parts.next().unwrap_or_default();
        if !version.starts_with("HTTP/") {
            bail!("invalid fakehttp response status line");
        }
        let code = parts
            .next()
            .ok_or_else(|| anyhow::anyhow!("fakehttp response status line has no code"))?;
        crate::connector::parse_status_code(code)
            .with_context(|| format!("invalid fakehttp response status code: {code}"))
    }

    /// Check whether the response declares a non-empty body.
    ///
    /// # Parameters
    ///
    /// * `self` - Parsed fakehttp response.
    ///
    /// # Returns
    ///
    /// Returns `true` when `Content-Length` is present and is not a valid
    /// zero. An invalid length also returns `true` so the handshake fails.
    /// A chunked tunnel body is expected and does not count.
    ///
    /// # Errors
    ///
    /// This function does not return errors.
    pub(super) fn has_body(&self) -> bool {
        self.headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("Content-Length")
                && crate::connector::parse_digit_u64(value.trim()).ok() != Some(0)
        })
    }

    /// Parse the negotiated fakehttp frame size header.
    ///
    /// # Parameters
    ///
    /// * `self` - Parsed fakehttp response.
    ///
    /// # Returns
    ///
    /// Returns the negotiated frame size when present.
    ///
    /// # Errors
    ///
    /// Returns an error when the frame size header is not numeric or is
    /// outside the supported range.
    pub(super) fn max_frame_size(&self) -> Result<Option<usize>> {
        parse_max_frame_size_header(&self.headers)
    }

    /// Decode the server salt from the response header.
    ///
    /// # Parameters
    ///
    /// * `self` - Parsed fakehttp response.
    ///
    /// # Returns
    ///
    /// Returns the decoded 128-bit server salt.
    ///
    /// # Errors
    ///
    /// Returns an error when the header is missing, malformed, or not 16
    /// bytes after decoding.
    pub(super) fn salt(&self) -> Result<[u8; SALT_SIZE]> {
        let value = self
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(SALT_HEADER))
            .map(|(_, value)| value)
            .ok_or_else(|| anyhow::anyhow!("fakehttp response is missing {SALT_HEADER}"))?;
        let decoded = URL_SAFE_NO_PAD.decode(value)?;
        decoded
            .try_into()
            .map_err(|_| anyhow::anyhow!("fakehttp server salt must be 16 bytes"))
    }

    /// Return the response status line.
    ///
    /// # Parameters
    ///
    /// * `self` - Parsed fakehttp response.
    ///
    /// # Returns
    ///
    /// Returns the raw status line.
    ///
    /// # Errors
    ///
    /// This function does not return errors.
    pub(super) fn status_line(&self) -> &str {
        &self.status
    }
}

/// Parse a fakehttp frame-size header from an HTTP header list.
///
/// # Parameters
///
/// * `headers` - Parsed HTTP header pairs.
///
/// # Returns
///
/// Returns the frame size when the header is present.
///
/// # Errors
///
/// Returns an error when the header value is invalid.
fn parse_max_frame_size_header(headers: &[(String, String)]) -> Result<Option<usize>> {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(MAX_FRAME_SIZE_HEADER))
        .map(|(_, value)| parse_max_frame_size(value))
        .transpose()
}

/// Parse a frame-size header value in bytes.
///
/// # Parameters
///
/// * `value` - Header value to parse.
///
/// # Returns
///
/// Returns the parsed frame size in bytes.
///
/// # Errors
///
/// Returns an error when `value` is not numeric or is outside the supported
/// range.
fn parse_max_frame_size(value: &str) -> Result<usize> {
    let size = usize::try_from(crate::connector::parse_digit_u64(value)?)
        .map_err(|_| anyhow::anyhow!("fakehttp max frame size is out of range"))?;
    if !(8 * 1024..=MAX_SUPPORTED_FRAME_SIZE).contains(&size) {
        bail!("fakehttp max frame size is out of range")
    }
    Ok(size)
}

/// Clamp a frame size into the supported fakehttp range.
///
/// # Parameters
///
/// * `size` - Requested frame size in bytes.
///
/// # Returns
///
/// Returns a frame size between 8 KiB and 64 KiB.
///
/// # Errors
///
/// This function does not return errors.
pub(crate) fn normalize_max_frame_size(size: usize) -> usize {
    size.clamp(8 * 1024, MAX_SUPPORTED_FRAME_SIZE)
}

/// Parse an HTTP authority into a target.
///
/// # Parameters
///
/// * `authority` - Authority string in `host:port` or `[ipv6]:port` form.
///
/// # Returns
///
/// Returns the parsed target.
///
/// # Errors
///
/// Returns an error when the authority contains a control character, is
/// malformed, or lacks a port. Control-character errors do not include the
/// authority.
pub(super) fn parse_authority(authority: &str) -> Result<Target> {
    Target::reject_control_chars(authority)?;
    if authority.starts_with('[') {
        let closing = authority
            .find(']')
            .ok_or_else(|| anyhow::anyhow!("invalid bracketed IPv6 fakehttp target"))?;
        let host = &authority[1..closing];
        let port = authority
            .get(closing + 1..)
            .and_then(|suffix| suffix.strip_prefix(':'))
            .ok_or_else(|| anyhow::anyhow!("fakehttp target is missing a port"))
            .and_then(crate::connector::parse_port)?;
        return Ok(Target::new(host, port));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && !host.contains(':') => {
            Ok(Target::new(host, crate::connector::parse_port(port)?))
        }
        _ => bail!("fakehttp target must be host:port"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_stream_request_headers() {
        let nonce = URL_SAFE_NO_PAD.encode([7_u8; SALT_SIZE]);
        let request = Request::parse(
            format!(
                "POST {FAKEHTTP_PATH} HTTP/1.1\r\n\
                 Host: proxy.example:8080\r\n\
                 Content-Encoding: {CRYPTO_ENCODING}\r\n\
                 {NONCE_HEADER}: {nonce}\r\n\
                 {MAX_FRAME_SIZE_HEADER}: 16384\r\n\r\n"
            )
            .as_bytes(),
        )
        .expect("request");

        assert_eq!(request.host(), "proxy.example:8080");
        assert_eq!(request.nonce().expect("nonce"), [7_u8; SALT_SIZE]);
        assert_eq!(request.max_frame_size().expect("size"), Some(16 * 1024));
        assert!(request.wants_crypto());
    }

    #[test]
    fn rejects_origin_form_scanner_probe() {
        assert!(Request::parse(b"GET / HTTP/1.0\r\n\r\n").is_err());
    }

    #[test]
    fn rejects_requests_without_frame_size_header() {
        let request =
            Request::parse(format!("POST {FAKEHTTP_PATH} HTTP/1.1\r\nHost: h\r\n\r\n").as_bytes())
                .expect("request");

        assert_eq!(request.max_frame_size().expect("size"), None);
    }

    #[test]
    fn response_status_and_body_checks() {
        let response =
            Response::parse(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").expect("response");

        assert_eq!(response.status_code().expect("code"), 200);
        assert!(!response.has_body());

        let with_body =
            Response::parse(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n").expect("response");
        assert!(with_body.has_body());

        let plus =
            Response::parse(b"HTTP/1.1 200 OK\r\nContent-Length: +5\r\n\r\n").expect("response");
        assert!(plus.has_body());
    }

    #[test]
    fn rejects_control_characters_in_target_authority() {
        let error = parse_authority("example.com\r\nX-Injected: 1:80").expect_err("control");
        let text = error.to_string();
        assert!(text.contains("control character"), "{text}");
        assert!(!text.contains("X-Injected"), "{text}");
    }
}
