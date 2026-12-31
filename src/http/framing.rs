//! HTTP body framing checks for forwarded requests and origin responses.

use anyhow::{Result, bail};

/// Largest request or response body accepted by the one-shot forwarder.
pub(super) const MAX_BODY_BYTES: u64 = 64 * 1024 * 1024;

/// How a message body is delimited.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum BodyFraming {
    /// No `Transfer-Encoding` and no `Content-Length`.
    Unframed,
    /// Body length is given by `Content-Length`.
    Length(u64),
    /// Body uses `Transfer-Encoding: chunked`.
    Chunked,
}

/// Decide request or response body framing.
///
/// # Parameters
///
/// * `headers` - Parsed header pairs.
///
/// # Returns
///
/// Returns the framing the forwarder will copy. Chunked encoding wins over
/// `Content-Length`. Identical repeated `Content-Length` values are accepted.
///
/// # Errors
///
/// Returns an error when `Transfer-Encoding` is present and is not exactly
/// `chunked`, when `Content-Length` is invalid or conflicting, or when the
/// declared length exceeds [`MAX_BODY_BYTES`].
///
/// # Examples
///
/// ```ignore
/// let framing = body_framing(&headers)?;
/// ```
pub(super) fn body_framing(headers: &[(String, String)]) -> Result<BodyFraming> {
    match transfer_coding(headers)? {
        TransferCoding::Chunked => Ok(BodyFraming::Chunked),
        TransferCoding::None => match content_length(headers)? {
            Some(length) => Ok(BodyFraming::Length(length)),
            None => Ok(BodyFraming::Unframed),
        },
    }
}

/// Report whether `Transfer-Encoding` is exactly `chunked`.
///
/// # Parameters
///
/// * `headers` - Header pairs to scan.
///
/// # Returns
///
/// Returns `true` when the message uses chunked framing.
///
/// # Errors
///
/// Returns an error when `Transfer-Encoding` is present and is not exactly
/// `chunked`.
///
/// # Examples
///
/// ```ignore
/// assert!(is_chunked(&[("Transfer-Encoding".to_owned(), "chunked".to_owned())])?);
/// ```
pub(super) fn is_chunked(headers: &[(String, String)]) -> Result<bool> {
    Ok(matches!(transfer_coding(headers)?, TransferCoding::Chunked))
}

/// Report whether headers already validated as chunked framing.
///
/// # Parameters
///
/// * `headers` - Header pairs to scan.
///
/// # Returns
///
/// Returns `true` only when [`is_chunked`] succeeds and the body is chunked.
/// Invalid `Transfer-Encoding` returns `false`.
///
/// # Errors
///
/// This function does not return errors.
///
/// # Examples
///
/// ```ignore
/// assert!(uses_chunked(&[("Transfer-Encoding".to_owned(), "chunked".to_owned())]));
/// ```
pub(super) fn uses_chunked(headers: &[(String, String)]) -> bool {
    matches!(is_chunked(headers), Ok(true))
}

/// Parse a single `Content-Length` value.
///
/// # Parameters
///
/// * `headers` - Header pairs to scan.
///
/// # Returns
///
/// Returns the length when present.
///
/// # Errors
///
/// Returns an error when a value is not an integer, repeated values disagree,
/// or the length exceeds [`MAX_BODY_BYTES`].
///
/// # Examples
///
/// ```ignore
/// let length = content_length(&headers)?;
/// ```
pub(super) fn content_length(headers: &[(String, String)]) -> Result<Option<u64>> {
    let mut found = None;
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("Content-Length") {
            continue;
        }
        let parsed = crate::connector::parse_digit_u64(value)
            .map_err(|_| anyhow::anyhow!("invalid Content-Length"))?;
        if parsed > MAX_BODY_BYTES {
            bail!("HTTP message body exceeds {MAX_BODY_BYTES} bytes");
        }
        if let Some(previous) = found
            && previous != parsed
        {
            bail!("conflicting Content-Length");
        }
        found = Some(parsed);
    }
    Ok(found)
}

/// Combined `Transfer-Encoding` coding for one message.
enum TransferCoding {
    None,
    Chunked,
}

/// Parse an HTTP chunk size that contains only ASCII hex digits.
///
/// # Parameters
///
/// * `value` - Chunk-size text without extensions.
///
/// # Returns
///
/// Returns the chunk payload length.
///
/// # Errors
///
/// Returns an error when `value` is empty, contains a non-hex digit such as
/// `+`, or does not fit in [`u64`].
///
/// # Examples
///
/// ```ignore
/// assert_eq!(parse_chunk_size("a")?, 10);
/// ```
pub(super) fn parse_chunk_size(value: &str) -> Result<u64> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("invalid HTTP chunk size");
    }
    u64::from_str_radix(value, 16).map_err(|_| anyhow::anyhow!("invalid HTTP chunk size"))
}

/// Collect `Transfer-Encoding` tokens and accept only a single `chunked`.
///
/// # Parameters
///
/// * `headers` - Header pairs to scan.
///
/// # Returns
///
/// Returns [`TransferCoding::None`] when the header is absent, or
/// [`TransferCoding::Chunked`] when the only coding is `chunked`.
///
/// # Errors
///
/// Returns an error when any other coding is present.
///
/// # Examples
///
/// ```ignore
/// let coding = transfer_coding(&headers)?;
/// ```
fn transfer_coding(headers: &[(String, String)]) -> Result<TransferCoding> {
    let mut tokens = Vec::new();
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("Transfer-Encoding") {
            continue;
        }
        for part in value.split(',') {
            let token = part.trim();
            if token.is_empty() {
                continue;
            }
            tokens.push(token);
        }
    }
    match tokens.as_slice() {
        [] => Ok(TransferCoding::None),
        [token] if token.eq_ignore_ascii_case("chunked") => Ok(TransferCoding::Chunked),
        _ => bail!("unsupported Transfer-Encoding"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_conflicting_content_length() {
        let headers = [
            ("Content-Length".to_owned(), "5".to_owned()),
            ("Content-Length".to_owned(), "6".to_owned()),
        ];
        let error = body_framing(&headers).expect_err("conflict");
        assert!(error.to_string().contains("conflicting Content-Length"));
    }

    #[test]
    fn accepts_identical_repeated_content_length() {
        let headers = [
            ("Content-Length".to_owned(), "5".to_owned()),
            ("Content-Length".to_owned(), "5".to_owned()),
        ];
        assert_eq!(
            body_framing(&headers).expect("same"),
            BodyFraming::Length(5)
        );
    }

    #[test]
    fn rejects_transfer_encoding_other_than_chunked() {
        let headers = [("Transfer-Encoding".to_owned(), "gzip".to_owned())];
        let error = body_framing(&headers).expect_err("gzip");
        assert!(error.to_string().contains("unsupported Transfer-Encoding"));
    }

    #[test]
    fn chunked_encoding_wins_over_content_length() {
        let headers = [
            ("Transfer-Encoding".to_owned(), "chunked".to_owned()),
            ("Content-Length".to_owned(), "5".to_owned()),
        ];
        assert_eq!(
            body_framing(&headers).expect("chunked"),
            BodyFraming::Chunked
        );
    }

    #[test]
    fn rejects_content_length_with_a_leading_plus() {
        let headers = [("Content-Length".to_owned(), "+5".to_owned())];
        let error = body_framing(&headers).expect_err("plus");
        assert!(error.to_string().contains("invalid Content-Length"));
    }

    #[test]
    fn rejects_chunk_size_with_a_leading_plus() {
        let error = parse_chunk_size("+1").expect_err("plus");
        assert!(error.to_string().contains("invalid HTTP chunk size"));
        assert_eq!(parse_chunk_size("a").expect("hex"), 10);
    }
}
