//! Model Context Protocol stdio server for proxlet.
//!
//! `--mcp` speaks JSON-RPC 2.0 with Content-Length framing on stdin/stdout.
//! Tools report the crate version, describe listener options, and validate a
//! CLI argument list without starting a proxy. Validation also checks secret
//! sources and HTTPS listener files.

use std::io::{self, BufRead, Write};

use anyhow::{Context, Result};
use clap::Parser;
use serde_json::{Value, json};

use crate::cli::Cli;

const PROTOCOL_VERSION: &str = "2024-11-05";
/// Largest accepted MCP header line, including the trailing newline.
const MAX_MCP_HEADER_LINE: usize = 8 * 1024;
/// Largest accepted MCP JSON body.
const MAX_MCP_FRAME: usize = 1024 * 1024;

/// Serve MCP requests on stdin/stdout until EOF.
///
/// # Parameters
///
/// This function takes no parameters.
///
/// # Returns
///
/// Returns `Ok(())` after stdin closes.
///
/// # Errors
///
/// Returns an error when a frame cannot be read or a response cannot be
/// written.
///
/// # Examples
///
/// ```ignore
/// proxlet::mcp::serve_stdio()?;
/// ```
pub fn serve_stdio() -> Result<()> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    let mut reader = stdin.lock();
    while let Some(message) = read_frame(&mut reader)? {
        if let Some(response) = handle_message(&message) {
            write_frame(&mut stdout, &response)?;
        }
    }
    Ok(())
}

/// Read one Content-Length framed JSON-RPC message.
///
/// # Parameters
///
/// * `reader` - Buffered stdin.
///
/// # Returns
///
/// Returns the parsed JSON value, or `None` at EOF.
///
/// # Errors
///
/// Returns an error when a header line or body exceeds the MCP size limits,
/// the header is malformed, or the body is not JSON.
fn read_frame(reader: &mut impl BufRead) -> Result<Option<Value>> {
    let mut content_length = None;
    loop {
        let Some(line) = read_header_line(reader)? else {
            return Ok(None);
        };
        let line = line.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            break;
        }
        if let Some(value) = line
            .split_once(':')
            .filter(|(name, _)| name.eq_ignore_ascii_case("Content-Length"))
            .map(|(_, value)| value.trim())
        {
            content_length = Some(
                crate::connector::parse_digit_u64(value)
                    .ok()
                    .and_then(|length| usize::try_from(length).ok())
                    .context("invalid MCP Content-Length")?,
            );
        }
    }
    let length =
        content_length.ok_or_else(|| anyhow::anyhow!("MCP frame is missing Content-Length"))?;
    if length > MAX_MCP_FRAME {
        anyhow::bail!("MCP frame exceeds {MAX_MCP_FRAME} bytes");
    }
    let mut body = vec![0_u8; length];
    reader.read_exact(&mut body)?;
    Ok(Some(serde_json::from_slice(&body)?))
}

/// Read one MCP header line without buffering past the line limit.
///
/// # Parameters
///
/// * `reader` - Buffered stdin.
///
/// # Returns
///
/// Returns the line including its trailing newline, or `None` at EOF before
/// any byte of a new line.
///
/// # Errors
///
/// Returns an error when the line exceeds [`MAX_MCP_HEADER_LINE`], the stream
/// ends mid-line, the bytes are not UTF-8, or I/O fails.
///
/// # Examples
///
/// ```ignore
/// let line = read_header_line(&mut reader)?;
/// ```
fn read_header_line(reader: &mut impl BufRead) -> Result<Option<String>> {
    let mut line = Vec::new();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if line.is_empty() {
                return Ok(None);
            }
            anyhow::bail!("MCP header line ended early");
        }
        if let Some(offset) = available.iter().position(|byte| *byte == b'\n') {
            if line.len() + offset + 1 > MAX_MCP_HEADER_LINE {
                anyhow::bail!("MCP header line exceeds {MAX_MCP_HEADER_LINE} bytes");
            }
            line.extend_from_slice(&available[..=offset]);
            reader.consume(offset + 1);
            return Ok(Some(String::from_utf8(line)?));
        }
        if line.len() + available.len() > MAX_MCP_HEADER_LINE {
            anyhow::bail!("MCP header line exceeds {MAX_MCP_HEADER_LINE} bytes");
        }
        let count = available.len();
        line.extend_from_slice(available);
        reader.consume(count);
    }
}

/// Write one Content-Length framed JSON-RPC message.
///
/// # Parameters
///
/// * `writer` - Stdout writer.
/// * `message` - JSON-RPC object to send.
///
/// # Returns
///
/// Returns `Ok(())` after the frame is flushed.
///
/// # Errors
///
/// Returns an error when serialization or writing fails.
fn write_frame(writer: &mut impl Write, message: &Value) -> Result<()> {
    let body = serde_json::to_vec(message)?;
    write!(writer, "Content-Length: {}\r\n\r\n", body.len())?;
    writer.write_all(&body)?;
    writer.flush()?;
    Ok(())
}

/// Dispatch one JSON-RPC message.
///
/// # Parameters
///
/// * `message` - Parsed request or notification.
///
/// # Returns
///
/// Returns a response object, or `None` for notifications.
///
/// # Errors
///
/// This function does not return errors. Failures become JSON-RPC error
/// objects.
fn handle_message(message: &Value) -> Option<Value> {
    let method = message.get("method").and_then(Value::as_str).unwrap_or("");
    let id = message.get("id").cloned()?;
    let result = match method {
        "initialize" => Ok(json!({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "proxlet", "version": env!("CARGO_PKG_VERSION") }
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tool_list() })),
        "tools/call" => call_tool(message.get("params").unwrap_or(&Value::Null)),
        _ => Err(format!("unknown MCP method: {method}")),
    };
    Some(match result {
        Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
        Err(error) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32000, "message": error }
        }),
    })
}

/// Return the MCP tool descriptors.
///
/// # Parameters
///
/// This function takes no parameters.
///
/// # Returns
///
/// Returns the tool list advertised by `tools/list`.
///
/// # Errors
///
/// This function does not return errors.
fn tool_list() -> Vec<Value> {
    vec![
        json!({
            "name": "proxlet_version",
            "description": "Return the proxlet crate version.",
            "inputSchema": { "type": "object", "properties": {} }
        }),
        json!({
            "name": "proxlet_describe",
            "description": "Describe proxlet listener options, including connection limits and idle timeout.",
            "inputSchema": { "type": "object", "properties": {} }
        }),
        json!({
            "name": "proxlet_validate",
            "description": "Parse proxlet CLI arguments without starting a listener. Secret values are omitted from the result.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "args": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Argument list without the program name."
                    }
                },
                "required": ["args"]
            }
        }),
    ]
}

/// Run one MCP tool.
///
/// # Parameters
///
/// * `params` - `tools/call` params object.
///
/// # Returns
///
/// Returns an MCP tool result with a text payload.
///
/// # Errors
///
/// Returns an error string when the tool name or arguments are invalid.
fn call_tool(params: &Value) -> std::result::Result<Value, String> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| "tools/call is missing a name".to_owned())?;
    let arguments = params.get("arguments").cloned().unwrap_or(json!({}));
    let text = match name {
        "proxlet_version" => env!("CARGO_PKG_VERSION").to_owned(),
        "proxlet_describe" => describe_options(),
        "proxlet_validate" => validate_args(&arguments)?,
        other => return Err(format!("unknown tool: {other}")),
    };
    Ok(json!({
        "content": [{ "type": "text", "text": text }],
        "isError": false
    }))
}

/// Describe listener options for MCP clients.
///
/// # Parameters
///
/// This function takes no parameters.
///
/// # Returns
///
/// Returns a short option summary.
///
/// # Errors
///
/// This function does not return errors.
fn describe_options() -> String {
    [
        "proxlet options:",
        "--type http|https|socks5|socks5h|mixed|fakehttp",
        "--lhost --lport --allow-ip --user --auth --auth-file",
        "--proxy --proxy-file --proxy-ca --tls-cert --tls-key",
        "--aes-secret --aes-secret-file --max-frame-size",
        "--connect-timeout --max-connections --idle-timeout",
        "--daemon --log-file --pid-file --mcp",
    ]
    .join("\n")
}

/// Parse CLI arguments and return a secret-free summary.
///
/// # Parameters
///
/// * `arguments` - Tool arguments containing `args`.
///
/// # Returns
///
/// Returns a text summary of the parsed listener settings.
///
/// # Errors
///
/// Returns an error string when `args` is missing or clap rejects the list.
fn validate_args(arguments: &Value) -> std::result::Result<String, String> {
    let args = arguments
        .get("args")
        .and_then(Value::as_array)
        .ok_or_else(|| "proxlet_validate requires args".to_owned())?;
    let mut argv = vec!["proxlet".to_owned()];
    for arg in args {
        argv.push(
            arg.as_str()
                .ok_or_else(|| "args must be strings".to_owned())?
                .to_owned(),
        );
    }
    let cli = Cli::try_parse_from(&argv).map_err(|error| error.to_string())?;
    if cli.daemon {
        return Err("--daemon is not valid for proxlet_validate".to_owned());
    }
    if cli.proxy_type == crate::ProxyType::Https && cli.tls_cert.is_none() {
        return Err("--type https requires --tls-cert and --tls-key".to_owned());
    }
    cli.check_secret_sources()
        .map_err(|error| error.to_string())?;
    let password = cli.resolved_password().map_err(|error| error.to_string())?;
    match (cli.username.as_ref(), password.as_ref()) {
        (Some(_), None) => {
            return Err("--user requires --auth, --auth-file, or PROXLET_AUTH".to_owned());
        }
        (None, Some(_)) => return Err("a password source requires --user".to_owned()),
        _ => {}
    }
    let upstream = cli
        .resolved_upstream()
        .map_err(|error| error.to_string())?
        .is_some();
    Ok(format!(
        "type={} lhost={} lport={} connect_timeout={} max_connections={} idle_timeout={} auth={} upstream={} tls={}",
        cli.proxy_type,
        cli.lhost,
        cli.lport,
        cli.connect_timeout,
        cli.max_connections,
        cli.idle_timeout,
        cli.username.is_some() && password.is_some(),
        upstream,
        cli.tls_cert.is_some()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initialize_reports_the_crate_version() {
        let response = handle_message(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {}
        }))
        .expect("response");
        assert_eq!(
            response["result"]["serverInfo"]["version"],
            env!("CARGO_PKG_VERSION")
        );
    }

    #[test]
    fn validate_omits_secret_values() {
        let text = validate_args(&json!({
            "args": ["--user", "alice", "--auth", "s3cret-mcp", "--max-connections", "8"]
        }))
        .expect("valid");
        assert!(text.contains("max_connections=8"), "{text}");
        assert!(text.contains("auth=true"), "{text}");
        assert!(!text.contains("s3cret-mcp"), "{text}");
        assert!(!text.contains("alice"), "{text}");
    }

    #[test]
    fn validate_rejects_user_without_a_password_source() {
        let error = validate_args(&json!({ "args": ["--user", "alice"] })).expect_err("auth");
        assert!(
            error.contains("--user requires --auth, --auth-file, or PROXLET_AUTH"),
            "{error}"
        );
    }

    #[test]
    fn validate_rejects_https_without_tls_files() {
        let error = validate_args(&json!({ "args": ["--type", "https"] })).expect_err("tls");
        assert!(
            error.contains("--type https requires --tls-cert and --tls-key"),
            "{error}"
        );
    }

    #[test]
    fn tools_list_includes_the_three_proxlet_tools() {
        let tools = tool_list();
        let names: Vec<_> = tools
            .iter()
            .filter_map(|tool| tool.get("name").and_then(Value::as_str))
            .collect();
        assert_eq!(
            names,
            ["proxlet_version", "proxlet_describe", "proxlet_validate"]
        );
    }

    #[test]
    fn rejects_content_length_with_a_leading_plus() {
        let input = b"Content-Length: +2\r\n\r\n{}";
        let mut reader = std::io::Cursor::new(&input[..]);
        let error = read_frame(&mut reader).expect_err("plus");
        assert!(
            error.to_string().contains("invalid MCP Content-Length"),
            "{error}"
        );
    }

    #[test]
    fn oversized_content_length_is_rejected_before_allocation() {
        let input = b"Content-Length: 1099511627776\r\n\r\n";
        let mut reader = std::io::Cursor::new(&input[..]);
        let error = read_frame(&mut reader).expect_err("huge frame");
        assert!(error.to_string().contains("MCP frame exceeds"), "{error}");
    }

    #[test]
    fn oversized_header_line_is_rejected_before_the_newline() {
        let mut input = vec![b'A'; MAX_MCP_HEADER_LINE + 1];
        let mut reader = std::io::Cursor::new(&input[..]);
        let error = read_frame(&mut reader).expect_err("huge header");
        assert!(
            error.to_string().contains("MCP header line exceeds"),
            "{error}"
        );
        input.push(b'\n');
        let mut reader = std::io::Cursor::new(&input[..]);
        let error = read_frame(&mut reader).expect_err("huge header line");
        assert!(
            error.to_string().contains("MCP header line exceeds"),
            "{error}"
        );
    }
}
