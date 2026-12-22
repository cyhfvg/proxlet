//! MCP stdio smoke coverage for `--mcp`.

use std::io::{Read, Write};
use std::process::{Command, Stdio};

fn frame(body: &str) -> Vec<u8> {
    format!("Content-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
}

#[test]
fn mcp_initialize_and_version_tool_report_the_crate_version() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_proxlet"))
        .arg("--mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp");
    {
        let stdin = child.stdin.as_mut().expect("stdin");
        stdin
            .write_all(&frame(
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
            ))
            .expect("initialize");
        stdin
            .write_all(&frame(
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"proxlet_version","arguments":{}}}"#,
            ))
            .expect("version");
    }
    drop(child.stdin.take());
    let output = child.wait_with_output().expect("mcp output");
    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains(env!("CARGO_PKG_VERSION")), "{stdout}");
    assert!(stdout.contains("proxlet"), "{stdout}");
}

#[test]
fn version_flag_prints_the_crate_version() {
    let output = Command::new(env!("CARGO_BIN_EXE_proxlet"))
        .arg("--version")
        .output()
        .expect("version");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains(env!("CARGO_PKG_VERSION")), "{stdout}");
}

#[test]
fn oversized_mcp_content_length_fails_without_aborting() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_proxlet"))
        .arg("--mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(b"Content-Length: 1099511627776\r\n\r\n")
        .expect("huge frame");
    drop(child.stdin.take());
    let output = child.wait_with_output().expect("mcp output");
    assert!(!output.status.success(), "oversized MCP frame must fail");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("MCP frame exceeds"), "{stderr}");
    assert!(
        !stderr.contains("memory allocation"),
        "oversized frame must not allocate: {stderr}"
    );
}

#[test]
fn oversized_mcp_header_without_newline_fails_without_aborting() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_proxlet"))
        .arg("--mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(&vec![b'A'; 8 * 1024 + 1])
        .expect("huge header");
    drop(child.stdin.take());
    let output = child.wait_with_output().expect("mcp output");
    assert!(!output.status.success(), "oversized MCP header must fail");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("MCP header line exceeds"), "{stderr}");
}

#[test]
fn mcp_frame_reader_needs_content_length() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_proxlet"))
        .arg("--mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(b"not-a-frame\r\n\r\n")
        .expect("bad frame");
    drop(child.stdin.take());
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .expect("stderr")
        .read_to_string(&mut stderr)
        .ok();
    let status = child.wait().expect("wait");
    assert!(!status.success(), "malformed MCP input must fail");
}
