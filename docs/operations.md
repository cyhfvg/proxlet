# Operations

Last updated: 2026-12-31

## Listener limits

- `--max-connections <COUNT>` caps concurrent client tasks. The default is
  `1024`. A client accepted after the cap is closed and logged as
  `rejected`.
- `--idle-timeout <SECS>` closes an established tunnel after that many
  seconds with no relayed bytes. A partial write resets the deadline.
  Each direction copies independently, so a slow write does not pause
  reverse traffic. The same deadline also closes a stalled HTTP request
  or response body copy. A partial body read or write resets that
  deadline. The default `0` leaves tunnels and body copies unbounded.
- `--connect-timeout <SECS>` still bounds DNS, dials, and handshakes only.
- An HTTP/1.1 client that sends `Expect: 100-continue` receives
  `100 Continue` before the proxy reads the request body.
- Conflicting `Content-Length` values and a `Transfer-Encoding` other
  than `chunked` are rejected with 400 before dialing. A
  `Content-Length` or chunk size with a leading `+` is also rejected.
- `--lhost` accepts an IPv6 address with or without brackets. HTTP
  absolute-form requests and `--proxy` URLs can name an IPv6 host.
- An origin 1xx, 204, or 205 response is forwarded without a body.
  The proxy does not wait for the origin to close, and it omits
  `Content-Length` and `Transfer-Encoding` on those statuses.

## Shutdown

SIGINT, and SIGTERM on Unix, stop accepting new clients. In-flight
connections drain for up to `--connect-timeout` seconds. Remaining tasks
are then aborted. `kill <PID>` is enough for a normal stop.

## Daemon log and pid files

`--log-file` and `--pid-file` open a regular file and refuse a symlink or
another non-regular path. The parent does not follow those links.

## Daemon status files

The parent creates a private mode 0700 directory in the temp directory and
passes the status file path to the child. The child creates that file
exclusively with mode 0600 and refuses to follow a symlink. The parent
accepts only a regular file owned by the same user, then deletes the file
and directory after the child reports ready or fails. A failed start also
removes that directory if spawn returns before the child is ready.

## MCP

`proxlet --mcp` serves the tools in [mcp.md](mcp.md) on stdin/stdout and
does not open a listener.
