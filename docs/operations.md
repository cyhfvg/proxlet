# Operations

Last updated: 2026-12-22

## Listener limits

- `--max-connections <COUNT>` caps concurrent client tasks. The default is
  `1024`. A client accepted after the cap is closed and logged as
  `rejected`.
- `--idle-timeout <SECS>` closes an established tunnel after that many
  seconds with no relayed bytes. A partial write resets the deadline.
  Each direction copies independently, so a slow write does not pause
  reverse traffic. The same deadline also closes a stalled HTTP request
  or response body copy. The default `0` leaves tunnels and body copies
  unbounded.
- `--connect-timeout <SECS>` still bounds DNS, dials, and handshakes only.

## Shutdown

SIGINT, and SIGTERM on Unix, stop accepting new clients. In-flight
connections drain for up to `--connect-timeout` seconds. Remaining tasks
are then aborted. `kill <PID>` is enough for a normal stop.

## Daemon status files

The parent reads `proxlet-daemon-<pid>.status` from the temp directory and
deletes it after the child reports ready or fails. The child creates that
file exclusively with mode 0600 and refuses to follow a symlink.

## MCP

`proxlet --mcp` serves the tools in [mcp.md](mcp.md) on stdin/stdout and
does not open a listener.
