# Security notes

Last updated: 2026-12-31

## Listener exposure

Bind a public address only with authentication or `--allow-ip`. A
non-loopback listener without either control prints a startup warning.

`--max-connections` limits how many clients can occupy tasks and sockets
at once.

## Secrets

Prefer `--auth-file`, `--aes-secret-file`, `--proxy-file`, or the matching
environment variables. Flag values remain visible in process arguments.

On Unix, secret files must not be group- or world-readable. A TLS private
key with those bits set still loads, and startup warns.

## fakehttp

Encrypted fakehttp is protocol v3. Both ends must run this version.

- Key material is derived with HKDF-SHA256 from the secret, client nonce,
  and server salt.
- The listener remembers client nonces in two generations of 4096 entries
  so a captured handshake cannot be replayed immediately after the first
  window fills.
- A listener or upstream with no secret still starts and warns that the
  tunnel is plaintext.

## SSH upstream

SSH host keys are accepted without a `known_hosts` check. Use this only
on networks where that trust decision is acceptable.

## HTTP forwarding

Absolute-form schemes are matched without regard to ASCII case.
A method, request-target, version, header name, or header value that
contains a control character is rejected with 400. A horizontal tab in a
header value is allowed. An origin response that contains a control
character other than a horizontal tab in the reason phrase or a header
value is not forwarded.
`Content-Length` and chunked bodies are capped at 64 MiB, one chunk
is capped at 1 MiB, and chunked trailers are capped at 64 KiB.
Conflicting `Content-Length` values, an invalid `Content-Length`, and a
`Transfer-Encoding` other than `chunked` are rejected with 400 before
the origin is dialed. `Content-Length` and chunk sizes must be ASCII
digits; a leading `+` is invalid. Status codes must be three digits.
Identical repeated `Content-Length` values are forwarded once. An origin
that closes without a response, or that sends invalid response framing,
yields 502 when the client has not yet received a final status.
When `--idle-timeout` is set, a stalled body copy is closed.
An HTTP/1.1 request with `Expect: 100-continue` receives `100 Continue`
before the body is read. Any other `Expect` value is rejected with 417
before the origin is dialed. Origin `100`, `102`, and `103` responses
are skipped, up to 8 interim responses. `101 Switching Protocols` is
forwarded as the final response. A 1xx, 204, or 205 response is treated
as having no body, so the proxy does not wait for origin close or for
`Content-Length` bytes. `Content-Length` and `Transfer-Encoding` are
omitted from those forwarded responses. 304 may still carry
`Content-Length`. A bodyless response, including `HEAD`, does not keep
`Transfer-Encoding`.

## Daemon log and pid files

`--log-file` and `--pid-file` refuse a symlink or another non-regular
path. The parent does not follow those links.

## Daemon status files

The parent creates a private mode 0700 directory in the temp directory
and passes the status path to the child. The child writes that file with
exclusive create and mode 0600. A symlink, a file owned by another user,
or a group-readable file is refused. The parent removes that directory
when daemon startup returns, including when setup fails after the
directory is created.

## MCP

`--mcp` rejects a header line longer than 8 KiB and a body larger than
1 MiB before allocating the frame.
