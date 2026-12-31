# MCP interface

Last updated: 2026-12-31

Start the stdio server with:

```bash
proxlet --mcp
```

The transport is JSON-RPC 2.0 with `Content-Length` framing. A header line
longer than 8 KiB or a body larger than 1 MiB is rejected. `Content-Length`
must be ASCII digits; a leading `+` is rejected.

## Tools

| Tool | Purpose |
| --- | --- |
| `proxlet_version` | Return the crate version |
| `proxlet_describe` | List listener options, including `--max-connections`, `--idle-timeout`, and `--mcp` |
| `proxlet_validate` | Parse a CLI argument list and check secret sources without starting a listener. `--user` without a password source, and `--type https` without TLS files, are rejected. The result omits secret values |

`proxlet_validate` takes `{ "args": ["--type", "mixed", "--max-connections", "8"] }`.
