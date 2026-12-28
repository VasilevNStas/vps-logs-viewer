# Protocol (implemented subset v0.1)

Line-delimited JSON-RPC 2.0 messages over stdio (stdin/stdout) between the Qt UI and `vpslv-core rpc`. No network listener is used. Each message is one JSON object per line; stdout contains only protocol messages, diagnostics go to stderr.

Implementation: `core/internal/rpc`. Future methods and JSON Schemas will be added here as they land.

## Transport lifecycle

The UI spawns `vpslv-core rpc` via `QProcess`, sends a `handshake` request, then starts scans with `scan.start`. Scans run asynchronously; the core sends `scan.progress` and then `scan.finished` (or `scan.failed`) notifications carrying the `scan_id`.

Server profiles and snapshots are persisted in local SQLite (only SSH aliases/references, never keys or passwords). Default path: `vps-logs-viewer/vpslv.db` in the OS user config directory; override with `VPSLV_DB` (e.g. `:memory:` for ephemeral runs). The DB file is created with user-only permissions.

On stdin EOF or cancellation the core cancels in-flight scans and waits for their goroutines before exiting.

## Methods

| Method | Params | Result |
| --- | --- | --- |
| `handshake` | `{protocol, client, client_version}` | `{protocol, core_version, schema_version, capabilities, methods}` |
| `version` | — | `{core_version, protocol, schema_version}` |
| `rules.list` | — | `{rules: [rule metadata...]}` |
| `server.list` | — | `{servers: [{id, name, alias}...]}` |
| `server.add` | `{name?, alias}` | `{id, name, alias}` (upsert by alias) |
| `server.remove` | `{id}` | `{removed: true}` |
| `scan.start` | `{server_id \| target, redact?, timeout?}` | `{scan_id, status: "running"}` |
| `scan.cancel` | `{scan_id}` | `{scan_id, status: "cancelling"}` |
| `snapshot.list` | `{server?, server_id?, limit?}` | `{snapshots: [{id, server, collected_at, status, partial, duration_ms, findings_count}...]}` |
| `snapshot.get` | `{snapshot_id}` | `{snapshot}` |
| `finding.list` | `{snapshot_id, severity?, rule_id?}` | `{findings, summary}` |
| `diff.get` | `{base_snapshot_id, new_snapshot_id}` | `{diff: {base_snapshot_id, new_snapshot_id, server, base_partial, new_partial, status, findings, facts, warnings?}}` |

Notes:

- `handshake.protocol` must be `"0.1"`; capabilities include `scan`, `redaction`, `persistence`, `diff` and `llm: false`.
- `server.add` validates `alias` like the CLI target, defaults `name` to `alias`, and updates `name` if the alias already exists.
- `scan.start` resolves `server_id` to the profile alias; legacy `target` is still accepted when `server_id` is absent. `timeout` is a Go duration string such as `"10s"` (default `10s`).
- `scan.start.redact` redacts IPv4 addresses and SSH keys before the snapshot is stored and returned.
- Only one active scan per target is allowed at a time (`-32020`).
- `snapshot.list` returns newest first; `limit` defaults to 20 (max 100). `server` filters by alias; `server_id` resolves the profile first.
- `snapshot_id` collisions get a numeric suffix (`-2`, etc.); each stored snapshot stays retrievable.
- `diff.get` compares two snapshots of the same server; different servers return `-32011`. `status` is `{base, new, changed}`; `findings` has `{added, removed, changed}` (changed entries contain `old`/`new` findings); `facts` entries are `{category, change, name, old?, new?, note?}` with `change` one of `added`, `removed`, `changed`, `unknown`. If a snapshot is partial (`partial: true`), facts depending on an unavailable probe are reported as `unknown` instead of false removals, and affected finding removals are skipped with a warning in `warnings`.

## Notifications (core -> UI)

```json
{"jsonrpc":"2.0","method":"scan.progress","params":{"scan_id":"scan-1","probe":"users","status":"done","done":3,"total":12,"percent":25}}
{"jsonrpc":"2.0","method":"scan.finished","params":{"scan_id":"scan-1","snapshot_id":"20261228T000000Z","summary":{"status":"attention","counts":{"critical":0,"high":0,"medium":1,"low":1,"info":0},"events":0}}}
{"jsonrpc":"2.0","method":"scan.failed","params":{"scan_id":"scan-1","error":{"code":-32001,"message":"..."}}}
```

## Error codes

| Code | Meaning |
| --- | --- |
| `-32700` | Parse error |
| `-32600` | Invalid request (batch requests are not supported) |
| `-32601` | Method not found |
| `-32602` | Invalid params shape |
| `-32603` | Internal error |
| `-32000` | SSH unreachable / timeout |
| `-32001` | SSH authentication failed |
| `-32002` | Host key mismatch / verification failed |
| `-32010` | Server profile not found |
| `-32011` | Validation error (target, timeout, severity, required field) |
| `-32012` | Snapshot not found |
| `-32013` | Scan not found |
| `-32020` | Scan already running for target |
| `-32021` | Scan cancelled |

## Example

```sh
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"handshake","params":{"protocol":"0.1","client":"cli","client_version":"0.1"}}' \
  '{"jsonrpc":"2.0","id":2,"method":"scan.start","params":{"target":"my-vps","redact":true}}' \
| vpslv-core rpc
```

Keep stdin open while waiting for scan notifications; closing stdin cancels active scans.
