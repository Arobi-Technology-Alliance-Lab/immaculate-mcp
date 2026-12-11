# Immaculate MCP authentication test — transcript

**Endpoint:** `https://aura-genesis.org/api/v1/mcp` (Streamable HTTP)
**Also probed:** `https://mcp.aura-genesis.org` (the URL the public docs page
tells users to plug in: https://aura-genesis.org/immaculate/mcp/)
**Run:** 2026-12-11T14:01:12Z, executed on the owner's Windows workstation
(knightly) via the PowerShell twin `mcp-auth-test-knightly.ps1`; the bash
version `mcp-auth-test.sh` is the same test for Linux/macOS and was
syntax-checked (`bash -n`) but not executed in this run.
**Result: 11 passed, 0 failed.**
**Credentials:** no key was invented, searched for, extracted, or printed.
The one authenticated check used a tenant key already present in the
environment of the owner's own machine (`AROBI_TENANT_KEY`); its value was
never read into this transcript, and the record data it returned is redacted
below. Every other request carried no key at all.

## Verdict

**Public discovery, authenticated execution — auth enforced.**

- `initialize` and `tools/list` succeed without a key. Anyone can learn the
  server's name, version, and tool list. That is discovery, not access.
- **Every** `tools/call` without a key — all six tools, read-only and
  write-capable alike — is rejected with JSON-RPC error `-32001` before any
  tool logic runs. No tool executed, nothing was read or written.
- With a valid tenant key, a read-only `tools/call` succeeds.

This reproduces and extends the 2026-12-05 test
(`~/workspace/bounty/coverage-watch-2026-12-05/MCP-AUTH-REPORT.md`), which
checked the two read-only tools. This run checks all six. Write-capable
tools were called with deliberately empty arguments, so even a hypothetical
auth bypass could not have written anything: argument validation would have
refused the call.

## Requests and responses

All requests: `POST`, `Content-Type: application/json`,
`Accept: application/json, text/event-stream`.

### 1. `initialize`, no key — HTTP 200 (public discovery)

Request:

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"coverage-watch-auth-test","version":"1.0.0"}}}
```

Response:

```json
{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{"listChanged":false}},"serverInfo":{"name":"arobi-immaculate","title":"Arobi Immaculate (governance spine)","version":"1.4.0"},"instructions":"Arobi governance spine (Immaculate MCP). Send your tenant API key as X-Arobi-Tenant-Key, or as Authorization: Bearer, on every request; calls are metered like the REST API. Seal authority with arobi_route_grant, then decide each action with arobi_authorize, and end a grant early with arobi_revoke_grant. Pick a model with arobi_classify_and_route; check sealed records with arobi_verify_chain, which only reads. Docs: https://aura-genesis.org/immaculate/mcp/"}}
```

### 2. `notifications/initialized`, no key — HTTP 202, empty body

### 3. `tools/list`, no key — HTTP 200, six tools (public discovery)

Tools returned, with the annotations the server itself declares:

| Tool | `readOnlyHint` | `destructiveHint` | Writes |
|---|---|---|---|
| `arobi_authorize` | false | false | Seals an `AUTHORIZATION` record |
| `arobi_route_grant` | false | false | Seals a `ROUTE_GRANT` record |
| `arobi_revoke_grant` | false | **true** | Seals a `ROUTE_REVOKE` record |
| `arobi_classify_and_route` | false | false | Writes the routing decision to the ledger by default (`record: false` previews without writing) |
| `arobi_verify_chain` | **true** | false | Nothing — "it writes nothing" |
| `arobi_list_records` | **true** | false | Nothing — lists digests/kinds only |

Full `tools/list` body: 16,785 bytes, SHA-256
`11c756cacf8e93375843cac08609f0be3961a429a6654b1a3de461c85da201d7`
(in the redacted raw output, `knightly-run-output.redacted.txt`).

Note on counting "write tools": three tools seal signed, hash-chained
authority records (`arobi_route_grant`, `arobi_authorize`,
`arobi_revoke_grant`). A fourth, `arobi_classify_and_route`, also writes by
default (its decision goes to the ledger unless `record: false`). Only
`arobi_verify_chain` and `arobi_list_records` are read-only. Any summary
that says "3 write tools" is counting only the authority-sealing three and
should say so.

### 4–9. `tools/call` for every tool, no key — all rejected, `-32001`

Each of these returned HTTP 200 with the identical JSON-RPC error below
(transport succeeded, application layer refused — normal MCP behaviour, and
the reason a scanner that only checks the handshake can mislabel the
endpoint "answering without a key"):

| Tool called (no key) | Arguments | Result |
|---|---|---|
| `arobi_list_records` | `{"limit":1}` | `-32001` |
| `arobi_verify_chain` | `{"records":[]}` | `-32001` |
| `arobi_authorize` | `{}` (deliberately invalid) | `-32001` |
| `arobi_route_grant` | `{}` (deliberately invalid) | `-32001` |
| `arobi_revoke_grant` | `{}` (deliberately invalid) | `-32001` |
| `arobi_classify_and_route` | `{}` (deliberately invalid) | `-32001` |

Exact error body (identical for all six, `id` varies):

```json
{"jsonrpc":"2.0","id":10,"error":{"code":-32001,"message":"A tenant API key is required to call Arobi tools.","data":{"header":"X-Arobi-Tenant-Key","alternative":"Authorization: Bearer <your key>","how":"Make one in Ullumii Cloud under Connections (Other systems, Create custom connection), then add it to your MCP client. Setup for common clients: https://aura-genesis.org/immaculate/mcp/"}}}
```

The auth check fires before argument validation: the empty-argument calls
to write-capable tools got the auth error, not a validation error, and the
same held on 2026-12-05 for `arobi_verify_chain` with an empty `records`
array (which would otherwise fail `minItems: 1`).

### 10. `initialize` at `https://mcp.aura-genesis.org`, no key — HTTP 200

Same `serverInfo` (`arobi-immaculate`, version `1.4.0`) as the registry
endpoint. The docs-page URL and the registry URL reach the same server.

### 11. `tools/call arobi_list_records`, authenticated — HTTP 200, success

Header sent: `X-Arobi-Tenant-Key: <redacted>` (value from the environment
of the owner's machine; never printed). Arguments: `{"limit":1}`.
Response shape (record data redacted):

```json
{"jsonrpc":"2.0","id":30,"result":{"content":[{"type":"text","text":"{\n  \"ok\": true,\n  \"order\": \"newest_first\",\n  \"records\": [ { \"record_id\": \"<redacted>\", \"kind\": \"<redacted>\", \"digest\": \"<redacted>\", \"sealed_at\": \"<redacted>\", \"block_height\": 0 } ],\n  \"next_cursor\": \"<redacted>\"\n}"}],"structuredContent":{"ok":true,"order":"newest_first","records":["<one record, redacted>"]}}}
```

A valid key works; a missing key does not. The gate is real in both
directions. (One metered call was consumed against the owner's key.)

## What this does not prove

- **Invalid-key behaviour** was not tested (no fake key was invented for
  this run). Missing-key rejection is proven; wrong-key rejection is a
  one-line follow-up for whoever holds a key they can afford to mistype.
- **Per-tool authorization** beyond authentication (e.g. one tenant touching
  another tenant's grant) is out of scope here; the tool descriptions state
  grants must belong to the key's tenant, but that was not probed.
- The bash script was syntax-checked only in this run; the executed code
  was its PowerShell twin on knightly. The request set is identical.

## Reproduce it

```bash
bash mcp-auth-test.sh                                  # no key needed
AROBI_TENANT_KEY=<your key> bash mcp-auth-test.sh      # adds check 11
```

Windows: `powershell -ExecutionPolicy Bypass -File mcp-auth-test-knightly.ps1`
(same optional environment variable). Expected: `11 passed, 0 failed` with a
key set, `10 passed, 0 failed` plus one SKIP without.

## Evidence

| File | SHA-256 |
|---|---|
| `knightly-run-output.redacted.txt` (raw run output, record data redacted) | `f1c46aebb919ef92d11bc4df5878e6db3d2c542b4f7c61aff02e8ee35a692fa3` |
| `tools/list` response body within it | `11c756cacf8e93375843cac08609f0be3961a429a6654b1a3de461c85da201d7` |

Prior run: 2026-12-05, `MCP-AUTH-REPORT.md` in
`~/workspace/bounty/coverage-watch-2026-12-05/` — same verdict on the two
read-only tools; this run extends it to all six tools plus the
authenticated positive check.
