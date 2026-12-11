# Install Immaculate MCP

Immaculate MCP is Arobi's hosted governance server for AI agents. Before an
important action, your agent asks Immaculate and gets back **GRANTED**,
**DENIED**, or **ESCALATED** with the reason, sealed into a record you can
check later. It also picks the cheapest model that can do each job.

- **Server URL:** `https://mcp.aura-genesis.org` (Streamable HTTP).
  The same server also answers at `https://aura-genesis.org/api/v1/mcp`,
  which is the URL in the Official MCP Registry entry
  (`io.github.Arobi-Technology-Alliance-Lab/immaculate`). Use either; the
  examples below use the shorter one.
- **Version:** 1.4.0 · **Tools:** 6 · **Free to start:** a free key
  includes 110 calls; each tool call is metered like the Arobi REST API.
- **Licence:** Arobi Proprietary License. Immaculate MCP — the hosted
  service and the local engine in this repository — is proprietary to
  Arobi Technology Alliance, Inc. It is not open source; see `LICENSE`.

## Discovery is public, execution needs your key

This distinction matters, and some directories get it wrong:

- **Without a key**, the server answers the MCP discovery handshake:
  `initialize` (its name and version) and `tools/list` (the six tool names
  and descriptions). That is all. It is how MCP clients and directories
  learn what a server offers.
- **Calling any tool requires your tenant key**, sent as the
  `X-Arobi-Tenant-Key` header (or `Authorization: Bearer <your key>`).
  Without it, every `tools/call` is rejected with JSON-RPC error `-32001`:
  *"A tenant API key is required to call Arobi tools."* No tool runs,
  nothing is read, nothing is written.

So a config that contains only the URL will *connect* and list tools, then
fail on the first real call. Every example below includes the key header —
do not drop it. This behaviour is verified by a reproducible test
(`AUTH-TEST-TRANSCRIPT.md`, 2026-12-11: all six tools rejected without a
key, a read-only call succeeding with one).

## 1. Get your key

1. Sign up free or sign in at https://aura-genesis.org/immaculate/mcp/
2. In Ullumii Cloud, open **Connections**. Under **Other systems**, enter
   *Immaculate MCP* as what you are connecting, say what you want checked
   (for example, "my agents' important actions"), and choose **Create
   custom connection**. Already made one there? Use that key.
3. Copy the key once — Ullumii shows it only at that moment. Keep it out of
   git. Where a client supports it, the examples below read the key from
   the `AROBI_TENANT_KEY` environment variable so it never sits in a file.

## 2. Add the server to your client

Tested status is stated per client. "Syntax-checked" means the exact
snippet below was machine-validated (JSON/TOML) and the endpoint's
discovery + auth behaviour was verified live on 2026-12-11, but that
client itself was not run in this pass.

### Claude Code — tested

```bash
export AROBI_TENANT_KEY=<your key>
claude mcp add --transport http immaculate https://mcp.aura-genesis.org \
  --header "X-Arobi-Tenant-Key: $AROBI_TENANT_KEY"
```

This is the command on the public docs page; the same header form was
verified connected in Arobi's own Claude Code setup (2026-12-01).

### Cursor — syntax-checked, client untested in this pass

`~/.cursor/mcp.json` (your user settings, outside any repository):

```json
{
  "mcpServers": {
    "immaculate": {
      "url": "https://mcp.aura-genesis.org",
      "headers": { "X-Arobi-Tenant-Key": "${env:AROBI_TENANT_KEY}" }
    }
  }
}
```

Cursor expands `${env:NAME}` in `headers`. If your build does not, paste
the key itself as the value — and keep that file out of git.

### VS Code — syntax-checked, client untested in this pass

`.vscode/mcp.json` in your workspace. VS Code asks for the key and does
not store it in the file. Note the top-level key is `servers`, not
`mcpServers`:

```json
{
  "inputs": [
    { "type": "promptString", "id": "arobi-tenant-key",
      "description": "Arobi tenant key", "password": true }
  ],
  "servers": {
    "immaculate": {
      "type": "http",
      "url": "https://mcp.aura-genesis.org",
      "headers": { "X-Arobi-Tenant-Key": "${input:arobi-tenant-key}" }
    }
  }
}
```

### Claude Desktop — syntax-checked, client untested in this pass

Claude Desktop starts local servers, so reach the hosted one through the
`mcp-remote` bridge (needs Node.js). Add to `claude_desktop_config.json`
(Settings → Developer → Edit Config). Note: no spaces around the colon in
the `--header` argument — some clients mangle spaces inside `args`:

```json
{
  "mcpServers": {
    "immaculate": {
      "command": "npx",
      "args": ["-y", "mcp-remote", "https://mcp.aura-genesis.org",
               "--header", "X-Arobi-Tenant-Key:${AROBI_TENANT_KEY}"],
      "env": { "AROBI_TENANT_KEY": "your-key" }
    }
  }
}
```

Replace `your-key` with your key, then restart Claude Desktop. If your
Claude account offers custom connectors (Settings → Connectors → Add
custom connector), you can instead add the URL directly and put
`X-Arobi-Tenant-Key` in the request-headers section — untested here;
availability varies by plan.

### ChatGPT — untested; availability varies

ChatGPT custom MCP connectors require Developer mode (Settings → Apps →
Advanced settings → Developer mode, then create a custom MCP connector;
exact labels vary by plan and version). Where the form offers API-key /
custom-header authentication, use:

- **MCP server URL:** `https://mcp.aura-genesis.org`
- **Header name:** `X-Arobi-Tenant-Key`
- **Header value:** your key

If your ChatGPT surface offers only OAuth sign-in with no header field,
it cannot send a tenant key today — use Codex or another client below
instead. Never put your key in the URL query string.

### Windsurf — syntax-checked, client untested in this pass

`~/.codeium/windsurf/mcp_config.json`. Windsurf's remote-server field is
`serverUrl`, not `url` — a config copied from Cursor silently fails:

```json
{
  "mcpServers": {
    "immaculate": {
      "serverUrl": "https://mcp.aura-genesis.org",
      "headers": { "X-Arobi-Tenant-Key": "${env:AROBI_TENANT_KEY}" }
    }
  }
}
```

Save, then Refresh in Cascade's MCP panel. Older Windsurf builds that
only speak stdio can use the `mcp-remote` bridge form shown for Claude
Desktop.

### Gemini CLI — syntax-checked, client untested in this pass

`~/.gemini/settings.json` (or `.gemini/settings.json` for one project).
The field is `httpUrl` — plain `url` selects the older SSE transport:

```json
{
  "mcpServers": {
    "immaculate": {
      "httpUrl": "https://mcp.aura-genesis.org",
      "headers": { "X-Arobi-Tenant-Key": "$AROBI_TENANT_KEY" }
    }
  }
}
```

Set `AROBI_TENANT_KEY` in your environment (or `~/.gemini/.env`), restart
Gemini CLI, and check `/mcp list`. Equivalent one-liner:
`gemini mcp add --transport http immaculate https://mcp.aura-genesis.org -H "X-Arobi-Tenant-Key: $AROBI_TENANT_KEY"`
— note that form saves the key into the settings file as plain text.

### Codex — syntax-checked, client untested in this pass

`~/.codex/config.toml`. Codex speaks Streamable HTTP natively; the server
accepts `Authorization: Bearer`, so the key can stay in your environment:

```toml
[mcp_servers.immaculate]
url = "https://mcp.aura-genesis.org"
bearer_token_env_var = "AROBI_TENANT_KEY"
```

Or send the named header instead, also from the environment:

```toml
[mcp_servers.immaculate]
url = "https://mcp.aura-genesis.org"
env_http_headers = { "X-Arobi-Tenant-Key" = "AROBI_TENANT_KEY" }
```

There is no `type` field (a `url` means Streamable HTTP), and the static
header field is `http_headers`, not `headers`. Older Codex builds without
native HTTP support can use the `mcp-remote` bridge form.

### gnosh — tested by Arobi (2026-11-21)

```bash
export AROBI_TENANT_KEY=<your key>
echo '{"type": "http", "url": "https://mcp.aura-genesis.org", "headers": {"X-Arobi-Tenant-Key": "${AROBI_TENANT_KEY}"}}' \
  | gnosh mcp add-json -s user immaculate -
gnosh mcp list
```

The single quotes keep `${AROBI_TENANT_KEY}` literal; gnosh fills it in
from your environment each time it connects, so the key stays out of its
config file.

### Anything else that speaks MCP Streamable HTTP

```text
URL     https://mcp.aura-genesis.org   (Streamable HTTP)
Header  X-Arobi-Tenant-Key: <your key>
   or   Authorization: Bearer <your key>
```

Generic JSON shape (field names vary by client — see the per-client
quirks above: Cursor `url`, Windsurf `serverUrl`, Gemini CLI `httpUrl`,
VS Code `servers` + `type: "http"`):

```json
{
  "mcpServers": {
    "immaculate": {
      "url": "https://aura-genesis.org/api/v1/mcp",
      "headers": { "X-Arobi-Tenant-Key": "<your-arobi-tenant-key>" }
    }
  }
}
```

## 3. Check the line is live

No key needed for discovery — the server answers with its name, version,
the header it expects, and its six tools:

```bash
curl -s -X POST https://mcp.aura-genesis.org \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"install-check","version":"1.0.0"}}}'
```

Expect `"name":"arobi-immaculate"` and `"version":"1.4.0"`. Then, in your
client, confirm the six tools are listed, and make one read-only call
(`arobi_list_records` with `limit: 1`) to prove your key works. If that
call returns error `-32001`, your client is not sending the header —
recheck the per-client field names above; that is the usual cause.

## The six tools — what writes, what only reads

| Tool | Kind | What it does |
|---|---|---|
| `arobi_route_grant` | **Write** | Seals who granted what authority to which workflow — scope, caps, limits, expiry — as a signed, hash-chained `ROUTE_GRANT` record. One grant covers many later decisions. |
| `arobi_authorize` | **Write** | Decides GRANTED / DENIED / ESCALATED against a sealed grant, and seals an `AUTHORIZATION` record either way. |
| `arobi_revoke_grant` | **Write (destructive)** | Ends a grant early: seals a `ROUTE_REVOKE` record chained to it. Only the tenant that made the grant can revoke it. |
| `arobi_classify_and_route` | **Write by default** | Picks the cheapest capable route from your candidates and writes the decision to your ledger. Send `record: false` to preview without writing. |
| `arobi_verify_chain` | Read-only | Recomputes sealed records and reports whether the hash chain holds, and where it breaks. Writes nothing. |
| `arobi_list_records` | Read-only | Lists your own sealed records, newest first — id, kind, digest, block. Digests and kinds only, never content. |

Three tools seal authority records (grant, authorize, revoke); routing
also writes unless you ask it not to; verify and list only read. Every
tool — read-only ones included — requires your key.

## Local engine (offline, no key)

This repository also contains a local, offline implementation
(`src/engine.mjs`, Node.js ≥ 18, zero dependencies) for development and
evaluation. It runs over stdio, needs no key, and currently exposes more
tools than the hosted server; its records and signing key last only for
the run. For decisions that must be checked by someone other than the
agent's operator, use the hosted service. See the repository README for
the exact local-vs-hosted surface.

## Licence

Arobi Proprietary License — proprietary to Arobi Technology Alliance,
Inc., for both the hosted service and the local engine. Not MIT, Apache,
or any other open-source licence. Use is governed by the Arobi Terms of
Service. Arobi provides verification and evidence tooling; it is not an
insurer or a certification body.
