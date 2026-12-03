# Xray Subscription Inspector

A local-first, security-hardened inspection, analysis, and visualization tool for VPN subscriptions in the **Xray-core**, **Remnawave**, **INCY**, and **Happ** ecosystems.

## Key Capabilities

- **Multi-Format Decoding & Parsing**
  - `incy://crypt1/...` deep links (decoded via official [`@incy/link-encoder`](https://github.com/INCY-DEV/incy-link-encoder))
  - HTTP / HTTPS subscription URLs (including Remnawave `/json` and standard subscription endpoints)
  - Base64-wrapped subscriptions
  - Native Xray JSON & arrays of Xray JSON configurations
  - Happ routing profiles (`happ://routing/add/...`, `happ://routing/onadd/...`) — analyzed separately from native Xray routing
  - Proxy URIs: `vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://` / `hy2://`
  - Local `.txt` and `.json` file inspection
- **Full HTTP Header & HWID Diagnostics**
  - Recognizes `hide-settings`, `providerid`, `routing`, `routing-enable`, `excluded-routes`, `subscription-userinfo`, `profile-title` (including `base64:`), `profile-update-interval`, `content-type`, `x-hwid-active`, `x-hwid-not-supported`, and `x-hwid-max-devices-reached`.
  - Preserves all unknown HTTP headers and inline `#` subscription metadata.
  - Treats `hide-settings` strictly as client UI metadata and displays the full lawfully obtained configuration.
- **Xray JSON & Routing Analyzer**
  - Inspects `log`, `dns`, `inbounds`, `outbounds`, `routing`, `routing.rules`, `routing.balancers`, `observatory`, `burstObservatory`, `policy`, `stats`, `api`, `transport`, `streamSettings`, `proxySettings`, `sockopt`, `sniffing`, and `mux` without stripping unknown or experimental fields.
  - Analyzes rule execution order, domain/IP/GeoIP/GeoSite/port/protocol matchers, balancers, `proxySettings` outbound chains, missing tags, potentially unreachable rules, and broken references.
  - Interactive **Network Graph** (React Flow) connecting inbounds, routing rules, balancers, DNS, and outbounds.
- **Configuration Completeness Honesty**
  - Classifies payloads across 7 levels: `raw_server_response`, `decoded_subscription`, `uri_list`, `full_xray_json`, `app_routing_profile`, `reconstructed_config`, and `remnawave_admin_template`.
  - Never fabricates missing routing rules, DNS servers, balancers, or server settings; URI-derived configs are explicitly marked as `reconstructed_config`.
- **Interactive UI & Export**
  - Dark & light themes, Monaco Editor with search/folding/section copy, and side-by-side configuration comparison (`DiffEditor`).
  - Exports `subscription_raw.txt`, `headers.json`, `subscription_decoded.json`, `xray.json`, `routing.json`, `outbounds.json`, `dns.json`, and `diagnostics.json` with **sensitive-data masking enabled by default**.

## Security & Privacy

- **Local-first**: subscriptions are never sent to third-party services or persisted without user action.
- **SSRF & DNS Rebinding Protection**: blocks loopback, RFC1918 private, link-local, CGNAT, multicast, and cloud metadata IPs (`169.254.169.254`), pins validated IPs at connection time, and re-validates every redirect hop.
- **Resource Limits**: enforces request timeouts (15 s) and response size limits (10 MB).
- **No Secret Logging / Default Masking**: UUIDs, passwords, tokens, and HWIDs are never logged and are masked by default in exported artifacts.

## Architecture

| Package | Path | Description |
| :--- | :--- | :--- |
| `@xsi/core` | `packages/core` | Pure TypeScript business logic (`link-decoder`, `subscription-fetcher`, `format-detector`, `header-parser`, `uri-parser`, `xray-analyzer`, `routing-analyzer`, `happ-routing-parser`, `config-validator`, `config-exporter`, `diagnostics`) with zero UI dependencies. |
| `@xsi/server` | `apps/server` | Fastify + TypeScript + Zod REST API (`GET /api/health`, `POST /api/decode-link`, `POST /api/inspect`, `POST /api/export`) and static frontend hosting. |
| `@xsi/web` | `apps/web` | React + TypeScript + Vite + Tailwind CSS + Monaco Editor + React Flow UI. |

## Quick Start

### Local Development

```bash
pnpm install
pnpm dev
```

- Frontend dev server: `http://localhost:5173`
- Backend API server: `http://localhost:3001`

### Production Build & Run

```bash
pnpm install
pnpm build
node apps/server/dist/index.js
```

Open `http://localhost:3001` in your browser.

### Inspect a Subscription with Client Request Headers

If your provider selects a subscription format based on request headers, open **Subscription**, enter the URL, and paste the relevant headers from a successful request into **Request headers**, one `Name: value` per line. For example:

```http
User-Agent: Happ/4.0/Windows
X-App-Version: 4.0
X-Device-OS: Windows
Accept-Language: ru-RU,en
```

Use the values from your own request. Pasted headers override the matching form fields. Omit the `GET` line, `Host`, `Connection`, and `Accept-Encoding`; Inspector manages the HTTP request and automatically decodes `gzip` and `deflate` responses within the response size limit. Pasted headers stay on the original origin and are dropped when the request redirects to a different origin.

If the provider returns a complete client Xray JSON, Inspector classifies it as `full_xray_json`. The original Remnawave admin template is a separate artifact.

### Docker Compose

```bash
docker compose up --build
```

Open `http://localhost:3001` in your browser.

## Testing & Verification

All tests use synthetic fixtures only.

```bash
pnpm test       # Run Vitest unit & integration tests
pnpm typecheck  # Strict TypeScript typechecking across all packages
pnpm lint       # ESLint check
pnpm build      # Build @xsi/core, @xsi/server, and @xsi/web
```
