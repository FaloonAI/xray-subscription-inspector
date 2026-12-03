# AGENTS.md — Xray Subscription Inspector

## Project Overview

Xray Subscription Inspector is a security-first, local-first inspection and visualization tool for VPN subscriptions in the **Xray-core**, **Remnawave**, **INCY**, and **Happ** ecosystems.

## Architecture

The repository is a `pnpm` monorepo with strict separation of concerns:

- `packages/core` (`@xsi/core`): Pure TypeScript business logic with zero UI dependencies.
  - `link-decoder`: Decodes `incy://crypt1/...` (via official `@incy/link-encoder`), `happ://routing/...`, and plain HTTP/HTTPS links.
  - `subscription-fetcher`: Fetches remote subscriptions with SSRF protection, DNS rebinding checks, safe redirect handling, response size limits, timeouts, custom `User-Agent`, and optional user-provided device headers (`x-hwid`, `x-device-os`).
  - `format-detector`: Detects `incy`, `happ-routing`, `xray-json`, `xray-json-array`, `base64`, `uri-list`, `raw-text`, and `remnawave-json`.
  - `header-parser`: Parses known subscription & HWID headers (`hide-settings`, `providerid`, `routing`, `routing-enable`, `excluded-routes`, `subscription-userinfo`, `profile-title`, `profile-update-interval`, `content-type`, `x-hwid-active`, `x-hwid-not-supported`, `x-hwid-max-devices-reached`) while preserving all unknown headers.
  - `uri-parser`: Parses `vless://`, `vmess://`, `trojan://`, `ss://`, and `hysteria2://` / `hy2://` URIs and supports lossless-intent reconstruction into Xray outbound/config objects (explicitly marked as `reconstructed_config`).
  - `xray-analyzer`: Analyzes all Xray-core sections (`log`, `dns`, `inbounds`, `outbounds`, `routing`, `observatory`, `burstObservatory`, `policy`, `stats`, `api`, `transport`, `streamSettings`, `proxySettings`, `sockopt`, `sniffing`, `mux`) without stripping unknown or experimental fields.
  - `routing-analyzer`: Analyzes rule execution order, domain/IP/GeoIP/GeoSite/port/protocol/tag matchers, balancers, outbound chains, block/direct rules, DNS routing, missing tags, unreachable rules, and builds a graph model for visualization.
  - `happ-routing-parser`: Decodes and validates `happ://routing/add/...` and `happ://routing/onadd/...` profiles separately from native Xray routing.
  - `config-validator`: Classifies configuration completeness across all 7 levels (`raw_server_response`, `decoded_subscription`, `uri_list`, `full_xray_json`, `app_routing_profile`, `reconstructed_config`, `remnawave_admin_template`) and validates structure.
  - `config-exporter`: Generates `subscription_raw.txt`, `headers.json`, `subscription_decoded.json`, `xray.json`, `routing.json`, `outbounds.json`, `dns.json`, `diagnostics.json`, with optional sensitive-data masking (enabled by default).
  - `diagnostics`: Aggregates warnings, errors, HWID diagnostics, UI restriction notices (`hide-settings`), and completeness findings.
- `apps/server` (`@xsi/server`): Fastify + TypeScript + Zod backend API.
- `apps/web` (`@xsi/web`): React + TypeScript + Vite + Tailwind CSS + Monaco Editor + React Flow frontend.

## Development Rules

1. **No UI dependencies in `@xsi/core`**: All inspection, parsing, analysis, validation, and export logic must remain framework-agnostic.
2. **Preserve unknown fields**: Never strip unknown or experimental Xray-core JSON fields or unknown HTTP headers.
3. **Configuration completeness honesty**: Never fabricate missing routing rules, DNS servers, balancers, or server settings. If an Xray JSON is reconstructed from URIs, always mark it as `reconstructed_config`. Explicitly report when the original Remnawave admin template is unavailable.
4. **No custom crypto for INCY**: Always use the official `@incy/link-encoder` package.
5. **Security & Privacy**:
   - Never send subscriptions to third-party services.
   - Never log secrets (UUIDs, passwords, tokens, HWIDs, raw subscription URLs with tokens).
   - Never persist subscriptions without explicit user action/consent.
   - Mask sensitive data by default in exports and diagnostics where appropriate.
   - Enforce SSRF protection (block private/loopback/link-local/metadata IPs, validate DNS resolution, validate redirect targets), response size limits, and request timeouts.
   - Never execute commands or scripts found inside configurations.
   - Never spoof foreign device IDs or bypass server-side HWID/access limits.
6. **Testing**:
   - Use synthetic fixtures only — never commit or test against real user subscriptions.
   - Every supported format and module must have Vitest unit/integration tests.
7. **Code Quality**:
   - Strict TypeScript (`strict: true`), ESLint, and Prettier.
   - Run `pnpm test`, `pnpm typecheck`, and `pnpm lint` before finalizing changes.
