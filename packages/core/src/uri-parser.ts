import type { ParsedProxyUri, ProxyProtocol } from './types.js';

function decodeFragment(fragment: string): string {
  if (!fragment) return '';
  try {
    return decodeURIComponent(fragment);
  } catch {
    return fragment;
  }
}

function decodeBase64Utf8(input: string): string {
  const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  return Buffer.from(padded, 'base64').toString('utf8');
}

function buildStreamSettings(transport: ParsedProxyUri['transport']): Record<string, unknown> {
  const stream: Record<string, unknown> = {
    network: transport.network || 'tcp',
  };

  if (transport.security && transport.security !== 'none') {
    stream.security = transport.security;
  }

  if (transport.security === 'tls') {
    const tlsSettings: Record<string, unknown> = {};
    if (transport.sni) tlsSettings.serverName = transport.sni;
    if (transport.alpn && transport.alpn.length > 0) tlsSettings.alpn = transport.alpn;
    if (transport.fingerprint) tlsSettings.fingerprint = transport.fingerprint;
    if (transport.allowInsecure !== undefined) tlsSettings.allowInsecure = transport.allowInsecure;
    stream.tlsSettings = tlsSettings;
  } else if (transport.security === 'reality') {
    const realitySettings: Record<string, unknown> = {};
    if (transport.sni) realitySettings.serverName = transport.sni;
    if (transport.fingerprint) realitySettings.fingerprint = transport.fingerprint;
    if (transport.publicKey) realitySettings.publicKey = transport.publicKey;
    if (transport.shortId !== undefined) realitySettings.shortId = transport.shortId;
    if (transport.spiderX) realitySettings.spiderX = transport.spiderX;
    stream.realitySettings = realitySettings;
  }

  switch (transport.network) {
    case 'ws': {
      const wsSettings: Record<string, unknown> = {};
      if (transport.path) wsSettings.path = transport.path;
      if (transport.host) wsSettings.headers = { Host: transport.host };
      stream.wsSettings = wsSettings;
      break;
    }
    case 'grpc': {
      const grpcSettings: Record<string, unknown> = {};
      if (transport.serviceName) grpcSettings.serviceName = transport.serviceName;
      stream.grpcSettings = grpcSettings;
      break;
    }
    case 'httpupgrade': {
      const httpupgradeSettings: Record<string, unknown> = {};
      if (transport.path) httpupgradeSettings.path = transport.path;
      if (transport.host) httpupgradeSettings.host = transport.host;
      stream.httpupgradeSettings = httpupgradeSettings;
      break;
    }
    case 'xhttp':
    case 'splithttp': {
      const xhttpSettings: Record<string, unknown> = {};
      if (transport.path) xhttpSettings.path = transport.path;
      if (transport.host) xhttpSettings.host = transport.host;
      stream.xhttpSettings = xhttpSettings;
      break;
    }
  }

  return stream;
}

function parseVlessUri(rawUri: string, index: number): ParsedProxyUri {
  const url = new URL(rawUri);
  const warnings: string[] = [];
  const params = Object.fromEntries(url.searchParams.entries());
  const name = decodeFragment(url.hash.slice(1)) || `vless-${index + 1}`;
  const port = Number(url.port) || 443;
  const uuid = decodeURIComponent(url.username);

  const transport: ParsedProxyUri['transport'] = {
    network: params.type || 'tcp',
    security: params.security || 'none',
    sni: params.sni || params.peer,
    alpn: params.alpn ? params.alpn.split(',').map((s) => s.trim()).filter(Boolean) : undefined,
    fingerprint: params.fp,
    path: params.path,
    host: params.host,
    serviceName: params.serviceName,
    publicKey: params.pbk,
    shortId: params.sid,
    spiderX: params.spx,
    allowInsecure: params.allowInsecure === '1' || params.allowInsecure === 'true' ? true : undefined,
  };

  const userObj: Record<string, unknown> = {
    id: uuid,
    encryption: params.encryption || 'none',
  };
  if (params.flow) userObj.flow = params.flow;

  const xrayOutbound: Record<string, unknown> = {
    tag: name,
    protocol: 'vless',
    settings: {
      vnext: [
        {
          address: url.hostname,
          port,
          users: [userObj],
        },
      ],
    },
    streamSettings: buildStreamSettings(transport),
  };

  return {
    id: `uri-${index}`,
    protocol: 'vless',
    rawUri,
    name,
    server: url.hostname,
    port,
    credentials: {
      uuid,
      flow: params.flow,
    },
    transport,
    extraParams: params,
    xrayOutbound,
    warnings,
  };
}

function parseVmessUri(rawUri: string, index: number): ParsedProxyUri {
  const payload = rawUri.slice('vmess://'.length).trim();
  const warnings: string[] = [];
  const decoded = decodeBase64Utf8(payload);
  const data = JSON.parse(decoded) as Record<string, unknown>;

  const name = String(data.ps || `vmess-${index + 1}`);
  const server = String(data.add || '');
  const port = Number(data.port) || 443;
  const uuid = String(data.id || '');
  const aid = data.aid !== undefined ? Number(data.aid) : 0;
  const network = String(data.net || 'tcp');
  const security = String(data.tls || 'none') || 'none';

  const transport: ParsedProxyUri['transport'] = {
    network,
    security,
    sni: data.sni ? String(data.sni) : undefined,
    alpn: data.alpn ? String(data.alpn).split(',').map((s) => s.trim()).filter(Boolean) : undefined,
    fingerprint: data.fp ? String(data.fp) : undefined,
    path: data.path ? String(data.path) : undefined,
    host: data.host ? String(data.host) : undefined,
    serviceName: network === 'grpc' && data.path ? String(data.path) : undefined,
  };

  const xrayOutbound: Record<string, unknown> = {
    tag: name,
    protocol: 'vmess',
    settings: {
      vnext: [
        {
          address: server,
          port,
          users: [
            {
              id: uuid,
              alterId: aid,
              security: String(data.scy || 'auto'),
            },
          ],
        },
      ],
    },
    streamSettings: buildStreamSettings(transport),
  };

  const extraParams: Record<string, string> = {};
  for (const [k, v] of Object.entries(data)) {
    extraParams[k] = String(v);
  }

  return {
    id: `uri-${index}`,
    protocol: 'vmess',
    rawUri,
    name,
    server,
    port,
    credentials: {
      uuid,
    },
    transport,
    extraParams,
    xrayOutbound,
    warnings,
  };
}

function parseTrojanUri(rawUri: string, index: number): ParsedProxyUri {
  const url = new URL(rawUri);
  const params = Object.fromEntries(url.searchParams.entries());
  const name = decodeFragment(url.hash.slice(1)) || `trojan-${index + 1}`;
  const port = Number(url.port) || 443;
  const password = decodeURIComponent(url.username);

  const transport: ParsedProxyUri['transport'] = {
    network: params.type || 'tcp',
    security: params.security || 'tls',
    sni: params.sni || params.peer,
    alpn: params.alpn ? params.alpn.split(',').map((s) => s.trim()).filter(Boolean) : undefined,
    fingerprint: params.fp,
    path: params.path,
    host: params.host,
    serviceName: params.serviceName,
    allowInsecure: params.allowInsecure === '1' || params.allowInsecure === 'true' ? true : undefined,
  };

  const xrayOutbound: Record<string, unknown> = {
    tag: name,
    protocol: 'trojan',
    settings: {
      servers: [
        {
          address: url.hostname,
          port,
          password,
        },
      ],
    },
    streamSettings: buildStreamSettings(transport),
  };

  return {
    id: `uri-${index}`,
    protocol: 'trojan',
    rawUri,
    name,
    server: url.hostname,
    port,
    credentials: { password },
    transport,
    extraParams: params,
    xrayOutbound,
    warnings: [],
  };
}

function parseShadowsocksUri(rawUri: string, index: number): ParsedProxyUri {
  const warnings: string[] = [];
  const withoutScheme = rawUri.slice('ss://'.length);
  const hashIdx = withoutScheme.indexOf('#');
  const name = hashIdx >= 0 ? decodeFragment(withoutScheme.slice(hashIdx + 1)) : `ss-${index + 1}`;
  const mainPart = hashIdx >= 0 ? withoutScheme.slice(0, hashIdx) : withoutScheme;

  const queryIdx = mainPart.indexOf('?');
  const queryString = queryIdx >= 0 ? mainPart.slice(queryIdx + 1) : '';
  const authorityPart = queryIdx >= 0 ? mainPart.slice(0, queryIdx) : mainPart;
  const extraParams = Object.fromEntries(new URLSearchParams(queryString).entries());

  let method = '';
  let password = '';
  let server = '';
  let port = 8388;

  if (authorityPart.includes('@')) {
    const atIdx = authorityPart.lastIndexOf('@');
    const userInfoRaw = authorityPart.slice(0, atIdx);
    const hostPort = authorityPart.slice(atIdx + 1);
    const decodedUserInfo = userInfoRaw.includes(':')
      ? userInfoRaw
      : decodeBase64Utf8(userInfoRaw);
    const colonIdx = decodedUserInfo.indexOf(':');
    method = decodedUserInfo.slice(0, colonIdx);
    password = decodedUserInfo.slice(colonIdx + 1);

    const parsedHost = new URL(`http://${hostPort}`);
    server = parsedHost.hostname;
    port = Number(parsedHost.port) || 8388;
  } else {
    const decoded = decodeBase64Utf8(authorityPart);
    const atIdx = decoded.lastIndexOf('@');
    const userInfo = decoded.slice(0, atIdx);
    const hostPort = decoded.slice(atIdx + 1);
    const colonIdx = userInfo.indexOf(':');
    method = userInfo.slice(0, colonIdx);
    password = userInfo.slice(colonIdx + 1);
    const parsedHost = new URL(`http://${hostPort}`);
    server = parsedHost.hostname;
    port = Number(parsedHost.port) || 8388;
  }

  const xrayOutbound: Record<string, unknown> = {
    tag: name,
    protocol: 'shadowsocks',
    settings: {
      servers: [
        {
          address: server,
          port,
          method,
          password,
        },
      ],
    },
  };

  return {
    id: `uri-${index}`,
    protocol: 'shadowsocks',
    rawUri,
    name,
    server,
    port,
    credentials: { method, password },
    transport: {},
    extraParams,
    xrayOutbound,
    warnings,
  };
}

function parseHysteria2Uri(rawUri: string, index: number): ParsedProxyUri {
  const normalized = rawUri.replace(/^hy2:\/\//i, 'hysteria2://');
  const url = new URL(normalized);
  const params = Object.fromEntries(url.searchParams.entries());
  const name = decodeFragment(url.hash.slice(1)) || `hysteria2-${index + 1}`;
  const port = Number(url.port) || 443;
  const password = decodeURIComponent(url.username);

  const transport: ParsedProxyUri['transport'] = {
    network: 'udp',
    security: 'tls',
    sni: params.sni,
    alpn: params.alpn ? params.alpn.split(',').map((s) => s.trim()).filter(Boolean) : undefined,
    allowInsecure: params.insecure === '1' || params.insecure === 'true' ? true : undefined,
  };

  const xrayOutbound: Record<string, unknown> = {
    tag: name,
    protocol: 'hysteria',
    settings: {
      version: 2,
      address: url.hostname,
      port,
      password,
    },
    streamSettings: {
      network: 'hysteria',
      security: 'tls',
      tlsSettings: {
        ...(transport.sni ? { serverName: transport.sni } : {}),
        ...(transport.allowInsecure ? { allowInsecure: true } : {}),
      },
    },
  };

  return {
    id: `uri-${index}`,
    protocol: 'hysteria2',
    rawUri,
    name,
    server: url.hostname,
    port,
    credentials: { password },
    transport,
    extraParams: params,
    xrayOutbound,
    warnings: [
      'Hysteria2 is not a native Xray-core vless/vmess/trojan transport; outbound representation is reconstructed for inspection.',
    ],
  };
}

/**
 * Parses a single proxy URI (vless, vmess, trojan, ss, hysteria2/hy2).
 */
export function parseProxyUri(rawUri: string, index = 0): ParsedProxyUri | null {
  const trimmed = rawUri.trim();
  const lower = trimmed.toLowerCase();

  try {
    if (lower.startsWith('vless://')) return parseVlessUri(trimmed, index);
    if (lower.startsWith('vmess://')) return parseVmessUri(trimmed, index);
    if (lower.startsWith('trojan://')) return parseTrojanUri(trimmed, index);
    if (lower.startsWith('ss://')) return parseShadowsocksUri(trimmed, index);
    if (lower.startsWith('hysteria2://') || lower.startsWith('hy2://')) {
      return parseHysteria2Uri(trimmed, index);
    }
  } catch (err) {
    const protocol: ProxyProtocol = lower.startsWith('vless://')
      ? 'vless'
      : lower.startsWith('vmess://')
        ? 'vmess'
        : lower.startsWith('trojan://')
          ? 'trojan'
          : lower.startsWith('ss://')
            ? 'shadowsocks'
            : 'hysteria2';

    return {
      id: `uri-${index}`,
      protocol,
      rawUri: trimmed,
      name: `invalid-${protocol}-${index + 1}`,
      server: '',
      port: 0,
      credentials: {},
      transport: {},
      extraParams: {},
      xrayOutbound: {},
      warnings: [`Failed to parse URI: ${err instanceof Error ? err.message : String(err)}`],
    };
  }

  return null;
}

/**
 * Parses all proxy URIs found in a multi-line subscription text.
 */
export function parseProxyUriList(text: string): ParsedProxyUri[] {
  const lines = text.split(/\r?\n/).map((l) => l.trim());
  const results: ParsedProxyUri[] = [];
  let idx = 0;

  for (const line of lines) {
    if (!line || line.startsWith('#')) continue;
    const parsed = parseProxyUri(line, idx);
    if (parsed) {
      results.push(parsed);
      idx++;
    }
  }

  return results;
}

/**
 * Reconstructs a minimal Xray JSON configuration from parsed URIs ONLY.
 * Never invents missing routing rules, DNS servers, balancers, or server settings.
 */
export function reconstructXrayConfigFromUris(uris: ParsedProxyUri[]): Record<string, unknown> {
  return {
    outbounds: uris.map((u) => u.xrayOutbound).filter((o) => Object.keys(o).length > 0),
  };
}
