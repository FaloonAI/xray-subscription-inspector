import type {
  XrayAnalysisResult,
  XrayInboundSummary,
  XrayOutboundSummary,
  XraySectionSummary,
} from './types.js';

const KNOWN_ROOT_KEYS = new Set([
  '$schema',
  'log',
  'dns',
  'inbounds',
  'outbounds',
  'routing',
  'observatory',
  'burstObservatory',
  'policy',
  'stats',
  'api',
  'transport',
  'reverse',
  'fakedns',
  'metrics',
  'remnawave',
  'remarks',
]);

const KNOWN_INBOUND_KEYS = new Set([
  'tag',
  'protocol',
  'listen',
  'port',
  'settings',
  'streamSettings',
  'sniffing',
  'allocate',
]);

const KNOWN_OUTBOUND_KEYS = new Set([
  'tag',
  'protocol',
  'sendThrough',
  'settings',
  'streamSettings',
  'proxySettings',
  'mux',
]);

function makeSection(data: unknown, knownKeys?: Set<string>): XraySectionSummary {
  if (data === undefined || data === null) {
    return { present: false, data: undefined, unknownFields: [] };
  }
  const itemCount = Array.isArray(data) ? data.length : undefined;
  const unknownFields =
    knownKeys && typeof data === 'object' && !Array.isArray(data)
      ? Object.keys(data as Record<string, unknown>).filter((k) => !knownKeys.has(k))
      : [];
  return {
    present: true,
    data,
    itemCount,
    unknownFields,
  };
}

function extractOutboundAddressAndPort(outbound: Record<string, unknown>): {
  address?: string;
  port?: number;
} {
  const settings = outbound.settings as Record<string, unknown> | undefined;
  if (!settings || typeof settings !== 'object') return {};

  if (Array.isArray(settings.vnext) && settings.vnext.length > 0) {
    const first = settings.vnext[0] as Record<string, unknown>;
    return {
      address: typeof first.address === 'string' ? first.address : undefined,
      port: typeof first.port === 'number' ? first.port : undefined,
    };
  }

  if (Array.isArray(settings.servers) && settings.servers.length > 0) {
    const first = settings.servers[0] as Record<string, unknown>;
    return {
      address: typeof first.address === 'string' ? first.address : undefined,
      port: typeof first.port === 'number' ? first.port : undefined,
    };
  }

  if (typeof settings.address === 'string') {
    return {
      address: settings.address,
      port: typeof settings.port === 'number' ? settings.port : undefined,
    };
  }

  return {};
}

function parseDnsServers(dns: unknown): XrayAnalysisResult['dnsServers'] {
  if (!dns || typeof dns !== 'object') return [];
  const servers = (dns as Record<string, unknown>).servers;
  if (!Array.isArray(servers)) return [];

  return servers.map((srv, index) => {
    if (typeof srv === 'string') {
      return { index, address: srv, raw: srv };
    }
    if (srv && typeof srv === 'object') {
      const rec = srv as Record<string, unknown>;
      return {
        index,
        address: String(rec.address ?? 'unknown'),
        port: typeof rec.port === 'number' ? rec.port : undefined,
        domains: Array.isArray(rec.domains) ? rec.domains.map(String) : undefined,
        expectIPs: Array.isArray(rec.expectIPs) ? rec.expectIPs.map(String) : undefined,
        skipFallback: typeof rec.skipFallback === 'boolean' ? rec.skipFallback : undefined,
        raw: srv,
      };
    }
    return { index, address: String(srv), raw: srv };
  });
}

/**
 * Analyzes an Xray JSON configuration (single object or array of configs),
 * preserving all unknown and experimental fields.
 */
export function analyzeXrayConfig(
  input: Record<string, unknown> | Record<string, unknown>[],
  activeIndex = 0,
): XrayAnalysisResult {
  const isArrayConfig = Array.isArray(input);
  const allConfigs = isArrayConfig ? input : [input];
  const safeIndex = Math.max(0, Math.min(activeIndex, Math.max(0, allConfigs.length - 1)));
  const rawJson = allConfigs[safeIndex] ?? {};

  const rootUnknownFields = Object.keys(rawJson).filter((k) => !KNOWN_ROOT_KEYS.has(k));
  const routingObj =
    rawJson.routing && typeof rawJson.routing === 'object'
      ? (rawJson.routing as Record<string, unknown>)
      : undefined;

  const rawInbounds = Array.isArray(rawJson.inbounds)
    ? (rawJson.inbounds as Record<string, unknown>[])
    : [];
  const rawOutbounds = Array.isArray(rawJson.outbounds)
    ? (rawJson.outbounds as Record<string, unknown>[])
    : [];

  const inbounds: XrayInboundSummary[] = rawInbounds.map((ib, index) => {
    const sniffing = ib.sniffing as Record<string, unknown> | undefined;
    return {
      index,
      tag: typeof ib.tag === 'string' ? ib.tag : `inbound-${index}`,
      protocol: typeof ib.protocol === 'string' ? ib.protocol : 'unknown',
      listen: typeof ib.listen === 'string' ? ib.listen : undefined,
      port: typeof ib.port === 'number' || typeof ib.port === 'string' ? ib.port : undefined,
      hasSniffing: Boolean(sniffing),
      sniffingEnabled: typeof sniffing?.enabled === 'boolean' ? sniffing.enabled : undefined,
      hasStreamSettings: Boolean(ib.streamSettings),
      unknownFields: Object.keys(ib).filter((k) => !KNOWN_INBOUND_KEYS.has(k)),
      raw: ib,
    };
  });

  const outbounds: XrayOutboundSummary[] = rawOutbounds.map((ob, index) => {
    const stream = ob.streamSettings as Record<string, unknown> | undefined;
    const proxySettings = ob.proxySettings as Record<string, unknown> | undefined;
    const { address, port } = extractOutboundAddressAndPort(ob);
    return {
      index,
      tag: typeof ob.tag === 'string' ? ob.tag : `outbound-${index}`,
      protocol: typeof ob.protocol === 'string' ? ob.protocol : 'unknown',
      address,
      port,
      network: typeof stream?.network === 'string' ? stream.network : undefined,
      security: typeof stream?.security === 'string' ? stream.security : undefined,
      hasStreamSettings: Boolean(stream),
      hasProxySettings: Boolean(proxySettings),
      proxySettingsTag: typeof proxySettings?.tag === 'string' ? proxySettings.tag : undefined,
      hasSockopt: Boolean(stream?.sockopt),
      hasMux: Boolean(ob.mux),
      unknownFields: Object.keys(ob).filter((k) => !KNOWN_OUTBOUND_KEYS.has(k)),
      raw: ob,
    };
  });

  // Aggregate nested sections for streamSettings, proxySettings, sockopt, sniffing, mux
  const collectedStreamSettings = [
    ...rawInbounds.map((i) => ({ source: `inbound:${i.tag ?? 'unnamed'}`, streamSettings: i.streamSettings })).filter((x) => x.streamSettings),
    ...rawOutbounds.map((o) => ({ source: `outbound:${o.tag ?? 'unnamed'}`, streamSettings: o.streamSettings })).filter((x) => x.streamSettings),
  ];

  const collectedProxySettings = rawOutbounds
    .filter((o) => o.proxySettings)
    .map((o) => ({ source: `outbound:${o.tag ?? 'unnamed'}`, proxySettings: o.proxySettings }));

  const collectedSockopt = [
    ...rawInbounds
      .filter((i) => (i.streamSettings as Record<string, unknown> | undefined)?.sockopt)
      .map((i) => ({
        source: `inbound:${i.tag ?? 'unnamed'}`,
        sockopt: (i.streamSettings as Record<string, unknown>).sockopt,
      })),
    ...rawOutbounds
      .filter((o) => (o.streamSettings as Record<string, unknown> | undefined)?.sockopt)
      .map((o) => ({
        source: `outbound:${o.tag ?? 'unnamed'}`,
        sockopt: (o.streamSettings as Record<string, unknown>).sockopt,
      })),
  ];

  const collectedSniffing = rawInbounds
    .filter((i) => i.sniffing)
    .map((i) => ({ source: `inbound:${i.tag ?? 'unnamed'}`, sniffing: i.sniffing }));

  const collectedMux = rawOutbounds
    .filter((o) => o.mux)
    .map((o) => ({ source: `outbound:${o.tag ?? 'unnamed'}`, mux: o.mux }));

  return {
    isArrayConfig,
    configCount: allConfigs.length,
    activeConfigIndex: safeIndex,
    allConfigs,
    rootUnknownFields,
    remnawaveBlockPresent: 'remnawave' in rawJson,
    sections: {
      log: makeSection(rawJson.log),
      dns: makeSection(rawJson.dns),
      inbounds: makeSection(rawJson.inbounds),
      outbounds: makeSection(rawJson.outbounds),
      routing: makeSection(rawJson.routing),
      routingRules: makeSection(routingObj?.rules),
      routingBalancers: makeSection(routingObj?.balancers),
      observatory: makeSection(rawJson.observatory),
      burstObservatory: makeSection(rawJson.burstObservatory),
      policy: makeSection(rawJson.policy),
      stats: makeSection(rawJson.stats),
      api: makeSection(rawJson.api),
      transport: makeSection(rawJson.transport),
      streamSettings: makeSection(collectedStreamSettings.length > 0 ? collectedStreamSettings : undefined),
      proxySettings: makeSection(collectedProxySettings.length > 0 ? collectedProxySettings : undefined),
      sockopt: makeSection(collectedSockopt.length > 0 ? collectedSockopt : undefined),
      sniffing: makeSection(collectedSniffing.length > 0 ? collectedSniffing : undefined),
      mux: makeSection(collectedMux.length > 0 ? collectedMux : undefined),
    },
    inbounds,
    outbounds,
    dnsServers: parseDnsServers(rawJson.dns),
    rawJson,
  };
}
