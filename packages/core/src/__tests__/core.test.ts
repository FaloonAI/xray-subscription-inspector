import { describe, expect, it } from 'vitest';
import {
  analyzeXrayConfig,
  analyzeXrayRouting,
  buildExportBundle,
  decodeInputLink,
  detectSubscriptionFormat,
  inspectSubscription,
  isRestrictedIp,
  parseHappRoutingLink,
  parseProxyUriList,
  parseSubscriptionHeaders,
} from '../index.js';
import {
  SYNTHETIC_BASE64_SUB,
  SYNTHETIC_FULL_XRAY_JSON,
  SYNTHETIC_HAPP_LINK,
  SYNTHETIC_HEADERS,
  SYNTHETIC_INCY_LINK,
  SYNTHETIC_REMNAWAVE_JSON,
  SYNTHETIC_SUB_URL,
  SYNTHETIC_URI_LIST,
  SYNTHETIC_XRAY_ARRAY,
} from './fixtures.js';

describe('link-decoder', () => {
  it('decodes official incy://crypt1/... links', () => {
    const res = decodeInputLink(SYNTHETIC_INCY_LINK);
    expect(res.kind).toBe('incy');
    expect(res.error).toBeUndefined();
    expect(res.decodedUrl).toBe(SYNTHETIC_SUB_URL);
    expect(res.incyMeta?.name).toBe('Synthetic Provider');
  });

  it('detects happ://routing/... links', () => {
    const res = decodeInputLink(SYNTHETIC_HAPP_LINK);
    expect(res.kind).toBe('happ-routing');
    expect(res.happProfileRaw).toBe(SYNTHETIC_HAPP_LINK);
  });
});

describe('header-parser', () => {
  it('parses all 12 documented headers and preserves unknown headers', () => {
    const parsed = parseSubscriptionHeaders(SYNTHETIC_HEADERS);
    expect(parsed.uiRestrictions.hideSettings).toBe(true);
    expect(parsed.uiRestrictions.providerId).toBe('prov-synthetic-01');
    expect(parsed.uiRestrictions.routingEnabled).toBe(true);
    expect(parsed.uiRestrictions.excludedRoutes).toBe('10.0.0.0/8, 192.168.0.0/16');
    expect(parsed.profileTitleDecoded).toBe('Synthetic Profile Title');
    expect(parsed.profileUpdateIntervalHours).toBe(12);
    expect(parsed.userInfo?.used).toBe(1048576 + 2097152);
    expect(parsed.hwid.active).toBe(true);
    expect(parsed.unknownHeaders['x-custom-unknown-header']).toBe('preserved-value');
  });
});

describe('happ-routing-parser', () => {
  it('decodes and validates happ://routing/add/... profiles separately from Xray', () => {
    const parsed = parseHappRoutingLink(SYNTHETIC_HAPP_LINK, 'link');
    expect(parsed.detected).toBe(true);
    expect(parsed.variant).toBe('add');
    expect(parsed.validationErrors).toHaveLength(0);
    expect(parsed.profile?.Name).toBe('Synthetic Happ Profile');
    expect(parsed.unknownFields).toContain('ExperimentalHappField');
    expect(parsed.readableRules.length).toBeGreaterThanOrEqual(4);
  });
});

describe('format-detector & uri-parser', () => {
  it('detects and decodes base64 URI subscriptions and parses all 5 protocols', () => {
    const fmt = detectSubscriptionFormat(SYNTHETIC_BASE64_SUB);
    expect(fmt.format).toBe('base64-subscription');
    expect(fmt.isBase64Wrapped).toBe(true);

    const uris = parseProxyUriList(fmt.decodedText ?? '');
    expect(uris.map((u) => u.protocol)).toEqual([
      'vless',
      'vmess',
      'trojan',
      'shadowsocks',
      'hysteria2',
    ]);
  });

  it('detects Xray JSON array and Remnawave JSON', () => {
    expect(detectSubscriptionFormat(JSON.stringify(SYNTHETIC_XRAY_ARRAY)).format).toBe(
      'xray-json-array',
    );
    expect(detectSubscriptionFormat(JSON.stringify(SYNTHETIC_REMNAWAVE_JSON)).format).toBe(
      'remnawave-json',
    );
  });
});

describe('xray-analyzer & routing-analyzer', () => {
  it('analyzes all Xray sections and preserves unknown experimental fields', () => {
    const xray = analyzeXrayConfig(SYNTHETIC_FULL_XRAY_JSON);
    expect(xray.rootUnknownFields).toContain('xExperimentalCustomFlag');
    expect(xray.sections.log.present).toBe(true);
    expect(xray.sections.dns.present).toBe(true);
    expect(xray.sections.inbounds.present).toBe(true);
    expect(xray.sections.outbounds.present).toBe(true);
    expect(xray.sections.routing.present).toBe(true);
    expect(xray.sections.observatory.present).toBe(true);
    expect(xray.sections.burstObservatory.present).toBe(true);
    expect(xray.sections.policy.present).toBe(true);
    expect(xray.sections.stats.present).toBe(true);
    expect(xray.sections.api.present).toBe(true);
    expect(xray.sections.transport.present).toBe(true);
    expect(xray.sections.streamSettings.present).toBe(true);
    expect(xray.sections.proxySettings.present).toBe(true);
    expect(xray.sections.sockopt.present).toBe(true);
    expect(xray.sections.sniffing.present).toBe(true);
    expect(xray.sections.mux.present).toBe(true);

    const routing = analyzeXrayRouting(xray);
    expect(routing.rules).toHaveLength(5);
    expect(routing.balancers).toHaveLength(1);
    expect(routing.balancers[0].matchedOutbounds).toContain('proxy-eu-1');
    expect(routing.outboundChains).toHaveLength(1);
    expect(routing.outboundChains[0].hops).toEqual(['proxy-chain-hop', 'proxy-eu-1']);
    expect(routing.brokenReferences).toHaveLength(0);
    expect(routing.unreachableRules).toHaveLength(0);
    expect(routing.graph.nodes.length).toBeGreaterThan(0);
    expect(routing.graph.edges.length).toBeGreaterThan(0);
  });

  it('detects missing tags and unreachable rules', () => {
    const brokenConfig = {
      inbounds: [{ tag: 'socks-in', protocol: 'socks', port: 10808 }],
      outbounds: [{ tag: 'direct', protocol: 'freedom' }],
      routing: {
        rules: [
          { type: 'field', outboundTag: 'direct' }, // catch-all first!
          { type: 'field', domain: ['example.com'], outboundTag: 'missing-proxy' },
        ],
      },
    };
    const xray = analyzeXrayConfig(brokenConfig);
    const routing = analyzeXrayRouting(xray);
    expect(routing.missingTags).toContain('missing-proxy');
    expect(routing.unreachableRules).toHaveLength(1);
    expect(routing.unreachableRules[0].order).toBe(2);
  });
});

describe('subscription-fetcher SSRF protection', () => {
  it('blocks loopback, private, and cloud metadata IPs', () => {
    expect(isRestrictedIp('127.0.0.1')).toBe(true);
    expect(isRestrictedIp('10.0.0.1')).toBe(true);
    expect(isRestrictedIp('172.16.5.4')).toBe(true);
    expect(isRestrictedIp('192.168.1.1')).toBe(true);
    expect(isRestrictedIp('169.254.169.254')).toBe(true);
    expect(isRestrictedIp('::1')).toBe(true);
    expect(isRestrictedIp('fe80::1')).toBe(true);
    expect(isRestrictedIp('8.8.8.8')).toBe(false);
  });
});

describe('inspector & config-exporter', () => {
  it('marks URI-only subscriptions as reconstructed_config and masks sensitive exports', async () => {
    const result = await inspectSubscription({ input: SYNTHETIC_URI_LIST });
    expect(result.validation.completeness.isReconstructed).toBe(true);
    expect(result.validation.completeness.primaryLevel).toBe('reconstructed_config');
    expect(result.headers.uiRestrictions.hideSettings).toBe(true);

    const maskedBundle = buildExportBundle(result, { maskSensitive: true });
    expect(maskedBundle['xray.json']).not.toContain('11111111-2222-3333-4444-555555555555');
    expect(maskedBundle['subscription_raw.txt']).not.toContain(
      '11111111-2222-3333-4444-555555555555',
    );

    const unmaskedBundle = buildExportBundle(result, { maskSensitive: false });
    expect(unmaskedBundle['xray.json']).toContain('11111111-2222-3333-4444-555555555555');
  });

  it('inspects full Xray JSON with mockFetchResult and preserves hide-settings transparency', async () => {
    const result = await inspectSubscription({
      input: SYNTHETIC_INCY_LINK,
      mockFetchResult: {
        requestedUrl: SYNTHETIC_SUB_URL,
        finalUrl: SYNTHETIC_SUB_URL,
        status: 200,
        statusText: 'OK',
        ok: true,
        redirects: [],
        headers: SYNTHETIC_HEADERS,
        rawBody: JSON.stringify(SYNTHETIC_FULL_XRAY_JSON),
        byteLength: 1024,
        elapsedMs: 15,
      },
    });

    expect(result.validation.completeness.primaryLevel).toBe('full_xray_json');
    expect(result.validation.completeness.isReconstructed).toBe(false);
    expect(result.validation.completeness.remnawaveAdminTemplateAvailable).toBe(false);
    expect(result.happRouting?.detected).toBe(true);
    expect(result.xray?.outbounds).toHaveLength(5);
  });
});
