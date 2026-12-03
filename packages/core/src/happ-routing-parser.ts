import { z } from 'zod';
import type { HappRoutingParseResult, HappRoutingProfile } from './types.js';

const HAPP_KNOWN_KEYS = new Set([
  'Name',
  'GlobalProxy',
  'RouteOrder',
  'DomainStrategy',
  'FakeDNS',
  'UseChunkFiles',
  'RemoteDNSType',
  'RemoteDNSDomain',
  'RemoteDNSIP',
  'DomesticDNSType',
  'DomesticDNSDomain',
  'DomesticDNSIP',
  'Geoipurl',
  'Geositeurl',
  'DnsHosts',
  'DirectSites',
  'DirectIp',
  'ProxySites',
  'ProxyIp',
  'BlockSites',
  'BlockIp',
]);

const HappProfileSchema = z
  .object({
    Name: z.string().optional(),
    GlobalProxy: z.union([z.string(), z.boolean()]).optional(),
    RouteOrder: z.string().optional(),
    DomainStrategy: z.string().optional(),
    FakeDNS: z.union([z.string(), z.boolean()]).optional(),
    UseChunkFiles: z.union([z.string(), z.boolean()]).optional(),
    RemoteDNSType: z.string().optional(),
    RemoteDNSDomain: z.string().optional(),
    RemoteDNSIP: z.string().optional(),
    DomesticDNSType: z.string().optional(),
    DomesticDNSDomain: z.string().optional(),
    DomesticDNSIP: z.string().optional(),
    Geoipurl: z.string().optional(),
    Geositeurl: z.string().optional(),
    DnsHosts: z.record(z.string()).optional(),
    DirectSites: z.array(z.string()).optional(),
    DirectIp: z.array(z.string()).optional(),
    ProxySites: z.array(z.string()).optional(),
    ProxyIp: z.array(z.string()).optional(),
    BlockSites: z.array(z.string()).optional(),
    BlockIp: z.array(z.string()).optional(),
  })
  .passthrough();

function decodeBase64Payload(payload: string): string {
  const normalized = payload.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  return Buffer.from(padded, 'base64').toString('utf8');
}

/**
 * Parses and validates a `happ://routing/...` profile link without mixing it into native Xray routing.
 */
export function parseHappRoutingLink(
  rawLink: string,
  source: 'link' | 'header' | 'inline-body' = 'link',
): HappRoutingParseResult {
  const trimmed = rawLink.trim();
  const validationErrors: string[] = [];

  const match = trimmed.match(/^happ:\/\/routing\/(onadd|add)\/(.+)$/i);
  const genericMatch = trimmed.match(/^happ:\/\/routing\/(.+)$/i);

  if (!match && !genericMatch) {
    return {
      detected: false,
      source,
      rawLink,
      readableRules: [],
      validationErrors: ['Not a valid happ://routing/ link.'],
      unknownFields: [],
    };
  }

  const variant: 'add' | 'onadd' | 'other' = match
    ? (match[1].toLowerCase() as 'add' | 'onadd')
    : 'other';
  const payload = match ? match[2].trim() : genericMatch![1].trim();

  let decodedJsonString: string;
  try {
    if (payload.startsWith('{')) {
      decodedJsonString = payload;
    } else {
      decodedJsonString = decodeBase64Payload(payload);
    }
  } catch (err) {
    return {
      detected: true,
      source,
      variant,
      rawLink,
      readableRules: [],
      validationErrors: [
        `Failed to base64-decode Happ routing payload: ${err instanceof Error ? err.message : String(err)}`,
      ],
      unknownFields: [],
    };
  }

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(decodedJsonString);
  } catch (err) {
    return {
      detected: true,
      source,
      variant,
      rawLink,
      decodedJsonString,
      readableRules: [],
      validationErrors: [
        `Decoded Happ routing payload is not valid JSON: ${err instanceof Error ? err.message : String(err)}`,
      ],
      unknownFields: [],
    };
  }

  const validated = HappProfileSchema.safeParse(parsedJson);
  if (!validated.success) {
    for (const issue of validated.error.issues) {
      validationErrors.push(`${issue.path.join('.') || 'root'}: ${issue.message}`);
    }
  }

  const profile = (validated.success ? validated.data : parsedJson) as HappRoutingProfile;
  const unknownFields = Object.keys(profile).filter((k) => !HAPP_KNOWN_KEYS.has(k));

  const readableRules: HappRoutingParseResult['readableRules'] = [];
  if (Array.isArray(profile.BlockSites) && profile.BlockSites.length > 0) {
    readableRules.push({ action: 'block', kind: 'site', entries: profile.BlockSites });
  }
  if (Array.isArray(profile.BlockIp) && profile.BlockIp.length > 0) {
    readableRules.push({ action: 'block', kind: 'ip', entries: profile.BlockIp });
  }
  if (Array.isArray(profile.ProxySites) && profile.ProxySites.length > 0) {
    readableRules.push({ action: 'proxy', kind: 'site', entries: profile.ProxySites });
  }
  if (Array.isArray(profile.ProxyIp) && profile.ProxyIp.length > 0) {
    readableRules.push({ action: 'proxy', kind: 'ip', entries: profile.ProxyIp });
  }
  if (Array.isArray(profile.DirectSites) && profile.DirectSites.length > 0) {
    readableRules.push({ action: 'direct', kind: 'site', entries: profile.DirectSites });
  }
  if (Array.isArray(profile.DirectIp) && profile.DirectIp.length > 0) {
    readableRules.push({ action: 'direct', kind: 'ip', entries: profile.DirectIp });
  }
  if (profile.DnsHosts && typeof profile.DnsHosts === 'object') {
    const entries = Object.entries(profile.DnsHosts).map(([host, ip]) => `${host} -> ${ip}`);
    if (entries.length > 0) {
      readableRules.push({ action: 'dns', kind: 'dns-host', entries });
    }
  }

  return {
    detected: true,
    source,
    variant,
    rawLink,
    decodedJsonString,
    profile,
    readableRules,
    validationErrors,
    unknownFields,
  };
}
