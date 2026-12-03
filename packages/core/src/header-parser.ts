import type {
  ClientUiRestrictions,
  HwidDiagnostics,
  ParsedHeadersResult,
  SubscriptionUserInfo,
} from './types.js';

const KNOWN_HEADER_KEYS = new Set([
  'hide-settings',
  'providerid',
  'routing',
  'routing-enable',
  'excluded-routes',
  'subscription-userinfo',
  'profile-title',
  'profile-update-interval',
  'content-type',
  'x-hwid-active',
  'x-hwid-not-supported',
  'x-hwid-max-devices-reached',
]);

function parseBooleanFlag(value?: string): boolean | undefined {
  if (value === undefined) return undefined;
  const v = value.trim().toLowerCase();
  if (v === '1' || v === 'true' || v === 'yes') return true;
  if (v === '0' || v === 'false' || v === 'no') return false;
  return undefined;
}

function decodeProfileTitle(raw?: string): string | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim();
  if (trimmed.toLowerCase().startsWith('base64:')) {
    const b64 = trimmed.slice(7).trim();
    try {
      return Buffer.from(b64, 'base64').toString('utf8');
    } catch {
      return trimmed;
    }
  }
  return trimmed;
}

function parseSubscriptionUserInfo(raw?: string): SubscriptionUserInfo | undefined {
  if (!raw) return undefined;
  const result: SubscriptionUserInfo = { raw };
  const parts = raw.split(';');
  for (const part of parts) {
    const [k, v] = part.split('=').map((s) => s.trim());
    if (!k || !v) continue;
    const num = Number(v);
    if (!Number.isFinite(num)) continue;
    switch (k.toLowerCase()) {
      case 'upload':
        result.upload = num;
        break;
      case 'download':
        result.download = num;
        break;
      case 'total':
        result.total = num;
        break;
      case 'expire':
        result.expire = num;
        if (num > 0) {
          result.expireIso = new Date(num * 1000).toISOString();
        }
        break;
    }
  }
  if (result.upload !== undefined || result.download !== undefined) {
    result.used = (result.upload ?? 0) + (result.download ?? 0);
  }
  if (result.total !== undefined && result.used !== undefined) {
    result.remaining = Math.max(0, result.total - result.used);
  }
  return result;
}

/**
 * Extracts inline `#key: value` metadata lines from plain-text or decoded subscription bodies.
 */
export function extractInlineMetadata(body: string): Record<string, string> {
  const inline: Record<string, string> = {};
  const lines = body.split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed.startsWith('#')) continue;
    const withoutHash = trimmed.slice(1).trim();
    const colonIdx = withoutHash.indexOf(':');
    if (colonIdx <= 0) continue;
    const key = withoutHash.slice(0, colonIdx).trim().toLowerCase();
    const val = withoutHash.slice(colonIdx + 1).trim();
    if (key) {
      inline[key] = val;
    }
  }
  return inline;
}

/**
 * Parses HTTP response headers and optional inline subscription metadata,
 * preserving all unknown headers untouched.
 */
export function parseSubscriptionHeaders(
  headers: Record<string, string>,
  inlineBody?: string,
): ParsedHeadersResult {
  const normalized: Record<string, string> = {};
  for (const [key, value] of Object.entries(headers)) {
    normalized[key.toLowerCase()] = value;
  }

  const inlineMetadata = inlineBody ? extractInlineMetadata(inlineBody) : {};

  const pick = (name: string): string | undefined => normalized[name] ?? inlineMetadata[name];

  const knownHeaders = {
    hideSettings: pick('hide-settings'),
    providerId: pick('providerid'),
    routing: pick('routing'),
    routingEnable: pick('routing-enable'),
    excludedRoutes: pick('excluded-routes'),
    subscriptionUserinfo: pick('subscription-userinfo'),
    profileTitle: pick('profile-title'),
    profileUpdateInterval: pick('profile-update-interval'),
    contentType: normalized['content-type'],
    xHwidActive: normalized['x-hwid-active'],
    xHwidNotSupported: normalized['x-hwid-not-supported'],
    xHwidMaxDevicesReached: normalized['x-hwid-max-devices-reached'],
  };

  const unknownHeaders: Record<string, string> = {};
  for (const [key, value] of Object.entries(headers)) {
    if (!KNOWN_HEADER_KEYS.has(key.toLowerCase())) {
      unknownHeaders[key] = value;
    }
  }

  const hwidActive = parseBooleanFlag(knownHeaders.xHwidActive) === true;
  const hwidNotSupported = parseBooleanFlag(knownHeaders.xHwidNotSupported) === true;
  const hwidMaxDevicesReached = parseBooleanFlag(knownHeaders.xHwidMaxDevicesReached) === true;

  let hwidSummary = 'No HWID enforcement headers reported.';
  if (hwidMaxDevicesReached) {
    hwidSummary = 'HWID device limit reached (x-hwid-max-devices-reached).';
  } else if (hwidNotSupported) {
    hwidSummary = 'Server requires x-hwid header or rejected request without HWID (x-hwid-not-supported).';
  } else if (hwidActive) {
    hwidSummary = 'HWID device tracking is active for this subscription (x-hwid-active).';
  }

  const hwid: HwidDiagnostics = {
    active: hwidActive,
    notSupported: hwidNotSupported,
    maxDevicesReached: hwidMaxDevicesReached,
    summary: hwidSummary,
  };

  const hideSettings = parseBooleanFlag(knownHeaders.hideSettings) === true;
  const routingEnabled = parseBooleanFlag(knownHeaders.routingEnable);

  const uiRestrictions: ClientUiRestrictions = {
    hideSettings,
    hideSettingsRaw: knownHeaders.hideSettings,
    routingEnabled,
    routingEnabledRaw: knownHeaders.routingEnable,
    providerId: knownHeaders.providerId,
    excludedRoutes: knownHeaders.excludedRoutes,
    routingLink: knownHeaders.routing,
    note: hideSettings
      ? 'Client UI restriction header (hide-settings) is present. Inspector treats this as metadata only and displays the full lawfully obtained configuration.'
      : 'No client UI hide-settings restriction detected.',
  };

  const intervalNum = knownHeaders.profileUpdateInterval
    ? Number(knownHeaders.profileUpdateInterval)
    : undefined;

  return {
    rawHeaders: { ...headers },
    knownHeaders,
    unknownHeaders,
    inlineMetadata,
    userInfo: parseSubscriptionUserInfo(knownHeaders.subscriptionUserinfo),
    profileTitleDecoded: decodeProfileTitle(knownHeaders.profileTitle),
    profileUpdateIntervalHours:
      intervalNum !== undefined && Number.isFinite(intervalNum) ? intervalNum : undefined,
    hwid,
    uiRestrictions,
  };
}
