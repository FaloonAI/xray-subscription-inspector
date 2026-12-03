import type { FormatDetectionResult } from './types.js';

const URI_LINE_RE = /^(vless|vmess|trojan|ss|hysteria2|hy2):\/\//i;

function isLikelyXrayConfig(obj: unknown): boolean {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return false;
  const rec = obj as Record<string, unknown>;
  return (
    'inbounds' in rec ||
    'outbounds' in rec ||
    'routing' in rec ||
    'dns' in rec ||
    'log' in rec ||
    'observatory' in rec ||
    'burstObservatory' in rec ||
    'policy' in rec ||
    'remnawave' in rec
  );
}

function hasControlChars(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if ((code >= 0 && code <= 8) || (code >= 14 && code <= 31)) {
      return true;
    }
  }
  return false;
}

function tryDecodeBase64(text: string): string | undefined {
  const cleaned = text.replace(/\s+/g, '');
  if (cleaned.length < 8) return undefined;
  if (!/^[A-Za-z0-9+/=_-]+$/.test(cleaned)) return undefined;

  try {
    const normalized = cleaned.replace(/-/g, '+').replace(/_/g, '/');
    const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
    const decoded = Buffer.from(padded, 'base64').toString('utf8');
    // Check that decoded output is mostly printable UTF-8
    if (!decoded || hasControlChars(decoded)) {
      return undefined;
    }
    return decoded;
  } catch {
    return undefined;
  }
}

function hasUriLines(text: string): boolean {
  return text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .some((l) => URI_LINE_RE.test(l));
}

/**
 * Detects the format of a raw subscription payload or link.
 */
export function detectSubscriptionFormat(raw: string): FormatDetectionResult {
  const trimmed = raw.trim();
  const reasons: string[] = [];

  if (!trimmed) {
    return {
      format: 'unknown',
      confidence: 'high',
      isBase64Wrapped: false,
      reasons: ['Input is empty.'],
    };
  }

  if (/^incy:\/\/crypt1\//i.test(trimmed)) {
    return {
      format: 'incy-link',
      confidence: 'high',
      isBase64Wrapped: false,
      reasons: ['Starts with incy://crypt1/ prefix.'],
    };
  }

  if (/^happ:\/\/routing\//i.test(trimmed)) {
    return {
      format: 'happ-routing-link',
      confidence: 'high',
      isBase64Wrapped: false,
      reasons: ['Starts with happ://routing/ prefix.'],
    };
  }

  if (/^https?:\/\//i.test(trimmed) && !trimmed.includes('\n')) {
    return {
      format: 'http-url',
      confidence: 'high',
      isBase64Wrapped: false,
      reasons: ['Single-line HTTP/HTTPS URL.'],
    };
  }

  // Try JSON
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (Array.isArray(parsed)) {
        const xrayItems = parsed.filter(isLikelyXrayConfig);
        if (xrayItems.length > 0) {
          reasons.push(`JSON array containing ${xrayItems.length} Xray configuration object(s).`);
          return {
            format: 'xray-json-array',
            confidence: 'high',
            isBase64Wrapped: false,
            decodedText: trimmed,
            reasons,
          };
        }
      } else if (isLikelyXrayConfig(parsed)) {
        const rec = parsed as Record<string, unknown>;
        if ('remnawave' in rec) {
          reasons.push('JSON object contains Remnawave template directives ("remnawave" block).');
          return {
            format: 'remnawave-json',
            confidence: 'high',
            isBase64Wrapped: false,
            decodedText: trimmed,
            reasons,
          };
        }
        reasons.push('JSON object contains standard Xray-core configuration keys.');
        return {
          format: 'xray-json',
          confidence: 'high',
          isBase64Wrapped: false,
          decodedText: trimmed,
          reasons,
        };
      }
    } catch {
      reasons.push('Starts with { or [ but is not valid JSON.');
    }
  }

  // Direct URI list
  if (hasUriLines(trimmed)) {
    reasons.push('Contains one or more proxy URI lines (vless/vmess/trojan/ss/hysteria2).');
    return {
      format: 'uri-list',
      confidence: 'high',
      isBase64Wrapped: false,
      decodedText: trimmed,
      reasons,
    };
  }

  // Base64-wrapped subscription
  const b64Decoded = tryDecodeBase64(trimmed);
  if (b64Decoded) {
    if (hasUriLines(b64Decoded)) {
      reasons.push('Base64 payload decodes to a list of proxy URIs.');
      return {
        format: 'base64-subscription',
        confidence: 'high',
        isBase64Wrapped: true,
        decodedText: b64Decoded,
        reasons,
      };
    }

    const innerTrimmed = b64Decoded.trim();
    if (innerTrimmed.startsWith('{') || innerTrimmed.startsWith('[')) {
      try {
        const parsed = JSON.parse(innerTrimmed);
        if (Array.isArray(parsed) && parsed.some(isLikelyXrayConfig)) {
          reasons.push('Base64 payload decodes to an Xray JSON array.');
          return {
            format: 'xray-json-array',
            confidence: 'high',
            isBase64Wrapped: true,
            decodedText: innerTrimmed,
            reasons,
          };
        }
        if (isLikelyXrayConfig(parsed)) {
          reasons.push('Base64 payload decodes to an Xray JSON object.');
          return {
            format: 'xray-json',
            confidence: 'high',
            isBase64Wrapped: true,
            decodedText: innerTrimmed,
            reasons,
          };
        }
      } catch {
        // Not valid JSON
      }
    }

    reasons.push('Valid Base64 payload, but inner content is plain text.');
    return {
      format: 'base64-subscription',
      confidence: 'medium',
      isBase64Wrapped: true,
      decodedText: b64Decoded,
      reasons,
    };
  }

  return {
    format: 'raw-text',
    confidence: 'low',
    isBase64Wrapped: false,
    decodedText: trimmed,
    reasons: [...reasons, 'Could not classify as JSON, Base64, or proxy URI list.'],
  };
}
