import type { ExportFiles, ExportOptions, InspectionResult } from './types.js';

const SENSITIVE_KEYS = new Set([
  'id',
  'uuid',
  'password',
  'token',
  'secret',
  'privatekey',
  'publickey',
  'shortid',
  'x-hwid',
  'hwid',
  'authorization',
  'cookie',
  'set-cookie',
]);

const UUID_RE = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi;

function maskString(val: string): string {
  if (val.length <= 6) return '***';
  return `${val.slice(0, 3)}***${val.slice(-3)}`;
}

function maskUrlTokens(text: string): string {
  return text
    .replace(UUID_RE, (m) => `${m.slice(0, 4)}****-****-****-${m.slice(-4)}`)
    .replace(/(vless|trojan):\/\/([^@/\s]+)@/gi, (_, proto, cred) => `${proto}://${maskString(cred)}@`)
    .replace(/([?&](?:token|key|password|secret|hwid|pbk|sid)=)([^&\s#]+)/gi, '$1***');
}

/**
 * Recursively masks sensitive fields (UUIDs, passwords, tokens, HWIDs, keys) in any JSON value.
 */
export function maskSensitiveData<T>(value: T): T {
  if (value === null || value === undefined) return value;

  if (typeof value === 'string') {
    return maskUrlTokens(value) as unknown as T;
  }

  if (Array.isArray(value)) {
    return value.map((item) => maskSensitiveData(item)) as unknown as T;
  }

  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_KEYS.has(k.toLowerCase())) {
        if (typeof v === 'string') {
          out[k] = maskString(v);
        } else if (Array.isArray(v)) {
          out[k] = v.map((item) => (typeof item === 'string' ? maskString(item) : '***'));
        } else {
          out[k] = '***';
        }
      } else {
        out[k] = maskSensitiveData(v);
      }
    }
    return out as T;
  }

  return value;
}

/**
 * Generates all 8 export files (`subscription_raw.txt`, `headers.json`, `subscription_decoded.json`,
 * `xray.json`, `routing.json`, `outbounds.json`, `dns.json`, `diagnostics.json`),
 * masking sensitive data when `options.maskSensitive` is true.
 */
export function buildExportBundle(
  result: InspectionResult,
  options: ExportOptions = { maskSensitive: true },
): ExportFiles {
  const maybeMask = <T>(val: T): T => (options.maskSensitive ? maskSensitiveData(val) : val);

  const rawText = options.maskSensitive
    ? maskUrlTokens(result.rawContent)
    : result.rawContent;

  const decodedPayload = {
    inputType: result.inputType,
    format: result.format,
    completeness: result.validation.completeness,
    decodedContent: options.maskSensitive
      ? maskUrlTokens(result.decodedContent)
      : result.decodedContent,
    parsedUris: maybeMask(result.parsedUris),
    happRouting: result.happRouting ? maybeMask(result.happRouting) : null,
  };

  const xrayJson = result.xray ? maybeMask(result.xray.rawJson) : null;
  const routingJson = result.xray?.sections.routing.present
    ? maybeMask(result.xray.sections.routing.data)
    : null;
  const outboundsJson = result.xray?.sections.outbounds.present
    ? maybeMask(result.xray.sections.outbounds.data)
    : null;
  const dnsJson = result.xray?.sections.dns.present
    ? maybeMask(result.xray.sections.dns.data)
    : null;

  const diagnosticsPayload = {
    inspectedAt: result.inspectedAt,
    completeness: result.validation.completeness,
    valid: result.validation.valid,
    errors: result.validation.errors,
    warnings: result.validation.warnings,
    hwid: result.headers.hwid,
    uiRestrictions: result.headers.uiRestrictions,
    diagnostics: maybeMask(result.diagnostics),
  };

  return {
    'subscription_raw.txt': rawText,
    'headers.json': JSON.stringify(maybeMask(result.headers), null, 2),
    'subscription_decoded.json': JSON.stringify(decodedPayload, null, 2),
    'xray.json': JSON.stringify(xrayJson ?? {}, null, 2),
    'routing.json': JSON.stringify(routingJson ?? {}, null, 2),
    'outbounds.json': JSON.stringify(outboundsJson ?? [], null, 2),
    'dns.json': JSON.stringify(dnsJson ?? {}, null, 2),
    'diagnostics.json': JSON.stringify(diagnosticsPayload, null, 2),
  };
}
