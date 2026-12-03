import dns from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { gunzip, inflate } from 'node:zlib';
import type { RedirectHop, SubscriptionFetchOptions, SubscriptionFetchResult } from './types.js';

const DEFAULT_TIMEOUT_MS = 15_000;
const DEFAULT_MAX_BYTES = 10 * 1024 * 1024; // 10 MB
const DEFAULT_MAX_REDIRECTS = 5;
const MANAGED_REQUEST_HEADERS = new Set([
  'accept-encoding', 'connection', 'content-length', 'expect', 'host', 'keep-alive',
  'proxy-authorization', 'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade',
]);

function ipv4ToInt(ip: string): number {
  const parts = ip.split('.').map(Number);
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function inCidr4(ip: string, base: string, prefix: number): boolean {
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  return (ipv4ToInt(ip) & mask) === (ipv4ToInt(base) & mask);
}

/**
 * Checks if an IPv4 or IPv6 address is private, loopback, link-local, metadata, or otherwise unsafe for SSRF.
 */
export function isRestrictedIp(ip: string): boolean {
  const cleanIp = ip.split('%')[0].toLowerCase();

  if (net.isIPv4(cleanIp)) {
    return (
      inCidr4(cleanIp, '0.0.0.0', 8) || // "This" network
      inCidr4(cleanIp, '10.0.0.0', 8) || // Private RFC1918
      inCidr4(cleanIp, '100.64.0.0', 10) || // CGNAT RFC6598
      inCidr4(cleanIp, '127.0.0.0', 8) || // Loopback
      inCidr4(cleanIp, '169.254.0.0', 16) || // Link-local & cloud metadata
      inCidr4(cleanIp, '172.16.0.0', 12) || // Private RFC1918
      inCidr4(cleanIp, '192.0.0.0', 24) || // IETF Protocol Assignments
      inCidr4(cleanIp, '192.0.2.0', 24) || // TEST-NET-1
      inCidr4(cleanIp, '192.168.0.0', 16) || // Private RFC1918
      inCidr4(cleanIp, '198.18.0.0', 15) || // Benchmarking
      inCidr4(cleanIp, '198.51.100.0', 24) || // TEST-NET-2
      inCidr4(cleanIp, '203.0.113.0', 24) || // TEST-NET-3
      inCidr4(cleanIp, '224.0.0.0', 4) || // Multicast
      inCidr4(cleanIp, '240.0.0.0', 4) // Reserved
    );
  }

  if (net.isIPv6(cleanIp)) {
    if (cleanIp === '::' || cleanIp === '::1') return true;
    if (cleanIp.startsWith('fc') || cleanIp.startsWith('fd')) return true; // Unique local fc00::/7
    if (
      cleanIp.startsWith('fe8') ||
      cleanIp.startsWith('fe9') ||
      cleanIp.startsWith('fea') ||
      cleanIp.startsWith('feb')
    ) {
      return true; // Link-local fe80::/10
    }
    if (cleanIp.startsWith('ff')) return true; // Multicast
    if (cleanIp.startsWith('::ffff:')) {
      const mappedV4 = cleanIp.slice('::ffff:'.length);
      if (net.isIPv4(mappedV4)) {
        return isRestrictedIp(mappedV4);
      }
    }
    return false;
  }

  return true;
}

async function resolveAndValidateHost(
  hostname: string,
): Promise<{ address: string; family: 4 | 6 }> {
  const cleanHost = hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(cleanHost)) {
    if (isRestrictedIp(cleanHost)) {
      throw new Error(`SSRF protection: target IP "${cleanHost}" is restricted.`);
    }
    return {
      address: cleanHost,
      family: net.isIPv6(cleanHost) ? 6 : 4,
    };
  }

  if (cleanHost.toLowerCase() === 'localhost' || cleanHost.toLowerCase().endsWith('.localhost')) {
    throw new Error(`SSRF protection: hostname "${cleanHost}" is restricted.`);
  }

  const records = await dns.lookup(cleanHost, { all: true });
  if (!records || records.length === 0) {
    throw new Error(`DNS resolution failed for "${cleanHost}".`);
  }

  for (const rec of records) {
    if (isRestrictedIp(rec.address)) {
      throw new Error(
        `SSRF protection: "${cleanHost}" resolved to restricted IP "${rec.address}".`,
      );
    }
  }

  return {
    address: records[0].address,
    family: records[0].family as 4 | 6,
  };
}

function singleRequest(
  targetUrl: URL,
  pinnedAddress: { address: string; family: 4 | 6 },
  headers: Record<string, string>,
  timeoutMs: number,
  maxBytes: number,
): Promise<{
  status: number;
  statusText: string;
  headers: Record<string, string>;
  body: string;
  byteLength: number;
}> {
  return new Promise((resolve, reject) => {
    const isHttps = targetUrl.protocol === 'https:';
    const transport = isHttps ? https : http;

    const req = transport.request(
      {
        protocol: targetUrl.protocol,
        hostname: targetUrl.hostname,
        port: targetUrl.port || (isHttps ? 443 : 80),
        path: `${targetUrl.pathname}${targetUrl.search}`,
        method: 'GET',
        headers,
        timeout: timeoutMs,
        ...(isHttps ? { servername: targetUrl.hostname } : {}),
        // Pin validated IP to prevent DNS rebinding TOCTOU (handle Node's autoSelectFamily `all: true`)
        lookup: (_hostname, opts, cb) => {
          if (opts && typeof opts === 'object' && opts.all) {
            (cb as unknown as (err: null, addresses: Array<{ address: string; family: number }>) => void)(
              null,
              [{ address: pinnedAddress.address, family: pinnedAddress.family }],
            );
          } else {
            cb(null, pinnedAddress.address, pinnedAddress.family);
          }
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        let totalBytes = 0;

        res.on('data', (chunk: Buffer) => {
          totalBytes += chunk.length;
          if (totalBytes > maxBytes) {
            req.destroy(new Error(`Response exceeded maxBytes limit (${maxBytes} bytes).`));
            return;
          }
          chunks.push(chunk);
        });

        res.on('end', () => {
          const normalizedHeaders: Record<string, string> = {};
          for (const [k, v] of Object.entries(res.headers)) {
            if (v === undefined) continue;
            normalizedHeaders[k] = Array.isArray(v) ? v.join(', ') : v;
          }
          const finish = (body: Buffer) => {
            resolve({
              status: res.statusCode ?? 0,
              statusText: res.statusMessage ?? '',
              headers: normalizedHeaders,
              body: body.toString('utf8'),
              byteLength: totalBytes,
            });
          };
          const body = Buffer.concat(chunks);
          const encoding = normalizedHeaders['content-encoding']?.trim().toLowerCase();
          if (!encoding || encoding === 'identity' || body.length === 0) {
            finish(body);
            return;
          }
          const decompress = encoding === 'gzip' ? gunzip : encoding === 'deflate' ? inflate : undefined;
          if (!decompress) {
            reject(new Error('Unsupported response Content-Encoding.'));
            return;
          }
          decompress(body, { maxOutputLength: maxBytes }, (err, decoded) => {
            if (err) {
              reject(new Error('Could not decompress the subscription response within the size limit.', { cause: err }));
              return;
            }
            finish(decoded);
          });
        });

        res.on('error', reject);
      },
    );

    req.on('timeout', () => {
      req.destroy(new Error(`Request timed out after ${timeoutMs} ms.`));
    });

    req.on('error', reject);
    req.end();
  });
}

/**
 * Fetches a subscription URL with SSRF & DNS rebinding protection, safe redirect handling,
 * size limits, timeouts, custom User-Agent, and optional user-provided device headers.
 */
export async function fetchSubscription(
  options: SubscriptionFetchOptions,
): Promise<SubscriptionFetchResult> {
  const startedAt = Date.now();
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
  const maxRedirects = options.maxRedirects ?? DEFAULT_MAX_REDIRECTS;
  const redirects: RedirectHop[] = [];

  let currentUrl: URL;
  try {
    currentUrl = new URL(options.url);
    if (currentUrl.protocol !== 'http:' && currentUrl.protocol !== 'https:') {
      throw new Error(`Unsupported protocol "${currentUrl.protocol}". Only http/https allowed.`);
    }
  } catch (err) {
    return {
      requestedUrl: options.url,
      finalUrl: options.url,
      status: 0,
      statusText: 'Invalid URL',
      ok: false,
      redirects,
      headers: {},
      rawBody: '',
      byteLength: 0,
      elapsedMs: Date.now() - startedAt,
      error: err instanceof Error ? err.message : String(err),
    };
  }

  const defaultHeaders = {
    accept: 'application/json, text/plain, */*',
    'accept-encoding': 'gzip, deflate',
    'user-agent': options.userAgent?.trim() || 'XraySubscriptionInspector/1.0',
  };
  const reqHeaders = new Map(Object.entries(defaultHeaders));
  const originalOrigin = currentUrl.origin;

  if (options.hwid?.trim()) {
    reqHeaders.set('x-hwid', options.hwid.trim());
  }
  if (options.deviceOs?.trim()) {
    reqHeaders.set('x-device-os', options.deviceOs.trim());
  }

  try {
    for (const [name, value] of Object.entries(options.extraHeaders ?? {})) {
      const key = name.toLowerCase();
      if (MANAGED_REQUEST_HEADERS.has(key) || key.startsWith(':')) continue;
      http.validateHeaderName(key);
      http.validateHeaderValue(key, value);
      reqHeaders.set(key, value);
    }

    const subscriptionHeaders = Object.fromEntries(reqHeaders);
    let headers = subscriptionHeaders;
    for (let hop = 0; hop <= maxRedirects; hop++) {
      const pinned = await resolveAndValidateHost(currentUrl.hostname);
      const res = await singleRequest(currentUrl, pinned, headers, timeoutMs, maxBytes);

      const isRedirect = res.status >= 300 && res.status < 400 && Boolean(res.headers.location);
      if (isRedirect) {
        if (hop >= maxRedirects) {
          return {
            requestedUrl: options.url,
            finalUrl: currentUrl.toString(),
            status: res.status,
            statusText: res.statusText,
            ok: false,
            redirects,
            headers: res.headers,
            rawBody: res.body,
            byteLength: res.byteLength,
            elapsedMs: Date.now() - startedAt,
            error: `Exceeded maximum redirect limit (${maxRedirects}).`,
          };
        }

        const nextUrl = new URL(res.headers.location, currentUrl);
        if (nextUrl.protocol !== 'http:' && nextUrl.protocol !== 'https:') {
          return {
            requestedUrl: options.url,
            finalUrl: currentUrl.toString(),
            status: res.status,
            statusText: res.statusText,
            ok: false,
            redirects,
            headers: res.headers,
            rawBody: res.body,
            byteLength: res.byteLength,
            elapsedMs: Date.now() - startedAt,
            error: `Unsafe redirect protocol "${nextUrl.protocol}" blocked.`,
          };
        }

        redirects.push({
          from: currentUrl.toString(),
          to: nextUrl.toString(),
          status: res.status,
        });
        if (nextUrl.origin !== originalOrigin) headers = defaultHeaders;
        currentUrl = nextUrl;
        continue;
      }

      return {
        requestedUrl: options.url,
        finalUrl: currentUrl.toString(),
        status: res.status,
        statusText: res.statusText,
        ok: res.status >= 200 && res.status < 300,
        redirects,
        headers: res.headers,
        rawBody: res.body,
        byteLength: res.byteLength,
        elapsedMs: Date.now() - startedAt,
        error:
          res.status >= 400
            ? `HTTP ${res.status} ${res.statusText || 'Error'}`.trim()
            : undefined,
      };
    }
  } catch (err) {
    return {
      requestedUrl: options.url,
      finalUrl: currentUrl.toString(),
      status: 0,
      statusText: 'Fetch Error',
      ok: false,
      redirects,
      headers: {},
      rawBody: '',
      byteLength: 0,
      elapsedMs: Date.now() - startedAt,
      error: err instanceof Error ? err.message : String(err),
    };
  }

  return {
    requestedUrl: options.url,
    finalUrl: currentUrl.toString(),
    status: 0,
    statusText: 'Unknown Error',
    ok: false,
    redirects,
    headers: {},
    rawBody: '',
    byteLength: 0,
    elapsedMs: Date.now() - startedAt,
    error: 'Unexpected fetch termination.',
  };
}
