import crypto from 'node:crypto';
import { validateAndClassifyConfig } from './config-validator.js';
import { buildDiagnostics } from './diagnostics.js';
import { detectSubscriptionFormat } from './format-detector.js';
import { parseHappRoutingLink } from './happ-routing-parser.js';
import { parseSubscriptionHeaders } from './header-parser.js';
import { decodeInputLink } from './link-decoder.js';
import { analyzeXrayRouting } from './routing-analyzer.js';
import { fetchSubscription } from './subscription-fetcher.js';
import type {
  HappRoutingParseResult,
  InspectionResult,
  LinkDecodeResult,
  SubscriptionFetchResult,
  XrayAnalysisResult,
} from './types.js';
import { parseProxyUriList, reconstructXrayConfigFromUris } from './uri-parser.js';
import { analyzeXrayConfig } from './xray-analyzer.js';

export interface InspectOptions {
  input: string;
  inputType?: 'url' | 'incy' | 'happ-routing' | 'text' | 'file';
  userAgent?: string;
  hwid?: string;
  deviceOs?: string;
  extraHeaders?: Record<string, string>;
  activeConfigIndex?: number;
  /** Optional pre-fetched response for offline/test inspection */
  mockFetchResult?: SubscriptionFetchResult;
}

/**
 * Runs the full Xray Subscription Inspector pipeline on a link, URL, or raw/file payload.
 */
export async function inspectSubscription(options: InspectOptions): Promise<InspectionResult> {
  const id = crypto.randomUUID();
  const inspectedAt = new Date().toISOString();

  const linkDecode: LinkDecodeResult = decodeInputLink(options.input);
  let fetchResult: SubscriptionFetchResult | undefined = options.mockFetchResult;

  if (!fetchResult && (linkDecode.kind === 'incy' || linkDecode.kind === 'http-url') && linkDecode.decodedUrl) {
    fetchResult = await fetchSubscription({
      url: linkDecode.decodedUrl,
      userAgent: options.userAgent,
      hwid: options.hwid,
      deviceOs: options.deviceOs,
      extraHeaders: options.extraHeaders,
    });
  }

  const rawContent = fetchResult ? fetchResult.rawBody : options.input;
  const format = detectSubscriptionFormat(rawContent);
  const decodedContent = format.decodedText ?? rawContent;

  const headers = parseSubscriptionHeaders(
    fetchResult?.headers ?? {},
    decodedContent,
  );

  // Detect Happ routing profile from direct link, HTTP header, or inline body
  let happRouting: HappRoutingParseResult | undefined;
  if (linkDecode.kind === 'happ-routing' && linkDecode.happProfileRaw) {
    happRouting = parseHappRoutingLink(linkDecode.happProfileRaw, 'link');
  } else if (headers.knownHeaders.routing && /^happ:\/\/routing\//i.test(headers.knownHeaders.routing)) {
    const source = headers.rawHeaders['routing'] ? 'header' : 'inline-body';
    happRouting = parseHappRoutingLink(headers.knownHeaders.routing, source);
  }

  const parsedUris = parseProxyUriList(decodedContent);

  let xray: XrayAnalysisResult | undefined;
  let isReconstructed = false;

  if (
    format.format === 'xray-json' ||
    format.format === 'xray-json-array' ||
    format.format === 'remnawave-json'
  ) {
    try {
      const parsedJson = JSON.parse(decodedContent) as
        | Record<string, unknown>
        | Record<string, unknown>[];
      xray = analyzeXrayConfig(parsedJson, options.activeConfigIndex ?? 0);
    } catch {
      // Fallback handled in validation/diagnostics
    }
  } else if (parsedUris.length > 0) {
    const reconstructed = reconstructXrayConfigFromUris(parsedUris);
    xray = analyzeXrayConfig(reconstructed, 0);
    isReconstructed = true;
  }

  const routing = xray ? analyzeXrayRouting(xray) : undefined;

  const validation = validateAndClassifyConfig({
    hasRawServerResponse: Boolean(fetchResult || rawContent.trim()),
    format,
    parsedUris,
    xray,
    routing,
    happRouting,
    isReconstructed,
  });

  const diagnostics = buildDiagnostics({
    linkDecode,
    fetch: fetchResult,
    headers,
    format,
    parsedUris,
    routing,
    happRouting,
    validation,
  });

  const resolvedInputType =
    options.inputType ??
    (linkDecode.kind === 'incy'
      ? 'incy'
      : linkDecode.kind === 'happ-routing'
        ? 'happ-routing'
        : linkDecode.kind === 'http-url'
          ? 'url'
          : 'text');

  return {
    id,
    inspectedAt,
    inputType: resolvedInputType,
    linkDecode,
    fetch: fetchResult,
    headers,
    format,
    rawContent,
    decodedContent,
    parsedUris,
    xray,
    routing,
    happRouting,
    validation,
    diagnostics,
  };
}
